<#
.SYNOPSIS
    Safe RAM-only OpenWrt router deployment & memory-leak soak harness with dual
    hardware + dead-man's switch watchdog protection for bare-metal Rust ath11k firmware.

.DESCRIPTION
    Protects against lockouts, kernel panics, or Ethernet drops during live IPQ8074
    (QNAP 301w) firmware testing while keeping router Flash 100% untouched:
      1. ZERO Flash writes:
         - Stages firmware exclusively in tmpfs `/tmp/ath11k-rust-fw` and uses
           `mount --bind /tmp/ath11k-rust-fw /lib/firmware/IPQ8074`.
         - The optional `-Set2gLegacyRates` and `-Set5g160MHz` switches bind-mount
           a temporary wireless configuration from `/tmp/wireless.ram`.
         - Verifies `/rom/lib/firmware/IPQ8074/q6_fw.mdt` and `/overlay/upper/etc/config/wireless`
           are completely untouched before and after the run.
      2. Dual Watchdog Protection armed BEFORE any `ath11k_ahb` unbind/bind:
         - Verifies OpenWrt hardware watchdog (`ubus call system watchdog` / `/dev/watchdog`).
         - Installs and starts detached `/tmp/fw_watchdog.sh <timeout_sec>` via `nohup`.
         - If SSH drops or this driver stops petting `/tmp/fw_wd_pet` for `WatchdogTimeoutSec`,
           the router logs to `/dev/kmsg` and immediately runs:
             `sync; reboot -f; sleep 5; echo b > /proc/sysrq-trigger`
           returning automatically to 100% untouched stock Flash!
      3. Strict Health Gate before disarming (`/tmp/fw_wd_stop`):
         - All required network interfaces (`eth0`, `lan2`, `lan3`, `10g-1`, `10g-2`, `br-lan`)
           must be `UP` and `LOWER_UP`.
         - `/sys/class/remoteproc/remoteproc0/state` must be `running`.
         - `/proc/interrupts` must report `q6v5 wdog == 0` AND `q6v5 fatal == 0`.
      4. Built-in Memory-Leak Soak Check (`-SoakSeconds <N>`):
         - Samples `/proc/meminfo` (`MemAvailable`, `Slab`, `SUnreclaim`), `/proc/slabinfo`
           (top `kmalloc-*` + `skbuff_head_cache`), `ath11k_hwmon`, WCSS/SoC thermal zones,
           and `pdev_stats` at `T=0`, `T=mid`, and `T=end` while continuously petting the
           dead-man's switch watchdog.

.EXAMPLE
    # Full safe staged deploy with 90s dead-man's switch watchdog and 5-minute leak soak:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/router-watchdog-deploy.ps1 `
        -RouterHost "root@192.168.31.1" -WatchdogTimeoutSec 90 -SoakSeconds 300

.EXAMPLE
    # Stage firmware to /tmp only (no unbind/bind):
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/router-watchdog-deploy.ps1 -StageOnly

.EXAMPLE
    # Roll back cleanly to stock Flash firmware:
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/router-watchdog-deploy.ps1 -Rollback
#>
[CmdletBinding()]
param(
    [string]$RouterHost = "root@192.168.31.1",

    [string]$LocalDistDir = "",

    [ValidateRange(30, 600)]
    [int]$WatchdogTimeoutSec = 90,

    [switch]$Set5g160MHz,

    [switch]$Set2gLegacyRates,

    [switch]$StageOnly,

    [switch]$BindOnly,

    [switch]$Rollback,

    [ValidateRange(0, 86400)]
    [int]$SoakSeconds = 0,

    [ValidateRange(40, 105)]
    [double]$MaxSafeTempC = 65.0,

    [ValidateRange(3, 30)]
    [int]$SshConnectTimeoutSec = 8,

    [string[]]$RequiredLinks = @("eth0", "lan2", "lan3", "10g-1", "10g-2", "br-lan")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ==============================================================================
# Constants & Parameter Validation
# ==============================================================================
$RepoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($LocalDistDir)) {
    $LocalDistDir = Join-Path $RepoRoot "dist\IPQ8074\hw2.0"
}

$RemoteFwStageDir = "/tmp/ath11k-rust-fw"
$RemoteFwMountTarget = "/lib/firmware/IPQ8074"
$RemoteWirelessRam = "/tmp/wireless.ram"
$RemoteWirelessTarget = "/etc/config/wireless"
$RemoteRomSentinel = "/rom/lib/firmware/IPQ8074/q6_fw.mdt"
$RemoteOverlayWireless = "/overlay/upper/etc/config/wireless"
$RemoteWifiDevice = "c000000.wifi"
$RemoteDriverDir = "/sys/bus/platform/drivers/ath11k"

$RemoteWdScript = "/tmp/fw_watchdog.sh"
$RemoteWdPetFile = "/tmp/fw_wd_pet"
$RemoteWdStopFile = "/tmp/fw_wd_stop"
$RemoteWdPidFile = "/tmp/fw_wd.pid"
$RemoteWdLogFile = "/tmp/fw_wd.log"

$ModeCount = 0
if ($StageOnly) {
    $ModeCount += 1
}
if ($BindOnly) {
    $ModeCount += 1
}
if ($Rollback) {
    $ModeCount += 1
}
if ($ModeCount -gt 1) {
    throw "Specify at most one mode switch among -StageOnly, -BindOnly, and -Rollback."
}

# ==============================================================================
# Logging & SSH Transport Helpers
# ==============================================================================
function Write-Step {
    param([Parameter(Mandatory = $true)][string]$Message)
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host "[$ts] === $Message ===" -ForegroundColor Cyan
}

function Write-Ok {
    param([Parameter(Mandatory = $true)][string]$Message)
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host "[$ts] [OK] $Message" -ForegroundColor Green
}

function Write-WarnMsg {
    param([Parameter(Mandatory = $true)][string]$Message)
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host "[$ts] [WARN] $Message" -ForegroundColor Yellow
}

function Write-FailMsg {
    param([Parameter(Mandatory = $true)][string]$Message)
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host "[$ts] [FAIL] $Message" -ForegroundColor Red
}

function Get-SshBaseArgs {
    return @(
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=$SshConnectTimeoutSec",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=2",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null"
    )
}

function Invoke-RouterSsh {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [switch]$AllowNonZero
    )
    # Strip any Windows CR (`\r`) bytes so BusyBox `ash` on OpenWrt never sees `set -eu\r`
    # even if git checked out the script with `core.autocrlf=true`.
    $Command = $Command -replace "`r`n", "`n" -replace "`r", ""
    $sshArgs = Get-SshBaseArgs
    $sshArgs += @($RouterHost, $Command)
    $output = & ssh @sshArgs 2>&1
    $exitCode = $LASTEXITCODE
    if ((-not $AllowNonZero) -and ($exitCode -ne 0)) {
        $text = ($output | Out-String).Trim()
        throw "SSH command failed (exit=$exitCode): $Command`nOutput:`n$text"
    }
    return [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = ($output | Out-String)
        Lines    = @($output | ForEach-Object { $_.ToString() })
    }
}

function Copy-FileToRouterTmp {
    param(
        [Parameter(Mandatory = $true)][string]$LocalPath,
        [Parameter(Mandatory = $true)][string]$RemotePath
    )
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
        throw "Local file not found: $LocalPath"
    }
    $sshArgs = Get-SshBaseArgs
    $sshArgs += @($RouterHost, "cat > '$RemotePath'")
    $bytes = [System.IO.File]::ReadAllBytes($LocalPath)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "ssh"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($arg in $sshArgs) {
        $psi.ArgumentList.Add($arg)
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to start ssh process for upload of $LocalPath"
    }
    try {
        $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()
        $stderr = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) {
            throw "Failed uploading $LocalPath -> ${RemotePath} (exit=$($proc.ExitCode)): $stderr"
        }
    }
    finally {
        $proc.Dispose()
    }
}

# ==============================================================================
# Flash-Protection Integrity Verification (ZERO Flash Writes)
# ==============================================================================
function Get-FlashIntegritySnapshot {
    $cmd = @'
set -eu
if [ -f /rom/lib/firmware/IPQ8074/q6_fw.mdt ]; then
    ROM_HASH=$(sha256sum /rom/lib/firmware/IPQ8074/q6_fw.mdt | awk '{print $1}')
else
    ROM_HASH="MISSING"
fi
if [ -f /overlay/upper/etc/config/wireless ]; then
    OVL_W_HASH=$(sha256sum /overlay/upper/etc/config/wireless | awk '{print $1}')
else
    OVL_W_HASH="ABSENT"
fi
if [ -e /overlay/upper/lib/firmware/IPQ8074/q6_fw.mdt ]; then
    OVL_FW_HASH=$(sha256sum /overlay/upper/lib/firmware/IPQ8074/q6_fw.mdt | awk '{print $1}')
else
    OVL_FW_HASH="ABSENT"
fi
echo "ROM_Q6_MDT=${ROM_HASH}"
echo "OVL_WIRELESS=${OVL_W_HASH}"
echo "OVL_Q6_MDT=${OVL_FW_HASH}"
'@
    $res = Invoke-RouterSsh -Command $cmd
    $map = @{}
    foreach ($line in $res.Lines) {
        if ($line -match '^([A-Z0-9_]+)=(.+)$') {
            $map[$Matches[1]] = $Matches[2].Trim()
        }
    }
    return [PSCustomObject]@{
        RomQ6Mdt    = $map["ROM_Q6_MDT"]
        OvlWireless = $map["OVL_WIRELESS"]
        OvlQ6Mdt    = $map["OVL_Q6_MDT"]
    }
}

function Assert-FlashUntouched {
    param(
        [Parameter(Mandatory = $true)]$Before,
        [Parameter(Mandatory = $true)]$After
    )
    if ($Before.RomQ6Mdt -ne $After.RomQ6Mdt) {
        throw "FLASH INTEGRITY VIOLATION: $RemoteRomSentinel hash changed ($($Before.RomQ6Mdt) -> $($After.RomQ6Mdt))!"
    }
    if ($Before.OvlWireless -ne $After.OvlWireless) {
        throw "FLASH INTEGRITY VIOLATION: $RemoteOverlayWireless changed ($($Before.OvlWireless) -> $($After.OvlWireless))!"
    }
    if ($Before.OvlQ6Mdt -ne $After.OvlQ6Mdt) {
        throw "FLASH INTEGRITY VIOLATION: /overlay/upper/lib/firmware/IPQ8074/q6_fw.mdt changed ($($Before.OvlQ6Mdt) -> $($After.OvlQ6Mdt))!"
    }
    Write-Ok "Flash integrity verified UNTOUCHED (ROM q6_fw.mdt=$($After.RomQ6Mdt.Substring(0, [Math]::Min(12, $After.RomQ6Mdt.Length)))..., overlay wireless=$($After.OvlWireless))."
}

# ==============================================================================
# Dual Watchdog Management (OpenWrt HW Watchdog + Detached Dead-Man's Switch)
# ==============================================================================
function Test-OpenWrtHardwareWatchdog {
    Write-Step "Checking OpenWrt hardware watchdog (ubus + /dev/watchdog)"
    $cmd = @'
HW_DEV="MISSING"
if [ -c /dev/watchdog ] || [ -c /dev/watchdog0 ]; then
    HW_DEV="PRESENT"
fi
UBUS_OUT=$(ubus call system watchdog 2>&1 || true)
echo "HW_DEV=${HW_DEV}"
echo "UBUS_START"
echo "${UBUS_OUT}"
echo "UBUS_END"
'@
    $res = Invoke-RouterSsh -Command $cmd
    $hwPresent = $false
    foreach ($line in $res.Lines) {
        if ($line.Trim() -eq "HW_DEV=PRESENT") {
            $hwPresent = $true
        }
    }
    if (-not $hwPresent) {
        Write-WarnMsg "/dev/watchdog character device was not detected; relying on dead-man's switch watchdog."
    }
    else {
        Write-Ok "/dev/watchdog device present."
    }

    if ($res.Output -match '"stopped"\s*:\s*true') {
        Write-WarnMsg "OpenWrt ubus system watchdog reported stopped=true! Attempting runtime-only enable..."
        $enRes = Invoke-RouterSsh -Command "ubus call system watchdog '{""frequency"":5,""timeout"":30,""stop"":false}' 2>&1 || true" -AllowNonZero
        Write-Host $enRes.Output.Trim()
    }
    elseif (($res.Output -match '"stopped"\s*:\s*false') -or ($res.Output -match '"status"\s*:\s*"running"')) {
        Write-Ok "OpenWrt ubus hardware watchdog is ACTIVE."
    }
    else {
        Write-WarnMsg "Could not parse ubus watchdog status:`n$($res.Output.Trim())"
    }
}

function Start-DeadMansWatchdog {
    param([Parameter(Mandatory = $true)][int]$TimeoutSec)

    Write-Step "Installing & arming detached dead-man's switch watchdog (${TimeoutSec}s timeout)"

    $wdScriptContent = @'
#!/bin/sh
# Detached RAM-only dead-man's switch watchdog for ath11k firmware testing.
# Reboots router straight back into stock Flash if heartbeat pet times out.
trap '' HUP
TIMEOUT_SEC="${1:-90}"
PET_FILE="/tmp/fw_wd_pet"
STOP_FILE="/tmp/fw_wd_stop"
PID_FILE="/tmp/fw_wd.pid"
LOG_FILE="/tmp/fw_wd.log"

echo "$$" > "${PID_FILE}"
date +%s > "${PET_FILE}"
echo "[fw_watchdog] ARMED pid=$$ timeout=${TIMEOUT_SEC}s" >> "${LOG_FILE}"
echo "<4>fw_watchdog: ARMED pid=$$ timeout=${TIMEOUT_SEC}s" > /dev/kmsg 2>/dev/null || true

while true; do
    sleep 5

    if [ -f "${STOP_FILE}" ]; then
        echo "[fw_watchdog] DISARMED cleanly at $(date +%s)" >> "${LOG_FILE}"
        echo "<6>fw_watchdog: DISARMED cleanly" > /dev/kmsg 2>/dev/null || true
        rm -f "${PID_FILE}"
        exit 0
    fi

    NOW=$(date +%s)
    LAST_PET=$(cat "${PET_FILE}" 2>/dev/null || echo 0)
    case "${LAST_PET}" in
        ''|*[!0-9]*)
            LAST_PET=0
            ;;
    esac

    ELAPSED=$((NOW - LAST_PET))
    if [ "${ELAPSED}" -ge "${TIMEOUT_SEC}" ]; then
        MSG="fw_watchdog: DEADMAN TIMEOUT (${ELAPSED}s >= ${TIMEOUT_SEC}s) - FORCING REBOOT TO STOCK FLASH"
        echo "[${NOW}] ${MSG}" >> "${LOG_FILE}"
        echo "<2>${MSG}" > /dev/kmsg 2>/dev/null || true
        sync
        reboot -f
        sleep 5
        echo b > /proc/sysrq-trigger 2>/dev/null || true
        exit 1
    fi
done
'@

    # Ensure LF line endings for BusyBox /bin/sh and upload directly without requiring base64
    $wdScriptLf = $wdScriptContent -replace "`r`n", "`n"
    $tempWdLocal = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tempWdLocal, $wdScriptLf, (New-Object System.Text.UTF8Encoding($false)))
        Copy-FileToRouterTmp -LocalPath $tempWdLocal -RemotePath $RemoteWdScript
    }
    finally {
        Remove-Item -LiteralPath $tempWdLocal -Force -ErrorAction SilentlyContinue
    }

    $armCmd = @"
set -eu
# Stop any previous watchdog instance first
if [ -f '${RemoteWdPidFile}' ]; then
    OLD_PID=`$(cat '${RemoteWdPidFile}' 2>/dev/null || true)
    touch '${RemoteWdStopFile}'
    sleep 1
    if [ -n "`${OLD_PID}" ]; then
        kill -9 "`${OLD_PID}" 2>/dev/null || true
    fi
fi
rm -f '${RemoteWdStopFile}' '${RemoteWdPidFile}' '${RemoteWdLogFile}'
chmod 755 '${RemoteWdScript}'
date +%s > '${RemoteWdPetFile}'
if command -v setsid >/dev/null 2>&1; then
    setsid '${RemoteWdScript}' '${TimeoutSec}' </dev/null >'${RemoteWdLogFile}' 2>&1 &
elif command -v nohup >/dev/null 2>&1; then
    nohup '${RemoteWdScript}' '${TimeoutSec}' </dev/null >'${RemoteWdLogFile}' 2>&1 &
else
    '${RemoteWdScript}' '${TimeoutSec}' </dev/null >'${RemoteWdLogFile}' 2>&1 &
fi
sleep 1
if [ ! -f '${RemoteWdPidFile}' ]; then
    echo "WATCHDOG_START_FAILED: missing pidfile" >&2
    exit 1
fi
WD_PID=`$(cat '${RemoteWdPidFile}')
if ! kill -0 "`${WD_PID}" 2>/dev/null; then
    echo "WATCHDOG_START_FAILED: process `${WD_PID} not running" >&2
    exit 1
fi
echo "WATCHDOG_ARMED_PID=`${WD_PID}"
"@
    $res = Invoke-RouterSsh -Command $armCmd
    Write-Ok "Dead-man's switch armed: $($res.Output.Trim())"
}

function Invoke-PetWatchdog {
    param([string]$StageLabel = "heartbeat")
    $res = Invoke-RouterSsh -Command "date +%s > '${RemoteWdPetFile}' && cat '${RemoteWdPetFile}'"
    $ts = $res.Output.Trim()
    Write-Host "  [wd-pet] $StageLabel (router epoch=$ts)" -ForegroundColor DarkGray
}

function Stop-DeadMansWatchdog {
    Write-Step "Disarming dead-man's switch watchdog (ALL health gates passed)"
    $cmd = @"
set -eu
touch '${RemoteWdStopFile}'
if [ -f '${RemoteWdPidFile}' ]; then
    WD_PID=`$(cat '${RemoteWdPidFile}' 2>/dev/null || true)
    i=0
    while [ "`$i" -lt 8 ]; do
        if [ -z "`${WD_PID}" ] || ! kill -0 "`${WD_PID}" 2>/dev/null; then
            break
        fi
        sleep 1
        i=`$((i + 1))
    done
fi
cat '${RemoteWdLogFile}' 2>/dev/null || true
"@
    $res = Invoke-RouterSsh -Command $cmd
    Write-Ok "Dead-man's switch disarmed cleanly."
    if (-not [string]::IsNullOrWhiteSpace($res.Output)) {
        Write-Host $res.Output.Trim() -ForegroundColor DarkGray
    }
}

# ==============================================================================
# RAM-Only Firmware Staging and Wireless Configuration
# ==============================================================================
function Stage-FirmwareToTmpfs {
    Write-Step "Staging packed firmware from $LocalDistDir -> $RemoteFwStageDir (tmpfs ONLY)"

    if (-not (Test-Path -LiteralPath $LocalDistDir -PathType Container)) {
        throw "LocalDistDir does not exist: $LocalDistDir"
    }

    $requiredFiles = @(
        "q6_fw.mdt", "q6_fw.b00", "q6_fw.b01", "q6_fw.b02", "q6_fw.b03", "q6_fw.b04",
        "m3_fw.mdt", "m3_fw.b00", "m3_fw.b01", "m3_fw.b02",
        "board-2.bin"
    )
    foreach ($req in $requiredFiles) {
        $full = Join-Path $LocalDistDir $req
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "Required firmware artifact missing in ${LocalDistDir}: $req"
        }
    }

    # Prepare clean tmpfs staging directory on router (NEVER touch /overlay or /rom)
    $prepCmd = @"
set -eu
mkdir -p '${RemoteFwStageDir}'
rm -f '${RemoteFwStageDir}'/*
"@
    [void](Invoke-RouterSsh -Command $prepCmd)

    $allLocalFiles = Get-ChildItem -LiteralPath $LocalDistDir -File | Sort-Object Name
    foreach ($file in $allLocalFiles) {
        $remoteDest = "$RemoteFwStageDir/$($file.Name)"
        Copy-FileToRouterTmp -LocalPath $file.FullName -RemotePath $remoteDest
        Write-Host ("  staged {0,-18} ({1,10} bytes)" -f $file.Name, $file.Length) -ForegroundColor DarkGray
    }

    # Verify tmpfs mountpoint and file hashes on router
    $verifyCmd = @"
set -eu
FSTYPE=`$(df -T '${RemoteFwStageDir}' | tail -n 1 | awk '{print `$2}')
if [ "`${FSTYPE}" != "tmpfs" ]; then
    echo "ERROR: ${RemoteFwStageDir} is on `${FSTYPE}, NOT tmpfs!" >&2
    exit 1
fi
ls -la '${RemoteFwStageDir}'
"@
    $vRes = Invoke-RouterSsh -Command $verifyCmd
    Write-Ok "All $($allLocalFiles.Count) artifacts staged in tmpfs ($RemoteFwStageDir)."
    Write-Host $vRes.Output.Trim() -ForegroundColor DarkGray
}

function Enable-RamOnlyWirelessConfig {
    Write-Step "Applying RAM wireless settings (2.4 GHz legacy rates=$Set2gLegacyRates, 5 GHz HE160=$Set5g160MHz)"
    $cmd = @"
set -eu
if mount | grep -q " on ${RemoteWirelessTarget} "; then
    umount '${RemoteWirelessTarget}'
fi
tmp=`$(mktemp '${RemoteWirelessRam}.XXXXXX')
trap 'rm -f "`$tmp"' EXIT
# Locate each radio before editing it. UCI options may precede the band.
awk -v legacy=$([int]$Set2gLegacyRates.IsPresent) -v wide=$([int]$Set5g160MHz.IsPresent) '
    `$1 == "config" {
        section = FNR
        radio = (`$2 == "wifi-device")
    }
    NR == FNR {
        if (radio && `$1 == "option" && `$2 == "band") {
            gsub(/[\047"]/, "", `$3)
            band[section] = `$3
        }
        next
    }
    legacy && band[section] == "2g" {
        if (`$1 == "option" && `$2 == "legacy_rates") {
            next
        }
        if (`$1 == "option" && `$2 == "band") {
            print
            print "    option legacy_rates 1"
            enabled = 1
            next
        }
    }
    wide && band[section] == "5g" && `$1 == "option" {
        if (`$2 == "htmode") {
            sub(/option[[:space:]]+htmode.*/, "option htmode HE160")
        } else if (`$2 == "channel") {
            sub(/option[[:space:]]+channel.*/, "option channel 36")
        } else if (`$2 == "disabled") {
            sub(/option[[:space:]]+disabled.*/, "option disabled 0")
        }
    }
    { print }
    END { if (legacy && !enabled) { exit 1 } }
' '${RemoteWirelessTarget}' '${RemoteWirelessTarget}' > "`$tmp"
mv "`$tmp" '${RemoteWirelessRam}'
mount --bind '${RemoteWirelessRam}' '${RemoteWirelessTarget}'
mount | grep " on ${RemoteWirelessTarget} "
"@
    $res = Invoke-RouterSsh -Command $cmd
    Write-Ok "RAM wireless bind-mount active $($res.Output.Trim())"
}

# ==============================================================================
# Stage A (Bind Firmware) & Stage B (Wi-Fi Up)
# ==============================================================================
function Invoke-StageABindFirmware {
    Write-Step "Stage A: Unbinding $RemoteWifiDevice, bind-mounting $RemoteFwStageDir, and rebinding"
    $cmd = @"
set -eu
wifi down 2>/dev/null || true
sleep 2
if [ -e '${RemoteDriverDir}/${RemoteWifiDevice}' ]; then
    echo '${RemoteWifiDevice}' > '${RemoteDriverDir}/unbind'
    sleep 2
fi
if ! mount | grep -q " on ${RemoteFwMountTarget} "; then
    mount --bind '${RemoteFwStageDir}' '${RemoteFwMountTarget}'
fi
echo '${RemoteWifiDevice}' > '${RemoteDriverDir}/bind'
sleep 6
echo "REMOTEPROC_STATE=`$(cat /sys/class/remoteproc/remoteproc0/state 2>/dev/null || echo UNKNOWN)"
ls -1 /sys/class/ieee80211/ 2>/dev/null || true
"@
    $res = Invoke-RouterSsh -Command $cmd
    Write-Ok "Stage A bind completed."
    Write-Host $res.Output.Trim() -ForegroundColor DarkGray
}

function Invoke-StageBWifiUp {
    Write-Step "Stage B: Bringing Wi-Fi interfaces up (`wifi up`)"
    $cmd = @'
set -eu
wifi up
sleep 6
iw dev 2>/dev/null || true
'@
    $res = Invoke-RouterSsh -Command $cmd
    Write-Ok "Stage B wifi up completed."
    Write-Host $res.Output.Trim() -ForegroundColor DarkGray
}

# ==============================================================================
# Strict Health Gate (Required BEFORE Disarming Watchdog)
# ==============================================================================
function Test-RouterHealthGate {
    Write-Step "Running strict health gate (links UP,LOWER_UP + remoteproc0=running + wdog=0, fatal=0)"

    $ifaceList = ($RequiredLinks -join " ")
    $cmd = @"
set -u
echo "=== LINKS ==="
for IFACE in ${ifaceList}; do
    LINE=`$(ip -o link show dev "`${IFACE}" 2>/dev/null || true)
    if [ -z "`${LINE}" ]; then
        echo "LINK:`${IFACE}=MISSING"
    elif echo "`${LINE}" | grep -q "LOWER_UP" && echo "`${LINE}" | grep -qE "<[^>]*\bUP\b[^>]*>"; then
        echo "LINK:`${IFACE}=UP_LOWER_UP"
    else
        echo "LINK:`${IFACE}=DEGRADED:`${LINE}"
    fi
done

echo "=== REMOTEPROC ==="
RPROC=`$(cat /sys/class/remoteproc/remoteproc0/state 2>/dev/null || echo "MISSING")
echo "REMOTEPROC=`${RPROC}"

echo "=== Q6V5_IRQS ==="
WDOG_SUM=`$(awk 'NR==1 { n=NF; next } /q6v5 wdog/ { for(i=2;i<=1+n && i<=NF;i++) if(`$i ~ /^[0-9]+`$/) total+=`$i } END { print total+0 }' /proc/interrupts)
FATAL_SUM=`$(awk 'NR==1 { n=NF; next } /q6v5 fatal/ { for(i=2;i<=1+n && i<=NF;i++) if(`$i ~ /^[0-9]+`$/) total+=`$i } END { print total+0 }' /proc/interrupts)
echo "Q6V5_WDOG=`${WDOG_SUM}"
echo "Q6V5_FATAL=`${FATAL_SUM}"

echo "=== DMESG_TAIL ==="
dmesg | grep -E "remoteproc|q6v5|wcss|ath11k|nss-wifi|fw_watchdog" | tail -n 25 || true
"@
    $res = Invoke-RouterSsh -Command $cmd
    $failures = New-Object System.Collections.Generic.List[string]
    $remoteprocState = "UNKNOWN"
    $wdogCount = -1
    $fatalCount = -1

    foreach ($line in $res.Lines) {
        if ($line -match '^LINK:([^=]+)=(.+)$') {
            $iface = $Matches[1]
            $status = $Matches[2]
            if ($status -eq "UP_LOWER_UP") {
                Write-Ok "Interface ${iface}: UP,LOWER_UP"
            }
            else {
                Write-FailMsg "Interface ${iface}: $status"
                $failures.Add("Interface ${iface} is not UP,LOWER_UP ($status)")
            }
        }
        elseif ($line -match '^REMOTEPROC=(.+)$') {
            $remoteprocState = $Matches[1].Trim()
        }
        elseif ($line -match '^Q6V5_WDOG=(\d+)$') {
            $wdogCount = [int]$Matches[1]
        }
        elseif ($line -match '^Q6V5_FATAL=(\d+)$') {
            $fatalCount = [int]$Matches[1]
        }
    }

    if ($remoteprocState -eq "running") {
        Write-Ok "remoteproc0 state: running"
    }
    else {
        Write-FailMsg "remoteproc0 state: $remoteprocState (expected: running)"
        $failures.Add("remoteproc0 state=$remoteprocState")
    }

    if (($wdogCount -eq 0) -and ($fatalCount -eq 0)) {
        Write-Ok "q6v5 interrupts clean: wdog=$wdogCount, fatal=$fatalCount"
    }
    else {
        Write-FailMsg "q6v5 interrupts UNHEALTHY: wdog=$wdogCount, fatal=$fatalCount"
        $failures.Add("q6v5 wdog=$wdogCount, fatal=$fatalCount")
    }

    return [PSCustomObject]@{
        Healthy         = ($failures.Count -eq 0)
        Failures        = @($failures)
        RemoteprocState = $remoteprocState
        WdogCount       = $wdogCount
        FatalCount      = $fatalCount
        RawOutput       = $res.Output
    }
}

# ==============================================================================
# Memory-Leak Soak Telemetry Sampling (T=0, T=mid, T=end)
# ==============================================================================
function Get-SoakTelemetrySample {
    param([Parameter(Mandatory = $true)][string]$Label)

    Write-Step "Capturing memory-leak soak sample [$Label]"
    $cmd = @'
set -u
echo "=== MEMINFO ==="
grep -E "^(MemTotal|MemFree|MemAvailable|Slab|SReclaimable|SUnreclaim):" /proc/meminfo || true

echo "=== SLABINFO ==="
if [ -r /proc/slabinfo ]; then
    awk 'NR<=2 || $1 ~ /^(skbuff_head_cache|kmalloc-[0-9]+)$/ { printf "%-24s active=%-8s num=%-8s objsize=%-6s\n", $1, $2, $3, $4 }' /proc/slabinfo | sort -k2 -t= -nr | head -n 16
else
    echo "SLABINFO_UNAVAILABLE"
fi

echo "=== ATH11K_HWMON ==="
for H in /sys/class/hwmon/hwmon*; do
    [ -d "$H" ] || continue
    NAME=$(cat "$H/name" 2>/dev/null || echo unknown)
    case "$NAME" in
        *ath11k*)
            TEMP=$(cat "$H/temp1_input" 2>/dev/null || echo N/A)
            echo "HWMON:${NAME}=${TEMP}"
            ;;
    esac
done

echo "=== WCSS_THERMALS ==="
for TZ in /sys/class/thermal/thermal_zone*; do
    [ -d "$TZ" ] || continue
    TYPE=$(cat "$TZ/type" 2>/dev/null || echo unknown)
    TEMP=$(cat "$TZ/temp" 2>/dev/null || echo N/A)
    case "$TYPE" in
        *wcss*|*nss*|*cpu*|*tsens*)
            echo "THERMAL:${TYPE}=${TEMP}"
            ;;
    esac
done

echo "=== PDEV_STATS ==="
for P in /sys/kernel/debug/ath11k/*/mac*/fw_stats/pdev_stats /sys/kernel/debug/ieee80211/phy*/ath11k/fw_stats/pdev_stats; do
    if [ -r "$P" ]; then
        echo "--- $P ---"
        cat "$P" 2>/dev/null | head -n 90 || true
    fi
done

echo "=== SOAK_LINKS ==="
for IFACE in eth0 lan2 lan3 10g-1 10g-2 br-lan; do
    LINE=$(ip -o link show dev "$IFACE" 2>/dev/null || true)
    if [ -z "$LINE" ]; then
        echo "SOAK_LINK:${IFACE}=MISSING"
    elif echo "$LINE" | grep -q "LOWER_UP" && echo "$LINE" | grep -qE "<[^>]*\bUP\b[^>]*>"; then
        echo "SOAK_LINK:${IFACE}=UP_LOWER_UP"
    else
        echo "SOAK_LINK:${IFACE}=DEGRADED"
    fi
done
'@
    $res = Invoke-RouterSsh -Command $cmd

    $memAvailKb = 0L
    $slabKb = 0L
    $sUnreclaimKb = 0L
    $skbuffActive = 0L
    $maxTempMilliC = 0L
    $heapFields = @{}
    $q6HeapFound = $false
    $q6HeapFreeBytes = 0L
    $q6HeapPeakBytes = 0L
    $q6HeapUsedBytes = 0L
    $q6HeapFreeBlocks = 0L
    $q6HeapOomCount = 0L
    $degradedLinks = New-Object System.Collections.Generic.List[string]

    foreach ($line in $res.Lines) {
        if ($line -match '^MemAvailable:\s+(\d+)\s+kB') {
            $memAvailKb = [int64]$Matches[1]
        }
        elseif ($line -match '^Slab:\s+(\d+)\s+kB') {
            $slabKb = [int64]$Matches[1]
        }
        elseif ($line -match '^SUnreclaim:\s+(\d+)\s+kB') {
            $sUnreclaimKb = [int64]$Matches[1]
        }
        elseif ($line -match '^skbuff_head_cache\s+active=(\d+)') {
            $skbuffActive = [int64]$Matches[1]
        }
        elseif ($line -match '^(HWMON|THERMAL):[^=]+=(\d+)$') {
            $val = [int64]$Matches[2]
            if ($val -gt $maxTempMilliC) {
                $maxTempMilliC = $val
            }
        }
        # A single Q6 heap is mirrored on both radios. Keep fields from one
        # pdev together, including when the other debugfs read is truncated.
        elseif ($line -match '^\s*(?:ath11k PDEV stats|--- .*/pdev_stats ---)\s*$') {
            $heapFields.Clear()
        }
        elseif ($line -match '^\s*(?:HTT MSDUs|MSDUs delivered to HTT)(?:\s*:\s*|\s+)(-?\d+)\s*$') {
            $heapFields.Free = ([int64]$Matches[1]) -band 0xffffffffL
        }
        elseif ($line -match '^\s*(?:HTT MPDUs|MPDUs delivered to HTT)(?:\s*:\s*|\s+)(-?\d+)\s*$') {
            $heapFields.Peak = ([int64]$Matches[1]) -band 0xffffffffL
        }
        elseif ($line -match '^\s*Oversize(?:d)? (?:AMSDUs?|AMSUs)(?:\s*:\s*|\s+)(-?\d+)\s*$') {
            $heapFields.Used = ([int64]$Matches[1]) -band 0xffffffffL
        }
        elseif ($line -match '^\s*PHY errors drops?(?:\s*:\s*|\s+)(-?\d+)\s*$') {
            $heapFields.BlocksAndOom = ([int64]$Matches[1]) -band 0xffffffffL
        }
        elseif ($line -match '^SOAK_LINK:([^=]+)=(.+)$') {
            $iface = $Matches[1]
            $status = $Matches[2].Trim()
            if (($RequiredLinks -contains $iface) -and ($status -ne "UP_LOWER_UP")) {
                $degradedLinks.Add("${iface}=${status}")
            }
        }

        if ($heapFields.Count -eq 4) {
            $q6HeapFreeBytes = $heapFields.Free
            $q6HeapPeakBytes = $heapFields.Peak
            $q6HeapUsedBytes = $heapFields.Used
            $q6HeapFreeBlocks = ($heapFields.BlocksAndOom -shr 16) -band 0xffffL
            $q6HeapOomCount = $heapFields.BlocksAndOom -band 0xffffL
            $q6HeapFound = $true
            $heapFields.Clear()
        }
    }

    $maxTempC = [Math]::Round($maxTempMilliC / 1000.0, 1)
    $q6Summary = if ($q6HeapFound) {
        "Q6Heap used=${q6HeapUsedBytes}B free=${q6HeapFreeBytes}B peak=${q6HeapPeakBytes}B oom=${q6HeapOomCount}"
    }
    else {
        "Q6Heap=N/A"
    }
    Write-Host ("  [{0}] MemAvail={1} kB | Slab={2} kB | SUnreclaim={3} kB | skbuff={4} objs | {5} | MaxTemp={6} C | DegradedLinks={7}" -f `
        $Label, $memAvailKb, $slabKb, $sUnreclaimKb, $skbuffActive, $q6Summary, $maxTempC, $degradedLinks.Count) -ForegroundColor White

    return [PSCustomObject]@{
        Label             = $Label
        Timestamp         = (Get-Date)
        MemAvailKb        = $memAvailKb
        SlabKb            = $slabKb
        SUnreclaimKb      = $sUnreclaimKb
        SkbuffActive      = $skbuffActive
        MaxTempC          = $maxTempC
        Q6HeapFound       = $q6HeapFound
        Q6HeapFreeBytes   = $q6HeapFreeBytes
        Q6HeapPeakBytes   = $q6HeapPeakBytes
        Q6HeapUsedBytes   = $q6HeapUsedBytes
        Q6HeapFreeBlocks  = $q6HeapFreeBlocks
        Q6HeapOomCount    = $q6HeapOomCount
        DegradedLinks     = @($degradedLinks)
        RawOutput         = $res.Output
    }
}

function Wait-WithWatchdogPet {
    param(
        [Parameter(Mandatory = $true)][int]$TotalSeconds,
        [Parameter(Mandatory = $true)][int]$PetIntervalSec,
        [Parameter(Mandatory = $true)][string]$PhaseLabel
    )
    $remaining = $TotalSeconds
    while ($remaining -gt 0) {
        $slice = [Math]::Min($remaining, $PetIntervalSec)
        Start-Sleep -Seconds $slice
        $remaining -= $slice
        Invoke-PetWatchdog -StageLabel "$PhaseLabel (${remaining}s left)"
    }
}

function Invoke-MemoryLeakSoak {
    param([Parameter(Mandatory = $true)][int]$DurationSec)

    $petInterval = [Math]::Max(10, [Math]::Min(20, [int][Math]::Floor($WatchdogTimeoutSec / 3)))
    $firstHalf = [int][Math]::Floor($DurationSec / 2)
    $secondHalf = $DurationSec - $firstHalf

    Write-Step "Starting ${DurationSec}s memory-leak soak (sampling T=0, T=mid=${firstHalf}s, T=end=${DurationSec}s; pet every ${petInterval}s)"

    $sample0 = Get-SoakTelemetrySample -Label "T=0"
    Invoke-PetWatchdog -StageLabel "soak-T0"

    if ($firstHalf -gt 0) {
        Wait-WithWatchdogPet -TotalSeconds $firstHalf -PetIntervalSec $petInterval -PhaseLabel "soak-first-half"
    }
    $sampleMid = Get-SoakTelemetrySample -Label "T=mid"
    Invoke-PetWatchdog -StageLabel "soak-Tmid"

    if ($secondHalf -gt 0) {
        Wait-WithWatchdogPet -TotalSeconds $secondHalf -PetIntervalSec $petInterval -PhaseLabel "soak-second-half"
    }
    $sampleEnd = Get-SoakTelemetrySample -Label "T=end"
    Invoke-PetWatchdog -StageLabel "soak-Tend"

    $memDelta = $sampleEnd.MemAvailKb - $sample0.MemAvailKb
    $slabDelta = $sampleEnd.SlabKb - $sample0.SlabKb
    $sunrecDelta = $sampleEnd.SUnreclaimKb - $sample0.SUnreclaimKb
    $skbDelta = $sampleEnd.SkbuffActive - $sample0.SkbuffActive
    $q6UsedDelta = $sampleEnd.Q6HeapUsedBytes - $sample0.Q6HeapUsedBytes
    $q6FreeDelta = $sampleEnd.Q6HeapFreeBytes - $sample0.Q6HeapFreeBytes
    $peakTempC = [Math]::Max($sample0.MaxTempC, [Math]::Max($sampleMid.MaxTempC, $sampleEnd.MaxTempC))

    Write-Step "Memory-Leak Soak Summary (T=0 -> T=mid -> T=end)"
    Write-Host ("  MemAvailable delta : {0:+#;-#;0} kB  (T0={1}, Tmid={2}, Tend={3})" -f $memDelta, $sample0.MemAvailKb, $sampleMid.MemAvailKb, $sampleEnd.MemAvailKb)
    Write-Host ("  Slab delta         : {0:+#;-#;0} kB  (T0={1}, Tmid={2}, Tend={3})" -f $slabDelta, $sample0.SlabKb, $sampleMid.SlabKb, $sampleEnd.SlabKb)
    Write-Host ("  SUnreclaim delta   : {0:+#;-#;0} kB  (T0={1}, Tmid={2}, Tend={3})" -f $sunrecDelta, $sample0.SUnreclaimKb, $sampleMid.SUnreclaimKb, $sampleEnd.SUnreclaimKb)
    Write-Host ("  skbuff_head delta  : {0:+#;-#;0} objs (T0={1}, Tmid={2}, Tend={3})" -f $skbDelta, $sample0.SkbuffActive, $sampleMid.SkbuffActive, $sampleEnd.SkbuffActive)
    $q6SamplesComplete = $sample0.Q6HeapFound -and $sampleMid.Q6HeapFound -and $sampleEnd.Q6HeapFound
    if ($q6SamplesComplete) {
        Write-Host ("  Q6 heap used delta : {0:+#;-#;0} B   (T0={1}, Tmid={2}, Tend={3}, oom={4})" -f $q6UsedDelta, $sample0.Q6HeapUsedBytes, $sampleMid.Q6HeapUsedBytes, $sampleEnd.Q6HeapUsedBytes, $sampleEnd.Q6HeapOomCount)
        Write-Host ("  Q6 heap free delta : {0:+#;-#;0} B   (T0={1}, Tmid={2}, Tend={3})" -f $q6FreeDelta, $sample0.Q6HeapFreeBytes, $sampleMid.Q6HeapFreeBytes, $sampleEnd.Q6HeapFreeBytes)
    }
    Write-Host ("  Peak Thermal       : {0} C (T0={1} C, Tmid={2} C, Tend={3} C; limit < {4} C)" -f $peakTempC, $sample0.MaxTempC, $sampleMid.MaxTempC, $sampleEnd.MaxTempC, $MaxSafeTempC)

    $soakFailures = New-Object System.Collections.Generic.List[string]

    if ($q6SamplesComplete) {
        if (($q6UsedDelta -ne 0) -or ($q6FreeDelta -ne 0) -or ($sampleEnd.Q6HeapOomCount -ne 0)) {
            $soakFailures.Add("Q6 heap drift detected (used_delta=${q6UsedDelta} B, free_delta=${q6FreeDelta} B, oom=$($sampleEnd.Q6HeapOomCount))")
        }
        else {
            Write-Ok "Q6 heap zero-leak gate PASSED (delta == 0 B, oom == 0)."
        }
    }
    elseif ($sample0.Q6HeapFound -or $sampleMid.Q6HeapFound -or $sampleEnd.Q6HeapFound) {
        $soakFailures.Add("Incomplete Q6 heap telemetry during soak")
    }

    $monotonicSunrecLeak = ($sampleMid.SUnreclaimKb -gt $sample0.SUnreclaimKb) -and ($sampleEnd.SUnreclaimKb -gt $sampleMid.SUnreclaimKb) -and ($sunrecDelta -gt 4096)
    $monotonicSkbLeak = ($sampleMid.SkbuffActive -gt $sample0.SkbuffActive) -and ($sampleEnd.SkbuffActive -gt $sampleMid.SkbuffActive) -and ($skbDelta -gt 512)
    if ($monotonicSunrecLeak -or $monotonicSkbLeak) {
        $soakFailures.Add("Monotonic Linux kernel slab/skbuff leak detected (SUnreclaim delta=${sunrecDelta} kB, skbuff_head_cache delta=${skbDelta} objs)")
    }
    else {
        Write-Ok "Linux Slab / skbuff_head_cache drift gate PASSED."
    }

    if ($peakTempC -ge $MaxSafeTempC) {
        $soakFailures.Add("Thermal safety ceiling exceeded (peak=${peakTempC} C >= limit=${MaxSafeTempC} C)")
    }
    else {
        Write-Ok "Thermal safety gate PASSED (peak=${peakTempC} C < ${MaxSafeTempC} C)."
    }

    foreach ($s in @($sample0, $sampleMid, $sampleEnd)) {
        if ($s.DegradedLinks.Count -gt 0) {
            $soakFailures.Add("Wired link drop at $($s.Label): $($s.DegradedLinks -join ', ')")
        }
    }
    if (($sample0.DegradedLinks.Count -eq 0) -and ($sampleMid.DegradedLinks.Count -eq 0) -and ($sampleEnd.DegradedLinks.Count -eq 0)) {
        Write-Ok "All $($RequiredLinks.Count) required wired links stayed UP,LOWER_UP throughout soak."
    }

    if ($soakFailures.Count -gt 0) {
        foreach ($f in $soakFailures) {
            Write-FailMsg "SOAK GATE FAILURE: $f"
        }
    }

    return [PSCustomObject]@{
        Passed   = ($soakFailures.Count -eq 0)
        Failures = @($soakFailures)
    }
}

# ==============================================================================
# Rollback to Untouched Stock Flash Firmware
# ==============================================================================
function Invoke-RollbackToStock {
    Write-Step "Rolling back cleanly to untouched stock Flash firmware"

    Test-OpenWrtHardwareWatchdog
    Start-DeadMansWatchdog -TimeoutSec $WatchdogTimeoutSec
    Invoke-PetWatchdog -StageLabel "pre-rollback"

    $rbCmd = @"
set -eu
wifi down 2>/dev/null || true
sleep 2
if [ -e '${RemoteDriverDir}/${RemoteWifiDevice}' ]; then
    echo '${RemoteWifiDevice}' > '${RemoteDriverDir}/unbind'
    sleep 2
fi
if mount | grep -q " on ${RemoteFwMountTarget} "; then
    umount '${RemoteFwMountTarget}'
fi
if mount | grep -q " on ${RemoteWirelessTarget} "; then
    umount '${RemoteWirelessTarget}'
fi
echo '${RemoteWifiDevice}' > '${RemoteDriverDir}/bind'
sleep 6
wifi up
sleep 6
rm -rf '${RemoteFwStageDir}' '${RemoteWirelessRam}'
"@
    [void](Invoke-RouterSsh -Command $rbCmd)
    Invoke-PetWatchdog -StageLabel "post-rollback-wifi-up"

    $health = Test-RouterHealthGate
    if ($health.Healthy) {
        Stop-DeadMansWatchdog
        Write-Ok "Rollback to stock Flash completed and verified healthy."
    }
    else {
        Write-FailMsg "Rollback health gate FAILED: $($health.Failures -join '; ')"
        Write-WarnMsg "Dead-man's switch remains ARMED and will auto-reboot the router into clean stock Flash within ${WatchdogTimeoutSec}s."
        exit 1
    }
}

# ==============================================================================
# Main Execution Flow
# ==============================================================================
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host " ath11k Rust Firmware — Watchdog-Protected RAM-Only Router Deploy Harness" -ForegroundColor Cyan
Write-Host " Target: $RouterHost | Watchdog: ${WatchdogTimeoutSec}s | Soak: ${SoakSeconds}s" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# Pre-flight connectivity & Flash integrity baseline
Write-Step "Pre-flight connectivity & Flash integrity baseline"
$flashBefore = Get-FlashIntegritySnapshot
Write-Ok "Pre-flight Flash baseline captured (ROM q6_fw.mdt=$($flashBefore.RomQ6Mdt), overlay wireless=$($flashBefore.OvlWireless))."

if ($Rollback) {
    Invoke-RollbackToStock
    $flashAfterRb = Get-FlashIntegritySnapshot
    Assert-FlashUntouched -Before $flashBefore -After $flashAfterRb
    exit 0
}

if (-not $BindOnly) {
    Stage-FirmwareToTmpfs
}

if ($StageOnly) {
    if ($Set2gLegacyRates -or $Set5g160MHz) {
        Enable-RamOnlyWirelessConfig
    }
    $flashAfterStage = Get-FlashIntegritySnapshot
    Assert-FlashUntouched -Before $flashBefore -After $flashAfterStage
    Write-Ok "-StageOnly completed cleanly (no unbind/bind performed, zero Flash writes)."
    exit 0
}

# Dual watchdog MUST be armed BEFORE touching wireless bind-mount or unbind/bind!
Test-OpenWrtHardwareWatchdog
Start-DeadMansWatchdog -TimeoutSec $WatchdogTimeoutSec
Invoke-PetWatchdog -StageLabel "pre-stage-A"

if ($Set2gLegacyRates -or $Set5g160MHz) {
    Enable-RamOnlyWirelessConfig
    Invoke-PetWatchdog -StageLabel "post-wireless-ram-mount"
}

# Stage A: Unbind + Bind-Mount + Bind
Invoke-StageABindFirmware
Invoke-PetWatchdog -StageLabel "post-stage-A-bind"

# Stage B: Wi-Fi Up
Invoke-StageBWifiUp
Invoke-PetWatchdog -StageLabel "post-stage-B-wifi-up"

# Initial Health Gate + Telemetry Capture
$health = Test-RouterHealthGate
Invoke-PetWatchdog -StageLabel "post-initial-health-gate"

if (-not $health.Healthy) {
    Write-FailMsg "HEALTH GATE FAILED — REFUSING TO DISARM DEAD-MAN'S SWITCH!"
    foreach ($failItem in $health.Failures) {
        Write-FailMsg "  - $failItem"
    }
    Write-WarnMsg "Router will automatically reboot back to untouched stock Flash within ${WatchdogTimeoutSec}s."
    exit 1
}

# Optional Memory-Leak Soak Check (watchdog stays armed & petted throughout soak!)
if ($SoakSeconds -gt 0) {
    $soakResult = Invoke-MemoryLeakSoak -DurationSec $SoakSeconds
    if (-not $soakResult.Passed) {
        Write-FailMsg "MEMORY-LEAK / THERMAL SOAK GATE FAILED — REFUSING TO DISARM DEAD-MAN'S SWITCH!"
        foreach ($failItem in $soakResult.Failures) {
            Write-FailMsg "  - $failItem"
        }
        Write-WarnMsg "Router will automatically reboot back to untouched stock Flash within ${WatchdogTimeoutSec}s."
        exit 1
    }
    $finalHealth = Test-RouterHealthGate
    if (-not $finalHealth.Healthy) {
        Write-FailMsg "POST-SOAK HEALTH GATE FAILED — REFUSING TO DISARM DEAD-MAN'S SWITCH!"
        foreach ($failItem in $finalHealth.Failures) {
            Write-FailMsg "  - $failItem"
        }
        Write-WarnMsg "Router will automatically reboot back to untouched stock Flash within ${WatchdogTimeoutSec}s."
        exit 1
    }
}

# Final Flash Integrity Verification (ZERO Flash writes)
$flashAfter = Get-FlashIntegritySnapshot
Assert-FlashUntouched -Before $flashBefore -After $flashAfter

# Disarm ONLY after ALL health & Flash-integrity gates have passed
Stop-DeadMansWatchdog
Write-Ok "Deployment verified healthy, Flash untouched, and dead-man's switch disarmed."
