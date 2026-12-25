<#
.SYNOPSIS
    End-to-end build, pack, verify, and boot-simulate pipeline for bare-metal Rust
    ath11k firmware (IPQ8074 hw2.0 and IPQ6018 hw1.0).

.DESCRIPTION
    1. Compiles bare-metal ARM Cortex-M3 firmware (firmware/m3-fw) for ipq8074 and ipq6018.
    2. Compiles bare-metal Hexagon QDSP6v55 firmware (firmware/q6-fw) for ipq8074 and ipq6018.
    3. Builds ath11k-cli (ath11k-fw) in release mode.
    4. Packs split Qualcomm ELF/MBN images (m3_fw, q6_fw) and board-2.bin into:
         - dist/IPQ8074/hw2.0/  (MBN v3 unsigned, SHA-256)
         - dist/IPQ6018/hw1.0/  (MBN v6 unsigned/dev or signed via optional args, SHA-384)
    5. Runs `ath11k-fw verify` and `ath11k-fw boot-sim` against both dist/ directories.
#>
[CmdletBinding()]
param(
    [string]$Ipq6018Q6Sig = "",
    [string]$Ipq6018Q6Cert = "",
    [string]$Ipq6018Q6Metadata = "",
    [string]$Ipq6018M3Sig = "",
    [string]$Ipq6018M3Cert = "",
    [string]$Ipq6018M3Metadata = "",
    [switch]$StageCTx1Chain
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $CargoBin) -and ($env:PATH -notlike "*$CargoBin*")) {
    $env:PATH = "$CargoBin;$env:PATH"
}
# Always build with the GNU Rust toolchain on Windows (never MSVC).
if (-not $env:RUSTUP_TOOLCHAIN) {
    $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Args,
        [string]$WorkingDirectory = $RepoRoot
    )
    Push-Location $WorkingDirectory
    try {
        Write-Host ">>> $Exe $($Args -join ' ')" -ForegroundColor Cyan
        & $Exe @Args
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed with exit code ${LASTEXITCODE}: $Exe $($Args -join ' ')"
        }
    }
    finally {
        Pop-Location
    }
}

$M3Dir = Join-Path $RepoRoot "firmware\m3-fw"
$M3OutDir = Join-Path $M3Dir "out"
$Q6Dir = Join-Path $RepoRoot "firmware\q6-fw"
$Q6OutDir = Join-Path $Q6Dir "out"
$HexTargetJson = Join-Path $RepoRoot "firmware\targets\hexagonv55-unknown-none-elf.json"

$Dist8074 = Join-Path $RepoRoot "dist\IPQ8074\hw2.0"
$Dist6018 = Join-Path $RepoRoot "dist\IPQ6018\hw1.0"

New-Item -ItemType Directory -Force -Path $M3OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $Q6OutDir | Out-Null

# ==============================================================================
# 1. Compile Bare-Metal ARM Cortex-M3 Firmware (thumbv7m-none-eabi)
# ==============================================================================
Write-Host "`n=== [1/5] Building bare-metal ARM Cortex-M3 firmware (IPQ8074 & IPQ6018) ===" -ForegroundColor Green

Invoke-Checked -Exe "cargo" -WorkingDirectory $M3Dir -Args @(
    "build", "--release", "--target", "thumbv7m-none-eabi",
    "--no-default-features", "--features", "ipq8074"
)
$M3Elf8074 = Join-Path $M3OutDir "m3_fw_ipq8074.elf"
Copy-Item -Force (Join-Path $M3Dir "target\thumbv7m-none-eabi\release\ath11k-m3-fw") $M3Elf8074

Invoke-Checked -Exe "cargo" -WorkingDirectory $M3Dir -Args @(
    "build", "--release", "--target", "thumbv7m-none-eabi",
    "--no-default-features", "--features", "ipq6018"
)
$M3Elf6018 = Join-Path $M3OutDir "m3_fw_ipq6018.elf"
Copy-Item -Force (Join-Path $M3Dir "target\thumbv7m-none-eabi\release\ath11k-m3-fw") $M3Elf6018

# ==============================================================================
# 2. Compile Bare-Metal Hexagon QDSP6v55 Firmware (hexagonv55-unknown-none-elf)
# ==============================================================================
Write-Host "`n=== [2/5] Building bare-metal Hexagon QDSP6v55 firmware (IPQ8074 & IPQ6018) ===" -ForegroundColor Green

$PrevBootstrap = $env:RUSTC_BOOTSTRAP
$env:RUSTC_BOOTSTRAP = "1"
try {
    Invoke-Checked -Exe "cargo" -WorkingDirectory $Q6Dir -Args @(
        "build", "--release",
        "--target", $HexTargetJson,
        "-Z", "json-target-spec",
        "-Z", "build-std=core,alloc",
        "--no-default-features", "--features", "ipq8074"
    )
    $Q6Elf8074 = Join-Path $Q6OutDir "q6_fw_ipq8074.elf"
    Copy-Item -Force (Join-Path $Q6Dir "target\hexagonv55-unknown-none-elf\release\ath11k-q6-fw") $Q6Elf8074

    Invoke-Checked -Exe "cargo" -WorkingDirectory $Q6Dir -Args @(
        "build", "--release",
        "--target", $HexTargetJson,
        "-Z", "json-target-spec",
        "-Z", "build-std=core,alloc",
        "--no-default-features", "--features", "ipq6018"
    )
    $Q6Elf6018 = Join-Path $Q6OutDir "q6_fw_ipq6018.elf"
    Copy-Item -Force (Join-Path $Q6Dir "target\hexagonv55-unknown-none-elf\release\ath11k-q6-fw") $Q6Elf6018
}
finally {
    if ($null -eq $PrevBootstrap) {
        Remove-Item Env:RUSTC_BOOTSTRAP -ErrorAction SilentlyContinue
    }
    else {
        $env:RUSTC_BOOTSTRAP = $PrevBootstrap
    }
}

# ==============================================================================
# 3. Build ath11k-cli (`ath11k-fw`) in Release Mode
# ==============================================================================
Write-Host "`n=== [3/5] Building ath11k-cli (release) ===" -ForegroundColor Green

Invoke-Checked -Exe "cargo" -Args @("build", "--release", "-p", "ath11k-cli")
$CliBin = Join-Path $RepoRoot "target\release\ath11k-fw.exe"
if (-not (Test-Path $CliBin)) {
    $CliBin = Join-Path $RepoRoot "target\release\ath11k-fw"
}
if (-not (Test-Path $CliBin)) {
    throw "Unable to locate built ath11k-fw binary under target/release/"
}

# ==============================================================================
# 4. Pack Split ELF/MBN Firmware + board-2.bin into dist/
# ==============================================================================
Write-Host "`n=== [4/5] Packing loadable firmware into dist/IPQ8074/hw2.0 and dist/IPQ6018/hw1.0 ===" -ForegroundColor Green

if (Test-Path $Dist8074) {
    Remove-Item -Recurse -Force $Dist8074
}
if (Test-Path $Dist6018) {
    Remove-Item -Recurse -Force $Dist6018
}
New-Item -ItemType Directory -Force -Path $Dist8074 | Out-Null
New-Item -ItemType Directory -Force -Path $Dist6018 | Out-Null

# IPQ8074 hw2.0 (MBN v3 unsigned, SHA-256)
Invoke-Checked -Exe $CliBin -Args @(
    "pack-mdt", "--mode", "m3-flat",
    "--input", $M3Elf8074,
    "--out", $Dist8074,
    "--stem", "m3_fw",
    "--target", "ipq8074"
)
Invoke-Checked -Exe $CliBin -Args @(
    "pack-mdt", "--mode", "elf",
    "--input", $Q6Elf8074,
    "--out", $Dist8074,
    "--stem", "q6_fw",
    "--target", "ipq8074"
)
Invoke-Checked -Exe $CliBin -Args @(
    "pack-board",
    "--in", (Join-Path $RepoRoot "unpacked\IPQ8074\hw2.0\board"),
    "--out", (Join-Path $Dist8074 "board-2.bin")
)

# IPQ6018 hw1.0 (MBN v6, SHA-384; unsigned/dev by default, optional OEM sig/cert/metadata)
$M3Args6018 = @(
    "pack-mdt", "--mode", "m3-flat",
    "--input", $M3Elf6018,
    "--out", $Dist6018,
    "--stem", "m3_fw",
    "--target", "ipq6018",
    "--mbn", "v6"
)
if ($Ipq6018M3Sig -ne "") { $M3Args6018 += @("--sig", $Ipq6018M3Sig) }
if ($Ipq6018M3Cert -ne "") { $M3Args6018 += @("--cert", $Ipq6018M3Cert) }
if ($Ipq6018M3Metadata -ne "") { $M3Args6018 += @("--metadata", $Ipq6018M3Metadata) }
Invoke-Checked -Exe $CliBin -Args $M3Args6018

$Q6Args6018 = @(
    "pack-mdt", "--mode", "elf",
    "--input", $Q6Elf6018,
    "--out", $Dist6018,
    "--stem", "q6_fw",
    "--target", "ipq6018",
    "--mbn", "v6"
)
if ($Ipq6018Q6Sig -ne "") { $Q6Args6018 += @("--sig", $Ipq6018Q6Sig) }
if ($Ipq6018Q6Cert -ne "") { $Q6Args6018 += @("--cert", $Ipq6018Q6Cert) }
if ($Ipq6018Q6Metadata -ne "") { $Q6Args6018 += @("--metadata", $Ipq6018Q6Metadata) }
Invoke-Checked -Exe $CliBin -Args $Q6Args6018

Invoke-Checked -Exe $CliBin -Args @(
    "pack-board",
    "--in", (Join-Path $RepoRoot "unpacked\IPQ6018\hw1.0\board"),
    "--out", (Join-Path $Dist6018 "board-2.bin")
)

# ==============================================================================
# 5. Verify & Boot-Simulate Packed dist/ Firmware Packages
# ==============================================================================
Write-Host "`n=== [5/5] Verifying and boot-simulating packed dist/ firmware ===" -ForegroundColor Green

Invoke-Checked -Exe $CliBin -Args @("verify", $Dist8074)
Invoke-Checked -Exe $CliBin -Args @("verify", $Dist6018)

Invoke-Checked -Exe $CliBin -Args @("boot-sim", "--target", "ipq8074", "--fw-dir", $Dist8074)
Invoke-Checked -Exe $CliBin -Args @("boot-sim", "--target", "ipq6018", "--fw-dir", $Dist6018)

Write-Host "`n=== Generated dist/ Firmware Artifacts ===" -ForegroundColor Green
foreach ($Dir in @($Dist8074, $Dist6018)) {
    Write-Host "`nDirectory: $Dir" -ForegroundColor Yellow
    Get-ChildItem -File $Dir | Sort-Object Name | ForEach-Object {
        Write-Host ("  {0,-20} {1,10} bytes" -f $_.Name, $_.Length)
    }
}

Write-Host "`n[OK] All firmware targets built, packed, verified, and boot-simulated successfully." -ForegroundColor Green

# ==============================================================================
# Optional Stage C (`0.5tx1`) Opt-In 1-Chain <=10 dBm TX Package (OFF by default!)
# Preserves default `dist/IPQ8074/hw2.0` (v0.2 Zero-PA) completely untouched.
# ==============================================================================
if ($StageCTx1Chain) {
    Write-Host "`n=== [Stage C 0.5tx1] Building opt-in 1-chain <=10 dBm TX package (dist/IPQ8074/hw2.0-hk09-0.5tx1) ===" -ForegroundColor Yellow

    Invoke-Checked -Exe "cargo" -WorkingDirectory $M3Dir -Args @(
        "build", "--release", "--target", "thumbv7m-none-eabi",
        "--no-default-features", "--features", "ipq8074,cck_rx,ota_tx_1chain"
    )
    $M3ElfTx = Join-Path $M3OutDir "m3_fw_ipq8074_0.5tx1.elf"
    Copy-Item -Force (Join-Path $M3Dir "target\thumbv7m-none-eabi\release\ath11k-m3-fw") $M3ElfTx

    $PrevBootstrapTx = $env:RUSTC_BOOTSTRAP
    $env:RUSTC_BOOTSTRAP = "1"
    try {
        Invoke-Checked -Exe "cargo" -WorkingDirectory $Q6Dir -Args @(
            "build", "--release",
            "--target", $HexTargetJson,
            "-Z", "json-target-spec",
            "-Z", "build-std=core,alloc",
            "--no-default-features", "--features", "ipq8074,hk09_5g_phya1,experimental_ota_tx_1chain"
        )
        $Q6ElfTx = Join-Path $Q6OutDir "q6_fw_ipq8074_0.5tx1.elf"
        Copy-Item -Force (Join-Path $Q6Dir "target\hexagonv55-unknown-none-elf\release\ath11k-q6-fw") $Q6ElfTx
    }
    finally {
        if ($null -eq $PrevBootstrapTx) {
            Remove-Item Env:RUSTC_BOOTSTRAP -ErrorAction SilentlyContinue
        }
        else {
            $env:RUSTC_BOOTSTRAP = $PrevBootstrapTx
        }
    }

    $DistTx = Join-Path $RepoRoot "dist\IPQ8074\hw2.0-hk09-0.5tx1"
    if (Test-Path $DistTx) {
        Remove-Item -Recurse -Force $DistTx
    }
    New-Item -ItemType Directory -Force -Path $DistTx | Out-Null

    Invoke-Checked -Exe $CliBin -Args @(
        "pack-mdt", "--mode", "m3-flat",
        "--input", $M3ElfTx,
        "--out", $DistTx,
        "--stem", "m3_fw",
        "--target", "ipq8074"
    )
    Invoke-Checked -Exe $CliBin -Args @(
        "pack-mdt", "--mode", "elf",
        "--input", $Q6ElfTx,
        "--out", $DistTx,
        "--stem", "q6_fw",
        "--target", "ipq8074"
    )
    Invoke-Checked -Exe $CliBin -Args @(
        "pack-board",
        "--in", (Join-Path $RepoRoot "unpacked\IPQ8074\hw2.0\board"),
        "--out", (Join-Path $DistTx "board-2.bin")
    )

    Invoke-Checked -Exe $CliBin -Args @("verify", $DistTx)
    Invoke-Checked -Exe $CliBin -Args @("boot-sim", "--target", "ipq8074", "--fw-dir", $DistTx)
    Write-Host "`n[OK] Stage C 0.5tx1 opt-in package built & verified at $DistTx" -ForegroundColor Green
}
