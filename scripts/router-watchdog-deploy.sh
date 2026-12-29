#!/usr/bin/env bash
# Safe RAM-only OpenWrt router deployment & memory-leak soak harness with dual
# hardware + dead-man's switch watchdog protection (macOS/POSIX equivalent of
# scripts/router-watchdog-deploy.ps1). ZERO Flash writes guaranteed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ROUTER_HOST="root@192.168.31.1"
LOCAL_DIST_DIR="${REPO_ROOT}/dist/IPQ8074/hw2.0"
WATCHDOG_TIMEOUT_SEC=90
SET_5G_160MHZ=0
SET_2G_LEGACY_RATES=0
DISABLE_5G=0
HTMODE_2G=""
HTMODE_5G=""
SSID_2G=""
STAGE_ONLY=0
BIND_ONLY=0
ROLLBACK=0
SOAK_SECONDS=0
MAX_SAFE_TEMP_C=65
SSH_CONNECT_TIMEOUT_SEC=8
REQUIRED_LINKS="eth0 lan2 lan3 10g-1 10g-2 br-lan"

REMOTE_FW_STAGE_DIR="/tmp/ath11k-rust-fw"
REMOTE_FW_MOUNT_TARGET="/lib/firmware/IPQ8074"
REMOTE_WIRELESS_RAM="/tmp/wireless.ram"
REMOTE_WIRELESS_TARGET="/etc/config/wireless"
REMOTE_WIFI_DEVICE="c000000.wifi"
REMOTE_DRIVER_DIR="/sys/bus/platform/drivers/ath11k"
REMOTE_WD_SCRIPT="/tmp/fw_watchdog.sh"
REMOTE_WD_PET_FILE="/tmp/fw_wd_pet"
REMOTE_WD_STOP_FILE="/tmp/fw_wd_stop"
REMOTE_WD_PID_FILE="/tmp/fw_wd.pid"
REMOTE_WD_LOG_FILE="/tmp/fw_wd.log"

usage() {
    cat <<'EOF'
Usage: scripts/router-watchdog-deploy.sh [options]
  --host <user@ip>            Router SSH target (default: root@192.168.31.1)
  --dist-dir <dir>            Local firmware dist dir (default: dist/IPQ8074/hw2.0)
  --watchdog-timeout <sec>    Dead-man's switch timeout 30..600s (default: 90)
  --set-2g-legacy-rates       RAM-only bind-mount /etc/config/wireless with 2.4G legacy_rates=1
  --set-5g-160mhz             RAM-only bind-mount /etc/config/wireless with 5G HE160 ch 36
  --disable-5g                RAM-only bind-mount /etc/config/wireless disabling 5G radio
  --htmode-2g <mode>          RAM-only override htmode on 2.4G radio (e.g. NOHT, HT20, HE20)
  --htmode-5g <mode>          RAM-only override htmode on 5G radio (e.g. NOHT, HT20, VHT80, HE80)
  --ssid-2g <name>            RAM-only override SSID on 2.4G wifi-iface (avoids band-steering)
  --stage-only                Stage to /tmp only (no unbind/bind)
  --bind-only                 Bind already-staged /tmp firmware
  --rollback                  Cleanly unbind/umount/rebind back to untouched stock Flash
  --soak-seconds <sec>        Optional memory-leak & thermal soak duration (default: 0)
  --max-safe-temp-c <int>     Thermal ceiling in C (default: 65)
  -h, --help                  Show help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --host) ROUTER_HOST="$2"; shift 2 ;;
        --dist-dir) LOCAL_DIST_DIR="$2"; shift 2 ;;
        --watchdog-timeout) WATCHDOG_TIMEOUT_SEC="$2"; shift 2 ;;
        --set-2g-legacy-rates) SET_2G_LEGACY_RATES=1; shift ;;
        --set-5g-160mhz) SET_5G_160MHZ=1; shift ;;
        --disable-5g) DISABLE_5G=1; shift ;;
        --htmode-2g) HTMODE_2G="$2"; shift 2 ;;
        --htmode-5g) HTMODE_5G="$2"; shift 2 ;;
        --ssid-2g) SSID_2G="$2"; shift 2 ;;
        --stage-only) STAGE_ONLY=1; shift ;;
        --bind-only) BIND_ONLY=1; shift ;;
        --rollback) ROLLBACK=1; shift ;;
        --soak-seconds) SOAK_SECONDS="$2"; shift 2 ;;
        --max-safe-temp-c) MAX_SAFE_TEMP_C="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

mode_count=$((STAGE_ONLY + BIND_ONLY + ROLLBACK))
if [ "${mode_count}" -gt 1 ]; then
    echo "Specify at most one of --stage-only, --bind-only, --rollback." >&2
    exit 1
fi

ts() { date "+%H:%M:%S"; }
log_step() { echo "[$(ts)] === $* ==="; }
log_ok()   { echo "[$(ts)] [OK] $*"; }
log_warn() { echo "[$(ts)] [WARN] $*" >&2; }
log_fail() { echo "[$(ts)] [FAIL] $*" >&2; }

SSH_OPTS=(
    -o BatchMode=yes
    -o "ConnectTimeout=${SSH_CONNECT_TIMEOUT_SEC}"
    -o ServerAliveInterval=5
    -o ServerAliveCountMax=2
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
)

router_ssh() {
    ssh "${SSH_OPTS[@]}" "${ROUTER_HOST}" "$1"
}

upload_to_router_tmp() {
    local local_path="$1"
    local remote_path="$2"
    if [ ! -f "${local_path}" ]; then
        log_fail "Local file not found: ${local_path}"
        exit 1
    fi
    ssh "${SSH_OPTS[@]}" "${ROUTER_HOST}" "cat > '${remote_path}'" < "${local_path}"
}

get_flash_snapshot() {
    router_ssh '
set -eu
if [ -f /rom/lib/firmware/IPQ8074/q6_fw.mdt ]; then
    ROM_HASH=$(sha256sum /rom/lib/firmware/IPQ8074/q6_fw.mdt | awk "{print \$1}")
else
    ROM_HASH="MISSING"
fi
if [ -f /overlay/upper/etc/config/wireless ]; then
    OVL_W_HASH=$(sha256sum /overlay/upper/etc/config/wireless | awk "{print \$1}")
else
    OVL_W_HASH="ABSENT"
fi
if [ -e /overlay/upper/lib/firmware/IPQ8074/q6_fw.mdt ]; then
    OVL_FW_HASH=$(sha256sum /overlay/upper/lib/firmware/IPQ8074/q6_fw.mdt | awk "{print \$1}")
else
    OVL_FW_HASH="ABSENT"
fi
echo "ROM_Q6_MDT=${ROM_HASH} OVL_WIRELESS=${OVL_W_HASH} OVL_Q6_MDT=${OVL_FW_HASH}"
'
}

assert_flash_untouched() {
    local before="$1"
    local after="$2"
    if [ "${before}" != "${after}" ]; then
        log_fail "FLASH INTEGRITY VIOLATION!"
        log_fail "  Before: ${before}"
        log_fail "  After : ${after}"
        exit 1
    fi
    log_ok "Flash integrity verified UNTOUCHED (${after})."
}

check_hw_watchdog() {
    log_step "Checking OpenWrt hardware watchdog (ubus + /dev/watchdog)"
    local out
    out="$(router_ssh '
if [ -c /dev/watchdog ] || [ -c /dev/watchdog0 ]; then echo "HW_DEV=PRESENT"; else echo "HW_DEV=MISSING"; fi
ubus call system watchdog 2>&1 || true
')"
    echo "${out}"
    if echo "${out}" | grep -q '"stopped"[[:space:]]*:[[:space:]]*true'; then
        log_warn "OpenWrt watchdog reported stopped=true; enabling runtime-only..."
        router_ssh 'ubus call system watchdog "{\"frequency\":5,\"timeout\":30,\"stop\":false}" 2>&1 || true'
    fi
}

arm_deadmans_watchdog() {
    log_step "Installing & arming detached dead-man's switch watchdog (${WATCHDOG_TIMEOUT_SEC}s)"
    local tmp_wd
    tmp_wd="$(mktemp)"
    cat > "${tmp_wd}" <<'EOF'
#!/bin/sh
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
        ''|*[!0-9]*) LAST_PET=0 ;;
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
EOF
    upload_to_router_tmp "${tmp_wd}" "${REMOTE_WD_SCRIPT}"
    rm -f "${tmp_wd}"

    local res
    res="$(router_ssh "
set -eu
if [ -f '${REMOTE_WD_PID_FILE}' ]; then
    OLD_PID=\$(cat '${REMOTE_WD_PID_FILE}' 2>/dev/null || true)
    touch '${REMOTE_WD_STOP_FILE}'
    sleep 1
    [ -n \"\${OLD_PID}\" ] && kill -9 \"\${OLD_PID}\" 2>/dev/null || true
fi
rm -f '${REMOTE_WD_STOP_FILE}' '${REMOTE_WD_PID_FILE}' '${REMOTE_WD_LOG_FILE}'
chmod 755 '${REMOTE_WD_SCRIPT}'
date +%s > '${REMOTE_WD_PET_FILE}'
if command -v setsid >/dev/null 2>&1; then
    setsid '${REMOTE_WD_SCRIPT}' '${WATCHDOG_TIMEOUT_SEC}' </dev/null >'${REMOTE_WD_LOG_FILE}' 2>&1 &
elif command -v nohup >/dev/null 2>&1; then
    nohup '${REMOTE_WD_SCRIPT}' '${WATCHDOG_TIMEOUT_SEC}' </dev/null >'${REMOTE_WD_LOG_FILE}' 2>&1 &
else
    '${REMOTE_WD_SCRIPT}' '${WATCHDOG_TIMEOUT_SEC}' </dev/null >'${REMOTE_WD_LOG_FILE}' 2>&1 &
fi
sleep 1
[ -f '${REMOTE_WD_PID_FILE}' ] || { echo 'WATCHDOG_START_FAILED' >&2; exit 1; }
WD_PID=\$(cat '${REMOTE_WD_PID_FILE}')
kill -0 \"\${WD_PID}\" 2>/dev/null || { echo 'WATCHDOG_NOT_RUNNING' >&2; exit 1; }
echo \"WATCHDOG_ARMED_PID=\${WD_PID}\"
")"
    log_ok "Dead-man's switch armed: ${res}"
}

pet_watchdog() {
    local label="$1"
    local epoch
    epoch="$(router_ssh "date +%s > '${REMOTE_WD_PET_FILE}' && cat '${REMOTE_WD_PET_FILE}'")"
    echo "  [wd-pet] ${label} (router epoch=${epoch})"
}

disarm_watchdog() {
    log_step "Disarming dead-man's switch watchdog (ALL health gates passed)"
    router_ssh "
set -eu
touch '${REMOTE_WD_STOP_FILE}'
if [ -f '${REMOTE_WD_PID_FILE}' ]; then
    WD_PID=\$(cat '${REMOTE_WD_PID_FILE}' 2>/dev/null || true)
    i=0
    while [ \"\$i\" -lt 8 ]; do
        if [ -z \"\${WD_PID}\" ] || ! kill -0 \"\${WD_PID}\" 2>/dev/null; then
            break
        fi
        sleep 1
        i=\$((i + 1))
    done
fi
cat '${REMOTE_WD_LOG_FILE}' 2>/dev/null || true
"
    log_ok "Dead-man's switch disarmed cleanly."
}

stage_firmware_to_tmpfs() {
    log_step "Staging firmware ${LOCAL_DIST_DIR} -> ${REMOTE_FW_STAGE_DIR} (tmpfs ONLY)"
    if [ ! -d "${LOCAL_DIST_DIR}" ]; then
        log_fail "Local dist dir not found: ${LOCAL_DIST_DIR}"
        exit 1
    fi
    local req
    for req in q6_fw.mdt q6_fw.b00 q6_fw.b01 q6_fw.b02 q6_fw.b03 q6_fw.b04 m3_fw.mdt m3_fw.b00 m3_fw.b01 m3_fw.b02 board-2.bin; do
        if [ ! -f "${LOCAL_DIST_DIR}/${req}" ]; then
            log_fail "Missing required artifact: ${LOCAL_DIST_DIR}/${req}"
            exit 1
        fi
    done

    router_ssh "mkdir -p '${REMOTE_FW_STAGE_DIR}' && rm -f '${REMOTE_FW_STAGE_DIR}'/* '${REMOTE_FW_STAGE_DIR}'/._* 2>/dev/null || true"
    local f base
    for f in "${LOCAL_DIST_DIR}"/*; do
        [ -f "${f}" ] || continue
        base="$(basename "${f}")"
        upload_to_router_tmp "${f}" "${REMOTE_FW_STAGE_DIR}/${base}"
        printf "  staged %-18s (%s bytes)\n" "${base}" "$(wc -c < "${f}" | tr -d ' ')"
    done

    router_ssh "
set -eu
FSTYPE=\$(df -T '${REMOTE_FW_STAGE_DIR}' | tail -n 1 | awk '{print \$2}')
if [ \"\${FSTYPE}\" != 'tmpfs' ]; then
    echo \"ERROR: ${REMOTE_FW_STAGE_DIR} is \${FSTYPE}, NOT tmpfs!\" >&2
    exit 1
fi
ls -la '${REMOTE_FW_STAGE_DIR}'
"
    log_ok "All artifacts staged in tmpfs (${REMOTE_FW_STAGE_DIR})."
}

enable_ram_wireless_config() {
    log_step "Applying RAM-only wireless config (2G legacy_rates=${SET_2G_LEGACY_RATES}, htmode_2g='${HTMODE_2G}', htmode_5g='${HTMODE_5G}', 5G HE160=${SET_5G_160MHZ}, disable_5g=${DISABLE_5G}, ssid_2g='${SSID_2G}')"
    router_ssh "
set -eu
if mount | grep -q ' on ${REMOTE_WIRELESS_TARGET} '; then
    umount '${REMOTE_WIRELESS_TARGET}'
fi
tmp=\$(mktemp '${REMOTE_WIRELESS_RAM}.XXXXXX')
trap 'rm -f \"\$tmp\"' EXIT
awk -v legacy=${SET_2G_LEGACY_RATES} -v htmode2g='${HTMODE_2G}' -v htmode5g='${HTMODE_5G}' -v wide=${SET_5G_160MHZ} -v dis5g=${DISABLE_5G} -v ssid2g='${SSID_2G}' '
    \$1 == \"config\" {
        section = FNR
        sec_type = \$2
        sec_name = \$3
        gsub(/[\047\"]/, \"\", sec_name)
    }
    NR == FNR {
        if (sec_type == \"wifi-device\" && \$1 == \"option\" && \$2 == \"band\") {
            gsub(/[\047\"]/, \"\", \$3)
            band[section] = \$3
            dev_band[sec_name] = \$3
        }
        if (sec_type == \"wifi-iface\" && \$1 == \"option\" && \$2 == \"device\") {
            gsub(/[\047\"]/, \"\", \$3)
            iface_dev[section] = \$3
        }
        next
    }
    legacy && band[section] == \"2g\" {
        if (\$1 == \"option\" && \$2 == \"legacy_rates\") { next }
        if (\$1 == \"option\" && \$2 == \"band\") {
            print
            print \"\toption legacy_rates \0471\047\"
            enabled = 1
            next
        }
    }
    dis5g && band[section] == \"5g\" {
        if (\$1 == \"option\" && \$2 == \"disabled\") { next }
        if (\$1 == \"option\" && \$2 == \"band\") {
            print
            print \"\toption disabled \0471\047\"
            next
        }
    }
    htmode2g != \"\" && band[section] == \"2g\" && \$1 == \"option\" && \$2 == \"htmode\" {
        print \"\toption htmode \047\" htmode2g \"\047\"
        next
    }
    htmode5g != \"\" && !dis5g && band[section] == \"5g\" && \$1 == \"option\" && \$2 == \"htmode\" {
        print \"\toption htmode \047\" htmode5g \"\047\"
        next
    }
    wide && !dis5g && band[section] == \"5g\" && \$1 == \"option\" {
        if (\$2 == \"htmode\") { sub(/option[[:space:]]+htmode.*/, \"option htmode \047HE160\047\") }
        else if (\$2 == \"channel\") { sub(/option[[:space:]]+channel.*/, \"option channel \04736\047\") }
        else if (\$2 == \"disabled\") { sub(/option[[:space:]]+disabled.*/, \"option disabled \0470\047\") }
    }
    ssid2g != \"\" && dev_band[iface_dev[section]] == \"2g\" && \$1 == \"option\" && \$2 == \"ssid\" {
        print \"\toption ssid \047\" ssid2g \"\047\"
        next
    }
    { print }
    END { if (legacy && !enabled) { exit 1 } }
' '${REMOTE_WIRELESS_TARGET}' '${REMOTE_WIRELESS_TARGET}' > \"\$tmp\"
mv \"\$tmp\" '${REMOTE_WIRELESS_RAM}'
mount --bind '${REMOTE_WIRELESS_RAM}' '${REMOTE_WIRELESS_TARGET}'
mount | grep ' on ${REMOTE_WIRELESS_TARGET} '
"
    log_ok "RAM-only wireless bind-mount active."
}

stage_a_bind_firmware() {
    log_step "Stage A: Unbind ${REMOTE_WIFI_DEVICE}, bind-mount ${REMOTE_FW_STAGE_DIR}, rebind"
    router_ssh "
set -eu
wifi down 2>/dev/null || true
sleep 2
if [ -e '${REMOTE_DRIVER_DIR}/${REMOTE_WIFI_DEVICE}' ]; then
    echo '${REMOTE_WIFI_DEVICE}' > '${REMOTE_DRIVER_DIR}/unbind'
    sleep 2
fi
while mount | grep -q ' on ${REMOTE_FW_MOUNT_TARGET} '; do
    umount '${REMOTE_FW_MOUNT_TARGET}'
done
mount --bind '${REMOTE_FW_STAGE_DIR}' '${REMOTE_FW_MOUNT_TARGET}'
# Verify mounted files match staged files (guards against stale/stacked mounts)
M3_STAGED=\$(sha256sum '${REMOTE_FW_STAGE_DIR}/m3_fw.b02' | awk '{print \$1}')
M3_MOUNTED=\$(sha256sum '${REMOTE_FW_MOUNT_TARGET}/m3_fw.b02' | awk '{print \$1}')
Q6_STAGED=\$(sha256sum '${REMOTE_FW_STAGE_DIR}/q6_fw.b02' | awk '{print \$1}')
Q6_MOUNTED=\$(sha256sum '${REMOTE_FW_MOUNT_TARGET}/q6_fw.b02' | awk '{print \$1}')
echo \"VERIFIED_M3_SHA256=\${M3_MOUNTED}\"
echo \"VERIFIED_Q6_SHA256=\${Q6_MOUNTED}\"
[ \"\${M3_STAGED}\" = \"\${M3_MOUNTED}\" ] || { echo 'ERROR: m3_fw.b02 mount mismatch!' >&2; exit 1; }
[ \"\${Q6_STAGED}\" = \"\${Q6_MOUNTED}\" ] || { echo 'ERROR: q6_fw.b02 mount mismatch!' >&2; exit 1; }
echo '${REMOTE_WIFI_DEVICE}' > '${REMOTE_DRIVER_DIR}/bind'
sleep 6
echo \"REMOTEPROC_STATE=\$(cat /sys/class/remoteproc/remoteproc0/state 2>/dev/null || echo UNKNOWN)\"
ls -1 /sys/class/ieee80211/ 2>/dev/null || true
"
    log_ok "Stage A bind completed."
}

stage_b_wifi_up() {
    log_step "Stage B: Bringing Wi-Fi interfaces up (wifi up)"
    router_ssh '
set -eu
wifi up
sleep 6
iw dev 2>/dev/null || true
'
    log_ok "Stage B wifi up completed."
}

check_health_gate() {
    log_step "Running strict health gate (links UP,LOWER_UP + remoteproc0=running + wdog=0, fatal=0 + thermal < ${MAX_SAFE_TEMP_C}C)"
    local out
    out="$(router_ssh "
set -u
FAIL=0
for IFACE in ${REQUIRED_LINKS}; do
    LINE=\$(ip -o link show dev \"\${IFACE}\" 2>/dev/null || true)
    if [ -z \"\${LINE}\" ]; then
        echo \"LINK:\${IFACE}=MISSING\"
        FAIL=1
    elif echo \"\${LINE}\" | grep -q 'LOWER_UP' && echo \"\${LINE}\" | grep -qE '<[^>]*UP[^>]*>'; then
        echo \"LINK:\${IFACE}=UP_LOWER_UP\"
    else
        echo \"LINK:\${IFACE}=DEGRADED:\${LINE}\"
        FAIL=1
    fi
done
RPROC=\$(cat /sys/class/remoteproc/remoteproc0/state 2>/dev/null || echo MISSING)
echo \"REMOTEPROC=\${RPROC}\"
[ \"\${RPROC}\" = 'running' ] || FAIL=1

WDOG_SUM=\$(awk 'NR==1 { n=NF; next } /q6v5 wdog/ { for(i=2;i<=1+n && i<=NF;i++) if(\$i ~ /^[0-9]+\$/) total+=\$i } END { print total+0 }' /proc/interrupts)
FATAL_SUM=\$(awk 'NR==1 { n=NF; next } /q6v5 fatal/ { for(i=2;i<=1+n && i<=NF;i++) if(\$i ~ /^[0-9]+\$/) total+=\$i } END { print total+0 }' /proc/interrupts)
echo \"Q6V5_WDOG=\${WDOG_SUM}\"
echo \"Q6V5_FATAL=\${FATAL_SUM}\"
[ \"\${WDOG_SUM}\" -eq 0 ] || FAIL=1
[ \"\${FATAL_SUM}\" -eq 0 ] || FAIL=1

MAX_TEMP=0
for H in /sys/class/hwmon/hwmon*; do
    [ -d \"\$H\" ] || continue
    NAME=\$(cat \"\$H/name\" 2>/dev/null || echo unknown)
    T=\$(cat \"\$H/temp1_input\" 2>/dev/null || echo 0)
    case \"\$T\" in ''|*[!0-9]*) T=0 ;; esac
    case \"\$NAME\" in *ath11k*|*wcss*|*cpu*)
        echo \"TEMP:\${NAME}=\${T}\"
        [ \"\$T\" -gt \"\$MAX_TEMP\" ] && MAX_TEMP=\"\$T\"
        ;;
    esac
done
echo \"MAX_TEMP_MC=\${MAX_TEMP}\"
LIMIT_MC=$((MAX_SAFE_TEMP_C * 1000))
[ \"\$MAX_TEMP\" -lt \"\$LIMIT_MC\" ] || FAIL=1

echo '=== DMESG_TAIL ==='
dmesg | grep -E 'remoteproc|q6v5|wcss|ath11k|nss-wifi|WLAN\.HK|fw_watchdog' | tail -n 30 || true
echo \"HEALTH_FAIL=\${FAIL}\"
")"
    echo "${out}"
    if echo "${out}" | grep -q '^HEALTH_FAIL=0$'; then
        log_ok "Health gate PASSED."
        return 0
    else
        log_fail "Health gate FAILED!"
        return 1
    fi
}

sample_soak() {
    local label="$1"
    log_step "Soak telemetry sample [${label}]"
    router_ssh '
grep -E "^(MemAvailable|Slab|SUnreclaim):" /proc/meminfo
awk "$1 == \"skbuff_head_cache\" { print \"skbuff_head_cache active=\" $2 \" num=\" $3 }" /proc/slabinfo 2>/dev/null || true
for H in /sys/class/hwmon/hwmon*; do
    [ -d "$H" ] || continue
    NAME=$(cat "$H/name" 2>/dev/null || echo unknown)
    case "$NAME" in *ath11k*|*wcss*) echo "TEMP:${NAME}=$(cat "$H/temp1_input" 2>/dev/null || echo N/A)" ;; esac
done
for P in /sys/kernel/debug/ath11k/*/mac*/fw_stats/pdev_stats /sys/kernel/debug/ieee80211/phy*/ath11k/fw_stats/pdev_stats; do
    if [ -r "$P" ]; then
        echo "--- $P ---"
        grep -E "HTT MSDUs|HTT MPDUs|Oversize|PHY errors" "$P" 2>/dev/null | head -n 8 || true
    fi
done
'
}

do_rollback() {
    log_step "Rolling back cleanly to untouched stock Flash firmware"
    check_hw_watchdog
    arm_deadmans_watchdog
    pet_watchdog "pre-rollback"

    router_ssh "
set -eu
wifi down 2>/dev/null || true
sleep 2
if [ -e '${REMOTE_DRIVER_DIR}/${REMOTE_WIFI_DEVICE}' ]; then
    echo '${REMOTE_WIFI_DEVICE}' > '${REMOTE_DRIVER_DIR}/unbind'
    sleep 2
fi
if mount | grep -q ' on ${REMOTE_FW_MOUNT_TARGET} '; then
    umount '${REMOTE_FW_MOUNT_TARGET}'
fi
if mount | grep -q ' on ${REMOTE_WIRELESS_TARGET} '; then
    umount '${REMOTE_WIRELESS_TARGET}'
fi
echo '${REMOTE_WIFI_DEVICE}' > '${REMOTE_DRIVER_DIR}/bind'
sleep 6
wifi up
sleep 6
rm -rf '${REMOTE_FW_STAGE_DIR}' '${REMOTE_WIRELESS_RAM}'
"
    pet_watchdog "post-rollback-wifi-up"
    if check_health_gate; then
        disarm_watchdog
        log_ok "Rollback to stock Flash completed and verified healthy."
    else
        log_fail "Rollback health gate FAILED — leaving dead-man's switch ARMED for auto-reboot!"
        exit 1
    fi
}

echo "=============================================================================="
echo " ath11k Rust Firmware — Watchdog-Protected RAM-Only Router Deploy (POSIX)"
echo " Target: ${ROUTER_HOST} | Dist: ${LOCAL_DIST_DIR} | Watchdog: ${WATCHDOG_TIMEOUT_SEC}s"
echo "=============================================================================="

log_step "Pre-flight connectivity & Flash integrity baseline"
FLASH_BEFORE="$(get_flash_snapshot)"
log_ok "Pre-flight Flash baseline: ${FLASH_BEFORE}"

if [ "${ROLLBACK}" -eq 1 ]; then
    do_rollback
    FLASH_AFTER="$(get_flash_snapshot)"
    assert_flash_untouched "${FLASH_BEFORE}" "${FLASH_AFTER}"
    exit 0
fi

if [ "${BIND_ONLY}" -eq 0 ]; then
    stage_firmware_to_tmpfs
fi

if [ "${STAGE_ONLY}" -eq 1 ]; then
    if [ "${SET_2G_LEGACY_RATES}" -eq 1 ] || [ "${SET_5G_160MHZ}" -eq 1 ] || [ "${DISABLE_5G}" -eq 1 ] || [ -n "${HTMODE_2G}" ] || [ -n "${HTMODE_5G}" ] || [ -n "${SSID_2G}" ]; then
        enable_ram_wireless_config
    fi
    FLASH_AFTER="$(get_flash_snapshot)"
    assert_flash_untouched "${FLASH_BEFORE}" "${FLASH_AFTER}"
    log_ok "--stage-only completed cleanly (zero Flash writes)."
    exit 0
fi

# Arm dual watchdog BEFORE touching wireless bind-mount or unbind/bind!
check_hw_watchdog
arm_deadmans_watchdog
pet_watchdog "pre-stage-A"

if [ "${SET_2G_LEGACY_RATES}" -eq 1 ] || [ "${SET_5G_160MHZ}" -eq 1 ] || [ "${DISABLE_5G}" -eq 1 ] || [ -n "${HTMODE_2G}" ] || [ -n "${HTMODE_5G}" ] || [ -n "${SSID_2G}" ]; then
    enable_ram_wireless_config
    pet_watchdog "post-wireless-ram-mount"
fi

stage_a_bind_firmware
pet_watchdog "post-stage-A-bind"

stage_b_wifi_up
pet_watchdog "post-stage-B-wifi-up"

if ! check_health_gate; then
    log_fail "HEALTH GATE FAILED — REFUSING TO DISARM DEAD-MAN'S SWITCH! Router will auto-reboot to stock Flash within ${WATCHDOG_TIMEOUT_SEC}s."
    exit 1
fi
pet_watchdog "post-initial-health-gate"

if [ "${SOAK_SECONDS}" -gt 0 ]; then
    sample_soak "T=0"
    pet_interval=15
    elapsed=0
    mid=$((SOAK_SECONDS / 2))
    mid_done=0
    while [ "${elapsed}" -lt "${SOAK_SECONDS}" ]; do
        rem=$((SOAK_SECONDS - elapsed))
        sl=$((rem < pet_interval ? rem : pet_interval))
        sleep "${sl}"
        elapsed=$((elapsed + sl))
        pet_watchdog "soak (${elapsed}/${SOAK_SECONDS}s)"
        if [ "${mid_done}" -eq 0 ] && [ "${elapsed}" -ge "${mid}" ]; then
            sample_soak "T=mid"
            mid_done=1
        fi
    done
    sample_soak "T=end"
    if ! check_health_gate; then
        log_fail "POST-SOAK HEALTH GATE FAILED — REFUSING TO DISARM DEAD-MAN'S SWITCH!"
        exit 1
    fi
fi

FLASH_AFTER="$(get_flash_snapshot)"
assert_flash_untouched "${FLASH_BEFORE}" "${FLASH_AFTER}"

disarm_watchdog
log_ok "Deployment verified healthy, Flash untouched, and dead-man's switch disarmed."
