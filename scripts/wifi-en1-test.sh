#!/usr/bin/env bash
# Reusable macOS en1 live Wi-Fi scanner, band-targeted associator, ping, and
# iperf3 benchmark runner for ath11k-rs live router testing.
set -euo pipefail

IFACE="en1"
SSID="799953468"
PASSWORD="799953468"
BAND="2g"
CHANNEL=""
ROUTER_IP="192.168.31.1"
ROUTER_HOST="root@192.168.31.1"
IPERF_PORT=5201
IPERF_SEC=10
IPERF_STREAMS=4
UDP_RATE=""
PING_COUNT=20
SCAN_ONLY=0
NO_ASSOCIATE=0
SKIP_IPERF=0

usage() {
    cat <<'EOF'
Usage: scripts/wifi-en1-test.sh [options]
  --band <2g|5g>         Target band (default: 2g)
  --ssid <name>          Target SSID (default: 799953468)
  --password <pass>      WPA2/WPA3 passphrase (default: 799953468; empty for open)
  --channel <num>        Optional exact channel filter
  --iface <dev>          macOS Wi-Fi interface (default: en1)
  --router-ip <ip>       Router IP for ping/iperf3 (default: 192.168.31.1)
  --router-host <u@ip>   Router SSH target for station/thermal dump (default: root@192.168.31.1)
  --iperf-sec <sec>      TCP iperf3 duration per direction (default: 10)
  --udp-rate <rate>      UDP target bitrate (default: 200M for 2g, 600M for 5g)
  --ping-count <n>       ICMP ping count (default: 20)
  --scan-only            Only scan and print matching networks
  --no-associate         Skip association; test current en1 connection
  --skip-iperf           Skip iperf3 (only scan/associate/DHCP/ping)
  -h, --help             Show help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --band) BAND="$2"; shift 2 ;;
        --ssid) SSID="$2"; shift 2 ;;
        --password) PASSWORD="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --iface) IFACE="$2"; shift 2 ;;
        --router-ip) ROUTER_IP="$2"; shift 2 ;;
        --router-host) ROUTER_HOST="$2"; shift 2 ;;
        --iperf-sec) IPERF_SEC="$2"; shift 2 ;;
        --udp-rate) UDP_RATE="$2"; shift 2 ;;
        --ping-count) PING_COUNT="$2"; shift 2 ;;
        --scan-only) SCAN_ONLY=1; shift ;;
        --no-associate) NO_ASSOCIATE=1; shift ;;
        --skip-iperf) SKIP_IPERF=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [ -z "${UDP_RATE}" ]; then
    if [ "${BAND}" = "2g" ]; then
        UDP_RATE="200M"
    else
        UDP_RATE="600M"
    fi
fi

BAND_RAW=1
if [ "${BAND}" = "5g" ]; then
    BAND_RAW=2
fi

EN1_MAC="$(ifconfig "${IFACE}" | awk '/ether / {print $2}')"
echo "=== Wi-Fi Test: iface=${IFACE} (${EN1_MAC}) ssid='${SSID}' band=${BAND} ch=${CHANNEL:-any} ==="

if [ "${NO_ASSOCIATE}" -eq 0 ]; then
    swift - "${IFACE}" "${SSID}" "${PASSWORD}" "${BAND_RAW}" "${CHANNEL}" "${SCAN_ONLY}" <<'SWIFT'
import Foundation
import CoreWLAN

let args = CommandLine.arguments
let ifName = args[1]
let ssid = args[2]
let password = args[3]
let targetBand = Int(args[4]) ?? 1
let targetChan = Int(args[5])
let scanOnly = args[6] == "1"

guard let iface = CWWiFiClient.shared().interface(withName: ifName) else {
    fputs("ERROR: Interface \(ifName) not found\n", stderr)
    exit(1)
}
if !iface.powerOn() {
    try? iface.setPower(true)
    Thread.sleep(forTimeInterval: 1.0)
}

var found: Set<CWNetwork> = []
for attempt in 1...3 {
    do {
        found = try iface.scanForNetworks(withName: ssid)
        if !found.isEmpty { break }
        // Fallback: passive/wildcard scan in case directed probe responses aren't received
        let all = try iface.scanForNetworks(withSSID: nil)
        let filtered = all.filter { $0.ssid == ssid }
        if !filtered.isEmpty {
            found = filtered
            break
        }
    } catch {
        fputs("Scan attempt \(attempt) error: \(error)\n", stderr)
    }
    Thread.sleep(forTimeInterval: 1.5)
}

print("Scan results for '\(ssid)': count=\(found.count)")
let sorted = found.sorted { ($0.wlanChannel?.channelNumber ?? 0) < ($1.wlanChannel?.channelNumber ?? 0) }
for n in sorted {
    let ch = n.wlanChannel?.channelNumber ?? -1
    let band = n.wlanChannel?.channelBand.rawValue ?? -1
    let width = n.wlanChannel?.channelWidth.rawValue ?? -1
    print("  ssid=\(n.ssid ?? "<nil>") ch=\(ch) band=\(band) width=\(width) rssi=\(n.rssiValue) noise=\(n.noiseMeasurement)")
}

if scanOnly {
    exit(found.isEmpty ? 2 : 0)
}

let matches = sorted.filter { n in
    let b = n.wlanChannel?.channelBand.rawValue ?? -1
    let c = n.wlanChannel?.channelNumber ?? -1
    if b != targetBand { return false }
    if let tc = targetChan, c != tc { return false }
    return true
}

guard let chosen = matches.max(by: { $0.rssiValue < $1.rssiValue }) else {
    fputs("ERROR: No matching network found for ssid='\(ssid)' band=\(targetBand) ch=\(targetChan?.description ?? "any")\n", stderr)
    exit(3)
}

print("Associating to ch=\(chosen.wlanChannel?.channelNumber ?? -1) band=\(chosen.wlanChannel?.channelBand.rawValue ?? -1) rssi=\(chosen.rssiValue)...")
do {
    try iface.associate(to: chosen, password: password.isEmpty ? nil : password)
} catch {
    fputs("ERROR: associate failed: \(error)\n", stderr)
    exit(4)
}
Thread.sleep(forTimeInterval: 2.0)
let actualBand = iface.wlanChannel()?.channelBand.rawValue ?? -1
let actualChan = iface.wlanChannel()?.channelNumber ?? -1
print("Associated! ch=\(actualChan) band=\(actualBand) width=\(iface.wlanChannel()?.channelWidth.rawValue ?? -1) rssi=\(iface.rssiValue()) noise=\(iface.noiseMeasurement()) txRate=\(iface.transmitRate()) Mbps")
if actualBand != targetBand {
    fputs("ERROR: Band mismatch after associate! Requested band=\(targetBand) but macOS associated to band=\(actualBand) ch=\(actualChan) (likely band-steering on shared SSID).\n", stderr)
    exit(6)
}
SWIFT
fi

if [ "${SCAN_ONLY}" -eq 1 ]; then
    exit 0
fi

# macOS can finish WPA association before the router completes its DHCP handshake on low-rate 2.4 GHz.
EN1_IP=""
for _ in $(seq 1 60); do
    EN1_IP="$(ipconfig getifaddr "${IFACE}" 2>/dev/null || true)"
    if [ -n "${EN1_IP}" ]; then
        break
    fi
    sleep 1
done

if [ -z "${EN1_IP}" ]; then
    echo "ERROR: ${IFACE} did not obtain an IPv4 address via DHCP within 60s." >&2
    exit 5
fi
echo "DHCP IPv4 on ${IFACE}: ${EN1_IP}"

swift - "${IFACE}" <<'SWIFT'
import CoreWLAN
let ifName = CommandLine.arguments[1]
if let iface = CWWiFiClient.shared().interface(withName: ifName) {
    print("Link status: ch=\(iface.wlanChannel()?.channelNumber ?? -1) band=\(iface.wlanChannel()?.channelBand.rawValue ?? -1) width=\(iface.wlanChannel()?.channelWidth.rawValue ?? -1) rssi=\(iface.rssiValue()) dBm noise=\(iface.noiseMeasurement()) dBm txRate=\(iface.transmitRate()) Mbps")
}
SWIFT

echo "--- PING (${PING_COUNT}x via ${IFACE} -> ${ROUTER_IP}) ---"
ping -c "${PING_COUNT}" -i 0.2 -b "${IFACE}" "${ROUTER_IP}" | tail -n 3

run_iperf() {
    local timeout_sec="$1"
    shift
    python3 - "${timeout_sec}" "$@" <<'PY'
import subprocess, sys
timeout_sec = int(sys.argv[1])
cmd = sys.argv[2:]
try:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    for l in lines[-4:]:
        print(l)
    if p.returncode != 0 and p.stderr.strip():
        print("STDERR:", p.stderr.strip())
except subprocess.TimeoutExpired:
    print(f"TIMEOUT after {timeout_sec}s: {' '.join(cmd)}")
PY
}

if [ "${SKIP_IPERF}" -eq 0 ]; then
    TCP_TO=$((IPERF_SEC + 20))
    echo "--- TCP UL (${IPERF_SEC}s, -P ${IPERF_STREAMS}) ---"
    run_iperf "${TCP_TO}" iperf3 -c "${ROUTER_IP}" -B "${EN1_IP}" -p "${IPERF_PORT}" -t "${IPERF_SEC}" -P "${IPERF_STREAMS}" --connect-timeout 5000
    sleep 1
    echo "--- TCP DL (${IPERF_SEC}s, -P ${IPERF_STREAMS}, -R) ---"
    run_iperf "${TCP_TO}" iperf3 -c "${ROUTER_IP}" -B "${EN1_IP}" -p "${IPERF_PORT}" -t "${IPERF_SEC}" -P "${IPERF_STREAMS}" -R --connect-timeout 5000
    sleep 1
    echo "--- UDP UL (5s, -b ${UDP_RATE}) ---"
    run_iperf 20 iperf3 -c "${ROUTER_IP}" -B "${EN1_IP}" -p "${IPERF_PORT}" -u -b "${UDP_RATE}" -t 5 --connect-timeout 5000
    sleep 1
    echo "--- UDP DL (5s, -b ${UDP_RATE}, -R) ---"
    run_iperf 20 iperf3 -c "${ROUTER_IP}" -B "${EN1_IP}" -p "${IPERF_PORT}" -u -b "${UDP_RATE}" -t 5 -R --connect-timeout 5000
fi

echo "--- ROUTER STATION & THERMALS ---"
ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no "${ROUTER_HOST}" "
for IF in \$(iw dev | awk '/Interface/ {print \$2}'); do
    OUT=\$(iw dev \"\$IF\" station get '${EN1_MAC}' 2>/dev/null || true)
    if [ -n \"\$OUT\" ]; then
        echo \"=== \$IF ===\"
        echo \"\$OUT\" | grep -E 'Station|inactive|rx bytes|rx packets|tx bytes|tx packets|tx retries|tx failed|signal|bitrate'
    fi
done
for H in /sys/class/hwmon/hwmon*; do
    [ -d \"\$H\" ] || continue
    NAME=\$(cat \"\$H/name\" 2>/dev/null || echo unknown)
    case \"\$NAME\" in *ath11k*|*wcss*|*cpu*) echo \"HWMON:\${NAME}=\$(cat \"\$H/temp1_input\" 2>/dev/null)\" ;; esac
done
" || true
