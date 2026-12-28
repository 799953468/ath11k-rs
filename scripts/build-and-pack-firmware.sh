#!/usr/bin/env bash
# End-to-end build, pack, verify, and boot-simulate pipeline for bare-metal Rust
# ath11k firmware on macOS/Linux using the Docker rust:latest toolchain with
# repo-local target/rustup and target/cargo caches.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

STAGE_C_TX1=0
IPQ8074_ONLY=0
SKIP_DEFAULT=0
DOCKER_IMAGE="${ATH11K_DOCKER_IMAGE:-rust:latest}"
STAGE_C_DIST_NAME="hw2.0-hk09-0.5tx1"
M3_TX_FEATURES="ipq8074,cck_rx,ota_tx_1chain"
Q6_TX_FEATURES="ipq8074,hk09_5g_phya1,experimental_ota_tx_1chain"

usage() {
    cat <<'EOF'
Usage: scripts/build-and-pack-firmware.sh [options]
  --stage-c-tx1            Also build Stage C 1-chain <=10 dBm TX package
  --stage-c-only           Build ONLY the Stage C IPQ8074 TX package (skip default v0.2 & IPQ6018)
  --ipq8074-only           Skip IPQ6018 targets
  --stage-c-name <name>    Output subdir under dist/IPQ8074/ (default: hw2.0-hk09-0.5tx1)
  --m3-tx-features <list>  Cargo features for Stage C M3 build
  --q6-tx-features <list>  Cargo features for Stage C Q6 build
  --image <docker-image>   Docker image (default: rust:latest)
  -h, --help               Show help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --stage-c-tx1) STAGE_C_TX1=1; shift ;;
        --stage-c-only) STAGE_C_TX1=1; SKIP_DEFAULT=1; IPQ8074_ONLY=1; shift ;;
        --ipq8074-only) IPQ8074_ONLY=1; shift ;;
        --stage-c-name) STAGE_C_DIST_NAME="$2"; shift 2 ;;
        --m3-tx-features) M3_TX_FEATURES="$2"; shift 2 ;;
        --q6-tx-features) Q6_TX_FEATURES="$2"; shift 2 ;;
        --image) DOCKER_IMAGE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

mkdir -p "${REPO_ROOT}/target/rustup" "${REPO_ROOT}/target/cargo" \
         "${REPO_ROOT}/firmware/m3-fw/out" "${REPO_ROOT}/firmware/q6-fw/out"

echo "=== Running Rust cross-compile & pack inside Docker (${DOCKER_IMAGE}) ==="
docker run --rm \
    -v "${REPO_ROOT}:/work" \
    -v "${REPO_ROOT}/target/rustup:/rustup" \
    -v "${REPO_ROOT}/target/cargo:/cargo" \
    -e RUSTUP_HOME=/rustup \
    -e CARGO_HOME=/cargo \
    -e STAGE_C_TX1="${STAGE_C_TX1}" \
    -e IPQ8074_ONLY="${IPQ8074_ONLY}" \
    -e SKIP_DEFAULT="${SKIP_DEFAULT}" \
    -e STAGE_C_DIST_NAME="${STAGE_C_DIST_NAME}" \
    -e M3_TX_FEATURES="${M3_TX_FEATURES}" \
    -e Q6_TX_FEATURES="${Q6_TX_FEATURES}" \
    -w /work \
    "${DOCKER_IMAGE}" \
    bash -euo pipefail -c '
HEX_TARGET="/work/firmware/targets/hexagonv55-unknown-none-elf.json"
M3_DIR="/work/firmware/m3-fw"
Q6_DIR="/work/firmware/q6-fw"
CLI_BIN="/work/target/release/ath11k-fw"

echo ">>> Toolchain: $(rustc --version) / $(cargo --version)"

echo "=== Building ath11k-cli (release) ==="
cargo build --release -p ath11k-cli

if [ "${SKIP_DEFAULT}" -eq 0 ]; then
    echo "=== [1/4] Building default M3 firmware (IPQ8074) ==="
    (cd "${M3_DIR}" && cargo build --release --target thumbv7m-none-eabi --no-default-features --features ipq8074)
    cp -f "${M3_DIR}/target/thumbv7m-none-eabi/release/ath11k-m3-fw" "${M3_DIR}/out/m3_fw_ipq8074.elf"

    echo "=== [2/4] Building default Q6 firmware (IPQ8074) ==="
    (cd "${Q6_DIR}" && RUSTC_BOOTSTRAP=1 cargo build --release --target "${HEX_TARGET}" -Z json-target-spec -Z build-std=core,alloc --no-default-features --features ipq8074)
    cp -f "${Q6_DIR}/target/hexagonv55-unknown-none-elf/release/ath11k-q6-fw" "${Q6_DIR}/out/q6_fw_ipq8074.elf"

    DIST8074="/work/dist/IPQ8074/hw2.0"
    rm -rf "${DIST8074}" && mkdir -p "${DIST8074}"
    "${CLI_BIN}" pack-mdt --mode m3-flat --input "${M3_DIR}/out/m3_fw_ipq8074.elf" --out "${DIST8074}" --stem m3_fw --target ipq8074
    "${CLI_BIN}" pack-mdt --mode elf --input "${Q6_DIR}/out/q6_fw_ipq8074.elf" --out "${DIST8074}" --stem q6_fw --target ipq8074
    "${CLI_BIN}" pack-board --in /work/unpacked/IPQ8074/hw2.0/board --out "${DIST8074}/board-2.bin"
    "${CLI_BIN}" verify "${DIST8074}"
    "${CLI_BIN}" boot-sim --target ipq8074 --fw-dir "${DIST8074}"

    if [ "${IPQ8074_ONLY}" -eq 0 ]; then
        echo "=== [3/4] Building default M3 & Q6 firmware (IPQ6018) ==="
        (cd "${M3_DIR}" && cargo build --release --target thumbv7m-none-eabi --no-default-features --features ipq6018)
        cp -f "${M3_DIR}/target/thumbv7m-none-eabi/release/ath11k-m3-fw" "${M3_DIR}/out/m3_fw_ipq6018.elf"
        (cd "${Q6_DIR}" && RUSTC_BOOTSTRAP=1 cargo build --release --target "${HEX_TARGET}" -Z json-target-spec -Z build-std=core,alloc --no-default-features --features ipq6018)
        cp -f "${Q6_DIR}/target/hexagonv55-unknown-none-elf/release/ath11k-q6-fw" "${Q6_DIR}/out/q6_fw_ipq6018.elf"

        DIST6018="/work/dist/IPQ6018/hw1.0"
        rm -rf "${DIST6018}" && mkdir -p "${DIST6018}"
        "${CLI_BIN}" pack-mdt --mode m3-flat --input "${M3_DIR}/out/m3_fw_ipq6018.elf" --out "${DIST6018}" --stem m3_fw --target ipq6018 --mbn v6
        "${CLI_BIN}" pack-mdt --mode elf --input "${Q6_DIR}/out/q6_fw_ipq6018.elf" --out "${DIST6018}" --stem q6_fw --target ipq6018 --mbn v6
        "${CLI_BIN}" pack-board --in /work/unpacked/IPQ6018/hw1.0/board --out "${DIST6018}/board-2.bin"
        "${CLI_BIN}" verify "${DIST6018}"
        "${CLI_BIN}" boot-sim --target ipq6018 --fw-dir "${DIST6018}"
    fi
fi

if [ "${STAGE_C_TX1}" -eq 1 ]; then
    echo "=== [Stage C] Building opt-in TX package (dist/IPQ8074/${STAGE_C_DIST_NAME}) ==="
    echo "    M3 features: ${M3_TX_FEATURES}"
    echo "    Q6 features: ${Q6_TX_FEATURES}"

    (cd "${M3_DIR}" && cargo build --release --target thumbv7m-none-eabi --no-default-features --features "${M3_TX_FEATURES}")
    M3_ELF_TX="${M3_DIR}/out/m3_fw_ipq8074_0.5tx1.elf"
    cp -f "${M3_DIR}/target/thumbv7m-none-eabi/release/ath11k-m3-fw" "${M3_ELF_TX}"

    (cd "${Q6_DIR}" && RUSTC_BOOTSTRAP=1 cargo build --release --target "${HEX_TARGET}" -Z json-target-spec -Z build-std=core,alloc --no-default-features --features "${Q6_TX_FEATURES}")
    Q6_ELF_TX="${Q6_DIR}/out/q6_fw_ipq8074_0.5tx1.elf"
    cp -f "${Q6_DIR}/target/hexagonv55-unknown-none-elf/release/ath11k-q6-fw" "${Q6_ELF_TX}"

    DIST_TX="/work/dist/IPQ8074/${STAGE_C_DIST_NAME}"
    rm -rf "${DIST_TX}" && mkdir -p "${DIST_TX}"
    "${CLI_BIN}" pack-mdt --mode m3-flat --input "${M3_ELF_TX}" --out "${DIST_TX}" --stem m3_fw --target ipq8074
    "${CLI_BIN}" pack-mdt --mode elf --input "${Q6_ELF_TX}" --out "${DIST_TX}" --stem q6_fw --target ipq8074
    "${CLI_BIN}" pack-board --in /work/unpacked/IPQ8074/hw2.0/board --out "${DIST_TX}/board-2.bin"
    "${CLI_BIN}" verify "${DIST_TX}"
    "${CLI_BIN}" boot-sim --target ipq8074 --fw-dir "${DIST_TX}"
    ls -la "${DIST_TX}"
fi

echo "[OK] Firmware build, pack, verify, and boot-sim completed."
'
