# `ath11k-rs` — Bare-Metal Rust Firmware & Toolkit for Qualcomm IPQ8074 / IPQ6018 (`ath11k`)

[![CI](https://github.com/799953468/ath11k-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/799953468/ath11k-rs/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![no_std](https://img.shields.io/badge/rust-no__std-orange.svg)](#architecture-overview)

An experimental, clean-room, pure-Rust bare-metal firmware stack, hardware simulator, and Qualcomm MBN/ELF/BDF toolkit targeting **Qualcomm IPQ8074 (Hawkeye hw2.0)** and **IPQ6018 (Cypress hw1.0)** Wi-Fi 6 (`ath11k`) SoCs.

- **Bare-metal ARM Cortex-M3 (`thumbv7m-none-eabi`)** PCSS baseband coprocessor firmware (`firmware/m3-fw`)
- **Bare-metal Qualcomm Hexagon QDSP6v55 (`EM_HEXAGON`, `e_flags=0x5`)** WCSS firmware (`firmware/q6-fw`)
- **`#![no_std]` hardware register map, RF/calibration engine, LMAC/UMAC drivers & protocol stack** (`crates/ath11k-wcss-hw`, `crates/ath11k-ipq-fw`)
- **Local hardware-safety bus/power/clock simulator, 802.11ax OTA test harness, memory-leak soak suite & ELF binary auditor** (`crates/ath11k-sim`)
- **Qualcomm split ELF/MBN v3 & v6 packer, verifier, unpacker & `board-2.bin` CLI** (`crates/ath11k-format`, `crates/ath11k-cli`)

> **Hardware Safety & Clean-Room Notice**
> - Default `firmware/q6-fw` builds (`v0.2`) execute only the proven-safe MMIO sequence (`experimental_ota_rf` / `safe_passive_rx` / `hk09_5g_phya1` / `experimental_ota_tx_1chain` are opt-in Cargo features, OFF by default).
> - All live hardware tests run strictly in volatile RAM (`tmpfs` `mount --bind`) under dual hardware/software dead-man's switch watchdogs (`scripts/router-watchdog-deploy.ps1`) with **zero Flash writes**.
> - Proprietary vendor firmware blobs (`firmware_blobs/`, `unpacked/`, `dist/`) are strictly excluded from this repository.

---

## Live Real-Silicon Bring-Up Status (QNAP 301w, IPQ8074 hw2.0, HK09 `0x0292`)

Verified live on real QNAP 301w (`IPQ8074 hw2.0`, 4x4 5 GHz QCN5054 + 4x4 2.4 GHz QCN5024 DBS, OpenWrt Linux 7.3.x `qcom_q6v5_wcss` + `ath11k_ahb` + Qualcomm `nss-wifi-drv` `wifili` + `hostapd`):

| Layer / Subsystem | Crate / Module | Status | Real-Hardware Evidence (QNAP 301w IPQ8074 hw2.0) |
| --- | --- | --- | --- |
| **TrustZone PAS MBN v3 Auth & Boot** | `ath11k-format`, `q6-fw/src/boot_asm.rs` | **Verified live** | `remoteproc0: Booting fw image IPQ8074/q6_fw.mdt` -> `q6wcss is now up` (Boot 1 & Boot 2) |
| **SMEM + TCSR Spinlocks + SMP2P** | `q6-fw/src/{smem,smp2p}.rs` | **Verified live** | Clean `smp2p-wcss` ready & stop-ack warm reload (`Attempt 1/1 PASS`, zero PIL timeouts) |
| **GLINK-SMEM + QRTR v1 + QMI WLANFW v01** | `q6-fw/src/{glink,qrtr,qmi_live}.rs` | **Verified live** | Full Boot 1 Cold-Boot-Cal (`REQUEST_MEM`, `BDF_DOWNLOAD`, `M3_INFO`, `COLD_BOOT_CAL_DONE`) + Boot 2 Mission Mode (`WLAN_CFG`, `WLAN_MODE(0)`) |
| **3-Core Rust Cortex-M3 PCSS Boot & IPC** | `m3_loader.rs`, `firmware/m3-fw/` | **Verified live** | All 3 cores (`PHYA0`, `PHYA1`, `PHYB`) booted & handshaking (`m3=a0:1/1,a1:1/1,b:1/1`, NVIC IRQ 152 `MACTX_PHY_ON` <-> `PHY_ON_ACK`) |
| **Dual-Band RFICs, PLLs & Hardware NFCal** | `ath11k-wcss-hw/src/rf_cal.rs`, `radio_hw.rs` | **Verified live** | Both physical RFICs awake (`PHYA1` QCN5054 `0x4006_0200` + `PHYB` QCN5024 `0x4005_0200`); both `SYNTH0` PLLs locked (`5250 MHz / 160 MHz` + `2412 MHz / 20 MHz`); live thermal `NFCal` (`-100 dBm` 5G, `-201 dBm` 2.4G) |
| **Dual-Band CCA & Live Air Reception** | `m3-fw/src/pcss_baseband.rs`, `umac_lmac_hw.rs` | **Verified live** | 5 GHz 160 MHz (`WMAC0` + `PHYA0+PHYA1`) `RX_CLEAR = 100.00%` unfrozen; 2.4 GHz (`WMAC2` + `PHYB`) live CCA (`64.7%` clear / `35.3%` OTA busy) |
| **Clean-Room Rust 802.11b CCK OTA RX -> Linux `mac80211`** | `m3-fw/src/pcss_baseband.rs` (`cck_rx`), `umac_lmac_hw.rs`, `radio_hw.rs`, `htc_wmi_htt.rs` | **Verified live end-to-end (`0.4rx51`/`0.4rx53`)** | Continuous unbroken OTA 2.4 GHz reception at **20–24+ fps** (`1,683+` frames / `546+ KiB`, **`FCS_ERR = 0`**, `0` WMI TLV errors, `0` `invalid pdev_id`); `iw dev phy*-ap0 scan dump` decodes up to **34 live neighbor Wi-Fi APs** and `hostapd` tracks live OTA `bss_colors_in_use: [14, 63]`; 5 GHz 160 MHz (`PHYA0+PHYA1`/`WMAC0`) runs unfrozen with live `IRQ 27`/`IRQ 170` OFDM detect & `DEMF_ERR_28 = 0` |
| **HTC, WMI-TLV, RegDB, HTT & NSS `wifili`** | `q6-fw/src/htc_wmi_htt.rs` | **Verified live** | Dual-band `AP-ENABLED` (`5 GHz 160 MHz ch36` + `2.4 GHz ch1`), `nss-wifi-drv: Wi-Fi data plane restarted`, zero WMI `-110` timeouts, zero `HT_SCAN -22` |
| **Memory-Leak Hardening (`F-01`..`F-13`)** | `q6-fw`, `ath11k-sim/tests/memleak_soak.rs` | **Verified live** | 5×100,000-iteration sim soak + live silicon dwells: Q6 heap `Δ = 0 B` (`used=145,952 B`, `free=902,624 B`, `oom=0`, `t2h_drops=0`) and Linux kernel `Slab Δ ≈ 0 kB`, thermals `28–32°C` |
| **Stage C 1-Chain `<= 10 dBm` TX & Stage D Data Plane** | `umac_lmac_hw.rs`, `txfd_tx_ini.rs`, `m3-fw` (`ota_tx_1chain`), `ath11k-sim/tests/dataplane_stage_d.rs` | **Live bring-up (`0.5tx26`) / Sim PASS** | Opt-in `-StageCTx1Chain` (`experimental_ota_tx_1chain` + `ota_tx_1chain`): strict 1-chain `<= 10 dBm` RF safety, DPD bypass, 2 ms M3 `DUALTIMER0` PA-mute watchdog, PA re-mute on stop/shutdown; live QNAP 301w verified `HWSCH -> PDG -> TXPCU -> CRYPTO -> Ring A/B` (`0× invalid msdu_id`, `28.9–32.4°C`, `ΔQ6_heap = 0`); Stage D `RXOLE` dynamic FP / `TCL`/`TQM`/`REO`/`WBM`/`CRYPTO` + `nss-wifi-drv` verified in `dataplane_stage_d` sim; remaining work: multi-symbol OFDM L-SIG (`sym 2+`) & `TXDMA` MXI fetch trigger |

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------+
|  crates/ath11k-cli  (binary: `ath11k-fw`)                                   |
|  Subcommands: inspect | verify | unpack | pack-board | pack-mdt | boot-sim  |
+-------------------+-----------------------------+---------------------------+
                    |                             |
          +---------+---------+         +---------+---------+
          v                   v         v                   v
+-------------------+ +---------------+ +-------------------------------------+
| ath11k-format     | | ath11k-wcss-hw| | ath11k-ipq-fw (#![no_std])          |
| (#![no_std])      | | (#![no_std])  | | - IPQ8074 hw2.0 & IPQ6018 hw1.0 HW  |
| - board-2.bin TLV | | - Verified RE | | - PIL Boot SM (M3 -> Q6 -> QMI)     |
| - ELF32/64 & MBN  | |   MMIO/CE/HAL | | - QMI WLANFW v01 & chunked BDF      |
|   v3/v5/v6 hashes | | - RF/Cal/DPD  | | - HAL SRNG & 12-pipe Copy Engine    |
| - Split .mdt/.bXX | | - UMAC/LMAC   | | - HTC EP0, WMI-TLV, HTT/DP engine   |
+-------------------+ +---------------+ +------------------+------------------+
                                                           | linked into
                                                           v
+-----------------------------------+   +-------------------------------------+
|  firmware/m3-fw (Cortex-M3 Thumb2)|   |  firmware/q6-fw (Hexagon QDSP6v55)  |
|  - 256-entry NVIC vector table    |   |  - EVB VLIW jump table & boot asm   |
|  - PDMEM +0x480 PCSS IPC rings    |   |  - SMEM/TCSR + SMP2P + GLINK-SMEM   |
|  - TXFD PHY_ON/OFF + CCK RX engine|   |  - QRTR v1 + live QMI WLANFW v01    |
|  - PCSS_DMAC1 -> ROBE -> AMPI     |   |  - WCSS power/clocks + HW CE DMA    |
+-----------------------------------+   |  - 3-PHY M3 loader + RF/Cal + LMAC  |
                                        |  - Live HTC / WMI-TLV / HTT / AP    |
                                        +-------------------------------------+
```

---

## Workspace Layout

```text
.
├── Cargo.toml                        # Workspace manifest (resolver = "2", excludes firmware/*)
├── rust-toolchain.toml               # Required Rust components & thumbv7m-none-eabi target
├── crates/
│   ├── ath11k-format/                # Binary format parser, verifier, reassembler, MDT/MBN & board packer
│   ├── ath11k-ipq-fw/                # no_std IPQ8074/IPQ6018 firmware protocol stack & host simulator
│   ├── ath11k-wcss-hw/               # no_std IPQ8074/IPQ6018 WCSS MMIO/CE/SRNG/RF/Cal/UMAC/LMAC drivers
│   ├── ath11k-sim/                   # Local WCSS safety simulator, 802.11ax OTA sim, soak tests & ELF auditor
│   └── ath11k-cli/                   # `ath11k-fw` CLI binary & integration tests
├── firmware/
│   ├── targets/                      # Custom rustc target spec (`hexagonv55-unknown-none-elf.json`)
│   ├── m3-fw/                        # Bare-metal ARM Cortex-M3 PCSS firmware
│   └── q6-fw/                        # Bare-metal Qualcomm Hexagon QDSP6v55 firmware
├── scripts/
│   ├── build-and-pack-firmware.ps1   # GNU-toolchain build, pack-mdt, pack-board, verify & boot-sim
│   └── router-watchdog-deploy.ps1    # RAM-only tmpfs mount-bind deploy with dual dead-man's switch watchdog
└── docs/                             # Clean-room hardware RE manuals & audit reports (15 docs)
```

---

## Documentation Index

| Document | Topic |
| --- | --- |
| [docs/load-and-deploy.md](docs/load-and-deploy.md) | Build, pack, live hardware results, RAM-only OpenWrt deploy & Secure Boot |
| [docs/memory-leak-audit.md](docs/memory-leak-audit.md) | Full Q6/M3/Host memory-leak audit (`F-01`..`F-13`) & soak verification |
| [docs/ipq8074-wcss-re-map.md](docs/ipq8074-wcss-re-map.md) | Verified IPQ8074 WCSS MMIO register map, CE/SRNG, M3 & BDF schema |
| [docs/ipq8074-rf-cal-re.md](docs/ipq8074-rf-cal-re.md) | Iron2G/QCN5024/QCN5054 RFA/PLL/OLPC/RXDCO/DPD/BDF calibration manual |
| [docs/ipq8074-phya0-rfa-re.md](docs/ipq8074-phya0-rfa-re.md) | HK09 5 GHz `PHYA0+PHYA1` coupled mode & QCN5054 RFIC bring-up |
| [docs/ipq8074-m3-pcss-re.md](docs/ipq8074-m3-pcss-re.md) | Q6 -> Cortex-M3 `PCSS_DMAC0` loader, 256-vector NVIC & IPC ring spec |
| [docs/ipq8074-adc-rxtd-re.md](docs/ipq8074-adc-rxtd-re.md) | `WL_ADC`, `PMM_PLL_B`, `NFCal` & `RXTD` CCA/preamble pipeline |
| [docs/ipq8074-m3-demf-rx-re.md](docs/ipq8074-m3-demf-rx-re.md) | Cortex-M3 `PCSS_DMAC1/2/3`, `ROBE` & `DEMF` CCK/OFDM RX architecture |
| [docs/ipq8074-m3-tx-and-5g-cca-re.md](docs/ipq8074-m3-tx-and-5g-cca-re.md) | 5 GHz 160 MHz CCA unfreeze, OFDM RX spec & `TXFD`/`TXTD` TX pipeline |
| [docs/ipq8074-lmac-umac-re.md](docs/ipq8074-lmac-umac-re.md) | UMAC (`TQM`/`TCL`/`REO`/`WBM`/`RXDMA`), LMAC (`WMAC0..2`) & WMI/HTT |
| [docs/ipq8074-tx-data-plane-re.md](docs/ipq8074-tx-data-plane-re.md) | Mgmt/Data TX, `HTT_H2T_SRING_SETUP`, `RXDMA0` & `REO` data-plane spec |
| [docs/ipq8074-safe-rx-tx-re.md](docs/ipq8074-safe-rx-tx-re.md) | Hardware safety invariants, brownout prevention & safe RX/TX staging |
| [docs/ipq8074-ota-txrx-re.md](docs/ipq8074-ota-txrx-re.md) | End-to-end 802.11ax OTA TX/RX bring-up notes |
| [docs/firmware-inventory.md](docs/firmware-inventory.md) | Ground-truth binary layout of IPQ8074/IPQ6018 split firmware images |
| [docs/unpacked-analysis.md](docs/unpacked-analysis.md) | Analysis of MBN v3/v6 headers, BDF tables & `boot-sim` runs |

---

## Building & Testing

### Prerequisites (Windows — GNU Toolchain, No MSVC)

Install the Rust GNU toolchain (bundled `rust-mingw`, no Visual Studio / MSVC required):

```powershell
rustup toolchain install stable-x86_64-pc-windows-gnu `
  -c rust-src -c clippy -c llvm-tools -c rustfmt `
  -t thumbv7m-none-eabi
rustup override set stable-x86_64-pc-windows-gnu
```

### Build, Lint & Test

```powershell
# Strict clippy (0 warnings)
cargo clippy --workspace --all-targets -- -D warnings

# Run full workspace unit, OTA simulation & memory-leak soak test suite
cargo test --workspace

# Verify #![no_std] builds of core crates
cargo check -p ath11k-format --no-default-features
cargo check -p ath11k-ipq-fw --no-default-features
cargo check -p ath11k-wcss-hw --no-default-features

# End-to-end bare-metal M3 + Hexagon Q6 build, pack, verify & boot-sim
# (Requires unpacked board BDF files under unpacked/IPQ8074/hw2.0/board)
.\scripts\build-and-pack-firmware.ps1
```

### Safe RAM-Only Router Testing (OpenWrt IPQ8074)

```powershell
# Deploy strictly in volatile tmpfs RAM with 90s dual dead-man's switch watchdog
.\scripts\router-watchdog-deploy.ps1 `
  -RouterHost 192.168.31.1 `
  -LocalDistDir dist\IPQ8074\hw2.0 `
  -WatchdogTimeoutSec 90

# Instant rollback to untouched factory Flash firmware
.\scripts\router-watchdog-deploy.ps1 -RouterHost 192.168.31.1 -Rollback
```

---

## Roadmap

1. **Complete 2.4 GHz 802.11b RX -> Linux `ath11k`**: Unblock `WMAC2 RXPCU -> RXOLE -> RXDMA0 FW_DEST -> WMI_MGMT_RX_EVENTID` drain.
2. **Dual-Band 802.11a/g/n/ac/ax OFDM RX**: Implement M3 6-IRQ `PCSS_DMAC2/3` OFDM RX on both 2.4 GHz and 5 GHz 160 MHz.
3. **Calibrated Dual-Band TX & Crypto**: Safe low-power 1-chain -> calibrated BDF multi-chain Beacon/Probe/Auth/Assoc TX + CCMP-128/GCMP-256 hardware crypto.
4. **Full Host/NSS Data Plane & Long Soak**: End-to-end `TCL`/`TQM`/`REO`/`WBM` + `nss-wifi-drv` bridging to `br-lan` with sustained zero-leak verification.

---

## Contributing & Security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Please review [SECURITY.md](SECURITY.md) for hardware/RF safety requirements.

## License

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
