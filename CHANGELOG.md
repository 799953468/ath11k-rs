# Changelog

All notable changes to `ath11k-rs` are documented in this file.

## [Unreleased]

### Added
- **Unified Stage B (`0.4rx53`) + Opt-In Stage C (`0.5tx26`) + Stage D Data-Plane Architecture**:
  - **Stage B Dual-Band Passive RX (`0.4rx53`, Zero-PA)**: Upgraded 2.4 GHz CCK streaming to **34 live neighbor BSSs** (`0 FCS err`, `ΔQ6_heap = 0`, `28–31°C`), fixed `HT_SCAN -22`, kept 5 GHz 160 MHz (`PHYA0+PHYA1`/`WMAC0`) unfrozen with live `IRQ 27`/`IRQ 170` OFDM detection (`DEMF_ERR_28 = 0x00`), zero-read `DEMFRONT` fast paths, 8-byte QWORD DMA alignment guards, and clean `0× invalid msdu_id` `dmesg`.
  - **Opt-In Stage C 1-Chain `<= 10 dBm` TX (`-StageCTx1Chain`, `0.5tx26`)**: Added `crates/ath11k-wcss-hw/src/txfd_tx_ini.rs`, `HWSCH`/`PDG`/`TXPCU`/`TXDMA`/`TXOLE`/`CRYPTO` LMAC TX setup, M3 `ota_tx_1chain` (`PCSS_DMAC0`, 2 ms `DUALTIMER0` PA-mute watchdog, PA re-mute on stop/shutdown, strict 1-chain `0x01` + `<= 10 dBm` + DPD bypass), and live TXDMA/MXI/TXOLE hardware X-rays verified ice-cold (`28.9–32.4°C`, `ΔQ6_heap = 0`) on QNAP 301w.
  - **Stage D Data Plane & Security**: Added `RXOLE` dynamic `FP` routing, `TCL`/`TQM`/`REO`/`WBM`/`CRYPTO` plumbing, `HTT_H2T_PPDU_STATS_CFG`, `WMI_MGMT_TX_COMPLETION_EVENTID`, and `crates/ath11k-sim/tests/dataplane_stage_d.rs`.
- **GNU Toolchain Default (`rust-toolchain.toml`)**: Switched Windows host compilation to `stable-x86_64-pc-windows-gnu` (`rustc 1.101.0`, bundled `rust-mingw`, no MSVC dependency).
- **End-to-End 2.4 GHz Over-the-Air 802.11b RX into Linux `ath11k` / `mac80211` / `hostapd` (`0.4rx10h`, QNAP 301w IPQ8074 hw2.0)**:
  - All 3 Rust Cortex-M3 PCSS cores (`PHYA0`, `PHYA1`, `PHYB`) booting and completing `WMAC <-> M3 (NVIC IRQ 152) <-> PHY` `PHY_ON` handshakes.
  - Both RFICs awake (`PHYA1` QCN5054 `0x4006_0200` on 5 GHz 160 MHz + `PHYB` QCN5024 `0x4005_0200` on 2.4 GHz), both `SYNTH0` PLLs locked, live hardware `NFCal` (`-100 dBm` 5 GHz / `-198 dBm` 2.4 GHz).
  - 5 GHz 160 MHz (`PHYA0+PHYA1` + `WMAC0`, ch36 `5180/5250 MHz`) full-rate CCA unfrozen (`RX_CLEAR = 100.00%`).
  - Complete end-to-end 2.4 GHz 802.11b OTA RX pipeline: `PHYB` -> Rust Cortex-M3 CCK (`IRQ 35/25/32` + `PCSS_DMAC1`) -> `ROBE` -> `AMPI` -> `WMAC2 RXPCU` -> `RXOLE` (all 20 ring-sel/buf-sel dwords, Mgmt-only Ring 1) -> `RXDMA0` (4 FW SRNGs: `LOCAL_PKT`, `LOCAL_LINK_DESC`, `LOCAL_STATUS`, `FW_DEST`) -> Rust Hexagon Q6 `WMI_MGMT_RX_EVENTID` -> Linux `ath11k.ko` -> `ieee80211_rx_irqsafe` -> `cfg80211`/`hostapd`.
  - Live verified at 22+ fps continuous streaming (`1,021+` frames / `263 KiB`, `FCS_ERR = 0`, `43+` full ring wraps, `0` WMI TLV errors, `0` `invalid pdev_id`): `iw dev scan dump` decodes real live neighbor APs (`ChinaNet-ws7A` Wi-Fi 6 HE BSS Color 14, `Xiaomi_454D`, `TP-LINK_29B4`) and `hostapd` tracks live `bss_colors_in_use: [14, 63]`, with Q6 heap `Δ = 0 B` and Linux `Slab Δ = 0 kB`.
- **Full Memory-Leak Audit & Fixes (`F-01`..`F-13`, `docs/memory-leak-audit.md`)**:
  - 5×100,000-iteration local soak tests (`crates/ath11k-sim/tests/memleak_soak.rs`) + live 217-second silicon soak confirming `Δ = 0 B` Q6 heap growth (`oom = 0`, `t2h_drops = 0`).
- **RAM-Only Dual-Watchdog Deploy Script (`scripts/router-watchdog-deploy.ps1`)**:
  - Automated `tmpfs` bind-mount deployment, OpenWrt HW + detached SW dead-man's switch watchdog, 6-port wired link check, Flash SHA-256 verification, and one-command `-Rollback`.
- **Comprehensive Clean-Room RE Documentation (`docs/`)**:
  - 15 technical manuals covering WCSS MMIO, RF/Cal, PCSS M3, LMAC/UMAC, ADC/RXTD, DEMF/ROBE RX, TX/Data-Plane, and Memory-Leak Audit.

## [0.2.0] - 2026-12-24

### Added
- Proven-safe default IPQ8074 hw2.0 (`WLAN.HK.RUST.Q6.IPQ8074-0.2`) and IPQ6018 hw1.0 bare-metal Hexagon QDSP6v55 + ARM Cortex-M3 firmware images.
- End-to-end live hardware bring-up on QNAP 301w IPQ8074 hw2.0: TrustZone PAS MBN v3 auth, SMEM/SMP2P, GLINK-SMEM, QRTR v1, QMI WLANFW v01 (Boot 1 Cold-Boot-Cal + Boot 2 Mission Mode), CE DMA, HTC, WMI-TLV, RegDB, HTT/NSS `wifili` data-plane registration, and `hostapd` `AP-ENABLED`.
- Pure-Rust local WCSS hardware-safety simulator (`crates/ath11k-sim`) with 10+ safety gates and ELF binary safety auditor.
- Split ELF/MBN v3 & v6 packer, verifier, unpacker, and `board-2.bin` CLI (`crates/ath11k-cli`, `crates/ath11k-format`).
