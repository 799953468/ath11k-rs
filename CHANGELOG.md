# Changelog

All notable changes to `ath11k-rs` are documented in this file.

## [Unreleased]

### Added
- **GNU Toolchain Default (`rust-toolchain.toml`)**: Switched Windows host compilation to `stable-x86_64-pc-windows-gnu` (`rustc 1.101.0`, bundled `rust-mingw`, no MSVC dependency).
- **Live Dual-Band Passive RX & 802.11b CCK Demodulation (`0.4rx9y`, QNAP 301w IPQ8074 hw2.0)**:
  - All 3 Rust Cortex-M3 PCSS cores (`PHYA0`, `PHYA1`, `PHYB`) booting and completing `WMAC <-> M3 (NVIC IRQ 152) <-> PHY` `PHY_ON` handshakes.
  - Both RFICs awake (`PHYA1` QCN5054 `0x4006_0200` on 5 GHz 160 MHz + `PHYB` QCN5024 `0x4005_0200` on 2.4 GHz), both `SYNTH0` PLLs locked, live hardware `NFCal` (`-100 dBm` 5 GHz / `-201 dBm` 2.4 GHz).
  - 5 GHz 160 MHz (`PHYA0+PHYA1` + `WMAC0`, ch36 `5180/5250 MHz`) full-rate CCA unfrozen (`RX_CLEAR = 100.00%`).
  - Clean-room Rust Cortex-M3 802.11b CCK RX engine (`IRQ 35` / `IRQ 25` / `IRQ 32` + `PCSS_DMAC1 ch 4..7` -> `ROBE` -> `AMPI` -> `WMAC2 RXPCU`) decoding live over-the-air 802.11b frames (Beacons `0x0080`, Probe Reqs `0x0040`, Probe Resps `0x0850`, RTS `0x00B4`, Auth `0x08B0`, ACK `0x00D4`) at ~25–30 PPDUs/sec with `WMAC2 + 0x0D15C` accepting `FCS_ERR = 0` MPDUs.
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
