# Security & Hardware Safety Policy

## Hardware & RF Safety Notice

`ath11k-rs` targets bare-metal wireless SoC coprocessors (Qualcomm IPQ8074 / IPQ6018 Hexagon QDSP6v55 & ARM Cortex-M3 PCSS). Incorrect MMIO, clock, PLL, or uncalibrated PA/RF register sequences can cause SoC bus stalls, brownouts, thermal stress, or out-of-spec RF emissions.

To protect hardware during development and testing:

1. **Local Simulation Safety Gates (`crates/ath11k-sim`)**: Every new RF/clock/DMA/PA sequence must pass local bus and safety-gate tests before touching real hardware.
2. **RAM-Only Deployment (`scripts/router-watchdog-deploy.ps1`)**: Real-device tests mount firmware strictly in volatile `tmpfs` via `mount --bind` and never modify `/rom`, `/overlay`, or Flash partitions. Rebooting always restores untouched factory firmware.
3. **Dual Dead-Man's Switch Watchdog**: Router deploys arm both the hardware `/dev/watchdog` and a detached auto-reboot timer prior to `unbind`/`bind` so any link loss automatically recovers the device.
4. **Opt-In Experimental Features**: Uncalibrated or active-TX code paths remain disabled by default behind explicit Cargo features.

## Reporting a Vulnerability or Hardware-Safety Bug

If you discover a memory-safety issue, DMA boundary bug, or hardware-safety hazard in `ath11k-rs`, please open a GitHub Security Advisory or issue on [github.com/799953468/ath11k-rs](https://github.com/799953468/ath11k-rs/issues) with reproduction details and target hardware revision.
