# `ath11k-m3-fw` — Bare-Metal ARM Cortex-M3 Firmware

Standalone `#![no_std]` `#![no_main]` ARM Cortex-M3 (`thumbv7m-none-eabi`) Rust firmware for Qualcomm IPQ8074 (`hw2.0`) and IPQ6018 (`hw1.0`) ath11k Wi-Fi subsystems.

## Memory Map

| Region / Symbol | IPQ8074 (`hw2.0`) | IPQ6018 (`hw1.0`) |
| --- | --- | --- |
| Internal SRAM | `0x0000_0000 .. 0x0005_0000` (320 KiB) | `0x0000_0000 .. 0x0004_8000` (288 KiB) |
| `.vector_table` (64 entries, padded to `0x400`) | `0x0000_0000` | `0x0000_0000` |
| Initial SP (`VECTOR_TABLE[0]`) | `0x0004_FFF0` | `0x0004_7FF0` |
| `Reset_Handler` (`.text.reset`, Thumb entry) | `0x0000_0400` (`0x0000_0401`) | `0x0000_0400` (`0x0000_0401`) |
| `.m3_mailbox` (Shared IPC & Telemetry) | `0x0004_0000` | `0x0003_8000` |

## Build Commands

```powershell
# Build IPQ8074 (hw2.0) M3 ELF
cargo build --manifest-path firmware/m3-fw/Cargo.toml --release --target thumbv7m-none-eabi
Copy-Item firmware/m3-fw/target/thumbv7m-none-eabi/release/ath11k-m3-fw firmware/m3-fw/out/m3_fw_ipq8074.elf

# Build IPQ6018 (hw1.0) M3 ELF
cargo build --manifest-path firmware/m3-fw/Cargo.toml --release --target thumbv7m-none-eabi --no-default-features --features ipq6018
Copy-Item firmware/m3-fw/target/thumbv7m-none-eabi/release/ath11k-m3-fw firmware/m3-fw/out/m3_fw_ipq6018.elf
```
