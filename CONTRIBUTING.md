# Contributing to `ath11k-rs`

Thank you for your interest in contributing to `ath11k-rs`!

## Clean-Room & Licensing Policy

- **No proprietary vendor binaries**: Do **not** commit Qualcomm stock firmware blobs (`q6_fw.*`, `m3_fw.*`, `board-2.bin`, `firmware-2.bin`, or unpacked dumps under `firmware_blobs/`, `unpacked/`, or `dist/`).
- All code and documentation contributed to this repository must be original clean-room Rust / Markdown licensed under `MIT OR Apache-2.0`.

## Toolchain & Build Environment

On Windows, this repository is pinned to the **GNU** Rust toolchain (`stable-x86_64-pc-windows-gnu`, no MSVC required) via `rust-toolchain.toml`:

```powershell
# Verify active toolchain (automatically selects GNU from rust-toolchain.toml)
rustup show active-toolchain
rustc -vV
```

On Linux/macOS, install `rust-src`, `clippy`, `llvm-tools`, `rustfmt`, and the `thumbv7m-none-eabi` target.

## Required Local Verification Before Submitting a PR

1. **Strict Clippy (0 warnings)**:
   ```powershell
   cargo clippy --workspace --all-targets -- -D warnings
   ```
2. **Workspace Unit, Simulation & Soak Tests**:
   ```powershell
   cargo test --workspace
   ```
3. **`#![no_std]` Checks**:
   ```powershell
   cargo check -p ath11k-format --no-default-features
   cargo check -p ath11k-ipq-fw --no-default-features
   cargo check -p ath11k-wcss-hw --no-default-features
   ```
4. **Bare-Metal Cortex-M3 Firmware Checks**:
   ```powershell
   Push-Location firmware/m3-fw
   cargo clippy --target thumbv7m-none-eabi --no-default-features --features ipq8074 -- -D warnings
   cargo clippy --target thumbv7m-none-eabi --no-default-features --features ipq8074,cck_rx -- -D warnings
   cargo clippy --target thumbv7m-none-eabi --no-default-features --features ipq6018 -- -D warnings
   Pop-Location
   ```

## Engineering & Hardware Safety Rules

- **No `.unwrap()` / `.expect()`** in production library or firmware `src/` code.
- **No `memw_locked` / `memd_locked`** instructions in compiled Hexagon Q6 ELFs (verified by `ath11k-sim` binary auditor).
- **Default build safety**: Keep `dist/IPQ8074/hw2.0/` default `v0.2` safe; gate experimental RF/RX/TX features behind explicit Cargo features (`safe_passive_rx`, `hk09_5g_phya1`, `experimental_ota_rf`, `experimental_ota_tx_1chain`).
- **RAM-only router testing**: Always test on hardware via `scripts/router-watchdog-deploy.ps1` using volatile `tmpfs` `mount --bind` and dual hardware/software dead-man's switch watchdogs. Never write experimental images to router Flash.
