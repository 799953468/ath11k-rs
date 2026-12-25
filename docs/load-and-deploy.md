# Building, Packing, Loading & Deploying Bare-Metal Rust `ath11k` Firmware

This guide documents the end-to-end pipeline that compiles the standalone bare-metal Rust firmware images (`firmware/m3-fw` for ARM Cortex-M3 and `firmware/q6-fw` for Qualcomm Hexagon QDSP6v55), packs them into Qualcomm Split ELF/MBN format alongside `board-2.bin`, and deploys them onto Linux / OpenWrt targets running `qcom_q6v5_wcss` (`remoteproc`), `ath11k_ahb`, and Qualcomm NSS (`wifili`).

---

## 1. Ready-to-Load `dist/` Layout

Running [`scripts/build-and-pack-firmware.ps1`](../scripts/build-and-pack-firmware.ps1) builds both bare-metal targets from source, packs them with `ath11k-fw pack-mdt` and `ath11k-fw pack-board`, and populates two loadable directories:

### `dist/IPQ8074/hw2.0/` (Hawkeye — MBN v3 Unsigned, SHA-256)

| File | Size (bytes) | Description |
| --- | ---: | --- |
| `m3_fw.mdt` | 284 | ELF32 LE (`EM_386=3`, `e_entry=0x00000401`, 3 PHDRs) + MBN v3 SHA-256 hash segment (`b00 \|\| b01`) |
| `m3_fw.b00` | 148 | ELF32 header + 3 program headers (`phdr[0]` flags `0x07000000`) |
| `m3_fw.b01` | 136 | 40 B MBN v3 header + 3 × 32 B SHA-256 digests (`hash_seg_vaddr = 0x4b050000`) |
| `m3_fw.b02` | 327,680 | 320 KiB flat ARM Cortex-M3 SRAM image extracted from `m3_fw_ipq8074.elf` (`DDR = 0x4b000000`, 256-vector PCSS NVIC, `pcss_ipc` + `pcss_baseband`, `SP = 0x0004fff0`, `Reset = 0x00000401`) |
| `m3_fw.flist` | 165 | CRLF build-relative PIL segment list (`build/ms/bin/8074.wlanfw.eval_v2/PIL_IMAGES/m3_fw.b00..b02`) |
| `q6_fw.mdt` | 476 | ELF32 LE (`EM_HEXAGON=164`, `e_flags=0x5`, `e_entry=0x4b100000`, 6 PHDRs) + MBN v3 SHA-256 (`b00 \|\| b01`) |
| `q6_fw.b00` | 244 | ELF32 header + 6 program headers (`phdr[0]` flags `0x07000000`) |
| `q6_fw.b01` | 232 | 40 B MBN v3 header + 6 × 32 B SHA-256 digests (`hash_seg_vaddr = 0x4b24c000`, seg 1 & BSS seg 5 zero-hashed) |
| `q6_fw.b02` | 149,152 | `.text` (`R-X` @ `0x4b100000`): Hexagon v55 EVB jump table + `_q6_reset` + SMEM/SMP2P/GLINK/QRTR/QMI + WCSS power/clocks + M3 PCSS loader + RF/Cal/UMAC/LMAC bring-up + HW CE DMA + full `hostapd` HTC/WMI-TLV/HTT engine |
| `q6_fw.b03` | 12,032 | `.rodata` (`R--` @ `0x4b125000`): constants + `QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.Q6.IPQ8074-0.1.0` |
| `q6_fw.b04` | 16 | `.data` (`RW-` @ `0x4b128000`): initialized boot marker |
| *(seg 5 BSS)* | *(omitted)* | `.bss` (`RW-` NOLOAD @ `0x4b129000`, `p_filesz=0`): `Q6_SHM_CONTROL` + 1 MiB heap + 128 KiB stack (runtime CE DMA pools live outside TZ XPU at `0x4b900000..0x4b940c80`; AST/peer/beacon/FES scratch at `0x4b948000..0x4b97ffff`) |
| `q6_fw.flist` | 275 | CRLF PIL segment list (`q6_fw.b00..b04`, omitting BSS `.b05`) |
| `board-2.bin` | 1,442,536 | Byte-identical repacked IPQ8074 `board-2.bin` (11 BDF entries) |

### `dist/IPQ6018/hw1.0/` (Cypress — MBN v6 Dev/Unsigned by default, SHA-384)

| File | Size (bytes) | Description |
| --- | ---: | --- |
| `m3_fw.mdt` | 460 | ELF32 LE (`EM_386=3`, `e_entry=0x00000401`, 3 PHDRs) + MBN v6 SHA-384 hash segment (`b00 \|\| b01`) |
| `m3_fw.b00` | 148 | ELF32 header + 3 program headers |
| `m3_fw.b01` | 312 | 48 B MBN v6 header + 120 B OEM metadata + 3 × 48 B SHA-384 digests (`hash_seg_vaddr = 0x4ab48000`) |
| `m3_fw.b02` | 294,912 | 288 KiB flat ARM Cortex-M3 SRAM image extracted from `m3_fw_ipq6018.elf` (`DDR = 0x4ab00000`, `SP = 0x00047ff0`, `Reset = 0x00000401`) |
| `m3_fw.flist` | 156 | CRLF PIL segment list (`build/ms/bin/6018.wlanfw.eval/PIL_IMAGES/m3_fw.b00..b02`) |
| `q6_fw.mdt` | 700 | ELF32 LE (`EM_HEXAGON=164`, `e_flags=0x5`, `e_entry=0x4ac00000`, 6 PHDRs) + MBN v6 SHA-384 (`b00 \|\| b01`) |
| `q6_fw.b00` | 244 | ELF32 header + 6 program headers |
| `q6_fw.b01` | 456 | 48 B MBN v6 header + 120 B OEM metadata + 6 × 48 B SHA-384 digests (`hash_seg_vaddr = 0x4ad44000`) |
| `q6_fw.b02` | 117,856 | `.text` (`R-X` @ `0x4ac00000`): Hexagon v55 EVB jump table + `_q6_reset` + SMEM/SMP2P/GLINK/QRTR/QMI + WCSS power/clocks + HW CE DMA + HTC/WMI-TLV/HTT engine |
| `q6_fw.b03` | 9,792 | `.rodata` (`R--` @ `0x4ac1d000`): constants + `QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.Q6.IPQ6018-0.1.0` |
| `q6_fw.b04` | 16 | `.data` (`RW-` @ `0x4ac20000`): initialized boot marker |
| *(seg 5 BSS)* | *(omitted)* | `.bss` (`RW-` NOLOAD @ `0x4ac21000`, `p_filesz=0`, `p_memsz=0x122110`): `Q6_SHM_CONTROL` + 1 MiB heap + 128 KiB stack |
| `q6_fw.flist` | 260 | CRLF PIL segment list (`q6_fw.b00..b04`, omitting BSS `.b05`) |
| `board-2.bin` | 787,208 | Byte-identical repacked IPQ6018 `board-2.bin` (12 BDF entries) |

---

## 2. Live Real-Hardware Verification Results (QNAP 301w, IPQ8074 hw2.0)

Tested live on a **QNAP 301w** (`IPQ8074 hw2.0`, OpenWrt / Linux `7.3.9`) using a safe tmpfs bind-mount over `/lib/firmware/IPQ8074` (leaving flash untouched) and binding `c000000.wifi` to `ath11k_ahb`.

### End-to-End Live Bring-Up Sequence Verified on Silicon

1. **TrustZone PAS MBN v3 Authentication & Hexagon Q6 Boot**: `qcom_q6v5_wcss` loaded `q6_fw.mdt` (`476` B) + `.b02/.b03/.b04`, passed TZ PAS SHA-256 verification, and booted our Rust Hexagon v55 image (`0` `memw_locked`/`memd_locked` instructions).
2. **SMEM + TCSR Spinlocks + SMP2P + GLINK-SMEM + QRTR v1 + QMI WLANFW v01**:
   - **Boot 1 (Cold-Boot Calibration)**: `SMP2P ready` -> `GLINK-SMEM` (`478/479/480`, `0x0cd8_5000 = BIT(11)`) -> `"IPCRTR"` QRTR v1 -> `IND_REGISTER` -> `HOST_CAP` -> `REQUEST_MEM_IND` (BDF `0x40000` & CALDB `0x480000`) -> `RESPOND_MEM` -> `FW_MEM_READY_IND` -> `TARGET_CAP` (`chip_id=0x0, board_id=0xff, fw_version=0x290b84a5, fw_build_id=WLAN.HK.RUST.Q6.IPQ8074-0.1.0`) -> `BDF_DOWNLOAD` -> `M3_INFO` -> `FW_INIT_DONE_IND` -> `WLAN_MODE(7 COLD_BOOT)` -> `COLD_BOOT_CAL_DONE_IND` -> clean `SMP2P stop-ack` warm reboot.
   - **Boot 2 (Mission Mode)**: Repeats SMEM/SMP2P/GLINK/QRTR/QMI -> `WLAN_CFG` -> `WLAN_MODE(0 NORMAL)` -> WCSS power/clock/reset/ACMT bring-up (`wcss_pwr.rs`).
3. **Dual-PHY Rust Cortex-M3 PCSS Boot, RF/PLL Probe, & UMAC/LMAC Bring-Up (`m3_loader.rs`, `radio_hw.rs`)**:
   - In Boot 2 before `TARGET_CAP_RESP`, Q6 loads our Rust 256-vector `m3_fw.b02` (`327,680` B) via `PCSS_DMAC0` into both `PHYA0` (`0x0c40_0000`) and `PHYB` (`0x0c80_0000`), releases M3 reset, observes `PDMEM+0x488` alive, completes Ring 0/1 inline IPC ping (`0xa6a6`), and embeds live silicon telemetry in `fw_build_id`:
     `WLAN.HK.RUST.Q6.IPQ8074-0.2 m3=a0:1/1,b:1/1 rf=a0:0xdeadc0de,b:0x40050200 pll=1/0` (confirming BOTH Rust M3 cores booted & handshook, live QCN5024 2.4 GHz Iron v2.00 RFIC readback `0x40050200`, and `PLL_A` locked).
   - TrustZone PAS XPU-protects Q6 ELF `PT_LOAD` segments against WFSS/CE AXI DMA writes. Placing IPQ8074 `CeDmaPools` at **`0x4b90_0000..0x4b94_0c80`** and UMAC/LMAC scratch buffers (AST `0x4b94_8000`, peer table `0x4b95_8000`, beacon templates `0x4b96_0000`, mgmt/FES rings `0x4b97_0000..0x4b97_ffff`) inside the un-XPU-protected DDR window enables clean hardware DMA and `TCL`/`TQM`/`REO`/`WBM`/`WMAC0..1` initialization.
4. **Live HTC -> WMI-TLV -> RegDB -> HTT -> NSS `wifili` -> Linux `mac80211` -> `hostapd` `AP-ENABLED`**:
   - Completed `HTC_READY` + 4× `CONNECT_SERVICE` + `SETUP_COMPLETE_EX` -> `WMI_SERVICE_READY` + `WMI_SERVICE_READY_EXT` + `WMI_INIT` -> `WMI_READY` + `WMI_REG_CHAN_LIST_CC_EVENTID` (eliminating `failed to receive default regd during init`) + `WMI_UPDATE_STATS_EVENTID` (`0x0001_d004`, zero `-110` stats timeouts) + `HTT_VERSION_CONF` + 12× `SRING_SETUP`.
   - Qualcomm `nss-wifi-drv` initialized `tcl0..2`, `reo0..3`, `radio 0/1 rxdma` and logged `Wi-Fi data plane restarted`.
   - Linux `mac80211`/`cfg80211` registered **both 4×4 Wi-Fi 6 radios** (`02:80:74:52:55:54` 5 GHz HE160 & `02:80:74:52:55:55` 2.4 GHz HE40).
   - Live `hostapd` AP bring-up on the 2.4 GHz radio (`iw phy <phy_2g> interface add rust-ap0 type __ap` + `hostapd`):
     - Reached **`rust-ap0: AP-ENABLED`** (`<BROADCAST,MULTICAST,UP,LOWER_UP> state UP`, SSID `RUST-ATH11K-TEST`, channel 6 `2437 MHz`, 20 MHz) with **zero WMI TLV errors** and NSS `wifili` offload active (`vdev 0 on radio 1 is interface 34`, `peer 02:80:74:52:55:55: id 1 ast_idx 1`).
   - Zero crashes, zero AXI SErrors, zero watchdog trips (`wdog = 0`), zero fatal interrupts, and clean unbind/rebind rollback back to stock firmware.

---

## 3. Rebuilding & Packing From Source

### Prerequisites

```powershell
rustup target add thumbv7m-none-eabi
rustup component add rust-src llvm-tools
```

### One-Command Pipeline

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/build-and-pack-firmware.ps1
```

To inject an OEM signature, certificate chain, and metadata into the IPQ6018 MBN v6 hash segments:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/build-and-pack-firmware.ps1 `
    -Ipq6018Q6Sig path\to\q6_oem_sig.bin `
    -Ipq6018Q6Cert path\to\q6_oem_cert_chain.der `
    -Ipq6018Q6Metadata path\to\q6_oem_metadata.bin `
    -Ipq6018M3Sig path\to\m3_oem_sig.bin `
    -Ipq6018M3Cert path\to\m3_oem_cert_chain.der `
    -Ipq6018M3Metadata path\to\m3_oem_metadata.bin
```

### Local Verification & Simulation Before Flashing

```powershell
# Verify MBN SHA-256/SHA-384 segment hashes + ELF reassembly + board-2.bin round-trip
target\release\ath11k-fw.exe verify dist/IPQ8074/hw2.0
target\release\ath11k-fw.exe verify dist/IPQ6018/hw1.0

# Run full Boot -> QMI -> BDF -> HTC -> WMI -> HTT/DP simulation against dist/
target\release\ath11k-fw.exe boot-sim --target ipq8074 --fw-dir dist/IPQ8074/hw2.0
target\release\ath11k-fw.exe boot-sim --target ipq6018 --fw-dir dist/IPQ6018/hw1.0
```

---

## 4. Deploying & Loading on Linux / OpenWrt Hardware

> **Recommended Safe Test Pattern**: On OpenWrt routers, copy `dist/IPQ8074/hw2.0/*` into `/tmp/rust_fw/` and `mount --bind /tmp/rust_fw /lib/firmware/IPQ8074` before rebinding `c000000.wifi` via `/sys/bus/platform/drivers/ath11k_ahb/{unbind,bind}`. That leaves `/lib/firmware` on flash completely untouched and guarantees instant rollback on `umount` or reboot.

### Step 1: Back Up Original Firmware on the Target Device

```sh
# Replace IPQ8074/hw2.0 with IPQ6018/hw1.0 on Cypress hardware (note: some OpenWrt builds place files directly under /lib/firmware/IPQ8074/)
TARGET="IPQ8074/hw2.0"

ls -la /lib/firmware/${TARGET} /lib/firmware/ath11k/${TARGET} 2>/dev/null
mkdir -p /root/fw-backup/${TARGET}
cp -a /lib/firmware/${TARGET}/* /root/fw-backup/${TARGET}/
```

### Step 2: Copy Packed `dist/` Files to the Target

```sh
# For IPQ8074 hw2.0 (using ssh cat if OpenWrt lacks scp):
mkdir -p /tmp/rust-fw
# Transfer m3_fw.*, q6_fw.*, and board-2.bin from dist/IPQ8074/hw2.0/ to /tmp/rust-fw/
```

### Step 3: Bind-Mount & Rebind `ath11k_ahb` (`c000000.wifi`)

```sh
wifi down 2>/dev/null || true
echo c000000.wifi > /sys/bus/platform/drivers/ath11k_ahb/unbind
mount --bind /tmp/rust-fw /lib/firmware/IPQ8074
echo c000000.wifi > /sys/bus/platform/drivers/ath11k_ahb/bind
```

### Step 4: Inspect Kernel Logs & Registered Radios

```sh
dmesg | grep -E "remoteproc|q6v5|wcss|ath11k|nss-wifi" | tail -n 60
ls -la /sys/class/ieee80211/
iw list | head -n 60
```

### Step 5: Inspect Live `Q6RS` and `M3RS` Telemetry via `devmem`

Once the Hexagon Q6 core starts executing `_evb_start -> _q6_reset -> rust_q6_main`, it populates the `#[repr(C, align(64))]` `Q6ShmControl` block at the start of `.bss.q6_shm` (`__bss_start`):

| Target | `Q6_SHM_CONTROL` Physical DDR Address | Runtime CE DMA Pool Address | `M3_MAILBOX` M3 SRAM Offset | M3 DDR Staging Window |
| --- | --- | --- | --- | --- |
| **IPQ8074 (`hw2.0`)** | `0x4b125000` | `0x4b900000` (512 KiB, un-XPU-protected) | `0x00040000` | `0x4b000000` (`+0x40000 = 0x4b040000`) |
| **IPQ6018 (`hw1.0`)** | `0x4ac21000` | *(in `.bss` / configurable)* | `0x00038000` | `0x4ab00000` (`+0x38000 = 0x4ab38000`) |

```sh
# Use Q6_SHM=0x4b125000 on IPQ8074, or Q6_SHM=0x4ac21000 on IPQ6018
Q6_SHM=0x4b125000

devmem $((Q6_SHM + 0x00)) 32   # magic: 0x53523651 ("Q6RS" little-endian)
devmem $((Q6_SHM + 0x04)) 32   # shm_version: 0x00000001
devmem $((Q6_SHM + 0x08)) 32   # target_id: 0x00008074 or 0x00006018
devmem $((Q6_SHM + 0x0c)) 32   # hw_rev: 0x00000002 or 0x00000001
devmem $((Q6_SHM + 0x10)) 32   # boot_phase: 4 = QmiReady, 5 = MissionMode, 0xFF = Fault
devmem $((Q6_SHM + 0x14)) 32   # fault_code: 0 = None
# Offset 0x18..0x57 (64 bytes): ASCII fw_version_str ("WLAN.HK.RUST.Q6.IPQ8074-0.1.0")
devmem $((Q6_SHM + 0x58)) 32   # pdev_count (3 on IPQ8074, 2 on IPQ6018)
devmem $((Q6_SHM + 0x5c)) 32   # ce_pipe_count (12)
devmem $((Q6_SHM + 0x78)) 32   # heartbeat_ticks (low 32 bits of 8-byte aligned u64; increments in main loop)
```

#### Reading `M3Mailbox` (`M3RS`)

`M3_MAILBOX` (`#[repr(C, align(16))]`) starts with magic `0x5352334d` (`"M3RS"` little-endian) at M3 internal SRAM offset `0x00040000` (IPQ8074) / `0x00038000` (IPQ6018):
- `+0x00`: `magic` (`0x5352334d` = `"M3RS"`)
- `+0x04`: `protocol_version` (`1`)
- `+0x08`: `target_id` (`0x00008074` or `0x00006018`)
- `+0x0c`: `fw_version` (`0x00010000`)
- `+0x10`: `sram_size` (`0x00050000` on IPQ8074, `0x00048000` on IPQ6018)
- `+0x14`: `initial_sp` (`0x0004fff0` on IPQ8074, `0x00047ff0` on IPQ6018)
- `+0x18`: `boot_stage` (`4` = `Running`, `0xDEAD0001` = `Fault`, `0xDEAD0002` = `Panic`)
- `+0x24`: `systick_ticks` (total SysTick interrupts serviced)
- `+0x2c`: `heartbeat_count` (heartbeat counter incremented every `heartbeat_period_ticks`)
- `+0x3c`: `fault_code` (`0` = `None`)

---

## 5. Rolling Back to Original Firmware

If tested via bind-mount:

```sh
echo c000000.wifi > /sys/bus/platform/drivers/ath11k_ahb/unbind
umount /lib/firmware/IPQ8074
echo c000000.wifi > /sys/bus/platform/drivers/ath11k_ahb/bind
wifi up 2>/dev/null || true
```

---

## 6. Secure Boot, TrustZone PAS & Hardware Scope Boundaries

### TrustZone PAS & Secure Boot Signing

On Qualcomm IPQ8074 and IPQ6018 SoCs, `qcom_q6v5_wcss` delegates firmware authentication and Q6 reset release to ARM TrustZone via SCM Peripheral Authentication Service (`qcom_scm_pas_init_image` / `qcom_scm_pas_auth_and_reset`):

- **IPQ8074 (`hw2.0`)**: Official `linux-firmware` blobs ship as **unsigned MBN v3** (40-byte header, SHA-256 segment hashes, `sig_size = 0`, `cert_chain_size = 0`). `dist/IPQ8074/hw2.0/` produces structurally identical MBN v3 headers and SHA-256 hashes and boots directly on unlocked/unfused IPQ8074 boards (verified live on QNAP 301w). Secure-Boot-fused commercial routers require a valid OEM-signed image matching the fused Root-of-Trust hash.
- **IPQ6018 (`hw1.0`)**: Official `linux-firmware` blobs ship as **signed MBN v6** (48-byte header + 120-byte OEM metadata + SHA-384 segment hashes + 256-byte RSA-2048 OEM signature + 6,144-byte X.509 certificate chain). By default, `dist/IPQ6018/hw1.0/` is packed in **MBN v6 unsigned/dev mode** (valid SHA-384 segment hashes, 120-byte metadata, 0-byte signature/cert). On Secure-Boot-enforced IPQ6018 hardware, TZ PAS requires signing the generated MBN v6 hash table with an authorized OEM private key and supplying `--sig`, `--cert`, and `--metadata` to `ath11k-fw pack-mdt` (or `scripts/build-and-pack-firmware.ps1`).

### Clean-Room Hardware Scope & Remaining Over-the-Air RF Work

`firmware/m3-fw` and `firmware/q6-fw` are **clean-room open-source bare-metal Rust implementations** targeting real Cortex-M3 (`thumbv7m-none-eabi`) and Hexagon QDSP6v55 (`EM_HEXAGON`, `e_flags=0x5`) silicon, backed by our three IPQ8074 reverse-engineering manuals ([RF/Cal](ipq8074-rf-cal-re.md), [M3 PCSS](ipq8074-m3-pcss-re.md), [LMAC/UMAC & `hostapd`](ipq8074-lmac-umac-re.md)) and `crates/ath11k-wcss-hw` (`rf_cal.rs`, `umac_lmac_hw.rs`):

- **What IS implemented and verified live on real IPQ8074 silicon**:
  - Real Qualcomm Split ELF/MBN v3 & v6 packing (`pack-mdt`), verified against TrustZone PAS (`qcom_q6v5_wcss`) on QNAP 301w and `ath11k-fw verify` / `boot-sim`.
  - Real Hexagon QDSP6v55 boot (`_evb_start`, `_q6_reset`), SMEM + TCSR hardware spinlocks, SMP2P (`ready` + `stop-ack`), GLINK-SMEM (`478/479/480`, `BIT(11)`), `"IPCRTR"` QRTR v1, and full live QMI WLANFW v01 across both Boot 1 (Cold-Boot Calibration) and Boot 2 (Mission Mode).
  - Real Q6 -> Dual-PHY ARM Cortex-M3 PCSS loading (`PCSS_DMAC0`), 256-vector NVIC boot, `PDMEM+0x488` alive handshake, and Ring 0/1 IPC ping (`0xa6a6`) verified live on BOTH `PHYA0` & `PHYB` (`m3=a0:1/1,b:1/1`), plus live QCN5024 2.4 GHz RF chip ID readback (`rf=b:0x40050200`) and `PLL_A` lock (`pll=1/0`).
  - Real WCSS UMAC/LMAC/CE power, clock, reset, ACMT, and hardware Copy Engine DMA (`ce_dma.rs` at `0x4b90_0000`, `CE0/1/2/3/7`) driving live HTC, WMI-TLV (including `WMI_REG_CHAN_LIST_CC`, `WMI_UPDATE_STATS_EVENTID`, `VDEV_CREATE/START/UP`, `BCN_TMPL`, `INSTALL_KEY`, `MGMT_TX`), HTT (`VERSION_CONF` + 12× `SRING_SETUP` + `PEER_MAP2`/`PEER_UNMAP2`), Qualcomm NSS `wifili` vdev/peer offload, Linux `mac80211` dual-radio registration, and live **`hostapd` `rust-ap0: AP-ENABLED`** (`UP,LOWER_UP`, ch 6 2437 MHz).
- **Remaining gap before real phone over-the-air internet connectivity**:
  - Live over-the-air RF air-interface TX/RX validation is still required: `PHYA0` 5 GHz RFA / `ZINC_RFA_CMN` clock-domain wakeup sequencing (resolving `rf=a0:0xdeadc0de` and `PLL_B`), full closed-loop DPD/IQ/TXLO calibration, M3 `fw_txtd`/`rxtd`/`demfront` live baseband packet/beacon air TX/RX, and hardware `RXPCU` -> `RXDMA` -> `WMI_MGMT_RX_EVENTID` reception of real 802.11 Probe Request / Auth / Assoc frames from a physical client device.
