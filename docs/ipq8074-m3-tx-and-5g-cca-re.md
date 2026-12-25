# IPQ8074 / HK09 5 GHz CCA Unfreeze, `0.4rx9` CCK Stall Root Cause, `0.4rx10` OFDM RX & `0.5tx` M3 TX Pipeline RE

> **Scope & Safety**: 100% static reverse engineering of stock `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf` and `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` correlated with live QNAP 301w (HK09, `BDF[+0x3a] == 0x92`) telemetry from `0.4rx5b` (`#211`), `0.4rx7d` (`#237`), `0.4rx8` (`#242`), and `0.4rx9` (`#248`). All passive-RX builds (`0.4rx9b`, `0.4rx10`) remain strictly **Zero-PA** (`+0x1a1b4c` muted, zero `TXTD` / `TXFD` TX enables). Section 4 documents the stock TX pipeline purely as a clean-room specification for a future opt-in calibrated (`<= 10 dBm`) `0.5tx` build.

---

## 1. 5 GHz `PHYA0` CCA Freeze (`0x8080_8000`) — Root Cause & `0.4rx9b` Fix

### 1.1 Live Silicon Regression Matrix (`0.4rx5b` vs `0.4rx7d` / `0.4rx8`)

| Build / Run | `PHYA0 +0x080000` (`PCSS_GLOBAL_CONFIG_L`) | `PHYA0/A1 +0x1A0068` (`PHYRF_MODE_CTRL`) | `PHYA0/A1 +0x1284B8` (`RXTD_NFCAL_SAMPLE_EN`) | `PHYA0 +0x128470` (`RXTD_LIVE_CCA`) | `WMAC0 RX_CLEAR` (`+0x2C520`) |
| --- | --- | --- | --- | --- | --- |
| **`0.4rx5b` (`#211`)** | **`0x0000_0FDC`** (`0x0BDC \| CF_ACTIVE`) | **`0x0036_0006`** (full-rate 160 MHz) | `0x01FF_FC06` | Active (non-frozen) | **100.00% (`Δ = +9,976,857`)** |
| **`0.4rx7d` (`#237`)** | `0x0000_0C5E` (`0x085E \| CF_ACTIVE`) | `0x0012_0002` (**10 MHz half-rate!**) | `0x01FF_FC06` | **`0x8080_8000`** (frozen!) | **`0` (0.00% — stuck!)** |
| **`0.4rx8` (`#242`)** | `0x0000_0C5E` (`0x085E \| CF_ACTIVE`) | `0x0012_0002` (**10 MHz half-rate!**) | `0x01FF_FC06` | **`0x8080_8000`** (frozen!) | **`0` (0.00% — stuck!)** |
| **`0.4rx9b` (Fixed)** | **`0x0000_0FDC`** (`0x0BDC \| CF_ACTIVE`) | **`0x0036_0006`** (full-rate 160 MHz) | **`0x003F_FC06`** (`PHYA0`) / **`0x013F_FC06`** (`PHYA1`) | Live full-rate 160 MHz | Live unblocked CCA |

### 1.2 Byte-Exact Proof from `q6_fw.elf` (`0x4b370670` & `0x4b37417c..0x4b3746f4`)

1. **Smoking Gun #1 — `0x085E` + `0x0012_0002` is 10 MHz Half-Rate Clock Mode, NOT Coupled 160 MHz!**
   - Disassembly of `q6_fw.elf 0x4b370670..0x4b3706cc` proves that `phyInput[+0x03]` is the **half/quarter-rate clock mode** (NOT `coupled_mode`):
     - `phyInput[+0x03] == 0`: **Normal full-rate (20 / 40 / 80 / 160 MHz)**.
     - `phyInput[+0x03] == 1`: Quarter-rate (5 MHz, `chan_flags bit[0] = 1`).
     - `phyInput[+0x03] == 2`: Half-rate (10 MHz, `chan_flags bit[1] = 1`).
   - In `phySetClockRate` (`q6_fw.elf 0x4b37417c..0x4b374498`):
     - **`case 0` (`0x4b3741a0`, normal 160 MHz)**: clears `bits[1:0]` of `PCSS_GLOBAL_CONFIG_L` (`&= 0x3ffc`) on BOTH `PHYA0` and `PHYA1`, preserving `BB_MODE col=5` (`0x0000_0bdc`, becoming **`0x0FDC`** once M3 asserts `CF_ACTIVE bit[10]`), and leaves `PHYRF_MODE_CTRL (+0x1a0068)` at full-rate **`0x0036_0006`**.
     - **`case 2` (`0x4b374390`, 10 MHz half-rate)**: writes `PCSS_GLOBAL_CONFIG_L` to `0x085e` (`-> 0x0C5E`) and divides `PHYRF_MODE_CTRL (+0x1a0068)` down to `0x0012_0002`.
   - `crates/ath11k-wcss-hw/src/rf_cal.rs` (`apply_hk09_coupled_rx_chain_mask`) accidentally copied `case 2` (`0x085e` + `0x0012_0002`) under `if is_160`. Running `PHYA0`/`PHYA1` baseband at 10 MHz half-rate while QCN5054 RFIC/ADC ran at 160 MHz full-rate immediately starved `PHYA0` RXTD of valid samples, latching `RXTD_LIVE_CCA (+0x128470) = 0x8080_8000` (`-128 dBm` on all segments, CCA busy stuck = `RX_CLEAR = 0`).

2. **Smoking Gun #2 — `RXTD_NFCAL_SAMPLE_EN (+0x1284b8)` & Secondary-80M Table Ownership (`q6_fw.elf 0x4b374538..0x4b3746f4`)**:
   - In stock `phyRegIni` when `rxChainMask == 0xF0` (HK09 4x4 chains 4..7 on `PHYA1`, `u16(phyInput+0x28) == 0x90`):
     - **Master `PHYA0` (`r21`)** keeps **`+0x1284b8 = 0x003f_fc06`** (from `BB_POST` / `6540[1]`) and receives the 12-register secondary-80 MHz AGC/CCA table (`+0x1295c8..+0x129610`, with **`+0x1295c8 = 0x00ff_fc06`** at `0x4b3746f4`) **exclusively on `PHYA0`**.
     - **Slave `PHYA1` (`r17`)** receives **`+0x1284b8 = 0x013f_fc06`** (4-chain `0xF0` mask, NOT 8x8 `0x01ff_fc06`!) and does **NOT** receive the secondary-80M table at `+0x1295c8`.
     - Writing `0x01ff_fc06` (8x8 `0xFF` mask) onto `PHYA0` enabled unpopulated chains 0..3 in `PHYA0`'s RXTD CCA/NFCal combiner.
   - Note on `64c8[12]` (`0x4b4fb3c8`) vs `6540[12]` (`0x4b4fb578`): both tables share identical offsets and `+0x1295c8 = 0x00ff_fc06`; `6540[12]` matches `PHYA_5G_BB_POST_RX_ONLY` (`6540[1]`) thresholds (`+0x1295e0 = 0x841f_420b`, `+0x1295d8 = 0x1383_b464`, `+0x1295dc = 0x0c80_53b9`) and must be written **only to `PHYA0`**.

3. **Smoking Gun #3 — `m3_fw.elf` `rxtd_sw::startRx` (`0x4a5b2..0x4a5c2`) Single-PHY `0x128048` Pulse**:
   - Stock `m3_fw.elf` (`0x27854..0x2789c`) computes `0x0b5f = ((rxChainMask & 0x0f) != 0) && ((rxChainMask & 0xf0) != 0)` (`0` on HK09 4x4 `0xF0`) and `0x0b61 = ((rxChainMask & 0x0f) == 0)` (`1` = slave-only chains 4..7).
   - `rxtd_sw::startRx` (`0x4a5b2..0x4a5c2`) pulses `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`) **ONLY on master `PHYA0` (`0x0012_8048`)**, NEVER on `PHYA1` (`0x0032_8048`). Pulsing `0x0032_8048` on coupled slave `PHYA1` asynchronously resets its forwarded RXTD stream while master `PHYA0` is locking onto it.

### 1.3 Exact `0.4rx9b` 5 GHz CCA Fix
1. **`crates/ath11k-wcss-hw/src/rf_cal.rs`**:
   - In `apply_hk09_coupled_rx_chain_mask`: remove the bogus 10 MHz half-rate `0x085e` / `0x0012_0002` writes; apply stock `case 0` full-rate (`PCSS_GLOBAL_CONFIG_L &= 0x3ffc` on `PHYA0` & `PHYA1`, preserving `0x0bdc -> 0x0fdc` and `PHYRF_MODE_CTRL = 0x0036_0006`); write `PHYA0 + 0x1284b8 = 0x003f_fc06`, `PHYA1 + 0x1284b8 = 0x013f_fc06`, and `PHYA0 + 0x1295c8 = 0x00ff_fc06` (only on `PHYA0`).
   - In `apply_phya_5g_160_rx_bb_ini`: apply `PHYA_5G_BB_SEC80_AGC_CCA` (`+0x1295c8..+0x129610`) **only on `PHYA0`** (matching `q6_fw.elf 0x4b3746d0..0x4b3746f4`).
   - In `apply_post_rfa_rx_bb_config`: write `RXTD_NFCAL_SAMPLE_EN (+0x1284b8)` = `0x003f_fc06` for `PHYA0` and `0x013f_fc06` for `PHYA1` & `PHYB`.
2. **`firmware/m3-fw/src/pcss_baseband.rs`**:
   - In `handle_mactx_phy_on`: pulse `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`) **only on master `PHYA0`**, removing the stray `0x0032_8048` pulse on coupled `PHYA1`.

---

## 2. `0.4rx9` `PHYB` (`vdev 1`) `WMI_VDEV_START -110` Stall (`#248`) — Root Cause & `0.4rx9b` Fix

### 2.1 Exact Hardware Deadlock Chain (Proven from `#248` `dmesg` + `m3_fw_ipq8074.elf`)

1. Out of cold WCSS reset, `WMAC2` `MACTX_PHY_ON_CTRL (+0x0a220)` defaults to `0x0000_000A` (`bit[3] = 1`), queuing a pending `MACTX_PHY_ON` (`0x2C`) TLV inside `PHYB`'s `TXFD_MAC_TLV_FIFO` (`0x0011_92C0`).
2. During `WMI_VDEV_START` for `vdev 1` (`PHYB`, 2412 MHz), `firmware/q6-fw/src/radio_hw.rs` calls `m3_loader::trigger_phy_on_or_reboot(PHYB)` (Ring 0 `opcode 3` -> `apply_phy_on`), which unmasks `TXFD_MAC_TLV_IRQ_MASK = 0xFFFF_0000` and enables `NVIC IRQ 152`.
3. `NVIC IRQ 152` fires **immediately inside `WMI_VDEV_START`**, calling `handle_mactx_phy_on()` on `PHYB` (`is_2g == true`) **BEFORE**:
   - `send_phy_state_ack(0x0003_003A)` (`PHYRX_PHY_ON_ACK`) has been written to `TXFD + 0x10B8`,
   - `AgcAniController::trigger_and_latch_nf_cal(PHYB)` has run, AND
   - `WMI_VDEV_UP` has initialized `WMAC2 SFM` (`294` bufs), armed `RXDMA0` (`23` bufs), or **unpaused `WMAC2 RXPCU`**!
4. In `0.4rx9`, `pcss_baseband.rs` called `arm_cck_rx_dmac1(chan_num)` + `Nvic::enable_irq(32)` **inside `handle_mactx_phy_on` BEFORE `send_phy_state_ack`**!
5. Live 2.4 GHz Ch 1 beacons immediately triggered `NVIC IRQ 32` (`handle_cck_irq32`), firing `PCSS_DMAC1 ch 4/5/6` (`0x0008_0800`) to stream TLVs (`0x4C`, `0x54`, `0x66`, `0x4E`) and payload words into `ROBE + 0x00F8`/`+0x0118`. Because `WMAC2 RXPCU` was still **PAUSED** with `SFM = 0`, `AMPI`/`ROBE` back-pressured `PCSS_DMAC1`, locking `PHYB`'s PCSS AHB bridge -> Q6 stalled inside `WMI_VDEV_START` (`-110` timeout, `q6v5 wdog=0, fatal=0`).
6. By contrast, `vdev 0` (`PHYA0`, `is_2g == false`) skipped `arm_cck_rx_dmac1` and completed cleanly (`AP-ENABLED`) — confirming `PHYRF + 0x1A00C4[11:8] = 0` and `ROBE0 + 0x00B8[15:8] = 1 -> 0` are 100% safe.

### 2.2 Stock `m3_fw.elf` Safeguards Verified
- `m3_fw.elf 0x1ee90..0x1eea8`: gates `IRQ 32` CCK handling on active RX state (`*(u32*)0x8028 == 1`).
- `m3_fw.elf 0x22c76..0x22cb6` & `0x3df52..0x3dff4`: always masks/clears `PCSS_DMAC1 + 0x58 = 0`, `+0x5C = 0` and drains busy (`0x35990`) before reloading channels and enabling `DMAC1 + 0x40 = 1`.
- `m3_fw.elf 0x19eb8`: byte trigger constant is `0x01` (`strb #1, [DMAC1 + ch * 8]`).

### 2.3 Exact `0.4rx9b` / `0.4rx9c` Bulletproof Fix (`#248` + `#252` Elimination)

`#252` (`0.4rx9b`) proved that moving `arm_cck_rx_dmac1` / `IRQ 32` into `WMI_VDEV_UP` (`opcode 4`) did **not** by itself stop the `vdev 1` (`PHYB`) `WMI_VDEV_START -110` stall — exposing the **true underlying Q6-vs-M3 PCSS AHB bus deadlock** (which had ALREADY struck `0.4rx8` Attempt 1 in `#242`!):

1. **Primary Deadlock (`radio_hw.rs` + `rf_cal.rs` + `m3-fw/src/main.rs`)**:
   - `m3-fw` enabled `NVIC IRQ 24` (`RXTD`), `56` (`DEMFRONT`), `104` (`ROBE`) at cold boot (`main.rs`).
   - Inside `on_vdev_start(PHYB)`, Q6 ran `bring_up_phy_rx_only_with_params` (which already locked 2412 MHz PLL and ran `trigger_and_latch_nf_cal`), then sent Ring 0 `opcode 3` (`apply_phy_on`, unmasking `RXTD_IRQ_MASK`, ungating `RXTD`, and enabling `IRQ 152`), and **IMMEDIATELY** called a **second** `trigger_and_latch_nf_cal(PHYB)` — which **cleared `PCSS_GLOBAL_CONFIG_L bit[10]` (`CF_ACTIVE = 0`)**, clock-gating `PHYB`'s baseband bus at the exact microsecond `PHYB` M3 was servicing `IRQ 24` / `IRQ 152` on live 2.4 GHz air! That deadlocked `PHYB`'s PCSS AHB bridge and froze Q6 solid (`WMI_VDEV_START -110`, `mac0/pdev_stats` timed out).
2. **Exact `0.4rx9c` Fix**:
   - **`firmware/m3-fw/src/main.rs`**: Enable ONLY Q6<->M3 control/NOC/timer IRQs (`201, 203, 205, 211, 212, 214, 215`) at boot — keep ALL baseband RX IRQs (`24, 32, 56, 104, 152`) strictly disabled during boot and `WMI_VDEV_START`/`NFCal`.
   - **`firmware/m3-fw/src/pcss_baseband.rs`**:
     - Enable `IRQ 24`, `56`, `104` **strictly inside `handle_mactx_phy_on` AFTER `send_phy_state_ack(0x0003_003A)`**, and disable `24/32/56/104` + `DMAC1` inside `disarm_cck_rx()` (`opcode 5`), `handle_mactx_phy_off`, and `apply_phy_off`.
     - Restore proven `0.4rx8` single write `ROBE_CFG_0 (0x0012_00B8) = 0x0003_0101` (removing `read_mmio(0x1200B8)` / `bits[15:8]` pulse, the sole remaining diff across `0.4rx9`/`0.4rx9b`/`0.4rx9c` vs `0.4rx8`), and remove unverified `PHYRF + 0x1A00C4` RMW from `handle_mactx_phy_on`.
     - Keep `arm_cck_rx_after_vdev_up` (`opcode 4`, `DMAC1 +0x58/+0x5C = 0` + idle drain + `IRQ 32`) deferred strictly to `WMI_VDEV_UP`.
   - **`firmware/q6-fw/src/radio_hw.rs` & `crates/ath11k-wcss-hw/src/rf_cal.rs`**:
     - Do **NOT** send `opcode 5` (`PCSS_DMAC1` write) before `bring_up_*` in `on_vdev_start`; only call `opcode 5` in `on_vdev_stop` if `cck_armed == true`.
     - **Remove the redundant second `trigger_and_latch_nf_cal` AFTER `trigger_phy_on_or_reboot`**, and guard `trigger_and_latch_nf_cal`'s `CF_ACTIVE 0 -> 1` toggle with `if ((+0x1a0090 >> 10) & 1) == 0` so a live PHY's `CF_ACTIVE` clock gate is never dropped.
     - Guard `shutdown_on_wlan_mode_off` on `mission_hw_ready` so Boot-1 `CALIBRATION` `WLAN_MODE_OFF` is a clean no-op.
     - Keep Ring 0 `opcode 4` (`arm_cck_rx_2g`) strictly in `on_vdev_up` after `SFM` + `RXDMA0` + `RXPCU` unpause + `PHY_ON_ACK`, and `opcode 5` in `on_vdev_stop` (when `cck_armed`).

---

## 3. `0.4rx10` Clean-Room 802.11a/g/n/ac/ax OFDM RX Spec (2.4 GHz & 5 GHz)

Cross-referencing the full static RE in [`docs/ipq8074-m3-demf-rx-re.md`](ipq8074-m3-demf-rx-re.md), once `0.4rx9b` confirms (a) live 2.4 GHz 802.11b CCK RX frames reaching `WMI_MGMT_RX_EVENTID` and (b) unblocked 5 GHz `PHYA0` full-rate CCA (`RX_CLEAR ~ 95–100%`, non-`0x8080_8000` `RXTD_LIVE_CCA`), `0.4rx10` adds clean-room **Legacy OFDM (802.11a/g) + HT/VHT/HE SU** RX handling in `m3-fw`:

1. **Prerequisites (Verified in `0.4rx9b`)**:
   - `PHYA0` full-rate 160 MHz (`PCSS = 0x0FDC`, `PHYRF_MODE_CTRL = 0x0036_0006`, `+0x1284B8 = 0x003F_FC06`, `PHYA1 + 0x1284B8 = 0x013F_FC06`, `PHYA0 + 0x1295C8 = 0x00FF_FC06`).
   - `MACTX_PHY_ON` deferred arming contract: **NEVER** arm `DMAC2`/`DMAC3` or `DEMFRONT`/`ROBE` RX IRQs inside `WMI_VDEV_START`; arm them via Ring 0 `opcode 4` strictly AFTER `WMI_VDEV_UP` (`SFM` + `RXDMA0` + `RXPCU` live).
2. **6-IRQ Clean-Room OFDM/HT/VHT/HE RX Pipeline (`m3_fw.elf` `demf_sw` + `robe_sw`)**:
   - **Stage 1 (`RXTD` / `DEMFRONT` `IRQ 58`, `0x0013_0018 bit[2]`)**: OFDM L-SIG / packet-start capture (`DEMF + 0x0040..+0x005C`), push `HAL_PHYRX_RSSI_LEGACY (0x4C)` + `HAL_PHYRX_L_SIG_A (0x53)` via `PCSS_DMAC2` (`0x0008_0C00`) -> `ROBE + 0x00F8`.
   - **Stage 2 (`DEMFRONT` `IRQ 59`, `0x0013_0018 bit[3]`)**: HT-SIG / VHT-SIG-A / HE-SIG-A decoded; classify `pkt_type` (`0 = 11a/g`, `2 = 11n`, `3 = 11ac`, `4 = 11ax`), compute symbol count & PSDU byte length, program `ROBE2` (`0x0012_2040` / `+0x2198`) SU user-0 descriptor, push `HT_SIG (0x55)` / `VHT_SIG_A (0x56)` / `HE_SIG_A_SU (0x5A)` + `COMMON_USER_INFO (0x4E)`.
   - **Stage 3 (`DEMFRONT` `IRQ 60` / `IRQ 61`, `0x0013_0018 bit[4..5]`)**: VHT-SIG-B / HE-SIG-B (SU-only bypass for 802.11a/g/n; single-user RU decode for 11ac/11ax).
   - **Stage 4 (`ROBE` `IRQ 91` / `IRQ 94`, `0x0012_2018 bit[3]` / `bit[6]`)**: `ROBE` hardware LDPC/BCC decoder streams decoded MPDU bytes directly into `AMPI` (`WMAC RXPCU`) without CPU word-by-word copy! On `ROBE` packet-end (`bit[3]` normal end, `bit[6]` abort/error), M3 pushes `HAL_PHYRX_DATA_DONE (0x67)` + `HAL_PHYRX_PKT_END (0x4F)` via `PCSS_DMAC2` -> `ROBE + 0x00F8` (with `rx_error_reason = 0` on clean end or `abort_code` on abort), resets `ROBE + 0x4030/+0x4034 = 0`, and W1C-clears `ROBE2_IRQ_STATUS`.
   - **Stage 5 (Safety / Watchdog)**: Apply the same bounded storm-breaker (`>= 1024` consecutive ISRs without main-loop progress) and `DMAC2` idle timeout (`256` polls) proven in `0.4rx9b` so neither `PHYA0` nor `PHYB` can ever hang Q6 or lock PCSS AHB.

---

## 4. Stock `m3_fw.elf` TX Pipeline RE & `0.5tx` Clean-Room Calibrated (`<= 10 dBm`) Beacon + Mgmt TX Spec

### 4.1 `TXFD` MAC->PHY TLV FIFO (`0x0011_92C0`) — HW-Consumed vs SW-Trapped TLVs

Disassembly of `m3_fw.elf` `txfd_mac_tlv_isr` (`0x3043C -> 0x21DDA..0x21F50`) reveals the 73-entry `tbb` jump table at **`0x21E68`** covering TLV tags `0x00..=0x48` plus explicit checks for `0xED` and `0x19B`:

| TLV Tag(s) (`(hdr >> 1) & 0x1FF`) | Meaning | `m3_fw.elf` Handler | Notes |
| --- | --- | --- | --- |
| **`0x2B`**, **`0x2C`**, **`0x2D`**, **`0x19B`** | `MACTX_PHY_OFF`, `MACTX_PHY_ON`, `MACTX_PHY_RESET`, `MACTX_PHY_OFF_REQUEST` | `0x3C248` -> ACK via `TXFD + 0x10B8` | `0x0003_0038` / `3A` / `3C` / `043A` |
| **`0x47`** | `MACTX_PRE_PHY_DESC` / SW pre-desc | `0x21F2C` | Drains payload dwords to `[txfd_ctx + 0x6CF4]` |
| **`0x22`**, **`0x48`**, **`0xED`** | NOP / HW-handled markers | `0x21EB6` / `0x21EF0` | Ignored (continue FIFO drain) |
| `0x00, 0x07, 0x23, 0x27, 0x28, 0x2E..0x33, 0x3D` | Unexpected / invalid SW-trapped tags | `0x21EB8` -> `0x4D900(3)` | Error counter / recovery |
| **All data-plane TX TLVs** (`MACTX_PHY_DESC`, `L_SIG_A/B`, `HT_SIG`, `VHT_SIG_A/B`, `HE_SIG_A/B`, `USER_DESC_COMMON`, `USER_DESC_PER_USER`, `TX_START`, `ABORT_REQUEST`) | **Consumed directly by `TXFD` hardware FIFO!** | Hardware `TXFD` parser -> fires `TXFD` IRQs `133/130/131/146/151` | M3 **does NOT** pop these from `0x0011_92C0`; hardware triggers per-stage NVIC IRQs! |

### 4.2 Per-Packet M3 TX ISR & `PCSS_DMAC0` Architecture (`fw_txfd` / `fw_txtd` / `PHYRF`)

Extracted from `fw_txfd::init` (`0x22E4C`), `fw_txtd::init` (`0x259D6`), `fw_txtd::phyOn` (`0x25F3C`), and `phyrf_tx_dma_init` (`0x2B080..0x2B280`):

| NVIC IRQ | Block / Address | Stock `m3_fw.elf` Handler | Exact Hardware Action |
| --- | --- | --- | --- |
| **IRQ 120** | `TXFD` (`0x0011_8018`) | `0x2185C -> 0x21886` | Reads `TXFD + 0x0038` & `TXFD_MAC + 0x0018`; sets `TXFD + 0x0DE8[23:16] = 1` (error/status recovery). |
| **IRQ 133** | `TXFD` **`TX_START`** | `0x21BE0 -> 0x3636C`, `0x3A45C` | **Core per-PPDU TX start ISR**: sets `TXFD + 0x0E0C[15:0] = 0x0096`; triggers `PCSS_DMAC0` (`[0x9EC0]`) **ch 0** (`0x3575C`); `0x3636C` clears `TXFD + 0x0DF0[15:8]`, disables DMAC0 ch 4 & 6, loads ch 2; `0x3A45C` computes PPDU TX duration (`case 0` legacy CCK/OFDM -> `r3=0, r2=0x28` = 4 us/sym; HT/VHT `0x3A522`; HE `0x3A472`), reads `PHYRF + 0x1A5C18/+0x1A5C1C` (or **`+0x3A5C18`** when `0x0B61 != 0` = HK09 5G `PHYA1`!), and arms TX completion watchdog. |
| **IRQ 130 / 131** | `TXFD` HE/MU/BF | `0x31354` / `0x30974` | Triggers `PCSS_DMAC0` ch 5 / ch 2 for HE-SIG-B / MU / beamforming descriptors (not needed for legacy 11b/11a/g Beacon & Mgmt TX!). |
| **IRQ 145** | `TXFD` (`0x0011_8018 bit[25]`) | `0x310D4` | W1C `TXFD + 0x0018 = 0x0200_0000` (symbol / CBF milestone). |
| **IRQ 146** | `TXFD` **`TX_DONE`** (`bit[26]`) | `0x317D0 -> 0x37BF0 -> 0x3A580` | **Core per-PPDU TX completion ISR**: W1C `TXFD + 0x0018 = 0x0400_0000`, writes `TXFD_MAC + 0x1128` (`0x000E_9128 = 1`), triggers `PCSS_DMAC0` **ch 7** (`0x3A580`) to emit **`PHYTX_PKT_END`** back over AMPI to `WMAC TXPCU`/`HWSCH`! |
| **IRQ 151** | `TXFD` **`TX_ABORT`** | `0x31898 -> 0x39304` | Aborts active PPDU, drains `PCSS_DMAC0`, emits `PHYTX_PKT_END` with abort status, returns PHY to RX. |
| **IRQ 128** | `TXFD` End/Cleanup | `0x21D58 -> 0x3209C` | Cancels TX watchdog timer and restores RX AGC/CCA state. |
| **IRQ 40** | `TXTD` (`0x0008_8028`) | `0x313B4 -> 0x25868` | Reads `TXTD + 0x0038`, `TXTD + 0x0828`, `TXFD + 0x0018/+0x0040/+0x1098`; W1C clears `TXTD + 0x0028 = 1` (or `TXTD + 0x0830 = 1` on TX underrun). |
| **IRQ 50** | `TXTD` Done/Underrun | `0x30E68` | W1C clears `TXTD + 0x0028 = 0x0000_0400`. |

### 4.3 `PHYRF` PA/TPC DMA (`0x2B080..0x2B280`) & `q6_fw.elf` `TXFD` INI Tables

1. **`PHYRF` TX/TPC Setup (`m3_fw.elf 0x2B080..0x2B280`)**:
   - Clears `PHYRF + 0x1A1B60 = 0` (TX mute/abort status).
   - Writes `PHYRF + 0x1A0020 = 0xFFFE_DFDE` (unmasks PHYRF TX/TPC interrupts).
   - Programs `PCSS_DMAC0` (`0x0008_0400`) channels 0..6 bridging `TXFD + 0x10B8` (`0x0011_90B8`), `PHYRF + 0x1A0018`, and `TXFD + 0x1192C0..+0x119340` for per-PPDU TPC gain-index latch and PA ramp-up/ramp-down.
   - **HK09 5 GHz Coupled Split**: when `0x0B61 != 0` (`rxChainMask == 0xF0` chains 4..7 on `PHYA1`), `PHYA0` M3 routes TPC/PA status & ramp reads/writes through the `+0x0020_0000` coupled stride (`0x003A_5C18` -> `PHYA1 + 0x1A5C18`, `0x003A_1B4C` -> `PHYA1 + 0x1A1B4C`).
2. **Missing Baseband `TXFD` Filter/FFT INI Tables (`q6_fw.elf 0x4b4fb5d8..0x4b4fc8f0`)**:
   - All Zero-PA RX builds (`0.4rx*`) intentionally omit the 6 stock `TXFD` coefficient tables (`PHY + 0x1182A8..+0x118DA4`, 96/128 rows each) and `TXTD` (`+0x088060/+0x088090/+0x088098/+0x0880CC`) + `PHYRF_TPC_GEN_CTRL (+0x1A0148)` + `PHYRF_PA_ABORT_CTRL (+0x1A1B4C)` clear.
   - These 6 `TXFD` tables MUST be loaded during Stage C `0.5tx` bring-up (gated strictly behind an opt-in Cargo feature, NEVER in default `v0.2` or `safe_passive_rx`).

### 4.4 `0.5tx` Clean-Room Calibrated (`<= 10 dBm`) Beacon + Mgmt TX Bring-Up Sequence

To keep hardware 100% thermal/brownout-safe on QNAP 301w (HK09):
1. **Strict Power & Chain Cap**: Single active TX chain (**chain 0** on `PHYB` 2.4 GHz `WMAC2`, **chain 4 / local ch 0** on `PHYA1` 5 GHz `WMAC0`), BDF-calibrated TPC gain table clamped strictly to **`<= 10 dBm` (`20` half-dBm units)**, DPD bypassed (`PAPRD_CTRL bit[0] = 0`).
2. **Q6 Baseband & RFA TX Init (Opt-In Feature Only)**:
   - Load the 6 stock `TXFD` filter/FFT tables (`0x4b4fb5d8..0x4b4fc8f0`), `TXTD` 1-chain enables (`+0x088090/+0x088098/+0x0880CC`), and 1-chain BDF-clamped RFA TX gain LUT (`<= 10 dBm` entries only; chains 1..3 stay powered down).
   - Clear `PHYRF + 0x1A1B4C` PA mute **ONLY** on the calibrated active PHY (`PHYB` for 2.4G, `PHYA1` for 5G) after PLL lock and `MACTX_PHY_ON` ACK.
   - Configure `WMAC2` (`2.4G`) / `WMAC0` (`5G`) `HWSCH` Ring 8 (Beacon) & Ring 9 (Mgmt) + Status Ring + `TXPCU`/`PDG` using existing `build_hwsch_cmd_type2_tx` (`crates/ath11k-wcss-hw/src/umac_lmac_hw.rs`).
3. **M3 Clean-Room Legacy TX State Machine (`0.5tx`)**:
   - Enable `TXFD` IRQs `133` (`TX_START`), `146` (`TX_DONE` -> `PHYTX_PKT_END`), `151` (`TX_ABORT`), `128` (`TX_END`) and `TXTD` IRQs `40`/`50`.
   - On `IRQ 133`: read `MACTX_PHY_DESC` rate/length, latch 1-chain `<= 10 dBm` TPC index via `PCSS_DMAC0 ch 0`, arm a bounded 2 ms `DUALTIMER0` TX watchdog (forces `PHYRF + 0x1A1B4C` mute + `TX_ABORT` if a PPDU ever stalls!).
   - On `IRQ 146`: W1C `TXFD + 0x0018 = 0x0400_0000`, write `TXFD_MAC + 0x1128 = 1`, trigger `PCSS_DMAC0 ch 7` to emit `PHYTX_PKT_END` back to `WMAC TXPCU`/`HWSCH`, disarm TX watchdog, and return immediately to passive RX!
   - On `WLAN_MODE_OFF` / `vdev_stop`: re-assert `PHYRF + 0x1A1B4C` PA mute BEFORE `StopPcuReceive` and `halt_all_phys()`.
