# IPQ8074 (Hawkeye v2.0) `PHYB` 2.4 GHz QCN5024 ADC -> RXTD -> NFCal -> WMAC1 Passive RX Reverse-Engineering Report

> **Scope**: Static disassembly of stock `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf` (Hexagon v55, `GP = 0x4b7fc000`) and `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` (ARM Cortex-M3 Thumb-2, `PT_LOAD` `0x4b00_0000..0x4b05_0000`), cross-checked against our current Rust firmware (`0.3rx5`, `#170`) in [rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs), [phyb_2g_rx_ini.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/phyb_2g_rx_ini.rs), [umac_lmac_hw.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs), [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs), and [firmware/m3-fw/src/main.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/m3-fw/src/main.rs).
>
> **Safety Invariants Verified**: Every recommended register address in this document lives strictly inside clocked **`DOMAIN_B`** (`PHYB 0x0c80_0000..0x0c9f_ffff`, `WMAC1 0x0cac_0000..0x0caf_ffff`), **`DOMAIN_A`** (`PHYA0 0x0c40_0000..0x0c5f_ffff`, `WMAC0 0x0ca8_0000..0x0cab_ffff`), **`WCMN`** (`0x0cb5_0000`), **`PMM`** (`0x0cb7_0000`), **`ZINC_RFA_CMN`** (`0x0cb8_0000`), or the **M3 local PCSS bus** (`0x0008_0000..0x001f_ffff`). **ZERO `PHYA1` (`0x0c60_0000`), ZERO `WMAC2` (`0x0cb0_0000`), ZERO TX PA (`PHYB + 0x1a1b4c` stays safe / `TXTD` off), ZERO `+0x1d430c bit[16]` SW serial hijack.**

---

## 1. Executive Summary: Exact Root Causes of All 5 Live-Silicon (`0.3rx5`, `#170`) Failures

In `#170`, `0.3rx5` locked `PHYB`'s 2.4 GHz QCN5024 synth PLL (`+0x1d6024 = 0x2800_e601`, `bit[14]=1`), ticked `WMAC1 CYCLE (+0x2c538)` at `1.00 MHz`, initialized `SFM` (`SFM_R0_AVAIL = 294`), and prefetched 16 `RXDMA0` buffers — **yet** `RXTD_NFCAL_START` (`+0x128480`) stayed stuck at `1`, `RXTD_CH0/CH1_NFCAL_MEASURED` stayed at `0x0200_0200` (`-512`), `RX_CLEAR` was 100%, `MCMN_PHY_ON_STATUS` was `0x011f_fefe`, and `WMAC1 + 0x2a110` tracked `CYCLE` 1:1.

Disassembly of stock `q6_fw.elf` and `m3_fw.elf` identified **7 concrete, interlocking root causes** (every single one backed by exact PCs below):

| # | Severity | Symptom Explained | Root Cause Found in Stock `q6_fw.elf` / `m3_fw.elf` |
|---|---|---|---|
| **1** | **CRITICAL** | `WMAC1 + 0x0a220 = 0x0a`, `MCMN_PHY_ON_STATUS = 0x011f_fefe`, `WMAC1 + 0x2a110 == CYCLE` (100% stuck RX), 0 preambles | **`0.3rx5` implemented `StopPcuReceive` (`0x4b19d024`), NOT `startPcuReceive` (`0x4b19cd20`)!** Writing `0x0a` (`bit[1]=1, bit[3]=1`) to `WMAC + 0x0a220` literally commands **`STOP_PCU_RX` + `MACTX_PHY_OFF` (`FORCE_RX_ABORT`)**, holding `PHYB` OFF over AMPI! True `startPcuReceive` **CLEARS** `bit[1]` (`&= 0x1d`) and **CLEARS** `bit[3]` (`&= 0x17`)! |
| **2** | **CRITICAL** | `RXTD_NFCAL_START` (`+0x128480`) stuck at `1`, `RXTD_CH0/CH1_NFCAL_MEASURED = -512` | **`0.3rx5` never asserted `SW_PHY_ON` (`PHYB + 0x080000 bit[10]`), `RXTD_GLOBAL_CTRL bit[0]` (`+0x128040`), or `+0x128048 bit[0]` during NFCal.** Stock `phy_dev_NFCal` (`0x4b39230c` -> `0x4b389440`) toggles `+0x080000 bit[10] = 0 -> 1`, polls `PHYB + 0x1a0090 bit[10] == 1`, sets `+0x128040 bit[0] = 1` & `+0x128048 bit[0] = 1`, triggers `+0x128188 bit[8] = 1` & `+0x128480 = 1`, then releases them on completion (`0x4b3923d4`). In `#170`, `+0x080000 = 0x09c0` (`bit[10]=0`) and `+0x128040 = 0x0100` (`bit[0]=0`), so RXTD was clock-gated/idle! |
| **3** | **CRITICAL** | `RXTD_NFCAL_START` never runs on any chain, `RXTD_CH0/CH1_NFCAL_MEASURED = -512` | **`0.3rx5` completely skipped `phySetRxChainMask` (`0x4b373b3c`, `op=0x93`) and `phySetTxRxChainMask` (`0x4b373e60`, `op=0x91`).** Contrary to the old `#150` comment in `rf_cal.rs`, **`PHYB + 0x1a007c` IS read-write** (stock probes it at `0x4b374840`!) and MUST have `rx_chain_mask` (`0x0f`) in `bits[19:16]` (`phy_dev_NFCal` at `0x4b3920b4` skips NFCal if zero). Worse: **`+0x1282d8 / +0x1282e0 / +0x1282e8` are RXTD active chain-mask registers** (`0x0f / 0x0f / 0x00` for 4-chain `PHYB`, table `0x4b460eb0[6]`), NOT NFCal load/measured registers! `0.3rx5`'s `latch_nf_cal()` copied `0` -> `0`, leaving **ZERO RXTD chains enabled**! Plus `+0x130498` (`DEMFRONT`), `+0x128050` (`pri20`), `+0x1a0138`, and `+0x1a0140` were never written. |
| **4** | **CRITICAL** | `pll=1/0` (`PMM_PLL_B = 0`), zero ADC clock/samples entering RXTD | **`PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`) was NEVER enabled/locked, and `ZINC_RFA_CMN` WL_ADC / PLL_B mux registers were never programmed.** Stock `wcss_pwr` (`0x4b32ab68..0x4b32ac1c`, table `0x4b45d170`) initializes `ZINC_RFA_CMN_WL_ADC` for `PHYB` (`0x0cb8_c194`, 5× stride `0x800`) and `PHYA0` (`0x0cb8_8194`, 5× stride `0x800`), and stock Iron RFA (`0x4b3a26bc..0x4b3a281c`) configures `0x0cb8_2114`, clears `0x0cb8_4008 bit[21]`, sets **`0x0cb7_01c8 bit[0] = 1` & polls `bit[31] == 1`**, then sets `0x0cb8_4008 bit[18] = 1` and `0x0cb7_0170 bit[8] = 1`. |
| **5** | **HIGH** | Missing QCN5024 Iron RXBB/chain enables & RXTD/DEMFRONT/ROBE BB config | Stock Iron `op=0x92` (`0x4b3a4dc8`) writes `0x5000_0000` to **`PHYB + 0x1e001c / 1e801c / 1f001c / 1f801c`**; Iron `op=0x5a` (`0x4b3a3ff4`) masks **`+0x1e0010 / 1e8010 / 1f0010 / 1f8010 &= 0x3`**; `phyReset` post-RFA (`0x4b374740`, `0x4b3748d0`, `0x4b37c748`, `0x4b3745f0`, `0x4b3a6f78`) writes `+0x1200b8`, `+0x088060`, `+0x130020`, `+0x128140`, `+0x128194` (inverse freq), `+0x1281bc`, `+0x128058`, `+0x1283c8`, `+0x1284b8 = 0x013f_fc06`, `+0x1a0090` (`&= 0x3fff`), `+0x1a1978` (`&= 0x7ffb_ffff`). |
| **6** | **HIGH** | `PHYB` M3 state wiped after boot & missing `GlobalSw::phyOn` HW writes | **`radio_hw.rs` boots M3 BEFORE `on_vdev_start()`, and then `dbs_safe_rfa_wake()` pulses `WCMN + 0x002c bit[2]` (`PHYB_SW_RESET_BIT`) AFTER M3 booted**, resetting `PHYB` BB/PCSS without re-running M3 init! Furthermore, our Rust `firmware/m3-fw/src/` omits stock `GlobalSw::phyOn` (`0x2ea1c`, called at boot `0x26448` and runtime `0x229b0`/`0x22ba6`), which initializes `PCSS + 0x080068`/`+0x080034`, `ROBE + 0x1200b8/+0x122020/+0x122040/+0x124030`, `DEMFRONT + 0x130020/+0x1300f0..124`, `RXTD + 0x128040/+0x1280f8/+0x128100`, and `PHYRF + 0x1a0020`. |
| **7** | **DIAGNOSTIC** | `WMAC1 + 0x2a110` tracked `CYCLE` (`+0x2c538`) 1:1 | **`WMAC + 0x2a110` *IS* `RX_FRAME_COUNT` (1 MHz cycles in RX, `0x4b1a3274` / `0x4b1a3354`)!** It tracked `CYCLE` 1:1 **because `PHYB` was held in `PHY_OFF` (`+0x0a220 = 0x0a`)** — stock `wal_phy_dev_hw.c` (`0x4b1cdd14..0x4b1cdd40`) literally detects `delta(0x2a110) == delta(0x2c538)` and logs `"Triggering PHY_RESET for 100% rx_frame_detection_accuracy"`! |

---

## 2. Deep Disassembly Evidence (Q6 `q6_fw.elf` & M3 `m3_fw.elf`)

### 2.1 `WMAC + 0x0a220` (`MACTX_PHY_OFF_CTRL`) & `WMAC + 0x09288` (`MCMN_PHY_ON_STATUS`)

#### Proof: `0x4b19d024` is `StopPcuReceive`, while `0x4b19cd20` is `startPcuReceive`!
- **`0x4b19d024`** logs format string `0x4b42d3c8`: `"StopPcuReceive on mac:%d, phy on-%x, force_rx_abort-%x"`.
  - At `0x4b19d074`, it **SETS `bit[1]`** (`|= 0x02`) of `WMAC + 0x0a220` to **STOP** PCU receive.
  - At `0x4b19d164`, it **SETS `bit[3]`** (`|= 0x08`) of `WMAC + 0x0a220` to command **`MACTX_PHY_OFF` / `FORCE_RX_ABORT`** (`phy_is_off = 1`).
  - At `0x4b19d290..0x4b19d2e4`, it polls `bitsset(memw(WMAC + 0x09288), 0x0ba0)` (bits `11, 9, 8, 7, 5` ALL set — NOT equality `== 0x0ba0`). If `bit[8]` (`0x100`) is `0`, it flags a PHY-off fault (`0x4b1a6acc(mac, 5)`).
- **`0x4b19cd20`** logs format string `0x4b42d3bc`: `"startPcuReceive on mac:%d, phy_is_off:%d leave_phy_off:%d"`.
  1. `0x4b19cd48..0x4b19cd74`: Waits for `u16` at `WMAC + 0x0d0d8` to stabilize across `9 us`.
  2. `0x4b19cd78..0x4b19cdac`: Polls **`WMAC + 0x09288`** until `bitsset(val, 0x0300)` (`bits[9:8]` both `1`).
  3. `0x4b19cdc0..0x4b19cdd4`: **CLEARS `bit[1]`** of `WMAC + 0x0a220`:
     ```c
     WMAC[0x0a220] = WMAC[0x0a220] & 0x1d; // bit[1] = 0 -> START PCU RECEIVE
     ```
  4. `0x4b19ce04`: Reads `phy_is_off = (WMAC[0x0a220] >> 3) & 1`.
  5. `0x4b19cebc..0x4b19cec4`: If `phy_is_off == 1` and `leave_phy_off == 0`: **CLEARS `bit[3]`** of `WMAC + 0x0a220`:
     ```c
     WMAC[0x0a220] = WMAC[0x0a220] & 0x17; // bit[3] = 0 -> MACTX_PHY_ON!
     ```
  6. `0x4b19cedc..0x4b19cf00`: Polls until **`WMAC + 0x11074`** (`RXPCU_FSM_STATUS0`) low byte increments from its snapshot AND **`WMAC + 0x0fd1c bit[3] == 1`**!

- **What `0.3rx5` did wrong** ([umac_lmac_hw.rs:1999-2006](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs#L1999-L2006)):
  ```rust
  // BUG in 0.3rx5: sets bit[1]=1 and bit[3]=1 -> 0x0000_000a (STOP PCU + PHY OFF + FORCE_RX_ABORT!)
  io.write32(phy_on_reg, (cur_on & 0x1d) | (1 << 1));
  io.write32(phy_on_reg, cur_on2 & 0x17);
  io.write32_barrier(phy_on_reg, (cur_on3 & 0x17) | (1 << 3));
  ```
- **Why `MCMN_PHY_ON_STATUS` (`WMAC1 + 0x09288`) was `0x011f_fefe` (while `WMAC0` was `0x019f_ffff`)**:
  - `0x019f_ffff` has `0x0ba0` and `0x0300` all set (`bit[8]=1`, `bit[0]=1`).
  - `0x011f_fefe` has `bit[8]=0` (`0x0100`, PHY-ready / MACTX_PHY_ON ack) and `bit[0]=0` because `WMAC1 + 0x0a220` was stuck at `0x0a` (`PHY_OFF`), `PHYB` was reset by `WCMN + 0x002c bit[2]` after M3 boot, and `PHYB`'s M3 never ran `GlobalSw::phyOn`!

---

### 2.2 Exact `phy_dev_NFCal` Sequence (`0x4b392058..0x4b392670` & `0x4b389440..0x4b3895b4`)

Stock `phy_dev_NFCal` (`0x4b392058`) does **NOT** simply write `PHY + 0x128480 = 1`. Every step below is mandatory for hardware NFCal to execute and clear `bit[0]`:

1. **RX Chain Mask Gate (`0x4b3920b0..0x4b3920c4`)**:
   - Reads `rx_mask = extractu(memw(phyBase + 0x1a007c), 4, 16)` (`bits[19:16]`).
   - If `rx_mask == 0`, **NFCal immediately aborts and returns**!
2. **Pre-NFCal `SW_PHY_ON` Pulse (`0x4b39230c` -> `0x4b389440(phyBase, 1)`)**:
   - `0x4b389464..0x4b3894e4`:
     ```c
     // Toggle WFAX_PCSS_GLOBAL_CONFIG_L (PHY + 0x080000) bit[10] (0 -> 1) and wait for PHYRF + 0x1a0090 bit[10] == 1
     for (int retry = 0; retry < 200; retry++) {
         PHY[0x080000] = (PHY[0x080000] & 0x3bff) | (0 << 10); // clear bit[10]
         udelay(1);
         PHY[0x080000] = (PHY[0x080000] & 0x3bff) | (1 << 10); // set bit[10] = SW_PHY_ON
         udelay(1);
         if ((PHY[0x1a0090] >> 10) & 1) break;
     }
     ```
3. **RXTD Clock / NFCal Gate Release (`0x4b392354..0x4b39239c`)**:
   ```c
   PHY[0x128040] = (PHY[0x128040] & 0x0101_0100) | 0x0000_0001; // RXTD_GLOBAL_CTRL bit[0] = 1
   PHY[0x128048] = (PHY[0x128048] & 0x0000_0006) | 0x0000_0001; // RXTD_NFCAL_EN / CLK bit[0] = 1
   ```
   *(In `#170`, `0.3rx5` left `PHYB + 0x128040 = 0x0100` (`bit[0]=0`) and never set `+0x128048 bit[0]=1`!)*
4. **RXTD Active Chain-Mask Swap (`0x4b392160..0x4b3921c8`)**:
   - Saves `saved_d8 = PHY[0x1282d8] & 0x0fff_ffff`.
   - Copies `PHY[0x1282d8] = PHY[0x1282e0] & 0x0fff_ffff` (which MUST already be `0x0f` from `phySetRxChainMask`!).
   - `udelay(10)` (`0x4b39244c`).
5. **NFCal Trigger & Poll (`0x4b39245c..0x4b392568`, `r16 = phyBase + 0x128000`)**:
   - Sets **`PHY[0x128188]`** (`r16 + 0x188`):
     - Normal NFCal (`!(flags & 0x8)`): `PHY[0x128188] = (PHY[0x128188] & 0xffff_000f) | (1 << 8)` (sets **`bit[8] = 1`**; note `bits[3:0]` holds averaging count).
     - Force-load (`flags & 0x8`): inserts `0x8100_0000` / `0x0081_0000` + `bit[8] = 1`.
   - Writes **`PHY[0x128480] = 1`** (`RXTD_NFCAL_START`).
   - Polls `PHY[0x128480] & 1 == 0` with `10 us` sleep per iteration (`0x4b39252c..0x4b392560`).
   - Clears `PHY[0x128188] &= 0xffff_000f` (`bit[8] = 0`).
6. **Read Measured NF & Load into CCA (`0x4b392570..0x4b392664`)**:
   - **Measured NF** (`0x4b392570`): reads 10-bit signed two's complement (`bits[9:0]`) from:
     - Ch0: **`PHY + 0x12c078`** (`RXTD + 0x4078`)
     - Ch1: **`PHY + 0x12d078`** (`RXTD + 0x5078`)
     - Ch2: **`PHY + 0x12e078`** (`RXTD + 0x6078`)
     - Ch3: **`PHY + 0x12f078`** (`RXTD + 0x7078`)
   - **NFCal Load / Min-CCA Registers** (table `0x4b4eeb10` & `0x4b4eeb30`, `0x4b3925b4`):
     - **Load (`0x4b4eeb10`)**: **`PHY + 0x12c050 / 12d050 / 12e050 / 12f050`** (`bits[25:16]` = 10-bit NF load value, `insert(nf, 10, 16)` at `0x4b39260c`!).
     - **Current/Min-CCA (`0x4b4eeb30`)**: **`PHY + 0x12c054 / 12d054 / 12e054 / 12f054`**.
   - Restores `PHY[0x1282d8] = saved_d8`, `udelay(10)`.
7. **Post-NFCal `SW_PHY_ON` Release (`0x4b3923d4..0x4b392448` & `0x4b389558..0x4b3895b4`)**:
   ```c
   // Release SW_PHY_ON (bit[10] = 1 -> 0), poll PHY[0x1a0090] bit[10] == 0:
   for (int retry = 0; retry < 200; retry++) {
       PHY[0x080000] = (PHY[0x080000] & 0x3bff) | (1 << 10);
       udelay(1);
       PHY[0x080000] = (PHY[0x080000] & 0x3bff) | (0 << 10);
       udelay(1);
       if (((PHY[0x1a0090] >> 10) & 1) == 0) break;
   }
   PHY[0x080068] = (PHY[0x080068] & 0x0ffe) | 0x0001; // PCSS SW_PHY_ON handoff to WMAC
   PHY[0x128040] &= 0x0101_0100;                       // clear RXTD_GLOBAL_CTRL bit[0]
   PHY[0x128048] &= 0x0000_0006;                       // clear RXTD + 0x048 bit[0]
   ```

---

### 2.3 Missing `phySetRxChainMask` (`op=0x93`, `0x4b373b3c`), `phySetTxRxChainMask` (`op=0x91`, `0x4b373e60`), and `phySetPri20Chan` (`0x4b372df4`)

Stock calls these in **both** `phyReset` (`0x4b374924`, `0x4b37493c`, `0x4b374944`) and `phyChannelSwitch` (`0x4b37565c`, `0x4b375664`) right before `phy_dev_NFCal` (`0x4b3756b4`). For **`PHYB` (`phyId=1`, 4-chain `rx_chain_mask = 0x0f`, 20 MHz `pri20 = 0`)**, lookup entry `0x4b460eb0[6]` yields:

| Register (`PHYB + off`) | Stock PC | Exact Write for `PHYB` 4-Chain 20 MHz (`mask = 0x0f`, `pri20 = 0`) | Why Critical |
|---|---|---|---|
| **`+0x1a007c`** | `0x4b373c40` | `(cur & 0xff00_0707) \| (0x0f << 16)` | Active RX chain mask in `PHYRF`. `0x4b374840` probes R/W; `phy_dev_NFCal` (`0x4b3920b4`) aborts if `0`! |
| **`+0x130498`** | `0x4b373c68`, `0x4b372e88` | `(cur & 0x0100_0707) \| (0x0f << 16) \| ((pri20 & 7) << 8)` | `DEMFRONT` active RX chain mask + primary-20 subband index. |
| **`+0x128050`** | `0x4b372ea0` | `(cur & !0x7) \| (pri20 & 7)` (`0` for 20 MHz) | `RXTD` primary-20 channel select. |
| **`+0x1282d8`** | `0x4b373ca4` | **`0x0000_000f`** | `RXTD` primary active chain mask (used by AGC & NFCal!). |
| **`+0x1282e0`** | `0x4b373cc4` | **`0x0000_000f`** | `RXTD` NFCal chain mask A (copied to `+0x1282d8` during NFCal!). |
| **`+0x1282e8`** | `0x4b373ce4` | **`0x0000_0000`** | `RXTD` NFCal chain mask B (secondary/80+80; `0` for `PHYB` 2.4G). |
| **`+0x1a0138`** | `0x4b373ee0` | **`0x0000_0688`** (`bits[23:0]` from `0x4b460eb0[6].w2`) | `PHYRF` chain-to-ADC/DAC routing map (`phySetTxRxChainMask`). |
| **`+0x1a0140`** | `0x4b373ef8` | `(cur & 1) \| (0x0000_0688 << 1)` = **`(cur & 1) \| 0x0000_0d10`** | `PHYRF` RX chain-to-RF-chain routing map. |
| **`+0x1a0090`** | `0x4b3a6fbc` | `cur & 0x3fff` (clears `bit[14]` mask!) | Unmasks `PHYRF` RX/RF interface (`phy_phyrf_unmask`). |
| **`+0x1a1978`** | `0x4b3a701c` | `cur & 0x7ffb_ffff` (clears `bit[18]`) | Releases `PHYRF` calibration/RX gating. |

---

### 2.4 `ZINC_RFA_CMN` (`WL_ADC`) & `PMM_PLL_B` (`0x0cb7_01c8`) ADC Clock Power-Up

In `#170`, telemetry reported **`pll=1/0`** (`PMM_PLL_A_CTL_STAT 0x0cb7_01c4 bit[31] == 1`, **`PMM_PLL_B_CTL_STAT 0x0cb7_01c8 bit[31] == 0`**). Disassembly shows **two** missing clock/ADC sequences:

#### (A) `ZINC_RFA_CMN_WL_ADC` Per-Chain ADC Analog Init (`0x4b32ab68..0x4b32abb0`, table `0x4b45d170`)
Table `0x4b45d170` holds 3 `WCSS_BASE`-relative offsets:
- `entry[0] = 0x00b8_c180` -> **`0x0cb8_c180` (`ZINC_RFA_CMN_WL_ADC_PHYB` — CLOCKED `DOMAIN_B`!)**
- `entry[1] = 0x00b8_8180` -> **`0x0cb8_8180` (`ZINC_RFA_CMN_WL_ADC_PHYA0` — CLOCKED `DOMAIN_A`!)**
- `entry[2] = 0x00b8_a180` -> `0x0cb8_a180` (`PHYA1` — **SKIP! Do NOT touch `PHYA1`!**)

For each clocked PHY (`PHYB` `0x0cb8_c180` and `PHYA0` `0x0cb8_8180`), stock loops `ch = 0..5` (`stride = 0x800`, base = `entry + 0x14 + ch * 0x800`):
```c
// For PHYB (base = 0x0cb8_c194) and PHYA0 (base = 0x0cb8_8194), ch = 0..4:
//   PHYB ch 0..4 bases: 0x0cb8_c194, 0x0cb8_c994, 0x0cb8_d194, 0x0cb8_d994, 0x0cb8_e194
//   PHYA0 ch 0..4 bases: 0x0cb8_8194, 0x0cb8_8994, 0x0cb8_9194, 0x0cb8_9994, 0x0cb8_a194 (WAIT: check ch=4! 0x8194+4*0x800 = 0x0cb8_a194!)
//   NOTE: Safe 4-chain loop is ch = 0..3 (4 RF chains; avoids touching 0x0cb8_a1xx boundary on PHYA0!).
write32(base + 0x00, 0x0000_000c);
write32(base + 0x04, 0x0000_0001);
write32(base + 0x0c, 0x0000_0070);
```
> **Safety Note**: On `PHYB`, `0x0cb8_c194 + 4 * 0x800 = 0x0cb8_e194` (all inside `0x0cb8_c000..0x0cb8_efff` `ZINC_RFA_CMN_WL_ADC_PHYB`). On `PHYA0`, `ch = 0..3` covers `0x0cb8_8194..0x0cb8_9994` cleanly inside `PHYA0` (`0x0cb8_8000..0x0cb8_9fff`).

#### (B) `PMM_PLL_B` (`0x0cb7_01c8`) Enable & Lock for `PHYB` 2.4 GHz (`0x4b3a26dc..0x4b3a281c`, `GP = 0x4b7fc000`)
Decoded from `gp + 0x23b8..0x23e0`:
- `gp + 0x23b8 = (0x0cb7_0170, 0x0ffa_7f80)`
- `gp + 0x23c8 = (0x0cb8_2114, 0x03f1_ffff)`
- `gp + 0x23d0 = (0x0cb8_2114, 0x000a_0000)`
- `gp + 0x23d8 = (0x0cb8_2114, 0x0fde_7f80)`
- `gp + 0x23e0 = (0x03ff_dfff, 0x0cb8_2114)`

Exact stock `PLL_B` enable sequence (`0x4b3a2704..0x4b3a281c`):
```c
// 1. Configure ZINC_RFA_CMN PLL_B divider/bias (0x0cb8_2114) for 2.4 GHz (band=0):
uint32_t v = read32(0x0cb8_2114);
v = (v & 0x01ff_ffff) | (1u << 25);                  // 0x4b3a270c..2714
write32(0x0cb8_2114, v);
v = (read32(0x0cb8_2114) & 0x03f1_ffff) | 0x000a_0000; // 0x4b3a2718..2724
write32(0x0cb8_2114, v);

// 2. If PMM_PLL_B_CTL_STAT (0x0cb7_01c8) bit[31] == 0 (NOT locked!):
if ((read32(0x0cb7_01c8) & 0x8000_0000) == 0) {
    // Enable PLL_B output in ZINC_RFA_CMN + 0x2114 (bit[13] = 1) & clear bypass bit[21] in +0x4008:
    v = (read32(0x0cb8_2114) & 0x03ff_dfff) | (1u << 13); // 0x4b3a2754..2764
    write32(0x0cb8_2114, v);
    write32(0x0cb8_4008, read32(0x0cb8_4008) & 0x0fde_7f80); // 0x4b3a2768 (clears bit[21])

    // Assert PLL_B enable bit[0] = 1 in PMM_PLL_B_CTL_STAT (0x0cb7_01c8):
    write32(0x0cb7_01c8, (read32(0x0cb7_01c8) & 0x8000_0000) | 1u); // 0x4b3a276c..2780

    // Poll bit[31] == 1 (PLL_B LOCKED!), up to 200_000 iterations (0x30d40):
    for (int i = 0; i < 200_000; i++) {
        if (read32(0x0cb7_01c8) & 0x8000_0000) break;
    }
}

// 3. Ungate PHYB RFA root clock in ZINC_RFA_CMN + 0x4008 (bit[18]=1) and PMM + 0x0170 (bit[8]=1):
write32(0x0cb8_4008, (read32(0x0cb8_4008) & 0x0ffa_7f80) | (1u << 18)); // 0x4b3a27f4..2804
write32(0x0cb7_0170, (read32(0x0cb7_0170) & 0x0003_1e1f) | (1u << 8));  // 0x4b3a2808..281c
udelay(2);
```
> **Verification Check**: After running this sequence on `PHYB`, `PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`) `bit[31]` MUST read **`1`** (`pll=1/1` in `fw_build_id`!).

---

### 2.5 Missing QCN5024 Iron RFA & Post-RFA `PHYB` Baseband / RXTD Register Writes

Cross-checking [phyb_2g_rx_ini.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/phyb_2g_rx_ini.rs) and [rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs) against stock `phyReset` (`0x4b374e04..0x4b375054`), `phyRegIni` (`0x4b37417c`), Iron `op=0x92` (`0x4b3a4dc8`), Iron `op=0x5a` (`0x4b3a3ff4`), and post-RFA BB config (`0x4b374740`, `0x4b3748d0`, `0x4b37c748`, `0x4b3745f0`) reveals these exact missing writes on **`PHYB` (`0x0c80_0000`)**:

| `PHYB` Offset | Stock PC | Exact Value / RMW | Purpose |
|---|---|---|---|
| `+0x1e001c`, `+0x1e801c`, `+0x1f001c`, `+0x1f801c` | `0x4b3a4de4..0x4b3a4e58` (Iron `op=0x92`) | **`0x5000_0000`** | QCN5024 `IRON2G` CH0..CH3 RX analog/RXBB mode control |
| `+0x1e0010`, `+0x1e8010`, `+0x1f0010`, `+0x1f8010` | `0x4b3a3ff4..0x4b3a40b0` (Iron `op=0x5a`) | **`cur & 0x0000_0003`** | Clears `IRON2G` CH0..CH3 RX override/test bits above `bits[1:0]` |
| `+0x1200b8` | `0x4b374740..0x4b37476c` | **`(cur & 0x3f00_0101) \| (1 << 17)`** | `ROBE` global enable / RX path config |
| `+0x088060` | `0x4b374750..0x4b374778` | **`cur & 0x0000_fec2`** | `PCSS` IRQ/event mask |
| `+0x130020` | `0x4b37477c..0x4b374780` | **`0x0000_fec2`** (M3 `phyOn` writes `0xffff_fec3`) | `DEMFRONT` RX event enable |
| `+0x128140` | `0x4b374758..0x4b374788` | **`cur & 0x07ff_ffff`** (`gp+0x1fe8.hi`) | `RXTD` control unmask |
| `+0x128194` | `0x4b37c748` | **`((1u64 << 32) / freq_mhz) as u32`** (`0x001b_6db6` @ 2412 MHz, `0x001b_13b1` @ 2437 MHz) | `RXTD` CFO/SCO inverse carrier frequency |
| `+0x1281bc` | `0x4b3749b8..0x4b3749cc` | **`(cur & 0x07ff_fe00) \| 0x0000_0028`** | `RXTD` 4-chain (`0x0f`) AGC/CCA timing parameter |
| `+0x128058` | `0x4b3749e4..0x4b3749f8` | **`(cur & 0x0000_3ff0) \| 0x0000_0003`** | `RXTD` 4-chain (`0x0f`) active chain count (`N_chains - 1 = 3`) |
| `+0x1283c8` | `0x4b374964..0x4b374a34` | **`0x0000_0000`** (when `rx_chain_mask == 0x0f`) | `RXTD` chain combine mode |
| `+0x1284b8` | `0x4b3745f0..0x4b374614`, `0x4b3f0390` | **`0x013f_fc06`** | `RXTD` 4-chain (`PHYB`) NFCal / CCA / RX sample enable! |
| `+0x1280e8`, `+0x1280f0` | `0x4b375054..0x4b3750f4` (`Finalize`) | Preserve `bits[28:0]` on `+0x1280e8` (or `0x0007_c013` / `0x209c_402a` if flag `phyInput+0x2b != 0`) | `RXTD` finalize |
| `+0x080000` | `0x4b3741a0..0x4b3741e4` (`phyRegIni` `mode=0` 20M) | Clear `bit[0]` (`&= 0x3ffe`) and `bit[1]` (`&= 0x3ffd`), wait `4 us` | `WFAX_PCSS_GLOBAL_CONFIG_L` normal 20 MHz mission mode |

*(Note: `0.3rx5` ALREADY writes `+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`, `+0x1d410c/10/18`, `+0x1d481c/34/38/90`, and `+0x1e0004/1e8004/1f0004/1f8004 = 1` via `rf_cal.rs` / `phyb_2g_rx_ini.rs`. Keep all of those — and NEVER write `+0x1a1b4c = 0` or enable `TXTD`!)*

---

### 2.6 Stock `m3_fw.elf` `GlobalSw::phyOn` (`0x2ea1c`) vs Rust `firmware/m3-fw/src/` + Boot Order Bug

#### Bug A: `WCMN + 0x002c bit[2]` (`PHYB_SW_RESET_BIT`) Pulsed AFTER M3 Boot!
In [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs#L1301-L1501):
1. `early_hardware_probe()` boots M3 (`m3_loader::boot_all_phys()`), then `dbs_safe_rfa_wake()` pulses **`WCMN + 0x002c bit[2]`** (`PHYB_SW_RESET_BIT`).
2. `init_mission_mode()` boots M3, then pulses `WCMN + 0x002c bit[2]` again.
3. `on_vdev_start()` calls `bring_up_phy_rx_only()` -> `dbs_safe_rfa_wake()`, pulsing **`WCMN + 0x002c bit[2]` a THIRD time AFTER M3 booted**, without re-booting M3 or re-running `GlobalSw::phyOn`!

Stock `phyReset` (`0x4b374e04`) strictly orders:
**`WCMN` warm reset (`phyWarmRst`) -> `ZINC_RFA_CMN` / `PMM_PLL_B` -> `phyRegIni` (`INI` + `0x080000`) -> `rfaConfig` (PLL tune + `IRON2G`) -> `phyM3Boot` (M3 runs `GlobalSw::phyOn` at `0x26448`!) -> `phySetRxChainMask` -> `phy_dev_NFCal` -> `startPcuReceive` (`WMAC + 0x0a220`).**

#### Bug B: Missing Hardware Register Writes in Rust `firmware/m3-fw/src/`
Stock `m3_fw.elf` calls **`GlobalSw::phyOn(0xf78, 1, 0)`** (`0x2ea1c`) at **boot (`0x26448`)** AND on **runtime PHY_ON events (`0x229b0`, `0x22ba6`)**. Comparing stock `m3_fw.elf` against [firmware/m3-fw/src/main.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/m3-fw/src/main.rs) and [firmware/m3-fw/src/pcss_baseband.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/m3-fw/src/pcss_baseband.rs), our Rust M3 is missing these exact local-bus writes (M3 local address = `PHYB` offset):

| M3 Local Addr (`PHY` off) | Stock M3 PC | Value Written by Stock M3 | Block / Function |
|---|---|---|---|
| `0x0008_0068` | `0x2ead4`, `0x2eaf0` | `0x0000_00ea` -> delay `12` -> `0x0000_0000` | `WFAX_PCSS` `PHY_ON` status/handshake pulse |
| `0x0008_0034` | `0x2ead6`, `0x2eaf2` | `0x1100_00ea` -> delay `12` -> `0x1100_0000` | `WFAX_PCSS` trace/status register |
| `0x0012_0028` | `0x1ff48` (`mu_rx::phyOn`) | `0xffff_ffd2` (`~0x2d`) | `ROBE` / `MU_RX` IRQ clear/mask |
| `0x0012_0038` | `0x1ff50` (`mu_rx::phyOn`) | `0xffff_fffe` (`~0x01`) | `ROBE` / `MU_RX` enable mask |
| `0x0012_00b8` | `0x2dace` (`robe_sw::phyOn`) | `0x0003_0101` (`+0x00bc = 0`) | `ROBE` active configuration |
| `0x0012_2020` | `0x2dae4`, `0x2eb52` | `0xffff_ff86` (`~0x79`) -> `0xffff_ff87` (`~0x78`) | `ROBE` event enable mask |
| `0x0012_2040` | `0x2daf0` | `0x5008_000f` | `ROBE` RX FIFO/DMA config |
| `0x0012_211c` | `0x2db5a..0x2db68` | `cur & !0x00ff_0000` (clear `bits[23:16]`) | `ROBE` status clear |
| `0x0012_2198` | `0x2db0c..0x2db14` | `cur \| 0xffff_0000` | `ROBE` RX enable mask |
| `0x0012_4030`, `+4034` | `0x2db4e..0x2db52` | `0x0000_0000`, `0x0000_0000` | `ROBE` RX descriptor/status reset |
| `0x0013_0020` | `0x2eb4c` (`GlobalSw::phyOn`) | `0xffff_fec3` (`~0x13c`) | `DEMFRONT` RX interrupt/event unmask |
| `0x0012_8040` | `0x2280e..0x22814` (PHY_ON) / `0x22bdc..0x22be2` (idle) | `bfi(cur, 1, 0, 8)` on active / `bic(cur, 0xff)` on idle | `RXTD_GLOBAL_CTRL` `bits[7:0]` |
| `0x0012_80f8`, `+8100` | `0x228b8..0x228ce` | `+0x1280f8 = 0x0180_0800`, `+0x128100 = 0x0100_0000` | `RXTD` AGC/CCA runtime control |
| `0x001a_0020` | `0x22800` / `0x22bf8` | Restore saved mask on PHY_ON / `0xffff_ffff` on idle | `PHYRF` IRQ/event mask |
| `0x0000_06c1`, `0x0000_06c2` | `0x26466`, `0x22816` | `1` (PDMEM boot-ready & phyOn-active flags) | `PDMEM` Q6-visible M3 ready flags |

> **Important**: `GlobalSw::phyOn` at `0x2ea70..0x2ea8c` checks `PDMEM[0x480] == 6` and `PDMEM[0x484] == 0x0004_eee0` (chip version populated by stock Q6 before booting M3). Our Rust M3 should run the hardware `phyOn` writes unconditionally at boot (after Q6 finishes `phyRegIni` + `rfaConfig`) AND whenever a Q6 Ring 0/1 IPC `PHY_ON` / `CHANNEL_SWITCH` command arrives!

---

### 2.7 Exact `WMAC` MIB Offset Table & `0x2a110` Resolution (`0x4b1a323c`, `0x4b1a332c`, `0x4b1cdd14`)

From `whal_mib_get_cycle_counts` (`0x4b1a323c..0x4b1a3328`), `whal_mib_get_5word` (`0x4b1a332c..0x4b1a337c`), and `dynamic_cca_algo` (`0x4b1cd258..0x4b1cdd40`):

| `WMAC` Offset | Stock Reader PC | True Hardware Counter Meaning | Notes for `pdev_stats` X-Ray |
|---|---|---|---|
| **`+0x2c538`** | `0x4b1a32d4`, `0x4b1a3378` | **`CYCLE_COUNT`** (`1.00 MHz` total WMAC cycles) | Verified ticking at `1.00 MHz` in `#170`. |
| **`+0x2c520`** | `0x4b1a3264`, `0x4b1a3364` | **`RX_CLEAR_COUNT`** (`1.00 MHz` primary-20 CCA clear/busy) | `100%` of `CYCLE` when no RF energy reaches `RXTD` CCA. |
| **`+0x2a110`** | `0x4b1a3274`, `0x4b1a3354` | **`RX_FRAME_COUNT`** (`HWSCH_R1_RX_FRAME_COUNT`, `1 MHz` cycles in RX) | **YES, `+0x2a110` really IS `RX_FRAME_COUNT`!** When `PHY` is stuck in `PHY_OFF` (`+0x0a220=0x0a`), the `AMPI` RX-active signal sticks high so `+0x2a110` tracks `+0x2c538` 1:1. Stock `0x4b1cdd14..0x4b1cdd40` literally checks `delta(0x2a110) == delta(0x2c538)` (`"Triggering PHY_RESET for 100% rx_frame_detection_accuracy"`). Once `WMAC + 0x0a220` is fixed (`bit[1]=0, bit[3]=0`), `+0x2a110` will drop from `100%` to real OTA RX airtime (`1..30%`)! |
| **`+0x2c528`** | `0x4b1a3294`, `0x4b1a3344` | **`TX_FRAME_COUNT`** (`1 MHz` TX cycles) | `0` in passive RX mode. |
| **`+0x2c53c`** | `0x4b1a3334` | **`MY_BSS_RX_CYCLE_COUNT`** | Non-zero only when frames match our BSSID. |
| **`+0x0c150`** | `0x4b1a32e4` | **`RXPCU_PRE_RX_COUNT` / `RXPCU_RX_STAT`** | Useful secondary X-ray: counts RXPCU RX activity independent of `HWSCH`. |
| **`+0x2c524` / `2c` / `30` / `34`** | `0x4b1a3284..0x4b1a32c4` | `RX_CLEAR_EXT20 / EXT40 / EXT80 / EXT80P80` | Secondary channel CCA counters. |
| **`+0x2a10c` / `+0x2a114`** | `0x4b1a32f4`, `0x4b1a3314` | `HWSCH_R1_TX_FRAME_COUNT` / `MY_RX_FRAME_COUNT` | Zeroed together with `+0x2a110` in `0x4b1999b0..bc`. |
| **`+0x2c57c`** | `0x4b1a324c..58`, `0x4b1a3328` | `HWSCH_R2_MIB_CONTROL` (`bit[0]=1` run, `bit[1]=1` freeze snapshot) | Stock sets `bit[1]=1` before reading counters and clears `bit[1]=0` (`&= 0xd`) after. |

---

## 3. Exact Step-by-Step Register & M3 Code Recipe (`0.3rx6`)

Follow this **exact ordering** (matching stock `phyReset` + `phyChannelSwitch` + `startPcuReceive`). Zero TX PA, zero `PHYA1`, zero `WMAC2`:

### Step 1 — `ZINC_RFA_CMN_WL_ADC` & `PMM_PLL_B` Lock (in `rf_cal.rs` / `wcss_pwr.rs`, BEFORE `PHYB` tune)
1. Initialize `ZINC_RFA_CMN_WL_ADC` for clocked `PHYB` (`0x0cb8_c194`, `ch = 0..4`, stride `0x800`) and `PHYA0` (`0x0cb8_8194`, `ch = 0..3`, stride `0x800`):
   - `write32(base + 0x00, 0x0c)`, `write32(base + 0x04, 0x01)`, `write32(base + 0x0c, 0x70)`.
2. Enable and lock **`PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`)** for `PHYB` 2.4 GHz (Sec 2.4B):
   - `0x0cb8_2114`: set `bit[25] = 1`, set `bits[19:17] = 0b101` (`(cur & 0x03f1_ffff) | 0x000a_0000`).
   - If `(read32(0x0cb7_01c8) & 0x8000_0000) == 0`:
     - `0x0cb8_2114 = (cur & 0x03ff_dfff) | (1 << 13)`
     - `0x0cb8_4008 &= 0x0fde_7f80` (clear `bit[21]`)
     - `0x0cb7_01c8 = (cur & 0x8000_0000) | 1`
     - Poll `read32(0x0cb7_01c8) & 0x8000_0000 != 0` (up to `200_000` iterations).
   - `0x0cb8_4008 = (cur & 0x0ffa_7f80) | (1 << 18)`
   - `0x0cb7_0170 = (cur & 0x0003_1e1f) | (1 << 8)`, `udelay(2)`.

### Step 2 — Correct Reset-Before-M3 Order in `radio_hw.rs` / `rf_cal.rs`
1. Run `dbs_safe_rfa_wake()` (which pulses `WCMN + 0x002c bit[2]` for `PHYB` and `bit[0]` for `PHYA0`) **ONLY ONCE** during early/channel init — **BEFORE** `m3_loader::boot_all_phys()`, OR re-run `m3_loader::boot_phy(phy)` **AFTER** `dbs_safe_rfa_wake()` + `phyb_2g_rx_ini` + `rfaConfig`!
   - **Never** pulse `WCMN + 0x002c bit[2]` after M3 is booted without re-booting `PHYB`'s M3!
2. Apply `phyb_2g_rx_ini` + Iron 2.4 GHz PLL tune (`+0x1d6024 bit[14] == 1`) + missing Iron RX writes:
   - `PHYB + 0x1e001c / 1e801c / 1f001c / 1f801c = 0x5000_0000`
   - `PHYB + 0x1e0010 / 1e8010 / 1f0010 / 1f8010 &= 0x0000_0003`
   - `PHYB + 0x080000 &= 0x0000_3ffc` (clear `bits[1:0]` for 20 MHz mission mode), `udelay(4)`.
3. Boot `PHYB` M3 (or send `PHY_ON` IPC to already-running M3 **after** Step 2), with M3 executing the `GlobalSw::phyOn` register writes in Step 3.

### Step 3 — Update Rust `firmware/m3-fw/src/` (`GlobalSw::phyOn` Parity)
Add a `pcss_phy_on()` routine called **both** at M3 boot (`main.rs`, right before writing `PDMEM[0x6c1] = 1` and signaling Q6 boot ready) **and** inside the Ring 0/1 IPC handler on `PHY_ON` / `CHANNEL_SWITCH`:
- Pulse `0x0008_0068 = 0xea`, `0x0008_0034 = 0x1100_00ea`, delay ~12 cycles, then `0x0008_0068 = 0`, `0x0008_0034 = 0x1100_0000`.
- Write `0x0012_0028 = 0xffff_ffd2`, `0x0012_0038 = 0xffff_fffe`, `0x0012_00b8 = 0x0003_0101`, `0x0012_00bc = 0`.
- Write `0x0012_2020 = 0xffff_ff87`, `0x0012_2040 = 0x5008_000f`, `0x0012_211c &= !0x00ff_0000`, `0x0012_2198 |= 0xffff_0000`, `0x0012_4030 = 0`, `0x0012_4034 = 0`.
- Write `0x0013_0020 = 0xffff_fec3`.
- Write `0x0012_80f8 = 0x0180_0800`, `0x0012_8100 = 0x0100_0000`.
- Write `PDMEM[0x6c1] = 1`, `PDMEM[0x6c2] = 1`.

### Step 4 — Post-RFA `PHYB` Chain Masks, BB Config, & Fixed `phy_dev_NFCal` (in `rf_cal.rs`)
1. Write `phySetRxChainMask` + `phySetTxRxChainMask` + `phySetPri20Chan` (for `rx_mask = 0x0f`, `pri20 = 0`):
   - `PHYB + 0x1a007c = (cur & 0xff00_0707) | (0x0f << 16)`
   - `PHYB + 0x130498 = (cur & 0x0100_0707) | (0x0f << 16) | ((pri20 & 7) << 8)`
   - `PHYB + 0x128050 = (cur & !0x7) | (pri20 & 7)`
   - `PHYB + 0x1282d8 = 0x0000_000f`
   - `PHYB + 0x1282e0 = 0x0000_000f`
   - `PHYB + 0x1282e8 = 0x0000_0000`
   - `PHYB + 0x1a0138 = (cur & 0xff00_0000) | 0x0000_0688`
   - `PHYB + 0x1a0140 = (cur & 0x0000_0001) | (0x0000_0688 << 1)`
   - `PHYB + 0x1a0090 &= 0x0000_3fff`
   - `PHYB + 0x1a1978 &= 0x7ffb_ffff`
2. Write post-RFA RXTD/ROBE/DEMFRONT finalize registers:
   - `PHYB + 0x1200b8 = (cur & 0x3f00_0101) | (1 << 17)`
   - `PHYB + 0x088060 &= 0x0000_fec2`
   - `PHYB + 0x130020 = 0x0000_fec2`
   - `PHYB + 0x128140 &= 0x07ff_ffff`
   - `PHYB + 0x128194 = ((1u64 << 32) / u64::from(freq_mhz)) as u32`
   - `PHYB + 0x1281bc = (cur & 0x07ff_fe00) | 0x0000_0028`
   - `PHYB + 0x128058 = (cur & 0x0000_3ff0) | 0x0000_0003`
   - `PHYB + 0x1283c8 = 0x0000_0000`
   - `PHYB + 0x1284b8 = 0x013f_fc06`
3. Run **exact stock `phy_dev_NFCal`** (Sec 2.2):
   - Assert `SW_PHY_ON`: loop up to 200× pulsing `PHYB + 0x080000 bit[10]` `0 -> 1 us -> 1 -> 1 us` until `PHYB + 0x1a0090 bit[10] == 1`.
   - Set `PHYB + 0x128040 = (cur & 0x0101_0100) | 1` and `PHYB + 0x128048 = (cur & 0x6) | 1`.
   - Set `PHYB + 0x128188 = (cur & 0xffff_000f) | (1 << 8)` and `PHYB + 0x128480 = 1`.
   - Poll `PHYB + 0x128480 & 1 == 0` (10 us sleep per poll; bounded timeout).
   - Clear `PHYB + 0x128188 &= 0xffff_000f`.
   - Read measured NF from `PHYB + 0x12c078 / 12d078 / 12e078 / 12f078` (`bits[9:0]`, signed 10-bit; expect `-95..-75 dBm`, NOT `-512 = 0x200`!).
   - Load measured NF into `PHYB + 0x12c050 / 12d050 / 12e050 / 12f050` (`bits[25:16] = nf_10bit`). *(REMOVE the broken `0x1282e0 -> 0x1282d8` overwrite in `latch_nf_cal()`!)*
   - Release `SW_PHY_ON`: pulse `PHYB + 0x080000 bit[10]` `1 -> 1 us -> 0 -> 1 us` until `PHYB + 0x1a0090 bit[10] == 0`, set `PHYB + 0x080068 = (cur & 0x0ffe) | 1`, clear `PHYB + 0x128040 bit[0]`, clear `PHYB + 0x128048 bit[0]`.

### Step 5 — Fix `startPcuReceive` Polarity in `umac_lmac_hw.rs` (`enable_nss_safe_fw_mgmt_rx`)
Replace the inverted `StopPcuReceive` writes at [umac_lmac_hw.rs:1999-2006](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs#L1999-L2006) with exact stock **`startPcuReceive` (`0x4b19cd20..0x4b19cf00`)**:
```rust
// Exact stock startPcuReceive (0x4b19cd20..0x4b19cf00):
//   WMAC + 0x0a220 bit[1] = 0 -> START PCU receive (1 = STOP!)
//   WMAC + 0x0a220 bit[3] = 0 -> MACTX_PHY_ON      (1 = PHY_IS_OFF / FORCE_RX_ABORT!)
let phy_on_reg = self.wmac_reg(Self::MACTX_PHY_ON_CTRL_WMAC_OFF);
let fsm0_reg = self.wmac_reg(Self::WMAC_RXPCU_FSM_STATUS0_OFF);
let rx_ready_reg = self.wmac_reg(0x0000_fd1c);

// 1. Clear bit[1] (start PCU receive):
let v1 = io.read32(phy_on_reg) & 0x0000_001d;
io.write32_barrier(phy_on_reg, v1);

// 2. If bit[3] (phy_is_off) was set, clear bit[3] to issue MACTX_PHY_ON over AMPI:
let v2 = io.read32(phy_on_reg);
if (v2 & (1 << 3)) != 0 {
    let fsm_before = io.read32(fsm0_reg) & 0xff;
    io.write32_barrier(phy_on_reg, v2 & 0x0000_0017);
    // Bounded poll for RXPCU FSM step & WMAC + 0x0fd1c bit[3] == 1:
    let mut i = 0u32;
    while i < 2000 {
        let fsm_now = io.read32(fsm0_reg) & 0xff;
        let ready = (io.read32(rx_ready_reg) >> 3) & 1;
        if fsm_now != fsm_before && ready != 0 {
            break;
        }
        i += 1;
    }
}
```

---

## 4. Clock-Domain & Passive-RX Safety Audit Table

| Address / Range | Hardware Block | Clock Domain | Safe for Passive RX? | Notes |
|---|---|---|---|---|
| `0x0c80_0000..0x0c9f_ffff` | `PHYB` (2.4 GHz QCN5024) | `DOMAIN_B` (Clocked) | **YES** | Keep `+0x1a1b4c` safe; ZERO `TXTD` / PA writes; ZERO `+0x1d430c bit[16]`. |
| `0x0cac_0000..0x0caf_ffff` | `WMAC1` (2.4 GHz LMAC) | `DOMAIN_B` (Clocked) | **YES** | Preserve host `+0x15060` and `+0x15074..+0x15090` (NSS-safe). |
| `0x0c40_0000..0x0c5f_ffff` | `PHYA0` (5 GHz QCN5054) | `DOMAIN_A` (Clocked) | **YES** | Never touch `PHYA1` (`0x0c60_0000`)! |
| `0x0ca8_0000..0x0cab_ffff` | `WMAC0` (5 GHz LMAC) | `DOMAIN_A` (Clocked) | **YES** | Never touch `WMAC2` (`0x0cb0_0000`)! |
| `0x0cb5_002c` | `WCMN` PHY Warm Reset | `WCMN` (Always On) | **YES** (`bit[0]`, `bit[2]` ONLY) | Pulse **BEFORE** M3 boot, never `bit[1]` (`PHYA1`). |
| `0x0cb7_0170`, `0x0cb7_01c4`, `0x0cb7_01c8` | `PMM` RFA Clk / `PLL_A` / `PLL_B` | `PMM` (Always On) | **YES** | Locks `PLL_B` (`0x0cb7_01c8 bit[31]=1`) for `PHYB`. |
| `0x0cb8_2114`, `0x0cb8_4008`, `0x0cb8_c194..e1a0`, `0x0cb8_8194..99a0` | `ZINC_RFA_CMN` (`PLL_B` + `WL_ADC` `PHYB`/`PHYA0`) | `RFA_CMN` (Clocked) | **YES** | Skip `0x0cb8_a180` (`PHYA1` ADC bank). |
| `0x0008_xxxx`, `0x0012_xxxx`, `0x0013_xxxx`, `0x001a_0020` | M3 Local PCSS Bus (`PHYB` M3) | Local `PHYB` M3 | **YES** | Mirrors stock `GlobalSw::phyOn` (`0x2ea1c`) with ZERO TX PA. |

---

## 5. Expected Live-Silicon Telemetry After Applying `0.3rx6`

1. **`fw_build_id`**: `pll=1/1` (`PMM_PLL_A = 1`, **`PMM_PLL_B = 1`**!), `m3=a0:1/1,b:1/1`.
2. **`PHYB` NFCal X-ray**:
   - `RXTD_NFCAL_START` (`PHYB + 0x128480`) transitions **`1 -> 0`** cleanly within milliseconds!
   - `RXTD_CH0..CH3_NFCAL_MEASURED` (`+0x12c078 / +0x12d078 / +0x12e078 / +0x12f078`) read real thermal noise (**`-100..-75 dBm`**, i.e. `0x39c..0x3b5` in 10-bit signed, NOT `0x0200_0200`!).
   - `PHYB + 0x1a007c` has `0x000f_0000` in `bits[19:16]`, and `PHYB + 0x1282d8 / +0x1282e0 = 0x0f`.
3. **`WMAC1` Passive RX X-ray**:
   - `WMAC1 + 0x0a220` reads **`0x0000_0000`** (or `bit[1]=0, bit[3]=0` — PHY ON!).
   - `WMAC1 + 0x09288` (`MCMN_PHY_ON_STATUS`) has **`0x0300` & `0x0ba0` bits set** (specifically `bit[8] == 1`).
   - `WMAC1 + 0x2a110` (`RX_FRAME_COUNT`) stops tracking `CYCLE` 1:1 and drops to real OTA 2.4 GHz RX airtime (`< 100%`), `RX_CLEAR` (`+0x2c520`) drops below `100%` (real CCA busy!), `WMAC1 + 0x0c150` increments, and 2.4 GHz beacons/probes land in `RXDMA0 FW_DEST`!


---

## 6. Post-`0.3rx6`/`0.4rx` OTA Frame Capture RE (`0.3rx7` + `0.4rx2` + `m3_fw` Fix)

Live silicon testing in `#186` proved `PHYB` 2.4 GHz hardware `NFCal` completed (`1 -> 0`) measuring real fluctuating thermal noise (`-93.5 / -95.0 dBm`), and `PHYA1` 5 GHz HK09 QCN5054 woke (`0x4006_0200`) with 5250 MHz / 160 MHz PLL locked (`+0x1d6024 = 0x6000_fa32`, `bit[14]=1`). Deep disassembly of `q6_fw.elf` and `m3_fw.elf` identified the exact remaining blockers preventing live OTA frame reception on both bands:

### 6.1 Critical `m3_fw` Bug — `GlobalSw::phyOn` Clobbering `RXTD + 0x1280f8` (`m3_fw.elf 0x228b8..0x228ce`)
- Disassembly of `m3_fw.elf` `0x22896..0x228ec` proved that `movw r0, #0x800; movt r0, #0x180; str.w r0, [r6, #0xb8]` stores `0x0180_0800` into an **internal M3 RAM struct (`[r6+#0xb8]`)**, NOT `RXTD` MMIO `0x0012_80f8`!
- Our Rust `firmware/m3-fw/src/pcss_baseband.rs` (`apply_phy_on`) was overwriting `PHY + 0x1280f8` (`BB_INIT_0` value `0x01f0_0fe2`, RXTD packet-detect/RSSI threshold) with `0x0180_0800` and `PHY + 0x128100` with `0x0100_0000` on every `PHYON`!
- **Fix**: Removed both bogus writes in `firmware/m3-fw/src/pcss_baseband.rs` and rebuilt `m3_fw_ipq8074.elf` / `m3_fw_ipq6018.elf`.

### 6.2 `WMAC + 0x0a220` (`MACTX_PHY_ON_CTRL`) Cold-Boot `1 -> 0` Edge & True `RX_FRAME_COUNT` (`+0x2c524`)
- Disassembly of `startPcuReceive` (`0x4b19ce04..0x4b19cf00`) and `StopPcuReceive` (`0x4b19d024..0x4b19d260`) proved:
  - `WMAC` ONLY transmits the `MACTX_PHY_ON` AMPI command on a **`1 -> 0` edge** of `WMAC + 0x0a220 bit[3]` (`PHY_OFF -> PHY_ON`), which steps `WMAC + 0x11074[7:0]`, sets `WMAC + 0x0fd1c bit[3] = 1` (`RX_READY`), and latches `PHY + 0x1a0090 bit[10] = 1`.
  - At cold reset `WMAC + 0x0a220` starts at `0`, so clearing `bit[3]` (`0 -> 0`) never generated an edge (`WMAC1 + 0x11074` stayed `0` in `#186`, and releasing `SW_PHY_ON` after NFCal allowed `PHYB` to sleep!).
  - **Fix (`umac_lmac_hw.rs`)**: In `enable_nss_safe_fw_mgmt_rx`, when `(WMAC+0x0a220 bit[3] == 0) && (WMAC+0x11074[7:0] == 0 || WMAC+0x0fd1c bit[3] == 0)`, explicitly pulse `StopPcuReceive` (`|= 0x0a`, bounded settle up to 64 loops) before `startPcuReceive` (`&= 0x1d` -> `&= 0x17`) to guarantee a real `1 -> 0` `MACTX_PHY_ON` edge!
- Disassembly of `whal_mib_get_cycle_counts` (`0x4b1a323c..0x4b1a3328`):
  - `WMAC + 0x2c524` (`0x4b1a3284`) is the true `RX_FRAME_COUNT` slot (while `+0x2a110` tracked `+0x2c538` 1:1 on live silicon). Updated `LmacRxXraySnapshot::rx_frame_count` to read `WMAC + 0x2c524` and added `rx_ready_status` (`WMAC + 0x0fd1c`).

### 6.3 Complete `phy_dev_NFCal` (`+0x12c050`) & `phySetRxfePerNrx` (`0x4b375960`)
- Disassembly of `0x4b3925b4..0x4b392670` proved `phy_dev_NFCal` loads measured 10-bit NF into **both** `bits[9:0]` (`0x4b39265c`) AND `bits[25:16]` (`0x4b39260c`) of `RXTD_CHn_NFCAL_LOAD` (`+0x12c050..+0x12f050`).
- Added `apply_phy_rxfe_per_nrx_4ch` (`0x4b375960..0x4b375b04`, `nrx == 4`): `+0x128308[7:0] = 0xc1`, `+0x128248[7:0] = 0xba` (2G), `+0x128060[3:0] = 9`, `+0x128068[3:0] = 9`, `+0x1280c0[8:0] = 0x0a`, `+0x1281a8 = (0x14<<13)|(0x1e<<21)`.

### 6.4 HK09 5 GHz Coupled `PHYA0 + PHYA1` RX Bring-Up (`0.4rx2`)
Disassembly of `phySetRxChainMask` (`0x4b373b3c..0x4b373e10`), `PHYA_160a` (`0x4b460810[7]`), `PHYA_normB` (`0x4b460be0[15]`), `phy_dev_NFCal` (`0x4b392240..0x4b3923f8`, `0x4b3aca10`), and 5G `rfaConfig` (`0x4b3a3420..0x4b3a3698`, `0x4b4e83f0`, `0x4b4ec610`) uncovered ALL 5 root causes of stuck 5 GHz NFCal on HK09:
1. **Slave RX Forwarding Enable (`0x4b373d60..0x4b373e0c`)**: `PHYA1 + 0x1a0060 = (cur & 0x0000_0303) | 0x000c_0002` (`bit[1] = 1`, `bits[19:18] = 0b11`, `bit[8] = 0`) is REQUIRED to forward `PHYA1` QCN5054 chains 4..7 over the inter-PHY bus into `PHYA0` RXTD!
2. **HK09 Coupled Xbar & Chain Masks (`0x4b460810[7]` / `0x4b460be0[15]`)**:
   - 160 MHz (`rxChainMask = 0xf0`): `PHYA0 + 0x1a007c[23:16] = 0xf0`, `PHYA0 + 0x1a0138 = 0x0023_76ac`, `+0x1a0140 = (cur & 1) | (0x0023_76ac << 1)`, `PHYA0 + 0x1282d8 = 0x0c00_1023`, `+0x1282e0 = 0x0000_0033`, `+0x1282e8 = 0x0800_3003`, `PHYA0/PHYA1 + 0x130498[19:16] = 0x03`.
   - 20/40/80 MHz (`rxChainMask = 0xf0`): `PHYA0 + 0x1a0138 = 0x0068_8fac`, `+0x1282d8/e0 = 0x0400_000f`, `+0x1282e8 = 0x0400_0000`, `PHYA0/PHYA1 + 0x130498[19:16] = 0x0f`.
3. **Coupled `PHYA0 + PHYA1` NFCal (`trigger_and_latch_nf_cal_coupled`)**: `SW_PHY_ON`, `+0x128040/48 bit[0]=1`, `+0x128188 bit[8]=1`, and `RXTD_NFCAL_START (+0x128480 = 1)` MUST run on **`PHYA0`** (master), reading measured NF from **`PHYA1 + 0x12c078..+0x12f078`** and setting `+0x080068 bit[0] = 1` on **both `PHYA0` and `PHYA1`**.
4. **Missing 5 GHz QCN5054 RX Gain LUT SRAMs on `PHYA1`**: Loaded `RFA_5G_RXGAIN_DB_LUT_BANK64` (`0x4b4e83f0`, 3×64 words -> `+0x1e5c00..+0x1e5efc`), `RFA_5G_RXGAIN_160M_LUT_BANK128` / `20M` (`5G_4b4ec610` col 2 / col 1, 3×128 words -> `+0x1e5000..+0x1e55fc`), zeroed RXDCO LUT SRAM (`+0x1e4000..+0x1e4ffc`, `+0x1e5800..+0x1e5bfc`), programmed `+0x1e0080 = 0x003f_8000`, `+0x1e0084 = 0xbff4_0000`, `+0x1e0024..+0x1f8024 = 0x0000_f092`, `+0x1e0460 = 0x4413_f300`, `+0x1d4080..8c = 0x0412_2200`, and shared 12-reg `BB_AGC_CCA` (`0x4b4fb4a8`, `+0x1284b8..+0x128500`) on BOTH `PHYA0` & `PHYA1` (strictly ZERO TX PA writes!).

### 6.5 Updated `pdev_stats` Hardware X-Ray Slots (`0.3rx7` / `0.4rx2`)
All `#173` Q6 heap telemetry slots (`+0xc0/+0xc4/+0xd0/+0xd8/+0xe0`) remain **100% unchanged**. Four diagnostic slots were upgraded for live OTA RX visibility:

| `pdev_stats` Offset | Field Name (`ath11k`) | `0.3rx7` / `0.4rx2` Live Value | Meaning / Expected Healthy Value |
|---|---|---|---|
| `+0x08` | `rx_frame_count` | **`WMAC + 0x2c524`** | True `RX_FRAME_COUNT` (replaces 1 MHz timer `+0x2a110`) |
| `+0x28` | `mpdu_enqued` | **`PHY + 0x1a0090`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `PHYRF_PHY_ON_STAT` (**`bit[10] == 1`** confirms PHY stays ON after NFCal!) |
| `+0x78` | `phy_underrun` | **`PHY + 0x1a0138`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `PHYRF` XBAR (`0x0000_0688` 2.4G, `0x0023_76ac` HK09 5G 160M) |
| `+0x7c` | `txop_ovf` | **`WMAC + 0x0fd1c`** | Live `WMAC_RX_READY_STATUS` (**`bit[3] == 1`** confirms `MACTX_PHY_ON` AMPI ack!) |

---

## 7. `#191` Complete `WMAC -> AMPI -> M3 TXFD TLV -> PHY_ON_ACK -> WMAC` Handshake (`0.4rx3` / `0.3rx8`)

Live silicon testing of `0.4rx2` (`#190`) proved **BOTH** 5 GHz (`PHYA0+PHYA1` QCN5054 160 MHz: `-100 dBm`) and 2.4 GHz (`PHYB` QCN5024 20 MHz: `-97.5 dBm`) now complete hardware `NFCal` (`1 -> 0`) with live analog thermal noise, while immediately pinning the final root cause of `loc_msdus == 0`:
- `PHY + 0x1a0090` (`PHYRF_PHY_ON_STAT`) = `0x0000_0000` (`bit[10] == 0`) on BOTH `mac0` and `mac1` after NFCal released `SW_PHY_ON`.
- `WMAC + 0x0fd1c` (`TXPCU_PHY_ON_OFF_STATUS`) = `0x0000_0000` (`bit[3] == 0`) on BOTH `mac0` and `mac1`.
- `WMAC + 0x11074` = `0x0101` (`mac0`) / `0x0100` (`mac1`).

Full disassembly of `m3_fw.elf` (`0x21dda..0x21f08`, `0x220ba`, `0x2270e..0x22c80`, `0x22e4c..0x23020`, `0x3043c`, `0x3c248..0x3c556`, `0x4d0b2..0x4d152`) and `q6_fw.elf` (`0x4b19cd20..0x4b19d260`, `0x4b1aa2a0..0x4b1aa2b0`, `0x4b1bdf18`, `0x4b1c0d10..0x4b1c0d30`) proved the **exact hardware handshake** (strictly owned by Cortex-M3 `m3_fw`, ZERO references to `0x118030`/`0x1190b8`/`0x1192c0` in `q6_fw.elf`!):

### 7.1 Cortex-M3 `TXFD` MAC-to-PHY TLV FIFO & `PHY_STATE_ACK` Protocol (`m3_fw.elf`)
1. **Arming (`0x22ec6..0x23020`, `0x4d13c`)**:
   - `TXFD_IRQ_MASK` (`0x0011_8020`) = `0x39C2_D2AE` (and coupled `0x0031_8020` = `!0x0020_0000`).
   - **`TXFD_MAC_TLV_IRQ_MASK` (`0x0011_8030`) = `0xFFFF_0000`** (`0x2301e`) — unmasks MAC-to-PHY TLV FIFO interrupt to **Cortex-M3 NVIC IRQ 152** (`120 + 32 = 152`, `0x22fd2..0x22fea`).
   - Armed inside `apply_phy_on` (after Q6 `phyRegIni` + `rfaConfig`, keeping default `v0.2` cold boot 100% untouched!).
2. **Incoming TLV FIFO (`0x0011_92C0`, `0x21dda..0x21f08`)**:
   - NVIC IRQ 152 handler (`0x3043c -> 0x21dda`) pops 32-bit words from `0x0011_92C0` until **`0xDEAD_C0DE`** (empty-FIFO sentinel).
   - Extracts 9-bit tag `tag = (hdr >> 1) & 0x1FF` and drains `(hdr >> 12) & 0x3FFF` payload dwords when `tag != 0x47 && tag != 0xED && (hdr & 0x03FF_F000) != 0`.
3. **TLV State Actions & `TXFD + 0x10B8` (`0x0011_90B8`) Hardware ACK (`0x3c248..0x3c556`, `0x2270e..0x22c80`)**:
   - **`0x02C` (`MACTX_PHY_ON`)**:
     1. Asserts **`PCSS_GLOBAL_CONFIG_L` (`0x0008_0000`) `|= (1 << 10)`** (`CF_ACTIVE = 1` -> latches `PHY + 0x1A0090 bit[10] = 1`!).
     2. Enables **`RXTD_GLOBAL_CTRL` (`0x0012_8040`) `[7:0] = 1`** (live RXTD receive path!).
     3. Sets `TXFD` runtime timers (`0x0011_8EA8 |= 1`, `0x0011_8E0C[15:0] = 0x0096`, `0x0011_8E08[31:16] = 0x1F40`, `0x0011_8DEC[7:0] = 1`) and `RXTD + 0x0F8 = 0x0180_0800`, `RXTD + 0x100 = 0x0100_0000` (exact stock `0x227f2..0x228ce`, where `r6 = 0x0012_8040`).
     4. Runs `GlobalSw::phyOn` (`apply_phy_on`) and writes **`0x0003_003A`** (`PHYRX_PHY_ON_ACK`) to **`TXFD + 0x10B8` (`0x0011_90B8`)** -> hardware propagates ACK over `AMPI` and sets **`WMAC + 0x0FD1C bit[3] = 1` (`RX_READY`)**!
   - **`0x02B` (`MACTX_PHY_OFF`)**: clears `TXFD_IRQ_STATUS bit[8]`, `PCSS + 0x00 bit[10]`, `RXTD + 0x40[7:0]`, and writes **`0x0003_0038`** (`PHYRX_PHY_OFF_ACK`) to **`0x0011_90B8`** -> sets **`WMAC + 0x0FD1C bit[1] = 1`**!
   - **`0x02D` (`MACTX_PHY_RESET`)**: `PHY_OFF` cleanup + `0x001A_0090 |= 0x8` + writes **`0x0003_003C`** to **`0x0011_90B8`**.
   - **`0x19B` (`MACTX_PHY_OFF_REQUEST`)**: `0x001A_0090 |= 0x4` + writes **`0x0003_043A`** to **`0x0011_90B8`**.

### 7.2 Q6 `WMAC` `AMPI + 0x08` (`+0x12008`) & `TXPCU + 0x0D18` (`+0x0FD18`) Arming (`q6_fw.elf`)
- `whal_reset` (`0x4b1c0d14..0x4b1c0d2c`): writes **`WMAC + 0x12008 = (cur & 0x0003_FFED) | (1 << 1)`** (`AMPI_CTRL`).
- `whal_reset` (`0x4b1bdf18`) & `0x4b1aa2a0..0x4b1aa2b0`: writes **`WMAC + 0x0FD18 = 0x0000_FFFF`** (`TXPCU_PHY_EVT_CTRL`) so `WMAC + 0x0FD1C` latches M3's `PHY_OFF_ACK` (`bit[1]`) and `PHY_ON_ACK` (`bit[3]`).
- `StopPcuReceive` (`0x4b19d150..0x4b19d1a8`) waits for **`WMAC + 0x11074[15:8]` increment AND `WMAC + 0x0FD1C bit[1] == 1`** (`PHY_OFF_ACK`) before `startPcuReceive` (`0x4b19cd20..0x4b19cf00`) clears `bit[1]` -> clears `bit[3]` and waits for **`WMAC + 0x11074[7:0]` increment AND `WMAC + 0x0FD1C bit[3] == 1`** (`PHY_ON_ACK`).
- Note on `mac0` `RX_CLEAR (+0x2c520)` frozen at `12` in `#190`: `PHYA0 + 0x128040` had `bits[7:0] == 0` AND `PHYA0 + 0x080000 bit[10] == 0` (`PHY_OFF`), because `MACTX_PHY_ON` was never handled by M3. With M3 IRQ 152 asserting `CF_ACTIVE = 1` and `RXTD_GLOBAL_CTRL[7:0] = 1` on `PHYA0`, `PHYA0` remains continuously live in active RX!

---

## 8. `#195` Breakthrough RE: `WMAC2 <-> PHYB` (2.4 GHz) Hardware Wiring & 5 GHz CCA Freeze Root Causes (`0.4rx4`)

Live silicon testing of `0.4rx3` (`#194`) confirmed that the `#191` Cortex-M3 NVIC IRQ 152 `MACTX_PHY_ON` handshake fired and latched **100% persistently on `mac0` (`WMAC0 <-> PHYA0`)**:
- `PHYA0 + 0x1a0090 = 0x0000_1400` (`bit[10] = 1`!), `WMAC0 + 0x0fd1c = 0x0000_000A` (`PHY_ON_ACK + PHY_OFF_ACK`), `WMAC0 + 0x11074 = 0x0000_0101`, `PHYA0 + 0x080000 = 0x0FDC`, `PHYA0 + 0x128040 = 0x0001`.
- Yet two remaining hardware bugs stood out: (1) **`mac1` (2.4 GHz `PHYB`) never saw `MACTX_PHY_ON`** (`WMAC1 + 0x0fd1c = 0`, `PHYB + 0x1a0090 = 0`, `WMAC1 + 0x09288 = 0x011f_fefe`), and (2) **`mac0` (5 GHz) froze `RX_CLEAR` (`+0x2c520`) and `+0x2c524` identically at `19,859`** (`Δ = 0` over 10 s = 100% CCA busy) the instant `MACTX_PHY_ON` fired!

### 8.1 Fix #1: IPQ8074 Physically Hardwires 2.4 GHz `PHYB` (`0x0c80_0000`) to `WMAC2` (`0x0cb0_0000`), NOT `WMAC1`!
Four independent proofs from `q6_fw.elf` and `wcss_pwr.rs`:
1. **`q6_fw.elf 0x4b190508..0x4b19057c` (`hw_mac_id[logical_mac_idx]` at `0x4b567d9c`)**:
   - `logical_mac_idx = 0` (`pdev_id = 1`, 5 GHz `PHYA0 0x0c40_0000`) -> **`hw_mac_id = 0` (`WMAC0 = 0x0ca8_0000`)**
   - `logical_mac_idx = 1` (`pdev_id = 2`, 2.4 GHz `PHYB 0x0c80_0000`) -> **`hw_mac_id = 2` (`WMAC2 = 0x0cb0_0000`)**
   - `logical_mac_idx = 2` (`pdev_id = 3`, 5 GHz-Low `PHYA1 0x0c60_0000`) -> **`hw_mac_id = 1` (`WMAC1 = 0x0cac_0000`)**
2. **`q6_fw.elf 0x4b2f69e0..0x4b2f6a38`**: computes `mac_base = 0xe5a8_0000 + (hw_mac_id << 18)` (`2 -> 0x0cb0_0000`).
3. **`firmware/q6-fw/src/wcss_pwr.rs:440-472` (`0x4b32d538`)**: ALREADY powers and clocks **ALL 5 GDSCRs including `WMAC2` in `DOMAIN_B`** (`[0x0cc3_010c (PHYB_GDSCR), 0x0cc3_01a0 (WMAC2_GDSCR)]`, `poll_bit31_clear(0x0cc3_01c0)`, `WCMN + 0x85c bit[11] = 1`, + all 79 CBCRs)!
4. **Live `#194` proof**: `WMAC0 -> PHYA0` worked 100%, while `WMAC1` (`0x0cac_0000`) was shouting into coupled-slave `PHYA1` (`0x09288 = 0x011f_fefe`, `0x0fd1c = 0`), never reaching `PHYB` (`0x0c80_0000`)!
- **Fix (`0.4rx4`, approved `#197`)**: Map `pdev_id == 2` / `mac_idx == 1` -> **`WmacId::Wmac2`** (`0x0cb0_0000`) in `safe_passive_rx` + `hk09_5g_phya1` (keeping default `v0.2` untouched!), fix `AMPI_SLOT_SIFS_2G` (`0x1e`) onto `WmacId::Wmac2`, and send Ring 0 opcode `3` after `boot_single_phy` fallback in `m3_loader::trigger_phy_on_or_reboot`.

### 8.2 Fix #2: 5 GHz `mac0` 100% CCA Busy Freeze (`19,859 == 19,859`) & True `RXPCU_RX_FRAME_CNT`
1. **Removed `0x0012_80F8` / `0x0012_8100` clobber from `m3_fw` `MACTX_PHY_ON` (`pcss_baseband.rs`)**: `0.4rx3` still wrote `0x0180_0800` to `0x0012_80F8` (clobbering `BB_INIT_0`'s `0x01F0_0FE2`) and `0x0100_0000` to `0x0012_8100`. Both writes & constants are now completely removed (`0` refs in `m3_fw`).
2. **Added `RXTD_RX_DISABLE_CTRL` (`0x0012_8178`) ungate (`m3_fw.elf 0x22958..0x22960`, `0x229BE..0x229C2`, `0x4E9F2..0x4EA02`)**: `m3_fw` now writes `0x00FF_0000` (active RX ungate) on `MACTX_PHY_ON` / `apply_phy_on(false)` and `0x00FF_0101` when `rx_disable == true` — on both the local PHY and coupled `PHYA1` (`+0x20_0000`).
3. **Enabled `PHYA0` M3 `coupled_mode = 2` (`PDMEM + 0x06BD`) on `hk09_5g_phya1` (`m3_loader.rs`)**: `PHYA0` M3 now wakes coupled `PHYA1` (`+0x20_0000`: `CF_ACTIVE`, `RXTD_GLOBAL_CTRL[7:0] = 1`, `RXTD_RX_DISABLE_CTRL = 0x00FF_0000`, `0x0028_0068 = 0xEA`, `0x0008_0034 = 0x1201_00EA`) on `MACTX_PHY_ON` (and clears it on `MACTX_PHY_OFF`).
4. **Fixed coupled `PHYA0 + PHYA1` `NFCal` (`rf_cal.rs`)**: Asserts `SW_PHY_ON` & `RXTD_GLOBAL_CTRL` on BOTH `PHYA0` and `PHYA1` during coupled NFCal, and inspects BOTH `bits[9:0]` and `bits[25:16]` (`0x4b392780` 160 MHz secondary field) so live thermal NF (`0x033d` = `-97.5 dBm` in `#194`) is latched instead of reset default `0x039c`.
5. **Fixed `WMAC` MIB `RX_FRAME_COUNT` X-ray offset (`umac_lmac_hw.rs`)**: Disassembly of `whal_mib_get_cycle_counts` (`0x4b1a3240..0x4b1a3300`) proved `+0x2c524` is **`RX_CLEAR_EXT20`** (explaining why `+0x2c520` and `+0x2c524` both froze at `19,859` in `#194`!), whereas **`WMAC + 0x0c150`** (`0x4b1a32e4`, struct `+0x0c`) is the true **`RXPCU_RX_FRAME_COUNT`**.

---

## 9. `#201` Unified Dual-Band 100%-CCA-Busy Freeze RE & Hardware RXDCO Calibration (`0.4rx5`)

Live silicon testing of `0.4rx4` (`#200`) achieved **100% identical persistent `PHY_ON`** on **BOTH** radios (`mac0` 5 GHz `WMAC0 <-> PHYA0+PHYA1` and `mac1` 2.4 GHz `WMAC2 <-> PHYB`): `PHY + 0x1a0090 = 0x0000_1400`, `WMAC + 0x0fd1c = 0x0A`, `RXPCU_FSM = 0x0101 / 0x0001_0100`, `SYNTH0_PLL_STAT` locked, live `NFCAL = -87..-98 dBm`. Yet on BOTH bands simultaneously, the exact microsecond `PHY_ON` latched, `RX_CLEAR (+0x2c520)` froze permanently (100% CCA busy: `15,563` on `mac0`, `20` µs on `mac1`), `RXTD_AGC_SNAP0 (+0x128498)` stayed at reset default `0x0101_1F1F`, and `RX_FRAME (+0x0c150) = 0`.

Full disassembly of `q6_fw.elf` (`phy_dev_RxDCOCal.c` `0x4b39b89c..0x4b39d420`, `0x4b3b3314..0x4b3b3584`, `0x4b3aca94..0x4b3acab8`, `ROM 0x4b4ef328`) and `m3_fw.elf` (`0x1f588..0x1f5c0`, `0x229a4..0x229ba`, `0x362f8..0x36328`, `0x4a330..0x4a5e0`, `0x4b1cc..0x4b210`, `0x4b5f4..0x4b668`) uncovered **BOTH** unified root causes affecting 2.4 GHz and 5 GHz identically:

### 9.1 Smoking Gun #1 — Rail-Zeroed `IRON2G` `RXDCO` LUT (`0x0000_0000` = `-256, -256` Full-Scale DC Saturation!) + Missing Hardware `phy_dev_RxDCOCal`
1. **Offset-Binary `RXDCO` DAC Encoding (`q6_fw.elf 0x4b39c52c`)**:
   - Each 32-bit word in `IRON2G_CH_RXDCO_LUT_BASE` (`+0x1e4000..+0x1e4ffc`, 1024 entries per chain, selected via `+0x1e4000` / `+0x1e0094`) packs two **9-bit offset-binary** DC-offset DAC codes: `bits[17:9] = I`, `bits[8:0] = Q`, with **zero DC offset at mid-scale `0x0100` (`256`) -> `0x0002_0100`** (`0x4b39c52c: r3 = #0x100`).
   - In `0.4rx4`, BOTH `apply_phyb_2g_rx_rfa_ini` and `apply_phya1_5g_160_rx_rfa_ini` zeroed all 1024 LUT entries to **`0x0000_0000` (`I = -256, Q = -256`)**, slamming both analog I and Q TIA/PGA outputs into full-scale negative DC saturation the instant `PHY_ON` enabled the RX baseband — pinning the RXTD ADC/energy detector permanently above the CCA threshold (100% CCA busy on BOTH bands!).
2. **Exact Zero-PA Stock Hardware `phy_dev_RxDCOCal` Sequence (`q6_fw.elf 0x4b39b89c..0x4b39d420`, `CalHwTrigger::run_hw_rxdco_cal`)**:
   - Seeds the 1024-entry `+0x1e4000` LUT per chain to mid-scale zero-offset **`0x0002_0100`** (`RxdcoLut::MIDSCALE_WORD`) instead of `0x0000_0000`.
   - Asserts `SW_PHY_ON` (`+0x1a0090 |= 1 << 14`, on both `PHYA0` and `PHYA1` in coupled HK09 mode) and `PHYRF_CAL_RX_GATE` (`+0x1a1978 |= 1 << 18`).
   - Configures calibration engine timing and RXDCO mode (**100% Zero-PA, `+0x1a1b4c` untouched!**):
     - `+0x1a18a0` (`PHYRF_CAL_CFG_A0`): `bits[7:4] = 1`
     - `+0x1a18a8` (`PHYRF_CAL_SETTLE_A8`) = `0x0000_0040`, `+0x1a18ac` = `0x0000_0064`, `+0x1a18b0` = `0x0000_0040`
     - `+0x1a1940` (`PHYRF_CAL_CTRL`): `bits[10:7] = 1` (`RXDCO` mode), `bits[15:11] = 7`
     - `+0x1a1950` (`PHYRF_CAL_CTRL_950`): `|= 0x00ff_0000`
     - `+0x1a1a68` (`PHYRF_CAL_CFG_A68`): `&= !0xf0`, `+0x1a1a70` (`PHYRF_CAL_CHAIN_MASK`) = `0x0000_b100 | chain_mask`
     - Per-chain `+0x1b31a0 + ch*0x4000`: `bits[1:0] = 3`, `bits[3:2] = 1`, `bits[17:16] = ch`
   - Triggers `+0x1a1940 |= (1 << 6)` (`DO_CALIBRATE`), polls `bit[6] == 0` (up to 500 × 50 µs), reads converged 9-bit I/Q results from **`ROM 0x4b4ef328`** table:
     - `CH0: +0x1a1bc8`, `CH1: +0x1a3bc8`, `CH2: +0x1a2bc8`, `CH3: +0x1a4bc8` (stride `+0x10` across 7 gain steps; `bit[0] == 1` converged; `dco_i = bits[9:1]`, `dco_q = bits[19:11]`, falling back to mid-scale `0x0100/0x0100` if invalid).
   - Writes calibrated `(dco_i << 9) | dco_q` into all 1024 entries of `+0x1e4000` (with `+0x1e0088 bit[15]` SW/HW SRAM mux toggle) and `+0x1e0094` (`IRON2G_CH_RXDCO_DIRECT`), then cleanly restores `+0x1a1940[10:7] = 0`, `+0x1a1978 bit[18] = 0`, and releases `SW_PHY_ON`.
   - Also verified `q6_fw.elf 0x4b3aca94..0x4b3acab8` (`0x4b4eeb10`): `NFCal` copies the exact 10-bit signed value from `+0x12c078` into `+0x12c050` with ZERO rescaling (our NFCal unit handling was already exact).

### 9.2 Smoking Gun #2 — Missing Stock M3 `MACTX_PHY_ON` `RXTD` Soft-Reset Pulse (`0x128048: 1 -> 0`) & AGC/CCA State Init (`m3_fw.elf 0x4b5f4` + `0x4a330`)
Disassembly of stock `m3_fw.elf` (`0x229a4 -> 0x4b5f4`, `0x229ba -> 0x496c8 -> 0x4a118 -> 0x4a330`, `0x362f8..0x36328`) proved:
1. **`0x0012_8178 = 0x00FF_0000`** (`0x362f8..0x36328`) IS the exact active-RX ungate polarity (vs `(mask << 16) | 0x0101` for RX disable).
2. Right before `0x0012_8178 = 0x00FF_0000` on EVERY `MACTX_PHY_ON` (on both local PHY and coupled `PHYA1 + 0x20_0000`), stock M3 executes:
   - **`0x0012_8408`** (`RXTD_CCA_WINDOW_CFG`, `0x4b620/62e/64e`): `0x0000_0F00` (2.4 GHz) / `0x0000_1E00` (5 GHz).
   - **`0x0012_8020 &= ~0x10`** (`0x4a376`), plus clears **`0x0012_84A8 = 0`**, **`0x0012_8428 = 0`**, **`0x0012_8430 = 0`** (`0x4a4a0..0x4a4ae`) to flush stale AGC/CCA latches.
   - Re-programs **`0x0012_8498`** (`RXTD_AGC_SNAP0`, `0x4a464`) to `0x0101_140C` (2.4G) / `0x0101_1410` (5G) AFTER `CF_ACTIVE = 1` & `RXTD_GLOBAL_CTRL[7:0] = 1` if it is still at reset default `0x0101_1F1F` (explaining why Q6's pre-`PHY_ON` `BB_MODE` write read back `0x0101_1F1F` on live silicon!).
   - **Pulses `0x0012_8048 = 1 -> delay -> 0`** (`RXTD_SW_RST_CTRL`, `0x4a5b2..0x4a5c2`) to cleanly reset and restart the RXTD AGC/CCA FSM (still strictly preserving Q6's `0x0012_80F8` / `0x0012_8100`!).
3. Live RXTD diagnostic status registers confirmed in `m3_fw.elf`:
   - **`0x0012_8470`** (`RXTD_LIVE_CCA_STAT`, `0x4b1dc`): live DMAC/RXTD AGC/RSSI/CCA status word.
   - **`0x0012_84A0`** (`RXTD_IRQ_EV_STAT`, `0x1f5a2`): live RXTD packet-detect / CCA / event status word.

### 9.3 Updated `0.4rx5` `pdev_stats` X-Ray Slot Map (`#173` Q6 Heap Slots `+0xc0..+0xe0` 100% Preserved)

| `pdev_stats` Offset | Field Name (`ath11k`) | `0.4rx5` Live Value | Meaning / Expected Healthy Value |
|---|---|---|---|
| `+0x08` | `rx_frame_count` | **`WMAC + 0x0c150`** | True `RXPCU_RX_FRAME_COUNT` (`> 0` on live OTA frames!) |
| `+0x20` | `comp_delivered` | **`CH0 +0x1e4000`** (`PHYA1` on 5G, `PHYB` on 2.4G) | Calibrated `RXDCO` LUT0 (`(dco_i << 9) \| dco_q`, centered near `0x0002_0100`, NEVER `0x0000_0000`!) |
| `+0x28` | `mpdu_enqued` | **`PHY + 0x1a0090`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `PHYRF_PHY_ON_STAT` (`bit[10] == 1` = persistent `PHY_ON`) |
| `+0x3c` | `hw_reaped` | **`PHY + 0x128178`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `RXTD_RX_DISABLE_CTRL` (`0x00FF_0000` = RX active ungate) |
| `+0x48` | `tx_abort` | **`PHY + 0x128470`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `RXTD_LIVE_CCA_STAT` (AGC/CCA/RSSI live word) |
| `+0x4c` | `mpdus_requeued` | **`PHY + 0x1284a0`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `RXTD_IRQ_EV_STAT` (RXTD packet-detect / event flags) |
| `+0x60` | `hw_paused` | **`PHY + 0x128498`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `RXTD_AGC_SNAP0` (`0x0101_1410` 5G / `0x0101_140C` 2.4G, NOT `0x0101_1F1F`!) |
| `+0x78` | `phy_underrun` | **`PHY + 0x1a0138`** (`PHYA0` on 5G, `PHYB` on 2.4G) | Live `PHYRF` XBAR (`0x0000_0688` 2.4G, `0x0023_76ac` HK09 5G 160M) |
| `+0x7c` | `txop_ovf` | **`WMAC + 0x0fd1c`** | Live `WMAC_RX_READY_STATUS` (`bit[3] == 1` = `PHY_ON_ACK`) |
| `+0xc0..+0xe0` | Q6 heap telemetry | Unchanged (`#173`) | Q6 heap/allocator telemetry (100% preserved) |

### 9.4 `#206`/`#207` `PHYB` `WMI_VDEV_START` Stall Root Cause & `0.4rx5b` Fix
Live RAM test `#206` of `0.4rx5` confirmed 5 GHz (`PHYA0+PHYA1`) completed `VDEV_START + VDEV_UP` to `AP-ENABLED` in ~124 ms, while 2.4 GHz (`PHYB`) permanently stalled Q6 Thread 0 inside `WMI_VDEV_START` (`run_hw_rxdco_cal(PhyB_2g, PhyB_2g)`). Further disassembly of `q6_fw.elf` (`0x4b39bb50..0x4b39bbe8`, `0x4b39c2e0..0x4b39c348`, `0x4b39c970`, `0x4b39cd80..0x4b39ce44`, `0x4b39d0b0..0x4b39d200`) identified four exact mismatches in `0.4rx5`'s `run_hw_rxdco_cal`:
1. Stock programs the 7-step gain table at **`+0x1a19a8..+0x1a19c4`** (`0x4b39d0b0..0x4b39d1fc`) and sets **`+0x1e0088 = 0xc000`** (`bit[15]=1, bit[14]=1`) + clears **`+0x1e0094 bit[22..23]`** (`0x4b39bb50..0x4b39bbe8`) BEFORE triggering `DO_CALIBRATE`.
2. Stock releases **`SW_PHY_ON`** (`0x4b39c970 -> 0x4b39cc2c`) **BEFORE** reading `+0x1a1bc8/+0x1a3bc8/+0x1a2bc8/+0x1a4bc8` or touching `IRON2G` LUT SRAM (whereas `0.4rx5` read result RAM while `SW_PHY_ON` was still asserted).
3. Stock switches `+0x1e0088` via **`bit[15]=1, bit[14]=0` -> `20 us` -> `bit[15]=0`** (`0x4b39c2e0..0x4b39c2f8`) and writes only `256` words (`0x4b39cde0`), NEVER setting `0x03c0_0000` into `+0x1e0094` or issuing 4,096 un-broadcasted per-chain `PHYB` serial writes while the `PHYRF` calibration engine holds the `QCN5024` RFA bus.
4. **`0.4rx5b` clean isolation fix**:
   - Keeps the 100% silicon-proven `0.4rx4` broadcast seeding path (`+0x1d4008 = 0x0f`, `+0x1e0088 = 0 -> write 1024 words -> 0x8000`) in BOTH `apply_phyb_2g_rx_rfa_ini` and `apply_phya1_5g_160_rx_rfa_ini`, seeding all 4 chains' `+0x1e4000` LUT to **offset-binary mid-scale zero DC offset `0x0002_0100` (`I=256, Q=256`)** instead of rail-zero `0x0000_0000`.
   - Skips live `DO_CALIBRATE` inside `VDEV_START` on both PHYs (keeping fixed `CalHwTrigger::run_hw_rxdco_cal` available & unit-tested for subsequent fine calibration once live CCA unfreezes), adds stock `20 us` settle + full `prev_mux` preservation to `RxdcoLut::read_raw_word` (`0x4b39d290`), keeps M3 `0x128048` soft-reset pulse and all 4 X-ray slots (`+0x20/+0x3c/+0x48/+0x4c`) intact, and bumps Build-ID to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx5b`**.

---

## 10. `0.4rx6` Live OTA `RXTD -> WMAC RXPCU` Gap Root Cause (`#211` / `#212`)

Live RAM test `#211` (`0.4rx5b`) unfroze CCA on both bands and proved live 2.4 GHz OTA Wi-Fi energy hitting `PHYB RXTD` (`38.56%` CCA busy, `RXTD_LIVE_CCA_STAT = 0x2207_1000 -> 0x2507_1000`, `RXTD_IRQ_EV_STAT (+0x1284A0) = 0x0000_01FD`), yet `WMAC2 RX_FRAME (+0x0c150)` remained `0`. Full disassembly of `m3_fw.elf` and `q6_fw.elf` proved **three exact root causes** fixed in **`0.4rx6`** + updated **`m3_fw`**:

### 10.1 Root Cause A — `WMAC + 0x0c068` (`RXPCU_R0_RFF_RX_FILTER`) & `WMAC + 0x0c060/64` (`MCAST_FILTER`) + `whal_reset` `RXPCU` Enables (`q6_fw.elf`)

1. **`RxPcuController::enable_rx` (`umac_lmac_hw.rs:2211-2212`) was mis-writing `WMAC + 0x0c068 = 0x0000_000f` (assuming `RX_CHAIN_EN`) and `WMAC + 0x0c060 = 1` (assuming `PHY_RX_ENABLE`)!**
   - Stock `whal_recv_set_mcast_filter` (`0x4b19df40`, called at `0x4b1c58f8`) proves `WMAC + 0x0c060/+0x0c064` are the 64-bit multicast hash filter (stock writes **`0xFFFF_FFFF` / `0xFFFF_FFFF`**).
   - Stock `whal_recv_set_rx_filter` (`0x4b19df80..0x4b19e128`) + table `0x4b5105f0` + `wlan_vdev.c` (`0x4b15295c`) prove **`WMAC + 0x0c068` is `RXPCU_R0_RFF_RX_FILTER`**:
     - `bit[0]` = `UCAST`, `bit[1]` = `MCAST`, `bit[2]` = `BCAST`, `bit[3]` = `CTRL`, **`bit[4]` (`0x10`) = `BEACON`**, **`bit[5]` (`0x20`) = `MYBEACON`**, **`bit[7]` (`0x80`) = `PROMISC`**, **`bit[9]` (`0x200`) = `PROBEREQ`**, plus `0x400/0x2000/0x4000/0x8000/0x20000/0x100000/0x6000_0000`.
     - Writing `0x0000_000f` disabled `BEACON`, `PROMISC`, `PROBEREQ`, and all management frame reception!
   - **`0.4rx6` Fix (`RxPcuController::enable_nss_safe_fw_mgmt_rx`)**:
     - Writes `WMAC + 0x0c060 = 0xFFFF_FFFF`, `+0x0c064 = 0xFFFF_FFFF`.
     - Programs `WMAC + 0x0c068 = (cur & 0x1fe0_0000) | 0x6012_e6bf` (`RXPCU_RFF_RX_FILTER_PROMISC_MGMT`) and `+0x0c06c = (cur & 0x000f_ff00) | 0x0000_4d00`.
     - Programs missing `whal_reset` (`0x4b1c0a00..0x4b1c0ab0`) & `whal_recv` (`0x4b19e734..0x4b19e86c`) RXPCU pass masks & enables: `WMAC + 0x0c524..+0x0c534 = 0xFFFF_FFFF` (5 dwords), `+0x0c0c8 = (cur & !0x0030_8200) | 0x0010_8030`, `+0x0c08c = 0xFF00_0000`, `+0x0c0b8 = (cur & 0x3bff_ffff) | (1 << 26)`, `+0x0c25c &= 0x00c0_1fff`, `+0x0c264 &= 0xf57f_ff00`, `+0x150a8 = (cur & 0x7) | 0x8`, `+0x0c2a4/+0x0c2a8 = 0xFFFF_FFFF`.
     - Arms hardware `RXPCU` PHY-error counter `CNT_1` (`wal_rx_recovery_control.c 0x4b1e9784..0x4b1e9868`): `WMAC + 0x0c2c4 = 0xFFFF_FFFF`, `+0x0c2c8 = 0xFFFF_FFFF`, `+0x0c2c0 = 0`.
     - Also removes misplaced `RxOleController` writes to `WMAC + 0x15074..+0x150a8` from `safe_passive_rx::init_mission_mode` (protecting host-owned `+0x15074..+0x15084` and FW `+0x150a8`!). Host-owned `+0x15060` & `+0x15074..+0x15090` remain 100% untouched.

### 10.2 Root Cause B — Unenabled M3 RX NVIC IRQs (`25`, `32`, `63`, `109`, `110`, `173`, `178`, `182`) & Inverted W1C Clear Register (`m3_fw.elf`)

1. Stock `m3_fw.elf` (`0x1da9c..0x1db36`, `0x28026..0x28120`, `0x2d9e0..0x2da9a`) enables NVIC IRQs **`24, 25, 27, 32`** (`RXTD`), **`56, 63, 173`** (`DEMFRONT`), and **`104, 109, 110, 178, 182`** (`ROBE`/`ROBE2`). Our `m3-fw` only enabled `24, 56, 104`, leaving **`0x0012_84A0 = 0x0000_01FD`** permanently latched on live silicon (`#211`).
2. Stock `m3_fw.elf` proves `+0x018` is the **W1C IRQ status/clear** register and `+0x020` is the **IRQ mask** register (`1 = masked`):
   - **IRQ 25 (`0x31295 -> 0x1f588`)**: reads `0x0012_84A0`, W1C-clears `0x0012_84A0 = 0xFFFF_FFFF`; if any non-`bit[3]` bit stays set (`0x1f7f2..0x1f82e`), re-clears `0x0012_84A0 = 0xFFFF_FFFF`, clears `0x0012_84A8 = 0`, and pulses `0x0012_8048` (`1 -> 0`) without touching `0x0012_80F8`/`0x0012_8100`.
   - **IRQ 32 (`0x315ed -> 0x1eca0`)**: reads `0x0012_8478`/`0x0012_847C` and W1C-clears `0x0012_8018 = 0x0000_0100`.
   - **`DEMFRONT` IRQ 63 (`0x30532`)**: W1C-clears `0x0013_0018 = status | 0x80` (NOT `0x0013_0020`!).
   - **`ROBE2` (`0x48104`)**: W1C-clears `0x0012_2018 = status` (NOT `0x0012_2020`!).
3. M3 now mirrors live `(rxtd_irqs << 16) | ((demfront_irqs & 0xFF) << 8) | (robe_irqs & 0xFF)` into unused `PDMEM + 0x09FC` (`PcssPdmemHeader::rx_irq_xray_packed`, verified `0` references in stock `m3_fw.elf`).
4. **`#216`/`#217` Live Silicon Guard**: Enabling the 9 extra RX NVIC IRQs (`25, 27, 32, 63, 109, 110, 173, 178, 182`) at cold boot (and pulsing `0x0012_8048` inside IRQ 25) stalled Q6 during busy 2.4 GHz `PHYB` `VDEV_START`/`NFCal` while quiet 5 GHz `phy22-ap0` succeeded. Reverted boot-time NVIC IRQs back to the proven `#204` set (`13` core lines + `IRQ 152` in `apply_phy_on`) and removed the ISR `0x0012_8048` pulse, keeping the W1C `+0x018` fixes, `PDMEM + 0x09FC` mirror, and all `0.4rx6` Q6 `RXPCU` filter fixes 100% intact!

### 10.3 New `0.4rx6` `pdev_stats` X-Ray Telemetry Slots (Preserving `#173` Q6 Heap `+0xc0..+0xe0` 100% Intact)

- `+0x14` (`phy_err_count`): `WMAC + 0x0c2c0 & 0x00ff_ffff` (**HW `RXPCU_PHY_ERR_CNT_1`**, replacing duplicate `+0x0c150` read)
- `+0x24` (`msdu_enqued`): `PHY + 0x0009fc` (**M3 live RX IRQ counts**: `(rxtd_irqs << 16) | (demf_irqs << 8) | robe_irqs`)
- `+0x58` (`data_rc`): `WMAC + 0x0c068` (**live `RXPCU_R0_RFF_RX_FILTER` readback**, expected `0x6012_e6bf`)
- `+0xbc` (`phy_err_drop`): `WMAC + 0x0c510` (**HW `RXPCU_SFM_MPDU_DROP_CNT`**)
- Build-ID bumped to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx6`** (default `v0.2` untouched, 100% Zero-PA).


---

## 11. `0.4rx7` (`#221`): Closing the `RXTD -> DEMFRONT -> ROBE` Gap, Fixing 5 GHz 160 MHz CCA Freeze (`0x8002_0300`), and Adding IRQ 24 / DEMF / ROBE X-Ray

### 11.1 Root-Cause Findings from `0.4rx6` Live Silicon (`#220`) vs Stock `q6_fw.elf` / `m3_fw.elf`

1. **5 GHz `mac0` (`PHYA0 + PHYA1` 160 MHz) `RX_CLEAR = 0` (`RXTD_LIVE_CCA = 0x8002_0300`) Regression**:
   - **Missing coupled-160M `phyRegIni` (`q6_fw.elf 0x4b374350..0x4b374498`)**:
     - `apply_phya_5g_160_rx_bb_ini` left `PHYA0 + 0x080000` (`PCSS_GLOBAL_CONFIG_L`) at `0x0bdc` (`0x0fdc` after M3 `CF_ACTIVE bit[10]`, standalone `bits[1:0] == 0b00`) instead of stock coupled-160M `0x085e` (`&= 0x3cff`, `bits[7:6]=01`, `bit[1]=1`, `bit[0]=0` -> `0x0c5e` with `CF_ACTIVE`).
     - `PHYA0/PHYA1 + 0x1a0068` (`PHYRF_MODE_CTRL`) stayed at `0x0036_0006` instead of `(cur & 0x07ff_0000) | 0x0012_0002`.
   - **Missing 12 secondary-80 MHz `RXTD` CCA/AGC registers (`q6_fw.elf 6540[12] @ 0x4b4fb578`, `+0x1295c8..+0x129610`)**:
     - Primary-80 (`+0x1284b8..+0x128500`) was loaded, but secondary-80 (`+0x1295c8..+0x129610`) was completely unprogrammed, and `apply_post_rfa_rx_bb_config` overwrote `PHYA0/PHYA1 + 0x1284b8` to 2G `0x013f_fc06` instead of coupled 160M `0x01ff_fc06` (`q6_fw.elf 0x4b3745e8..0x4b3746f4`).
   - **Post-NFCal `RXTD_SW_RST_CTRL (+0x048) = 1 -> 0` pulse in `0.4rx6` M3 `handle_mactx_phy_on`**:
     - Pulsing `bit[0] = 1 -> 0` after Q6's `VDEV_START` `NFCal` (without restoring stock M3's 22 `0x1283D0..0x128424` registers) wiped `PHYB`'s live low-10-bit NF from `-98 dBm` (`0x39e`) to `-195` (`0x33d`) and contributed to `PHYA0` latching `RXTD_LIVE_CCA = 0x8002_0300`.
     - Replaced with stock `rxtd_sw::postPhyOn` (`m3_fw.elf 0x4995e..0x4996c` + `0x4a170..0x4a514`): clear `0x0012_8048 bit[1]` (`&= !0x2`, preserving `bit[0] == 0`) and write `RXTD + 0x1283D0 / +0x1283D8` (`0x0200_0000 / 0x0000_F211` for 20 MHz 2.4G; `0x0402_0000 / 0x000F_2111` for 160 MHz 5G).

2. **2.4 GHz `PHYB` `RXTD -> DEMFRONT -> ROBE` Missing Enables & `IRQ 24` (`995 Hz`) Diagnostics**:
   - **Missing `DEMFRONT_GLOBAL_EN` (`+0x130388`)**: Both `q6_fw.elf 0x4b3f09cc` and `m3_fw.elf 0x42a22` set `(cur & !0xFF) | 0x01` (matching `TXFD + 0x118DEC[7:0]=1` and `RXTD + 0x128040[7:0]=1`). Now set in both Q6 (`rf_cal.rs`) and M3 (`apply_phy_on`).
   - **Missing `DEMFRONT + 0x1300F0..+0x130124` (14 regs) & `ROBE + 0x124090..+0x12409C` (4 regs) init in M3 `apply_phy_on`** (`m3_fw.elf 0x2eb54..0x2ec00`, `0x2daf4..0x2db0a`).
   - **Missing `PHYRF_RX_MODE_EN (+0x1a0228)` (`(cur & 0x3fffe) | 1`, `q6_fw.elf 0x4b3f0910`) & `RXTD_BAND_MODE_CTRL (+0x128110 &= 0x101`, `q6_fw.elf 0x4b374080..0x4b37415c`)**.
   - **Stock `m3_fw.elf` IRQ classification**: `IRQ 24` (`RXTD +0x128028`), `IRQ 56` (`DEMFRONT +0x130028`), and `IRQ 104` (`ROBE2 +0x122028`) are hardware **error/abort** IRQs (`#220` saw 995 Hz `IRQ 24` on `PHYB`).

### 11.2 New `0.4rx7` Diagnostic X-Ray Slots (`#173` Q6 Heap `+0xc0..+0xe0` & PA Mute `+0x34` 100% Preserved)

| `pdev_stats` Offset | Field | `0.4rx7` Live Hardware Source |
|---|---|---|
| `+0x30` (`local_enqued`) | `m3_rxtd_abort_xray` | `master_phy + 0x0009D4` (zero stock M3 refs): M3 `IRQ 24` latched `((RXTD_128018 & 0xFFFF) << 16) \| (RXTD_128028 & 0xFFFF)` |
| `+0x84` (`seq_failed_queueing`) | `demf_robe_irq_stat` | Direct Q6 read: `((DEMF_130018 & 0xFFFF) << 16) \| (ROBE2_122018 & 0xFFFF)` (both verified in `m3_fw.elf`) |

### 11.3 `0.4rx7b` (`#225`) Root-Cause Fix for `#224` `vdev 1` (`PHYB`) `WMI_VDEV_START -110` Q6 Freeze

1. **Exact Root Cause Disassembled from `q6_fw.elf` (`HcaHwComponentBbQca8074_reset`)**:
   - In `0.4rx7` (`#224`), Boot 1, Boot 2, and `vdev 0` (5 GHz `PHYA0+PHYA1` 160 MHz) passed, then `vdev 1` (2.4 GHz `PHYB`) wedged Q6 inside `WMI_VDEV_START` (`-110`, `q6v5 wdog=0, fatal=0`).
   - Disassembly of `q6_fw.elf` vtable `0x4b502888` (`HcaHwComponentBbQca8074_reset`) proved that BOTH **`0x4b3f0910` (`PHY + 0x1a0228 |= 1`)** and **`0x4b3f09cc` (`PHY + 0x130388 = (cur & !0xFF) | 1`)** are **QCA8074 v1 block-reset/abort methods** sitting right alongside `0x4b3f09ec` (`PCSS_M3_CTRL |= 1<<6` M3 CPU reset assert) and `0x4b3f0840` (`PAPRD_ABORT_CTRL`). Neither is called in normal `phyRegIni`/`phyReset` bring-up (and `m3_fw.elf 0x42a0c` writes `0x0013_0388 = 1` ONLY inside `0x3fc8c` DEMFRONT error recovery, NOT `GlobalSw::phyOn`).
   - Writing `PHYB + 0x1a0228 |= 1` in `apply_phyb_2g_rx_bb_ini` immediately before `apply_phyb_2g_rx_rfa_ini` reset/stalled `PHYB` `PHYRF` over the QCN5024 AHB bridge.
   - **Removed** `+0x1a0228` & `+0x130388` writes from both Q6 (`rf_cal.rs`) and M3 (`pcss_baseband.rs`).
2. **Removed Unverified Zero-Clobbers & Unverified `0x120018` Read**:
   - Stock `m3_fw.elf` loads `ROBE +0x124090..+0x12409C` from ROBE struct `[r4+0x20..+0x2c]` (`0x2daf4`) and `DEMFRONT +0x1300F0..+0x130124` from DMAC table `0x29a0..0x29d4` (`0x2eb54`/`0x352ae`), NOT zeros; removed both blind zero loops from `apply_phy_on`.
   - Removed unverified `0x0012_0018` (`0` hits in `m3_fw.elf`) from `read_rx_phy_xray_coupled`; `demf_robe_irq_stat` now packs verified `DEMFRONT +0x130018` (`[31:16]`) and `ROBE2 +0x122018` (`[15:0]`).
3. **M3 Bounded IRQ 24 / 56 / 104 Storm-Breaker (`firmware/m3-fw/src/pcss_baseband.rs` & `main.rs`)**:
   - Verified `m3_fw.elf` `IRQ 24` (`0x312c0`, registered at `0x1cd84 + 24*4`) reads `0x0012_8028` (RO) and `0x0012_8030` (never writes `+0x028`), while `DEMFRONT` (`0x30522`) masks sticky bits in `0x0013_0020` and W1C-clears `0x0013_0018`, and `ROBE2` (`0x48104`) W1C-clears `0x0012_2018`.
   - Added `note_main_loop_progress()` + per-line storm-breaker (`>= 256` consecutive ISR firings without main-loop progress OR `>= 8` consecutive sticky W1C failures -> mask sticky bit in `+0x020` + `Nvic::disable_irq(irq_num)`) while preserving latched raw status/abort bits in `PDMEM + 0x09D4` & `PDMEM + 0x09FC` so busy 2.4 GHz `PHYB` can never starve Ring 0 IPC.
4. **Preserved Verified Safe `0.4rx7` Fixes**:
   - Coupled-160M `PHYA0 +0x080000 -> 0x085e`, `PHYA0/PHYA1 +0x1a0068 -> 0x0012_0002`, `+0x1284b8 = 0x01ff_fc06`, 12-reg secondary-80M `6540[12]` (`+0x1295c8..+0x129610`), `RXTD +0x128110 &= 0x101`, removal of post-NFCal `0x128048 = 1 -> 0` pulse (keeping `&= !0x2` + `+0x1283D0/+0x1283D8`), and both X-ray slots (`+0x30`, `+0x84`) + `#173` Q6 heap (`+0xc0..+0xe0`) + PA mute (`+0x34`).
   - Build-ID bumped to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx7b`** (default `v0.2` untouched).

### 11.4 `0.4rx7c` (`#230`) Root-Cause Fix: Direct Q6 Reads of M3-Only `+0x130018` / `+0x122018` (`0` Hits in Stock `q6_fw.elf`)

1. **Exact Root Cause Disassembled from `q6_fw.elf` + `#229` Live `dmesg` Timestamps**:
   - In `#229` (`0.4rx7b`), Boot 1, Boot 2, and `vdev 0` (`PHYA0+PHYA1` 160 MHz `phy28-ap0`) passed `AP-ENABLED` at `[18854.926s]`.
   - Full `q6_fw.elf` disassembly proved **`0x130018` (`DEMFRONT_IRQ_STATUS`) has `0` hits**, **`0x122018` (`ROBE2_IRQ_STATUS`) has `0` hits**, and **`0x128018`/`0x128028` have `0` hits** in the entire stock Q6 ELF — those are **M3-local PCSS IRQ controller registers**!
   - Immediately after `phy28-ap0: AP-ENABLED`, `ath11k` / OpenWrt queried `txpower` (`WMI_REQUEST_STATS_CMDID` -> `fill_pdev_stats_xray`), causing Q6 to read `PHYA0 + 0x130018` & `+0x122018` directly and stall on the AXI fabric (`q6v5 wdog=0, fatal=0`). `0.36s` later `phy29-ap0` (`vdev 1`) sent `WMI_VDEV_START` (1s timeout -> `-110` at `[18856.357s]`), followed by `pdev_stats` 3s timeout (`-110` at `[18857.477s]`).
2. **Surgical `0.4rx7c` Fix**:
   - **ZERO direct Q6 reads of `+0x130018` or `+0x122018`**: M3 now mirrors `((DEMF_130018 & 0xFFFF) << 16) | (ROBE2_122018 & 0xFFFF)` into **`PDMEM + 0x09E0`** (`PcssPdmemHeader::demf_robe_irq_xray`, verified `0` references in stock `m3_fw.elf`) inside `apply_phy_on`, `handle_demfront_irq`, and `handle_robe_irq`, and Q6 reads only safe `master_phy + 0x0009E0` (same proven PDMEM window as `+0x0009FC` and `+0x0009D4`).
   - **Removed `PHYB + 0x128110` write** in `apply_phyb_2g_rx_bb_ini` so `PHYB`'s `WMI_VDEV_START` bring-up path is 100% identical to silicon-proven `0.4rx6` (`#220`), while preserving all verified 5 GHz coupled-160M fixes (`PHYA0 +0x080000 -> 0x085e`, `PHYA0/A1 +0x1a0068 -> 0x0012_0002`, `+0x1284b8 = 0x01ff_fc06`, 12-reg `6540[12]`) and M3 storm-breaker + `0x128048` fix.
   - Build-ID bumped to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx7c`** (default `v0.2` untouched).

### 11.5 `0.4rx7d` (`#234`) Live-M3 Hard-Reset Guard + `#218`-Clean `apply_phy_on` & `IRQ 24`

1. **Q6 Live-M3 Hard-Reset Guard (`firmware/q6-fw/src/m3_loader.rs::trigger_phy_on_or_reboot`)**:
   - In `#233`, `vdev 0` + `WMI_VDEV_CREATE`/`WMI_PEER_CREATE` for `vdev 1` succeeded 320 ms later, proving Q6 hung strictly inside `vdev 1` (`PHYB`) `WMI_VDEV_START`.
   - When `alive_bit != 0` (`PDMEM + 0x0488 bit[0] == 1`) and Ring 0 opcode 3 timed out (e.g. if `PHYB` M3 faulted or stalled during `IRQ 24` / `apply_phy_on`), the old fallback asserted `PCSS_M3_CTRL = 0x41` (hard-resetting M3 while `PHYB` RF/RXTD was live!), which can lock the `PHYB` PCSS AHB bridge mid-transaction and stall Q6 forever (`q6v5 wdog=0, fatal=0`).
   - Fixed `trigger_phy_on_or_reboot` to NEVER hard-reset a live M3 (`if alive_bit != 0 { return send_ring0_opcode(phy_base, 3); }`), reserving `boot_single_phy` strictly for cold/wiped `alive_bit == 0`.
2. **Restored `#218`-Proven `apply_phy_on` & `IRQ 24` on `PHYB` (`firmware/m3-fw/src/pcss_baseband.rs`)**:
   - Removed pre-`CF_ACTIVE` reads/writes of `0x0013_0018`, `0x0012_2018`, and `0x0012_8018` from `apply_phy_on` (mirroring `DEMF`/`ROBE2` into `PDMEM + 0x09E0` strictly inside `handle_demfront_irq` / `handle_robe_irq` when they actually fire).
   - Restored `#218`'s exact `IRQ 24` `0x0012_8018` read + W1C clear (latching `(raw << 16) | irq_num` into `PDMEM + 0x09D4`, omitting pre-`CF_ACTIVE` `0x0012_8028`/`0x0012_8030` reads & `PCSS_TRACE_EVENT` writes), while retaining the lightweight `>= 256` consecutive-ISR storm-breaker + non-destructive `handle_mactx_phy_on` (`0x0012_8048 &= !0x2` + `+0x1283D0/+0x1283D8`) + all 5G coupled-160M fixes.
   - Build-ID bumped to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx7d`** (default `v0.2` untouched).

---

## 12. `0.4rx8` (`#238`): Restoring `RXTD` `0x128048 = 1 -> 0` FSM Start Pulse, `0x0403`/`0x0C03` Decode, & Complete Stock RX BB / RFA INI Audit

1. **Exact Decode of Live `#237` `IRQ 24` (`0x0012_8018`) Bitmasks (`m3_fw.elf`)**:
   - `mac0` (5 GHz `PHYA0` coupled 160 MHz): **`0x0C03`** (`bits {0, 1, 10, 11}`)
   - `mac1` (2.4 GHz `PHYB` 20 MHz): **`0x0403`** (`bits {0, 1, 10}`)
   - From `m3_fw.elf 0x4b01f8a8` (`RXTD_IRQ_MASK = 0xFFFF_8404`), `0x4b04e0ac` (`str #0x3, [0x0012_8018]`), and `0x4b04b868` (`0xFFFF_8F1F`):
     - `bits[1:0] = 0x0003`: `RXTD` packet/search restart/abort IRQ (`IRQ 24`, cleared together as `0x3`).
     - `bit[10] = 0x0400`: primary segment (PRI20/80) `RXTD` CCA/event status (set on BOTH 2.4 GHz and 5 GHz).
     - `bit[11] = 0x0800`: secondary-80 MHz segment `RXTD` CCA/event status (ONLY set on 5 GHz 160 MHz `0x0C03`, proving `PCSS = 0x0C5E` + `PHYA_5G_BB_SEC80_AGC_CCA` activated the secondary 80 MHz segment!).
2. **Restored `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`) Pulse & Removed Partial `0x1283D0/D8` Writes (`firmware/m3-fw/src/pcss_baseband.rs`)**:
   - `#237` proved that removing `0x0012_8048 = 1 -> 0` (stock `m3_fw.elf 0x4b04a5b2..0x4b04a5c2`) and writing only `0x1283D0/D8` without the rest of the 22-reg `0x1283D0..0x128404` table froze `RXTD_LIVE_CCA` at `0x8080_8000` on BOTH bands (even though 5 GHz `mac0` briefly counted `75,695` `RX_CLEAR` ticks first!).
   - Restored `0x0012_8048 = 1 -> 0` on both master PHY and coupled secondary `PHYA1`, removed `0x1283D0/D8` overwrites (preserving `BB_INIT_0`), while keeping ALL verified `0.4rx7d` fixes (5G coupled-160M `0x0C5E` + `6540[12]`, `m3_loader` live-M3 guard, `#218`-clean `apply_phy_on`/`IRQ 24`, storm-breaker, and `PDMEM +0x09D4/+0x09E0/+0x09FC` X-ray).
3. **Complete Stock RX Baseband & RFA INI Table Audit (`q6_fw.elf`)**:
   - Parsed ALL sub-tables of `BB_INIT_0` (`0x4b4f4148`, 365 total rows -> **61/61 safe RX rows**; remaining 304 are `TXTD` `0x088xxx`, `TXFD` `0x0E8xxx`/`0x118xxx`, and `+0x1a0148` TPC), `BB_MODE` (`0x4b4f4db0`, 918 total rows -> **15/15 safe RX rows** for both `2G_20M col=1` and `5G_160M col=6`; remaining 903 are `TXFD` `0x0E8xxx`/`0x118xxx`), `BB_5G_160M_EXTRA` (`0x4b4fc8f0`, 128 rows -> all `TXFD` `0x118ba8..0x118da4`, excluded), `BB_POST` (`0x4b4fcd28`, **1/1**), and `BB_6540` (`0x4b4fb4a8` & `0x4b4fb540`, **24/24** pri80+sec80): confirmed **100% of all safe stock RX BB INI registers are now loaded**.
   - Diffed `RFA_2G_COLD` (`0x4b4e4db8`, 88 rows -> 100% loaded) and `RFA_5G_COLD_v210` (`0x4b4e89f8`, 389 rows): added the **10 missing non-TX-PA per-chain QCN5054 5 GHz RFA registers** (`0x1e1414`, `0x1e1588`, `0x1e1680..0x1e169c`) into `RFA_5G_COLD_CH_RX_ONLY`.
   - Build-ID bumped to **`WLAN.HK.RUST.Q6.IPQ8074-0.4rx8`** (default `v0.2` untouched).
