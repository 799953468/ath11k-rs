# IPQ8074 hw2.0 (QNAP 301w / HK09) `PHYA0` 5 GHz RFA `0xdeadc0de` Root-Cause RE Report

> **Target Hardware**: Qualcomm IPQ8074 hw2.0 (Hawkeye, QNAP 301w, `qmi-board-id = 658` = `0x0292`, `BDF[+0x3a] = 0x92`, HK09 DBS 4x4 5 GHz QCN5054 + 4x4 2.4 GHz QCN5024)
> **Reverse-Engineered Binaries**:
> - `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf` (`WLAN.HK.2.9.0.1-02146`, Hexagon v55, `gp = 0x4b7fc000`, WCSS VA `0xe500_0000` <-> PA `0x0c00_0000`)
> - `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` (ARM Cortex-M3 PCSS firmware)
> - `unpacked/IPQ8074/hw2.0/board/006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin` (QNAP 301w / HK09) vs `000_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=528.bin` (HK01 8x8)
> **Workspace Sources Audited (Read-Only)**:
> - [`firmware/q6-fw/src/wcss_pwr.rs`](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/wcss_pwr.rs)
> - [`firmware/q6-fw/src/m3_loader.rs`](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/m3_loader.rs)
> - [`crates/ath11k-wcss-hw/src/rf_cal.rs`](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs)
> - [`docs/ipq8074-safe-rx-tx-re.md`](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-safe-rx-tx-re.md) (Sections 7, 8.3, 9)

---

## Executive Summary (Definitive Root Cause)

On live IPQ8074 hw2.0 (QNAP 301w, `#160`), `PHYA0` (`0x0c40_0000`) baseband is alive (`+0x1280d0 = 0x12880ab1`, `+0x1a007c = 0xffff0000`) and `PHYB` (`0x0c80_0000`) IRON2G/RFA is alive (`+0x1c8004 = 0x40050200`, `+0x1d4080 = 0x00122200`), yet `PHYA0 + 0x1c8004` (`+0x1d4080`, `+0x1d4188`, `+0x1d430c`) **always returns `0xdeadc0de`** for a single, completely physical hardware reason proved across **10 independent sites in stock `q6_fw.elf` and the QNAP 301w BDF**:

1. **NO External QCN5054 RFIC Is Populated on `PHYA0` (`0x0c40_0000`) on QNAP 301w (`qmi-board-id = 658`, `BDF[+0x3a] = 0x92`, HK09 Architecture)!**
   - The IPQ8074 SoC has three on-chip PHY slices: `PHYA0` (`0x0c40_0000`, chains 0..3), `PHYA1` (`0x0c60_0000`, chains 4..7), and `PHYB` (`0x0c80_0000`, chains 0..3 2.4 GHz).
   - Because `PHYA0`'s digital baseband (`RXTD`, `PHYRF`, `PCSS`) is inside the IPQ8074 die, `PHYA0 + 0x1280d0` and `PHYA0 + 0x1a007c` read alive.
   - However, `PHYA0`'s `IRON2G/RFA` sub-aperture (`+0x1c0000..+0x1fffff`) is the RFA/WSI bridge to an external RFIC. On **HK09-family 4x4+4x4 DBS boards** — specifically any board where `BDF[+0x3a] == 0x70 || (BDF[+0x3a] & 0x90) == 0x90`, which **matches QNAP 301w `0x92`** — the **physical 4x4 5 GHz QCN5054 RFIC is wired exclusively to `PHYA1` (`0x0c60_0000`, physical chains 4..7)**, while `PHYA0`'s external RFIC port is **unpopulated**!
   - Stock `q6_fw.elf` explicitly **skips `PHYA0` in `rfBootSeq_all` (`mode = 2` -> immediate return at `0x4b3a291c`)** and **redirects every 5 GHz `phyId == 0` RFA access (`phyGetRFAChipID`, `rfaSupportInit`, `ironInit`/`phyRfaIni`, `TrxIron`, `RxDco`) from `0x0c40_0000` (`PHYA0`) to `0x0c60_0000` (`PHYA1`)** whenever `BDF[+0x3a] == 0x70 || (BDF[+0x3a] & 0x90) == 0x90`.
   - **Consequence**: No `WCSS_CC`, `GCC`, `WCSSAON`, `PMM`, `ZINC_RFA_CMN`, `WCMN`, `TLMM`, or `rfaSupportInit` write on `PHYA0` (`0x0c40_0000`) can **ever** make `PHYA0 + 0x1c8004` return anything other than `0xdeadc0de` on QNAP 301w.

2. **Clock-Domain Audit Result (`wcss_pwr.rs` vs Stock `q6_fw.elf`) & Critical Clarification of `docs/ipq8074-safe-rx-tx-re.md` Sec 7**:
   - Line-by-line comparison proves [`firmware/q6-fw/src/wcss_pwr.rs`](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/wcss_pwr.rs) ALREADY has **100% MMIO parity** with stock `Clock_InitTarget` (`0x4b32a908`) + `0x4b32d538`: it enables **all 5** `WCSS_CC` GDSCRs (`PHYA_GDSCR 0x0cc3_00b8` — shared by BOTH `PHYA0` and `PHYA1`, there is NO separate `PHYA1` GDSCR in IPQ8074 — plus `WMAC0`, `WMAC1`, `PHYB`, `WMAC2`), **all 79** `WCSS_CC` CBCRs, and **all 12** `ZINC_RFA_CMN` `WL_DAC` slices (`PHYA0`, `PHYA1`, `PHYB`).
   - What stock `q6_fw.elf` does that our firmware does **NOT** do yet is:
     1. Boot Cortex-M3 onto **`PHYA1` (`0x0c60_0000`)** alongside `PHYA0` and `PHYB` (`platform_m3.c` `0x4b186c80..0x4b186d84`, `m3_phy_mask = 0x7`).
     2. Pulse `WCMN + 0x002c bit[1]` (`PHYA1` SW reset) in `phyWarmRst.c` (`0x4b3762e4..0x4b3762f8`) & `bb_reset` (`0x4b3ce978..0x4b3cea04`).
     3. Run `rfBootSeq(phyId=2 [PHYA1], mode=1, band=0)` (`0x4b3a2914`, writing `+0x1d481c = 0x0c30_0000` — NOT `0x0c70_0000`!) and read **`PHYA1 + 0x1c8004` (`0x0c7c_8004`)**.
   - **Important Safety Caution (`#150` Hard Reset)**: Because `0.3rx2` (`#150`) simultaneously touched `PHYA1` (without `PHYA1` M3 booted and without pulsing `WCMN bit[1]`) AND corrupted live `PHYB` `PCSS_PDMEM` (`+0x06bc` `coupled_mode`), any future `PHYA1` probe MUST be bisected one step at a time behind the dead-man's switch watchdog (`scripts/router-watchdog-deploy.ps1`). Meanwhile, **for zero-`PHYA1` builds (`v0.2` / `0.3rx5`), `PHYA0 + 0x1c8004 == 0xdeadc0de` is 100% expected and normal on QNAP 301w**.

---

## 1. Complete Stock Cold-Boot Path (`q6_fw.elf` -> First 5 GHz `+0x1c8004` Read)

In stock `q6_fw.elf`, WCSS physical MMIO `0x0c00_0000..0x0cff_ffff` is mapped at Q6 VA `0xe500_0000..0xe5ff_ffff` (`PA = VA - 0xd900_0000`).

| Stage | Stock Function & VA | Exact Hardware Action on QNAP 301w (`BDF[+0x3a] = 0x92`) |
|---|---|---|
| **1. Power / Clocks / PLLs / DACs** | `Clock_InitTarget` (`0x4b32a908..0x4b32b700`) + `0x4b32d538..0x4b32d71c` (called from `0x4b184120`) | Enables `WCSSAON`/`GCC`, initializes all 12 `ZINC_RFA_CMN` `WL_DAC` slices (`PHYA0 0x0cb8_8180`, `PHYA1 0x0cb8_a180`, `PHYB 0x0cb8_c180`), locks `PMM PLL_A` (`0x0cb7_01c4`), enables **all 79** `WCSS_CC` CBCRs and **all 5** GDSCRs (`0x0cc3_00b8` = `PHYA` shared by `PHYA0+PHYA1`, `0x0cc3_0150`, `0x0cc3_0178`, `0x0cc3_010c`, `0x0cc3_01a0`), clears `ACMT`. **100% matched by `wcss_pwr.rs`.** |
| **2. Cortex-M3 PCSS Load & Boot** | `platform_m3.c` (`0x4b186c5c..0x4b186dc0`), `0x4b186860..0x4b186954`, `0x4b186958..0x4b186a44`, `0x4b185a50` (`PCSS_DMAC0`) | Sets `*(u32*)(0x4b6cf838 + 0x1244)` = **`0x7`** (`0b111` at `0x4b186c80..98`, Hexagon VLIW packet writes prior `r3 = #7` before updating `r3 = #1`). Base table `0x4b4281f8` = `[0x0040_0000 (PHYA0), 0x0060_0000 (PHYA1), 0x0080_0000 (PHYB)]`. DMAs `m3_fw` into and boots **all 3** Cortex-M3 cores: `PHYA0`, **`PHYA1`**, and `PHYB`. (`m3_fw.elf` itself performs **zero** `WCSS_CC`, `WCMN`, or `IRON2G` RFA writes — verified 0 hits for `0x0c40/0c60/0c80/1c8004/0cb5002c/0cc300b8/1b3230`.) |
| **3. PHY Handle & `hwsPhyInput` Init** | `hca_HwComponentBbQca8074` (`0x4b3ebcc0..0x4b3ebe50`), `hwsPhyInput` (`0x4b3703f0..0x4b3705a0`), `GetHwMode` (`0x4b2e7080..0x4b2e71a0`) | In DBS mode (`hw_mode != 2 && hw_mode != 4`), `phyId == 0` (5 GHz) ALWAYS gets BOTH `phyBase0 (+0x0c) = 0xe540_0000` (`PHYA0`) AND **`phyBase1 (+0x10) = 0xe560_0000` (`PHYA1`)**. `phyInput + 0x28` (`u16`) is populated from `BDF[+0x3a]` (`0x4b2d3928`) = **`0x0092`** on QNAP 301w. |
| **4. Chain Mask Shift (HK09)** | `phyrf_reset.c:ShiftChainMask` (`0x4b2ec770..0x4b2ec920`) | Reads QNAP 301w BDF Section 2 Radio 0 chain-map (`+0x460..+0x467 = 54 76 54 76 54 76 54 76`) and shifts logical 4x4 5 GHz chain mask `0x0f` -> physical chain mask **`0xf0` (chains 4..7 = `PHYA1`)**. |
| **5. `WCMN + 0x002c` Warm Reset** | `phyWarmRst.c` (`0x4b376228..0x4b376320`), `bb_reset` (`0x4b3ce8e0..0x4b3cea50`, `0x4b3eedf8..0x4b3eeec0`) | Ensures `bit[3] = 0` (DBS, not SBS) via `0x4b375bc8..0x4b375c18`. For `phyId == 0` when `isSBS == 0`, pulses **`WCMN + 0x002c bit[0]` (`PHYA0`: set `1` -> `2 us` -> clear `0` -> `4 us`)** AND then immediately pulses **`WCMN + 0x002c bit[1]` (`PHYA1`: set `1` -> `2 us` -> clear `0` -> `4 us`)**! For `PHYB` (`phyId == 1`), pulses `bit[2]`. |
| **6. RFA Boot Sequence (`rfBootSeq_all`)** | `hca_HwComponentBbQca8074_reset.cpp` (`0x4b3eda58..0x4b3edae8`) -> `HcaHwComponentTrxIron` (`0x4b3e85bc`) -> `rfBootSeq_all` (`0x4b3a28dc`) -> `rfBootSeq` (`0x4b3a2914..0x4b3a2a1c`) | Base table `0x4b4e4bc4` = `[0xe540_0000 (PHYA0), 0xe580_0000 (PHYB), 0xe560_0000 (PHYA1)]`. On QNAP 301w (`board_id_lo = 0x92`), passes `[mode_A0=2, mode_A1=1, mode_B=0]`:<br>- `rfBootSeq(phy=0 [PHYA0], mode=2, band=0)` -> **`mode == 2` returns IMMEDIATELY at `0x4b3a291c` (writes NOTHING to `PHYA0`!)**<br>- `rfBootSeq(phy=2 [PHYA1], mode=1, band=0)` -> writes **`PHYA1`** `+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`, `+0x1d410c = 0x87a0_a074`, `+0x1d4110 = 0x75d7_4000`, `+0x1d4118 = 0x1108_c000`, `+0x1d4838 = 0x00e0_0000`, `+0x1d4890 = 0x03c0_0004`, **`+0x1d481c = 0x0c30_0000`** (note: NO `+0x1d4834` write!)<br>- `rfBootSeq(phy=1 [PHYB], mode=0, band=1)` -> writes **`PHYB`** `+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`, `+0x1d410c = 0x87a0_a074`, `+0x1d4110 = 0x75d7_4000`, `+0x1d4834 = 0xaaaa_aaaa`, **`+0x1d481c = 0x0c70_0000`**. |
| **7. `rfaSupportInit` (`0x4b3a2a20`)** | `phyReset.c` (`0x4b3757f8..0x4b375844`) -> `phyDevLib` method `0x5b` (`0x4b3715c4` -> `0x4b3718f0`) -> IRON vtable idx `0x1d` (`0x4b3a2a20`) | For `phyId == 0` when `board_id_lo == 0x70 || (board_id_lo & 0x90) == 0x90`, copies `phyInput` (64 B) onto stack with **`phyBase0 = 0xe560_0000` (`PHYA1`), `phyBase1 = 0`**, then runs `phyLoadRfaSupportIni_qca8704` (`0x4b4e4ca8` 5G / `0x4b4e4bd0` 2G). Because `board_id_lo == 0x92` is NOT `0x30/0x31/0x40` and NOT `0x41`, stock **SKIPS BOTH** `WlRfaSerial` (`0x4b3a2e5c`, `+0x1d430c bit[16]`) AND DBS lane mux (`0x4b3a2b7c`, `+0x1d4080..8c`)! |
| **8. First Chip ID Read (`+0x1c8004`)** | `phyDevLib` IRON/TIX vtable probe (`0x4b371f94`) -> `rfaConfig.c:phyGetRFAChipID` (`0x4b3a3148..0x4b3a3260`) | Calls `0x4b2d3928()` (`BDF[+0x3a] = 0x92`). Because `phyId == 0 && (0x92 & 0x90) == 0x90`, selects **`phyInput->phyBase1` (`0xe560_0000` = `PHYA1`)** instead of `phyBase0` (`0xe540_0000` = `PHYA0`) and reads **`PHYA1 + 0x1c8004` (`0x0c7c_8004`)**! Checks `!= 0xdeadc0de` (`##-0x21523f22` at `0x4b3a3188`/`0x4b3a31b0`). |
| **9. `ironInit` + `phyRfaIni` (`0x4b3a4dc8`)** | `hca_HwComponentBbQca8074_reset.cpp` (`0x4b3edaec..0x4b3edb44`) -> method `0x90` (`0x4b371658` -> `0x4b3a4dc8` -> `0x4b3a4c54` + `0x4b3a3314`) | Again redirects stack-cloned `phyInput` to **`phyBase0 = 0xe560_0000` (`PHYA1`), `phyBase1 = 0`, `+0x1c = 1`**, writes `PHYA1 + 0x1b3230 = 0x7ff`, `+0x1b3250 = 1` (`0x4b3a3368..90`), loads 5 GHz QCN5054 RFA cold/mode/gain INI tables onto **`PHYA1`**, and commits post-synth bridge (`0x4b4ee0c0` + `0x4b4ee180`: `+0x1d481c = 0x0c30_0000`). |

---

## 2. Side-by-Side Comparison: `PHYA0` vs `PHYA1` vs `PHYB` & BDF / `hw_mode` Proof

### 2.1 Why `PHYB` Woke (`0x40050200`) While `PHYA0` Returned `0xdeadc0de`

| Attribute | `PHYA0` (`0x0c40_0000`) | `PHYA1` (`0x0c60_0000`) | `PHYB` (`0x0c80_0000`) |
|---|---|---|---|
| **On-Chip Digital Baseband (`RXTD`/`PHYRF`/`PCSS`)** | Present in IPQ8074 silicon (`+0x1280d0 = 0x12880ab1` alive) | Present in IPQ8074 silicon (chains 4..7) | Present in IPQ8074 silicon (`+0x1280d0 = 0x12880ab1` alive) |
| **External RFIC on HK01 (`board-id 528`, `0x10`)** | QCN5054 #0 (chains 0..3 of 8x8 5G) | QCN5054 #1 (chains 4..7 of 8x8 5G) | QCN5024 (4x4 2.4G) |
| **External RFIC on QNAP 301w (`board-id 658`, `0x92`, HK09)** | **UNPOPULATED (NO RFIC WIRED!)** | **QCN5054 (4x4 5 GHz, chains 4..7!)** | **QCN5024 (4x4 2.4 GHz, chains 0..3!)** |
| **Stock `rfBootSeq_all` on QNAP 301w (`0x92`)** | **`mode = 2` -> SKIPPED (`0x4b3a291c`)** | **`mode = 1`, `band = 0` -> BOOTED (`+0x1d481c = 0x0c30_0000`)** | **`mode = 0`, `band = 1` -> BOOTED (`+0x1d4834 = 0xaaaa_aaaa`, `+0x1d481c = 0x0c70_0000`)** |
| **Stock `phyGetRFAChipID` Address (`0x4b3a3148`)** | Redirected away -> **`PHYA1 + 0x1c8004`** | **`0x0c7c_8004`** (returns QCN5054 `0x4005_05xx`) | **`0x0c9c_8004`** (returns QCN5024 `0x4005_0200`) |
| **Result of Reading `+0x1c8004` on QNAP 301w** | **ALWAYS `0xdeadc0de`** (no external slave!) | **Expected `0x4005_05xx`** (once `PHYA1` is initialized) | **`0x4005_0200`** (live-confirmed in `#146/#155/#160`) |
| **Shared `WCSS_CC` Power Domain** | `PHYA_GDSCR` (`0x0cc3_00b8`, **enabled by `wcss_pwr.rs`**) | **SAME `PHYA_GDSCR` (`0x0cc3_00b8`, enabled by `wcss_pwr.rs`)** | `PHYB_GDSCR` (`0x0cc3_010c`, **enabled by `wcss_pwr.rs`**) |
| **Cortex-M3 PCSS Load in Stock vs Rust `m3_loader.rs`** | Stock: YES / Rust: YES (`a0:1/1`) | **Stock: YES (`mask = 0x7`) / Rust: NO (not loaded yet!)** | Stock: YES / Rust: YES (`b:1/1`) |

### 2.2 Exact BDF Byte Diff: HK01 (`528`) vs QNAP 301w (`658`)

Direct binary inspection of `unpacked/IPQ8074/hw2.0/board/`:

| BDF File | `+0x3a` (`board_id_lo`, `0x4b2d3928`) | `+0x3b` | Sec 2 Radio 0 `+0x45f` | Sec 2 Radio 0 `+0x460..+0x467` (Physical Chain Map) | Meaning |
|---|---|---|---|---|---|
| `000_bdf_...528.bin` (HK01 8x8) | `0x10` | `0x5f` | `0x0f` | `00 00 00 00 00 00 00 00` | Starts on chains 0..3 (`PHYA0`) + 4..7 (`PHYA1`) |
| `006_bdf_...658.bin` (QNAP 301w / HK09) | **`0x92`** | `0x52` | `0x00` | **`54 76 54 76 54 76 54 76`** | Nibbles `4, 5, 6, 7` = **physical chains 4..7 (`PHYA1` ONLY!)** |

### 2.3 All 10 Stock `q6_fw.elf` Sites Redirecting `phyId == 0` -> `PHYA1` (`0xe560_0000`) on `0x70 || (& 0x90) == 0x90`

Every single one of these checks `board_id_lo = BDF[+0x3a]` (`0x92` on QNAP 301w, where `(0x92 & 0x90) == 0x90` is **TRUE**):

1. **`rfaConfig.c:phyGetRFAChipID` (`0x4b3a3148..0x4b3a3260`)**: Reads `phyInput->phyBase1 + 0x1c8004` (`PHYA1`) instead of `phyBase0 + 0x1c8004` (`PHYA0`).
2. **`rfaConfig_tix.c:phyGetRFAChipID_tix` (`0x4b3b7f68..0x4b3b802c`)**: Identical `0x70 || (& 0x90) == 0x90` redirect to `PHYA1 + 0x1c8004`.
3. **`hca_HwComponentBbQca8074_reset.cpp` (`0x4b3eda58..0x4b3edae8`)**: Passes `[2, 1, 0]` to `rfBootSeq_all` (`0x4b3a28dc`), skipping `PHYA0` (`mode=2`) and booting `PHYA1` (`mode=1, band=0`) + `PHYB` (`mode=0, band=1`).
4. **`phyReset.c` (`0x4b3757f8..0x4b375844`)**: Redirects `phyBase0 = 0xe560_0000` (`PHYA1`), `phyBase1 = 0` before calling `rfaSupportInit` (`0x4b3a2a20`).
5. **`hca_HwComponentBbQca8074_reset.cpp` (`0x4b3edaec..0x4b3edb44`)**: Redirects `phyBase0 = 0xe560_0000` (`PHYA1`), `phyBase1 = 0`, `+0x1c = 1` before calling methods `0x92` & `0x90` (`0x4b3a4dc8` `ironInit` + `phyRfaIni`).
6. **`HcaHwComponentTrxIron` (`0x4b3e8488..0x4b3e84dc`)**: Redirects 5 GHz TRX RFA operations to `PHYA1`.
7. **`HcaHwComponentTrxTiX` (`0x4b3be0a0..0x4b3be130`)**: Redirects 5 GHz TIX RFA operations to `PHYA1`.
8. **`RxDco` (`0x4b3e867c..0x4b3e86f0`)**: Redirects 5 GHz RXDCO RFA calibration to `PHYA1`.
9. **Synth / RFA Calibration helpers (`0x4b3c8308..0x4b3c84e4`, `0x4b3f036c..0x4b3f03d0`)**: Redirects `phyId == 0` synth/RFIC calls to `PHYA1`.
10. **`rfaConfig.c:phyDisableRfa_qca8704` (`0x4b3a4d7c..0x4b3a4da0`)**: Directly writes `0xe57e_0004`, `0xe57e_8004`, `0xe57f_0004`, `0xe57f_8004` (`PHYA1 + 0x1e0004..+0x1f8004`, `gp+0x2428`).

### 2.4 Clarification of `rfaSupportInit` (`0x4b3a2a20`): `BDF[+0x3a]` (`board_id_lo`), NOT `hw_mode`

Earlier notes referred to `0x30/0x31/0x40/0x41` in `rfaSupportInit` (`0x4b3a2a88..0x4b3a2b7c`) as `hw_mode`. Disassembly proves `*(u16*)(phyInput + 0x28)` is actually **`BDF[+0x3a]` (`board_id_lo`)**:
- **`0x30 / 0x31 / 0x40`** (emulation / RUMI / early silicon boards): executes `0x4b3a2e5c` (`WlRfaSerial`, setting `+0x1d430c bit[16] = 1` and sending SW serial frames on `+0x1d4340`).
- **`0x41`** (legacy silicon SKU): skips `WlRfaSerial` and writes `+0x1d4080..8c = 0x122203` (5G) / `0x122200` (2G).
- **`0x10` (HK01) and `0x92` (QNAP 301w / HK09)**: runs ONLY `phyLoadRfaSupportIni_qca8704` (`0x4b4e4ca8` 5G / `0x4b4e4bd0` 2G — 10 RXTD/PHYRF registers), and **SKIPS BOTH `WlRfaSerial` AND `+0x1d4080..8c`**!
- Also confirmed: `0x4b371f94` dynamically chooses between the IRON vtable (`0x4b45fdb4`, QCN5054/QCN5024) and TIX vtable (`0x4b45fcd8`, `chip_type == 0x15`) by calling `phyGetRFAChipID`. Both QCN5054 and QCN5024 use the exact same chip-ID register offset **`+0x1c8004`** (just on `PHYA1 + 0x1c8004` for QCN5054 on QNAP 301w, and `PHYB + 0x1c8004` for QCN5024).

---

## 3. Exhaustive Clock-Domain, Power-Rail & `#150` Hard-Reset Audit

### 3.1 `wcss_pwr.rs` vs Stock `Clock_InitTarget` (`0x4b32a908` + `0x4b32d538`)

Every single MMIO access in `0x4b32a908..0x4b32b700` and `0x4b32d538..0x4b32d71c` was cross-checked against [`firmware/q6-fw/src/wcss_pwr.rs`](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/wcss_pwr.rs):

| Subsystem | Stock `q6_fw.elf` | `wcss_pwr.rs` | Parity Verdict |
|---|---|---|---|
| `WCSSAON` (`0x0c9a_xxxx`) + `GCC` (`0x0185_xxxx`) | Stage 1 power & reset release | `stage1_wcssaon_and_gcc` | **100% MATCH** |
| `ZINC_RFA_CMN` 12x `WL_DAC` (`0x0cb8_8180`, `0x0cb8_a180`, `0x0cb8_c180`) | `0x4b32ab68..0x4b32abb4` (`r6 = 0xe500_0014` base+offset arithmetic with table `0x4b45d170 = [0xb8c180, 0xb88180, 0xb8a180]`) | `stage2` lines 254..285 | **100% MATCH** (includes `PHYA1` DACs!) |
| `PMM` (`0x0cb7_xxxx`) + `PLL_A` (`0x0cb7_01c4`) | `0x4b32abb8..0x4b32ac20`, `0x4b32b48c..0x4b32b560`, `0x4b32d538` | `stage2` lines 287..473 | **100% MATCH** |
| `WCSS_CC` 5x GDSCRs (`0x0cc3_00b8`, `0x0150`, `0x0178`, `0x010c`, `0x01a0`) | `DOMAIN_A` (`PHYA` + `WMAC0` + `WMAC1`) + `DOMAIN_B` (`PHYB` + `WMAC2`) | `stage2` lines 440..469 | **100% MATCH** (`0x0cc3_00b8` powers BOTH `PHYA0` & `PHYA1`; zero separate `PHYA1` GDSCR exists!) |
| `WCSS_CC` 79x CBCRs & 13x Wakeup Timers | `0x4b32ac24..0x4b32b638` | `stage2` lines 302..431 | **100% MATCH** (all 79 CBCRs verified verbatim) |
| `WCMN` (`0x0cb5_082c/30/5c`) | `0x4b32b4ec..0x4b32b568` (`0x0cb5_0800` at `0x4b32b564` is a discarded dummy barrier read) | `stage2` lines 403..472 | **100% MATCH** |
| `ACMT` + `WRAPPER_ACMT` | 72 + 128 words zeroed | `stage2` lines 476..485 | **100% MATCH** |
| `TLMM` (`0x0100_xxxx`) / SPMI / I2C / `m3_fw.elf` | **0 references** in `q6_fw.elf` and `m3_fw.elf` | 0 references | **100% MATCH** (no GPIO/SPMI/I2C rail gating for QCN5054!) |

### 3.2 Critical Re-Evaluation of `#150` (`0.3rx2` Hard Reset)

`docs/ipq8074-safe-rx-tx-re.md` Section 7.1 previously stated that `PHYA1` (`0x0c60_0000`) had "no `WCSS_CC` domain enabled". The exhaustive `WCSS_CC` audit above refines this:
- `PHYA_GDSCR` (`0x0cc3_00b8`) and all 79 `WCSS_CC` CBCRs **ARE** already enabled by `wcss_pwr.rs`.
- However, `0.3rx2` (`#150`) **still** had **four concrete hazards** relative to stock `q6_fw.elf`:
  1. **`PCSS_PDMEM` SRAM Corruption on Live M3 (`+0x06bc/+0x07d8/+0x0800/+0x0828`)**: Writing `phy_id << 8` to `PHYB + 0x06bc` corrupted `PCSS_PDMEM_HDR.coupled_mode = 1` on live running `m3-fw`, switching its NOC error bank!
  2. **`PHYA1` Accessed Without `PHYA1` M3 Booted**: Stock `platform_m3.c` (`0x4b186c80..0x4b186d84`, `mask = 0x7`) loads and boots M3 on `PHYA1` (`0x0c60_0000`) **before** any PHY/RFA register access; `m3_loader.rs` only boots `PHYA0` and `PHYB`.
  3. **`PHYA1` Accessed Without Proper `WCMN + 0x002c bit[1]` Reset Pulse**: `0.3rx2` only cleared `bit[1]` (`&= ~2`) instead of pulsing `1 -> 2 us -> 0 -> 1000 us` (`0x4b3762e4..0x4b3762f8`), and read `PHYA1 + 0x1c8004` in `early_hardware_probe` before any `PHYA1` `PHYRF` bridge setup.
  4. **Wrong `IRON2G` Lane Mode on `PHYA1`**: `dbs_safe_rfa_wake` wrote `+0x1d4834 = 0xaaaa_aaaa` and `+0x1d481c = 0x0c70_0000` (the `PHYB` 2.4 GHz `mode=0` values!), whereas stock `rfBootSeq(PHYA1, mode=1, band=0)` writes **`+0x1d481c = 0x0c30_0000`** and does **NOT** write `+0x1d4834` or `+0x1d4080..8c`.

Because `#150` combined hazards (1)–(4) in a single image, **we must NOT assume `PHYA1` MMIO is automatically safe until Step B1 below is live-verified in isolation under the dead-man's switch watchdog!**

---

## 4. Actionable Fix Recipe & Risk-Gated Validation Plan

### Option A — Immediate Zero-`PHYA1` Policy (Applies to `v0.2` and `0.3rx5` Now)

- **ZERO `PHYA1` (`0x0c60_0000`), ZERO `WMAC2` (`0x0cb0_0000`), ZERO `WCMN + 0x002c bit[1]`, ZERO `PCSS_PDMEM` writes.**
- Treat `PHYA0 + 0x1c8004 == 0xdeadc0de` as **expected hardware behavior on QNAP 301w (`BDF[+0x3a] = 0x92`)**, because no external RFIC is wired to `PHYA0`.
- Do NOT add any further `PHYA0` RFA wakeup hacks (and specifically NEVER enable `+0x1d430c bit[16]`, NEVER touch `0x0cb8_4008`, NEVER touch `TXTD`/`+0x1a1b4c`).
- Focus immediate passive OTA RX validation on `PHYB` (`0x0c80_0000`, QCN5024 2.4 GHz, `0x40050200`).

### Option B — Exact Stock HK09 / QNAP 301w 5 GHz QCN5054 Bring-Up Recipe (Via `PHYA1` `0x0c60_0000`, Strictly Bisected Under Watchdog!)

When ready to bring up 5 GHz QCN5054 on QNAP 301w (after `0.3rx5` 2.4 GHz RX is verified and strictly using `scripts/router-watchdog-deploy.ps1` RAM-only `tmpfs` + dead-man's switch watchdog), execute these **3 isolated, 1-variable-at-a-time bisection steps**:

#### Step B1 — Read-Only `PHYA1` Clock-Domain Verification (1 Single Read, Zero Writes)
- Keep ALL `0.3rx5` safety invariants intact (ZERO `PCSS_PDMEM` writes, ZERO `WCMN bit[1]` writes, ZERO `WMAC2` accesses, ZERO `PHYA1` writes).
- Perform **ONE read-only probe** of **`PHYA1 + 0x1280d0` (`0x0c72_80d0`, `RXTD_RSSI_THR_L`)** after `wcss_pwr::bring_up_umac_and_ce()` (and report it in `pdev_stats`).
- **Pass criterion**: Router stays 100% stable (no reset) AND `0x0c72_80d0` returns `0x12880ab1` (proving `PHYA1` is live under `PHYA_GDSCR 0x0cc3_00b8`!).
- **Fail criterion (watchdog auto-reverts to stock)**: Means an additional `WCSS_CC` or `WCMN` strap (likely `WCMN + 0x002c bit[1]` release before `PHYA1` AHB read) is required prior to touching `0x0c60_0000`.

#### Step B2 — Stock `PHYA1` M3 Boot + `WCMN + 0x002c bit[1]` Pulse (Exact Stock `platform_m3.c` + `phyWarmRst.c`)
Only after Step B1 passes:
1. **Boot `m3_fw` on `PHYA1` (`0x0c60_0000`)** in `m3_loader.rs` using the identical `PCSS_DMAC0` (`+0x80400`) & `PCSS_M3_CTRL` (`+0x80010`) sequence already proven on `PHYA0` and `PHYB` (matching stock `platform_m3.c` `0x4b186c80..0x4b186d84`, `m3_phy_mask = 0x7`, base table `0x4b4281f8 = [0x0040_0000, 0x0060_0000, 0x0080_0000]`). Verify `a1:1/1` alive + IPC ping OK!
2. **Pulse `WCMN + 0x002c bit[1]`** (`0x0cb5_002c`, exact stock `phyWarmRst.c 0x4b3762e4..0x4b3762f8`):
   - `cur = read32(0x0cb5_002c) & 0x0007_fff7` (keep DBS `bit[3] = 0`)
   - `write32(0x0cb5_002c, cur | (1 << 1))` -> barrier -> `delay_us(2)`
   - `write32(0x0cb5_002c, cur & !(1 << 1))` -> barrier -> `delay_us(1000)`

#### Step B3 — Exact Stock `rfBootSeq(PHYA1, mode=1, band=0)` + QCN5054 Chip ID Read (`PHYA1 + 0x1c8004`)
Only after Step B2 passes (all addresses are `PHYA1_BASE = 0x0c60_0000` + offset):

| Order | Physical Address | Register | Exact Stock Value | Stock `q6_fw.elf` Proof |
|---|---|---|---|---|
| 1 | `0x0c7b_3230` (+`ch*0x4000`, `ch=0..3`) | `PHYRF_CH_RFA_BUS_EN` | `0x0000_07ff` | `rfBootSeq 0x4b3a2944`, `phyReset 0x4b375c20` |
| 2 | `0x0c7b_3250` (+`ch*0x4000`, `ch=0..3`) | `PHYRF_CH_RFA_BUS_COMMIT` | `0x0000_0001` | `rfBootSeq 0x4b3a2954`, `phyReset 0x4b375c20` |
| 3 | `0x0c7b_32a8/b0/b8/c0` (+`ch*0x4000`, `ch=0..3`) | `PHYRF_CH_RFA_LANE_0..3` | `0x8001 / 0x8002 / 0x8025 / 0x8801 + (ch << 13)` | `phyReset 0x4b375c20..0x4b375c84` |
| 4 | `0x0c7d_410c` | `IRON2G_LINK_CFG_0` | `0x87a0_a074` | `rfBootSeq 0x4b3a2968` |
| 5 | `0x0c7d_4110` | `IRON2G_LINK_CFG_1` | `0x75d7_4000` | `rfBootSeq 0x4b3a2978` |
| 6 | `0x0c7d_4118` | `IRON2G_LINK_CFG_2` | `0x1108_c000` | `rfBootSeq 0x4b3a29a0` (`band == 0` 5 GHz!) |
| 7 | `0x0c7d_4838` | `IRON2G_LANE_EN` | `0x00e0_0000` | `rfBootSeq 0x4b3a29b4` (`band == 0` 5 GHz!) |
| 8 | `0x0c7d_4890` | `IRON2G_BRIDGE_FRAME_CTRL` | `0x03c0_0004` | `rfBootSeq 0x4b3a29d0` (`band == 0` 5 GHz!) |
| 9 | **`0x0c7d_481c`** | **`IRON2G_LANE_MODE`** | **`0x0c30_0000`** | **`rfBootSeq 0x4b3a29f0` (`mode == 1` on `PHYA1`! DO NOT write `+0x1d4834` or `0x0c70_0000`!)** |
| 10 | `0x0c7b_3230` & `0x0c7b_3250` | Re-commit CH0 RFA bus | `0x0000_07ff`, `0x0000_0001` + `delay_us(50)` | `phyRfaIni 0x4b3a3368..90` |
| 11 | **`0x0c7c_8004`** (READ) | **`IRON2G_RFA_CHIP_ID`** | **Expect QCN5054 `0x4005_05xx`** (not `0xdeadc0de`) | `phyGetRFAChipID 0x4b3a3148..0x4b3a3260` |

#### Explicit Safety Checklist for Option B
- **ZERO `WMAC2` (`0x0cb0_0000..0x0cb3_ffff`)** reads or writes.
- **ZERO `PCSS_PDMEM` (`phyBase + 0x0000..0x7ffff`)** writes outside `m3_loader.rs`'s clean cold DMA image copy (NEVER write `+0x06bc/+0x07d8/+0x0800/+0x0828` to live M3!).
- **ZERO `IRON2G_WL_RFA_CTRL` (`+0x1d430c bit[16]`)** writes (stock skips `WlRfaSerial` on `BDF[+0x3a] = 0x92`).
- **ZERO `ZINC_RFA_CMN_PHYB_ROOTCLKGEN` (`0x0cb8_4008`)** writes.
- **ZERO TX PA / `TXTD` / `TPC`** writes (`+0x1a1b4c` stays muted, ZERO `+0x1e1300..+0x1e137c` PA bias writes).
- **Simulator gate update**: Only when Option B is intentionally implemented in a dedicated 5 GHz branch should `crates/ath11k-sim/src/wcss_bus.rs` be updated (gated by `BDF[+0x3a] == 0x92` / HK09 mode + `PHYA1` M3 booted + `WCMN bit[1]` pulsed), keeping `WMAC2` permanently blocked.
