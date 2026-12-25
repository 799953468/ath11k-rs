# Qualcomm IPQ8074 (Hawkeye hw2.0) QCN5024/QCN5054 RF Transceiver, PLL Synthesizer & Calibration Engine Hardware Manual

This document provides the exact, disassembly-verified hardware register map, PLL frequency synthesis formulas, serial bus protocol, calibration engine interfaces (`RXDCO`, `TXLO`/`IQCAL`, `DPD`/`PAPRD`, `AGC`/`ANI`/`NF`, `TPC`/`GLUT`/`CLPC`), and Cold-Boot Calibration (`WLAN_MODE=7`) vs. Mission Mode Channel Switch sequences for **Qualcomm IPQ8074 (Hawkeye hw2.0)** paired with **QCN5024 (2.4 GHz)** / **QCN5054 (5 GHz)** external RF transceivers (`Iron` v1/v2/v2.1 and `TiX` RFIC families).

Every MMIO offset, bitfield, magic constant, and function PC below was extracted directly via static binary analysis and full Hexagon v55 (`llvm-objdump --mcpu=hexagonv55`) disassembly of [q6_fw.elf](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf) (`WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1`), cross-referenced against [ipq8074-wcss-re-map.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-wcss-re-map.md) (`HWIOBaseMap`, `WCSS_BASE = 0x0c00_0000`, Q6 QURT VA `0xe500_0000`, Hexagon `GP = 0x4b7fc000`).

---

## 1. PHY/RF Addressing Architecture & RFIC Identification

### 1.1 `phyId` to Physical MMIO Base Table (`0x4b4e4bc4`)

Verified in `rfBootSeq.c` (`0x4b3a294c`): Q6 maps logical `phyId` (`0..2`) to the three 2 MiB PHY baseband + `IRON2G` RF bridge apertures as follows (**note that `phyId 1` is `PHYB` 2.4 GHz and `phyId 2` is `PHYA1` 5 GHz-Low**):

| `phyId` | Hardware Block | Physical Base | Q6 QURT VA | `PHYRF` (`+0x1a_0000`) | `IRON2G` (`+0x1c_0000`) | External RFIC / Band |
|---:|---|---|---|---|---|---|
| **`0`** | `PHYA0` | `0x0c40_0000` | `0xe540_0000` | `0x0c5a_0000` | `0x0c5c_0000` (`IRONA0`) | QCN5054 (5 GHz-High, 4x4) |
| **`1`** | `PHYB` | `0x0c80_0000` | `0xe580_0000` | `0x0c9a_0000` | `0x0c9c_0000` (`IRONB`) | QCN5024 (2.4 GHz, 4x4 / 2x2) |
| **`2`** | `PHYA1` | `0x0c60_0000` | `0xe560_0000` | `0x0c7a_0000` | `0x0c7c_0000` (`IRONA1`) | QCN5054 (5 GHz-Low, 4x4) |

Per-chain register strides are completely regular across all three PHYs:
- Inside **`PHYRF` (`phyBase + 0x1a0000..0x1bffff`)**: per-chain slice stride = **`+0x4000`** (`CH0 = +0x1b0000..1b3fff`, `CH1 = +0x1b4000..1b7fff`, `CH2 = +0x1b8000..1bbfff`, `CH3 = +0x1bc000..1bffff`; verified via lookup table `0x4b5026b8 = {0x0, 0x4000, 0x8000, 0xc000}`).
- Inside **`IRON2G` (`phyBase + 0x1c0000..0x1fffff`)**: per-chain slice stride = **`+0x8000`** (`CH0 = +0x1e0000`, `CH1 = +0x1e8000`, `CH2 = +0x1f0000`, `CH3 = +0x1f8000`).
- Inside **`ZINC_RFA_CMN` (`0x0cb8_0000..0x0cb8_ffff`)**: 12 analog front-end slices (`PHYA0 CH0..3 = 0x0cb8_8000..9800`, `PHYA1 CH0..3 = 0x0cb8_a000..b800`, `PHYB CH0..3 = 0x0cb8_c000..d800`), stride = **`+0x0800`** per chain.

### 1.2 RF Chip ID Readback (`phyGetRFAChipID` at `0x4b3a314c` & `0x4b3b7f68`)

Both Iron (`rfaConfig.c:0x4b3a314c`) and TiX (`rfaConfig_tix.c:0x4b3b7f68`) read a single 32-bit hardware ID register inside `IRON2G`:

- **Register**: **`phyBase + 0x1c8004`** (`0x0c5c_8004` / `0x0c9c_8004` / `0x0c7c_8004`)
- **Failure Sentinel**: **`0xdead_c0de`** (returns `FAIL` / logs `"phyGetRFAChipID FAIL"` if register reads `0xdeadc0de`)
- **Global Cache**: `u32 g_rfaChipId[3]` at `0x4b5b_5bb8 + phyId * 4`
- **32-Bit Unpacking (`struct rfa_chip_id`, 16 bytes)**:
  ```c
  struct rfa_chip_id {
      uint32_t version;    // +0x00: (raw >> 28) & 0x0f   — RFIC family nibble
      uint32_t chip_id;    // +0x04: (raw >> 16) & 0x0fff — 12-bit RFIC part ID (QCN5024 vs QCN5054 vs TiX)
      uint32_t major_ver;  // +0x08: (raw >>  8) & 0x00ff — Silicon major revision (1 = Iron v1, 2 = Iron v2)
      uint32_t minor_ver;  // +0x0c: (raw >>  0) & 0x00ff — Silicon minor/metal revision (e.g. 0x10 = v2.1)
  };
  ```
- **Verified Revision Gates in `q6_fw.elf`**:
  - `phy_dev_PAL.c` (`0x4b392fac`): requires `major_ver >= 2` (`"PAL can only run with Iron v2 or higher"`).
  - `rfaConfig.c` (`0x4b3a3548..0x4b3a35ec`): checks `major_ver == 2 && minor_ver == 0x10` to select Iron v2.10 INI gain/calibration tables (`0x4b4eb0f0` / `0x4b4ede88`) vs. baseline Iron tables (`0x4b4ebb80` / `0x4b4edfa0`).
  - Dual-SKU Firmware Support: `q6_fw.elf` compiles both **Iron** (`QCN5024`/`QCN5054`, `rfaConfig.c`, `hca_HwComponentTrxIron*`) and **TiX** (`rfaConfig_tix.c`, `hca_HwComponentTrxTiX*`, e.g., QCN5024/5054 derivative / Titanium-X) behind the `phyDevLib` virtual dispatch table (`0x4b371490..0x4b371630`).

---

## 2. `ZINC_RFA_CMN` (`0x0cb8_0000`), `PMM`, `CC`, `TLMM` & RF Serial Bus

### 2.1 `ZINC_RFA_CMN` PLL_A / PLL_B / DAC Bring-Up & Clock Switch

Extracted directly from the RF clock initialization routine (`0x4b32ab50..0x4b32ac60`) and `rfClkSwitch.c` (`0x4b3a2490..0x4b3a28dc`):

| Physical Address | HWIO Block / Offset | Verified PC | Exact Bitfields & Hardware Role |
|---|---|---|---|
| `0x0cb8_0000` | `ZINC_RFA_CMN_PLL_A` | `HWIOBaseMap` | 56-byte `PLL_A` analog config (`PHYA0/PHYA1` primary RF clock PLL) |
| `0x0cb8_0100` | `ZINC_RFA_CMN_BIASCLKS_A` | `HWIOBaseMap` | 56-byte `PLL_A` bias/clock distribution |
| `0x0cb8_2018` | `ZINC_RFA_CMN_PLL_B + 0x18` | `0x4b3a25cc` | `PLL_B` (`PHYB` 2.4G / SBS) reset/override control: preserves `[3:0]`, writes `0x20` (`insert(2, 28, 4)`) then `0x30` (`or(0x30, reg & 0xf)`) during `PLL_B` reset toggle |
| `0x0cb8_2114` | `ZINC_RFA_CMN_BIASCLKS_B + 0x14` | `0x4b3a26e8`, `0x4b32abcc` | `PLL_B` bias & band divider control:<br>• `bit[25]`: set (`1`) when enabling `PLL_B` (`extractu(r,25,0) \| (1<<25)`)<br>• `bits[19:17]` (`mask 0x000a_0000` vs `0`): `0x0` for 2.4G (`is_2g=1`), `0x000a_0000` for 5G (`is_2g=0`), clearing mask `0x03f1_ffff`<br>• `bit[13]` (`0x2000`): **PLL_B bias clock enable** (set before lock poll; cleared `& 0x03ff_dfff` when disabling) |
| `0x0cb8_4008` | `ZINC_RFA_CMN_PHYB_ROOTCLKGEN + 0x08` | `0x4b3a24ec`, `0x4b32abbc` | `PHYB` root clock mux & gate:<br>• `bit[21]` (`0x0020_0000`): **PLL_B bypass / root-clk select** (set = use `PLL_A` / bypass `PLL_B`; clear = switch to `PLL_B`)<br>• `bit[18]` (`0x0004_0000`): **root clock output enable** (cleared with `& 0x0ffa_7f80` before switch, set `\|= (1<<18)` after lock!) |
| `0x0cb7_0170` | `PMM + 0x170` | `0x4b3a2590`, `0x4b3a27f4` | WCSS PMM clock-switch handshake: pre-switch `(reg & 0x0003_1d1f) \| (1<<9)` + `udelay(2)`; post-switch `(reg & 0x0003_1e1f) \| (1<<8)` + `udelay(2)` |
| **`0x0cb7_01c4`** | **`PMM + 0x1c4` (`PLL_A_CTL_STAT`)** | **`0x4b32abd4`** | **`PLL_A` Enable & Lock Status**:<br>• `bit[0]` (RW): **`PLL_A_ENABLE`** (write `1` to start)<br>• **`bit[31]` (RO)**: **`PLL_A_LOCK`** (poll until `reg & 0x8000_0000 != 0`!) |
| **`0x0cb7_01c8`** | **`PMM + 0x1c8` (`PLL_B_CTL_STAT`)** | **`0x4b3a25b4`, `0x4b3a272c`** | **`PLL_B` Enable & Lock Status**:<br>• `bit[0]` (RW): **`PLL_B_ENABLE`** (clear with `& 0x8000_0000` to disable; write `(reg & 0x8000_0000) \| 1` to start)<br>• **`bit[31]` (RO)**: **`PLL_B_LOCK`** (verified pre-enable == 0 else `"Unexpected PLL Lock"`; polled up to `200,000` (`0x30d40`) loops until bit 31 == 1 else `"PLL Failed to Lock!"`) |
| `0x0cb8_8194` (`+0x800*ch`)<br>`0x0cb8_a194` (`+0x800*ch`)<br>`0x0cb8_c194` (`+0x800*ch`) | `WL_DAC_{PHYA0,PHYA1,PHYB}_CH[0..3]` `+0x14 / +0x18 / +0x20` | `0x4b32ab74..0x4b32abb4` (table `0x4b45d170`) | 12x DAC analog bias bring-up (`PHYA0=0x0cb8_8180`, `PHYA1=0x0cb8_a180`, `PHYB=0x0cb8_c180`, `+0x800`/chain):<br>• `WL_DAC + 0x14` = `0x0000_000c`<br>• `WL_DAC + 0x18` = `0x0000_0001`<br>• `WL_DAC + 0x20` = `0x0000_0070` |
| `0x0cc3_00e8`, `0x00f4`, `0x012c`, `0x0138` | `CC` (WCSS Clock Controller) | `0x4b32ac24..0x4b32ac5c` | WCSS PHY/MAC clock root & branch enables ungated immediately after `PLL_A` lock (`0x0cb7_01c4` bit 31) |
| `0x0100_0000 + gpio*0x1000`<br>`0x0100_0004 + gpio*0x1000` | `TLMM_GPIO_CFG[n]`<br>`TLMM_GPIO_IN_OUT[n]` | `0x4b3a2630..0x4b3a26b4` | External RF switch / XTAL / clock-mux GPIO steering during `rfClkSwitch`: writes `0x2c1` (output enable, drive strength) to `GPIO_CFG`, `0` or `2` (`OUT_HIGH`) to `GPIO_IN_OUT`, followed by `udelay(2000)` (`0x7d0` us) |

**Exact `rfClkSwitch` (`0x4b3a2490`) Hardware Sequence for `PHYB` (`PLL_B`)**:
1. Halt PHY M3 if needed: clear `phyBase + 0x3f3f0 = 0`, clear bits 0 & 1 of `phyBase + 0x80010` (`PCSS + 0x10`).
2. Assert PMM pre-switch: `0x0cb7_0170 = (val & 0x31d1f) | (1<<9)`, `udelay(2)`, gate `0x0cb8_4008 &= 0x0ffa_7f80`.
3. If `PLL_B` is currently enabled (`0x0cb7_01c8 & 1`), pulse `0x0cb8_2018` (`0x20` -> `0x30`) while toggling `0x0cb7_01c8` bit 0 (`0 -> 1 -> 0`) to cleanly power down `PLL_B`.
4. Drive external RF clock-mux GPIOs via `TLMM` (`0x0100_0000 + gpio*0x1000`), then `udelay(2000)`.
5. Configure `BIASCLKS_B` (`0x0cb8_2114`): set bit 25, set band divider (`0` for 2.4G / `0xa0000` for 5G), set bit 13 (`0x2000`).
6. Clear `PHYB_ROOTCLKGEN` (`0x0cb8_4008 &= 0x0fde_7f80` — selects `PLL_B`).
7. Verify `0x0cb7_01c8 bit[31] == 0`, set `bit[0] = 1`, and poll `bit[31]` up to `200,000` times until **`PLL_B_LOCK == 1`**.
8. Ungate root clock: `0x0cb8_4008 = (val & 0x0ffa_7f80) | (1<<18)`, release PMM (`0x0cb7_0170 = (val & 0x31e1f) | (1<<8)`), `udelay(2)`.
9. Release PHY M3 (`phyBase + 0x80010` bit 0 then bit 1) and spin on `phyBase + 0x3f3f0 != 0` (`"M3 Boot Complete"`).

---

### 2.2 RF Boot Sequence (`rfBootSeq.c` at `0x4b3a2914`) & Serial Bus (`IRON2G` `WL_RFA` Master)

Before any RF serial or synthesizer access, `rfBootSeq.c` (`0x4b3a2914`) enables the `PHYRF`->`IRON2G` RF interface clocks and link framing:

| Offset from `phyBase` | Sub-Block | Value Written | Role (`rfBootSeq.c` `0x4b3a2950..0x4b3a2a18`) |
|---:|---|---:|---|
| `+0x1b3230` | `PHYRF` | `0x0000_07ff` | Enable PHYRF-to-RFA digital interface clocks / control bus |
| `+0x1b3250` | `PHYRF` | `0x0000_0001` | Release PHYRF-to-RFA bridge reset / commit |
| `+0x1d410c` | `IRON2G` | `0x87a0_a074` | RF digital link timing / serial PHY config word 0 |
| `+0x1d4110` | `IRON2G` | `0x75d7_4000` | RF digital link timing / serial PHY config word 1 |
| `+0x1d4118` | `IRON2G` | `0x1108_c000` | RF digital link timing word 2 (cold boot `mode==0`) |
| `+0x1d4834` | `IRON2G` | `0xaaaa_aaaa` | RF serial lane/pad mux pattern (`flag==0`) |
| `+0x1d4838` | `IRON2G` | `0x00e0_0000` | RF lane enable (`mode==0`) |
| `+0x1d4890` | `IRON2G` | `0x03c0_0004` | RF bridge framing control (`mode==0`) |
| `+0x1d481c` | `IRON2G` | `0x0c70_0000` (`flag==0`) / `0x0c30_0000` (`flag==1`) | RF bridge active link mode |

#### `IRON2G` RF Transceiver Serial Bus Master (`0x4b3a2e5c..0x4b3a3144`)

Q6 communicates directly with the external QCN5024/QCN5054 RFIC's internal 8-bit registers over the dedicated `WL_RFA` serial master inside `IRON2G`:

| Offset from `phyBase` | Register Role | Exact Command / Bit Layout (`q6_fw.elf`) |
|---:|---|---|
| `+0x1c4080`, `+0x1c4084` | Serial Bus Clock / Timing | Written `0x50` during serial bus init (`0x4b3a2e6c..74`) |
| `+0x1d4098`, `+0x1d40a0` | `WL_RFA` Master Mode/Timing | `0x688` during init (`0x4b3a2e80..88`), then `0xc30` / `0x0` after RFIC wakeup (`0x4b3a2f7c..88`) |
| `+0x1d430c` | `WL_RFA` Serial Bus Ctrl | `(reg & 0x33f4_3ff3) \| (1 << 16)` — enables SW-driven serial transactions (`0x4b3a2e90..a8`) |
| **`+0x1d4340`** | **`WL_RFA_CMD_WR` (Write)** | **`bit[31] = 1` (trigger)**, **`bits[27:24] = slave/chain` (`0..3`, `0xe` = common/broadcast)**, **`bits[15:8] = rf_reg_addr[7:0]`**, **`bits[7:0] = rf_wr_data[7:0]`**.<br>Must wait **`5 us`** (`call 0x4b3a2e54 -> udelay(5)`) after every write! |
| **`+0x1d4380`** | **`WL_RFA_CMD_RD` (Read Req)** | **`bit[31] = 1`**, **`bits[27:24] = slave/chain`**, **`bits[17:16] = 3` (`0x0003_0000`)**, **`bits[7:0] = rf_reg_addr[7:0]`** (e.g., `0x8003_0084 \| (ch<<24)` at `0x4b3a3034`). Wait **`5 us`**, then read `+0x1d4388`. |
| **`+0x1d4388`** | **`WL_RFA_RD_DATA` (Read Data)** | Returns readback data from the addressed external RFIC register (`0x4b3a3054`, `0x4b3a3078`, `0x4b3a3084`). |

Example RFIC wakeup sequence executed by `0x4b3a2eb4` (writes to `phyBase + 0x1d4340` with slave `0xe`):
`0x8e00_025a` -> wait 5 us -> `udelay(200)` (`0xc8`) -> `0x8e00_025a` -> `0x8e00_0185` -> `0x8e00_0308` -> `0x8e00_0301` -> `0x8e00_0301` (5 us between each), then `+0x1d4098 = 0xc30`, `+0x1d40a0 = 0x0`.

---

## 3. Exact PLL Frequency Synthesis Math & Channel Tuning (`set_synth_channel`)

Extracted 100% verbatim from `rfaConfig.c` (`0x4b3a4a44` `Recipe Start` -> `0x4b3b91bc` `set_synth_channel` + `0x4b3a37b0` RF sub-band tank tuning + `0x4b3a3f20` `set_synth_channel_adfs`).

### 3.1 Synthesizer Hardware Registers (Inside `IRON2G`, Relative to `phyBase`)

| Offset from `phyBase` | Register Name (Functional) | Bitfields & Programming Values |
|---:|---|---|
| `+0x1e0004 + ch*0x8000` | `IRON2G_CH[0..3]_SYNTH_EN` | Write `0` to all 4 chains (`+0x1e0004, +0x1e8004, +0x1f0004, +0x1f8004`) before retuning; write `1` after synth recipe completes (`0x4b3a4b44..98`). |
| **`+0x1d4188`** | **`IRON2G_SYNTH_CHAN_CFG`** | **Hardware Channel-Grid / Chain Mask Register**:<br>• `bits[7:0]`: `chan_idx_2` (secondary segment / 2nd synth channel index for 80+80 MHz or aDFS)<br>• `bits[15:8]`: `chan_idx_1` (primary channel index)<br>• `bits[23:20]`: `0xf` (primary synth chain mask when `bw == 160/80+80` & non-SBS)<br>• `bits[27:24]`: `0xf` (2nd synth chain mask when `aDFS` or `80+80`)<br>• `bits[31:28]`: `0xf` (primary active trigger mask) |
| **`+0x1d418c`** | **`IRON2G_SYNTH_MODE_CTRL`** | • `0x0000_0000`: 2.4 GHz (QCN5024)<br>• `0x2000_0000` / `0x2400_0000`: 5 GHz 20/40/80 MHz single-synth (and manual SDM override)<br>• `0xa000_0000` / `0xb400_0000`: 5 GHz 160 / 80+80 MHz or 2nd-synth aDFS (`0x4b3b959c..c8`, `0x4b3a3f8c`)<br>• `0x0400_0000` / `0x1400_0000`: intermediate state during dual-synth switch (`0x4b3b9604`, `0x4b3b97e4`) |
| `+0x1d4190` | `IRON2G_SYNTH_SEL` | `bit[5]`: `1` = secondary/alt synth select (`*(phyInput + 0x1b) == 1`), `0` = primary synth (`0x4b3b97b4..d4`) |
| **`+0x1d6000`** | **`IRON2G_SYNTH0_SDM_N_FRAC`** | **Direct Fractional-N Divider Word (`N_INT` + `N_FRAC`)**:<br>• **`bits[31:23]` (9 bits)**: **`N_INT`** (unsigned integer divider)<br>• **`bits[22:0]` (23 bits)**: **`N_FRAC`** (unsigned 23-bit fractional accumulator numerator) |
| **`+0x1d6008`** | **`IRON2G_SYNTH0_SDM_CFG`** | • **`0x0042_aaaa`**: **Hardware 5 MHz Channel-Grid LUT Mode** (standard 2.4 GHz & 5 GHz 5 MHz channels)<br>• **`0x0242_aaaa`** (`bit[25] = 1`): **Manual `N_INT`/`N_FRAC` SDM Override Mode** (used for non-grid/fractional frequencies `flags & 2`, or `freq > 5924 MHz`) |
| `+0x1d6808` | `IRON2G_SYNTH1_SDM_CFG` | Secondary synthesizer SDM config (`0x0042_aaaa` for 80+80 / aDFS) |
| `+0x1d60c0..+0x1d60c8`<br>`+0x1d68c0..+0x1d68c8`<br>`+0x1d6a00` | `IRON2G_SYNTH{0,1}_CAL_TRIG` | Synth 0 & 1 VCO/AFC calibration trigger sequence:<br>• Pre-tune: `+0x1d60c0 = 0x10000`, `+c4 = 0`, `+c8 = 0`; `+0x1d68c0 = 0x10000`, `+c4 = 0`, `+c8 = 0`<br>• Post-tune: `+0x1d60c0 = 0x10000`, `+0x1d68c0 = 0x10000`, `+0x1d6a00 = 0x1000_0000`, then `+0x1d68c0 = 0x0281_0000` (when primary synth `*(r16+0x1b)==0`, `0x4b3b9760..84`) |
| `+0x1e0010 + ch*0x8000`<br>`+0x1e0084 + ch*0x8000`<br>`+0x1e0088 + ch*0x8000` | `IRON2G_CH[0..3]_MODE` / `CTRL` | Per-chain mode / BW / TX-RX path control (`0x4b3a3ff4..0x4b3a4a3c`, `0x4b3a36b4`) |

### 3.2 Exact PLL Frequency Synthesis Formulas (`0x4b3b91bc..0x4b3b9580`)

QCN5024/QCN5054 supports **two exact frequency programming paths** selected automatically in `0x4b3b91bc`:

#### Mode A: Hardware 5 MHz Channel-Grid Mode (`+0x1d6008 = 0x0042_aaaa`)
Used for all standard IEEE 802.11 2.4 GHz (`2412..2484 MHz`) and 5 GHz (`5000..5924 MHz`) channels (when `!(rf_flags & 0x2)`). Hardware internally expands the 8-bit `chan_idx` written to **`phyBase + 0x1d4188`**:

1. **2.4 GHz Band (`freq_mhz <= 2483` / `0x9b3`)** (`0x4b3b91f0..0x4b3b9200`, `0x4b3b92b0`):
   $$\text{chan\_idx} = \left\lfloor \frac{f_{\text{MHz}} - 2407}{5} \right\rfloor \quad (\text{Ch 1 } 2412 \to 1,\ \text{Ch 6 } 2437 \to 6,\ \text{Ch 11 } 2462 \to 11,\ \text{Ch 13 } 2472 \to 13)$$
   - **Special Case Ch 14 (`2484 MHz` = `0x9b4`)** (`0x4b3b9208..0x4b3b921c`): $\text{chan\_idx} = 14$ (`0x0e`).
2. **4.9 GHz Japan Band (`2485 <= freq_mhz <= 4999`)** (`0x4b3b9244..0x4b3b925c`):
   $$\text{chan\_idx} = 256 - \left\lfloor \frac{5000 - f_{\text{MHz}}}{5} \right\rfloor \quad (\text{e.g. } 4920\text{ MHz} \to 240 = \text{0xf0})$$
3. **5 GHz Standard Band (`5000 <= freq_mhz <= 5924`)** (`0x4b3b9260..0x4b3b92b8`):
   $$\text{chan\_idx} = \left\lfloor \frac{f_{\text{MHz}} - 5000}{5} \right\rfloor \quad (\text{Ch 36 } 5180 \to 36,\ \text{Ch 100 } 5500 \to 100,\ \text{Ch 149 } 5745 \to 149,\ \text{Ch 165 } 5825 \to 165)$$

#### Mode B: Direct Fractional-N Sigma-Delta Modulator (`+0x1d6008 = 0x0242_aaaa`, `+0x1d6000`)
Verified directly from the Hexagon reciprocal-multiply instructions at `0x4b3b9284..0x4b3b92f0` (`r7 = -288 = -0x120`, `r2 = 0x38e38e39`, where `(x * 0x38e38e39) >> 37 == floor(x / 144)`):

- **Reference Clock & LO/VCO Architecture**:
  - IPQ8074 XTAL = **48 MHz** (doubled internally to **96 MHz** / PFD **192 MHz**).
  - The 5 GHz RFIC VCO runs at $f_{\text{VCO}} = \frac{4}{3} f_{\text{LO}}$ (`6.91..7.77 GHz`, avoiding harmonic PA pulling of the VCO), yielding an exact effective PLL integer step frequency of:
    $$f_{\text{STEP}} = \frac{3}{4} \times 192\text{ MHz} = 3 \times 48\text{ MHz} = \mathbf{144\text{ MHz}}$$
- **Exact `N_INT` (9-bit) and `N_FRAC` (23-bit) Equations** (exact to $144\text{ MHz} / 2^{23} \approx \mathbf{17.17\text{ Hz}}$):
  $$N_{\text{INT}} = \left\lfloor \frac{f_{\text{MHz}}}{144} \right\rfloor$$
  $$N_{\text{FRAC}} = \left\lfloor \frac{(2 \cdot f_{\text{MHz}} - 288 \cdot N_{\text{INT}}) \cdot 2^{22}}{144} \right\rfloor = \left\lfloor \frac{(f_{\text{MHz}} \bmod 144) \cdot 2^{23}}{144} \right\rfloor$$
  *(When the half-MHz / custom-grid flag `rf_flags & 0x2` is set at `0x4b3b929c`, `0x40_0000` ($2^{22}$) is ORed in prior to dividing by 144, adding exactly $+0.5\text{ MHz}$ to the tuned center frequency: $f_{\text{MHz}} + 0.5$.)*
- **Register Packing into `phyBase + 0x1d6000`**:
  $$\text{REG\_1D6000} = (N_{\text{INT}} \ll 23) \mid (N_{\text{FRAC}} \ \& \ \text{0x7f\_ffff})$$

#### Worked Channel Examples (Verified Against Both Modes)

| Band / Ch | `center_freq` | `chan_idx` (`+0x1d4188`) | `N_INT` (`bits[31:23]`) | `N_FRAC` (`bits[22:0]`) | `+0x1d6000` Word | Reconstructed $f_{\text{LO}}$ |
|---|---:|---:|---:|---:|---:|---:|
| 2.4G Ch 1 | `2412 MHz` | `1` (`0x01`) | `16` (`0x10`) | `0x600000` (`6,291,456`) | `0x0860_0000` | `2412.000000 MHz` |
| 2.4G Ch 6 | `2437 MHz` | `6` (`0x06`) | `16` (`0x10`) | `0x7638e3` (`7,747,811`) | `0x0876_38e3` | `2436.999992 MHz` |
| 2.4G Ch 13 | `2472 MHz` | `13` (`0x0d`) | `17` (`0x11`) | `0x155555` (`1,398,101`) | `0x0895_5555` | `2471.999994 MHz` |
| 5G Ch 36 | `5180 MHz` | `36` (`0x24`) | `35` (`0x23`) | `0x7c71c7` (`8,155,591`) | `0x11fc_71c7` | `5179.999998 MHz` |
| 5G Ch 100 | `5500 MHz` | `100` (`0x64`) | `38` (`0x26`) | `0x18e38e` (`1,631,118`) | `0x1318_e38e` | `5499.999996 MHz` |
| 5G Ch 149 | `5745 MHz` | `149` (`0x95`) | `39` (`0x27`) | `0x72aaaa` (`7,514,794`) | `0x13f2_aaaa` | `5744.999994 MHz` |
| 5G Ch 165 | `5825 MHz` | `165` (`0xa5`) | `40` (`0x28`) | `0x39c71c` (`3,786,524`) | `0x1439_c71c` | `5824.999994 MHz` |

#### Bandwidth (`bw_mode` at `phyInput + 0x02`) & Sub-Band RF Tank Tuning (`0x4b3a37b0`)
- **`bw_mode` Encoding**: `0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz, `3` = 160 MHz, `4` = 80+80 MHz (`set_synth_channel` checks `(uint8_t)(bw - 3) < 2` for 160 / 80+80 MHz dual-segment routing, programming `chan_idx_2` in `bits[7:0]` of `+0x1d4188` and enabling `SYNTH1` at `+0x1d6808`!).
- **13-Subband Per-Chain RF Tank / Cap-Bank Tuning (`0x4b3a37b0`, called at `0x4b3b9734`)**:
  Quantizes `freq1` and `freq2` into 13 frequency breakpoints (`5100, 5320, 5460, 5725, 5825, 5925, 6205, 6335, 6585, 6625, 6805, 6975, 7250 MHz`) and writes 4 packed 6-bit/5-bit tuning words per chain (`ch = 0..3`, stride `+0x8000`):
  - `phyBase + 0x1e1500 + ch*0x8000`
  - `phyBase + 0x1e158c + ch*0x8000`
  - `phyBase + 0x1e1594 + ch*0x8000`
  - `phyBase + 0x1e15a0 + ch*0x8000`
- **Agile DFS 2nd Synth (`set_synth_channel_adfs` at `0x4b3a3f20`)**:
  Computes `chan_idx = (adfs_freq_mhz - 5000) / 5`, packs `aDfsMask` into `bits[27:24]` and `chan_idx` into `bits[7:0]` of `phyBase + 0x1d4188`, sets `phyBase + 0x1d418c = 0xb400_0000 | (old & 0x03ff_ffff)`, and gates/ungates `phyBase + 0x1e0004 + aDfsChain * 0x8000`.

---

## 4. RF & Baseband Calibration Engines

### 4.1 Shared `PHYRF` Calibration Sequencer & `calMask` Bitfield

All baseband-assisted hardware calibrations share a central trigger/status engine in **`PHYRF` (`phyBase + 0x1a1940..0x1a1b74`)**, orchestrated by `phyReset.c` (`0x4b375168`) using the 16-bit bitmask **`calMask = *(u16*)(phyInput + 0x1e)`**:

| `calMask` Bit | Mask | Calibration Engine | Q6 Function (`phyReset.c`) | Execution Order |
|---:|---:|---|---|---:|
| `bit 4` | `0x0010` | **TIADC Cal** (Time-Interleaved ADC, 5G BW >= 80 MHz) | `0x4b3715a8` | 1 |
| `bit 0` | `0x0001` | **RXDCO Cal** (RX DC Offset LUT) | `0x4b374a50` -> `phy_dev_RxDCOCal.c` | 2 |
| `bit 6` | `0x0040` | **RxBBF Cal** (RX Baseband Filter) | `0x4b371570` -> `phy_dev_RxBBFCal.c` | 3 |
| `bit 3` | `0x0008` | **TPC Cal** (GLUT / CLPC / OLPC / Pdet) | `0x4b374ab4` -> `phy_dev_TPCcal.c` | 4 |
| `bit 1` | `0x0002` | **Combined IQ/LO Cal (`TXLO` + `TXIQ` + `RXIQ`)** | `0x4b37154c` -> `phy_dev_fdmtCombCal.c` | 5 |
| `bit 7` | `0x0080` | **TxBBF Cal** (TX Baseband Filter) | `0x4b371578` | 6 |
| `bit 5` | `0x0020` | **PkDet Cal** (Peak Detector DCO) | `0x4b37155c` -> `phy_dev_PkDetCal.c` | 7 |
| `bit 8` | `0x0100` | **PAL Cal** (PA Linearizer, Iron v2+ only) | `0x4b371580` -> `phy_dev_PAL.c` | 8 |
| `bit 11` | `0x0800` | **PDC Cal** (`phyPDCCal`) | `0x4b371554` | 9 |
| `bit 9` | `0x0200` | **NF Cal** (Noise Floor) | `0x4b37149c` -> `phy_dev_NFCal.c` | 10 |

*(Note: **DPD / PAPRD** runs asynchronously via `phy_dev_DPDCal.c` / `hca_HwComponentTrxIron_calSmDpdMemoryLess.cpp` after channel tune & TPC GLUT setup using hardware training packets!)*

---

### 4.2 RX DC Offset Calibration (`RXDCO` — `phy_dev_RxDCOCal.c`, `0x4b39b8a0..0x4b39d408`)

| Offset from `phyBase` | Sub-Block | Bitfields & Verified Behavior |
|---:|---|---|
| **`+0x1a1940`** | `PHYRF` | **Shared HW Cal Trigger/Busy (`PHYRF_CAL_CTRL`)**:<br>• **`bit[6]` (`0x40`) = `DO_CALIBRATE`**: set `1` to start HW RXDCO calibration; hardware clears `bit[6]` to `0` on completion.<br>• Q6 polls `bit[6]` up to **`4000` (`0xfa0`)** iterations (`0x4b39c8ac..0x4b39c948`). On timeout, Q6 clears `bit[6]` and resets the cal core (`"RXDCO: cal_done failure and reset DO_CALIBRATE bit and CF_RESET_CORE !!"`). |
| `+0x1a19a8` | `PHYRF` | RXDCO hardware status / accumulator readback |
| `+0x1b31a0 + ch*0x4000` | `PHYRF` | Per-chain RXDCO digital offset control (`CH0..3`: `+0x1b31a0, +0x1b71a0, +0x1bb1a0, +0x1bf1a0`) |
| **`+0x1e0080 + ch*0x8000`** | `IRON2G` | Current RX gain / LUT index register (`bits[29:22]` = 8-bit `gain_idx`, extracted as `(val >> 22) & 0x3fc` byte offset at `0x4b39d344`) |
| **`+0x1e0088 + ch*0x8000`** | `IRON2G` | **RXDCO LUT Access Mux**: clear `bit[15]` (`0x8000`) to grant SW read/write access to the LUT RAM; restore `(reg & 0xffff_4000) \| 0x8000` when done (`0x4b39d280`, `0x4b39d3e4..f4`) |
| **`+0x1e0094 + ch*0x8000`** | `IRON2G` | Direct / override RXDCO register (`tableIdx == 4`, `0x4b39d2bc`): `bits[17:9]` = 9-bit I offset, `bits[8:0]` = 9-bit Q offset |
| **`+0x1e4000 + ch*0x8000`** | `IRON2G` | **RXDCO Hardware LUT SRAM** (`phyRxDCOSave` `0x4b39d214`, `phyRxDCORestore` `0x4b39cc5c`):<br>• Address = `phyBase + 0x1e4000 + ch*0x8000 + table_idx*0x400 + gain_idx*4`<br>• **4 LUT banks** (`table_idx = 0..3`, `0x400` B = 256 words each per chain)<br>• Each 32-bit word packs **9-bit I (`bits[17:9]`)** and **9-bit Q (`bits[8:0]`)** (stored into CALDB `pDcoLut` as I in `bits[9:0]` and Q in `bits[25:16]`). |

---

### 4.3 TX DC / LO Leakage (`TXLO`) & TX/RX IQ Imbalance (`IQCAL` — `phy_dev_fdmtCombCal.c`, `0x4b38b528..0x4b390370`)

Q6 runs TX LO leakage (`TXDC`/`TXLO`), TX IQ, and RX IQ together in the Frequency-Domain Multi-Tone Combined Calibration engine (`fdmtCombCal`):

| Offset from `phyBase` | Sub-Block | Bitfields & Verified Behavior |
|---:|---|---|
| **`+0x1a1a70`** | `PHYRF` | **`CAL_CHAIN_MASK` & Mode**: `bits[3:0]` = 4-bit active calibration chain mask (loaded before trigger at `0x4b38b67c..88` & `0x4b390140..7c`); `bits[15:6]` = cal sub-mode flags |
| **`+0x1a1940`** | `PHYRF` | **`PHYRF_CAL_CTRL`**: set **`bit[6]` (`DO_CALIBRATE`)** to launch HW tone/capture (`0x4b38b78c`); poll **`bit[6] == 0`** every **`100 us`** (`0x64`) up to **`200` iterations (`20 ms`)** (`0x4b38b7ac..0x4b38b7f0`) |
| `+0x1a1948`, `+0x1a194c`, `+0x1a1950`, `+0x1a1958` | `PHYRF` | Comb-cal tone generator frequency, duration, iteration count, and mode (`+0x1a1958 bit[20]` enable, `0x4b39019c..0x4b3902d8`) |
| `+0x1a1898`, `+0x1a18b0` | `PHYRF` | Comb-cal loopback RX/TX gain & averaging config (`+0x1a18b0 bits[27:25]`, `0x4b3901c0..0x4b390240`) |
| `+0x1a1978`, `+0x1a197c`, `+0x1a1980`, `+0x1a1984`, `+0x1a1988` | `PHYRF` | Comb-cal tone/correlator parameters & 29-bit hardware accumulator registers (`0x4b390248..0x4b39033c`) |
| `+0x1a1a68` | `PHYRF` | Comb-cal path / sub-band select (`bits[11:10]`, `0x4b390348..58`) |
| `+0x1a1b4c`, `+0x1a1b74` | `PHYRF` | Comb-cal scratch/abort (`+0x1a1b4c`) & dual-core 160 MHz mode (`+0x1a1b74 = 0x3000_0000` at `0x4b38b5fc..0x4b38b638`) |
| **`+0x1b32a8 + ch*0x4000`**<br>**`+0x1b32b0 + ch*0x4000`**<br>**`+0x1b32b8 + ch*0x4000`**<br>**`+0x1b32c0 + ch*0x4000`** | `PHYRF` | **Per-Chain TXLO / TXIQ / RXIQ Correction Coefficient Registers** (`CH0`: `+0x1b32a8/b0/b8/c0`, `CH1`: `+0x1b72a8..c0`, `CH2`: `+0x1bb2a8..c0`, `CH3`: `+0x1bf2a8..c0`; programmed in batch at `0x4b38fd50..0x4b38fe70` alongside `+0x1b3230` & `+0x1b3250` commit!) |

---

### 4.4 Digital Pre-Distortion (`DPD` / `PAPRD` — `phy_dev_DPDCal.c`, `phy_dev_paprd_device.c`, `hca_HwComponentTrxIron_paprd.cpp`)

All register names below are **exact Qualcomm internal HWIO macro names** extracted directly from `PAPRD_DUMP_REG` (`0x4b3e9ae0..0x4b3ea5d4`) paired with their exact MMIO offsets:

| Offset from `phyBase` | Exact Qualcomm Register Name | Bitfields & Verified Role |
|---:|---|---|
| **`+0x1b0000 + ch*0x4000`** | **`WFAX_PHYRF_PAPRD_CTRL_L_B0`** | **Per-Chain DPD Enable / Bypass**: **`bit[0]` = `DPD_ENABLE`** (`1` = enable DPD pre-distortion; clear `& 0x3fff_fffe` in `HWDISABLE CHAIN` `0x4b3983e4..0x4b398410` to bypass DPD!) |
| `+0x1b0004 + ch*0x4000` | `WFAX_PHYRF_PAPRD_CTRL_U_B0` | Upper DPD control word (secondary 80 / memoryless config) |
| `+0x1b0008 / +0x1b000c + ch*0x4000` | `WFAX_PHYRF_PAPRD_CTRL_OVRD_{L,U}_B0` | DPD override control (FTM / forced table select) |
| `+0x1b0010 / +0x1b0014 + ch*0x4000` | `WFAX_PHYRF_PAPRD_TABLE_TYPE_{L,U}_B0` | LUT table type selector (memoryless vs memory DPD) |
| `+0x1b0018..+0x1b0038 + ch*0x4000` | `WFAX_PHYRF_PAPRD_VALID_GAIN_{0,1,2,SEC80_0,SEC80_1}_{L,U}` | Valid GLUT gain-index ranges for each DPD LUT slot (9 words per chain) |
| `+0x1b0040..+0x1b00ac + ch*0x4000` | `WFAX_PHYRF_PAPRD_SM_SIG_GAIN_TBL_*` | Small-signal gain & scale tables for primary & `SEC80` (`0..2`, `L/U`, memoryless & memory) |
| `+0x1b00b0..+0x1b0100 + ch*0x4000` | `WFAX_PHYRF_MEMDPD_SEG_COEFSHIFT*` | Memory-DPD segment coefficient shifts |
| **`+0x1b0190 + ch*0x4000`** | **`WFAX_PHYRF_PAPRD_MEM_TAB_{L,U}_B0_n`** | **DPD AM-AM / AM-PM LUT SRAM**:<br>• Address = `phyBase + 0x1b0190 + ch*0x4000 + table_type*0x600 + table_offset*0x100 + idx*8`<br>• Word `+0` = `L` (`0x3fff_3fff` mask), Word `+4` = `U` (`0x3fff_3fff` mask) — **two 14-bit complex entries per 32-bit word**<br>• Sub-table size = **`0x100` B (32 × 8-byte entries)**; `table_type` stride = **`0x600` B (1,536 B)** (`0x4b3e9e4c..0x4b3e9eec`). |
| `+0x1a00e0 / +0x1a00e4` | `WFAX_PHYRF_MEMDPD_CTRL_{L,U}` | Global memory-DPD control |
| **`+0x1a00e8`** | **`WFAX_PHYRF_PAPRD_RATE_MASK_L`** | `bits[30:0]`: PHY TX rate bitmask enabling DPD (e.g., high-MCS 64/256/1024-QAM only) |
| **`+0x1a04e0`** | **`WFAX_TXTD_PAPRD_TRAINER_CTRL_L`** | **`bit[0]`**: **DPD Hardware Trainer Enable / Trigger** (`0x4b3e9e08..28`) |
| **`+0x1a1a78`** | **`PHYRF_PAPRD_TRAIN_STATUS`** | **DPD Training Hardware Status** (`0x4b399f40..0x4b39a034`):<br>• `bit[18]`: `DPD_AGC2_SIZE`<br>• `bits[17:10]`: `DPD_AGC2_PWR` (signed dB = `field - 256`)<br>• `bits[9:3]`: `DPD_RX_GAIN_IDX` (7-bit loopback RX gain)<br>• **`bit[2]`**: **`DPD_TRAINING_ACTIVE`**<br>• **`bit[1]`**: **`DPD_TRAINING_INCOMPLETE`** |
| `+0x1a1a7c` | `PHYRF_PAPRD_SQ_STATUS` | `bits[24:20]`: 5-bit `SQ_INDEX_HW` (hardware signal quality index, `0x4b39a050`) |
| `+0x1a19f0` | `PHYRF_PAPRD_DC_EST` | `bits[9:0]`: signed 10-bit `DC_EST_I`; `bits[25:16]`: signed 10-bit `DC_EST_Q` (`0x4b39a094..f4`) |
| `+0x1a1a84 / +88 / +8c` | `PHYRF_PAPRD_DISPERSION_{0,1,2}` | `bits[22:0]`: Stage-2 minimum dispersion metrics (`idx`, `idx-1`, `idx+1`, `0x4b39a118..34`) |
| `+0x1a1b4c` | `PHYRF_PAPRD_ABORT_CTRL` | Clear `bit[14]` (`& 0x7fff_bfff`) after training packet completion (`0x4b38a2cc..ec`) |

---

### 4.5 AGC / RXGAIN / EDCCA / Noise Floor (`hca_HwComponentBbQca8074_v2_ani.cpp`, `phy_dev_NFCal.c`)

Baseband AGC, CCA, Adaptive Noise Immunity (ANI), and Noise Floor calibration live in **`RXTD` (`phyBase + 0x128000..0x12ffff`)**, driven by **BDF Section 7 (NF/CCA)** and **BDF Section 20 (RX Gain / LNA / RSSI offsets)**:

| Offset from `phyBase` | Sub-Block | Bitfields & Verified Role |
|---:|---|---|
| **`+0x1280d0`** | `RXTD` | **`RSSI_THR_L` (OFDM/CCK AGC Packet Detect Thresholds)**: 4 packed signed 8-bit thresholds (`bits[7:0], [15:8], [23:16], [31:24]`), dynamically clamped and written by `SetAniOfdmImmunLevel` (`0x4b3cd24c..0x4b3cd2f0`) |
| `+0x1280e8`, `+0x1280ec`, `+0x1280f0` | `RXTD` | **EDCCA / Energy-Detect CCA & Spur/Weak-Sig Thresholds** (`hca_HwComponentBbQca8074_v2_ani.cpp:0x4b3cdcf4`, `phyRegRfaSupportIni` row0 `0x04a03a*4 = 0x1280e8`, `phy_dev_PkDetCal.c` `+0x1280f0`) |
| `+0x128120`, `+0x128128`, `+0x128130`, `+0x128310` | `RXTD` | ANI `MAX_ED_CCA` & secondary-channel CCA thresholds (`0x4b3cdcf4..0x4b3ce06c`) |
| `+0x128040`, `+0x128048` | `RXTD` | Noise Floor (`NFCal`) measurement control (`0x4b392058`) |
| **`+0x1282d8`**, **`+0x1282e0`**, `+0x1282e8` | `RXTD` | **Noise Floor (`NFCal`) Load / Readback Registers** (`bits[27:0]`, `0x4b3ac85c..0x4b3ac8c4`): copies measured NF from `+0x1282e0` into `+0x1282d8` (and secondary PHY in 160 MHz SBS) |
| `+0x1a007c` | `PHYRF` | Active RX chain mask read by `phy_dev_NFCal.c` (`bits[19:16]` for 4x4, `bits[23:16]` for 8x8, `0x4b3ac7b4`, `0x4b3ac820`) |
| `IRON2G` LUTs (`+0x1e5000`, `+0x1e5800`, `+0x1e5c00`) | `IRON2G` | Per-RFIC RX LNA / TIA / VGA gain tables loaded via `phyIniAg.c` (`rfaIni_1`/`rfaIni_4` dword offsets `0x9400`, `0x9600`, `0x9700`), offset-calibrated from **BDF Section 20** (`0x19788`, 7,172 B) and **BDF Section 24** (`0x1b5a8`, 652 B temp comp) |

---

### 4.6 Transmit Power Control (`TPC` / `GLUT` / `CLPC` / `OLPC` — `phy_dev_TPCcal.c`, `hca_HwComponentTrxIron_tpc.cpp`)

TPC combines **BDF Section 8 (39.6 KiB TX cal piers)**, **BDF Section 9 (GLUT/DAC backoff)**, **BDF Section 12 (5.1 KiB per-rate target power in `0.25 dBm` units)**, **BDF Section 13 (37.8 KiB CTL regulatory caps)**, and **BDF Section 25 (5G one-point cal piers)** into the `PHYRF` TPC engine:

| Offset from `phyBase` | Exact Name / Role | Bitfields & Verified PC |
|---:|---|---|
| **`+0x1a0118`** | **`TPC_ALT_TBL_IDX`** | `bit[1]` = active GLUT ping-pong bank (`0` or `1`, `0x4b3dcf18..28`) for glitch-free runtime TPC updates |
| **`+0x1a0148`** | **`REG_TPC_GEN_CTRL_L`** | **`bit[0]` = `OLPC_MODE`** (`1` = Open-Loop, `0` = Closed-Loop); **`bits[30:23]` = `TARGET_PWR_...`** (8-bit, `0x4b3dcf9c`, `0x4b3dcff0..f8`) |
| `+0x1a014c` | `REG_TPC_GEN_CTRL_U` | `bits[27:0]` upper TPC general control (`0x4b3dcfa4`) |
| **`+0x1a0150`** | **`TPC_CLPC_CTRL`** | **`bit[0]` = `CLPC_EN`**, **`bit[1]` = `CLPC_MODE`** (Pdet closed-loop feedback), `bits[23:0]` config (`0x4b3dced8..0x4b3dcf08`) |
| `+0x1a0154`, `+0x1a0160` | `TPC_CLPC_CTRL_2` / `TPC_PWR_CTRL_STAT` | `bits[27:0]` CLPC convergence & power status (`0x4b3dcfb8..c4`) |
| **`+0x1a01a8..+0x1a01e8`** (step `+0x08`) | **`TPC_GLUT_PWR_RANGE[0..8]`** | **9 GLUT Power-Range Index Mapping Registers** programmed by `ProgramGLUTIndicesByRange` (`0x4b39f2a0..0x4b39f4e0`), packing 4-bit GLUT indices (`mask 0x0f0f_0f00` / `0xf`) per power range |
| `+0x1a0250`, `+0x1a025c`, `+0x1a0558`, `+0x1a055c`, `+0x1a0b58`, `+0x1a0b5c` | `TPC_PDET_CTRL` / `DAC_BO_LIMITS` | Peak-detector TIA high/low gain cal (`EnableHwPdetCal` `0x4b39ee80`), CCK/QAM/MU-OFDMA DAC backoff bounds (`0x4b39df10`) |
| **`+0x1b2530 + ch*0x4000`** | **`REG_OLPC_INIT_SETTING_CH[0..3]`** | `bits[7:0]`: initial OLPC gain index per chain (`CH0..3`: `+0x1b2530, +0x1b6530, +0x1ba530, +0x1be530`, `0x4b3dcf40..74`) |
| `+0x1b2540 + ch*0x4000` | `TPC_CH[0..3]_GAIN_TBL` | Per-chain CLPC/OLPC gain & DAC scaling entry (`phy_dev_TPCcal.c`) |
| **`+0x1b2578 + ch*0x4000`** | **`TPC_CH[0..3]_LATEST_WSI_STAT`** | Hardware TX power telemetry (`0x4b3dce2c..74`): `bits[13:12]` = `latest_wsi_vht160_mode`, `bits[11:6]` = `latest_tx_gain_idx`, `bit[5]` / `bit[4]` = flags, `bits[3:0]` = status |
| `+0x1b3320 + ch*0x4000` | `TPC_CH[0..3]_PDET_ERR` | Per-chain CLPC error accumulator (`1/32 dB` resolution, `0x4b397e0c`) |

---

## 5. Calibration Memory Architecture (`BDF`, `caldata`, `CALDB`)

Verified directly from `platform_bdf_and_cal.c` (`0x4b184348..0x4b184f20`) and `phyrf_caldb.c` (`0x4b2d60d4..0x4b2d95b0`):

| DDR Physical Base | Size | QMI Source / Role | Binary Format & Integrity Check |
|---|---:|---|---|
| **`0x4b0c_0000`** | `128 KiB` (`0x20000`) | **BDF (`board-2.bin`)** (`platform_idx == 0` at `0x4b184394`) | 30 contiguous TLV sections (`ID 1..30`); **`XOR16(all 65536 u16) == 0xFFFF`** (compensating word at `+0x000a`). Key RF/cal sections: **Sec 2** (chain masks), **Sec 7** (NF/CCA), **Sec 8** (TX cal piers), **Sec 9** (GLUT/DAC BO), **Sec 12** (target power `0.25 dBm`), **Sec 13** (CTL reg limits), **Sec 14** (DPD config), **Sec 20** (RX gain/LNA), **Sec 25** (5G 1-pt piers), **Sec 28** (factory pre-cal DPD/RxGain). |
| **`0x4b0e_0000`** | up to `128 KiB` | **ART Factory `caldata`** (`platform_idx != 0` at `0x4b18439c`) | Per-unit factory RF calibration data downloaded via QMI (`cal_download_req`) and merged over BDF Sec 8/20/25/28 (`MergeBDF()`). |
| **`0x4ba0_0000`** | `4 MiB` (`0x400000`) | **Cold-Boot `CALDB`** (QMI `MSA` / `seg_type == 4` at `0x4b184360..80`) | Persistent DDR calibration database populated during `WLAN_MODE=7` cold-boot cal and preserved across mission-mode restarts. |

### Exact `CALDB` Integrity & Layout (`phyrf_caldb.c`)
- **Per-PHY Descriptor Table**: Pointer stored at `GP[0x4b7fc900]`, array of **`0xd8`-byte (216 B) per-PHY CALDB descriptors** (`0x4b2d8ca8..0x4b2d8ccc`).
- **Checksum Algorithm (`0x4b2d60d4` verify & `0x4b2d8ca0` update)**: Identical to BDF — **16-bit XOR of all `u16` halfwords must equal `0xFFFF`**:
  - On update (`0x4b2d8cb0..cc`): zeros `u32` at `desc + 0x08`, XORs all `u16` words of the CALDB slice, and writes `(~xor_sum) & 0xFFFF` (`sub(#-1, xor_sum)`) to **`desc + 0x08`**.
  - On verify (`0x4b2d60d8..f4`): XORs all `u16` words; if result `!= 0xFFFF`, logs `"ERROR: CalDB checksum failure"` and invalidates the cache (forcing live recalibration).
- **Stored Records per `(phyId, subband, bw, chainIdx)`** (`phyrf_caldb.c` logs `0x4b853a98..0x4b8540e0`):
  - **`RXDCO` records**: 9-bit I/Q LUT banks (`pDcoLut`) indexed by `(rfsub, mappedSubband, chainIdx)` + validity flags (`CheckRXDCOForFCS`).
  - **`COMBIQ` records**: TXLO/TXIQ/RXIQ calibration coefficients (`CheckCombCalForFCS`).
  - **`DPD` records**: Memoryless/memory DPD LUT tables per `(chainIdx, table_idx, subModeIdxFor80p80)` (`CheckDpdMemForFCS`), plus temperature sensor reference (`CALDB TEMPSEN`) for `phyrf_caldb_aging.c` thermal recalibration triggers!

---

## 6. Cold-Boot Calibration (`WLAN_MODE=7`) vs. Mission Mode Channel Switch

### 6.1 Cold-Boot Calibration (`WLAN_MODE=7` — `platform_bdf_and_cal.c` -> `phyrf_cbc.c` at `0x4b2d95b8`)

During Linux `ath11k` probe (`qmi_wlanfw_mode_send(WLAN_MODE=7)`):
1. **Platform Bring-Up FSM (`0x4b1843a8..0x4b1844c4`)**:
   - QMI downloads **BDF** (`0x4b0c_0000`) and **ART `caldata`** (`0x4b0e_0000`), validates `XOR16 == 0xFFFF`, merges factory caldata, and maps the 4 MiB **`CALDB`** buffer (`0x4ba0_0000`).
2. **One-Time RF Clock & Interface Bring-Up**:
   - `0x4b32ab50..0x4b32ac60`: Powers up 12x `ZINC_RFA_CMN` `WL_DAC` bias slices, locks **`PLL_A` (`0x0cb7_01c4` bit 31)**, ungates `CC` clocks (`0x0cc3_00e8..0x0138`).
   - `rfClkSwitch.c` (`0x4b3a2490`): Locks **`PLL_B` (`0x0cb7_01c8` bit 31)** for `PHYB` and waits for M3 boot (`phyBase + 0x3f3f0 != 0`).
   - `rfBootSeq.c` (`0x4b3a2914`): Enables `PHYRF` (`+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`) & `IRON2G` link framing (`+0x1d410c..+0x1d4890`), wakes external QCN5024/QCN5054 over `WL_RFA` serial (`+0x1d4340`), and reads `RFAChipID` (`+0x1c8004`).
3. **Cold-Boot Calibration Sweep (`phyrf_cbc.c:0x4b2d95b8`)**:
   - Iterates over the **exact embedded frequency sweep tables** extracted from `0x4b45b3d8..0x4b45b498` (mapped to `phyId` via `0x4b45b3a8`):
     - **2.4 GHz 20 MHz (`phyId 1`, `tbl0 @ 0x4b45b3d8`)**: `[2472 (x6 warmup), 2422, 2412, 2437, 2452, 2462, 2484]` MHz
     - **2.4 GHz 40 MHz (`phyId 1`, `tbl1 @ 0x4b45b3f8`)**: `[2422, 2437, 2452]` MHz
     - **5 GHz 20 MHz (`phyId 0`, `tbl2 @ 0x4b45b400`)**: `[5160 (x3), 4900, 5180, 5220, 5320, 5500, 5580, 5640, 5700, 5745, 5785, 5825]` MHz
     - **5 GHz 40 MHz (`phyId 0`, `tbl3 @ 0x4b45b420`)**: `[5160 (x2), 5190, 5230, 5270, 5310, 5509 (x2), 5510, 5550, 5590, 5630, 5670, 5710, 5755, 5795]` MHz
     - **5 GHz 80 MHz (`phyId 0`, `tbl4 @ 0x4b45b448`)**: `[5209 (x2), 5210, 5290, 5530, 5610, 5690, 5775]` MHz
     - **5 GHz 160 MHz (`tbl6 @ 0x4b45b460`)**: `[5210, 5290, 5530, 5610, 5775, 5855]` MHz
   - For each sweep channel, executes full **`phyReset`** (`calMask` enabling **TIADC, RXDCO, RxBBF, TPC, CombIQ/TXLO, TxBBF, PkDet, PAL, PDC, NF**; DFS channels skip active TX CombIQ per `0x4b853210` `"skipping current cal on DFS channel%d in cold boot time"`).
   - Saves resulting RXDCO, CombIQ, and DPD LUTs into **`CALDB` (`0x4ba0_0000`)** and updates the 16-bit XOR checksum (`desc + 0x08`).
4. **Completion**: Sends **`QMI_WLFW_CAL_DONE_IND`** (`"sending cal_done indication before changing state"`, `0x4b819238`), after which Linux `ath11k` reboots Q6 into **Mission Mode (`WLAN_MODE=0`)** while keeping the 4 MiB `CALDB` DDR intact!

### 6.2 Mission Mode Channel Switch (`WMI_VDEV_START_REQUEST` -> `phyrf_reset.c` -> `phyReset.c`)

When Linux `ath11k` issues `WMI_VDEV_START_REQUEST` / `WMI_VDEV_RESTART_REQUEST` (`set_channel(phy_id, center_freq_mhz, bw_mhz)`):

```text
1. phyrf_reset.c (0x4b2ebb24 HALPHY_RESET_SETUP)
   ├── Compute pri20Center, pri40Center, synthCenter (0x4b2eae60)
   ├── Query CALDB (0x4ba0_0000) via phyrf_cal_sm.c (0x4b2d4f94):
   │     • Verify CALDB XOR16 == 0xFFFF
   │     • Check RXDCO / CombIQ / DPD cache hit & temperature delta (phyrf_caldb_aging.c)
   │     • Build minimal calMask (*(u16*)(phyInput + 0x1e)):
   │         - Cache HIT (normal fast channel switch): calMask = 0 (or NF-only 0x0200) -> RESTORE from CALDB!
   │         - Cache MISS / temp drift: set only stale calMask bits (RXDCO 0x0001 / CombIQ 0x0002 / TPC 0x0008)
   └── Compute per-rate TPC limits from BDF Sec 12 (target power) & Sec 13 (CTL) -> GLUT table

2. phyReset.c (0x4b375168 phyChannelSwitch)
   ├── <PHY BB CONFIG>:  Load BB INI tables (phyRegIni.c -> phyIniAg.c) for (band, bw_mode)
   ├── <RFA CONFIG>:
   │     • phyGetRFAChipID (phyBase + 0x1c8004)
   │     • phyRfaIni (load Iron/TiX RFA INI tables into phyBase + 0x1c0000 + dw*4)
   │     • phyLoadRfaSupportIni (RXTD/PHYRF support regs)
   │     • rfaConfig Recipe Start (0x4b3a4a44) -> set_synth_channel (0x4b3b91bc):
   │         1. Gate all 4 chain synths: phyBase + 0x1e0004/1e8004/1f0004/1f8004 = 0
   │         2. Program +0x1d60c0/+0x1d68c0 = 0x10000 (reset synth cal)
   │         3. Program +0x1d6008 = 0x0042_aaaa (grid) or 0x0242_aaaa + +0x1d6000 = (N_INT<<23)|N_FRAC
   │         4. Program +0x1d418c (band/BW ctrl) and +0x1d4188 (chan_idx_1/2 + chain mask)
   │         5. Program 13-subband per-chain tank regs (+0x1e1500/158c/1594/15a0 + ch*0x8000)
   │         6. Trigger synth VCO cal (+0x1d6a00 = 0x1000_0000, +0x1d68c0 = 0x0281_0000)
   │         7. Ungate chain synths: phyBase + 0x1e0004/1e8004/1f0004/1f8004 = 1
   ├── <PCSS & M3 CONFIG>: Notify PHY M3 (PDMEM IPC) of new (bw_mode, chainMask)
   ├── Calibrate OR Restore:
   │     • Fast path (CALDB HIT):
   │         - phyRxDCORestore (0x4b39cc5c): write saved 9-bit I/Q LUTs to +0x1e4000 + ch*0x8000
   │         - Restore TXLO/IQ coeffs to +0x1b32a8/b0/b8/c0 + ch*0x4000
   │         - Program TPC GLUT (+0x1a01a8..e8), OLPC/CLPC (+0x1a0148/150, +0x1b2530 + ch*0x4000)
   │         - Populate DPD LUT (+0x1b0190 + ch*0x4000) & enable +0x1b0000 bit[0] (or bypass = 0!)
   │     • Slow path (calMask != 0): run requested bitmask subset (TIADC -> RXDCO -> RxBBF -> TPC -> CombIQ -> TxBBF -> PkDet -> PAL -> PDC -> NF) via +0x1a1940 bit[6]
   └── Finalize (0x4b375054): Release PHY BB reset, apply ANI/EDCCA (+0x1280d0/e8/ec/f0/120..130) -> Recipe Complete!
```

---

## 7. Extraction Confidence Boundary: Verified Disassembly vs. Proprietary DSP/INI Tables

To guide clean-room Rust Q6 firmware implementation without hidden assumptions, the table below strictly separates **100% disassembly-verified hardware registers & math** from **opaque silicon-tuning tables**:

| Component | Status | Concrete Engineering Reality for Rust Q6 Firmware |
|---|---|---|
| **`ZINC_RFA_CMN` / `PMM` / `CC` / `TLMM` PLL_A & PLL_B lock** | **100% Extracted** | Exact physical addresses (`0x0cb7_01c4/1c8`, `0x0cb8_2018/2114/4008`, `0x0cb8_8194..`), bitmasks, delays, and poll counts verified in `0x4b32ab50` & `0x4b3a2490`. Directly implementable in Rust! |
| **`IRON2G` `WL_RFA` Serial Bus & `RFAChipID`** | **100% Extracted** | Exact offsets (`+0x1c8004`, `+0x1d4340/380/388`), 32-bit framing, 5 us timing, and wakeup sequence verified in `0x4b3a2e5c..0x4b3a32b4`. Directly implementable! |
| **PLL Frequency Synthesis (`set_synth_channel`)** | **100% Extracted** | Exact channel-grid indices (`+0x1d4188`), manual `N_INT`/`N_FRAC` formula (`144 MHz` step, `+0x1d6000`), SDM mode (`+0x1d6008`), VCO triggers (`+0x1d60c0/8c0/a00`), and 13-subband tank regs (`+0x1e1500/8c/94/a0`) verified in `0x4b3b91bc` & `0x4b3a37b0`. Directly implementable! |
| **Calibration Engine Triggers, Status, Bypass & LUTs** | **100% Extracted** | Exact registers & bitfields verified for `DO_CALIBRATE` (`+0x1a1940 bit[6]`), RXDCO LUT (`+0x1e4000`), TXLO/IQ coeffs (`+0x1b32a8..c0`), DPD enable/bypass (`+0x1b0000 bit[0]`), DPD LUT (`+0x1b0190`), DPD train status (`+0x1a1a78`), TPC/CLPC/OLPC/GLUT (`+0x1a0118/148/150/1a8..e8`, `+0x1b2530`), ANI/EDCCA/NF (`+0x1280d0..130`, `+0x1282d8/e0`), and CALDB XOR16 (`0x4ba0_0000`). |
| **Static BB & RFA Register Init Tables (`phyIniAg.c`)** | **Opaque Binary Data in `q6_fw.elf` `SEG4`** | `phyRegIni.c` and `rfaConfig.c` load multi-hundred-row `(dword_offset, mask, val_per_mode)` silicon-characterization tables (e.g., `rfaIni_1..6` at `0x4b4e5718..0x4b4edfd8`) for analog bias, filter poles, and LNA gain steps. Clean-room bring-up can either replay extracted static INI blobs or start with minimal bring-up subsets. |
| **DPD Curve-Fitting & CombIQ Multi-Tone DSP Solvers** | **Proprietary DSP Math (`phy_dev_paprd_core.c` / `phy_dev_fdmtCombCal.c`)** | Complex matrix inversion / polynomial curve-fitting (`phy_dev_paprd_curve_fit_on_binning.c`) and multi-tone FFT phase-unwrapping. **Bring-up Strategy**: For initial Milestone TX/RX bring-up, **bypass DPD** (`+0x1b0000 bit[0] = 0`), run **OLPC TPC** (`+0x1a0148 bit[0] = 1`) at conservative power (`10..15 dBm`), and run hardware-autonomous **RXDCO** (`+0x1a1940 bit[6]`) + **NFCal** (`+0x1282d8/e0`) — zero proprietary DSP solver required for initial RF link bring-up! |
