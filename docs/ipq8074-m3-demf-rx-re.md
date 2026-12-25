# IPQ8074 (Hawkeye v2.0) M3 `RXTD -> DEMFRONT -> ROBE -> AMPI -> WMAC RXPCU` Bring-Up & Per-Packet RX Reverse-Engineering Manual

> **Firmware Source Verified (Byte-Exact ARMv7-M Thumb-2 Disassembly)**
> - **Stock PHY M3 Firmware**: `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` (`PH[2]` offset `0x2000`, `327,680` B = `0x50000` B mapped at M3 local `0x0000_0000..0x0004_FFFF`).
> - **Cross-references**:
>   - [ipq8074-m3-pcss-re.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-m3-pcss-re.md) (Q6<->M3 boot, PDMEM VRs, 12-ring IPC, NVIC table)
>   - [ipq8074-adc-rxtd-re.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-adc-rxtd-re.md) (`0.4rx1`..`0.4rx8` RF/ADC/RXTD/WMAC RXPCU findings)

---

## 1. Executive Verdict — The Core Architectural Discovery

Disassembly of `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` answers all three questions of `#241` with 100% byte-exact certainty:

1. **There is NO separate `RXFD` (`0x140000`) hardware block.**
   - A full instruction scan of every `movw`/`movt` MMIO address across `0x1d500..0x4ee00` proves `0x0013_0000..0x0019_FFFF` is **one unified `DEMFRONT` block** (matching `q6_fw.elf` `REG_MAP`: only `0x0013_0018..0x0013_0DA8` plus spatial/MU-RX regs `0x0016_2FC8`, `0x0016_8DA8`, `0x0016_8DB8` are accessed; apparent `0x0014xxxx..0x0019xxxx` constants like `0x0014_C21B` are **PCSS DMAC descriptor control words**, not MMIO addresses).
   - The true IPQ8074 RX hardware chain is:
     **`RFA/ADC` -> `RXTD` (`0x0012_8000`) -> `DEMFRONT` (`0x0013_0000`, FFT + channel est + MIMO equalizer) -> `ROBE` (`0x0012_0000..0x0012_7FFF`, Viterbi/LDPC FEC decoder + PHY->MAC AMPI TLV engine) -> `AMPI` -> `WMAC RXPCU` (`+0x0C000`)**.

2. **CRITICAL ANSWER TO QUESTION 3: `RXTD -> DEMFRONT -> ROBE -> WMAC RXPCU` DOES *NOT* RUN AUTONOMOUSLY IN HARDWARE!**
   - On Qualcomm IPQ8074 (Hawkeye), the Cortex-M3 is the **mandatory real-time per-packet RX control plane** for **EVERY SINGLE 802.11 PACKET** — including simple **802.11b CCK** (1–11 Mbps) and **802.11a/g Legacy OFDM** (6–54 Mbps) beacons and probe requests!
   - **`ROBE + 0x00F8` (`0x0012_00F8`)** (and **`ROBE + 0x0118`** for CCK streaming payload) is the **PHY -> MAC AMPI RX TLV FIFO port** — the exact RX counterpart to `TXFD + 0x12C0` (`0x0011_92C0`, MAC -> PHY TLV FIFO).
   - Without M3 per-packet ISRs and **`PCSS_DMAC1/2/3`** transfers:
     - **802.11b CCK** packets stop inside `RXTD` (`0x0012_83A0` PLCP header & `0x0012_8478` 32-bit payload port): `RXTD` fires **NVIC IRQ 32** every 4 bytes expecting M3 to build `PHYRX_RSSI_LEGACY` (`0x4C`), `PHYRX_L_SIG_B` (`0x54`), `PHYRX_PKT_END_PART1` (`0x66`), `PHYRX_COMMON_USER_INFO` (`0x4E`), `PHYRX_DATA` (`0x67`), and `PHYRX_PKT_END` (`0x4F`) TLVs and DMA every word into `ROBE + 0x00F8`/`+0x0118` via `PCSS_DMAC1`!
     - **802.11a/g/n/ac/ax OFDM** packets stop after preamble detect (`RXTD` IRQ 35) / FFT symbols (`DEMFRONT` IRQ 170 & IRQ 60): M3 MUST enable `ROBE2 + 0x2298 |= 0x7F` at symbol 2, trigger `PCSS_DMAC2` ch 0 & ch 2 at symbol 4, parse decoded `L-SIG` from `ROBE4 + 0x4030` (via `PCSS_DMAC3` ch 1 -> **ROBE IRQ 178/182 -> `0x485ac`**) to compute `num_syms` in software, program `rxtd_sw`/`demf_sw`/`robe_sw` for the packet length & rate, and push `PHYRX_L_SIG_A` (`0x53`), `PHYRX_COMMON_USER_INFO` (`0x4E`), and `PHYRX_PKT_END` (`0x4F`) TLVs into `ROBE + 0x00F8` via `PCSS_DMAC3`!
   - **This 100% explains live silicon `#211`/`#220`/`#242`**: In `#242` (`0.4rx8`), live 2.4 GHz `PHYB` latched `0x0012_8018 = 0x0D1B` (`bits {0, 1, 3, 4, 8, 10, 11}`) — directly confirming **live OTA 802.11g/n OFDM preamble detection (`bit[4] = 0x10`, W1C-cleared in `RXTD` IRQ 35 at `0x4946a`)** AND **live OTA 802.11b CCK payload word-ready (`bit[8] = 0x100`, W1C-cleared in `RXTD` IRQ 32 at `0x31614`)**! Yet `WMAC RXPCU (+0x0C150)` and `PHY_ERR_CNT_1 (+0x0C2C0)` stayed at `0` because our Rust `m3-fw` only executed static `apply_phy_on`/`handle_mactx_phy_on` and had neither `PCSS_DMAC1/2/3` nor the per-packet RX ISRs!

---

## 2. Complete `PCSS_DMAC0..5` Hardware Engine Architecture (`m3_fw.elf 0x3575c..0x35968`)

`GlobalSw` constructor (`0x4cbc8..0x4cd84`) instantiates 7 DMAC controller wrappers across 6 hardware DMAC instances inside `PCSS`:

| M3 Wrapper Obj | Local MMIO Base | Q6 Offset (`phyBase +`) | RX / System Role |
|---|---:|---:|---|
| `0x0000_9EC0` | `0x0008_0400` | `+0x80400` | `PCSS_DMAC0` — Q6 FW loader & `fw_txfd` |
| **`0x0000_1100`** | **`0x0008_0800`** | **`+0x80800`** | **`PCSS_DMAC1` — `rxtd_sw` (per-symbol RXTD updates & 802.11b CCK TLV/payload push to `ROBE + 0x00F8`/`+0x0118`)** |
| **`0x0000_1388`** | **`0x0008_0C00`** | **`+0x80C00`** | **`PCSS_DMAC2` — `demf_sw` (per-symbol `DEMFRONT` register table programming & `0x0013_0018 = 0x3C` W1C)** |
| **`0x0000_1398`** | **`0x0008_1000`** | **`+0x81000`** | **`PCSS_DMAC3` — `robe_sw` & `mu_rx` (`ROBE4 + 0x4030` L-SIG/SIG readback, `ROBE4 + 0x4068` ctrl, & `PHYRX_*` TLV push to `ROBE + 0x00F8`)** |
| `0x0000_9ED0` | `0x0008_1400` | `+0x81400` | `PCSS_DMAC4` — `fw_txfd` / TXBF |
| `0x0000_1110` | `0x0008_2C00` | `+0x82C00` | `PCSS_DMAC5` — DFS / shared DMA (primary PHY) |
| `0x0000_1120` | `0x0028_2C00` | `+0x282C00` | `PCSS_DMAC5` — Coupled secondary `PHYA1` |

### 2.1 Exact `PCSS_DMAC` Register & 24-Byte Descriptor Layout (`0x3575c..0x35968`)

| Offset from `DMAC_BASE` | Function | Verified Semantics |
|---:|---|---|
| `+0x00 + ch * 0x08` | `CH[ch]_START` | Write byte `0x01` (`*(u8*)0x19eb8`) to software-trigger channel `ch` (`ch = 0..7`: `+0x00`, `+0x08`, `+0x10`, `+0x18`, `+0x20`, `+0x28`, `+0x30`, `+0x38`). |
| `+0x40` | `DMAC_ENABLE` | Written with `1` (`0x3592c`) to enable engine / HW-triggered channels. |
| `+0x44` | `DMAC_CFG_44` | Written from `[dmac_obj + 0x0C]` (`0x35936`). |
| `+0x48..+0x54` | `DMAC_STATUS` | 4-word status snapshot (`0x35968`): `byte[0]` = busy flag (`!= 0`), `byte[1]` = active channel ID (`0..7`). |
| `+0x58` / `+0x5C` | `DMAC_IRQ_STAT/MASK` | Cleared via `0x35808` / `0x3581c` (write `0`). |
| `+0x68` | `DMAC_PAUSE_RST` | Write `1` to pause (`0x35942`), poll busy `== 0`, write `0` to resume; `0x200` (`0x357f0`) / `bit[10]` (`0x400` poll at `0x357aa`) for reset-done. |
| **`+0x80 + ch * 0x18`** | **`CH[ch]_DESC[0..5]`** | 6 × 32-bit descriptor words programmed by `dmac_load_ch` (`0x3575c`) / `dmac_load_ch_safe` (`0x357b4`, zeros `+0x80` first): |

```c
/* 24-byte PCSS_DMAC Channel Descriptor (PDMEM or MMIO at DMAC_BASE + 0x80 + ch*0x18)
 * Verified at 0x3575c..0x357ee, 0x29392..0x29780, 0x2dd08..0x2e100, 0x1e394..0x1e47a. */
typedef struct {
    uint32_t ctrl;      /* +0x00 (+0x80): [31:20] = 8-byte qword count (or 4B count per burst mode)
                         *                [15:0]  = transfer mode flags:
                         *                  0x0209 = single-shot local mem->MMIO (chained if bit11=0x800)
                         *                  0x0609 / 0x060D = fixed-src / single-word write (e.g. 0x3C -> 0x130018)
                         *                  0x0A01 / 0x0A09 = incremental burst mem->MMIO
                         *                  0x2649 / 0x2E49 = FIFO-port write to ROBE + 0x00F8 (bit11=0x800 = chain/last)
                         *                  0xC21B (0x0014_C21B) = HW-triggered MMIO->PDMEM (ROBE4+0x4030 -> 0x8058) */
    uint32_t src_lo;    /* +0x04 (+0x84): local source address (PDMEM or PHY MMIO) */
    uint32_t dst_lo;    /* +0x08 (+0x88): local destination address (PDMEM or PHY MMIO) */
    uint32_t next_desc; /* +0x0C (+0x8C): PDMEM address of next chained 24B descriptor */
    uint32_t src_hi;    /* +0x10 (+0x90): bits[5:0] = 0 for local PDMEM/MMIO; bit5 = 1 for WCSS NOC/DDR */
    uint32_t dst_hi;    /* +0x14 (+0x94): bits[5:0] = 0 for local PDMEM/MMIO */
} PcssDmacDesc;
```

---

## 3. Complete `MACTX_PHY_ON` & `rxtd_sw` Static Bring-Up Recipe (`m3_fw.elf`)

When WMAC writes `MACTX_PHY_ON` (`TLV tag 0x02C`) into `TXFD + 0x12C0` (`0x0011_92C0`), stock `m3_fw.elf` executes **`0x2270e..0x229c8`** in this exact order:

### 3.1 `MACTX_PHY_ON` Top-Level Sequence (`0x227ec..0x229c6`)

| Step | M3 PC | Local Addr (Q6 Offset) | Operation / Exact Value | Purpose |
|---:|---:|---:|---|---|
| 1 | `0x227ec` | `0x001A_0020` (`PHYRF +0x20`) | `write([txfd + 0x604])` | Restore `PHYRF` IRQ mask |
| 2 | `0x22802` | `0x0008_0000` (`PCSS +0x00`) | `val \|= (1 << 10)` (`CF_ACTIVE = 1`) | Activates PHY baseband clocks & latches `PHYRF +0x090 bit[10] = 1` (also coupled `0x0028_0000`) |
| 3 | `0x2280c` | `0x0012_8040` (`RXTD +0x40`) | `bits[7:0] = 1` | Enables `RXTD` global receive engine (also coupled `0x0032_8040`) |
| 4 | `0x2281c..0x22858` | `0x0011_8EA8/E0C/E08/DEC` | `EA8 \|= 1`, `E0C[15:0] = 0x0096`, `E08[31:16] = 0x1F40`, `DEC[7:0] = 1` | Enables `TXFD` runtime timers & AMPI state controller |
| 5 | `0x2287e..0x228ec` | **`0x0012_80F8`** & **`0x0012_8100`** | **RMW block `+0xF8..+0x114`: sets `0x0012_80F8 = 0x0180_0800` and `0x0012_8100 = 0x0100_0000`** (preserving `+0xFC`, `+0x104..+0x114`!) | **Arm RXTD active packet-detect / CCA / search config!** *(Note: `BB_INIT_0` sets `0x1280f8 = 0x01f0_0fe2` pre-PHY_ON; stock `MACTX_PHY_ON` explicitly updates `+0xF8 = 0x0180_0800`, `+0x100 = 0x0100_0000`!)* |
| 6 | `0x229a0` | `rxtd_sw::init` (`0x4b5f4`) | **`0x0012_8408 = 0x0F00` (2G) / `0x1E00` (5G)** (`is_2g = (read(0x128040) & 0xFF00) != 0`) | Sets `RXTD` CCA/AGC search window |
| 7 | `0x229a8` | `GlobalSw::phyOn(1, 0)` (`0x2ea1c`) | Calls `demf_sw::prePhyOn`, `robe_sw::prePhyOn`, `demf_sw::init`, `robe_sw::init`, `PCSS+0x68 = 0xEA -> 0`, `rxtd_sw::phyOn`, `demf_sw::phyOn`, `robe_sw::phyOn`, `pmi_sw::phyOn`, `mu_rx::phyOn`, then writes `DEMF+0x20`, `ROBE2+0x20`, `DEMF+0xF0..+0x124` | Full RXTD / DEMFRONT / ROBE / DMAC static & IRQ bring-up (Section 4 below) |
| 8 | `0x229b4` | `rxtd_sw::postPhyOn(1)` (`0x496c8`) | Calls **`0x4a118`** (`startRx_prep`) then **`0x4a330`** (`startRx_hw`) | Programs `PHYRF +0x1A00C4`, `RXTD +0xD8..+0xE4`, `+0x3D0..+0x424`, `+0x498/+0x49C`, and pulses `0x0012_8048 = 1 -> 0` (Section 3.2 below) |
| 9 | `0x229be` | **`0x0012_8178`** (`RXTD +0x178`) | **`write(0x00FF_0000)`** (and coupled `0x0032_8178`) | Ungates `RXTD` live RX (vs `0x00FF_0101` when `RX_DISABLE = 1`) |
| 10 | `0x229d0` | **`0x0011_90B8`** (`TXFD +0x10B8`) | **`(prev & 0xFFFC_0000) \| 0x0003_003A`** | Sends `PHYRX_PHY_ON_ACK` to WMAC over AMPI (latches `WMAC + 0x0FD1C bit[3] = 1`) |

### 3.2 Exact `rxtd_sw::startRx` Writes (`0x4a118..0x4a5ce`)

`rxtd_sw::postPhyOn(1)` (`0x496c8`) executes `0x4a118` (software state + `PCSS_DMAC1 ch 3` arm + optional per-chain `0x12C014..0x12F040` restore `0x49998`), followed immediately by **`0x4a330`** (`rxtd_sw::startRx_hw(do_rst=1)`):

1. **`PHYRF + 0x1A00C4[15:8]` (`0x2765c` + `0x4a336..0x4a36a`)**:
   - At init (`0x2765c`), M3 snapshots `*(u8*)0x0b68 = (read(0x001A_00C4) >> 8) & 0xFF`.
   - At every `startRx` (`0x4a350..0x4a36a`), M3 clears the low nibble: `val = *(u8*)0x0b68 & 0xF0; *(u8*)0x0b68 = val; RMW(0x001A_00C4, bits[15:8] = val)`.
   - Net hardware effect: **`PHYRF + 0x1A00C4 &= ~0x0000_0F00`** (clears `bits[11:8]` RX RF/gain override nibble while preserving `bits[15:12]`).
2. **Unmask `RXTD_IRQ_MASK bit[4]` & Clear Stale AGC State (`0x4a376..0x4a388`, `0x4a49c..0x4a4ae`)**:
   - `0x0012_8020 &= ~0x10` (unmasks `RXTD` preamble-detect / `IRQ 35` source bit 4!)
   - `0x0012_84A8 = 0`, `0x0012_8428 = 0`, `0x0012_8430 = 0`
3. **Program `RXTD + 0x00D8..+0x00E4` (4 dwords, `0x4a428..0x4a440`)**:
   - Writes `[rxtd + 0x1c8..0x1d4]` into `0x0012_80D8`, `0x0012_80DC`, `0x0012_80E0`, `0x0012_80E4` (`+0x00D8` upper bits carry `[0x0b64] << 5`, low 5 bits preserved).
4. **Program `RXTD + 0x0498 / +0x049C` (`AGC_SNAP0/1`, `0x4a460..0x4a482`)**:
   - Writes `[rxtd + 0x310]` -> `0x0012_8498` (`0x0101_140C` 2G / `0x0101_1410` 5G) and `[rxtd + 0x314]` -> `0x0012_849C`, mirrored to `0x0032_8498/+0x49C` when coupled (`*(u8*)0x0b5f != 0`).
5. **Program 22-Word `RXTD` Search / BW / Symbol-Timing Block `0x0012_83D0..0x0012_8424` (`0x4a500..0x4a5ac`)**:
   - Writes `[rxtd + 0x130..0x174]` -> `0x0012_83D0..0x0012_8414` (18 words) and `[rxtd + 0x100..0x10c]` -> `0x0012_8418..0x0012_8424` (4 words):
     - `+0x3D0` (`[r4+0x130]`): `[15:0] = 0x0D80` (symbol count / window), `byte[2]` = BW (`0`=20M, `1`=40M, `2`=80/160M), `byte[3]` = FFT scale (`2`=20M, `3`=40M, `4`=80/160M).
     - `+0x3D8` (`[r4+0x138]`): `0x0000_F211` (20 MHz), `0x0000_2111` (40 MHz), `0x000F_2111` (80/160 MHz).
     - `+0x3EC..+0x3F4`: cleared to `0` (`0x4a236..0x4a24e`).
     - `+0x418` (`[r4+0x100]`): initial timing word from `0x4b63e` (`+0x28` when `r1 == 1` at `0x4a4de`).
   - **Important `#237` silicon lesson**: Either write ALL 22 words (`+0x3D0..+0x424`) cleanly OR leave `BB_INIT_0` intact and pulse `0x0012_8048` — NEVER write only `+0x3D0`/`+0x3D8` in isolation without the rest of the table.
6. **Pulse `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`, `0x4a5b2..0x4a5c2`)**:
   - `write(0x0012_8048, 1); trace(0x8500_0001); write(0x0012_8048, 0);` — cleanly resets & arms the RXTD AGC/CCA/preamble-detect FSM!

---

## 4. Complete `demf_sw`, `robe_sw`, `mu_rx`, & `pmi_sw` Static Bring-Up (`GlobalSw::phyOn 0x2ea1c`)

Every call inside `GlobalSw::phyOn(0x0f78, phyOn=1, skip=0)` (`0x2eaa8..0x2ec30`):

### 4.1 `demf_sw` (`0x0000_13C8`, MMIO `0x0013_0000`, Coupled `0x0033_0000` via `[0x1d2e4]`)

1. **`demf_sw::prePhyOn` (`0x29392..0x29790`)**:
   - Builds linked-list 24-byte `PCSS_DMAC2` (`0x0008_0C00`) descriptor chains in `[demf + 0x4618..]` targeting:
     - **`0x0013_0178`** (`DEMFRONT + 0x178`, equalizer/subcarrier ctrl from `[demf + 0x1010]`, plus coupled `0x0033_0178` & `0x0033_01D0` when `*(u8*)0x0b5f != 0`),
     - **`0x0013_0218`** (`DEMFRONT + 0x218`, from `[demf + 0x10b0]`, plus coupled `0x0033_0218`),
     - **`0x0013_0040`** (`DEMFRONT + 0x040`, per-symbol DEMFRONT control from `[demf + 0x1528]` / `[demf + 0x1668]`, plus coupled `0x0033_0040`),
     - **`0x0013_0018`** (`DEMFRONT + 0x018`, writes immediate `0x0000_003C` = W1C clear `bits[5:2]` at the tail of each DMA burst, plus coupled `0x0033_0018`!).
2. **`demf_sw::init` (`0x42fac..0x43030`)**:
   - Clears `PCSS_DMAC2 + 0x58 = 0` (`0x35808`).
   - Loads `PCSS_DMAC2` (`0x0008_0C00`) **channels 0, 1, 2, 6** via `dmac_load_ch_safe` (`0x357b4`).
3. **`demf_sw::phyOn` (`0x28056..0x28320`)**:
   - Registers & enables NVIC IRQs:
     - **IRQ 56** (`0x3121d` -> `0x27bd0`, `DEMFRONT` error/status `+0x028`)
     - **IRQ 60** (`0x305c5` -> `0x2abbe`, **per-symbol `DEMFRONT` trigger — sym 4!**)
     - **IRQ 61** (`0x305f1` -> `rxtd_sw::0x4ac14`, **HE/VHT symbol event!**)
     - **IRQ 63** (`0x304e9`, W1C `0x0013_0018 = 0x80` + mask `0x0013_0020 |= 0x80`)
     - **IRQ 64** (`0x30aa5`, CBF / sounding trigger)
     - **IRQ 170** (`0x30f29` -> `[demf + 0x50c8]`, **initialized to `0x3fbf5`: per-symbol FFT dispatcher `sym_fn_table[sym_cnt]`!**)
     - **IRQ 173** (`0x3114d`, trace-only)
     - **IRQ 174** (`0x3116d`, Ring 11 commit)
     - Disables IRQs `58`, `59`, `171`.
   - Registers cooperative **Task 20 (`0x14`)** (post-packet DEMF/ROBE cleanup).
   - Reloads `PCSS_DMAC2` ch 1 (`0x281ba`).
4. **`GlobalSw::phyOn` Finalize (`0x2eb1c..0x2ec30`)**:
   - Writes **`DEMFRONT + 0x0020 = ~0x13C` (`0xFFFF_FEC3`)** (unmasks `DEMFRONT` IRQ bits `{2, 3, 4, 5, 8}`!).
   - Copies 14 state words from `0x29a0..0x29d4` (`demf_sw + 0x15d8`) -> **`DEMFRONT + 0x00F0..+0x0124`** (and coupled `0x0033_00F0..+0x0124` if `*(u8*)0x0b5f != 0`). *(Saved from `DEMFRONT + 0x00F0` via `0x352ae` — NEVER blind-zeroed!)*

### 4.2 `robe_sw` (`0x0000_7FD8`, MMIO `0x0012_0000..0x0012_4FFF`) & `mu_rx` (`0x0000_9798`) & `pmi_sw` (`0x0000_9440`)

1. **`robe_sw::prePhyOn` (`0x2dd08..0x2e260`)**:
   - Pre-builds `PHYRX_*` AMPI TLV header words in `robe_sw` PDMEM structs (`0x2de5e..0x2df14`):
     - `[robe + 0x0D8]`: **TLV Tag `0x53` (`HAL_PHYRX_L_SIG_A`), len `4` B**
     - `[robe + 0x0E0]`: **TLV Tag `0x55` (`HAL_PHYRX_HT_SIG`), len `8` B**
     - `[robe + 0x0F0]`: **TLV Tag `0x56` (`HAL_PHYRX_VHT_SIG_A`), len `8` B**
     - `[robe + 0x100]`: **TLV Tag `0x5F` (`HAL_PHYRX_HE_SIG_A_SU`), len `8` B**
     - `[robe + 0x120]`: **TLV Tag `0x66` (`HAL_PHYRX_PKT_END_PART1` / `ABORT`), len `4` B**
     - `[robe + 0x128]`: **TLV Tag `0x4E` (`HAL_PHYRX_COMMON_USER_INFO`), len `12` (`0x0C`) B**
   - Builds `PCSS_DMAC3` (`0x0008_1000`) descriptor chains:
     - **ch 0 (`+0x438` -> `+0x600`)**: `0x5C20 -> 0x0012_4068` (`ROBE4 + 0x4068`), chained to `0x20 -> 0x0012_2018` (`ROBE2` W1C)!
     - **ch 1 (`+0x450` -> `+0x468`)**: **`0x0014_C21B` (HW-triggered!) `SRC = 0x0012_4030` (`ROBE4 + 0x4030` decoded SIG FIFO) -> `DST = 0x0000_8058` (`[robe + 0x80]`)**, chained to `0x0012_4030 -> 0x0013_0390` (`DEMFRONT + 0x390`)!
     - **ch 3 (`+0x498` / `+0x4E0` / `+0x588`)**: chained TLV push (`0x53`/`0x55`/`0x56`/`0x5F` + `0x66` + `0x4E`) -> **`DST = 0x0012_00F8` (`ROBE + 0x00F8` AMPI RX TLV FIFO)**!
     - **ch 4 (`+0x480`)**: `SRC = 0x0000_0F88` (`PHYRX_PKT_END` / `RSSI_LEGACY`, tag `0x4F`, len `0x84` B) -> **`DST = 0x0012_00F8` (`ROBE + 0x00F8`)**!
2. **`robe_sw::init` (`0x4853c..0x485a6`)**:
   - Loads `PCSS_DMAC3` (`0x0008_1000`) **channels 0, 1, 5, 6, 4, 7** via `0x3575c`.
   - Calls `0x3592c(0x1398, 1)` -> writes **`PCSS_DMAC3 + 0x40 = 1`** (enables DMAC3 engine!).
3. **`robe_sw::phyOn` (`0x2d9da..0x2dbd6`)**:
   - Registers & enables NVIC IRQs:
     - **IRQ 104** (`0x31269` -> `0x2e8bc`, `ROBE2` error/status `+0x2028`)
     - **IRQ 109** (`0x30259`, triggers `PCSS_DMAC3 ch 0` when `[0x5bca] != 0`, else sets `[0x8018] = 1`)
     - **IRQ 110** (`0x32035` -> `0x457f8` + `0x46ab0`, **End-of-PPDU `PHYRX_PKT_END` TLV push & reset!**)
     - **IRQ 178** (`0x31d5d` -> `0x480c8(robe, 0)`, **SIG decoded event 0 -> L-SIG/HT/VHT/HE parser!**)
     - **IRQ 182** (`0x30489` -> `0x480c8(robe, 1)`, **SIG decoded event 1 -> L-SIG/HT/VHT/HE parser!**)
     - Disables IRQs `107`, `108`.
   - Static `ROBE` MMIO writes:
     - `0x0012_00B8 = 0x0003_0101`, `0x0012_00BC = 0x0000_0000`
     - `0x0012_2020 = ~0x79` (`0xFFFF_FF86`), then finalized at `0x2eb52` to **`~0x78` (`0xFFFF_FF87`)** (unmasks `ROBE2` IRQ bits `{3, 4, 5, 6}`!)
     - `0x0012_2040 = 0x5008_000F` (`ROBE2` RX FIFO/DMA config)
     - `0x0012_4090..+0x409C` = `[robe + 0x20..0x2C]`
     - `0x0012_2198 |= 0xFFFF_0000` (`ROBE2` RX enable mask)
     - `0x0012_2018 = 0xFFFF_FFFF` (`[0x1200B8 + 0x1F60]`, W1C clear stale ROBE2 status!)
     - `0x0012_4030 = 0`, `0x0012_4034 = 0`
     - `0x0012_211C &= ~0x00FF_0000`
   - Arms `PCSS_DMAC3` ch 3 (`+0x498`), ch 7 (`+0x5D0`), waits ch 4 idle (`0x35968`), arms ch 4 (`+0x480` with `bit[11] = 1`).
4. **`pmi_sw::phyOn` (`0x2ecd2`, `0x0000_9440`)**:
   - Builds `TLV Tag 0x51` (`HAL_PHYRX_OTHER_RECEIVE_INFO` / spatial info) and DMAC descriptors copying `DEMFRONT 0x0016_8DB8` -> `ROBE + 0x0148` & `ROBE + 0x00F8` (for MU-MIMO/beamforming CSI/PMI).
5. **`mu_rx::phyOn` (`0x1ff2a..0x2008c`, `0x0000_9798`)**:
   - Writes `0x0012_0028 = ~0x2D`, `0x0012_0038 = ~0x01`, `0x0012_0058 = 0x400`, `0x0012_0020 = 0xFFFF_FFFF`, pulses `0x0012_00B8[15:8] = 1 -> 0` (`0x20068..0x2007e` — **ROBE0 soft-reset pulse!**).
   - Installs NVIC IRQs `88`, `93`, `179` and loads a 16-entry circular `PCSS_DMAC3 ch 2` ring reading `ROBE + 0x00E8`.

---

## 5. Exact Per-Packet RX Software + Hardware State Machines (Question 3 Proof)

### 5.1 Path A — 802.11b CCK/DSSS Packet Reception (`RXTD` -> `PCSS_DMAC1` -> `ROBE + 0x00F8`/`+0x0118` -> `WMAC`)

```mermaid
sequenceDiagram
    participant Air as 802.11b CCK OTA
    participant RXTD as RXTD (0x128000)
    participant M3 as Cortex-M3 (IRQ 32)
    participant DMAC1 as PCSS_DMAC1 (0x080800)
    participant ROBE as ROBE AMPI FIFO (0x1200F8/118)
    participant WMAC as WMAC RXPCU (+0x0C150)

    Air->>RXTD: 1/2/5.5/11 Mbps CCK PPDU
    RXTD->>M3: NVIC IRQ 32 (word 0 ready; 0x128018 bit[8])
    M3->>RXTD: Read 0x128478/7C, W1C 0x128018 = 0x100
    M3->>RXTD: Read CCK PLCP @ 0x1283A0 -> psdu_len = bits[20:4], rate = bits[23:22]
    M3->>DMAC1: Build TLVs 0x4C, 0x54 (L_SIG_B), 0x66, 0x4E, 0x67 (DATA); trigger ch 2 & ch 4
    DMAC1->>ROBE: Push header TLVs into 0x0012_00F8
    loop Each 4-byte CCK chunk (count = 1 .. num_dwords-1)
        RXTD->>M3: NVIC IRQ 32 (next 32-bit CCK data word in 0x128478)
        M3->>ROBE: Pulse 0x0012_0140[7:0]=1, [15:8]=0
        M3->>DMAC1: Trigger ch 6 ([0x080830] = 1) -> copy word to 0x0012_0118
        DMAC1->>ROBE: Stream 4-byte CCK payload word
    end
    RXTD->>M3: Final NVIC IRQ 32 (count == num_dwords)
    M3->>DMAC1: Trigger ch 7 ([0x080838] = 1) -> push final word + TLV 0x4F (PKT_END) to 0x0012_00F8
    DMAC1->>ROBE: Deliver PHYRX_PKT_END TLV
    ROBE->>WMAC: AMPI delivers complete 802.11b MPDU -> RXPCU +0x0C150 increments!
```

**Byte-exact verification in `m3_fw.elf`**:
- **TLV headers pre-built at `0x1e04e..0x1e11a`**:
  - `[rxtd + 0x1420]`: Tag `0x4C`, len `0x90` (`HAL_PHYRX_RSSI_LEGACY`)
  - `[rxtd + 0x14B8]`: Tag `0x54`, len `0x04` (`HAL_PHYRX_L_SIG_B`, CCK PLCP word at `+0x14BC`)
  - `[rxtd + 0x14C0]`: Tag `0x66`, len `0x04` (`HAL_PHYRX_PKT_END_PART1`)
  - `[rxtd + 0x14C8]`: Tag `0x4E`, len `0x0C` (`HAL_PHYRX_COMMON_USER_INFO`)
  - `[rxtd + 0x14E0]`: Tag `0x67`, len `0x00` (`HAL_PHYRX_DATA` streaming header)
  - `[rxtd + 0x14E8]`: Tag `0x4F`, len `0x84` (`HAL_PHYRX_PKT_END`)
- **IRQ 32 stub (`0x315ec -> 0x1eca0`)**:
  - Reads `RXTD + 0x478` (`0x0012_8478`) & `+0x47C` (`0x0012_847C`), W1C-clears `RXTD + 0x018 = 0x100`.
  - First word (`[rxtd + 0xd0] == 0`, `0x1ee90..0x1ef4a`): reads `0x0012_83A0` (CCK PLCP), extracts `psdu_len = ubfx(r0, 4, 17)`, `num_dwords = (psdu_len + 3) >> 2`, builds `PCSS_DMAC1` descriptors (`0x1e394`, targeting `0x0012_00F8` and `0x0012_0118 = 0x0012_00F8 + 0x20`), triggers `DMAC1` ch 2 & ch 4.
  - Middle words (`0x1effa..0x1f036`): stores `0x128478` word into `[rxtd + 0x14d8]`, updates `0x0012_0140` (`[7:0]=1`, `[15:8]=0`), triggers `DMAC1 ch 6` (`[0x0008_0830] = 1`).
  - Final word (`0x1ece6..0x1ee50`): triggers `DMAC1 ch 7` (`[0x0008_0838] = 1`), resets `[rxtd + 0xc8/0xd0] = 0`, restores `RXTD + 0x00D8..+0x00E4` and `AGC_SNAP0/1`.

---

### 5.2 Path B — 802.11a/g Legacy OFDM (and 11n/11ac/11ax) Packet Reception

```mermaid
sequenceDiagram
    participant Air as 802.11a/g/n/ac/ax OFDM OTA
    participant RXTD as RXTD (0x128000)
    participant DEMF as DEMFRONT (0x130000)
    participant ROBE as ROBE (0x120000/2000/4000)
    participant M3 as Cortex-M3 ISRs + DMAC1/2/3
    participant WMAC as WMAC RXPCU (+0x0C150)

    Air->>RXTD: L-STF / L-LTF Preamble
    RXTD->>M3: NVIC IRQ 35 (0x49294) - Preamble detected
    M3->>RXTD: Set rx_active (0x1380)=1, W1C 0x128018 = 0x10

    DEMF->>M3: NVIC IRQ 170 (0x3fbf4, sym 2 -> 0x3e5e0)
    M3->>ROBE: ROBE2 + 0x2298 |= 0x7F (enable Viterbi/SIG!), ROBE4 + 0x4020 = [0x1bd30]
    M3->>ROBE: Trigger PCSS_DMAC3 ch 0 ([0x081000] = 1) -> ROBE4+0x4068 + W1C 0x122018

    DEMF->>M3: NVIC IRQ 60 (0x2abbe, sym 4 = L-SIG)
    M3->>DEMF: Trigger PCSS_DMAC2 ch 0 & ch 2 ([0x080C00/10] = 1) -> 0x130040/178/218 + W1C 0x130018=0x3C
    M3->>ROBE: Write ROBE4 + 0x4050..+0x4054; trigger PCSS_DMAC3 ch 0

    ROBE->>M3: HW-triggered PCSS_DMAC3 ch 1 copies ROBE4+0x4030 -> 0x8058; fires NVIC IRQ 178/182 (0x480c8)
    M3->>M3: 0x485ac parses L-SIG: rate=bits[3:0] (LUT 0x1aad4 Ndbps), len=bits[16:5], num_syms=((len<<3)+21+Ndbps)/Ndbps
    M3->>RXTD: 0x49d00 / 0x4ac44 program total OFDM symbol count
    M3->>DEMF: 0x3e068 / 0x3e10c program modulation/coding; trigger DMAC2 ch 0 & ch 2
    M3->>ROBE: W1C 0x122018; copy L-SIG to [robe+0xDC] (TLV 0x53); trigger DMAC3 ch 0

    RXTD->>M3: NVIC IRQ 161 (0x4b9f8, per-symbol) -> calls robe_sw::0x465b8
    M3->>ROBE: Trigger PCSS_DMAC3 ch 3 -> push TLV 0x53 (L_SIG_A) + 0x66 + 0x4E (COMMON_USER_INFO) to 0x0012_00F8
    ROBE->>WMAC: Hardware ROBE FEC decodes num_syms data symbols & streams MPDU bytes over AMPI

    ROBE->>M3: NVIC IRQ 110 (0x32034 -> 0x457f8 + 0x46ab0) - PPDU End
    M3->>ROBE: Build TLV 0x4F (PHYRX_PKT_END, 0x84 B @ 0x0F88); trigger PCSS_DMAC3 ch 4 & ch 3 -> 0x0012_00F8
    ROBE->>WMAC: AMPI delivers PHYRX_PKT_END -> WMAC RXPCU completes MPDU (+0x0C150++)!
    M3->>DEMF: Task 17 (0x29c7c) / Task 20 (0x27524) reset DEMF/ROBE/RXTD for next PPDU
```

**Key Byte-Exact Checkpoints Verified in `m3_fw.elf`**:
- **`0x1aad4` (L-SIG 802.11a/g Rate LUT, used by `0x485ac`)**:
  - `idx 0`: `48 Mbps` (`Ndbps = 192`), `idx 1`: `24 Mbps` (`96`), `idx 2`: `12 Mbps` (`48`), `idx 3`: `6 Mbps` (`24`), `idx 4`: `54 Mbps` (`216`), `idx 5`: `36 Mbps` (`144`), `idx 6`: `18 Mbps` (`72`), `idx 7`: `9 Mbps` (`36`).
- **`robe_sw` SIG Dispatch Table (`[0x7fd8 + 0x764..0x790]`, initialized at `0x2d584`)**:
  - `[0x0a54] == 0` (L-SIG / 11a/g) -> `0x48505` -> `0x485ac`
  - `[0x0a54] == 1` -> `0x48505`
  - `[0x0a54] == 2` (HT) -> `0x483e9`
  - `[0x0a54] == 3` (VHT) -> `0x48421`
  - `[0x0a54] == 4` (HE) -> `0x482a9`
- **`demf_sw` Per-Symbol Dispatch Table (`[0x13c8 + 0x51f8..0x5234]`, initialized at `0x27d8e`)**:
  - `sym 0`: `0x3e5d9` (nop), `sym 1`: `0x3e5dd` (nop), **`sym 2`: `0x3e5e1` (`ROBE2 + 0x2298 |= 0x7F`, `ROBE4 + 0x4020`, `DMAC3 ch 0`, swap IRQ 170 -> `0x41621`)**, `sym 3`: `0x3e645`, `sym 4`: `0x3e84d`, `sym 5`: `0x3e951`, `sym 6`: `0x3e9a5`, `sym 7+`: `0x40035`.
- **Error / Abort Recovery (`RXTD` IRQ 25 `0x1f588`, `RXTD` IRQ 24 `0x312c0`, `DEMF` IRQ 56 `0x27bd0`, `ROBE` IRQ 104 `0x2e8bc`)**:
  - When a preamble aborts mid-packet (bad L-SIG parity, false CCA trigger, collision), `RXTD` fires **IRQ 25** (`0x1f588`, reading/W1C-clearing `0x0012_84A0`), which clears `0x0012_8048` / resets AGC (`0x1f7f2`) and schedules cleanup so the receiver never latches up.

---

## 6. Gap Analysis vs Current Rust `firmware/m3-fw/` & Actionable Paths to First Live OTA Frame

| Capability | Stock `m3_fw.elf` | Current Rust `firmware/m3-fw/` (`0.4rx8`) | Impact on Live OTA RX |
|---|---|---|---|
| `MACTX_PHY_ON` `0x1280F8 / 0x128100` | Writes `0x0180_0800` / `0x0100_0000` (`0x228b8..0x228ce`) | Left at `BB_INIT_0` (`0x01F0_0FE2`) | Minor/tuneable; CCA already works with `BB_INIT_0` |
| `rxtd_sw::startRx` `PHYRF +0x1A00C4[11:8] = 0` | Clears `bits[11:8]` (`0x4a356`) | Not yet written | Easy 3-line addition in `handle_mactx_phy_on` |
| `ROBE0 +0x00B8[15:8]` pulse & `ROBE2 +0x2298 \|= 0x7F` | Pulsed in `mu_rx::phyOn` (`0x20068`) & set at sym 2 (`0x469b0`) | Missing (`ROBE2 +0x2298` Viterbi/SIG enable never set!) | **Blocks OFDM SIG decoding in ROBE2** |
| `PCSS_DMAC1 / DMAC2 / DMAC3` engine (`+0x80800/+0x80C00/+0x81000`) | Armed & enabled (`+0x40 = 1`), 6-word descriptors loaded | Not implemented | **Blocks ALL `PHYRX_*` AMPI TLVs to `0x0012_00F8` & per-symbol `DEMFRONT`/`ROBE` updates** |
| **Per-Packet RX ISRs** (`IRQ 32` CCK; `IRQ 35/161/170/60/178/182/110` OFDM) | Active real-time per-packet state machine | Disabled / stub W1C counters only | **ROOT CAUSE of `WMAC RXPCU (+0x0C150) == 0` despite live OTA energy in `RXTD`!** |

### Two Concrete Engineering Paths Forward

1. **Path 1 (Fastest 100% Clean-Room Rust Proof-of-Concept — 802.11b CCK RX First, Then Legacy 11a/g OFDM)**:
   - **Stage A (802.11b CCK on 2.4 GHz `PHYB`, ~150 lines of Rust in `firmware/m3-fw/`)**:
     - Requires **ZERO `DEMFRONT`**, **ZERO `ROBE` FEC**, and **ONLY 1 NVIC IRQ (`IRQ 32`) + 1 DMAC (`PCSS_DMAC1` `0x0008_0800`)**!
     - Implement `PCSS_DMAC1` descriptor loader + ch 2/4/6/7 trigger, pre-build the 6 CCK TLV headers (`0x4C`, `0x54`, `0x66`, `0x4E`, `0x67`, `0x4F`), and handle `IRQ 32` (`0x0012_83A0` PLCP -> `0x0012_8478` words -> `ROBE + 0x00F8`/`+0x0118` + `0x0012_0140` pulse).
     - Immediately proves end-to-end **real live OTA 2.4 GHz 1 Mbps beacons & probe requests** entering `WMAC2 RXPCU (+0x0C150)` -> `RXDMA` -> Linux `ath11k` / `hostapd`!
   - **Stage B (802.11a/g Legacy OFDM on BOTH 5 GHz `PHYA0` & 2.4 GHz `PHYB`)**:
     - Add `PCSS_DMAC2` (`0x0008_0C00`) + `PCSS_DMAC3` (`0x0008_1000`, incl. HW-triggered ch 1 `0x0014_C21B` from `ROBE4 + 0x4030`), `ROBE2 + 0x2298 |= 0x7F`, `IRQ 35 / 170 / 60 / 178 / 182 / 161 / 110`, and the `0x485ac` 24-bit L-SIG parser (`0x1aad4` `Ndbps` LUT -> `num_syms` -> `PHYRX_L_SIG_A` `0x53` + `PHYRX_COMMON_USER_INFO` `0x4E` + `PHYRX_PKT_END` `0x4F` -> `ROBE + 0x00F8`).
2. **Path 2 (Optional Differential Silicon Validation — Stock `m3_fw.b02` Under Rust `q6_fw`)**:
   - Because Rust `q6_fw` already implements Qualcomm's `PCSS_DMAC0` loader, `phyM3Ini` PDMEM VRs (`0x480..0x9FF`), and `MACTX_PHY_ON`, a one-shot RAM-only A/B check booting stock `m3_fw.b02` with our Rust `q6_fw` (after verifying `phyM3Ini`'s 185-entry VR table is populated) can immediately validate that our Q6 `RFA`/`BB`/`WMAC RXPCU` bring-up is already 100% capable of receiving live 5 GHz & 2.4 GHz OTA frames before writing the Rust M3 OFDM state machine.
