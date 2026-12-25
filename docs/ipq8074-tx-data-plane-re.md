# IPQ8074 hw2.0 (QNAP 301w / HK09) — 5 GHz 160 MHz Bring-Up, Safe Calibrated TX & Full Host↔WCSS Data Plane RE

> **Scope**: Definitive bare-metal reverse-engineering blueprint from stock `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf`, `006_bdf_bus_ahb_qmi-chip-id_0_qmi-board-id_658.bin` (QNAP 301w, `BDF[+0x3a] = 0x92`, HK09 4×4 5 GHz QCN5054 + 4×4 2.4 GHz QCN5024 DBS), and audit of the current Rust firmware (`firmware/q6-fw/src/{radio_hw.rs,htc_wmi_htt.rs}`, `crates/ath11k-wcss-hw/src/{rf_cal.rs,umac_lmac_hw.rs}`).
> **Companion documents**:
> - `docs/ipq8074-phya0-rfa-re.md` — proof that HK09 (`0x92`) wires QCN5054 exclusively to `PHYA1` (`0x0c60_0000`, chains 4..7) and safe `PHYA1` power/clock bring-up.
> - `docs/ipq8074-safe-rx-tx-re.md` — 2.4 GHz `PHYB` (`0x0c80_0000`) Zero-PA RX bring-up.
> - `docs/ipq8074-lmac-umac-re.md` & `docs/ipq8074-ota-txrx-re.md` — UMAC/LMAC base register maps, `HWSCH` `CMD_TYPE_2` TLV builder, and WMI-TLV wire layouts.

---

## Executive Summary & Current Rust Codebase Gap Audit

Bringing the QNAP 301w (`IPQ8074 hw2.0`) from passive RX to full real-world AP operation (5 GHz 160 MHz + 2.4 GHz 20/40 MHz Beacons, Probe/Auth/Assoc/EAPOL, WPA2/WPA3 CCMP-128/GCMP-256, and `br-lan` DHCP/ICMP/TCP/UDP via Linux `ath11k` + `nss-wifi-drv` `wifili`) requires closing **seven concrete hardware/protocol gaps** verified directly against stock `q6_fw.elf` and our current Rust sources:

| # | Subsystem | Current Rust Gap / Bug | Stock `q6_fw.elf` Truth / Fix |
|---:|---|---|---|
| 1 | **5 GHz HK09 PHY/RFA** | `radio_hw.rs:2462..2479` only initializes `PHYA0` (`0x0c40_0000`) and never touches `PHYA1` (`0x0c60_0000`), where QCN5054 lives (`PHYA0 + 0x1c8004 == 0xdeadc0de`). | **BOTH** `PHYA0` (master `AMPI` -> `WMAC0`) and `PHYA1` (chains 4..7 BB) get 5 GHz 160 MHz BB INI; **ONLY `PHYA1`** gets QCN5054 RFA INI (`0x4b3d0968`, `0x4b3edaec`). `WMAC2` stays OFF. |
| 2 | **Safe TX Power Cap** | `radio_hw.rs:2478..2479` enables `enable_txtd_and_phyrf_tx(..., 0x0f)` across all 4 chains with `PHYRF + 0x1a1b4c = 0` before OLPC/GLUT or RFA PA ramp is loaded (`#132` brownout risk). | Stage **1-chain CH0 (`0x01`) OLPC @ `10 dBm`** (`+0x1a0148`, `+0x1a0158`, `+0x1a0170..1a0`, RFA PA ramp `+0x1e1300..7c`, bias `+0x1e1040..5c`) before unmuting `+0x1a1b4c = 0`; only then step up to 4-chain `10..18 dBm`. |
| 3 | **`WMI_MGMT_TX_SEND` Truncation** | `htc_wmi_htt.rs:1460..1486` reads ONLY the `<= 64` B inline preview in `TLV 2`, ignoring `paddr_lo/hi` (`+0x10/+0x14`) & `frame_len` (`+0x18`) in `TLV 1 (0x01a6)`. Real `Probe Resp` / `Assoc Resp` (180–350 B) are silently truncated! | Read full `frame_len` bytes from Host DDR `paddr_lo` (copy into Q6 `MGMT_TX_FRAME_DDR_BASE` or defer `WMI_MGMT_TX_COMPLETION_EVENTID` until `HWSCH` `FES_STATUS_END` completes to prevent Host `dma_unmap` UAF). |
| 4 | **`WMI_MGMT_RX_EVENTID` Fields** | `htc_wmi_htt.rs:1293,1308..1309` writes `meta.channel` at `+0x00`, `pdev_id` at `+0x3c`, `freq_mhz` at `+0x40`. | Linux `ath11k.ko` (`0x6584..0x65e4`, `docs/ipq8074-lmac-umac-re.md` §4.12) reads `+0x00 = freq_mhz`, `+0x3c = band (0=2G, 1=5G)`, `+0x40 = pdev_id (1=5G, 2=2G)`. Verify & align! |
| 5 | **`HTT_H2T_SRING_SETUP` & `RX_RING_SELECTION_CFG`** | `htc_wmi_htt.rs:1938` parses only `ptr_wb_paddr` (`+0x10..+0x17`), drops tail remote addr (`+0x18..+0x1f`), MSI (`+0x20..+0x2b`), coalescing (`+0x2c..+0x33`), and `RX_RING_SELECTION_CFG (0x0c)` is a NO-OP (`line 1967`). | Implement full 52-byte `SRING_SETUP` (`0x4b1fbd50`) + 56-byte `RX_RING_SELECTION_CFG` (`0x4b1fca98`, writing `RXDMA0 + 0x0434` `bit[0..6]` & TLV offsets) so `LOCAL_PKT/FW_DEST` (Mgmt) and `REMOTE_PKT/REO_DEST` (Data) coexist cleanly. |
| 6 | **`WMI_PEER_REORDER_QUEUE_SETUP (0x600b)`** | Unhandled (`htc_wmi_htt.rs:1889 _ => {}`). | Parse `(vdev_id, peer_mac, tid, queue_ptr_lo/hi, ba_win)` and bind Host `RX_REO_QUEUE` DDR pointers into `REO` `QDESC_LUT` / peer AST entry so RX Data MPDUs reach `REO2SW` -> `nss-wifi-drv`. |
| 7 | **UMAC Data TX/Crypto Binding** | `on_install_key` (`radio_hw.rs:2630..2656`) writes `HwPeerEntry` to `0x4b95_8000` without binding `PEER_TABLE_DDR_BASE` to `CRYPTO`/`RXOLE`/`TXOLE` or populating `TCL` AST entries & `TQM` `TX_MSDU_FLOW`/`TX_MPDU_QUEUE` descriptors. | Insert MAC -> `(ast_idx, sw_peer_id, vdev_id)` into `AST_DDR_BASE` (`TCL + 0x0864`), allocate per-peer `TQM` `TX_MSDU_FLOW` + `TX_MPDU_QUEUE` on `WMI_PEER_ASSOC`, and bind `HwPeerEntry` key-cache address in `CRYPTO`/`TXOLE`/`RXOLE`. |

---

## 1. 5 GHz QCN5054 (`PHYA0` + `PHYA1` → `WMAC0`) 160 MHz Baseband & RFA INI (`HK09` / `0x92`)

### 1.1 Definitive `PHYA0` vs `PHYA1` → `WMAC0` Wiring Proof

Disassembly of `phyRegIni` (`0x4b373f70..0x4b3748a0`), `ini_walker` (`0x4b3d092c..0x4b3d0ad8`), `phyRfaIni` (`0x4b3edaec`), `ShiftChainMask` (`0x4b2ec770`), and `WCMN` mux configuration (`0x4b1942e0`, `0x4b365e10`) proves the exact IPQ8074 hw2.0 **DBS (`WCMN + 0x002c bit[3] == 0`)** topology on QNAP 301w (`BDF[+0x3a] = 0x92`, HK09):

```
                  +--------------------------------------------------+
                  |          WMAC0 (0x0ca8_0000, pdev_id=1)          |
                  |  AMPI (+0x12000 = 0x19, +0x12004 = 0xffff_ffff)  |
                  +------------------------+-------------------------+
                                           | (MAC-PHY AMPI Bus)
                  +------------------------v-------------------------+
                  |        PHYA0 (0x0c40_0000, Master / ch 0..3)     |
                  |  • Gets FULL 5 GHz 160 MHz Baseband INI          |
                  |  • Aggregates chains 4..7 over inter-PHY bus     |
                  |  • NO external RFIC wired (+0x1c8004=0xdeadc0de) |
                  +------------------------+-------------------------+
                                           | (Coupled PHYA Inter-PHY Bus,
                                           |  WCMN+0x002c bit[3] == 0)
                  +------------------------v-------------------------+
                  |        PHYA1 (0x0c60_0000, Slave / ch 4..7)      |
                  |  • Gets EXACT SAME 5 GHz 160 MHz Baseband INI    |
                  |    + PHYA1-only table 0x4b4fb4a8 (txMask==0xf0)  |
                  |  • Owns chains 4..7 RXTD/TXTD/TXFD/PHYRF         |
                  |  • EXCLUSIVELY owns external 5 GHz QCN5054 RFIC  |
                  |    (PHYA1 + 0x1c0000..0x1fffff, +0x1c8004 valid) |
                  +--------------------------------------------------+
                  |  WMAC2 (0x0cb0_0000): UNUSED — DO NOT TOUCH!     |
                  +--------------------------------------------------+
```

**Code-level proof in stock `q6_fw.elf`:**
1. **`ShiftChainMask` (`0x4b2ec770`)**: On board `0x92` (HK09), logical 5 GHz 4×4 mask `0x0f` is shifted left by 4 bits to physical **`0xf0` (chains 4..7)**.
2. **`ini_walker` (`0x4b3d0968..0x4b3d09a4`)**: Receives `(phyBase0 = 0xe540_0000 [PHYA0], phyBase1 = 0xe560_0000 [PHYA1], txMask, rxMask)`. Whenever `phyBase1 != 0 && (txMask > 0xf || rxMask >= 0x10)`, it sets `r19 = 1` and **broadcasts every single Baseband INI write to BOTH `PHYA0` (`0x0c40_0000`) and `PHYA1` (`0x0c60_0000`)**.
3. **HK09 `PHYA1`-specific BB overlay (`phyRegIni` `0x4b374538..0x4b374618`)**: When `txMask == 0xf0` (`r4 == 0xf0`), stock applies `0x4b536540[0]` (`0x4b4fb4a8`) / `0x4b5364c8[0]` directly to `PHYA1`.
4. **RFA redirection (`0x4b3edaec`)**: Before calling `rfBootSeq`, `rfaSupportInit`, `rfaConfig`, or `set_synth_channel`, when `txMask == 0xf0` (`PHYA1`-only 5 GHz RFIC), stock replaces `(phyBase0, phyBase1)` with **`(0xe560_0000 [PHYA1], 0)`** — so **ZERO** RFA registers (`+0x1c0000..+0x1fffff`) are ever touched on `PHYA0`!
5. **`PHYA1` Power/Clock Safety Prerequisite**: Follow `docs/ipq8074-phya0-rfa-re.md` §6 to ungate `PHYA1` clocks/reset (`WCSS_CC` / `WCMN` `DOMAIN_A1` + `ZINC_RFA_CMN` `WL_PLL_A`) while keeping **`WCMN + 0x002c bit[3] == 0`** (coupled DBS) and **NEVER** touching `WMAC2` (`0x0cb0_0000`) or `PHYA1` M3 `PCSS_PDMEM` unless `M3_A1` (`0x0c60_0000`) is intentionally loaded and verified. Confirm `PHYA1 + 0x1c8004 != 0xdeadc0de` (expect Iron/QCN5054 chip ID `0x4005_05xx` / `0x4005_0210`) before writing any RFA INI.

---

### 1.2 Exact 5 GHz 160 MHz Baseband INI Sequence (`phyRegIni` `0x4b373f70..0x4b3748a0`)

Apply **Steps 1–5** identically to **BOTH `PHYA0` (`0x0c40_0000`) AND `PHYA1` (`0x0c60_0000`)** (physical addresses).

#### Column Selection Rule (`0x4b373ff0`)
In `BB_MODE` (`0x4b4f4db0`), column index is `col = (band == 2G) ? bw : (bw + 2)`:
- `col 0` = 2.4 GHz 20 MHz, `col 1` = 2.4 GHz 40 MHz
- `col 2` = 5 GHz 20 MHz, `col 3` = 5 GHz 40 MHz, `col 4` = 5 GHz 80 MHz
- **`col 5` = 5 GHz 160 MHz** (e.g., ch 36 `primary = 5180 MHz`, `center1 = 5250 MHz`)

#### Step 1: `BB_INIT_0` (`0x4b4f4148`, shared cold BB init)
Decoded sub-blocks (omit `TXTD`/`TXFD` blocks during passive RX-only testing; include them for Section 2 TX bring-up):
- **`PHYRF` (10 regs)**: includes `+0x1a0148 = 0x0543_9f00` (`PHYRF_TPC_GEN_CTRL` default; overridden by Section 2 TPC init), `+0x1a006c..+0x1a00c4` timing/front-end delays.
- **`DEMFRONT` (6 regs)**: includes `+0x130020 = 0x0000_fec2` (demod front-end enable).
- **`RXTD` (28 regs)**: RXTD digital gain, DC offset loop, CCA/AGC baseline registers.
- **`ROBE` (18 regs)**: baseband event/clock routing.
- **`TXTD` (209 regs, TX bring-up)**: starts at `+0x088064 = 0x0000_0400`, followed by TXTD interpolation/upsampler FIR coefficients across `+0x0880e8..+0x0884d0`.
- **`TXFD` (94 regs, TX bring-up)**: `+0x118dd0..+0x118eac` (9 control regs) + `+0x0e8068..+0x0e82f0` (85 tone/pilot mapper regs).

#### Step 2: `BB_MODE` (`0x4b4f4db0`, **col 5 = 5 GHz 160 MHz**)
Critical mode-dependent registers comparing 2.4 GHz 20 MHz (`col 0`) vs 5 GHz 80 MHz (`col 4`) vs **5 GHz 160 MHz (`col 5`)**:

| PHY Offset | Block / Register | 2G 20M (`col 0`) | 5G 80M (`col 4`) | **5G 160M (`col 5`)** | Notes |
|---:|---|---:|---:|---:|---|
| `+0x080000` | `WFAX_PCSS_GLOBAL_CONFIG_L` | `0x0000_09c0` | `0x0000_0bc8` | **`0x0000_0bdc`** | Band + BW clock/datapath select (`0xbdc` = 5G 160M!) |
| `+0x128040` | `RXTD_GLOBAL_CTRL` | `0x0000_0100` | `0x0000_0000` | **`0x0000_0000`** | Bit[8]=0 selects 5 GHz mode (1=2.4 GHz) |
| `+0x128078` | `RXTD_SYNC_CTRL` | `0x020f_ffff` | `0x020f_ffff` | **`0x020f_ffff`** | — |
| `+0x1280a8` | `RXTD_DCO_CTRL` | — | — | **`0x076b_a1e0`** | 160 MHz DCO tracking bandwidth |
| `+0x1280c8` | `RXTD_AGC_CTRL_0` | — | — | **`0x1208_0080`** | — |
| `+0x1280d8` | `RXTD_AGC_CTRL_1` | — | — | **`0x9580_0000`** | — |
| `+0x128198` | `RXTD_CCA_CTRL` | `0x0006_eb91` | — | **`0x0020_0c91`** | 5G 160 MHz CCA/EDCCA timing |
| `+0x1281ac` | `RXTD_DET_CTRL` | — | — | **`0x0006_0708`** | — |
| `+0x12828c` | `RXTD_160M_CTRL` | — | — | **`0x001c_0000`** | 160 MHz sub-band combiner |
| `+0x128498` | `RXTD_AGC_SNAP0` | `0x0101_140c` | — | **`0x0101_1410`** | Distinct 5G 160M AGC snap config |
| `+0x1a0068` | `PHYRF_MODE_CTRL` | `0x0012_0002` | — | **`0x0036_0006`** | 5G 160 MHz RF-PHY timing/bandwidth |
| `+0x1a0088` | `PHYRF_BAND_CFG` | — | — | **`0x0000_0000`** | — |
| `+0x1a00c8` | `PHYRF_ADC_CLK_CFG` | — | — | **`0x0000_0000`** | — |
| `+0x120090` | `ROBE_CTRL` | — | — | **`0xffff_01ff`** | — |
| `+0x12211c` | `ROBE_EXT_CFG` | — | — | **`0x0000_0000`** | — |
| `+0x118dbc` | `TXFD_MODE_0` (TX) | — | — | **`0x0000_0000`** | — |
| `+0x118dc0` | `TXFD_MODE_1` (TX) | — | — | **`0xeeb7_4adc`** | 160 MHz TXFD scaling/windowing |
| `+0x0e8428..` | `TXFD` 901-row tone LUT (TX) | col 0 | col 4 | **col 5** | Extract from `q6_fw.elf` `0x4b4f4db0` |

#### Step 3: `BB_5G_160M_EXTRA` (`0x4b4fc8f0`, TX bring-up)
Selected via pointer array `0x4b536378[12]` when `bw >= 2` (80/160 MHz):
- 128-row TXFD 160 MHz filter LUT at **`+0x118ba8..+0x118da4`** (extract directly from `q6_fw.elf` at `0x4b4fc8f0`).
- Also apply `PHYA1`-only overlay `0x4b536540[0]` (`0x4b4fb4a8`) when `txMask == 0xf0` (`0x4b374538`).

#### Step 4: `BB_POST` (`0x4b4fcd28`)
- Write **`+0x1280d0 = 0x0c88_0a14`** on BOTH `PHYA0` and `PHYA1` (same value proven on `PHYB` in `#170`).

#### Step 5: Mandatory Post-INI RMWs (`0x4b374740`, on BOTH `PHYA0` & `PHYA1`)
```text
RMW +0x1200b8 = (read(+0x1200b8) & 0x3f00_0101) | (1 << 17)
RMW +0x088060 = (read(+0x088060) & 0x0000_fec2)    // TXTD global control gate
WR  +0x130020 = 0x0000_fec2                        // DEMFRONT enable
RMW +0x128140 = (read(+0x128140) & 0x07ff_ffff)    // RXTD post-init clear upper 5 bits
```

---

### 1.3 Exact QCN5054 5 GHz 160 MHz RFA INI & Synth Tuning (`rfaConfig` `0x4b3a3314..3880`)

> **CRITICAL ADDRESSING RULE**: Write ALL Section 1.3 registers **EXCLUSIVELY to `PHYA1` (`0x0c60_0000`)** — **NEVER** to `PHYA0` (`0x0c40_0000`).
> In stock RFA INI tables, each 16-bit raw address word `w` maps to byte offset **`PHY + 0x1c0000 + (w << 2)`** (e.g., `0x5002 -> +0x1d4008`, `0x5853 -> +0x1d614c`, `0x84c0 -> +0x1e1300`). Per-chain stride is **`+0x8000`** (`CH0 = +0x1e0000`, `CH1 = +0x1e8000`, `CH2 = +0x1f0000`, `CH3 = +0x1f8000`).

#### Step 0: Pre-INI Guard (`0x4b3a36b4`)
Clear per-chain RX/RF state machine latch on all 4 chains before loading INI:
```text
WR PHYA1 + 0x1e0088 = 0x0000_0000
WR PHYA1 + 0x1e8088 = 0x0000_0000
WR PHYA1 + 0x1f0088 = 0x0000_0000
WR PHYA1 + 0x1f8088 = 0x0000_0000
```

#### Step 1: `RFA_5G_COLD` (Select by `PHYA1 + 0x1c8004` Silicon Rev)
Stock `rfaConfig` (`0x4b3a34f0`) checks `major = (chip_id >> 16) & 0xff`, `minor = (chip_id >> 8) & 0xff`:
- **Iron/QCN5054 v2.10 (`major == 2 && minor == 0x10`)**: table `0x4b4e89f8` (389 rows) + 194-word `+0x1e5c00` gain-dB LUT (`0x4b4e83e8`) + zero 1024 words at `+0x1e4000` (RXDCO RAM) + zero 256 words at `+0x1e5800`.
- **Other Iron v2 (`major == 2 && minor != 0x10`, e.g., `0x4005_0500`)**: table `0x4b4e7f38` (132 broadcast rows using `+0x1d4008 = 0x0f`).

**Complete Decoded Key Registers from `RFA_5G_COLD_v210` (`0x4b4e8a88`, CH0-unique & Global):**

| PHYA1 Offset | Value | Category | Safe in Passive RX? |
|---:|---:|---|---|
| `+0x1d4080..8c` (4×) | `0x0412_2200` | `DBS_LANE_MUX_0..3` | **YES** |
| `+0x1d4104` | `0x000f_fff0` | RFA clock/power gate | **YES** |
| `+0x1d4124 / +0x1d4128` | `0x5566_6665` / `0x6667_5666` | RFA serial/LDO bias | **YES** |
| `+0x1d4184 / +0x1d418c` | `0x0000_0800` / `0x0010_0000` | RFA synth/LO mux | **YES** |
| `+0x1d6100..110` (5×) | `0xaf89a3e0, 0x8f891b60, 0x6f8892e0, 0x6f880a60, 0x8f8003e0` | Synth0 VCO tank LUT | **YES** |
| `+0x1d6140 / 44 / 48 / 4c` | `0x8a0e_8800` (then `0xe60e_8000`) / `0x36dd -> 0x365d` / `0x6db7_6db4` / `0x853d_08f1` | Synth0 charge-pump & bias | **YES** |
| `+0x1d6168..184` | `0x11c8_9a00, 0x1643_e000, 0x5a87_e000, 0x1643_e000, 0x1643_e000` | Synth0 divider/VCO bias | **YES** |
| `+0x1d620c..218` | `0x0, 0x6c00_0000, 0xb400_0000, 0xfc00_0000` | Synth0 phase/kvco trim | **YES** |
| `+0x1d6900..a28` | Mirror of Synth0 (`+0x800` offset) | Synth1 (secondary/160M) | **YES** |
| `+0x1e000c / +0x1e0094` | `0x0000_0016` / `0x0016_0100` | Per-chain RX/LNA ctl | **YES** |
| `+0x1e0454 / +0x1e0484` | `0x1608_0000` / `0x0000_0000` | Per-chain RXBB filter | **YES** |
| `+0x1e0800..814` (6×) | `0xa51ee000, 0x428cb000, 0x42409000, 0xa4329000, 0x421e8000, 0x42128000` | Per-chain RX LNA stages | **YES** |
| `+0x1e0820..834` (6×) | `0xb4900000, 0x58900000, 0x27880000, 0x1d880000, 0x10800000, 0x0cc00000` | Per-chain RX mixer/TIA | **YES** |
| `+0x1e0084` | `0xc8f0_5454` | Per-chain TX/RX LO buffer | **YES** (LO only) |
| `+0x1e1040..5c` (8×) | `0x9e00_0000` | **TX PA Bias Table A** | **GATE UNTIL §2 TX!** |
| `+0x1e1098 / a8 / b8` | `0xf884_d400` / `0x1d8c_0000` / `0x0` | **TX Mixer/PAD Bias** | **GATE UNTIL §2 TX!** |
| `+0x1e1180..9c` (8×) | `0x7410624b, 7410c24b, 7411b24b, b410624a, b410c24a, b412b04a, b413204a, b413f04a` | **TX PA Stage Bias B** | **GATE UNTIL §2 TX!** |
| `+0x1e11c0..dc` (8×) | `0x9e000000, 9c000000, 9c000000, 62000000, 62000000, 40000000, 40000000, 0` | **TX PA Bias Slope B** | **GATE UNTIL §2 TX!** |
| `+0x1e1300..7c` (32×) | `0x0006_0000 .. 0x00ff_0000` (exponential 32-step ramp) | **TX PA Gain Ramp A** | **GATE UNTIL §2 TX!** |
| `+0x1e1480..fc` (32×) | `0x0006_0000 .. 0x00ff_0000` (exponential 32-step ramp) | **TX PA Gain Ramp B** | **GATE UNTIL §2 TX!** |
| `+0x1e1414 / 1438 / 1588` | `0x4004_0000` / `0xfc00_0000` / `0x6f17_4000` | **TX PA Cascode/Clamp** | **GATE UNTIL §2 TX!** |
| `+0x1e160c / 1680..9c` | `0x0000_1600` / `0, 0, 3, 3, 5, 5, 7, 7` | **TX PA Gain Step LUT** | **GATE UNTIL §2 TX!** |
| `+0x1e2080 / 84 / 9c / 2170` | `0x8600_e8b6` / `0x00f8_0101` / `0x0000_1010` / `0x1` | **TX PDET/TPC Front-End** | **GATE UNTIL §2 TX!** |

#### Step 2: `RFA_5G_COMMON` (`0x4b4eb0f0` v2.10 / `0x4b4ebb80` other, **col 4 = 160 MHz**)
Write for each active chain `ch ∈ 0..3` (`base = 0x1e0000 + ch * 0x8000`, or broadcast via `+0x1d4008 = chain_mask` then clear `+0x1d4008 = 0`):
```text
+0x0400 = 0x8490_8000
+0x0404 = 0x8490_0000
+0x0408 = 0x8490_0000
+0x040c..+0x041c (5 regs) = 0x8963_9d00
+0x0420..+0x043c (8 regs) = 0x8200_8000
+0x045c = 0x0000_0000
+0x0464 = 0xbbb2_4000
+0x0468 = 0xdd00_0000
```

#### Step 3: `RFA_5G_FE` (`0x4b4ede88` v2.10 / `0x4b4edfa0` other)
Per-chain RXBB bandwidth filter (`+0x1e0868 + ch * 0x8000`):
- 20 MHz: `0x8040_0000`
- 40 MHz: `0x9040_0000`
- 80 MHz: `0xb040_0000`
- **160 MHz: `0xc040_0000`**

#### Step 4: `RFA_5G_RX_GAIN` (`0x4b4ec610`, **col 2** for 80/160 MHz)
Per stock BW-to-column map `0x4b4f1040 = [1, 2, 2, 2]` (20M->col 1, 40/80/160M->col 2):
- Set `PHYA1 + 0x1d4008 = 0x0000_000f` (broadcast), load all 388 rows of `0x4b4ec610` (`col 2`) into `+0x1e5000..+0x1e55fc`, then clear `PHYA1 + 0x1d4008 = 0`.

#### Step 5: Post-INI Release (`0x4b3a3698`) + Channel 36 / 160 MHz Synth Tune + `POST_SYNTH_5G`
1. Release per-chain RF state machine latch:
   ```text
   WR PHYA1 + 0x1e0088 = 0x0000_8000   // (+ ch*0x8000 for ch=0..3)
   ```
2. **Tune QCN5054 Synth to `center1 = 5250 MHz`** (for 5 GHz ch 36 / 160 MHz: primary = 5180 MHz, 160 MHz span = 5170..5330 MHz, LO center = **5250 MHz**! Verified `htc_wmi_htt.rs:1398` `wmi_chan_tune_freq_mhz` already picks `center1` for 160 MHz).
3. Poll `PHYA1 + 0x1d6024` (`SYNTH0_PLL_STAT`) until `bit[14] == 1` (PLL locked).
4. Apply **`POST_SYNTH_5G`** (`0x4b4ee0c0` + `0x4b4ee180`, ONLY to `PHYA1`):
   ```text
   WR PHYA1 + 0x1d410c = 0x87a0_a074
   WR PHYA1 + 0x1d4110 = 0x75d7_4000
   WR PHYA1 + 0x1d4118 = 0x1108_c000
   WR PHYA1 + 0x1d4838 = 0x00e0_0000
   WR PHYA1 + 0x1d4890 = 0x03c0_0004
   WR PHYA1 + 0x1d481c = 0x0c30_0000
   ```

---

## 2. Safe Calibrated Beacon & Management TX (`HWSCH` + `TXPCU` + `TXTD` + `PHYRF` TPC + RFA PA)

### 2.1 Root Cause of `#132` (`v0.3`) Regression & Mandatory Staged Power Ramp

In `v0.3` (`radio_hw.rs:2478..2479`), `init_mission_mode` called `enable_txtd_and_phyrf_tx(..., 0x0f)` across **all 4 chains simultaneously** and cleared `PHYRF + 0x1a1b4c = 0` **without**:
1. Loading the per-chain RFA TX PA gain ramp (`+0x1e1300..+0x1e137c`) and PA bias (`+0x1e1040..+0x1e105c`),
2. Programming `PHYRF` Open-Loop Power Control (`+0x1a0148`, `+0x1a0158`, `+0x1a0170..+0x1a01a0`) with a conservative `10..18 dBm` cap, and
3. Stepping up 1 chain -> 4 chains while verifying WCSS thermal sensors (`wcss-phyb0/1`, `wcss-phya0/1`).

**Mandatory Safe Bring-Up Ramp (for BOTH 2.4 GHz `PHYB` and 5 GHz `PHYA0+PHYA1`):**

| Stage | Active TX Chainmask | Target Power | TPC Mode | Gate Before Advancing |
|---|---|---|---|---|
| **TX-Stage 1** | **`0x01`** (CH0 only) | **`10 dBm`** (`20` half-dB) | **OLPC only** (`CLPC=0`, `DPD=bypass`) | `TX_FRAME` increments, OTA Beacon decoded on sniffer/phone, thermals `< 55 °C`, `q6v5 wdog=0, fatal=0` |
| **TX-Stage 2** | **`0x01`** (CH0 only) | **`15 dBm`** (`30` half-dB) | **OLPC only** | Probe Req -> `WMI_MGMT_RX` -> `hostapd` -> `WMI_MGMT_TX_SEND` -> OTA Probe Resp/Auth/Assoc verified |
| **TX-Stage 3** | **`0x0f`** (4×4; physical `0xf0` on `PHYA1`) | **`10 → 18 dBm`** (`20 → 36` half-dB) | **OLPC** (optional CLPC after PDET verify) | Thermals `< 65 °C` sustained under traffic, zero rail droop / `q6v5` reset |

> **NEVER exceed `18 dBm` (`36` half-dB)** in uncalibrated OLPC mode without full factory DPD + CLPC PDET calibration!

---

### 2.2 QNAP 301w BDF (`006_bdf_...658.bin`) Calibration & Target Power Decoding

Verified directly from `unpacked/IPQ8074/hw2.0/board/006_bdf_bus_ahb_qmi-chip-id_0_qmi-board-id_658.bin`:

| BDF Section | ID | Length | Exact Decoded Content on QNAP 301w (`board-id=658`) |
|---|---:|---:|---|
| `BaseHeader` | 1 | `0x0400` | `BDF[+0x3a] = 0x92` (HK09 4×4 5G `PHYA1` + 4×4 2G `PHYB`) |
| `TargetPwr2gPiers` | 10 | `2048` B | 4 active 2.4 GHz piers (`2300 + byte`): **`0x70 = 2412`**, **`0x89 = 2437`**, **`0x9d = 2457`**, **`0xac = 2472 MHz`** (padded with `0x23`) |
| `TargetPowerRates` | 12 | `5120` B | 2187 non-zero rate entries (0.25 dBm quarter-dB units in HK BDF): `+0x0000` (2G CCK/OFDM) = `0x6c` (`27.0 dBm` / `0x60 = 24.0 dBm`), `+0x0400` (2G HE20/40) = `0x60..0x5c` (`24.0..23.0 dBm`), `+0x0800` (5G OFDM/HE) = `0x60..0x44` (`24.0..17.0 dBm`) |
| `PerChainPwrCaps` | 21 | `80` B | All 20 4-byte tuples = `[0x3c, 0x3c, 0x3c, 0x00]` (`60` × 0.25 dBm = **`15.0 dBm`** base / `30.0 dBm` half-dB cap) |
| `CalPiers5g` | 25 | `88` B | 8 active 5 GHz piers (`4800 + byte * 5`): **`[5180, 5240, 5320, 5500, 5600, 5700, 5745, 5825 MHz]`** (`0x4c, 0x58, 0x68, 0x8c, 0xa0, 0xb4, 0xbd, 0xcd`) |

**Safe Software Clamping Formula**:
```text
target_pwr_half_db = clamp(bdf_rate_pwr_half_db, 20 /* 10.0 dBm */, 36 /* 18.0 dBm */)
```
Use `20` (`10.0 dBm`) unconditionally for **TX-Stage 1** on both bands before enabling BDF rate-table lookup.

---

### 2.3 Exact Calibrated TX Bring-Up Sequence (`TXTD` + `TXFD` + `PHYRF` TPC + RFA PA)

Disassembled directly from `txtd_setup` (`0x4b37c368..0x4b37c5e4`), `phySetTPC_qca8704` (`0x4b39d9c8..0x4b39ef50`), `RFA_2G_COLD` (`0x4b4e4db8`), and `RFA_5G_COLD_v210` (`0x4b4e89f8`).

> **Target PHY base rule**:
> - **2.4 GHz**: All BB (`TXTD`/`TXFD`/`PHYRF`) and RFA writes go to **`PHYB` (`0x0c80_0000`)**.
> - **5 GHz (HK09)**: BB writes (`TXTD`/`TXFD`/`PHYRF`) go to **BOTH `PHYA0` (`0x0c40_0000`) AND `PHYA1` (`0x0c60_0000`)**; RFA PA/TPC writes (`+0x1d4xxx..+0x1faxxx`) go **EXCLUSIVELY to `PHYA1` (`0x0c60_0000`)**!

#### Step 1: Load Digital `TXTD` + `TXFD` INI & Chainmask (`txtd_setup` `0x4b37c368..0x4b37c5e4`)
1. Ensure `BB_INIT_0` `TXTD` (209 regs `+0x088064..+0x0884d0`) & `TXFD` (94 regs `+0x118dd0..+0x118eac`, `+0x0e8068..+0x0e82f0`) and `BB_MODE` `TXFD` tone LUT (plus `BB_5G_160M_EXTRA` `+0x118ba8..+0x118da4` on 5 GHz) are loaded.
2. Apply `txtd_setup` (`tx_mask = 0x01` for TX-Stage 1, `0x0f` for TX-Stage 3):
   ```text
   RMW PHY + 0x088060 =  read(+0x088060) & 0x0000_fec2
   RMW PHY + 0x0880cc = (read(+0x0880cc) & ~0x00ff_0000) | 0x00a5_0000
   RMW PHY + 0x088098 = (read(+0x088098) &  0x00ff_ffff) | 0x9b00_0000
   RMW PHY + 0x088090 = (read(+0x088090) & ~0x000f_0000) | ((tx_mask & 0x0f) << 16)
   ```

#### Step 2: Program `PHYRF` Safe OLPC / GLUT TPC (`phySetTPC_qca8704` `0x4b39d9c8..0x4b39ec44`)
1. **Keep PA muted** while programming TPC: `WR PHY + 0x1a1b4c = 0x0000_0001`.
2. **Bypass DPD** (`DpdController::bypass_all_chains` — prevents uncalibrated predistortion distortion).
3. **`PHYRF` Digital TPC registers** (`0x4b39e358..0x4b39ec44`):
   - **`PHY + 0x1a0148` (`PHYRF_TPC_GEN_CTRL`)**:
     - `bit[0] = 1` (OLPC mode enable)
     - `bit[31] = 0` (CLPC disabled for TX-Stage 1/2)
     - `bits[30:23] = target_pwr_half_db` (e.g., `20` = `10.0 dBm`, `30` = `15.0 dBm`, max `36` = `18.0 dBm`)
     - Preserve stock base bits (`0x0543_9f00` from `BB_INIT_0` -> `(0x0543_9f00 & 0x007f_fffe) | 0x1 | (target_pwr << 23)`).
   - **`PHY + 0x1a0158` (`PHYRF_TPC_BB_GAIN`, `0x4b39ebbc..ec44`)**:
     - 2.4 GHz (`band == 2G`): insert `0x100` into `[11:6]` and set `bit[13]` (`r10 = insert(0x100, 6, 12) | (1 << 13)`).
     - 5 GHz (`band == 5G`): insert `0x80` into `[11:6]` and set `bit[14]` (`r10 = insert(0x80, 6, 12) | (1 << 14)`).
   - **`PHY + 0x1a0170` (`TPC_GLUT_CTRL`, `0x4b39e61c..e6cc`)**:
     - For OLPC (`mode != 3`), clear `bit[20]` (`&= 0x6f_ffff`) and set `bit[19]` (`|= 1 << 19`, LUT lookup active).
   - **`PHY + 0x1a0178` & `+0x1a0180..+0x1a01a0` (9 words) & `+0x1a0210` / `+0x1a0250`**:
     - Zero `+0x1a0250 = 0` (`0x4b39e614`, clears ALUT override) so OLPC uses the clean linear GLUT index.
4. **Optional Forced-Gain Safety Clamp (Per-Chain RFA TPC, `0x4b39dddc..0x4b39de60`)**:
   - Stock per-chain RFA TPC base table (`0x4b5008a0[0..3]`): **`[+0x1e2000, +0x1ea000, +0x1f2000, +0x1fa000]`** (`+0x8000` stride).
   - To enforce an absolute ceiling during initial bring-up (e.g., mid-low gain index `rf_gain = 12`, `bb_gain = 0x20`):
     ```text
     RFA_CH + 0x009c = (read & 0x000f_c000) | 0x0000_2020 | (rf_gain & 0x1f) | ((rf_gain & 0x1f) << 8)
     RFA_CH + 0x00a0 = (read & 0x1fff_0000) | 0x0000_8080 | (bb_gain & 0x7f) | ((bb_gain & 0x7f) << 8)
     ```
   - *(Note: Stock CLPC/PDET helper `0x4b39e7d0` & `0x4b39ee74` touches `RFA_CH + {0x44=0x8040, 0x80|=bit7|bit17, 0x84, 0x98|=bit27, 0x140..158}`; leave CLPC **disabled** until TX-Stage 1/2 OLPC is proven clean!)*

#### Step 3: Load RFA TX PA Gain Ramp & Bias (Gated by `chain_mask`)
- **2.4 GHz QCN5024 (`PHYB` `0x0c80_0000`, from `RFA_2G_COLD` `0x4b4e4db8`)**:
  ```text
  WR PHYB + 0x1d4008 = chain_mask       // 0x01 (TX-Stage 1) or 0x0f (TX-Stage 3)
  // 32-step TX PA gain ramp (+0x1e1300..+0x1e137c):
  //   0x00060000, 0x00070000, 0x00080000, 0x00090000, 0x000a0000, 0x000b0000, 0x000d0000, 0x000f0000,
  //   0x00110000, 0x00130000, 0x00160000, 0x00190000, 0x001c0000, 0x00200000, 0x00240000, 0x00280000,
  //   0x002d0000, 0x00320000, 0x00380000, 0x003f0000, 0x00450000, 0x004d0000, 0x00570000, 0x00610000,
  //   0x006d0000, 0x007b0000, 0x008a0000, 0x009b0000, 0x00b00000, 0x00c70000, 0x00e10000, 0x00ff0000
  WR PHYB + 0x1e1040..+0x1e105c (8x) = 0x9e00_0000   // TX PA bias
  WR PHYB + 0x1e1098 = 0xfa90_d400                   // TX mixer/PAD/LO buffer
  WR PHYB + 0x1e0084 = 0xc8f0_5454                   // TX/RX LO buffer
  WR PHYB + 0x1e2170 = 0x0000_0001
  WR PHYB + 0x1e2084 = 0x00f8_0101                   // (stock writes 3x)
  WR PHYB + 0x1e2080 = 0x8600_e8b6
  WR PHYB + 0x1e209c = 0x0000_1010
  WR PHYB + 0x1d4008 = 0x0000_0000                   // MUST clear broadcast mask!
  ```
- **5 GHz QCN5054 (`PHYA1` `0x0c60_0000`, from `RFA_5G_COLD_v210` `0x4b4e89f8`)**:
  ```text
  WR PHYA1 + 0x1d4008 = chain_mask       // 0x01 (TX-Stage 1) or 0x0f (TX-Stage 3)
  // Load 32-step ramp A (+0x1e1300..+0x1e137c) AND 32-step ramp B (+0x1e1480..+0x1e14fc)
  // Load PA bias A (+0x1e1040..+0x1e105c = 0x9e00_0000) AND bias B (+0x1e1180..+0x1e119c, +0x1e11c0..+0x1e11dc)
  WR PHYA1 + 0x1e1098 = 0xf884_d400
  WR PHYA1 + 0x1e10a8 = 0x1d8c_0000
  WR PHYA1 + 0x1e10b8 = 0x0000_0000
  WR PHYA1 + 0x1e1414 = 0x4004_0000
  WR PHYA1 + 0x1e1438 = 0xfc00_0000
  WR PHYA1 + 0x1e1588 = 0x6f17_4000
  WR PHYA1 + 0x1e160c = 0x0000_1600
  WR PHYA1 + 0x1e1680..+0x1e169c = [0, 0, 3, 3, 5, 5, 7, 7]
  WR PHYA1 + 0x1e2170 = 0x0000_0001
  WR PHYA1 + 0x1e2084 = 0x00f8_0101
  WR PHYA1 + 0x1e2080 = 0x8600_e8b6
  WR PHYA1 + 0x1e209c = 0x0000_1010
  WR PHYA1 + 0x1d4008 = 0x0000_0000      // MUST clear broadcast mask!
  ```

#### Step 4: Final Unmute (ONLY AFTER Steps 1–3 Complete)
```text
WR PHY + 0x1a1b4c = 0x0000_0000          // Release PAPRD_ABORT_CTRL TX mute
                                         // (on 5G: write BOTH PHYA0 and PHYA1!)
```

---

### 2.4 `TXPCU`, `HWSCH` Beacon (SW-Triggered vs TBTT Periodic), & `WMI_MGMT_TX_SEND_CMDID` Full Loop

#### A. `TXPCU` & `AMPI` TX Path (`WMAC0` / `WMAC1`)
- `AMPI` (`WMAC + 0x12000`): `WR +0x12000 = 0x0000_0019`, `WR +0x12004 = 0xffff_ffff`.
- `TXPCU` (`WMAC + 0x0a000`): use `TxPcuController::configure_ota_tx_single_chain(io, is_5ghz)` for TX-Stage 1/2, then `configure_ota_tx(io, is_5ghz)` for TX-Stage 3 (`+0x0a220` `MACTX_PHY_ON_CTRL = 0x0000_000a`).

#### B. `HWSCH` Beacon TX: Hardware TBTT Timer vs SW-Triggered `CMD_TYPE_2`
Verified from `whal_beacon` (`0x4b1b4f50..0x4b1b5050`):
- **Hardware TBTT Periodic Timer (`TSF1`)**:
  ```text
  WR WMAC + 0x2a2bc = next_tbtt_lo        // TSF1 next TBTT (us, e.g., tsf_now + 102400)
  WR WMAC + 0x2a2c0 = next_tbtt_hi
  WR WMAC + 0x2a2c4 = bcn_period_us       // 100 TU * 1024 = 102_400 us
  WR WMAC + 0x2a2c8 = pre_tbtt_offset_us  // 2_000 us (SWBA/pre-TBTT lead time)
  RMW WMAC + 0x2a33c |= 0x0000_0001       // Enable TSF1 timer (TSF2 uses +0x2a2fc..308 & bit[4])
  RMW WMAC + 0x2a118 |= (1 << 17)         // Enable HWSCH TBTT event generation
  WR WMAC + 0x0c14c = 0x0005_0300         // RXPCU TSF/beacon sync control
  ```
- **SW-Triggered vs TBTT-Gated Beacon Scheduling**:
  - In `HwschSchedulerCmd` (`Ring 0`, `CMD_TYPE_2`), `schedule_cmd_ring_id = 0` (`HWSCH_RING_BEACON`):
    - **SW-triggered mode (recommended for initial TX-Stage 1 bring-up)**: set `start_time_reference = 0` (immediate) and submit from `poll_ota_tx_rx()` once per `102.4 ms` (note: read `WMAC + 0x2c538` 1 MHz cycle counter rather than a fixed loop iteration count so the beacon interval is an exact `102,400 µs` regardless of Q6 poll load!).
    - **Hardware TBTT-gated mode (for low-jitter AP operation)**: set `start_time_reference = TSF1` and `bo_or_response_setting = PIFS/no-backoff`, and re-arm Ring 0 on each `HWSCH` status-ring `FES_STATUS_END` (or `TSF1` pre-TBTT tick).
    - **Mandatory 802.11 Beacon Frame Fields**: set `TXPCU` TSF-auto-insert flag in `PCU_PPDU_SETUP_START` (`insert_timestamp = 1`, `timestamp_offset = 24`) so hardware stamps live 64-bit TSF into bytes `[24..31]` of the Beacon body on-the-fly!

#### C. `WMI_MGMT_TX_SEND_CMDID (0x7008)` -> `HWSCH` -> `WMI_MGMT_TX_COMPLETION_EVENTID (0x7006)`
**CRITICAL BUG IN CURRENT `firmware/q6-fw/src/htc_wmi_htt.rs:1459..1499`**:
In Linux `ath11k` (`ath11k_wmi_mgmt_send`), `WMI_MGMT_TX_SEND_CMDID` wire layout is:
- **TLV 1 (`WMI_TAG_MGMT_TX_SEND_CMD = 0x01a6`, 4 + 32 = 36 B at `tlv_stream + 0x00`)**:
  | `tlv_stream` Offset | Field | Meaning |
  |---:|---|---|
  | `+0x04` | `vdev_id` | Target VDEV |
  | `+0x08` | `desc_id` | Host IDR cookie returned in `WMI_MGMT_TX_COMPLETION_EVENTID` |
  | `+0x0c` | `chanfreq` | Channel freq MHz (0 = current VDEV channel) |
  | **`+0x10`** | **`paddr_lo`** | **Host DDR physical address (low 32 bits) of FULL 802.11 frame!** |
  | **`+0x14`** | **`paddr_hi`** | **Host DDR physical address (high 32 bits)** |
  | **`+0x18`** | **`frame_len`** | **TRUE 802.11 frame length (e.g., 180–400 B for `Probe Resp` / `Assoc Resp` / `EAPOL`)!** |
  | `+0x1c` | `buf_len` | Inline preview length (`min(frame_len, 64)` — **ONLY 64 BYTES!**) |
  | `+0x20` | `tx_params_valid` | Optional TLV 3 flag |
- **TLV 2 (`WMI_TAG_ARRAY_BYTE = 0x0011`, at `tlv_stream + 0x24`)**: ONLY the first `<= 64` bytes of the frame!

**Required Fix (Safe Zero-UAF Design)**:
1. Parse `paddr_lo = read_u32_le(tlv_stream, 0x10)`, `paddr_hi = read_u32_le(tlv_stream, 0x14)`, and `frame_len = read_u32_le(tlv_stream, 0x18)`!
2. If `paddr_lo != 0 && paddr_hi == 0 && frame_len > buf_len && frame_len <= 2048`:
   - Invalidate Q6 D-cache lines covering `paddr_lo..paddr_lo + frame_len` (or read via uncached alias) and **copy all `frame_len` bytes** from `paddr_lo` into Q6's `MGMT_TX_FRAME_DDR_BASE` (with a **ring of ≥ 8 slots** rather than 1 slot per MAC, so rapid `Probe Resp` + `Auth` + `Assoc Resp` bursts do not overwrite an in-flight frame!).
3. Submit the full `frame_len` buffer to **`HWSCH` Ring 1 (`HWSCH_RING_MGMT`)** (`no_ack = (ra_mac[0] & 1) != 0`; legacy rate `1 Mbps` CCK / `6 Mbps` OFDM for 5 GHz).
4. **Completion**: Because we copied the frame out of Host DDR into Q6's private `MGMT_TX_FRAME_DDR_BASE` slot, returning `WMI_MGMT_TX_COMPLETION_EVENTID (0x7006, tag 0x01a7)` will **not** cause a Host `dma_unmap` UAF — **HOWEVER**, for true 802.11 Auth/Assoc/EAPOL retry semantics in `hostapd`, enqueue `(desc_id, pdev_id, fes_id)` in a small 16-entry pending table and emit `WMI_MGMT_TX_COMPLETION_EVENTID` when `HWSCH` status ring (`TLV_FES_STATUS_END`) reports `tx_ok` (`status = 0`) vs `no_ack` (`status = 1`)!
5. **Companion `WMI_MGMT_RX_EVENTID (0x7001)` Check (`htc_wmi_htt.rs:1293..1309`)**:
   - Double-check against `ath11k.ko` (`docs/ipq8074-lmac-umac-re.md` §4.12):
     - `+0x00` MUST be **`freq_mhz`** (`2412` / `5180`, NOT IEEE channel `1` / `36`!)
     - `+0x3c` MUST be **`band`** (`0 = 2G`, `1 = 5G`, NOT `pdev_id`!)
     - `+0x40` MUST be **`pdev_id`** (`1 = 5G`, `2 = 2G`, NOT `freq_mhz`!)

---

## 3. Host ↔ WCSS Data Plane (`TCL`/`TQM`/`WBM`/`REO`/`RXDMA0`/`RXOLE`/`TXOLE`/`CRYPTO` + `nss-wifi-drv` `wifili`)

### 3.1 Exact Ownership Split: Linux `ath11k` + `nss-wifi-drv` (`wifili`) vs Q6 Firmware

On OpenWrt / IPQ8074 with **`nss-wifi-drv` (`wifili`)** active (`#170` confirms `nss-wifi-drv: Wi-Fi data plane restarted`), Host/NSS directly owns and MMIO-programs the UMAC host-facing SRNGs, while **Q6 firmware MUST initialize all UMAC internal cross-links, LMAC `RXDMA0/1` rings, `TCL` AST, `TQM` flow/MPDU queues, `REO` `QDESC_LUT`, and `CRYPTO` peer key tables**:

| Engine / Ring | Who Allocates DDR & Writes SRNG Base/Size | Who Configures Routing / Peer State | Notes |
|---|---|---|---|
| `TCL_DATA 0..2`, `TCL_CMD`, `TCL_STATUS` | **Linux `ath11k` / `nss-wifi-drv`** | **Q6**: `TCL` AST (`+0x0864..70`), `VDEV_MAP`, `TCL_ENABLE` (`+0x0014/+0x0028`) | Host/NSS writes `TCL_DATA_CMD` descriptors directly to `TCL_DATA` HP |
| `WBM2SW_RELEASE 0..3`, `WBM_IDLE_LINK`, `WBM_RELEASE` | **Linux `ath11k` / `nss-wifi-drv`** | **Q6**: `WBM` global enable (`+0x0000..10`), `TCL2TQM`/`TQM2WBM`/`REO2WBM` cross-links | TX completions (`WBM2SW 0..2`) & RX err (`WBM2SW 3`) return to Host/NSS |
| `REO2SW 1..3`, `REO_EXCEPTION`, `REO_CMD`, `REO_STATUS` | **Linux `ath11k` / `nss-wifi-drv`** | **Q6**: `REO` global enable (`+0x0000`), **`QDESC_LUT`** (`WMI_PEER_REORDER_QUEUE_SETUP`) | RX data MSDUs flow `RXDMA0 -> REO -> REO2SW -> wifili -> br-lan` |
| **`RXDMA0` `REMOTE_PKT_BUF` / `REO_DEST` / `HOST_DEST`** | **Linux `ath11k` / `nss-wifi-drv`** (sends paddr via **`HTT_H2T_SRING_SETUP`**!) | **Q6** programs **ALL** LMAC `RXDMA0`/`RXDMA1` SRNG MMIO regs + **`RX_RING_SELECTION_CFG`**! | **Host NEVER touches LMAC `RXDMA0/1` MMIO directly!** |
| **`RXDMA0` `LOCAL_PKT` / `FW_DEST`** | **Q6** (private DDR pool `0x4b98_0000`) | **Q6** (routes 802.11 Mgmt -> Q6 -> `WMI_MGMT_RX_EVENTID`) | **MUST coexist** with Host `REMOTE_PKT`/`REO_DEST`! |
| `TQM` `TX_MSDU_FLOW` / `TX_MPDU_QUEUE` | **Q6** (per-peer/per-TID in Q6 DDR) | **Q6** (`WMI_PEER_CREATE` / `WMI_PEER_ASSOC` + `TQM` init `+0x0000/+0x046c/+0x04e0/+0x0530`) | `TCL` looks up `TX_MSDU_FLOW` via `AST` -> feeds `TQM` -> `TXDMA`/`HWSCH` |
| `CRYPTO` / `RXOLE` / `TXOLE` `HwPeerEntry` | **Q6** (`PEER_TABLE_DDR_BASE`) | **Q6** (`WMI_VDEV_INSTALL_KEY` + key-cache flush `+0x0020`) | Hardware AES-CCMP-128 / GCMP-256 encap & decap |

---

### 3.2 Exact `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` Wire Layout & Stock Dispatch (`0x4b1fbd50..0x4b1fc100`)

Disassembled directly from `htt_tgt_sring_setup` (`0x4b1fbd50..0x4b1fc100`):

#### Complete 52-Byte Wire Layout (`payload[0..52]`)

| Byte Offset | Width | Field | Stock Action (`0x4b1fbd50..0x4b1fc0b0`) |
|---:|---:|---|---|
| `+0x00` | `u8` | `msg_type` | `0x0b` (`HTT_H2T_MSG_TYPE_SRING_SETUP`) |
| `+0x01` | `u8` | `pdev_id` | `1 = WMAC0 (5G)`, `2 = WMAC1 (2.4G)` (`0` defaults to `WMAC0`) |
| `+0x02` | `u8` | **`ring_type`** | Dispatched via 15-entry jump table `0x4b4365bc` (see table below!) |
| `+0x03` | `u8` | **`ring_id`** | LMAC ring ID within `ring_type` |
| `+0x04..+0x0b` | `u64` | **`ring_base_addr`** | 64-bit physical base address of Host/NSS SRNG DDR (`memd(r18+#0x48)`) |
| `+0x0c..+0x0d` | `u16` | **`ring_size`** | Total ring size in **32-bit dwords** (`entry_count = ring_size / entry_size`) |
| `+0x0e` | `u8` | **`entry_size`** | Descriptor size in **32-bit dwords** (e.g., `2` for Buf, `8` for Dest/Status) |
| `+0x0f` | `u8` | `ring_misc_cfg` | `[5:0]` swap/prefetch/DMA flags (`insert(r3, 6, 0)` into `r18+#0x6c`) |
| **`+0x10..+0x17`** | **`u64`** | **`head_off32_remote_addr`** | **Host/NSS HP shadow writeback paddr** (`memd(r18+#0x50)`) |
| **`+0x18..+0x1f`** | **`u64`** | **`tail_off32_remote_addr`** | **Host/NSS TP shadow writeback paddr** (`memd(r18+#0x58)`) |
| `+0x20..+0x27` | `u64` | `ring_msi_addr` | MSI interrupt write address (`memd(r18+#0x60)`, `0` on AHB IPQ8074) |
| `+0x28..+0x2b` | `u32` | `ring_msi_data` | MSI payload (`memw(r18+#0x68)`) |
| `+0x2c..+0x2d` | `u16` | `intr_timer_thres_us` | Interrupt coalescing timer (`r18+#0x70 [15:1]`) |
| `+0x2e..+0x2f` | `u16` | `intr_batch_cntr_thres` | Batch threshold in entries (`r18+#0x70 [31:17]`) |
| `+0x30..+0x31` | `u16` | `low_threshold` | Source-ring low-watermark refill IRQ threshold (`memh(r18+#0x74)`) |
| `+0x32..+0x33` | `u16` | `ring_misc_cfg_2` | `byte +0x32 [1:0]` -> `r18+#0x6c [7:6]`; `word +0x30 bit[19]` -> `r18+#0x80` |

> **Bug in `htc_wmi_htt.rs:1932..1943`**: It swaps `ring_id` (`+0x02`) and `ring_type` (`+0x03`)! Look at `0x4b1fbe24`: `r2 = memub(r16+#0x2)` is used as the jump-table index (`0..14`), whereas `htc_wmi_htt.rs:1933..1934` decoded `ring_id = (d0 >> 16)` (byte `+0x02`) and `ring_type = (d0 >> 24)` (byte `+0x03`)! Verify against Linux `ath11k` `htt_srng_setup_cmd` (`info0`: `bits[7:0]=msg_type`, `bits[15:8]=pdev_id`, **`bits[23:16]=ring_type`**, **`bits[31:24]=ring_id`**) — **`htc_wmi_htt.rs` has `ring_id` and `ring_type` SWAPPED!**

#### Stock Jump Table (`0x4b4365bc`, `ring_type` = byte `+0x02`)

| `ring_type` | Target VA | Internal `id_type` (`r18+#0x4`) | Internal `flags` (`r18+#0x10`) | Linux `ath11k` / `nss-wifi-drv` LMAC Ring |
|---:|---:|---:|---:|---|
| **`0`** | `0x4b1fbe38` | `2` | `0x0a` | `HTT_HW_TO_SW_RING` (`RXDMA0` **`REO_DEST` / `HOST_DEST`**) |
| **`1`** | `0x4b1fbe44` | `4` | `0x0a` | `HTT_SW_TO_HW_RING` (`RXDMA0` **`REMOTE_PKT_BUF`** — Host/NSS RX refill!) |
| **`2`** | `0x4b1fbe50` | `5` | `0x0a` | `HTT_SW_TO_SW_RING` (`RXDMA1` **`MONITOR_BUF`**) |
| **`3`** | `0x4b1fbe5c` | `6` | `0x0a` | `RXDMA1` **`MONITOR_DEST`** |
| **`4`** | `0x4b1fbe68` | `1` | `0x12` | `RXDMA1` **`MONITOR_STATUS`** |
| **`5`** | `0x4b1fbe80` | `3` | `0x22` | `RXDMA0` **`HOST_DEST`** (direct host RX dest) |
| **`6`** | `0x4b1fbe8c` | `2` | `0x22` | `RXDMA0` **`REO_DEST`** (or alternate MAC dest) |
| **`7`** | `0x4b1fbe74` | `2` | `0x12` | `RXDMA` **`MONITOR_BUF_2`** |
| **`14`** | `0x4b1fbe98` | `1` | `0x22` | `TXDMA` / `RXDMA` auxiliary status ring |

#### Safe Coexistence: Q6 `LOCAL_PKT`/`FW_DEST` (Mgmt) + Host/NSS `REMOTE_PKT`/`REO_DEST` (Data)
When `HTT_H2T_SRING_SETUP` configures `REMOTE_PKT_BUF` (Host/NSS RX buffer pool), **DO NOT** overwrite Q6's `LOCAL_PKT` (`ring_id=1`) or `FW_DEST` (`ring_id=0`) registers! Instead:
1. Program the Host's `REMOTE_PKT_BUF` SRNG base, size, entry size, **both** HP/TP shadow writeback addresses (`+0x10` & `+0x18`), and low threshold (`+0x30`) into `RXDMA0`'s `REMOTE_PKT_BUF` aperture.
2. In `RXDMA0` routing control (`RXDMA0 + 0x0400..0x0440`):
   - Keep **Management frames (`type == 0`)** routed to **`FW_DEST` + `LOCAL_PKT`** (so Q6 continues delivering Probe Req / Auth / Assoc Req via `WMI_MGMT_RX_EVENTID` to `hostapd`!).
   - Route **Data frames (`type == 2`, incl. EAPOL / QoS Data)** to **`REO_DEST` + `REMOTE_PKT_BUF`** (and non-REO exceptions to `HOST_DEST` / `REO_EXCEPTION`), so `RXDMA0` DMAs received 802.11 Data frames directly into Host/NSS `sk_buff` buffers and pushes `RX_MPDU_INFO` descriptors to `REO` -> `REO2SW` -> `nss-wifi-drv` `wifili`!

---

### 3.3 Exact `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG (0x0c)` Decoding (`0x4b1fca98..0x4b1fce64`)

Disassembled directly from `ring_selection_cfg` (`0x4b1fca98..0x4b1fce64`). Currently a NO-OP in `htc_wmi_htt.rs:1967`!

| Byte Offset | Width | Field | Hardware Target (`0x4b1fcb38..0x4b1fce60`) |
|---:|---:|---|---|
| `+0x00` | `u8` | `msg_type` | `0x0c` (`HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG`) |
| `+0x01` | `u8` | `pdev_id` | `1 = WMAC0`, `2 = WMAC1` |
| `+0x02` | `u8` | `ring_type` | `0 -> id 2`, `1 -> id 4`, `2 -> id 5` (must be `<= 6`) |
| `+0x03` | `u8` | `flags` | `bit[0]` = `rx_offset_valid`, `bit[1]` = `rx_drop_thresh_valid`, `bit[2]` = `tlv_offset_valid`, `bit[3]` = `rx_pkt_tlv_valid` |
| `+0x04..+0x07` | `u32` | `ring_id` / `buf_size` | `[15:0] = rx_buf_size` (`r18+#0x08`), `bit[27] = status_tlv_en` (`r18+#0x44`) |
| `+0x08..+0x0b` | `u32` | `pkt_type_en_flags0` | Filter-in bitmask for **MGMT** subtypes (Beacon, Probe, Auth, Assoc, Action) |
| `+0x0c..+0x0f` | `u32` | `pkt_type_en_flags1` | Filter-in bitmask for **CTRL** subtypes (BAR, BA, PS-Poll, RTS/CTS, ACK) |
| `+0x10..+0x13` | `u32` | `pkt_type_en_flags2` | Filter-in bitmask for **DATA** subtypes (Data, QoS Data, Null, EAPOL) |
| `+0x14..+0x17` | `u32` | `pkt_type_en_flags3` | Filter-in bitmask for multicast/broadcast/monitor |
| **`+0x18..+0x1b`** | **`u32`** | **`rx_filter_tlv`** | **CRITICAL**: When `ring_type == 0`, stock maps bits of byte `+0x18` directly into **`RXDMA0 + 0x0434`** (`0x4b1fcda4..0x4b1fce44`):<br>• `in bit[7]` -> `reg bit[0]` (`RX_ATTENTION`)<br>• `in bit[0]` -> `reg bit[1]` (`RX_MPDU_START`)<br>• `in bit[1]` -> `reg bit[2]` (`RX_MSDU_START`)<br>• `in bit[3]` -> `reg bit[3]` (`RX_MSDU_END`)<br>• `in bit[4]` -> `reg bit[4]` (`RX_MPDU_END`)<br>• `in bit[5]` -> `reg bit[5]` (`RX_HEADER`)<br>• `in bit[2]` -> `reg bit[6]` (`RX_PACKET` payload) |
| `+0x1c..+0x29` | `7×u16` | **Host TLV Offsets** | Exact byte offsets (in dwords) where Linux `ath11k` / `nss-wifi-drv` expects each TLV inside each RX buffer (`rx_packet_offset`, `rx_header_offset`, `rx_mpdu_start_offset`, `rx_msdu_end_offset`, `rx_attention_offset`, `rx_mpdu_end_offset`, `rx_msdu_start_offset`) |
| `+0x2c..+0x2d` | `u16` | `rx_drop_threshold` | Low-buffer drop threshold (`[9:0]`) |

> **Why this is mandatory for `ath11k` / `nss-wifi-drv`**: Linux `ath11k` (`ath11k_dp_rx_process`) and NSS `wifili` read `hal_rx_desc` TLVs (`rx_msdu_start`, `rx_msdu_end`, `rx_mpdu_start`, `rx_attention`, `rx_hdr_status`, and payload start) at the **exact fixed offsets** they request in `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG`. If `RXDMA0 + 0x0434` and the TLV offset registers are left at reset defaults, `ath11k` parses garbage `msdu_len` / `peer_id` / `decap_type` and drops 100% of RX data frames!

---

### 3.4 Peer Lifecycle: `AST`, `PEER_MAP2`, `TQM` Flow/MPDU Queues, & `WMI_PEER_REORDER_QUEUE_SETUP`

#### 1. `WMI_PEER_CREATE_CMDID` -> `TCL` AST + `HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e)`
- Allocate unique `sw_peer_id` (`1..63`), `hw_peer_id = sw_peer_id` (`ast_idx`), and `ast_hash` (computed via `TCL` Toeplitz/CRC hash over 6-byte `peer_mac` with `TCL + 0x0870` `AST_HASH_SEED`, or linear slot if hash bypass/direct lookup is configured).
- Write the 16-byte `AST` entry at `AST_DDR_BASE + ast_idx * 16`:
  - `word0`: `mac[0..3]`
  - `word1`: `mac[4..5] | (vdev_id << 16) | (1 << 24 /* valid */)`
  - `word2`: `sw_peer_id | (hw_peer_id << 16)`
  - `word3`: `flow_table_base_idx` (maps directly into `TQM` `TX_MSDU_FLOW` array for this peer!)
- Emit **`HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e)`** on `CE1`:
  - `word0`: `0x1e | (vdev_id << 8) | (sw_peer_id << 16)`
  - `word1`: `mac[0..3]`
  - `word2`: `mac[4..5] | (ast_hash << 16)`
  - `word3`: **`hw_peer_id & 0x0fff`** *(already fixed in `htc_wmi_htt.rs:1664`!)*
  - `word4`: `0`

#### 2. `WMI_PEER_ASSOC_CMDID` -> Per-Peer `TQM` `TX_MSDU_FLOW` & `TX_MPDU_QUEUE` Setup
Verified from `tqm_qdesc_setup` (`0x4b2298b0..0x4b229a00`):
- For each associated STA (`sw_peer_id`), Q6 allocates a contiguous block in Q6 uncached DDR (e.g., `0x4b99_0000 + sw_peer_id * 4096`):
  - **16 × `TX_MSDU_FLOW` descriptors** (`128` B each, TID `0..15`): `descriptor_valid = 1`, `sw_peer_id`, `tid`, `flow_valid = 1`, `drop_rule = 0`, `tx_flow_number = (sw_peer_id << 4) | tid`, linked to the peer's `TX_MPDU_QUEUE` paddr.
  - **16 × `TX_MPDU_QUEUE` descriptors** (`128` B each, TID `0..15`): `descriptor_valid = 1`, `sw_peer_id`, `tid`, `pn_check_needed`, `sn = 0`, `ba_window_size = 64` (or `256` for HE), `queue_head/tail = NULL`.
- Point `TCL` `TX_MSDU_FLOW` lookup (`AST` entry / `TQM` `FLOW_QUEUE_CACHE`) at the peer's `TX_MSDU_FLOW[tid]` physical address so when Linux `ath11k` / `nss-wifi-drv` posts a **`TCL_DATA_CMD`** (with `search_index = ast_idx`, `tid`, `buf_addr_info = skb_dma_paddr`, `data_len`, `encap_type = ETHERNET`, `l3/l4_csum_en`), **`TCL` automatically resolves `ast_idx -> TX_MSDU_FLOW[tid]` -> enqueues into `TQM` -> triggers `TXDMA`/`HWSCH` -> transmits OTA -> releases `WBM_RELEASE_RING` back to `WBM2SW`!**

#### 3. `WMI_PEER_REORDER_QUEUE_SETUP_CMDID (0x0000_600b)` -> `REO` `RX_REO_QUEUE` Binding
**Currently missing from `htc_wmi_htt.rs`!**
- **Command ID**: `0x0000_600b` (`WMI_PEER_REORDER_QUEUE_SETUP_CMDID`), **TLV 1 (`0x02a0`, len = 36 B)**:
  | Body Offset | Field | Meaning |
  |---:|---|---|
  | `+0x00` | `vdev_id` | VDEV ID |
  | `+0x04..+0x0b` | `peer_macaddr` | 6-byte STA MAC + 2B pad |
  | `+0x0c` | `tid` | TID `0..15` (`16` = non-QoS) |
  | **`+0x10`** | **`queue_ptr_lo`** | **Host DDR physical address (low 32 bits) of Linux `hal_rx_reo_queue` (`RX_REO_QUEUE`)!** |
  | **`+0x14`** | **`queue_ptr_hi`** | **Host DDR physical address (high 32 bits)** |
  | `+0x18` | `ba_window_size_valid` | `1` if `ba_window_size` valid |
  | `+0x1c` | `ba_window_size` | Block-Ack reorder window (`64` / `256`) |
  | `+0x20` | `retrans_count` | Retry / timeout config |
- **Required Q6 Hardware Action**:
  1. Look up `hw_peer_id` (`ast_idx`) from `(vdev_id, peer_macaddr)`.
  2. Write `((queue_ptr_lo >> 8) | (valid << 0))` (per `REO` `QDESC_LUT` entry format) into **`REO` `QDESC_LUT[hw_peer_id * 17 + tid]`** (programmed via `ReoController::configure_qdesc_lut` at `REO + 0x0048..0x0054`) AND update the peer's `RXOLE` `HwPeerEntry` `reo_qdesc_addr[tid]` pointer.
  3. Flush `REO` QDESC cache (or let `ath11k` send `REO_CMD_UPDATE_RX_REO_QUEUE` via Host `REO_CMD` ring, which `ath11k` already does right after `WMI_PEER_REORDER_QUEUE_SETUP`!).

---

### 3.5 `WMI_VDEV_INSTALL_KEY_CMDID (0x500a)` & `CRYPTO` `HwPeerEntry` (CCMP-128 / GCMP-256)

When `hostapd` completes the 4-way WPA2-PSK (CCMP-128) or WPA3-SAE (GCMP-256 / CCMP-128) handshake, Linux sends `WMI_VDEV_INSTALL_KEY_CMDID (0x500a)` (`key_cipher`: `0 = NONE`, `2 = TKIP`, `3 = AES-CCMP-128`, `9 = AES-GCMP-128`, `10 = AES-GCMP-256`; `key_flags bit[0] = 1` pairwise PTK, `0` group GTK).

**Missing Hardware Binding in `radio_hw.rs:2620..2657`**:
1. `radio_hw::on_install_key` writes the 128-byte `HwPeerEntry` into `PEER_TABLE_DDR_BASE + slot * 128` (`0x4b95_8000`), and calls `crypto.flush_key_cache(16)` (`CRYPTO + 0x0020`), **but NEVER wrote `PEER_TABLE_DDR_BASE` (`0x4b95_8000`) into the `CRYPTO` / `RXOLE` / `TXOLE` peer-table base address registers during `init_lmac_instance`!**
2. **Required Fix**:
   - During `init_lmac_instance` (for both `WMAC0` and `WMAC1`):
     - Program `PEER_TABLE_DDR_BASE` (`0x4b95_8000`) + `entry_stride = 128` into `RXOLE`, `TXOLE`, and `CRYPTO` peer-entry table base registers (verified in `docs/ipq8074-lmac-umac-re.md` §3.4/§3.5).
     - Keep `CRYPTO` global bypass = `false` (`crypto.configure_global(io, false, 0x0001_0000)`), because per-peer `HwPeerEntry.cipher_type == 0 (Open)` naturally passes unencrypted Management / EAPOL / Open frames without touching crypto!
   - During `on_install_key`:
     - **DO NOT overwrite** an existing `HwPeerEntry` with `HwPeerEntry::new_open(...)` (`radio_hw.rs:2634` BUG!) — doing so wipes out the PTK when installing the GTK (or wipes out key slot 0 when installing key slot 1 during rekey)! Read-modify-write the existing `HwPeerEntry` in place, update only the requested `(pairwise/group, key_idx, cipher, key_bytes[0..32], reset PN=0)`, issue `smem::mem_barrier()`, and flush `CRYPTO` key cache (`+0x0020`)!

---

### 3.6 End-to-End Packet Walk (`br-lan` DHCP / ICMP / TCP / UDP) & Staged Verification Gates

```
[RX Data Path: Phone -> AP -> br-lan]
  OTA 802.11 QoS Data (CCMP-128 / GCMP-256)
    -> QCN5054 (PHYA1) / QCN5024 (PHYB) -> RXTD/DEMFRONT -> AMPI -> WMAC0/1 RXPCU
    -> CRYPTO (HwPeerEntry decrypts via ast_idx) -> RXOLE (802.11->802.3 decap + RSS Toeplitz)
    -> RXDMA0 (data -> REMOTE_PKT_BUF skb + REO_DEST; mgmt -> LOCAL_PKT + FW_DEST -> Q6 WMI_MGMT_RX)
    -> REO (QDESC_LUT -> Host RX_REO_QUEUE reorder -> REO2SW 1..3)
    -> Linux ath11k / nss-wifi-drv wifili -> br-lan (dnsmasq DHCP / ping / iperf3)

[TX Data Path: br-lan -> AP -> Phone]
  br-lan -> nss-wifi-drv wifili / ath11k_dp_tx
    -> Host writes TCL_DATA_CMD (ast_idx, tid, skb_paddr, ETHERNET) to TCL_DATA 0..2 HP
    -> TCL (AST lookup -> sw_peer_id -> TX_MSDU_FLOW[tid])
    -> TQM (MPDU aggregation -> TX_MPDU_QUEUE[tid] -> TQM2LMAC / TXDMA)
    -> HWSCH -> TXOLE (802.3->802.11 encap) -> CRYPTO (HwPeerEntry encrypt) -> TXPCU
    -> AMPI -> PHYA0+PHYA1 / PHYB (TXFD/TXTD/PHYRF OLPC 10..18 dBm -> QCN5054/QCN5024 PA) -> OTA!
    -> TQM2WBM -> WBM2SW_RELEASE 0..2 -> ath11k / wifili frees sk_buff
```

#### Ordered Bring-Up & Safety Verification Gates
1. **Gate 1 (5 GHz Passive RX on `PHYA1`)**: Bring up `PHYA1` clocks/reset (`WCMN` `DOMAIN_A1`, `WMAC2` untouched) -> verify `PHYA1 + 0x1c8004 != 0xdeadc0de` -> load §1.2 BB INI on `PHYA0`+`PHYA1` & §1.3 RX-only RFA INI on `PHYA1` -> lock 5250 MHz synth (`+0x1d6024 bit[14]==1`) -> verify live 5 GHz NFCal & Probe Req capture (`WMI_MGMT_RX` with fixed `+0x00/+0x3c/+0x40`).
2. **Gate 2 (TX-Stage 1 — 1-Chain `10 dBm` Beacon)**: Load §2.3 `TXTD`/`TXFD` + `PHYRF` OLPC (`20` half-dB) + CH0 RFA PA ramp (`+0x1d4008 = 0x01`) -> release `+0x1a1b4c = 0` -> verify `WMAC + 0x2c528` (`TX_FRAME`) increments at `~10 Hz`, Beacon visible on Wi-Fi scanner, thermals `< 55 °C`.
3. **Gate 3 (Full Mgmt Handshake)**: Fix `WMI_MGMT_TX_SEND_CMDID` full `paddr_lo` (`frame_len`) copy -> associate a real Open-security STA (Probe Req/Resp -> Auth -> Assoc Req/Resp) -> verify `hostapd` logs `AP-STA-CONNECTED`.
4. **Gate 4 (Open Data Plane — DHCP & Ping)**: Fix `HTT_H2T_SRING_SETUP` (`ring_type`/`ring_id` swap + full 52B fields), implement `RX_RING_SELECTION_CFG` (`RXDMA0 + 0x0434`), handle `WMI_PEER_REORDER_QUEUE_SETUP`, allocate `TCL` AST + `TQM` `TX_MSDU_FLOW`/`TX_MPDU_QUEUE` -> verify STA obtains DHCP lease from `br-lan` `dnsmasq` and passes `ping` / `iperf3`.
5. **Gate 5 (WPA2/WPA3 Crypto + 4×4 TX-Stage 3)**: Bind `PEER_TABLE_DDR_BASE` into `CRYPTO`/`RXOLE`/`TXOLE`, fix `on_install_key` RMW -> verify CCMP-128 / GCMP-256 encrypted DHCP + TCP/UDP -> step chainmask `0x01 -> 0x0f` (`10..18 dBm`) while monitoring WCSS thermals `< 65 °C`.
