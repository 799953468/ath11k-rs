# Qualcomm IPQ8074 (Hawkeye hw2.0) WCSS Hardware Register Map, M3 Architecture & BDF Binary Schema

This hardware reference manual documents the verified physical MMIO register map (`0x0c00_0000..0x0dff_ffff`), Copy Engine (`CE0..CE11`) & HAL SRNG ring register interfaces, LMAC/PHY/RFA/Clock/Power blocks, Cortex-M3 (`m3_fw.elf`) subsystem role and Q6-M3 IPC protocol, Linux `ath11k` / NSS (`wifili`) offload contracts, and the real 128 KiB BDF binary TLV schema for **Qualcomm IPQ8074 (Hawkeye hw2.0 / QNAP 301w)**.

All addresses and structures below were extracted directly via static binary analysis of the real unpacked IPQ8074 hw2.0 firmware artifacts and cross-referenced against mainline Linux `drivers/net/wireless/ath/ath11k/` and OpenWrt `qca-nss-drv` / `ath11k_nss`:

- **Q6 Hexagon v55 ELF**: [q6_fw.elf](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf) (`5,098,272` B, `WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1`, variant `8074.wlanfw.eval_v2Q`)
- **M3 Cortex-M3 ELF**: [m3_fw.elf](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf) (`335,872` B ELF wrapping a `327,680` B ARMv7-M Thumb-2 image)
- **IPQ8074 BDF Blobs**: [unpacked/IPQ8074/hw2.0/board/](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/board/board-manifest.json) (`11` boards, `131,072` B each: `528`, `529`, `531`, `534`, `656`, `657`, `658`, `659`, `660`, `255`, `255,variant=Yuncore-AX880`)

---

## 1. Static Binary Analysis Findings & Q6 Virtual-to-Physical Map

### 1.1 Discovery of Embedded Qualcomm DAL `HWIOBaseMap`

Static analysis of `q6_fw.elf` segment 5 (`.data`, VMA `0x4b508000`) located Qualcomm's complete runtime **DAL HWIO base table (`HWIOBaseMap`)** at `0x4b508d30` (`27` top-level SoC peripheral regions, `20`-byte entries `{ const char *szName, u32 nPhysAddr, u32 nSize, u32 nVirtAddr, const HWIOSubBase *pSubBases }`).

The `WCSS_WCSS` entry at `0x4b508f38` points to a sub-block table at `0x4b5095d8` containing **365 named IPQ8074 WCSS hardware sub-blocks** (`12`-byte entries `{ const char *szName, u32 nOffset, u32 nSize }`). Disassembly of all `804,966` Hexagon instructions in `q6_fw.elf` (segments 2 & 3 via `llvm-objdump`) additionally extracted **776 unique exact 32-bit `##imm` MMIO addresses** (from `immext` pairs) validating how Q6 accesses each block at runtime.

> [!IMPORTANT]
> **Critical Correction vs. Legacy Assumptions**: On IPQ8074 (Hawkeye hw2.0), the UMAC data-path engines (`CE0..CE11`, `WBM`, `REO`, `TQM`, `UMCMN`, `TCL`) live at **`0x0ca0_0000..0x0ca4_cfff`** (`WCSS + 0x00a0_0000`), **NOT** at `0x0c24_0000`. Physical `0x0c20_0000..0x0c28_ffff` is **`MPSS_TOP_MPSS`** (the UMAC Cortex-M3 512 KiB PDMEM + PCSS control block).

### 1.2 IPQ8074 Q6 QURT MMIO Virtual-to-Physical Translation Table

Q6 QURT maps the 32 MiB WCSS aperture and SoC peripherals to fixed static virtual addresses (`virt = phys - base_phys + base_virt`):

| Top-Level DAL Region | Physical Base | Size | Q6 QURT VA | Role / Relevance to Q6 Firmware |
|---|---:|---:|---:|---|
| `PCNOC_0..9_BUS_TIMEOUT` | `0x0002_3000..0x0002_c000` | `0x1000` ea | `0xe002_3000..` | PCNoC bus timeout monitors |
| `SPDM_WRAPPER_TOP` | `0x0004_0000` | `0x0000_5000` | `0xe0a4_0000` | System Performance & Debug Monitor |
| `SECURITY_CONTROL` | `0x000a_0000` | `0x0001_0000` | `0xe0ba_0000` | QFPROM fuses / chip ID / security config |
| `PRNG_PRNG_TOP` | `0x000e_4000` | `0x0000_1000` | `0xe0ce_4000` | Hardware PRNG (`PRNG_EE3`) |
| `MPM2_MPM` | `0x004a_0000` | `0x0001_0000` | `0xe14a_0000` | Always-on sleep timer (`MPM2_SLP_CNTR 0x004a_3000`), `TSENS`, `QTIMR` |
| `CRYPTO0_CRYPTO_TOP` | `0x0070_0000` | `0x0004_0000` | `0xe170_0000` | SoC CE/Crypto BAM (`0x0070_4000`) & engine (`0x0073_a000`) |
| `TLMM` | `0x0100_0000` | `0x0040_0000` | `0xe180_0000` | GPIO / RFFE / BLSP pinmux (`0x0100_000c` accessed by Q6) |
| `CLK_CTL` (`GCC_CLK_CTL_REG`) | `0x0180_0000` | `0x0010_0000` | `0xe1c0_0000` | Global Clock Controller (`0x0183_a000` WCSS/Q6SS CBCR accessed by Q6) |
| `CORE_TOP_CSR` (`TCSR`) | `0x0190_0000` | `0x0010_0000` | `0xe1d0_0000` | `TCSR_MUTEX` (`0x0190_5000`, SMEM HW spinlocks), `TCSR_REGS` (`0x0193_7000`; Q6 polls `0x0193_d008`/`0x0193_d408`) |
| `PMIC_ARB` | `0x0200_0000` | `0x01c0_0000` | `0xe200_0000` | SPMI PMIC Arbiter |
| `QDSS_APB` / `AHB` / `WRAPPER` | `0x0600_0000` | `0x0018_0000` | `0xe400_0000` | CoreSight STM/ETR/ETB/CTI trace |
| `BLSP1_BLSP` | `0x0788_0000` | `0x0004_0000` | `0xe438_0000` | UART0..5 (`0x078a_f000..0x078b_4000`), QUP0..5 SPI/I2C (`0x078b_5000..0x078b_a000`) |
| **`WCSS_WCSS`** | **`0x0c00_0000`** | **`0x0200_0000`** | **`0xe500_0000`** | **Complete 32 MiB WCSS Wi-Fi 6 Subsystem (all 365 sub-blocks)** |

*(Note: APCS IPC / SMP2P / GIC outbound doorbells are configured via QURT DAL devcfg / `0x0b11_1008` in APCS space, while SMEM lives in reserved DDR at `0x4ab0_0000`.)*

---

## 2. Complete IPQ8074 WCSS Top-Level MMIO Map (`0x0c00_0000..0x0dff_ffff`)

All offsets below are relative to `WCSS_BASE = 0x0c00_0000` (APPS AHB `reg = <0x0c000000 0x01000000>` / Q6 VA `0xe500_0000`):

| Physical Base | WCSS Offset | Size | Q6 VA | DAL HWIO Block Name | Subsystem / Functional Role |
|---|---:|---:|---|---|---|
| `0x0c00_8000` | `+0x0008_000` | `0x0000_00a0` | `0xe500_8000` | `WCSS_ECAHB` | External AHB bridge CSR |
| `0x0c00_9000` | `+0x0009_000` | `0x0000_1000` | `0xe500_9000` | `WCSS_ECAHB_TSLV` | External AHB timeout slave |
| `0x0c14_0000` | `+0x0140_000` | `0x0000_7080` | `0xe514_0000` | `WCSS_UMAC_NOC` | UMAC NoC QoS / firewall / error logs (59 Q6 refs) |
| `0x0c20_0000` | `+0x0200_000` | `0x0009_0000` | `0xe520_0000` | `MPSS_TOP_MPSS` | **UMAC Cortex-M3**: 512 KiB PDMEM (`0x0c20_0000`), PCSS (`0x0c28_0000`), Dual-Timer (`0x0c28_1800`), WDOG (`0x0c28_1c00`) |
| `0x0c40_0000` | `+0x0400_000` | `0x001c_0000` | `0xe540_0000` | `PHYA0` | **PHY0 (5 GHz-High / 4x4)**: 512 KiB M3 PDMEM + PCSS + DMAC0..4 + TXTD/TXFD/ROBE/RXTD/DEMFRONT/PHYRF |
| `0x0c5c_0000` | `+0x05c0_000` | `0x0004_0000` | `0xe55c_0000` | `IRONA0` (`PHYA0_IRON2G`) | PHY0 RF Iron2G/RFA bridge |
| `0x0c60_0000` | `+0x0600_000` | `0x001c_0000` | `0xe560_0000` | `PHYA1` | **PHY1 (5 GHz-Low / 4x4)**: exact mirror of `PHYA0` (`+0x20_0000` stride) |
| `0x0c7c_0000` | `+0x07c0_000` | `0x0004_0000` | `0xe57c_0000` | `IRONA1` (`PHYA1_IRON2G`) | PHY1 RF Iron2G/RFA bridge |
| `0x0c80_0000` | `+0x0800_000` | `0x001c_0000` | `0xe580_0000` | `PHYB` | **PHY2 (2.4 GHz / 4x4 or 2x2)**: exact mirror (`+0x40_0000` from `PHYA0`) |
| `0x0c9c_0000` | `+0x09c0_000` | `0x0004_0000` | `0xe59c_0000` | `IRONB` (`PHYB_IRON2G`) | PHY2 RF Iron2G/RFA bridge |
| **`0x0ca0_0000`** | **`+0x0a00_000`** | **`0x0001_c000`** | **`0xe5a0_0000`** | **`UMAC_WFSS_CE_0_REG`** | **Copy Engines CE0..CE11 (`0x0ca0_0000..0x0ca1_7fff`) + `CE_COMMON` (`0x0ca1_8000`)** |
| `0x0ca2_0000` | `+0x0a20_000` | `0x0001_0000` | `0xe5a2_0000` | `UMAC_CXC_TOP_REG` | Coexistence (`BMH`, `LCMH`, `MCIBASIC`, `LMH`, `SMH`, `PMH`; 215 Q6 refs) |
| `0x0ca3_0000` | `+0x0a30_000` | `0x0000_4000` | `0xe5a3_0000` | `UMAC_MAC_TRACER_REG` | MAC packet/event hardware tracer |
| **`0x0ca3_4000`** | **`+0x0a34_000`** | **`0x0000_4000`** | **`0xe5a3_4000`** | **`UMAC_WBM_REG`** | **Wireless Buffer Manager (`WBM`, 105 Q6 refs)** |
| **`0x0ca3_8000`** | **`+0x0a38_000`** | **`0x0000_4000`** | **`0xe5a3_8000`** | **`UMAC_REO_REG`** | **Receive Reorder Engine (`REO`, 60 Q6 refs)** |
| **`0x0ca3_c000`** | **`+0x0a3c_000`** | **`0x0000_4000`** | **`0xe5a3_c000`** | **`UMAC_TQM_REG`** | **Transmit Queue Manager (`TQM`, 62 Q6 refs)** |
| **`0x0ca4_0000`** | **`+0x0a40_000`** | **`0x0000_4000`** | **`0xe5a4_0000`** | **`UMAC_MAC_UMCMN_REG`** | **UMAC Common (`UMCMN` / IRQ / ring routing, 34 Q6 refs)** |
| **`0x0ca4_4000`** | **`+0x0a44_000`** | **`0x0000_3000`** | **`0xe5a4_4000`** | **`UMAC_MAC_TCL_REG`** | **Transmit Classification Layer (`TCL`, 42 Q6 refs)** |
| `0x0ca4_7000` | `+0x0a47_000` | `0x0000_3000` | `0xe5a4_7000` | `UMAC_MAC_CMN_PARSER_REG` | Common L2/L3/L4 header parser |
| `0x0ca4_a000` | `+0x0a4a_000` | `0x0000_3000` | `0xe5a4_a000` | `UMAC_MAC_CCE_REG` | Classification/Compare Engine (`CCE`) |
| **`0x0ca8_0000`** | **`+0x0a80_000`** | **`0x0004_0000`** | **`0xe5a8_0000`** | **`WMAC0`** | **LMAC 0 (19 sub-blocks: PDG, TXDMA, RXDMA0/1, RXPCU, TXPCU, CRYPTO, HWSCH, etc.)** |
| **`0x0cac_0000`** | **`+0x0ac0_000`** | **`0x0004_0000`** | **`0xe5ac_0000`** | **`WMAC1`** | **LMAC 1 (exact mirror of WMAC0, `+0x04_0000` stride)** |
| **`0x0cb0_0000`** | **`+0x0b00_000`** | **`0x0004_0000`** | **`0xe5b0_0000`** | **`WMAC2`** | **LMAC 2 (exact mirror of WMAC0, `+0x08_0000` from WMAC0)** |
| `0x0cb4_0000` | `+0x0b40_000` | `0x0000_1000` | `0xe5b4_0000` | `WCSS_APB_TSLV` | APB timeout slave |
| `0x0cb5_0000` | `+0x0b50_000` | `0x0000_2000` | `0xe5b5_0000` | `WCMN` | WCSS Common CSR / reset / global IRQ routing (12 exact Q6 offsets) |
| `0x0cb6_0000` | `+0x0b60_000` | `0x0000_2401` | `0xe5b6_0000` | `WFSS_PMM` | WFSS Power Management Module (`0x0cb6_00d0`, `0x0cb6_2460`) |
| `0x0cb7_0000` | `+0x0b70_000` | `0x0000_02e0` | `0xe5b7_0000` | `PMM` | WCSS Power Management / retention / sleep FSM (17 exact Q6 offsets) |
| `0x0cb8_0000` | `+0x0b80_000` | `0x0001_0000` | `0xe5b8_0000` | `ZINC_RFA_CMN` | RF Analog Common: `PLL_A/B`, `BIASCLKS_A/B`, 12x DAC/ADC/RBIST/BB_CLKGEN chains |
| `0x0cb9_0000` | `+0x0b90_000` | `0x0008_0000` | `0xe5b9_0000` | `DBG` | WCSS CoreSight debug (DAPROM, TSGEN, CTI, TPDM, TMC, 4x M3 AHB-APs) |
| `0x0cc1_0000` | `+0x0c10_000` | `0x0000_00a0` | `0xe5c1_0000` | `RET_AHB` | Retention AHB control |
| `0x0cc2_0000` | `+0x0c20_000` | `0x0000_1000` | `0xe5c2_0000` | `WCSS_WAHB_TSLV` | WAHB timeout slave |
| `0x0cc3_0000` | `+0x0c30_000` | `0x0001_0000` | `0xe5c3_0000` | `CC` | **WCSS Clock Controller** (84 exact clock/reset offsets in Q6) |
| `0x0cc4_0000` | `+0x0c40_000` | `0x0000_1000` | `0xe5c4_0000` | `ACMT` | Address Conversion & Mapping Table (`0x0cc4_0100`, `0x0cc4_0220`) |
| `0x0cc6_0000` | `+0x0c60_000` | `0x0000_1000` | `0xe5c6_0000` | `WRAPPER_ACMT` | Wrapper ACMT (`0x0cc6_0100`, `0x0cc6_0300`) |
| `0x0cd0_0000` | `+0x0d00_000` | `0x0008_0000` | `0xe5d0_0000` | `Q6SS_PUBCSR` | QDSP6SS Public CSR (`0x0cd0_0000`, size `0x4040`) |
| `0x0cd8_0000` | `+0x0d80_000` | `0x0008_0000` | `0xe5d8_0000` | `Q6SS_PRIVCSR` | QDSP6SS Private CSR (`CSR/WDOG 0x0cd8_0000`, `L2VIC 0x0cd9_0000`, `QTMR 0x0cda_0000..3000`, `SAW2 0x0cdb_0000`) |

---

## 3. Copy Engine (`CE0..CE11`) Exact Hardware Register Interface

This section is the exact hardware contract required for **Track A Milestone 3** so our Rust Q6 firmware can exchange HTC / WMI / HTT messages directly with Linux `ath11k_ahb` over real IPQ8074 Copy Engine hardware.

### 3.1 Per-CE Channel Base Addresses (`0x2000` Stride)

Verified identically from `HWIOBaseMap`, `q6_fw.elf` (`r2 = asl(ce_id, #0xd)` at `0x4b109734` / `0x4b10a164`), and Linux `drivers/net/wireless/ath/ath11k/hal.h`:

- **`CE[n]_SRC_BASE`** (`n = 0..11`) = `0x0ca0_0000 + n * 0x2000` (WCSS offset `0x00a0_0000 + n * 0x2000`, Q6 VA `0xe5a0_0000 + n * 0x2000`)
- **`CE[n]_DST_BASE`** (`n = 0..11`) = `0x0ca0_1000 + n * 0x2000` (WCSS offset `0x00a0_1000 + n * 0x2000`, Q6 VA `0xe5a0_1000 + n * 0x2000`)
- **`CE_COMMON_BASE`** = `0x0ca1_8000` (WCSS offset `0x00a1_8000`, Q6 VA `0xe5a1_8000`)

| CE | SRC Phys Base | DST Phys Base | IPQ8074 Direction | Ring Entries | Max Buf | Role (`ath11k` IPQ8074 AHB) |
|---:|---|---|---|---:|---:|---|
| **CE0** | `0x0ca0_0000` | `0x0ca0_1000` | Host -> Target (`SRC`) | 16 | 2048 B | `HTC_CTRL` Host -> Target |
| **CE1** | `0x0ca0_2000` | `0x0ca0_3000` | Target -> Host (`DST`) | 512 | 2048 B | `HTC_CTRL` & `HTT_DATA_MSG` Target -> Host |
| **CE2** | `0x0ca0_4000` | `0x0ca0_5000` | Target -> Host (`DST`) | 32 | 2048 B | `WMI_CONTROL` (MAC0/1/2) Target -> Host |
| **CE3** | `0x0ca0_6000` | `0x0ca0_7000` | Host -> Target (`SRC`) | 32 | 2048 B | `WMI_CONTROL` (MAC0) Host -> Target |
| **CE4** | `0x0ca0_8000` | `0x0ca0_9000` | Host -> Target (`SRC`, `DIS_INTR`) | 256 | 2048 B | `HTT_DATA_MSG` Host -> Target |
| **CE5** | `0x0ca0_a000` | `0x0ca0_b000` | Target -> Host (`DST`) | 512 | 2048 B | `PKTLOG` Target -> Host |
| **CE6** | `0x0ca0_c000` | `0x0ca0_d000` | Target-internal | — | — | Reserved target autonomous memcpy |
| **CE7** | `0x0ca0_e000` | `0x0ca0_f000` | Host -> Target (`SRC`) | 32 | 2048 B | `WMI_CONTROL_MAC1` Host -> Target |
| **CE8** | `0x0ca1_0000` | `0x0ca1_1000` | Target-internal | — | — | Reserved target use |
| **CE9** | `0x0ca1_2000` | `0x0ca1_3000` | Host -> Target (`SRC`) | 32 | 2048 B | `WMI_CONTROL_MAC2` Host -> Target |
| **CE10** | `0x0ca1_4000` | `0x0ca1_5000` | Target-internal | — | — | Reserved target use |
| **CE11** | `0x0ca1_6000` | `0x0ca1_7000` | Target-internal | — | — | Reserved target use |

### 3.2 `CE_n_SRC` Register Offsets (Relative to `0x0ca0_0000 + n * 0x2000`)

Every offset below is directly verified in **both** `q6_fw.elf` (`0x4b109700..0x4b10b460`) and Linux `ath11k/hal.h`:

| Offset | Register Name (`ath11k` / HWIO) | Q6 Verified PC | Notes / Bitfields |
|---:|---|---|---|
| `+0x0000` | `HAL_CE_SRC_RING_BASE_LSB` | `0x4b10b020` | Physical base address `[31:0]` of `hal_ce_srng_src_desc` array |
| `+0x0004` | `HAL_CE_SRC_RING_BASE_MSB` | `0x4b10b038` | `[7:0]` addr `[39:32]`; `[23:8]` ring size in dwords (`nentries * 2` or `4` dwords) |
| `+0x0008` | `HAL_CE_SRC_RING_ID` | `0x4b10b000` | `[15:8]` ring ID |
| `+0x0010` | `HAL_CE_SRC_RING_MISC` | `0x4b10b0d0` | Ring enable (`bit 6` / `0x40`), byte-swap, MSI/IRQ config (`& 0x3f` masked in Q6) |
| `+0x001c` | `HAL_CE_SRC_RING_TP_ADDR_LSB` | `0x4b10b09c` | Host DDR address `[31:0]` where hardware DMAs updated TP |
| `+0x0020` | `HAL_CE_SRC_RING_TP_ADDR_MSB` | `0x4b10b0b0` | Host DDR address `[39:32]` for TP writeback |
| `+0x0030` | `HAL_CE_SRC_RING_CONSUMER_INT_SETUP_IX0` | `0x4b10add8` | Interrupt moderation timer / batch threshold (IX0) |
| `+0x0034` | `HAL_CE_SRC_RING_CONSUMER_INT_SETUP_IX1` | `0x4b10add0` | Interrupt threshold (IX1, low 16 bits read via `zxth` at `0x4b10b444`) |
| `+0x0038` | `HAL_CE_SRC_RING_CONSUMER_INT_STATUS` | `0x4b10b454` | Consumer IRQ status |
| `+0x0040` | `HAL_CE_SRC_RING_PRODUCER_INT_SETUP` | `0x4b10b460` | Producer IRQ setup |
| `+0x0058` | `HAL_CE_SRC_RING_HOST_IE` / `MISC_CTRL` | `0x4b10aed8` | Source ring interrupt enable (`& 0x1f` read at `0x4b10b428`) |
| `+0x005c` | `HAL_CE_SRC_RING_HOST_IS` / `STAT` | `0x4b10b418` | Source ring interrupt / error status (`& 0x7`) |
| **`+0x0400`** | **`HAL_CE_SRC_RING_HP`** (R2) | `0x4b10a16c`, `0x4b10b3f8` | **Head Pointer** (16-bit dword offset, written by Host on H2T send; Q6 writes on T2H SRC; followed by `barrier`) |
| **`+0x0404`** | **`HAL_CE_SRC_RING_TP`** (R2) | `0x4b10aeb0`, `0x4b10b408` | **Tail Pointer** (16-bit dword offset, updated by CE hardware as SRC descriptors are consumed) |

### 3.3 `CE_n_DST` & `CE_n_DST_STATUS` Register Offsets (Relative to `0x0ca0_1000 + n * 0x2000`)

| Offset | Register Name (`ath11k` / HWIO) | Q6 Verified PC | Notes / Bitfields |
|---:|---|---|---|
| `+0x0000` | `HAL_CE_DST_RING_BASE_LSB` | `0x4b10b1e4` | Physical base address `[31:0]` of `hal_ce_srng_dest_desc` array |
| `+0x0004` | `HAL_CE_DST_RING_BASE_MSB` | `0x4b10b1bc` | `[7:0]` addr `[39:32]`; `[23:8]` ring size in dwords |
| `+0x0008` | `HAL_CE_DST_RING_ID` | `0x4b10b1cc` | Destination ring ID |
| `+0x0010` | `HAL_CE_DST_RING_MISC` | `0x4b10b158` | Destination ring enable / byte-swap / control |
| `+0x001c` | `HAL_CE_DST_RING_TP_ADDR_LSB` | `0x4b10b22c` | DST ring TP writeback address `[31:0]` |
| `+0x0020` | `HAL_CE_DST_RING_TP_ADDR_MSB` | `0x4b10b240` | DST ring TP writeback address `[39:32]` |
| `+0x0030` | `HAL_CE_DST_RING_CONSUMER_INT_SETUP_IX0` | `0x4b10ae2c` | DST consumer IRQ setup IX0 |
| `+0x0034` | `HAL_CE_DST_RING_CONSUMER_INT_SETUP_IX1` | `0x4b10ae20` | DST consumer IRQ setup IX1 |
| `+0x0038` | `HAL_CE_DST_RING_CONSUMER_INT_STATUS` | `0x4b10b4fc` | DST consumer IRQ status |
| `+0x0040` | `HAL_CE_DST_RING_PRODUCER_INT_SETUP` | `0x4b10b508` | DST producer IRQ setup |
| **`+0x0058`** | **`HAL_CE_DST_STATUS_RING_BASE_LSB`** | `0x4b10b2e4` | Physical base address `[31:0]` of `hal_ce_srng_dst_status_desc` array |
| `+0x005c` | `HAL_CE_DST_STATUS_RING_BASE_MSB` | `0x4b10b2fc` | `[7:0]` addr `[39:32]`; `[23:8]` status ring size in dwords |
| `+0x0060` | `HAL_CE_DST_STATUS_RING_ID` | `0x4b10b2c4` | Destination status ring ID |
| `+0x0068` | `HAL_CE_DST_STATUS_RING_MISC` | `0x4b10b1a0` | Status ring enable / IRQ moderation (`& 0x3f` masked at `0x4b10b3d8`) |
| `+0x006c` | `HAL_CE_DST_STATUS_RING_HP_ADDR_LSB` | `0x4b10b330` | Host/Target DDR address `[31:0]` where CE writes updated status HP |
| `+0x0070` | `HAL_CE_DST_STATUS_RING_HP_ADDR_MSB` | `0x4b10b344` | Status HP writeback address `[39:32]` |
| `+0x007c` | `HAL_CE_DST_STATUS_RING_PRODUCER_INT_SETUP` | `0x4b10ae34` | Status ring producer IRQ threshold / timer |
| `+0x0080` | `HAL_CE_DST_STATUS_RING_INT_STATUS` | `0x4b10b574` | Status ring IRQ status |
| **`+0x00b0`** | **`HAL_CE_DST_RING_CTRL`** | `0x4b10b274` | Destination ring max buffer length (`max_buf_len` in `[15:0]`) & control |
| `+0x00b4` | `HAL_CE_DST_RING_HOST_IE` / `STAT` | `0x4b10973c` | Destination host IRQ enable / status |
| `+0x00b8` | `HAL_CE_DST_RING_HOST_IS` | `0x4b10aee0` | Destination host IRQ status (W1C) |
| **`+0x0400`** | **`HAL_CE_DST_RING_HP`** (R2) | `0x4b109f74` | **DST Head Pointer** (replenish RX buffers; followed by `barrier`) |
| **`+0x0404`** | **`HAL_CE_DST_RING_TP`** (R2) | `0x4b10ae9c` | **DST Tail Pointer** (hardware consumer index) |
| **`+0x0408`** | **`HAL_CE_DST_STATUS_RING_HP`** (R2) | `0x4b109830` | **DST Status Head Pointer** (hardware writes on DMA completion; Q6 reads `extractu(r2, #14, #2)`) |
| **`+0x040c`** | **`HAL_CE_DST_STATUS_RING_TP`** (R2) | `0x4b1099f8` | **DST Status Tail Pointer** (consumer writes after reaping completions; Q6 writes `lsr(r3, #2)`) |

### 3.4 `CE_COMMON` Registers (`0x0ca1_8000`)

Q6 accesses the following `UMAC_CE_COMMON_WFSS_CE_COMMON_REG` offsets:
- `+0x0010` (`0x0ca1_8010`): `CE_COMMON_R0_CE_GXI_ERR_INTS` / global CE control (cleared to `0` at `0x4b10a3cc`)
- `+0x0028` (`0x0ca1_8028`): `CE_COMMON_R0_CE_MISC_INT_STAT` (`0x4b2f8890`)
- `+0x0400`, `+0x0404`, `+0x0408`: `CE_COMMON_R2` global IRQ / AXI burst status (`0x4b35c490`, `0x4b35dc80`)
- `+0x0410`, `+0x0438`, `+0x0448`: `CE_COMMON_R2` per-channel aggregate host/target interrupt status & mask (`0x4b10b3f0`, `0x4b10b0fc`, `0x4b10acfc`)

> [!TIP]
> **How Q6 and Linux `ath11k_ahb` share CE0..CE11 in hardware**:
> Each CE channel is a **hardware DMA engine** with a `SRC` side and a `DST` + `DST_STATUS` side.
> - On a **Host -> Target** pipe (e.g. CE0 HTC, CE3/7/9 WMI, CE4 HTT): Linux `ath11k` programs & pushes descriptors into **`CE[n]_SRC`** (`+0x0400` HP), while Q6 firmware owns **`CE[n]_DST` + `CE[n]_DST_STATUS`** (pre-posting Q6 SRAM/DDR RX buffers into `DST_HP` at `0x0ca0_1400 + n*0x2000` and reaping `DST_STATUS_HP/TP` at `+0x0408/+0x040c`)!
> - On a **Target -> Host** pipe (e.g. CE1 HTC/HTT, CE2 WMI, CE5 PKTLOG): Q6 firmware owns **`CE[n]_SRC`** (pushing descriptors and advancing `SRC_HP` at `0x0ca0_0400 + n*0x2000`), while Linux `ath11k` owns **`CE[n]_DST` + `CE[n]_DST_STATUS`**!

---

## 4. UMAC Data Path HAL SRNG Registers (`ipq8074_regs`)

All SRNG ring configuration blocks (`R0`) on IPQ8074 share a uniform **`0x58`-byte (`88` B) per-ring register block layout**, and all `R2` pointer blocks share an **`0x08`-byte (`HP` at `+0x0`, `TP` at `+0x4`) per-ring stride** with **20-bit dword indices** (`bits[19:0]`, verified via `extractu(r2, #0x14, #0x0)` in `q6_fw.elf`).

### 4.1 Standard `0x58`-Byte SRNG R0 Ring Block Layout

Relative to each ring's `*_RING_BASE_LSB`:
- `+0x00`: `RING_BASE_LSB` (physical address `[31:0]`)
- `+0x04`: `RING_BASE_MSB` (`[7:0]` addr `[39:32]`, `[27:8]` ring size in dwords)
- `+0x08`: `RING_ID` (`[15:8]` ring_id, `[7:0]` entry_size in dwords)
- `+0x10`: `RING_MISC` (enable, byte-swap, loop_cnt, MSI/IRQ enable)
- `+0x14`: `RING_HP_ADDR_LSB` (for DST rings) / `RING_TP_ADDR_LSB` (for SRC rings)
- `+0x18`: `RING_HP_ADDR_MSB` / `RING_TP_ADDR_MSB`
- `+0x1c..+0x38`: Consumer / Producer interrupt setup (`IX0`, `IX1`, timer, batch threshold)

### 4.2 Exact IPQ8074 SRNG Ring Register Table (`ath11k` `ipq8074_regs` Verified Against `q6_fw.elf`)

| Ring Name | Engine Base (Phys) | WCSS Base Offset | R0 `BASE_LSB` Offset | R0 `BASE_LSB` Phys | R2 `HP` Offset | R2 `HP` Phys | R2 `TP` Phys | Q6 Verified |
|---|---|---:|---:|---|---:|---|---|---|
| **`SW2TCL1`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x0510` | `0x0ca4_4510` | `+0x2000` | `0x0ca4_6000` | `0x0ca4_6004` | `0x4b1a4e9c` / `0x4b1a4e2c` |
| **`SW2TCL2`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x0568` | `0x0ca4_4568` | `+0x2008` | `0x0ca4_6008` | `0x0ca4_600c` | stride `+0x58` / `+0x08` |
| **`SW2TCL3`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x05c0` | `0x0ca4_45c0` | `+0x2010` | `0x0ca4_6010` | `0x0ca4_6014` | stride `+0x58` / `+0x08` |
| **`SW2TCL4`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x0618` | `0x0ca4_4618` | `+0x2018` | `0x0ca4_6018` | `0x0ca4_601c` | stride `+0x58` / `+0x08` |
| **`SW2TCL_CMD`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x0670` | `0x0ca4_4670` | `+0x2020` | `0x0ca4_6020` | `0x0ca4_6024` | `0x4b1a4e94` / `0x4b1a4e38` |
| **`FW2TCL1`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x06c8` | `0x0ca4_46c8` | `+0x2028` | `0x0ca4_6028` | `0x0ca4_602c` | `0x4b364cf4` / `0x4b19aad0` |
| **`TCL_STATUS`** | `0x0ca4_4000` (`TCL`) | `0x00a4_4000` | `+0x0720` | `0x0ca4_4720` | `+0x2030` | `0x0ca4_6030` | `0x0ca4_6034` | `0x4b1a4f50` / `0x4b1a4eec` |
| **`REO2SW1`** (`REO_DST 0`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x029c` | `0x0ca3_829c` | `+0x3038` | `0x0ca3_b038` | `0x0ca3_b03c` | `0x4b19a910` / `0x4b19a8e4` |
| **`REO2SW2`** (`REO_DST 1`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x02f4` | `0x0ca3_82f4` | `+0x3040` | `0x0ca3_b040` | `0x0ca3_b044` | `0x4b19a890` / `0x4b19a864` |
| **`REO2SW3`** (`REO_DST 2`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x034c` | `0x0ca3_834c` | `+0x3048` | `0x0ca3_b048` | `0x0ca3_b04c` | `0x4b19a954` / `0x4b19a924` |
| **`REO2SW4`** (`REO_DST 3`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x03a4` | `0x0ca3_83a4` | `+0x3050` | `0x0ca3_b050` | `0x0ca3_b054` | `0x4b19a8dc` / `0x4b19a8ac` |
| **`REO_EXCEPTION`** (`REO2SW0`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x03fc` | `0x0ca3_83fc` | `+0x3058` | `0x0ca3_b058` | `0x0ca3_b05c` | `0x4b1a12c4` / `0x4b1a12e8` |
| **`REO_REINJECT`** (`SW2REO`) | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x0454` | `0x0ca3_8454` | `+0x3060` | `0x0ca3_b060` | `0x0ca3_b064` | `0x4b365044` / `0x4b1a12b0` |
| **`REO_CMD`** | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x04ac` | `0x0ca3_84ac` | `+0x3068` | `0x0ca3_b068` | `0x0ca3_b06c` | `0x4b364ea8` / `0x4b19ab00` |
| **`REO_STATUS`** | `0x0ca3_8000` (`REO`) | `0x00a3_8000` | `+0x0504` | `0x0ca3_8504` | `+0x3070` | `0x0ca3_b070` | `0x0ca3_b074` | `0x4b36593c` / `0x4b19aa44` |
| **`WBM_IDLE_LINK`** | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x0860`** | `0x0ca3_4860` | `+0x30b0` | `0x0ca3_70b0` | `0x0ca3_70b4` | `0x4b1a5de0` / `0x4b1a6598` |
| **`SW2WBM_RELEASE`** | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x08b8`** | `0x0ca3_48b8` | `+0x30b8` | `0x0ca3_70b8` | `0x0ca3_70bc` | `0x4b364f08` / `0x4b1a6588` |
| **`WBM2SW0`** (`TX_COMP 0`) | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x0910`** | `0x0ca3_4910` | `+0x30c0` | `0x0ca3_70c0` | `0x0ca3_70c4` | `0x4b20a664` / `0x4b19ac1c` |
| **`WBM2SW1`** (`TX_COMP 1`) | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x0968`** | `0x0ca3_4968` | `+0x30c8` | `0x0ca3_70c8` | `0x0ca3_70cc` | `0x4b19abc8` / `0x4b19ab9c` |
| **`WBM2SW2`** (`TX_COMP 2`) | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x09c0`** | `0x0ca3_49c0` | `+0x30d0` | `0x0ca3_70d0` | `0x0ca3_70d4` | `0x4b19ac8c` / `0x4b19ac5c` |
| **`WBM2SW3`** (`RX_ERR / REL`) | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | **`+0x0a18`** | `0x0ca3_4a18` | `+0x30d8` | `0x0ca3_70d8` | `0x0ca3_70dc` | `0x4b19ac14` / `0x4b19abe4` |
| **`WBM2SW4`** (aux/err) | `0x0ca3_4000` (`WBM`) | `0x00a3_4000` | `+0x0a70` | `0x0ca3_4a70` | `+0x30e0` | `0x0ca3_70e0` | `0x0ca3_70e4` | `0x4b365a78` |

> [!WARNING]
> **IPQ8074 vs. QCN9074/QCA6390 WBM Offset Shift**: On IPQ8074 hw2.0 (confirmed directly in `q6_fw.elf`), `HAL_WBM_IDLE_LINK_RING_BASE_LSB` is **`+0x0860`** and `HAL_WBM0_RELEASE_RING_BASE_LSB` is **`+0x0910`**. On newer PCIe chips (`QCN9074` / `QCA6390` / `WCN6855`), WBM ring offsets shifted by `+0x14` (`0x0874` / `0x0924`). Do **not** confuse the two when writing IPQ8074 register constants.

### 4.3 Key Global UMAC Control, Shadow & RXDMA Registers

- **REO Global Registers (`0x0ca3_8000`)**:
  - `+0x0000`: `HAL_REO1_GEN_ENABLE` (global REO enable / hash seed)
  - `+0x067c..+0x0688`: `HAL_REO1_QDESC_LUT_BASE0/1`, `HAL_REO1_MISC_CTL` (Q6 verified at `0x4b35dd78..0x4b35ddd0`)
  - `+0x2034..+0x205c`: REO R1 error / aging / descriptor cache control (`0x4b35c3c8`, `0x4b1a1168`)
- **TCL Global Registers (`0x0ca4_4000`)**:
  - `+0x0014`, `+0x0028`: `TCL_R0_CONS_RING_CMN_CTRL_REG` / `TCL_MISC_CTRL` (`0x4b1a5098`, `0x4b365104`)
  - `+0x0408`, `+0x04b0..+0x04e4`: TCL peer/vdev hash & DSCP-to-TID maps
  - `+0x1000..+0x1448`: TCL R1 status / interrupt mask & error logs
- **WBM Global Registers (`0x0ca3_4000`)**:
  - `+0x0000..+0x00d8`: `WBM_R0_WBM_IDLE_LIST_CONTROL`, `LINK_DESC_IDLE_LIST_SZ`, `SCATTER_GATHER_CFG`
  - `+0x2008..+0x23f8`: WBM R1 status / scatter-gather / IRQ routing
- **TQM Registers (`0x0ca3_c000`)**:
  - Q6-owned MPDU/MSDU transmit queue manager: R0 rings at `+0x0000..+0x0960` (`TQM_CMD`, `TQM_STATUS`, `TQM_ENTRANCE`, `TQM_GEN_MPDU`, `TQM_RELEASE`), R1 at `+0x2000`, R2 HP/TP at `+0x3000..+0x305c` (`0x0ca3_f000..0x0ca3_f05c`).
- **UMCMN Registers (`0x0ca4_0000`)**:
  - `+0x0004`, `+0x0010`, `+0x0038..+0x00c4`, `+0x0438`: UMAC common ring/IRQ muxing and GIC/L2VIC interrupt aggregation (34 exact Q6 references).
- **Shadow Registers (`HAL_SHADOW_BASE_ADDR = 0x0000_08fc`, 36 registers)**:
  - On PCIe targets (`QCA6390` / `WCN6855`), `ath11k` uses `HAL_SHADOW_REG(i) = 0x0000_08fc + 4 * i` (`HAL_SHADOW_NUM_REGS = 36`) to avoid waking the PCIe link on every HP/TP write.
  - On **IPQ8074 AHB**, `ab->hw_params.supports_shadow_regs = false`: APPS directly writes R2 HP/TP registers over the integrated on-chip AHB bus (zero PCIe wake latency).
- **Per-LMAC `RXDMA0` & `RXDMA1` (`WMACn + 0x06000` & `WMACn + 0x36000`)**:
  - `WMAC0`: `RXDMA0 = 0x0ca8_6000`, `RXDMA1 = 0x0cab_6000`
  - `WMAC1`: `RXDMA0 = 0x0cac_6000`, `RXDMA1 = 0x0caf_6000`
  - `WMAC2`: `RXDMA0 = 0x0cb0_6000`, `RXDMA1 = 0x0cb3_6000`
  - On IPQ8074, `ath11k` does **not** directly write LMAC `RXDMA` R0 registers; instead, the host allocates `HAL_RXDMA_BUF`, `HAL_RXDMA_DST`, `HAL_RXDMA_MONITOR_BUF`, `HAL_RXDMA_MONITOR_STATUS`, and `HAL_RXDMA_MONITOR_DST` rings in DDR and sends **`HTT_H2T_MSG_TYPE_SRING_SETUP`** over CE4 so Q6 firmware programs the LMAC `RXDMA0/1` R0/R2 hardware registers and returns HP/TP shadow DDR writeback pointers.

---

## 5. LMAC (`WMAC0` / `WMAC1` / `WMAC2`) Register Architecture

IPQ8074 integrates **3 identical LMAC hardware instances** (`0x0004_0000` = 256 KiB stride) serving its tri-radio architecture (`WMAC0` = 5 GHz-High, `WMAC1` = 2.4 GHz, `WMAC2` = 5 GHz-Low):

| Sub-Block Offset | Size | `WMAC0` Phys | `WMAC1` Phys | `WMAC2` Phys | DAL HWIO Sub-Block Name | Hardware Function |
|---:|---:|---|---|---|---|---|
| `+0x00000` | `0x3000` | `0x0ca8_0000` | `0x0cac_0000` | `0x0cb0_0000` | `MAC_PDG_REG` | **Packet Data Generator** (TX PPDU / rate / duration / HE-SIG-A/B framing) |
| `+0x03000` | `0x3000` | `0x0ca8_3000` | `0x0cac_3000` | `0x0cb0_3000` | `TXDMA_MAC_TXDMA_REG` | **TX DMA** (fetches MPDUs/MSDUs from DDR into TX SFM/PCU) |
| `+0x06000` | `0x3000` | `0x0ca8_6000` | `0x0cac_6000` | `0x0cb0_6000` | `RXDMA_MAC_RXDMA_REG` | **RX DMA 0** (primary RX data / RXDMA_BUF / RXDMA_DST rings) |
| `+0x09000` | `0x3000` | `0x0ca8_9000` | `0x0cac_9000` | `0x0cb0_9000` | `MAC_MCMN_REG` | **MAC Common** (TSF timers, BSSID/MAC addr, interrupts, clocks; Q6 accesses `+0x0a054`) |
| `+0x0c000` | `0x3000` | `0x0ca8_c000` | `0x0cac_c000` | `0x0cb0_c000` | `MAC_RXPCU_REG` | **RX Protocol Control Unit** (PHY-to-MAC RX interface, BA/ACK gen, NAV/CCA) |
| `+0x0f000` | `0x3000` | `0x0ca8_f000` | `0x0cac_f000` | `0x0cb0_f000` | `MAC_TXPCU_REG` | **TX Protocol Control Unit** (MAC-to-PHY TX interface, A-MPDU delimiting, MU-OFDMA) |
| `+0x12000` | `0x3000` | `0x0ca9_2000` | `0x0cad_2000` | `0x0cb1_2000` | `MAC_AMPI_REG` | **AST / MAC-PHY Interface** |
| `+0x15000` | `0x3000` | `0x0ca9_5000` | `0x0cad_5000` | `0x0cb1_5000` | `RXOLE_MAC_RXOLE_REG` | **RX Offload Engine** (802.11->802.3 decapsulation, A-MSDU split, TCP/IP cksum, RSS hash) |
| `+0x18000` | `0x3000` | `0x0ca9_8000` | `0x0cad_8000` | `0x0cb1_8000` | `A_RXOLE_PARSER_REG` | RXOLE Programmable Packet Parser |
| `+0x1b000` | `0x3000` | `0x0ca9_b000` | `0x0cad_b000` | `0x0cb1_b000` | `CCE_MAC_CCE_REG` | Per-MAC Classification/Compare Engine |
| `+0x1e000` | `0x3000` | `0x0ca9_e000` | `0x0cad_e000` | `0x0cb1_e000` | `TXOLE_MAC_TXOLE_REG` | **TX Offload Engine** (802.3->802.11 encap, TSO, IP/TCP/UDP checksum offload) |
| `+0x21000` | `0x3000` | `0x0caa_1000` | `0x0cae_1000` | `0x0cb2_1000` | `A_TXOLE_PARSER_REG` | TXOLE Programmable Packet Parser |
| `+0x24000` | `0x3000` | `0x0caa_4000` | `0x0cae_4000` | `0x0cb2_4000` | `MAC_RRI_REG` | **Register Read/Write Interface** (hardware TLV register sequencer) |
| `+0x27000` | `0x3000` | `0x0caa_7000` | `0x0cae_7000` | `0x0cb2_7000` | `MAC_CRYPTO_REG` | **WLAN Hardware Crypto** (AES-CCMP-128/256, AES-GCMP-128/256, TKIP, WAPI, BIP) |
| `+0x2a000` | `0x6000` | `0x0caa_a000` | `0x0cae_a000` | `0x0cb2_a000` | `MAC_HWSCH_REG` | **Hardware Scheduler (`HWSCH`)** (EDCA backoff, FES scheduling, beacon/trigger timers) |
| `+0x30000` | `0x3000` | `0x0cab_0000` | `0x0caf_0000` | `0x0cb3_0000` | `MAC_MXI_REG` | **MAC-to-PHY / External Interface (`MXI`)** |
| `+0x33000` | `0x3000` | `0x0cab_3000` | `0x0caf_3000` | `0x0cb3_3000` | `MAC_SFM_REG` | **Shared Frame Memory (`SFM`)** (on-chip TX/RX packet buffer SRAM arbiter) |
| `+0x36000` | `0x3000` | `0x0cab_6000` | `0x0caf_6000` | `0x0cb3_6000` | `RXDMA1_MAC_RXDMA1_REG` | **RX DMA 1** (monitor mode / status / secondary RX rings) |
| `+0x39000` | `0x6000` | `0x0cab_9000` | `0x0caf_9000` | `0x0cb3_9000` | `MAC_LPEC_REG` | **Low-Power / Link-Partner Event Controller (`LPEC`)** |

---

## 6. PHY (`PHYA0` / `PHYA1` / `PHYB`), RF (`ZINC_RFA_CMN`), Calibration, Clock & Power

### 6.1 Three PHY Baseband Instances (`0x0020_0000` = 2 MiB Stride)

| Sub-Block Offset | Size | `PHYA0` Phys | `PHYA1` Phys | `PHYB` Phys | DAL HWIO Sub-Block | Function |
|---:|---:|---|---|---|---|---|
| `+0x000000` | `0x80000` | `0x0c40_0000` | `0x0c60_0000` | `0x0c80_0000` | `PCSS_PDMEM` | **512 KiB Cortex-M3 local SRAM** (runs `m3_fw.elf` + Q6-M3 IPC header at `+0x480..+0x9ff`) |
| `+0x080000` | `0x00400` | `0x0c48_0000` | `0x0c68_0000` | `0x0c88_0000` | `PCSS` | PHY M3 subsystem control, boot/reset, IPC doorbells (`+0x10`, `+0x30..+0x38`) |
| `+0x080400` | `0x01400` | `0x0c48_0400` | `0x0c68_0400` | `0x0c88_0400` | `PCSS_DMAC0..4` | 5x M3 DMA engines (`0x400` stride each: `+0x80400`, `80800`, `80c00`, `81000`, `81400`) |
| `+0x081800` | `0x00400` | `0x0c48_1800` | `0x0c68_1800` | `0x0c88_1800` | `PCSS_DUALT` | M3 Dual Timer |
| `+0x081c00` | `0x00d00` | `0x0c48_1c00` | `0x0c68_1c00` | `0x0c88_1c00` | `PCSS_WDOG` | M3 Watchdog |
| `+0x084000` | `0x04000` | `0x0c48_4000` | `0x0c68_4000` | `0x0c88_4000` | `NOC` | PHY internal NoC |
| `+0x088000` | `0x08000` | `0x0c48_8000` | `0x0c68_8000` | `0x0c88_8000` | `TXTD` | **TX Time-Domain** (IFFT, cyclic prefix, DPD pre-distortion, TXIQ/DC comp) |
| `+0x100000` | `0x20000` | `0x0c50_0000` | `0x0c70_0000` | `0x0c90_0000` | `TXFD` | **TX Frequency-Domain** (LDPC/BCC encoder, 1024-QAM mapper, HE-SIG-B, beamforming) |
| `+0x120000` | `0x08000` | `0x0c52_0000` | `0x0c72_0000` | `0x0c92_0000` | `ROBE` | **RX Output Back-End** (Viterbi/LDPC decoder, descrambler, RX-to-MAC TLV streamer) |
| `+0x128000` | `0x08000` | `0x0c52_8000` | `0x0c72_8000` | `0x0c92_8000` | `RXTD` | **RX Time-Domain** (AGC, packet detect, CFO, RXDCO, FFT, sizing, DFS radar) |
| `+0x130000` | `0x70000` | `0x0c53_0000` | `0x0c73_0000` | `0x0c93_0000` | `DEMFRONT` | **Demodulation Front-End** (MIMO/MU-OFDMA channel estimation, SVD/CBF, equalizer) |
| `+0x1a0000` | `0x20000` | `0x0c5a_0000` | `0x0c7a_0000` | `0x0c9a_0000` | `PHYRF` | **PHY-RF Control** (TPC/GLUT gain tables, PA/LNA/FEM control; Q6 hits `+0x1a1a68..1b4c`) |
| `+0x1c0000` | `0x40000` | `0x0c5c_0000` | `0x0c7c_0000` | `0x0c9c_0000` | `IRON2G` / `IRONA0/A1/B` | **RF Transceiver Digital Bridge** (QCN5024 / QCN5054 Iron/Zinc RF serial/RFFE interface) |

### 6.2 `ZINC_RFA_CMN` (`0x0cb8_0000`, 64 KiB) & External RF Transceivers

- **RF PLL & Clocks**:
  - `0x0cb8_0000` (`ZINC_RFA_CMN_PLL_A`), `0x0cb8_0100` (`BIASCLKS_A`)
  - `0x0cb8_2000` (`ZINC_RFA_CMN_PLL_B`, Q6 accesses `0x0cb8_2018`), `0x0cb8_2100` (`BIASCLKS_B`, Q6 accesses `0x0cb8_2114`)
  - `0x0cb8_4000` (`ZINC_RFA_CMN_PHYB_ROOTCLKGEN`, Q6 accesses `0x0cb8_4008`)
- **12 Analog Front-End Chain Slices (`0x0800` stride each, 3 PHYs x 4 Chains)**:
  - `PHYA0 CH0..3`: `0x0cb8_8000`, `0x0cb8_8800`, `0x0cb8_9000`, `0x0cb8_9800`
  - `PHYA1 CH0..3`: `0x0cb8_a000`, `0x0cb8_a800`, `0x0cb8_b000`, `0x0cb8_b800`
  - `PHYB  CH0..3`: `0x0cb8_c000`, `0x0cb8_c800`, `0x0cb8_d000`, `0x0cb8_d800`
  - Inside each `0x800` chain slice: `RBIST_TX` (`+0x000`), `RBIST_RX` (`+0x100`), `WL_DAC` (`+0x180`), `WL_DAC_DIG_CORRECTION` (`+0x1c0`), `WL_DAC_MISC` (`+0x2c0`), `WL_ADC` (`+0x340`), `WL_ADC_POSTPROC_I/Q_EVEN/ODD` (`+0x400..+0x4c0`), `WL_ADC_POSTPROC_RO` (`+0x500`), `WL_BB_CLKGEN` (`+0x600`).
- **RF Front-End Control & Calibration Engines** (verified via `q6_fw.elf` `.rodata` RTTI & log strings):
  - External QCN5024 (2.4 GHz) / QCN5054 (5 GHz) transceivers are controlled over `IRON2G`/`PHYRF` + MIPI `RFFE2..5` (`rffe2..5_clk/data`) and `BLSP1` SPI (`blsp_spi_*`).
  - Calibration state machines in Q6: `HcaHwComponentTrxIron_calDb`, `calSmRxDco` (RX DC offset), `calSmRxDcoIq` (RX IQ imbalance), `calSmRxDcoDtim`, `calSmDpdLpRxDco` (DPD loopback / PAPRD pre-distortion, `wal_tx_halphy_send.c:PAPRD dpd start`), and `phyrf_ani.c` (Adaptive Noise Immunity / EDCCA NF floor tracking). Cold-boot calibration results are stored in the QMI-allocated 4 MiB `CALDB` DDR segment.

### 6.3 Clock (`CC`), Power (`WCMN`/`PMM`), Q6SS & SoC Reset Registers

- **`WCMN` (`0x0cb5_0000`, 8 KiB)**: Global WCSS status/IRQ routing (`0x0cb5_000c`, `0x0028`, `0x002c`, `0x0088..0x0090`, `0x00c8`, `0x0420`, `0x0800..0x085c`).
- **`WFSS_PMM` (`0x0cb6_0000`) & `PMM` (`0x0cb7_0000`)**: Power domain retention, sleep/wake FSM, PHY/MAC power collapse (`0x0cb6_00d0`, `0x0cb6_2460`, `0x0cb7_0014..0x0cb7_04d0`).
- **`CC` (`0x0cc3_0000`, 64 KiB)**: WCSS local Clock & Reset Controller — `84` exact offsets accessed by Q6 (`0x0cc3_0000..0x0cc3_06b0`, heavily concentrated in `0x0cc3_0058..0x0cc3_02f0` for WMAC0/1/2, PHYA0/A1/B, UMAC, and M3 clock gates and block resets).
- **`Q6SS_PUBCSR` (`0x0cd0_0000`) & `Q6SS_PRIVCSR` (`0x0cd8_0000`)**:
  - `0x0cd0_0200`: Q6SS public status/boot config.
  - `0x0cd8_2000..0x0cd8_2014`: **Q6 Watchdog (`QDSP6SS_WDOG`)** — `0x0cd8_2000` (`WDOG_RESET`, write `1` to pet), `0x0cd8_2004` (`WDOG_CTL`), `0x0cd8_200c`..`0x0cd8_2014` (20-bit watchdog bark/bite/status counters, verified at `0x4b106758..0x4b1067bc`).
  - `0x0cd9_0000`: **`QDSP6SS_L2VIC`** (Level-2 Vector Interrupt Controller for Q6 Hexagon).
  - `0x0cda_0000..0x0cda_3fff`: **`QDSP6SS_QTMR`** (Access Control + Frames F0/F1/F2, 19.2 MHz QTimer).
  - `0x0cdb_0000`: **`QDSP6SS_SAW2`** (SPM / AVS power wrapper).
- **SoC `GCC` (`0x0180_0000`) & `TCSR` (`0x0190_0000`)**:
  - `0x0183_a000`: GCC WCSS clock/reset CSR.
  - `0x0190_5000`: `TCSR_TCSR_MUTEX` (hardware spinlocks for SMEM).
  - `0x0193_d008` / `0x0193_d408`: `TCSR` WCSS halt/ack & boot status registers (`bitsclr(r2, #0xc)` checked at `0x4b119ab4`).

---

## 7. Cortex-M3 (`m3_fw.elf`) Hardware Role, Memory Map & Q6<->M3 IPC

### 7.1 Four Cortex-M3 Cores Inside IPQ8074 WCSS

The `DBG` CoreSight table in `q6_fw.elf` proves IPQ8074 WCSS contains **four** Cortex-M3 auxiliary cores:
1. `PHYA_CPU0` (`DBG` AP `0x0cbb_e000`, PDMEM `0x0c40_0000`, PCSS `0x0c48_0000`)
2. `PHYA_CPU1` (`DBG` AP `0x0cbb_f000`, PDMEM `0x0c60_0000`, PCSS `0x0c68_0000`)
3. `PHYB_CPU0` (`DBG` AP `0x0cbc_e000`, PDMEM `0x0c80_0000`, PCSS `0x0c88_0000`)
4. `UMAC_CPU` (`DBG` AP `0x0cbf_0000`, PDMEM `0x0c20_0000`, PCSS `0x0c28_0000`)

### 7.2 Exact Role of `m3_fw.elf`

Full Thumb-2 disassembly (`74,981` instructions via `llvm-objdump --triple=thumbv7m-none-eabi --mcpu=cortex-m3`) proves **`m3_fw.elf` is the PHY PCSS Real-Time Baseband Controller Firmware** loaded by Q6 (`platform_m3.c`) into each PHY's 512 KiB `PCSS_PDMEM` (`PHYA0`/`PHYA1`/`PHYB`). Its embedded runtime strings and register accesses prove it handles hard real-time per-packet PHY control that cannot tolerate Q6 RTOS jitter:
- **TXFD / TXTD (`fw_txtd.cpp`)**: 802.11ax HE-SIG-B MU-MIMO/OFDMA user descriptors (`TXFD: bad he_sig_b1_mu`, `bad he_sig_b2_ofdma`, `ERR_TXFD_INV_DMA_DONE2_11AX/11AC_MU/11N/11B`).
- **RXTD / DEMFRONT / ROBE**: Real-time RX sizing, bandwidth switching (`RXTD: Invalid bandwidth mode`), OFDMA RU allocation (`ERR_DEMF_INV_RU_TYPE_CFG_RU`), ROBE EOP/CRC handling (`ERR_ROBE_FORCE_CRASH_EOP`), and DFS radar packet capture (`DFS: Inv dst_addr`).
- **Beamforming (TXBF / CBF / IBF / EBF)**: Explicit/Implicit beamforming CV matrix steering & DDR CBF buffer management (`ERR_NO_CBF_STORAGE_IN_DDR`, `ERR_CBF_DONE_CNT_MISMATCH`, `EBF_WHILE_IBF_HANDLING`).
- **IPC Ring Handling**: `ERR_append_ipc_buf_in_flight`, `CRASH_IPC_BUF_NOT_AVAILABLE`, `ERR_SSCAN_FORCE_CRASH`.

### 7.3 M3 Internal Memory & Peripheral Map (From M3's Perspective)

Note that the PIL ELF wrapper tags `e_machine = EM_386(3)` purely as a Qualcomm PIL loader convention; segment 2 (`0x2000`, `327,680` B) is pure ARM Cortex-M3 Thumb-2 code linked at local address **`0x0000_0000`** (matching each PHY's 512 KiB `PCSS_PDMEM`):

| M3 Local Address | Corresponding Q6 Phys (`PHYA0` / `A1` / `B`) | Size / Span | Contents / Hardware Role |
|---|---|---|---|
| `0x0000_0000..0x0000_03ff` | `0x0c40_0000..` (`+0x20_0000` stride) | 1 KiB | ARMv7-M Vector Table: `SP = 0x0004_fff0`, `Reset = 0x0000_0401`, `NMI = 0x44d`, `HardFault = 0x42d`, `PendSV = 0x30209`, `IRQ0..N = 0x301d1` |
| `0x0000_0400..0x0000_0fff` | `0x0c40_0400..0x0c40_0fff` | 3 KiB | `Reset_Handler` (enables SysTick `0xe000_e010` reload `0x00ff_ffff`, CTRL=`0x5`) + **Q6<->M3 Shared IPC Control Header** (`0x480..0x9ff`) |
| `0x0000_1000..0x0001_7fff` | `0x0c40_1000..0x0c41_7fff` | 92 KiB | Zero-initialized BSS, M3 IRQ dispatch table (`0x0001_cd84`), Q6<->M3 IPC descriptor rings & PHY scratchpad |
| `0x0001_8000..0x0001_cfff` | `0x0c41_8000..0x0c41_cfff` | 20 KiB | Initialized `.data` / `.rodata` tables (build tag `"W3014"` at `0x181a0`) |
| `0x0001_d000..0x0004_efff` | `0x0c41_d000..0x0c44_efff` | 200 KiB | Main Thumb-2 `.text` + inline literal pools + assert strings |
| `0x0004_f800..0x0004_ffff` | `0x0c44_f800..0x0c44_ffff` | 2 KiB | Main Stack (`0x4fff0` down to `0x4f800`, painted with `0xdead` guard pattern at `0x27982`) |
| **`0x0008_0000..0x0008_03ff`** | `0x0c48_0000` (`PCSS`) | 1 KiB | **Local `PCSS` CSR**: `+0x30` (IPSR trace/IPC reg written at `0x2187c`), **`+0x34`** (25 refs in M3 — primary PCSS IPC/status reg), `+0x38` |
| `0x0008_0400..0x0008_17ff` | `0x0c48_0400` (`PCSS_DMAC0..4`) | 5 KiB | Local PHY DMA controllers (`0x80400`, `0x80a14..0x81528`) |
| `0x0008_3000..0x0008_303f` | `0x0c48_3000` | 64 B | IRQ active-ID / status scratch (`0x83004` written with `irq_num` on IRQ entry & `0xffff` on exit at `0x301ee..0x301fe`) |
| `0x0008_8000..0x0008_ffff` | `0x0c48_8000` (`TXTD`) | 32 KiB | Local `TXTD` baseband registers (`0x8d2e0` has 61 refs!) |
| `0x0010_0000..0x001f_ffff` | `0x0c50_0000..0x0c5f_ffff` | 1 MiB | Local `TXFD` (`0x10_0000`, 362 refs), `ROBE` (`0x12_0000`), `RXTD` (`0x12_8000`), `DEMFRONT` (`0x13_0000`), `PHYRF` (`0x1a_0000`), `IRON2G` (`0x1c_0000`) |
| `0xe000_e010..0xe000_ed24` | M3 Private Peripheral Bus | — | Standard ARM Cortex-M3 `SysTick` (`0xe000_e010/e018`), `NVIC` (`0xe000_e100..e29c`), `SCB` (`0xe000_ed00..ed24`) |

### 7.4 Q6 <-> M3 Boot & Shared-SRAM IPC Protocol

1. **Image Load & Boot**: Linux `ath11k` downloads `m3_fw.b02` into DDR (`0x4b00_0000`) and notifies Q6 via QMI (`QMI_WLFW_M3_INFO_REQ`). Q6 (`platform_m3.c`) copies the 320 KiB image into `PHYA0_PCSS_PDMEM` (`0x0c40_0000`), `PHYA1_PCSS_PDMEM` (`0x0c60_0000`), and `PHYB_PCSS_PDMEM` (`0x0c80_0000`), then releases M3 reset via `PCSS` (`0x0c48_0010` / `0x0c28_0000` bit 4).
2. **Shared PDMEM Mailbox (`PDMEM + 0x0480..0x09ff`)**:
   - M3 startup (`0x27958`) writes its IPC descriptor table pointer (`0x0001_d17c`) to `0x0000_0490` and ring count (`0x8`) to `0x0000_0494`.
   - Q6 directly reads/writes the exact corresponding PDMEM slots across all three PHYs (verified in `q6_fw.elf`):
     - `PDMEM + 0x0144` (`0x0c40_0144`, `0x0c60_0144`)
     - `PDMEM + 0x0480` (`0x0c40_0480`, `0x0c60_0480`, `0x0c80_0480`) — shared IPC header base
     - `PDMEM + 0x07d8`, `+0x0828`, `+0x0888` (`0x4b3f0424`, `0x4b2bae3c`) — M3 status / telemetry slots
     - `PDMEM + 0x093c` (`0x0c40_093c`, `0x0c80_093c`, cleared by Q6 at `0x4b3ec638`) — IPC ring control/ack word
3. **IPC Ring Feeder & Doorbells**: Q6's `pcss_ring_feeder.c` and `hca_HwComponentBbLithium_pcss_ipc.cpp` (`PcssIpcRingIRQHandler`) maintain circular head/tail/shadow-head IPC rings in PDMEM + DDR (e.g., SSCAN / DFS / CBF / PHY-debug streams) signaled via `PCSS` IRQ doorbell registers (`0x0c48_0010`, `0x0c48_0030..0x0c48_0038`) and M3 `NVIC` interrupts.

---

## 8. Linux `ath11k` Standard Datapath vs. NSS Wi-Fi Offload (`nss_offload=1`)

When Linux `ath11k` runs on IPQ8074 (OpenWrt `qualcommax` / QSDK), the **Q6 firmware binary is identical** in both standard and NSS-offload modes; the difference lies in **which processor owns the UMAC data-path SRNG rings** and a small set of WMI/HTT configuration flags negotiated by `ath11k_nss` + `qca-nss-drv` (`nss_wifili`):

| Layer | Standard Linux `ath11k` (`nss_offload=0`) | NSS Hardware Offload (`nss_offload=1`, `ath11k_nss` + `nss_wifili`) |
|---|---|---|
| **QMI (`wlfw`)** | Standard QMI bring-up (`MSA`, `BDF`, `CALDB`, `M3_DUMP`, `M3_INFO`, `WLAN_CFG` CE/IRQ map). | **Identical QMI handshake** — Q6 sees no QMI schema change. |
| **CE0..CE11 & HTC** | APPS owns all active CE pipes (CE0..5, CE7, CE9) for HTC/WMI/HTT/PKTLOG. | **Unchanged** — APPS continues to own all CE pipes, HTC, and WMI control path. |
| **WMI Control Path** | APPS configures `WMI_INIT` (`target_mem_cfg`), vdevs, peers, keys, beacons, mgmt TX/RX over CE3/7/9 <-> CE2. | APPS still owns WMI, plus enables NSS-compatible flags in `WMI_INIT` / `WMI_PDEV_SET_PARAM` / `WMI_VDEV_SET_PARAM` (e.g., Ethernet encap/decap mode `WMI_VDEV_PARAM_TX_ENCAP_TYPE = ETHERNET`, `RX_DECAP_TYPE = ETHERNET`, `ast_override_support`, `ext_rx_stats` via HTT) and mirrors peer/vdev state to NSS via `nss_wifi_vdev_*` / `nss_wifili_peer_*` messages. |
| **HTT Control (`CE4` <-> `CE1`)** | APPS sends `HTT_H2T_MSG_TYPE_SRING_SETUP` (for LMAC `RXDMA0/1`), `RX_RING_SELECTION_CFG`, `TX_MODE_SWITCH`, and processes `HTT_T2H_MSG_TYPE_PPDU_STATS_IND` / `EXT_STATS_CONF` / `PEER_MAP_V2`. | APPS still sends `HTT_H2T_MSG_TYPE_SRING_SETUP`, passing the **NSS-allocated DDR physical addresses** for `RXDMA_BUF`/`RXDMA_DST`, and forwards `HTT_T2H` peer-map / T2H stats (`PEER_MAP_V2`, `PEER_UNMAP_V2`, `PPDU_STATS`) to NSS `wifili`. |
| **`SW2TCL1..3` (`0x0ca4_4510..4618`)** | APPS CPU writes TX descriptors (`hal_tcl_data_cmd`) and rings `0x0ca4_6000..6010` HP. | **NSS `wifili` coprocessor** owns `SW2TCL1..3` (and `TCL_CMD`/`TCL_STATUS`) directly; `ath11k_nss` passes ring physical base, size, and MMIO HP/TP offsets (`0x0ca4_6000..`) inside **`nss_wifili_init_msg`**. |
| **`WBM2SW0..2` (`0x0ca3_4910..49c0`)** | APPS CPU reaps TX completions (`hal_wbm_release_ring`) from `0x0ca3_70c0..70d0`. | **NSS `wifili`** owns `WBM2SW0..2` TX completion rings + `WBM_IDLE_LINK` (`0x0ca3_4860`) + `SW2WBM_RELEASE` (`0x0ca3_48b8`); **`WBM2SW3` (`0x0ca3_4a18`)** RX-error/release is shared/routed to NSS or host exception path. |
| **`REO2SW1..3` (`0x0ca3_829c..834c`)** | APPS CPU reaps reordered RX frames from `REO2SW1..4` (`0x0ca3_b038..b050`) and refills `RXDMA_BUF`. | **NSS `wifili`** owns `REO2SW1..3` (`REO_DST`), `REO_EXCEPTION` (`0x0ca3_83fc`), `REO_REINJECT` (`0x0ca3_8454`), and per-pdev `RXDMA_BUF` refill rings! Unaccelerated/mgmt/exception frames are punted from NSS to APPS `ath11k_nss` via NSS host queues. |
| **Q6 Firmware Contract** | Q6 only interacts with UMAC hardware (`TCL`/`TQM`/`REO`/`WBM`/`RXDMA`) and `CE` rings via physical DDR addresses programmed by `HTT_SRING_SETUP` and UMAC R0 registers. | **Transparent to Q6**: as long as our Rust Q6 firmware honors standard `QMI`, `WMI` (including Ethernet encap/decap + `PEER_MAP_V2`), `HTT_H2T_SRING_SETUP`, and real hardware `CE`/`TCL`/`REO`/`WBM` rings, both `nss_offload=0` and `nss_offload=1` work without Q6-side NSS code! |

---

## 9. Real IPQ8074 `board-2.bin` BDF Binary Schema (128 KiB TLV Format)

Every IPQ8074 hw2.0 BDF inside `board-2.bin` is exactly **`131,072` bytes (`0x20000`, 128 KiB)**. Unlike older flat `ath10k` board structs, the IPQ8074/IPQ6018 BDF payload is a **self-describing sequence of 30 contiguous TLV sections (`ID = 1..30`)** that tile `0x00000..0x20000` with zero gaps.

### 9.1 Global Integrity Checksum & TLV Framing

- **16-bit XOR Checksum (100% verified across all 11 IPQ8074 boards and IPQ6018)**:
  - Compute the bitwise XOR of every 16-bit little-endian word from `0x00000` to `0x1fffe` (`65,536` words).
  - Valid BDF invariant: **`XOR16(bdf[0..131072]) == 0xFFFF`** (enforced by Q6 `phyrf_bdf.c:error in BDF CRC sum = %x`).
  - The compensating checksum word is stored at **`0x000a..0x000b` (`u16 LE`)** inside Section 1.
- **Per-Section TLV Framing (`8`-byte header per section)**:
  ```c
  struct bdf_tlv_section {
      uint16_t section_id;    // 1..30 (0x0001..0x001e) on IPQ8074; 1..31 on IPQ6018
      uint16_t section_len;   // byte count AFTER section_id+section_len (next = off + 4 + section_len)
      uint32_t reserved;      // always 0x00000000 (included in section_len)
      uint8_t  data[section_len - 4];
  };
  ```
  Verification: Section 30 (`id = 0x001e`) starts at `0x1f618` with `len = 0x09e4`; `0x1f618 + 4 + 0x09e4 = 0x20000` (`131,072` B) **exact**! (In `Yuncore-AX880`, Section 29 extends to `0x20000` with `len = 0x0adc`.)

### 9.2 Section 1 (`0x00000..0x00407`) — Base Header Fields

| Offset | Size | Field | `board-id=658` (QNAP 301w / HK01) | `board-id=528` / `255` | `255,variant=Yuncore-AX880` | Meaning |
|---:|---:|---|---|---|---|---|
| `0x0000` | 2 B | `section_id` | `0x0001` | `0x0001` | `0x0001` | Base Header section ID (`1`) |
| `0x0002` | 2 B | `section_len` | `0x0404` (`1028` B) | `0x0404` | `0x0404` | Section byte length (`+4 = 0x0408`) |
| `0x0004` | 4 B | `reserved` | `0x0000_0000` | `0x0000_0000` | `0x0000_0000` | Reserved / sub-version |
| `0x0008` | 2 B | `bdf_length` | `0x8000` (`32768 * 4`) | `0x8000` | `0x8000` | Total BDF size (`0x8000` dwords = 128 KiB; IPQ6018 stores `0x0000` = 64 KiB wrap) |
| `0x000a` | 2 B | `checksum16` | `0x40aa` | `0xe422` | `0xc54b` | 16-bit XOR checksum (`XOR16(all) == 0xFFFF`) |
| `0x000c` | 2 B | `template_ver` | `0x0418` | `0x0418` | `0x0418` | BDF schema/template version (`0x0418` = IPQ8074 hw2.0; `0x0101` = IPQ6018) |
| `0x000e` | 36 B | `macAddr[0..5]` | `00:03:7f:12:34:56..5b` | `00:03:7f:12:34:56..5b` | `00:03:7f:12:34:56..5b` | 6 factory default MACs (overridden by host/ART partition) |
| `0x003a` | 1 B | `board_id_lo` | `0x92` (`658 & 0xff`) | `0x10` (`528 & 0xff`) | `0x90` | Board ID low byte (`528..534` -> `0x10..0x16`, `656..660` -> `0x90..0x94`) |
| `0x003b` | 1 B | `sku_rev_tag` | `0x52` | `0x5f` | `0x31` | Board RF SKU / revision tag |
| `0x0040` | 4 B | `boardFlags` | `0x0000_0034` | `0x0000_0034` | `0x0000_0034` | Board feature flags (`0x25` on 529, `0x24` on 531, `0x74` on 534) |
| `0x0044` | 4 B | `miscFlags` | `0x0000_0100` | `0x0000_0100` | `0x0000_0100` | Miscellaneous flags (coex / XTAL / FEM) |
| `0x0050` | 8 B | `regDmn[0..3]` | `0x0000, 0x0190, 0x0000, 0x0102` | identical | identical | Default regulatory domain words |
| `0x007c` | 4 B | `xtal_flags` | `0x0000_6000` | `0x0000_6000` | `0x0000_6000` | XTAL / RF clock flags |
| `0x0180` | 197 B | `base_rf_cfg` | `12 01 11 01 ... 37 3c` | identical | differs at `0x230..0x244` | Per-PHY/per-chain baseline XTAL/thermal/NF/CCA parameters |

### 9.3 Section 2 (`0x00408..0x00607`) — Tri-Radio Chain Masks & FEM Topology

Section 2 (`len = 0x01fc` = `508` B = `4 + 3 * 168` B on IPQ8074 vs. `0x0154` = `340` B = `4 + 2 * 168` B on dual-radio IPQ6018) holds **three `0xa8`-byte (`168` B) per-radio modal/chain descriptors**:
- **Radio 0 (`+0x008`, abs `0x0410`, 5 GHz-High)**: `flags = 0x1555`, **`txChainMask = 0x000f` (4x4)**, **`rxChainMask = 0x000f` (4x4)**, chain/antenna map `54 76 54 76 54 76 54 76`
- **Radio 1 (`+0x0b0`, abs `0x04b8`, 2.4 GHz)**: `flags = 0x02aa`, **`txChainMask = 0x0003` (2x2 on `658`)**, **`rxChainMask = 0x0003`**
- **Radio 2 (`+0x158`, abs `0x0560`, 5 GHz-Low)**: `flags = 0x1555`, **`txChainMask = 0x000f` (4x4)**, **`rxChainMask = 0x000f` (4x4)**, chain/antenna map `54 76 54 76 54 76 54 76`

### 9.4 Complete 30-Section IPQ8074 BDF Map (`0x00000..0x20000`)

| ID | Offset | Length | Non-Zero (`658`) | Diff `658` vs `528` | Diff `658` vs `Yuncore` | Decoded Role / Verified Contents |
|---:|---:|---:|---:|---:|---:|---|
| **1** | `0x00000` | `0x0404` (`1,028`) | 166 | 4 | 8 | **Base Header**: length, XOR16 checksum, template ver, 6x MACs, board_id, regDmn, XTAL/base RF config |
| **2** | `0x00408` | `0x01fc` (`508`) | 34 | 21 | 20 | **Radio Chain Masks & FEM Config**: 3 x 168 B per-radio blocks (`tx/rxChainMask`, FEM PA/LNA modes) |
| **3** | `0x00608` | `0x020c` (`524`) | 180 | 10 | 2 | **PHY / Spur / Modal Header**: channel filter & spur mitigation / modal config (`01 18 08 03` repeating per-channel) |
| **4** | `0x00818` | `0x041c` (`1,052`) | 97 | 15 | 10 | **2G/5G FEM / Antenna Switch / Gain Table Config** |
| **5** | `0x00c38` | `0x02c0` (`704`) | 12 | 0 | 0 | **Chain-Mask & Band-Capability Ext** (`0x000f / 0x000f` masks) |
| **6** | `0x00efc` | `0x02cc` (`716`) | 0 | 0 | 0 | Reserved / unused on hw2.0 (all zero) |
| **7** | `0x011cc` | `0x0118` (`280`) | 153 | 3 | 0 | **2G/5G Noise Floor (`NF`) & CCA Thresholds** |
| **8** | `0x012e8` | `0x9acc` (`39,628`) | 4,189 | 3,283 | 0 | **TX Power Calibration Piers (`calPierData2G` / `calPierData5G` / `CLPC`)**: starts with 2.4 GHz piers `70 7a 89 98 a2 ac` (`2300 + b` = `2412, 2422, 2437, 2452, 2462, 2472 MHz`) |
| **9** | `0x0adb8` | `0x0728` (`1,832`) | 504 | 56 | 14 | **TX Gain / GLUT / DAC Backoff Tables** (`02 04 05 08 0a 0c 0e 0f ...` monotonic gain steps) |
| **10** | `0x0b4e4` | `0x0804` (`2,052`) | 336 | 0 | 0 | **2G Target Power Piers & Base Rates**: starts with `70 89 9d ac` (`2412, 2437, 2457, 2472 MHz`) |
| **11** | `0x0bcec` | `0x00bc` (`188`) | 137 | 6 | 0 | **Thermal / Slope / Power-Delta Compensation** (`32 ff` repeating pairs) |
| **12** | `0x0bdac` | `0x1404` (`5,124`) | 2,187 | 1,328 | 2,193 | **Per-Rate Target Power Tables (CCK/OFDM/HT/VHT/HE, `0.25 dBm` units)**: `0x6c` = `27.0 dBm` (`658`), `0x50` = `20.0 dBm` (`Yuncore-AX880`) |
| **13** | `0x0d1b4` | `0x93e8` (`37,864`) | 24,400 | 0 | 0 | **CTL (Conformance Test Limit) Regulatory Power Tables**: FCC/ETSI/MKK limits across 20/40/80/160 MHz & NSS (`0x3f` = max) |
| **14** | `0x165a0` | `0x0804` (`2,052`) | 372 | 0 | 0 | **2G/5G PAPRD / DPD Training Config & Pier Indices** |
| **15** | `0x16da8` | `0x1804` (`6,148`) | 341 | 0 | 206 | **SAR / Regulatory Extended Power Limits** |
| **16** | `0x185b0` | `0x0804` (`2,052`) | 0 | 0 | 0 | Reserved / 6 GHz or ext SAR (all zero on IPQ8074) |
| **17** | `0x18db8` | `0x006c` (`108`) | 0 | 0 | 0 | Reserved (all zero) |
| **18** | `0x18e28` | `0x0154` (`340`) | 12 | 0 | 0 | **TPC Power Measurement Delay / Closed-Loop Timing** |
| **19** | `0x18f80` | `0x0804` (`2,052`) | 5 | 0 | 0 | **Misc PHY/RF Tuning (`0x4e20 = 20000`)** |
| **20** | `0x19788` | `0x1c04` (`7,172`) | 3,275 | 0 | 1,671 | **RX Gain / LNA / FEM Calibration & RSSI Offset Tables** |
| **21** | `0x1b390` | `0x0054` (`84`) | 60 | 0 | 0 | **Per-Chain Power Delta / Max Tx Power Caps** (`0x3c = 15.0` / `30.0 dBm`) |
| **22** | `0x1b3e8` | `0x00bc` (`188`) | 0 | 0 | 0 | Reserved (all zero) |
| **23** | `0x1b4a8` | `0x00fc` (`252`) | 0 | 0 | 0 | Reserved (all zero) |
| **24** | `0x1b5a8` | `0x028c` (`652`) | 459 | 120 | 0 | **Per-Band RX Gain Cal / Temp Comp** (`2a ff 2c ff ...`) |
| **25** | `0x1b838` | `0x005c` (`92`) | 16 | 0 | 0 | **5 GHz One-Point / Calibration Piers**: `4c 58 68 8c a0 b4 bd cd` (`4800 + 5*b` = `5180, 5240, 5320, 5500, 5600, 5700, 5745, 5825 MHz`) |
| **26** | `0x1b898` | `0x0028` (`40`) | 16 | 0 | 8 | **Band-Edge / Channel Backoff LUT** |
| **27** | `0x1b8c4` | `0x03e4` (`996`) | 0 | 0 | 0 | Reserved (all zero) |
| **28** | `0x1bcac` | `0x3870` (`14,448`) | 0 (`658`) / **5,378 (`528`)** | 5,378 | 0 | **Pre-Calibrated DPD / RxGain Factory Cal Data**: `u16` MHz header (`2412, 2437, 2462, 5180, 5240, 5300...`) populated in `528`/`255`, zeroed in `658` (generated live into `CALDB`) |
| **29** | `0x1f520` | `0x00f4` (`244`) | 0 | 0 | — | Trailing reserved / ext section (`len = 0x0adc` in `Yuncore-AX880` combining 29+30) |
| **30** | `0x1f618` | `0x09e4` (`2,532`) | 0 | 0 | — | Trailing padding section (terminates at exactly `0x20000`) |

---

## 10. Actionable Handoff Checklist for Track A (Rust Q6 Firmware Bring-Up)

1. **Q6 MMIO Virtual Address Mapping**: Either map `0x0c00_0000..0x0dff_ffff` 1:1 in our bare-metal Q6 TLB or adopt QURT's `0xe500_0000` VA; keep all Rust MMIO constants anchored to **physical `0x0c00_0000`** with a single `WCSS_BASE` offset.
2. **Milestone 3 Real CE0..CE11 Driver**:
   - Configure Q6-side `CE[n]_DST` + `CE[n]_DST_STATUS` (`0x0ca0_1000 + n*0x2000`) for Host->Target pipes (`CE0`, `CE3`, `CE4`, `CE7`, `CE9`) and `CE[n]_SRC` (`0x0ca0_0000 + n*0x2000`) for Target->Host pipes (`CE1`, `CE2`, `CE5`).
   - Use exact R2 offsets: `SRC_HP = +0x400`, `SRC_TP = +0x404`, `DST_HP = +0x400`, `DST_TP = +0x404`, `DST_STATUS_HP = +0x408`, `DST_STATUS_TP = +0x40c`, and issue Hexagon `barrier` after every HP/TP MMIO store.
3. **Milestone 4 Real Data Path (`TCL`/`WBM`/`REO`)**:
   - Use verified IPQ8074 UMAC bases: `WBM = 0x0ca3_4000` (`IDLE_LINK +0x0860`, `WBM2SW0 +0x0910`, R2 `+0x30b0..+0x30dc`), `REO = 0x0ca3_8000` (`REO2SW1 +0x029c`, R2 `+0x3038..+0x3074`), `TQM = 0x0ca3_c000`, `TCL = 0x0ca4_4000` (`SW2TCL1 +0x0510`, R2 `+0x2000..+0x2034`).
   - Do **not** use QCN9074 `+0x14`-shifted WBM offsets (`0x0874`/`0x0924`).
4. **BDF Validation in Rust Q6**: Validate `XOR16(bdf[0..131072]) == 0xFFFF`, walk TLV sections `1..30` via `(id: u16, len: u16)` to `0x20000`, extract 6 MACs from `0x000e`, `regDmn` from `0x0050`, and tri-radio `tx/rxChainMask` from Section 2 (`0x0410`, `0x04b8`, `0x0560`).
5. **Q6 Watchdog & M3 Bring-Up**: Pet `QDSP6SS_WDOG_RESET` at `0x0cd8_2000` (write `1`), load `m3_fw` into `PHYA0`/`PHYA1`/`PHYB` PDMEM (`0x0c40_0000` / `0x0c60_0000` / `0x0c80_0000`), and exchange PHY IPC via `PDMEM + 0x0480..0x09ff` & `PCSS + 0x10/+0x30..0x38`.
