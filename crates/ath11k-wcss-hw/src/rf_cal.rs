//! `#![no_std]` Qualcomm **IPQ8074 (Hawkeye hw2.0)** QCN5024/QCN5054 RF Transceiver,
//! `ZINC_RFA_CMN`/`PMM` PLL Clock Control, Synthesizer Channel Tuning, and Hardware
//! Calibration Engine (`RXDCO`, `TXLO/IQCAL`, `DPD/PAPRD`, `AGC/ANI/NF`, `TPC/GLUT`,
//! `CALDB`) driver.
//!
//! Every MMIO register address, bitfield, PLL divider equation, 13-subband VCO tank table,
//! and calibration sequence in this module is extracted directly from `q6_fw.elf`
//! (`WLAN.HK.2.9.0.1-02146`, Hexagon v55 disassembly) and documented in
//! `docs/ipq8074-rf-cal-re.md`.

use crate::bdf::{compute_xor16_checksum, BdfImage, BdfSectionId, BDF_XOR16_EXPECTED};
use crate::hwio::{mmio_barrier, mmio_read32, mmio_write32, wcss, wcss_phys_to_q6_virt};
use crate::phy_rf::{self, CHAINS_PER_PHY};
use crate::HwError;

use core::fmt;

// ============================================================================
// Constants: Register Maps, Strides, Sentinel Values & DDR Memory Regions
// ============================================================================

/// Error sentinel returned by `phyBase + 0x1c8004` when the external RFIC link is down.
pub const RFA_CHIP_ID_FAULT_SENTINEL: u32 = 0xdead_c0de;

/// Per-chain register block stride inside `PHYRF` (`0x1b0000..0x1bffff`, 4 chains).
pub const PHYRF_CHAIN_STRIDE: u32 = 0x0000_4000;

/// Per-chain register block stride inside `IRON2G` (`0x1e0000..0x1fffff`, 4 chains).
pub const IRON2G_CHAIN_STRIDE: u32 = 0x0000_8000;

/// Effective PLL integer step frequency in MHz (`3 * 48 MHz XTAL = 3/4 * 192 MHz PFD`).
pub const PLL_SDM_STEP_MHZ: u32 = 144;

/// Fractional-N SDM resolution bits (`23`-bit fractional accumulator in `bits[22:0]`).
pub const PLL_SDM_FRAC_BITS: u32 = 23;

/// `2^23 = 8_388_608` SDM fractional denominator.
pub const PLL_SDM_FRAC_SCALE: u64 = 1u64 << PLL_SDM_FRAC_BITS;

/// Bitmask of the 23-bit `N_FRAC` field in `IRON2G_SYNTH0_SDM_N_FRAC` (`+0x1d6000`).
pub const PLL_SDM_FRAC_MASK: u32 = 0x007f_ffff;

/// Bitmask of the 9-bit `N_INT` field (unshifted).
pub const PLL_SDM_N_INT_MASK: u32 = 0x01ff;

/// `IRON2G_SYNTH0_SDM_CFG` (`+0x1d6008`) value for hardware 5 MHz channel-grid LUT mode.
pub const SYNTH_SDM_CFG_GRID_MODE: u32 = 0x0042_aaaa;

/// `IRON2G_SYNTH0_SDM_CFG` (`+0x1d6008`) value for manual fractional-N SDM override mode.
pub const SYNTH_SDM_CFG_MANUAL_SDM: u32 = 0x0242_aaaa;

/// Persistent QMI-allocated `CALDB` DDR base address (`4 MiB`).
pub const CALDB_DDR_BASE: u32 = 0x4ba0_0000;

/// Standard `CALDB` DDR aperture size (`4 MiB`).
pub const CALDB_SIZE_BYTES: usize = 0x0040_0000;

/// QMI-downloaded BDF DDR base address (`128 KiB`).
pub const BDF_DDR_BASE: u32 = 0x4b0c_0000;

/// QMI-downloaded ART factory `caldata` DDR base address.
pub const CALDATA_DDR_BASE: u32 = 0x4b0e_0000;

/// Per-PHY `CALDB` header descriptor stride in bytes (`0xd8 = 216` B, verified at `0x4b2d8cac`).
pub const CALDB_PHY_DESC_STRIDE: usize = 0xd8;

/// Byte offset of the 16-bit XOR compensating checksum inside each `CALDB` descriptor.
pub const CALDB_CHECKSUM_OFFSET: usize = 0x08;

/// Maximum safe single-chain (`chain 0`) TX power ceiling in quarter-dBm (`40` = `10.0 dBm`).
pub const MAX_SAFE_1CHAIN_TX_POWER_QDBM: u8 = 40;

/// Maximum safe 2-chain (`chains 0 & 1`, `0x03` / `0x30`) TX power ceiling in quarter-dBm (`56` = `14.0 dBm`).
pub const MAX_SAFE_2CHAIN_TX_POWER_QDBM: u8 = 56;

/// Maximum safe 4-chain (`chains 0..3`, `0x0F` / `0xF0`) TX power ceiling in quarter-dBm (`70` = `17.5 dBm`).
pub const MAX_SAFE_4CHAIN_TX_POWER_QDBM: u8 = 70;

/// Single-chain (`chain 0` only) RF chain mask for low-power calibrated TX bring-up.
pub const SINGLE_CHAIN_0_MASK: u8 = 0x01;

/// 2-chain (`chains 0 & 1`) RF chain mask for 2.4 GHz `2x2` or local `PHYA1` `2x2` calibrated TX.
pub const TWO_CHAIN_01_MASK: u8 = 0x03;

/// 4-chain (`chains 0..3`) local RF chain mask for standalone or local `PHYA1` `4x4` calibrated TX.
pub const FOUR_CHAIN_03_MASK: u8 = 0x0f;

/// Wave 4A HK09 coupled 5 GHz 1-chain TX mask (`chain 4` = local chain 0 on `PHYA1` QCN5054).
pub const COUPLED_5G_CHAIN_4_MASK: u8 = 0x10;

/// Wave 4B-1A HK09 coupled 5 GHz 2-chain TX mask (`chains 4 & 5` = local chains 0 & 1 on `PHYA1`).
pub const COUPLED_5G_2CHAIN_45_MASK: u8 = 0x30;

/// Wave 4B-2 HK09 coupled 5 GHz 4-chain TX mask (`chains 4..7` = local chains 0..3 on `PHYA1`).
pub const COUPLED_5G_4CHAIN_47_MASK: u8 = 0xf0;

/// `ZINC_RFA_CMN`, `WCMN` & `PMM` / `CC` physical MMIO register addresses.
pub mod rfa_clk_regs {
    use crate::hwio::wcss;

    /// `WCMN + 0x002c` (`0x0cb5_002c`) — per-PHY SW reset & DBS/SBS mode register
    /// (`0x4b375bc8..0x4b375c1c`, `0x4b376228..0x4b37631c`).
    pub const WCMN_PHY_SW_RESET: u32 = wcss::WCMN_BASE + 0x002c;
    /// `WCMN + 0x002c` `bit[0]` — `PHYA0` SW reset (clear to release).
    pub const WCMN_PHYA0_SW_RESET_BIT: u32 = 1 << 0;
    /// `WCMN + 0x002c` `bit[1]` — `PHYA1` SW reset (clear to release).
    pub const WCMN_PHYA1_SW_RESET_BIT: u32 = 1 << 1;
    /// `WCMN + 0x002c` `bit[2]` — `PHYB` SW reset (clear to release).
    pub const WCMN_PHYB_SW_RESET_BIT: u32 = 1 << 2;
    /// `WCMN + 0x002c` `bit[3]` — `PHYA` SBS split-band mode bit (clear for 4x4 DBS).
    pub const WCMN_PHYA_SBS_MODE_BIT: u32 = 1 << 3;

    /// `PMM + 0x170` — PMM clock-switch handshake register.
    pub const PMM_CLK_SWITCH_HS: u32 = wcss::PMM_BASE + 0x0170;
    /// `PMM + 0x1c4` — `PLL_A` enable (`bit[0]`) & lock status (`bit[31]`).
    pub const PMM_PLL_A_CTL_STAT: u32 = wcss::PMM_BASE + 0x01c4;
    /// `PMM + 0x1c8` — `PLL_B` enable (`bit[0]`) & lock status (`bit[31]`).
    pub const PMM_PLL_B_CTL_STAT: u32 = wcss::PMM_BASE + 0x01c8;

    /// `PLL_A` / `PLL_B` enable bit (`bit[0]`).
    pub const PMM_PLL_ENABLE_BIT: u32 = 1 << 0;
    /// `PLL_A` / `PLL_B` lock status bit (`bit[31]`).
    pub const PMM_PLL_LOCK_BIT: u32 = 1 << 31;

    /// `ZINC_RFA_CMN_PLL_B + 0x18` — `PLL_B` reset/override register.
    pub const ZINC_PLL_B_RST_CTRL: u32 = wcss::ZINC_RFA_CMN_BASE + 0x2018;
    /// `ZINC_RFA_CMN_BIASCLKS_B + 0x14` — `PLL_B` bias & band divider control.
    pub const ZINC_BIASCLKS_B_CTRL: u32 = wcss::ZINC_RFA_CMN_BASE + 0x2114;
    /// `ZINC_RFA_CMN_PHYB_ROOTCLKGEN + 0x08` — `PHYB` root clock mux & gate.
    pub const ZINC_PHYB_ROOTCLKGEN_CTRL: u32 = wcss::ZINC_RFA_CMN_BASE + 0x4008;

    /// `ZINC_RFA_CMN` 12x `WL_DAC` base addresses (`PHYA0`, `PHYA1`, `PHYB`, `+0x800`/chain).
    pub const ZINC_WL_DAC_PHYA0_CH0: u32 = wcss::ZINC_RFA_CMN_BASE + 0x8180;
    pub const ZINC_WL_DAC_PHYA1_CH0: u32 = wcss::ZINC_RFA_CMN_BASE + 0xa180;
    pub const ZINC_WL_DAC_PHYB_CH0: u32 = wcss::ZINC_RFA_CMN_BASE + 0xc180;
    pub const ZINC_WL_DAC_CHAIN_STRIDE: u32 = 0x0800;

    /// `WL_DAC` bias initialization register offsets & verified values (`0x4b32aba0..ac`).
    pub const WL_DAC_BIAS_REG0_OFF: u32 = 0x0014;
    pub const WL_DAC_BIAS_REG1_OFF: u32 = 0x0018;
    pub const WL_DAC_BIAS_REG2_OFF: u32 = 0x0020;
    pub const WL_DAC_BIAS_VAL0: u32 = 0x0000_000c;
    pub const WL_DAC_BIAS_VAL1: u32 = 0x0000_0001;
    pub const WL_DAC_BIAS_VAL2: u32 = 0x0000_0070;

    /// `ZINC_BIASCLKS_B_CTRL` bitfields (`0x4b3a26e8..0x4b3a2764`).
    pub const BIASCLKS_B_EN_BIT: u32 = 1 << 25;
    pub const BIASCLKS_B_BIAS_CLK_BIT: u32 = 1 << 13;
    pub const BIASCLKS_B_5G_DIV_BITS: u32 = 0x000a_0000;
    pub const BIASCLKS_B_DIV_CLEAR_MASK: u32 = 0x03f1_ffff;
    pub const BIASCLKS_B_BIAS_CLEAR_MASK: u32 = 0x03ff_dfff;

    /// `ZINC_PHYB_ROOTCLKGEN_CTRL` bitfields (`0x4b3a24ec..0x4b3a2804`).
    pub const ROOTCLKGEN_BYPASS_PLLB_BIT: u32 = 1 << 21;
    pub const ROOTCLKGEN_OUT_EN_BIT: u32 = 1 << 18;
    pub const ROOTCLKGEN_GATE_MASK: u32 = 0x0ffa_7f80;
    pub const ROOTCLKGEN_SEL_PLLB_MASK: u32 = 0x0fde_7f80;

    /// Default bounded poll limit for `PLL_B` lock (`0x30d40` = 200,000 from `rfClkSwitch.c`).
    pub const DEFAULT_PLL_LOCK_POLLS: u32 = 200_000;
}

/// Register offsets relative to `phyBase` (`0x0c40_0000`, `0x0c80_0000`, or `0x0c60_0000`).
pub mod phy_regs {
    // --- PHY Baseband Active & ID Control (`PCSS_PDMEM` M3 Virtual Registers, NOT HW regs!) ---
    // Kept as documented constants for M3 PDMEM layout reference ONLY; Q6 passive-RX bring-up
    // MUST NOT write these offsets on live running M3 (`0x06bd` = `PCSS_PDMEM_HDR.coupled_mode`!).
    pub const PHY_BB_ID_CFG: u32 = 0x0000_06bc;
    pub const PHY_BB_RX_EN: u32 = 0x0000_07d8;
    pub const PHY_BB_ACTIVE_0: u32 = 0x0000_0800;
    pub const PHY_BB_ACTIVE_1: u32 = 0x0000_0828;

    // --- PCSS / ROBE / DEMFRONT / RXTD Baseband Control (`0x0008_0000..=0x0013_04ff`) ---
    /// Read-only M3 shared PDMEM opt-in TX telemetry status word (`PDMEM + 0x09CC`, zero stock
    /// refs, disjoint from `0x09D8..=0x09FC`):
    /// `(tx_armed << 31) | (pa_muted << 30) | ((wdog_trips & 0x3F) << 24) | ((tx_abort & 0xFF) << 16) | ((tx_done & 0xFF) << 8) | (tx_start & 0xFF)`.
    pub const PCSS_M3_TX_XRAY_STATUS: u32 = 0x0000_09cc;
    /// Read-only M3 shared PDMEM opt-in TX telemetry 16-bit counter pair (`PDMEM + 0x09D0`,
    /// zero stock refs, disjoint from `0x09D8..=0x09FC`): `((tx_done & 0xFFFF) << 16) | (tx_start & 0xFFFF)`.
    pub const PCSS_M3_TX_XRAY_COUNTS: u32 = 0x0000_09d0;
    /// Read-only M3 shared PDMEM latched `RXTD` IRQ/abort telemetry word (`PDMEM + 0x09D4`, zero
    /// stock refs): `((rxtd_irq_128018 & 0xFFFF) << 16) | (rxtd_abort_128028 & 0xFFFF)`.
    pub const PCSS_M3_RXTD_ABORT_XRAY: u32 = 0x0000_09d4;
    /// Read-only M3 shared PDMEM `DEMFRONT` + `ROBE2` IRQ status word (`PDMEM + 0x09E0`, zero
    /// stock refs): `((demf_130018 & 0xFFFF) << 16) | (robe2_122018 & 0xFFFF)`.
    /// Mirrored by M3 so Q6 NEVER reads M3-only `+0x130018` / `+0x122018` (`0` hits in `q6_fw.elf`).
    pub const PCSS_M3_DEMF_ROBE_XRAY: u32 = 0x0000_09e0;
    /// Read-only M3 shared PDMEM RX IRQ telemetry word (`PDMEM + 0x09FC`, zero stock refs):
    /// `(rxtd_irqs << 16) | ((demfront_irqs & 0xFF) << 8) | (robe_irqs & 0xFF)`.
    pub const PCSS_M3_RX_IRQ_XRAY: u32 = 0x0000_09fc;
    /// `WFAX_PCSS_GLOBAL_CONFIG_L` (`0x0000_09c0` for 2.4 GHz 20 MHz, `bit[10]` = `SW_PHY_ON`).
    pub const PCSS_GLOBAL_CONFIG_L: u32 = 0x0008_0000;
    /// `WFAX_PCSS` PHY state sync / WMAC handoff register (`+0x080068`, `bit[0] = 1` after NFCal).
    pub const PCSS_PHY_STATE_SYNC: u32 = 0x0008_0068;
    /// `TXTD` post-INI IRQ/event mask register (`+0x088060`, `&= 0x0000_fec2`, `0x4b374750`).
    pub const TXTD_IRQ_MASK_POST_INI: u32 = 0x0008_8060;
    /// `ROBE` post-INI control register (`0x4b374744`: `(cur & 0x3f00_0101) | (1 << 17)`).
    pub const ROBE_POST_INI_CTRL: u32 = 0x0012_00b8;
    /// `ROBE2` IRQ status register (`+0x122018`, verified in `m3_fw.elf 0x480fa`, read-only X-ray).
    pub const ROBE2_IRQ_STATUS: u32 = 0x0012_2018;
    /// `DEMFRONT` IRQ status register (`+0x130018`, verified in `m3_fw.elf 0x30532`, read-only X-ray).
    pub const DEMFRONT_IRQ_STATUS: u32 = 0x0013_0018;
    /// `DEMFRONT` RX frontend control (`0x0000_fec2`, `0x4b374780`).
    pub const DEMFRONT_RX_CTRL: u32 = 0x0013_0020;
    /// **DO NOT ASSERT IN RX BRING-UP**: `HcaHwComponentBbQca8074_reset` (`0x4b3f09cc`) /
    /// `m3_fw 0x42a0c` DEMFRONT SW reset register (`+0x130388`). Kept for regression-test guards.
    pub const DEMFRONT_SW_RESET_QCA8074_V1: u32 = 0x0013_0388;
    /// `DEMFRONT` active RX chain mask (`bits[19:16]`) & pri20 subband (`bits[10:8]`, `0x4b373c68`).
    pub const DEMFRONT_RX_CHAIN_PRI20: u32 = 0x0013_0498;

    // --- TXTD (TX Time-Domain Baseband -> DAC Enable, `txtd_setup` 0x4b37c368..0x4b37c5e4) ---
    /// `TXTD` active TX chainmask register (`bits[19:16] = chain_mask`).
    pub const TXTD_CHAINMASK_CTRL: u32 = 0x0008_8090;
    /// `TXTD` baseband clock & TX path enable (`bits[31:24] = 0x9b`).
    pub const TXTD_CLK_PATH_EN: u32 = 0x0008_8098;
    /// `TXTD` digital front-end output enable (`bits[23:16] = 0xa5`).
    pub const TXTD_DFE_OUT_EN: u32 = 0x0008_80cc;

    // --- RXTD (AGC / ANI / EDCCA / NFCal) ---
    /// `RXTD` OFDM/CCK RSSI packet detect thresholds (4 packed signed bytes).
    pub const RXTD_RSSI_THR_L: u32 = 0x0012_80d0;
    /// `RXTD` EDCCA / weak-signal / spur threshold registers (`phyRegRfaSupportIni` `0x4b4e4c08`/`0x4b4e4ce0`).
    pub const RXTD_EDCCA_THR_0: u32 = 0x0012_80e8;
    pub const RXTD_EDCCA_THR_1: u32 = 0x0012_80ec;
    pub const RXTD_EDCCA_THR_2: u32 = 0x0012_80f0;
    pub const RXTD_EDCCA_THR_0_MASK: u32 = 0x1fff_ffec;
    pub const RXTD_EDCCA_THR_0_VAL: u32 = 0x0007_c004;
    pub const RXTD_EDCCA_THR_1_VAL: u32 = 0x002d_0035;
    pub const RXTD_EDCCA_THR_2_VAL: u32 = 0x09c4_002a;
    /// `RXTD` band/segment mode mask register (`+0x128110`, `&= 0x101` in `phyRegIni 0x4b374080..0x4b37415c`).
    pub const RXTD_BAND_MODE_CTRL: u32 = 0x0012_8110;
    pub const RXTD_ANI_MAX_ED_CCA_0: u32 = 0x0012_8120;
    pub const RXTD_ANI_MAX_ED_CCA_1: u32 = 0x0012_8128;
    pub const RXTD_ANI_MAX_ED_CCA_2: u32 = 0x0012_8130;
    /// `RXTD` post-INI mask register (`0x4b374758`: `&= 0x07ff_ffff`).
    pub const RXTD_POST_INI_MASK: u32 = 0x0012_8140;
    /// `RXTD` RX-disable / ungate control (`0x00FF_0000` active RX, `0x00FF_0101` disabled; `m3_fw.elf 0x362f8`).
    pub const RXTD_RX_DISABLE_CTRL: u32 = 0x0012_8178;
    /// `RXTD` hardware NFCal control (`0x4b392470`: set `bit[8]` while triggering `+0x128480`).
    pub const RXTD_NFCAL_CTL: u32 = 0x0012_8188;
    /// `RXTD` CFO/SCO inverse carrier frequency (`(1u64 << 32) / freq_mhz`, `0x4b37c748`).
    pub const RXTD_INV_FREQ_MHZ: u32 = 0x0012_8194;
    /// `RXTD` CCA control (`0x0006_eb91` in `BB_MODE_2G_20M`).
    pub const RXTD_CCA_CTRL: u32 = 0x0012_8198;
    /// `RXTD` 4-chain AGC/CCA timing parameter (`(cur & 0x07ff_fe00) | 0x28`, `0x4b3749b8`).
    pub const RXTD_AGC_CCA_TIMING: u32 = 0x0012_81bc;
    pub const RXTD_ANI_SEC_CCA: u32 = 0x0012_8310;
    /// `RXTD` 2G chain-count gain/CCA timing register 1 (`0x4b375950`).
    pub const RXTD_CHAIN_GAIN_1: u32 = 0x0012_8314;
    /// `RXTD` chain combine mode (`0` for 4-chain `0x0f`, `0x4b374964..0x4b374a34`).
    pub const RXTD_CHAIN_COMBINE_MODE: u32 = 0x0012_83c8;
    /// `RXTD` live AGC/RSSI/CCA status register (read by M3 DMAC at `m3_fw.elf 0x4b1dc`).
    pub const RXTD_LIVE_CCA_STAT: u32 = 0x0012_8470;
    /// `RXTD` Noise Floor (`NFCal`) start/busy trigger (`0x4b392518`: write `1`, poll `bit[0] == 0`).
    pub const RXTD_NFCAL_START: u32 = 0x0012_8480;
    /// `RXTD` live AGC snapshot 0 (`0x0101_140c` in `BB_MODE_2G_20M`).
    pub const RXTD_AGC_SNAP0: u32 = 0x0012_8498;
    /// `RXTD` live event/CCA/packet-detect status register (`m3_fw.elf 0x1f5a2`).
    pub const RXTD_IRQ_EV_STAT: u32 = 0x0012_84a0;
    /// `RXTD` NFCal / CCA / RX sample enable (`0x003f_fc06` master `PHYA0`, `0x013f_fc06` 4-chain `PHYA1` & `PHYB`, `0x4b374538..0x4b374614`).
    pub const RXTD_NFCAL_SAMPLE_EN: u32 = 0x0012_84b8;
    /// `RXTD` secondary-80 MHz segment NFCal / CCA sample enable (`0x00ff_fc06` in 160M, `0x4b3746f4`).
    pub const RXTD_NFCAL_SAMPLE_EN_SEC80: u32 = 0x0012_95c8;
    /// `RXTD` global control, NFCal clock gate, pri20 select, chain count & active chain-mask registers.
    pub const RXTD_GLOBAL_CTRL: u32 = 0x0012_8040;
    pub const RXTD_NFCAL_CTRL_0: u32 = 0x0012_8040;
    pub const RXTD_NFCAL_CTRL_1: u32 = 0x0012_8048;
    /// `RXTD` primary-20 subband select (`bits[2:0]`, `0x4b372ea0`).
    pub const RXTD_PRI20_CHAN: u32 = 0x0012_8050;
    /// TXTD primary 20 MHz segment, encoded like RXTD (0x4b372e74).
    pub const TXTD_PRI20_CHAN: u32 = 0x0008_8480;
    /// `RXTD` active chain count (`N_chains - 1` in `bits[3:0]`, `0x4b3749e4`).
    pub const RXTD_ACTIVE_CHAIN_CNT: u32 = 0x0012_8058;
    /// `RXTD` `phySetRxfePerNrx` 4-chain gain/CCA threshold registers (`0x4b375960..0x4b375b04`).
    pub const RXTD_RXFE_NRX_CTRL_0: u32 = 0x0012_8060;
    pub const RXTD_RXFE_NRX_CTRL_1: u32 = 0x0012_8068;
    pub const RXTD_RXFE_NRX_CTRL_2: u32 = 0x0012_80c0;
    pub const RXTD_RXFE_NRX_CTRL_3: u32 = 0x0012_81a8;
    pub const RXTD_RXFE_NRX_2G_THR: u32 = 0x0012_8248;
    pub const RXTD_RXFE_NRX_GAIN: u32 = 0x0012_8308;
    /// `RXTD` primary active chain mask (`0x0f` for 4-chain, `phySetRxChainMask 0x4b373ca4`).
    pub const RXTD_ACTIVE_CHAIN_MASK: u32 = 0x0012_82d8;
    /// `RXTD` NFCal chain mask A (`0x0f` for 4-chain, copied to `+0x1282d8` during NFCal).
    pub const RXTD_NFCAL_CHAIN_MASK_A: u32 = 0x0012_82e0;
    /// `RXTD` NFCal chain mask B (secondary/80+80; `0` for single-segment).
    pub const RXTD_NFCAL_CHAIN_MASK_B: u32 = 0x0012_82e8;
    pub const RXTD_NFCAL_LOAD: u32 = 0x0012_82d8;
    pub const RXTD_NFCAL_MEASURED: u32 = 0x0012_82e0;
    pub const RXTD_NFCAL_STATUS: u32 = 0x0012_82e8;
    /// Per-chain `RXTD` NFCal load (`+0x12c050 + ch*0x1000`, `0x4b4eeb10`) & measured NF
    /// (`+0x12c078 + ch*0x1000`, `bits[9:0]` signed 10-bit NF, `0x4b392570..0x4b3925b0`).
    pub const RXTD_CH_NFCAL_STRIDE: u32 = 0x0000_1000;
    pub const RXTD_CH0_NFCAL_LOAD: u32 = 0x0012_c050;
    pub const RXTD_CH0_NFCAL_MEASURED: u32 = 0x0012_c078;

    // --- PHYRF Global (TPC / DPD / Shared Cal Sequencer) ---
    /// Coupled slave PHY (`PHYA1`) RX forwarding control (`0x4b373d60..0x4b373e0c`: `0x000c_0002` for HK09 `0xf0`).
    pub const PHYRF_COUPLED_SLAVE_CTRL: u32 = 0x001a_0060;
    /// `PHYRF` mode & clock-rate control (`+0x1a0068`: `0x0036_0006` full-rate 5 GHz 160 MHz, `0x0012_0002` 2.4 GHz / 10 MHz half-rate).
    pub const PHYRF_MODE_CTRL: u32 = 0x001a_0068;
    /// Active RX chain mask (`bits[19:16]`, written by `phySetRxChainMask 0x4b373c40`, read by `phy_dev_NFCal`).
    pub const PHYRF_RX_CHAIN_MASK: u32 = 0x001a_007c;
    /// `PHYRF` SW_PHY_ON ack (`bit[10]`, `0x4b3894c0`) & RF interface unmask (`&= 0x3fff`, `0x4b3a6fbc`).
    pub const PHYRF_SW_PHY_ON_STAT: u32 = 0x001a_0090;
    /// Global memory-DPD control (`WFAX_PHYRF_MEMDPD_CTRL_L/U`).
    pub const PHYRF_MEMDPD_CTRL_L: u32 = 0x001a_00e0;
    pub const PHYRF_MEMDPD_CTRL_U: u32 = 0x001a_00e4;
    /// DPD TX rate enable bitmask (`WFAX_PHYRF_PAPRD_RATE_MASK_L`).
    pub const PHYRF_PAPRD_RATE_MASK_L: u32 = 0x001a_00e8;
    /// TPC active ping-pong GLUT bank (`bit[1] = alt_tbl_idx`).
    pub const PHYRF_TPC_ALT_TBL_IDX: u32 = 0x001a_0118;
    /// `PHYRF` chain-to-ADC/DAC routing map (`0x0000_0688` in `bits[23:0]`, `0x4b373ee0`).
    pub const PHYRF_CHAIN_ADC_MAP: u32 = 0x001a_0138;
    /// `PHYRF` RX chain-to-RF-chain routing map (`(cur & 1) | (0x688 << 1)`, `0x4b373ef8`).
    pub const PHYRF_RX_CHAIN_RF_MAP: u32 = 0x001a_0140;
    /// TPC general control lower (`bit[0] = OLPC_MODE`, `bits[30:23] = TARGET_PWR`).
    pub const PHYRF_TPC_GEN_CTRL_L: u32 = 0x001a_0148;
    /// TPC general control upper (`bits[27:0]`).
    pub const PHYRF_TPC_GEN_CTRL_U: u32 = 0x001a_014c;
    /// TPC closed-loop power control (`bit[0] = CLPC_EN`, `bit[1] = CLPC_MODE`).
    pub const PHYRF_TPC_CLPC_CTRL: u32 = 0x001a_0150;
    pub const PHYRF_TPC_CLPC_CTRL_2: u32 = 0x001a_0154;
    pub const PHYRF_TPC_PWR_CTRL_STAT: u32 = 0x001a_0160;
    /// GLUT power-range index registers (`9` registers, stride `+0x08`: `+0x1a01a8..+0x1a01e8`).
    pub const PHYRF_TPC_GLUT_RANGE_BASE: u32 = 0x001a_01a8;
    pub const PHYRF_TPC_GLUT_RANGE_STRIDE: u32 = 0x0000_0008;
    pub const PHYRF_TPC_GLUT_RANGE_COUNT: usize = 9;
    /// **DO NOT ASSERT IN RX BRING-UP**: `HcaHwComponentBbQca8074_reset` (`0x4b3f0910`, vtable
    /// `0x4b502888` next to `PCSS_M3_CTRL |= 1<<6` M3 reset!) `PHYRF` SW reset register (`+0x1a0228`).
    /// Asserting `bit[0] = 1` on `PHYB` wedged Q6 inside `vdev 1` `WMI_VDEV_START` in `0.4rx7`.
    pub const PHYRF_SW_RESET_QCA8074_V1: u32 = 0x001a_0228;
    /// DPD trainer control (`WFAX_TXTD_PAPRD_TRAINER_CTRL_L`, `bit[0]` enable/trigger).
    pub const PHYRF_PAPRD_TRAINER_CTRL_L: u32 = 0x001a_04e0;

    /// `PHYRF` HW RXDCO calibration engine timing/config registers (`phy_dev_RxDCOCal.c` `0x4b3b3314`,
    /// `0x4b39ceb8`, `0x4b39d000`: `+0x1a18a0/a8/ac/b0`, `+0x1a1950`, `+0x1a1a68`).
    pub const PHYRF_CAL_CFG_A0: u32 = 0x001a_18a0;
    pub const PHYRF_CAL_SETTLE_A8: u32 = 0x001a_18a8;
    pub const PHYRF_CAL_SETTLE_AC: u32 = 0x001a_18ac;
    pub const PHYRF_CAL_SETTLE_B0: u32 = 0x001a_18b0;
    /// Shared HW calibration trigger/busy register (`bit[6]` = `DO_CALIBRATE`, `bits[10:7]` = cal mode `1=RXDCO`, `bits[15:11]` = gain count).
    pub const PHYRF_CAL_CTRL: u32 = 0x001a_1940;
    /// `DO_CALIBRATE` bit in `PHYRF_CAL_CTRL` (SW sets 1, HW clears to 0 on done).
    pub const PHYRF_CAL_DO_CALIBRATE_BIT: u32 = 1 << 6;
    /// `PHYRF` HW RXDCO calibration mode value in `PHYRF_CAL_CTRL bits[10:7]` (`0x4b39cf38`).
    pub const PHYRF_CAL_MODE_RXDCO_BIT: u32 = 1 << 7;
    /// `PHYRF` HW calibration auxiliary enable register (`0x4b3b347c`: `|= 0x00ff_0000`).
    pub const PHYRF_CAL_CTRL_950: u32 = 0x001a_1950;
    /// `phyRegRfaSupportIni` (`0x4b4e4c08`/`0x4b4e4ce0`) PHYRF RX support control registers.
    pub const PHYRF_RFA_SUPPORT_0: u32 = 0x001a_1964;
    pub const PHYRF_RFA_SUPPORT_1: u32 = 0x001a_1970;
    /// `PHYRF` calibration/RX gating release (`&= 0x7ffb_ffff`, clears `bit[18]`, `0x4b3a701c`).
    pub const PHYRF_CAL_RX_GATE: u32 = 0x001a_1978;
    pub const PHYRF_RFA_SUPPORT_2: u32 = 0x001a_1980;
    /// Comb-cal / DPD DC estimate I/Q readback (`bits[9:0]` I, `bits[25:16]` Q).
    pub const PHYRF_PAPRD_DC_EST: u32 = 0x001a_19f0;
    /// `PHYRF` HW calibration mode sub-config (`0x4b39cf44`: `&= !0xf0` for RXDCO).
    pub const PHYRF_CAL_CFG_A68: u32 = 0x001a_1a68;
    /// Shared HW calibration chain bitmask (`bits[3:0] = chain_mask`, `bits[15:8] = 0xb1` for RXDCO).
    pub const PHYRF_CAL_CHAIN_MASK: u32 = 0x001a_1a70;
    /// DPD training status (`bit[18]` agc2_size, `bits[17:10]` pwr, `bits[9:3]` rx_gain, `bit[2]` active, `bit[1]` incomplete).
    pub const PHYRF_PAPRD_TRAIN_STATUS: u32 = 0x001a_1a78;
    /// DPD signal-quality HW index (`bits[24:20]`).
    pub const PHYRF_PAPRD_SQ_STATUS: u32 = 0x001a_1a7c;
    /// DPD training abort/clear control (`bit[14]` = PA mute/abort hold; `0` releases TX PA).
    pub const PHYRF_PAPRD_ABORT_CTRL: u32 = 0x001a_1b4c;
    /// `PHYRF_PAPRD_ABORT_CTRL` PA mute bit (`bit[14]` = `0x0000_4000`).
    pub const PHYRF_PA_MUTE_BIT: u32 = 1 << 14;
    /// Per-chain hardware RXDCO calibration result RAM bases (`phy_dev_RxDCOCal.c` `0x4b39bd80..0x4b39cb48`,
    /// ROM table `0x4b4ef328`, stride `+0x10` per gain step: `bit[0]` converged, `bits[10:1]` I, `bits[20:11]` Q).
    pub const PHYRF_RXDCO_RES_CH0: u32 = 0x001a_1bc8;
    pub const PHYRF_RXDCO_RES_CH1: u32 = 0x001a_3bc8;
    pub const PHYRF_RXDCO_RES_CH2: u32 = 0x001a_2bc8;
    pub const PHYRF_RXDCO_RES_CH3: u32 = 0x001a_4bc8;

    // --- PHYRF Per-Chain Base Offsets (add `chain * PHYRF_CHAIN_STRIDE`) ---
    /// `WFAX_PHYRF_PAPRD_CTRL_L_B0` (`bit[0]` = `DPD_ENABLE`).
    pub const PHYRF_CH_PAPRD_CTRL_L: u32 = 0x001b_0000;
    pub const PHYRF_CH_PAPRD_CTRL_U: u32 = 0x001b_0004;
    /// `WFAX_PHYRF_PAPRD_MEM_TAB_L_B0_n` DPD LUT SRAM base.
    pub const PHYRF_CH_PAPRD_MEM_TAB_BASE: u32 = 0x001b_0190;
    /// `REG_OLPC_INIT_SETTING_CH[0..3]` (`bits[7:0]`).
    pub const PHYRF_CH_OLPC_INIT: u32 = 0x001b_2530;
    /// Per-chain CLPC/OLPC gain table base.
    pub const PHYRF_CH_TPC_GAIN_TBL: u32 = 0x001b_2540;
    /// Per-chain latest WSI TX power status.
    pub const PHYRF_CH_TPC_LATEST_WSI_STAT: u32 = 0x001b_2578;
    /// Per-chain `phyRegRfaSupportIni` RX lane config (`+0x1b3190 + ch*0x4000 = 0x0080_4000`).
    pub const PHYRF_CH_RFA_SUPPORT_LANE: u32 = 0x001b_3190;
    pub const PHYRF_CH_RFA_SUPPORT_LANE_VAL: u32 = 0x0080_4000;
    /// Per-chain RXDCO digital offset control.
    pub const PHYRF_CH_RXDCO_CTRL: u32 = 0x001b_31a0;
    /// PHYRF-to-RFA digital bus clock/control enable (`0x7ff`) & reset release (`0x1`).
    pub const PHYRF_CH_RFA_BUS_EN: u32 = 0x001b_3230;
    pub const PHYRF_CH_RFA_BUS_COMMIT: u32 = 0x001b_3250;
    /// Per-chain TXLO / TXIQ / RXIQ correction coefficient registers (4 words).
    pub const PHYRF_CH_TXLO_IQ_COEFF_0: u32 = 0x001b_32a8;
    pub const PHYRF_CH_TXLO_IQ_COEFF_1: u32 = 0x001b_32b0;
    pub const PHYRF_CH_TXLO_IQ_COEFF_2: u32 = 0x001b_32b8;
    pub const PHYRF_CH_TXLO_IQ_COEFF_3: u32 = 0x001b_32c0;
    /// Per-chain CLPC error accumulator (`1/32 dB` resolution).
    pub const PHYRF_CH_TPC_PDET_ERR: u32 = 0x001b_3320;

    /// Per-chain `IRON2G` RX baseband filter / ADC bandwidth config (`rf_2g_fe 0x4b4eb068` /
    /// `rf_5g_fe 0x4b4ede88`: `+0x1e0868 + ch*0x8000`).
    /// - 2.4 GHz (`rf_2g_fe`): `0x8040_0000` (20M), `0x9040_0000` (40M).
    /// - 5 GHz (`rf_5g_fe` `0x4b4ede88`, `rfaConfig 0x4b3a35c0`: `r23 = r22 + 3` -> cols 3/4/5):
    ///   `0xb040_0000` (20M), `0xc040_0000` (40M), `0xd040_0000` (80/160M).
    pub const IRON2G_CH_RX_FE_BW: u32 = 0x001e_0868;
    pub const IRON2G_RX_FE_BW_20M: u32 = 0x8040_0000;
    pub const IRON2G_RX_FE_BW_40M: u32 = 0x9040_0000;
    pub const IRON2G_RX_FE_BW_80M: u32 = 0xb040_0000;
    pub const IRON2G_RX_FE_BW_160M: u32 = 0xc040_0000;
    pub const IRON2G_5G_RX_FE_BW_20M: u32 = 0xb040_0000;
    pub const IRON2G_5G_RX_FE_BW_40M: u32 = 0xc040_0000;
    pub const IRON2G_5G_RX_FE_BW_80M: u32 = 0xd040_0000;
    pub const IRON2G_5G_RX_FE_BW_160M: u32 = 0xd040_0000;

    // --- IRON2G RF Bridge, Serial Master, Chip ID & Synthesizer ---
    /// Serial bus clock divider config (`0x50`).
    pub const IRON2G_SER_CLK_0: u32 = 0x001c_4080;
    pub const IRON2G_SER_CLK_1: u32 = 0x001c_4084;
    /// External RFIC Chip ID register (`0xdead_c0de` = link fault).
    pub const IRON2G_RFA_CHIP_ID: u32 = 0x001c_8004;
    /// `IRON2G` 4-chain broadcast write mask (`0x0f` mirrors `CH0` writes to `CH0..3`, `0x00` unicast).
    pub const IRON2G_CH_BROADCAST_MASK: u32 = 0x001d_4008;
    /// DBS (`hw_mode == 0x41`) RF lane mux registers (`0x4b3a2b7c..0x4b3a2cec`).
    pub const IRON2G_DBS_LANE_MUX_0: u32 = 0x001d_4080;
    pub const IRON2G_DBS_LANE_MUX_1: u32 = 0x001d_4084;
    pub const IRON2G_DBS_LANE_MUX_2: u32 = 0x001d_4088;
    pub const IRON2G_DBS_LANE_MUX_3: u32 = 0x001d_408c;
    /// DBS (`hw_mode == 0x41`) RF lane mux word for 5 GHz `PHYA0` / `PHYA1` (`QCN5054`).
    pub const DBS_LANE_MUX_5G_VAL: u32 = 0x0012_2203;
    /// DBS (`hw_mode == 0x41`) RF lane mux word for 2.4 GHz `PHYB` (`QCN5024`).
    pub const DBS_LANE_MUX_2G_VAL: u32 = 0x0012_2200;
    /// `WL_RFA` serial master timing registers (`0x688` init, `0xc30`/`0x0` active).
    pub const IRON2G_WL_RFA_TIMING_0: u32 = 0x001d_4098;
    pub const IRON2G_WL_RFA_TIMING_1: u32 = 0x001d_40a0;
    /// RF digital link framing registers (`rfBootSeq.c`).
    pub const IRON2G_LINK_CFG_0: u32 = 0x001d_410c;
    pub const IRON2G_LINK_CFG_1: u32 = 0x001d_4110;
    /// `IRON2G` RFA synthesizer status readback (`0x4b3c8174`, `0x4b3dabf4`).
    pub const IRON2G_RFA_SYNTH_STATUS: u32 = 0x001d_4114;
    pub const IRON2G_LINK_CFG_2: u32 = 0x001d_4118;
    /// Synthesizer channel-grid & chain-mask config register.
    pub const IRON2G_SYNTH_CHAN_CFG: u32 = 0x001d_4188;
    /// Synthesizer band / BW / dual-synth control register.
    pub const IRON2G_SYNTH_MODE_CTRL: u32 = 0x001d_418c;
    /// Synthesizer primary/secondary select (`bit[5]`).
    pub const IRON2G_SYNTH_SEL: u32 = 0x001d_4190;
    /// `WL_RFA` serial master SW control (`bit[16]` enable).
    pub const IRON2G_WL_RFA_CTRL: u32 = 0x001d_430c;
    /// `WL_RFA` serial bus WRITE command register.
    pub const IRON2G_WL_RFA_CMD_WR: u32 = 0x001d_4340;
    /// `WL_RFA` serial bus READ command register.
    pub const IRON2G_WL_RFA_CMD_RD: u32 = 0x001d_4380;
    /// `WL_RFA` serial bus READ data register.
    pub const IRON2G_WL_RFA_RD_DATA: u32 = 0x001d_4388;
    /// RF lane & bridge active mode registers (`rfBootSeq.c`).
    pub const IRON2G_LANE_MODE: u32 = 0x001d_481c;
    pub const IRON2G_LANE_MUX: u32 = 0x001d_4834;
    pub const IRON2G_LANE_EN: u32 = 0x001d_4838;
    pub const IRON2G_BRIDGE_FRAME_CTRL: u32 = 0x001d_4890;

    /// Primary synthesizer fractional-N SDM divider register (`(N_INT << 23) | N_FRAC`).
    pub const IRON2G_SYNTH0_SDM_N_FRAC: u32 = 0x001d_6000;
    /// Primary synthesizer SDM mode register (`0x0042_aaaa` grid / `0x0242_aaaa` manual SDM).
    pub const IRON2G_SYNTH0_SDM_CFG: u32 = 0x001d_6008;
    /// Primary synthesizer PLL lock status register (`bit[14]` = `0x4000` locked, `0x4b3c817c`/`0x4b3dab6c`).
    pub const IRON2G_SYNTH0_PLL_STAT: u32 = 0x001d_6024;
    /// `IRON2G_SYNTH0_PLL_STAT` PLL lock bit (`bit[14]`).
    pub const IRON2G_SYNTH0_PLL_LOCK_BIT: u32 = 1 << 14;
    /// Primary synthesizer VCO calibration trigger registers.
    pub const IRON2G_SYNTH0_CAL_TRIG_0: u32 = 0x001d_60c0;
    pub const IRON2G_SYNTH0_CAL_TRIG_1: u32 = 0x001d_60c4;
    pub const IRON2G_SYNTH0_CAL_TRIG_2: u32 = 0x001d_60c8;
    /// Secondary synthesizer SDM mode & calibration trigger registers.
    pub const IRON2G_SYNTH1_SDM_CFG: u32 = 0x001d_6808;
    pub const IRON2G_SYNTH1_CAL_TRIG_0: u32 = 0x001d_68c0;
    pub const IRON2G_SYNTH1_CAL_TRIG_1: u32 = 0x001d_68c4;
    pub const IRON2G_SYNTH1_CAL_TRIG_2: u32 = 0x001d_68c8;
    /// Global synthesizer VCO calibration kick register (`0x1000_0000`).
    pub const IRON2G_SYNTH_GLOBAL_CAL_KICK: u32 = 0x001d_6a00;

    // --- IRON2G Per-Chain Base Offsets (add `chain * IRON2G_CHAIN_STRIDE`) ---
    /// Per-chain synthesizer gate (`0` during retune, `1` active).
    pub const IRON2G_CH_SYNTH_EN: u32 = 0x001e_0004;
    /// Per-chain `IRON2G` RX override/test bits (`&= 0x3` in Iron `op=0x5a`, `0x4b3a3ff4`).
    pub const IRON2G_CH_RX_OVERRIDE_10: u32 = 0x001e_0010;
    /// Per-chain `IRON2G` RX analog/RXBB mode control (`0x5000_0000` in Iron `op=0x92`, `0x4b3a4de4`).
    pub const IRON2G_CH_RX_MODE_1C: u32 = 0x001e_001c;
    /// Per-chain analog front-end bias config (`0x0000_f092` in `RFA_2G_COLD`).
    pub const IRON2G_CH_BIAS_24: u32 = 0x001e_0024;
    /// Per-chain current RX gain index register (`bits[29:22]`).
    pub const IRON2G_CH_RX_GAIN_IDX: u32 = 0x001e_0080;
    /// Per-chain RX gain control / mode register (`0xbff4_5454` in `RFA_2G_BW_20M`).
    pub const IRON2G_CH_RX_GAIN_CTRL: u32 = 0x001e_0084;
    /// Per-chain RXDCO LUT access mux (`bit[15]` = HW/SW mux).
    pub const IRON2G_CH_RXDCO_MUX: u32 = 0x001e_0088;
    /// Per-chain direct RXDCO override register (`tableIdx == 4`).
    pub const IRON2G_CH_RXDCO_DIRECT: u32 = 0x001e_0094;
    /// Per-chain 13-subband RF tank/cap-bank tuning registers (`0x4b3a37b0`).
    pub const IRON2G_CH_VCO_TANK_0: u32 = 0x001e_1500;
    pub const IRON2G_CH_VCO_TANK_1: u32 = 0x001e_158c;
    pub const IRON2G_CH_VCO_TANK_2: u32 = 0x001e_1594;
    pub const IRON2G_CH_VCO_TANK_3: u32 = 0x001e_15a0;
    /// Per-chain RXDCO hardware LUT SRAM base (`4` banks x `256` words x `4` B).
    pub const IRON2G_CH_RXDCO_LUT_BASE: u32 = 0x001e_4000;
    /// Per-chain 20 MHz RX LNA/TIA/PGA Gain LUT SRAM base (`384` words, `RFA_2G_BW_20M`).
    pub const IRON2G_CH_RXGAIN_20M_LUT_BASE: u32 = 0x001e_5000;
    /// Per-chain auxiliary RX LUT zero-clear base (`256` words, `RFA_2G_COLD`).
    pub const IRON2G_CH_RXGAIN_ZERO_BASE: u32 = 0x001e_5800;
    /// Per-chain RX Gain dB LUT SRAM base (`192` words, `RFA_2G_COLD`).
    pub const IRON2G_CH_RXGAIN_DB_LUT_BASE: u32 = 0x001e_5c00;
}

// ============================================================================
// Error Type
// ============================================================================

/// Error returned by RF transceiver, PLL synthesizer, or calibration engine operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfCalError {
    /// Underlying WCSS hardware / BDF error.
    Hw(HwError),
    /// Logical Q6 PHY index outside `0..3`.
    InvalidPhyIndex(u8),
    /// RF chain index outside `0..4`.
    InvalidChainIndex(u8),
    /// Active chain mask is zero or contains bits above `0x0f`.
    InvalidChainMask(u8),
    /// Center frequency (in MHz) is outside the supported 2.4/4.9/5/6 GHz ranges.
    UnsupportedFrequencyMhz(u16),
    /// Channel bandwidth (in MHz) is not one of `20`, `40`, `80`, or `160`.
    UnsupportedBandwidthMhz(u16),
    /// External RFIC chip ID readback returned the `0xdead_c0de` link-fault sentinel.
    ChipIdFault,
    /// `PLL_B` was unexpectedly locked before enable (`rfClkSwitch.c` invariant).
    UnexpectedPllLock,
    /// `PLL_A` or `PLL_B` failed to assert `bit[31]` lock within the bounded poll limit.
    PllLockTimeout { pll_id: u8, polls: u32 },
    /// Hardware calibration (`+0x1a1940 bit[6]`) did not self-clear within the bounded poll limit.
    CalTimeout { polls: u32 },
    /// `WL_RFA` serial slave address exceeds 4-bit range (`0..=15`).
    InvalidSerialSlave(u8),
    /// RXDCO LUT bank (`0..=3`) or gain index (`0..=255`) out of range.
    InvalidRxdcoLutIndex { table_idx: u8, gain_idx: u8 },
    /// DPD LUT table type (`0..=2`), offset (`0..=3`), or entry index (`0..=31`) out of range.
    InvalidDpdLutIndex {
        table_type: u8,
        table_offset: u8,
        entry_idx: u8,
    },
    /// `CALDB` buffer is too short or failed its `XOR16 == 0xFFFF` integrity check.
    CalDbInvalid { computed_xor16: u16 },
    /// `CALDB` buffer length is invalid (must be even and at least `CALDB_PHY_DESC_STRIDE`).
    CalDbLengthInvalid(usize),
}

impl From<HwError> for RfCalError {
    fn from(err: HwError) -> Self {
        RfCalError::Hw(err)
    }
}

impl fmt::Display for RfCalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RfCalError::Hw(e) => write!(f, "WCSS hardware error: {e}"),
            RfCalError::InvalidPhyIndex(id) => {
                write!(f, "invalid Q6 PHY index {id} (valid: 0..3)")
            }
            RfCalError::InvalidChainIndex(ch) => {
                write!(f, "invalid RF chain index {ch} (valid: 0..4)")
            }
            RfCalError::InvalidChainMask(mask) => {
                write!(f, "invalid RF chain mask 0x{mask:02x} (valid: 0x01..=0x0f)")
            }
            RfCalError::UnsupportedFrequencyMhz(mhz) => {
                write!(f, "unsupported RF center frequency {mhz} MHz")
            }
            RfCalError::UnsupportedBandwidthMhz(bw) => {
                write!(f, "unsupported channel bandwidth {bw} MHz")
            }
            RfCalError::ChipIdFault => {
                write!(
                    f,
                    "RFIC chip ID readback returned 0xdeadc0de fault sentinel"
                )
            }
            RfCalError::UnexpectedPllLock => {
                write!(f, "ZINC PLL lock bit was unexpectedly set prior to enable")
            }
            RfCalError::PllLockTimeout { pll_id, polls } => {
                write!(f, "ZINC PLL_{pll_id} failed to lock after {polls} polls")
            }
            RfCalError::CalTimeout { polls } => {
                write!(
                    f,
                    "PHYRF hardware calibration timed out after {polls} polls"
                )
            }
            RfCalError::InvalidSerialSlave(slave) => {
                write!(f, "invalid WL_RFA serial slave {slave} (valid: 0..=15)")
            }
            RfCalError::InvalidRxdcoLutIndex {
                table_idx,
                gain_idx,
            } => {
                write!(
                    f,
                    "invalid RXDCO LUT index (table={table_idx}, gain={gain_idx})"
                )
            }
            RfCalError::InvalidDpdLutIndex {
                table_type,
                table_offset,
                entry_idx,
            } => {
                write!(
                    f,
                    "invalid DPD LUT index (type={table_type}, offset={table_offset}, entry={entry_idx})"
                )
            }
            RfCalError::CalDbInvalid { computed_xor16 } => {
                write!(
                    f,
                    "CALDB XOR16 checksum mismatch: computed 0x{computed_xor16:04x}, expected 0xffff"
                )
            }
            RfCalError::CalDbLengthInvalid(len) => {
                write!(f, "invalid CALDB buffer length {len}")
            }
        }
    }
}

/// Result alias for RF/PLL/Calibration driver operations.
pub type RfCalResult<T> = core::result::Result<T, RfCalError>;

// ============================================================================
// MMIO Bus Abstraction (Zero-Cost Hardware + Host Mockable)
// ============================================================================

/// Minimal 32-bit MMIO bus interface anchored to IPQ8074 physical addresses (`0x0c00_0000..`).
///
/// Production Q6 firmware supplies [`DirectPhysicalMmio`] (1:1 TLB) or [`DirectQ6VirtMmio`]
/// (stock QURT `0xe500_0000` VA mapping), while host unit tests supply an in-memory mock bus.
pub trait RfMmio {
    /// Perform a volatile 32-bit read from physical MMIO address `phys_addr`.
    fn read32(&self, phys_addr: u32) -> u32;
    /// Perform a volatile 32-bit write of `val` to physical MMIO address `phys_addr`.
    fn write32(&mut self, phys_addr: u32, val: u32);
    /// Spin-wait for approximately `us` microseconds.
    fn delay_us(&mut self, us: u32);
    /// Issue a full device ordering barrier (`barrier; syncht` on Hexagon).
    fn barrier(&mut self) {
        mmio_barrier();
    }
}

/// Direct 1:1 physical MMIO accessor for bare-metal Q6 bring-up.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectPhysicalMmio {
    /// Approximate loop iterations per microsecond for bare-metal busy-wait.
    pub loops_per_us: u32,
}

impl DirectPhysicalMmio {
    /// Create a direct physical MMIO bus with `loops_per_us` spin calibration.
    pub const fn new(loops_per_us: u32) -> Self {
        Self { loops_per_us }
    }
}

impl RfMmio for DirectPhysicalMmio {
    #[inline(always)]
    fn read32(&self, phys_addr: u32) -> u32 {
        // SAFETY: Caller constructs `DirectPhysicalMmio` only on Q6/SoC hardware with
        // 1:1 mapped WCSS MMIO registers and ungated clocks.
        unsafe { mmio_read32(phys_addr as usize) }
    }

    #[inline(always)]
    fn write32(&mut self, phys_addr: u32, val: u32) {
        // SAFETY: Same contract as `read32`.
        unsafe {
            mmio_write32(phys_addr as usize, val);
        }
    }

    fn delay_us(&mut self, us: u32) {
        let total = us.saturating_mul(if self.loops_per_us == 0 {
            1
        } else {
            self.loops_per_us
        });
        let mut i = 0u32;
        while i < total {
            core::hint::spin_loop();
            i += 1;
        }
    }
}

/// QURT-style virtual-address MMIO accessor mapping `0x0c00_0000..0x0dff_ffff` to `0xe500_0000..`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectQ6VirtMmio {
    /// Approximate loop iterations per microsecond for bare-metal busy-wait.
    pub loops_per_us: u32,
}

impl DirectQ6VirtMmio {
    /// Create a Q6 QURT virtual-address MMIO bus.
    pub const fn new(loops_per_us: u32) -> Self {
        Self { loops_per_us }
    }

    /// Translate `phys_addr` to its QURT VA if inside `WCSS_WCSS`, otherwise keep identity.
    #[inline(always)]
    pub const fn translate(phys_addr: u32) -> u32 {
        match wcss_phys_to_q6_virt(phys_addr) {
            Some(va) => va,
            None => phys_addr,
        }
    }
}

impl RfMmio for DirectQ6VirtMmio {
    #[inline(always)]
    fn read32(&self, phys_addr: u32) -> u32 {
        let va = Self::translate(phys_addr);
        // SAFETY: Caller constructs `DirectQ6VirtMmio` only when QURT static WCSS mapping is active.
        unsafe { mmio_read32(va as usize) }
    }

    #[inline(always)]
    fn write32(&mut self, phys_addr: u32, val: u32) {
        let va = Self::translate(phys_addr);
        // SAFETY: Same contract as `read32`.
        unsafe {
            mmio_write32(va as usize, val);
        }
    }

    fn delay_us(&mut self, us: u32) {
        let total = us.saturating_mul(if self.loops_per_us == 0 {
            1
        } else {
            self.loops_per_us
        });
        let mut i = 0u32;
        while i < total {
            core::hint::spin_loop();
            i += 1;
        }
    }
}

// ============================================================================
// 1. PHY Identifier (`0x4b4e4bc4`), RF Chip ID & WL_RFA Serial Master
// ============================================================================

/// Logical Q6 firmware PHY identifier matching the hardware base table at `0x4b4e4bc4`
/// in `rfBootSeq.c`.
///
/// Note that Q6 orders `PHYB` (2.4 GHz) as `phyId = 1` and `PHYA1` (5 GHz-Low) as `phyId = 2`,
/// matching the tri-radio BDF Section 2 index order (`0 = 5G-Hi, 1 = 2.4G, 2 = 5G-Lo`).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PhyId {
    /// `PHYA0` (`0x0c40_0000`) — 5 GHz-High 4x4 (QCN5054).
    PhyA0_5gHi = 0,
    /// `PHYB` (`0x0c80_0000`) — 2.4 GHz 4x4/2x2 (QCN5024).
    PhyB_2g = 1,
    /// `PHYA1` (`0x0c60_0000`) — 5 GHz-Low 4x4 (QCN5054).
    PhyA1_5gLo = 2,
}

impl PhyId {
    /// All three IPQ8074 logical PHYs in Q6 `phyId` order (`0..3`).
    pub const ALL: [PhyId; 3] = [PhyId::PhyA0_5gHi, PhyId::PhyB_2g, PhyId::PhyA1_5gLo];

    /// Construct from a Q6 logical `phyId` (`0`, `1`, or `2`).
    pub const fn from_q6_index(idx: u8) -> RfCalResult<Self> {
        match idx {
            0 => Ok(PhyId::PhyA0_5gHi),
            1 => Ok(PhyId::PhyB_2g),
            2 => Ok(PhyId::PhyA1_5gLo),
            _ => Err(RfCalError::InvalidPhyIndex(idx)),
        }
    }

    /// Physical MMIO base address (`0x0c40_0000`, `0x0c80_0000`, or `0x0c60_0000`).
    pub const fn phys_base(self) -> u32 {
        match self {
            PhyId::PhyA0_5gHi => wcss::PHYA0_BASE,
            PhyId::PhyB_2g => wcss::PHYB_BASE,
            PhyId::PhyA1_5gLo => wcss::PHYA1_BASE,
        }
    }

    /// Stock Q6 QURT virtual address (`0xe540_0000`, `0xe580_0000`, or `0xe560_0000`).
    pub const fn q6_virt_base(self) -> u32 {
        match wcss_phys_to_q6_virt(self.phys_base()) {
            Some(va) => va,
            None => self.phys_base(),
        }
    }

    /// Return `true` if this PHY drives the 2.4 GHz band (`PHYB` / QCN5024).
    pub const fn is_2g(self) -> bool {
        matches!(self, PhyId::PhyB_2g)
    }

    /// Convert to the HWIO physical-stride [`crate::phy_rf::PhyId`] enum.
    pub const fn to_hwio_phy_id(self) -> phy_rf::PhyId {
        match self {
            PhyId::PhyA0_5gHi => phy_rf::PhyId::PhyA0,
            PhyId::PhyB_2g => phy_rf::PhyId::PhyB,
            PhyId::PhyA1_5gLo => phy_rf::PhyId::PhyA1,
        }
    }

    /// Convert from the HWIO physical-stride [`crate::phy_rf::PhyId`] enum.
    pub const fn from_hwio_phy_id(hwio: phy_rf::PhyId) -> Self {
        match hwio {
            phy_rf::PhyId::PhyA0 => PhyId::PhyA0_5gHi,
            phy_rf::PhyId::PhyA1 => PhyId::PhyA1_5gLo,
            phy_rf::PhyId::PhyB => PhyId::PhyB_2g,
        }
    }

    /// Compute a physical MMIO register address at `offset` relative to this PHY's base.
    pub const fn reg(self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Compute a per-chain `PHYRF` register address (`phyBase + base_offset + chain * 0x4000`).
    pub const fn phyrf_chain_reg(self, base_offset: u32, chain: u8) -> RfCalResult<u32> {
        if chain >= CHAINS_PER_PHY {
            return Err(RfCalError::InvalidChainIndex(chain));
        }
        Ok(self.phys_base() + base_offset + (chain as u32) * PHYRF_CHAIN_STRIDE)
    }

    /// Compute a per-chain `IRON2G` register address (`phyBase + base_offset + chain * 0x8000`).
    pub const fn iron2g_chain_reg(self, base_offset: u32, chain: u8) -> RfCalResult<u32> {
        if chain >= CHAINS_PER_PHY {
            return Err(RfCalError::InvalidChainIndex(chain));
        }
        Ok(self.phys_base() + base_offset + (chain as u32) * IRON2G_CHAIN_STRIDE)
    }
}

/// Decoded external RFIC Chip ID from `phyBase + 0x1c8004` (`phyGetRFAChipID` at `0x4b3a314c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfChipId {
    /// Raw 32-bit word read from `phyBase + 0x1c8004`.
    pub raw: u32,
    /// `bits[31:28]` — 4-bit RFIC family/version nibble.
    pub version: u8,
    /// `bits[27:16]` — 12-bit RFIC part identifier (QCN5024 vs QCN5054 vs TiX).
    pub chip_id: u16,
    /// `bits[15:8]` — Silicon major revision (`1` = Iron v1, `2` = Iron v2).
    pub major_ver: u8,
    /// `bits[7:0]` — Silicon minor/metal revision (e.g. `0x10` = Iron v2.10).
    pub minor_ver: u8,
}

impl RfChipId {
    /// Decode a raw 32-bit `IRON2G_RFA_CHIP_ID` register value, rejecting `0xdead_c0de`.
    pub const fn decode(raw: u32) -> RfCalResult<Self> {
        if raw == RFA_CHIP_ID_FAULT_SENTINEL {
            return Err(RfCalError::ChipIdFault);
        }
        Ok(Self {
            raw,
            version: ((raw >> 28) & 0x0f) as u8,
            chip_id: ((raw >> 16) & 0x0fff) as u16,
            major_ver: ((raw >> 8) & 0x00ff) as u8,
            minor_ver: (raw & 0x00ff) as u8,
        })
    }

    /// Read and decode `IRON2G_RFA_CHIP_ID` (`phyBase + 0x1c8004`) from hardware.
    pub fn read_from_hw<B: RfMmio>(bus: &B, phy: PhyId) -> RfCalResult<Self> {
        let raw = bus.read32(phy.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        Self::decode(raw)
    }

    /// Returns `true` if `major_ver >= 2` (Iron v2 or higher, required by `phy_dev_PAL.c`).
    pub const fn is_iron_v2_or_higher(self) -> bool {
        self.major_ver >= 2
    }

    /// Returns `true` if `major_ver == 2 && minor_ver == 0x10` (Iron v2.10 INI gate in `rfaConfig.c`).
    pub const fn is_iron_v2_10(self) -> bool {
        self.major_ver == 2 && self.minor_ver == 0x10
    }
}

/// `IRON2G` `WL_RFA` serial bus master for external QCN5024/QCN5054 RFIC register access
/// (`0x4b3a2e5c..0x4b3a3144`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WlRfaSerial {
    phy: PhyId,
}

impl WlRfaSerial {
    /// Broadcast/common slave select used during RFIC wakeup (`0x0e`).
    pub const SLAVE_BROADCAST: u8 = 0x0e;
    /// Mandatory post-transaction serial settling delay in microseconds (`0x4b3a2e54`).
    pub const SERIAL_WAIT_US: u32 = 5;
    /// Post-wakeup settling delay in microseconds (`0x4b3a2ee4`).
    pub const WAKEUP_WAIT_US: u32 = 200;

    /// Bind a serial master handle to `phy`.
    pub const fn new(phy: PhyId) -> Self {
        Self { phy }
    }

    /// Encode a 32-bit `WL_RFA_CMD_WR` (`+0x1d4340`) command word.
    ///
    /// Layout: `bit[31] = 1 | (slave[3:0] << 24) | (reg_addr[7:0] << 8) | data[7:0]`.
    pub const fn encode_write_cmd(slave: u8, reg_addr: u8, data: u8) -> RfCalResult<u32> {
        if slave > 0x0f {
            return Err(RfCalError::InvalidSerialSlave(slave));
        }
        let cmd = (1u32 << 31) | ((slave as u32) << 24) | ((reg_addr as u32) << 8) | (data as u32);
        Ok(cmd)
    }

    /// Encode a 32-bit `WL_RFA_CMD_RD` (`+0x1d4380`) command word.
    ///
    /// Layout: `bit[31] = 1 | (slave[3:0] << 24) | (3 << 16) | reg_addr[7:0]`.
    pub const fn encode_read_cmd(slave: u8, reg_addr: u8) -> RfCalResult<u32> {
        if slave > 0x0f {
            return Err(RfCalError::InvalidSerialSlave(slave));
        }
        let cmd = (1u32 << 31) | ((slave as u32) << 24) | (0x3u32 << 16) | (reg_addr as u32);
        Ok(cmd)
    }

    /// Initialize `IRON2G` serial clock dividers and enable SW-driven `WL_RFA` transactions
    /// (`0x4b3a2e5c..0x4b3a2ea8`).
    pub fn init_bus<B: RfMmio>(&self, bus: &mut B) {
        bus.write32(self.phy.reg(phy_regs::IRON2G_SER_CLK_0), 0x0000_0050);
        bus.write32(self.phy.reg(phy_regs::IRON2G_SER_CLK_1), 0x0000_0050);
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_TIMING_0), 0x0000_0688);
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_TIMING_1), 0x0000_0688);
        let ctrl = bus.read32(self.phy.reg(phy_regs::IRON2G_WL_RFA_CTRL));
        let updated = (ctrl & 0x33f4_3ff3) | (1 << 16);
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_CTRL), updated);
        bus.barrier();
    }

    /// Write an 8-bit external RFIC register over `WL_RFA_CMD_WR` (`+0x1d4340`) with `5 us` settle.
    pub fn write_reg<B: RfMmio>(
        &self,
        bus: &mut B,
        slave: u8,
        reg_addr: u8,
        data: u8,
    ) -> RfCalResult<()> {
        let cmd = Self::encode_write_cmd(slave, reg_addr, data)?;
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_CMD_WR), cmd);
        bus.barrier();
        bus.delay_us(Self::SERIAL_WAIT_US);
        Ok(())
    }

    /// Read an external RFIC register via `WL_RFA_CMD_RD` (`+0x1d4380`) -> `WL_RFA_RD_DATA` (`+0x1d4388`).
    ///
    /// Performs bounded settling (`5 us`) before sampling the readback register.
    pub fn read_reg<B: RfMmio>(&self, bus: &mut B, slave: u8, reg_addr: u8) -> RfCalResult<u32> {
        let cmd = Self::encode_read_cmd(slave, reg_addr)?;
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_CMD_RD), cmd);
        bus.barrier();
        bus.delay_us(Self::SERIAL_WAIT_US);
        Ok(bus.read32(self.phy.reg(phy_regs::IRON2G_WL_RFA_RD_DATA)))
    }

    /// Execute the verified QCN5024/QCN5054 RFIC wakeup sequence (`0x4b3a2eb4..0x4b3a2f88`).
    pub fn wakeup_rfic<B: RfMmio>(&self, bus: &mut B) -> RfCalResult<()> {
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x02, 0x5a)?;
        bus.delay_us(Self::WAKEUP_WAIT_US);
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x02, 0x5a)?;
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x01, 0x85)?;
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x03, 0x08)?;
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x03, 0x01)?;
        self.write_reg(bus, Self::SLAVE_BROADCAST, 0x03, 0x01)?;
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_TIMING_0), 0x0000_0c30);
        bus.write32(self.phy.reg(phy_regs::IRON2G_WL_RFA_TIMING_1), 0x0000_0000);
        bus.barrier();
        Ok(())
    }
}

/// Enable `PHYRF`->`IRON2G` digital clocks and RF link framing (`rfBootSeq.c` at `0x4b3a2914`).
pub fn rf_boot_sequence<B: RfMmio>(bus: &mut B, phy: PhyId, cold_boot: bool, alt_lane_mode: bool) {
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN), 0x0000_07ff);
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT), 0x0000_0001);
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_0), 0x87a0_a074);
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_1), 0x75d7_4000);
    if cold_boot {
        bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_2), 0x1108_c000);
        bus.write32(phy.reg(phy_regs::IRON2G_LANE_EN), 0x00e0_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL), 0x03c0_0004);
    }
    if alt_lane_mode {
        bus.write32(phy.reg(phy_regs::IRON2G_LANE_MODE), 0x0c30_0000);
    } else {
        bus.write32(phy.reg(phy_regs::IRON2G_LANE_MUX), 0xaaaa_aaaa);
        bus.write32(phy.reg(phy_regs::IRON2G_LANE_MODE), 0x0c70_0000);
    }
    bus.barrier();
}

/// Execute the exact stock IPQ8074 DBS (`hw_mode == 0x41`) safe RFA link wake sequence for `phy`
/// (`rfBootSeq_tix 0x4b3b7894..0x4b3b797c`, `rfaSupportInit_tix 0x4b3b79e8..0x4b3b7ac4`,
/// `rfaConfig_tix 0x4b3b80a4..0x4b3b80c8`, `phyReset 0x4b375c20..0x4b375ce8`, and
/// `WCMN + 0x002c` reset release `0x4b3ce978..0x4b3cea50`).
///
/// Key safety invariants:
/// - **NEVER** sets `PHY + 0x1d430c bit[16] = 1` (`IRON2G_WL_RFA_CTRL` SW serial hijack, which
///   stock only uses on `hw_mode == 0x30/0x31` and breaks `+0x1c8004` chip ID readback).
/// - **NEVER** touches `ZINC_RFA_CMN_PHYB_ROOTCLKGEN` (`0x0cb8_4008`) or `PLL_B`.
/// - **NEVER** enables TX PA (`PHYRF + 0x1a1b4c` stays muted, `TXTD` untouched).
/// - Releases `WCMN + 0x002c` with a `1000 us` settle delay, writes `+0x1b3230 = 0x7ff` AND
///   `+0x1b3250 = 1` across all 4 chains (`ch = 0..4`, fixing `#146` `PHYA0` missing commit),
///   programs band-accurate `IRON2G` framing (`+0x1d4118/+0x1d4838/+0x1d4890` for 5 GHz QCN5054)
///   and DBS lane mux (`+0x1d4080..+0x1d408c`), then re-commits `+0x1b3230/+0x1b3250` before readback.
pub fn dbs_safe_rfa_wake<B: RfMmio>(bus: &mut B, phy: PhyId) {
    dbs_safe_rfa_wake_opts(bus, phy, true);
}

/// Variant of [`dbs_safe_rfa_wake`] allowing callers to skip pulsing `WCMN + 0x002c`
/// when Cortex-M3 has ALREADY booted on `phy` (prevents wiping M3 PCSS/baseband state
/// during `WMI_VDEV_START` channel bring-up).
pub fn dbs_safe_rfa_wake_opts<B: RfMmio>(bus: &mut B, phy: PhyId, pulse_wcmn_reset: bool) {
    if pulse_wcmn_reset {
        // 1. Pulse ONLY this PHY's SW reset in `WCMN + 0x002c` (`0x0cb5_002c`: assert -> 2 us ->
        //    deassert -> 1000 us settle, matching stock `0x4b3762a8..0x4b3762d8` & `0x4b3ce978..0x4b3cea50`)
        //    and ensure 4x4 DBS mode (`bit[3] = 0`) for `PHYA0`.
        //    CRITICAL (`#150` root cause): NEVER clear or toggle `bit[1]` (`WCMN_PHYA1_SW_RESET_BIT`)
        //    when waking `PHYA0`/`PHYB` in DBS mode — `PHYA1` (`0x0c60_0000`) is unclocked in `wcss_pwr.rs`!
        let wcmn_rst = bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
        match phy {
            PhyId::PhyA0_5gHi => {
                let base = wcmn_rst & !rfa_clk_regs::WCMN_PHYA_SBS_MODE_BIT;
                bus.write32(
                    rfa_clk_regs::WCMN_PHY_SW_RESET,
                    base | rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT,
                );
                bus.barrier();
                bus.delay_us(2);
                bus.write32(
                    rfa_clk_regs::WCMN_PHY_SW_RESET,
                    base & !rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT,
                );
            }
            PhyId::PhyB_2g => {
                bus.write32(
                    rfa_clk_regs::WCMN_PHY_SW_RESET,
                    wcmn_rst | rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT,
                );
                bus.barrier();
                bus.delay_us(2);
                bus.write32(
                    rfa_clk_regs::WCMN_PHY_SW_RESET,
                    wcmn_rst & !rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT,
                );
            }
            PhyId::PhyA1_5gLo => {
                bus.write32(
                    rfa_clk_regs::WCMN_PHY_SW_RESET,
                    wcmn_rst & !rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
                );
            }
        }
        bus.barrier();
        bus.delay_us(1000);
    }

    // 2. Enable PHYRF->IRON2G digital bus clock, commit, and per-chain RFA bridge lane routing
    //    across all 4 chains (`0x4b375c20..0x4b375c84`: `+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`,
    //    `+0x1b32a8/b0/b8/c0 = 0x8001/8002/8025/8801 + (ch << 13)`).
    enable_all_chains_for_rfa(bus, phy);

    // 3. Band-accurate `rfBootSeq_tix` (5 GHz QCN5054) / `rfBootSeq` (2.4 GHz QCN5024) framing.
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_0), 0x87a0_a074);
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_1), 0x75d7_4000);
    if !phy.is_2g() {
        bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_2), 0x1108_c000);
        bus.write32(phy.reg(phy_regs::IRON2G_LANE_EN), 0x00e0_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL), 0x03c0_0004);
    }
    bus.write32(phy.reg(phy_regs::IRON2G_LANE_MUX), 0xaaaa_aaaa);
    bus.write32(phy.reg(phy_regs::IRON2G_LANE_MODE), 0x0c70_0000);

    // 4. Program DBS (`hw_mode == 0x41`) RF lane mux (`0x4b3a2bac..0x4b3a2cec`, `0x4b3b7ac4`).
    let lane_mux_val = if phy.is_2g() {
        phy_regs::DBS_LANE_MUX_2G_VAL
    } else {
        phy_regs::DBS_LANE_MUX_5G_VAL
    };
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_0), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_1), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_2), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_3), lane_mux_val);

    // 5. Re-commit chain-0 RFA bus immediately prior to `+0x1c8004` chip ID readback
    //    (matching `rfaConfig_tix 0x4b3b80a4..0x4b3b80c8`) and settle 50 us.
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN), 0x0000_07ff);
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT), 0x0000_0001);
    bus.barrier();
    bus.delay_us(50);
}

/// Apply the verified `phyRegRfaSupportIni` (`0x4b4e4c08` 2G / `0x4b4e4ce0` 5G) RXTD & PHYRF
/// passive-RX front-end registers without releasing TX PA or enabling `TXTD`.
pub fn apply_rfa_support_rx_ini<B: RfMmio>(bus: &mut B, phy: PhyId) {
    let cur_ed0 = bus.read32(phy.reg(phy_regs::RXTD_EDCCA_THR_0));
    bus.write32(
        phy.reg(phy_regs::RXTD_EDCCA_THR_0),
        (cur_ed0 & !phy_regs::RXTD_EDCCA_THR_0_MASK) | phy_regs::RXTD_EDCCA_THR_0_VAL,
    );
    bus.write32(
        phy.reg(phy_regs::RXTD_EDCCA_THR_1),
        phy_regs::RXTD_EDCCA_THR_1_VAL,
    );
    bus.write32(
        phy.reg(phy_regs::RXTD_EDCCA_THR_2),
        phy_regs::RXTD_EDCCA_THR_2_VAL,
    );

    let s0 = bus.read32(phy.reg(phy_regs::PHYRF_RFA_SUPPORT_0));
    bus.write32(phy.reg(phy_regs::PHYRF_RFA_SUPPORT_0), s0 & !0x0000_0fff);
    let s2 = bus.read32(phy.reg(phy_regs::PHYRF_RFA_SUPPORT_2));
    bus.write32(phy.reg(phy_regs::PHYRF_RFA_SUPPORT_2), s2 & !0x0000_1fc0);
    let s1 = bus.read32(phy.reg(phy_regs::PHYRF_RFA_SUPPORT_1));
    bus.write32(
        phy.reg(phy_regs::PHYRF_RFA_SUPPORT_1),
        (s1 & !0xfe00_0000) | 0x1e00_0000,
    );

    let mut ch = 0u8;
    while ch < CHAINS_PER_PHY {
        if let Ok(reg) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RFA_SUPPORT_LANE, ch) {
            bus.write32(reg, phy_regs::PHYRF_CH_RFA_SUPPORT_LANE_VAL);
        }
        ch += 1;
    }
    bus.barrier();
}

/// Enable all 4 RF chains (`ch = 0..4`, stride `+0x4000`) in `PHYRF` before reading
/// `IRON2G_RFA_CHIP_ID` (`+0x1c8004`), matching `phyReset` (`0x4b375c20`).
pub fn enable_all_chains_for_rfa<B: RfMmio>(bus: &mut B, phy: PhyId) {
    let mut ch = 0u8;
    while ch < CHAINS_PER_PHY {
        let ch_shift = u32::from(ch) << 13;
        if let Ok(en_reg) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RFA_BUS_EN, ch) {
            bus.write32(en_reg, 0x0000_07ff);
        }
        if let Ok(commit_reg) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT, ch) {
            bus.write32(commit_reg, 0x0000_0001);
        }
        if let Ok(c0) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_0, ch) {
            bus.write32(c0, 0x0000_8001 + ch_shift);
        }
        if let Ok(c1) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_1, ch) {
            bus.write32(c1, 0x0000_8002 + ch_shift);
        }
        if let Ok(c2) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_2, ch) {
            bus.write32(c2, 0x0000_8025 + ch_shift);
        }
        if let Ok(c3) = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_3, ch) {
            bus.write32(c3, 0x0000_8801 + ch_shift);
        }
        ch += 1;
    }
    bus.barrier();
}

/// Execute the full stock `wlRfaWakeup` (`0x4b3a2914..0x4b3a2cec`) sequence for `phy`:
/// 1. `rf_boot_sequence` (writing `+0x1d4118/+0x1d4838/+0x1d4890` when `cold_boot == true`).
/// 2. Enable all 4 chains (`+0x1b3230/+0x1b3250/+0x1b32a8..c0`).
/// 3. Initialize `WL_RFA` serial bus (`+0x1c4080/84`, `+0x1d4098/a0`, `+0x1d430c`) and transmit
///    the QCN5054/QCN5024 wakeup sequence over `+0x1d4340`.
/// 4. Program DBS (`hw_mode == 0x41`) RF lane mux (`+0x1d4080..8c = 0x122203` PHYA / `0x122200` PHYB).
pub fn wl_rfa_wakeup<B: RfMmio>(bus: &mut B, phy: PhyId, cold_boot: bool) {
    rf_boot_sequence(bus, phy, cold_boot, false);
    enable_all_chains_for_rfa(bus, phy);

    let ser = WlRfaSerial::new(phy);
    ser.init_bus(bus);
    let _ = ser.wakeup_rfic(bus);

    let lane_mux_val = if phy.is_2g() {
        0x0012_2200u32
    } else {
        0x0012_2203u32
    };
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_0), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_1), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_2), lane_mux_val);
    bus.write32(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_3), lane_mux_val);
    bus.barrier();
}

/// Enable `TXTD` digital baseband (`+0x88090`, `+0x88098`, `+0x880cc`) WITHOUT releasing `PHYRF`
/// TX PA mute (`+0x1a1b4c`). Used on HK09 coupled master `PHYA0` (`0x0c40_0000`), which carries
/// digital baseband to `WMAC0` while `PHYA1` (`0x0c60_0000`) owns the physical QCN5054 RF PA.
pub fn enable_txtd_only<B: RfMmio>(bus: &mut B, phy: PhyId, chain_mask: u8) {
    let cm = u32::from(chain_mask & 0x0f);
    let cur_mask = bus.read32(phy.reg(phy_regs::TXTD_IRQ_MASK_POST_INI));
    bus.write32(
        phy.reg(phy_regs::TXTD_IRQ_MASK_POST_INI),
        cur_mask & 0x0000_fec2,
    );
    // Match stock `txtd_setup` (`q6_fw.elf 0x4b37c368..0x4b37c5e4`) while keeping strict
    // hardware safety order: program the 2G delay/tone tables and restrict `TXTD_CHAINMASK_CTRL`
    // (`+0x88090`) BEFORE energizing `TXTD_CLK_PATH_EN` (`+0x88098`) or `TXTD_DFE_OUT_EN` (`+0x880cc`).
    if phy.is_2g() {
        let mut i = 0usize;
        while i < crate::txfd_tx_ini::TXTD_SETUP_DELAY_2G.len() {
            bus.write32(
                phy.reg(crate::txfd_tx_ini::TXTD_SETUP_DELAY_BASE + (i as u32) * 4),
                crate::txfd_tx_ini::TXTD_SETUP_DELAY_2G[i],
            );
            i += 1;
        }
        let mut k = 0usize;
        while k < crate::txfd_tx_ini::TXFD_SETUP_TONE_MASK_2G.len() {
            bus.write32(
                phy.reg(crate::txfd_tx_ini::TXFD_SETUP_TONE_MASK_BASE + (k as u32) * 4),
                crate::txfd_tx_ini::TXFD_SETUP_TONE_MASK_2G[k],
            );
            k += 1;
        }
        let cur_cm = bus.read32(phy.reg(phy_regs::TXTD_CHAINMASK_CTRL));
        bus.write32(
            phy.reg(phy_regs::TXTD_CHAINMASK_CTRL),
            (cur_cm & 0x0000_7f7f) | (cm << 16),
        );
    } else {
        let mut k = 0u32;
        while k < 16 {
            bus.write32(
                phy.reg(crate::txfd_tx_ini::TXFD_SETUP_TONE_MASK_BASE + k * 4),
                0,
            );
            k += 1;
        }
        let cur_cm = bus.read32(phy.reg(phy_regs::TXTD_CHAINMASK_CTRL));
        bus.write32(
            phy.reg(phy_regs::TXTD_CHAINMASK_CTRL),
            (cur_cm & !0x000f_0000) | (cm << 16),
        );
    }
    let cur_clk = bus.read32(phy.reg(phy_regs::TXTD_CLK_PATH_EN));
    bus.write32(
        phy.reg(phy_regs::TXTD_CLK_PATH_EN),
        (cur_clk & 0x00ff_ffff) | 0x9b00_0000,
    );
    let cur_dfe = bus.read32(phy.reg(phy_regs::TXTD_DFE_OUT_EN));
    bus.write32(
        phy.reg(phy_regs::TXTD_DFE_OUT_EN),
        (cur_dfe & 0xff00_ffff) | 0x00a5_0000,
    );
    bus.barrier();
}

/// Enable `TXTD` digital baseband (`+0x88090`, `+0x88098`, `+0x880cc`) and release `PHYRF` TX
/// hold/mute (`+0x1a1b4c = 0`) so digital TX samples drive the DAC and RF PA
/// (`txtd_setup 0x4b37c368..0x4b37c5e4`, `phyrf_tx_en 0x4b2cd594`).
pub fn enable_txtd_and_phyrf_tx<B: RfMmio>(bus: &mut B, phy: PhyId, chain_mask: u8) {
    enable_txtd_only(bus, phy, chain_mask);
    bus.write32(phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL), 0x0000_0000);
    bus.barrier();
}

/// Load the opt-in stock `TXTD` + `TXFD` + `TXFD_MAC` digital baseband TX INI tables
/// (`BB_INIT_0 desc[3..=5]` `0x4b4f4388..0x4b4f4cff`, `BB_MODE desc[3]` `0x4b4f4fb0`, and
/// `TXFD` filter/FFT tables `0x4b4fb5d8..0x4b4fc8f0`) into `phy`:
/// - `BB_INIT_0 desc[3]` (`+0x088064..+0x0884d0`, 209 `TXTD` control, windowing, and OFDM
///   interpolator FIR filter taps — required for 802.11a/g/n/ax OFDM TX).
/// - `BB_INIT_0 desc[4]` (`+0x118dd0..+0x118eac`, 9 `TXFD` baseband control registers).
/// - `BB_INIT_0 desc[5]` (`+0x0e8068..+0x0e82f0`, 85 `TXFD_MAC` tone/pilot mapper registers).
/// - `BB_MODE desc[3]` (`+0x0e81e0..+0x0e9064`, 901 `TXFD_MAC` tone/spectral-mask LUT entries:
///   col 0 for 2.4 GHz `PHYB`, col 2 for 5 GHz `PHYA0`/`PHYA1`).
/// - `TXFD` FFT/filter Tables 0..=3 (`+0x1182a8..=+0x1189a4`, 448 registers; plus Tables 4..=5
///   `+0x1189a8..=+0x118da4` on 5 GHz).
///
/// **STRICT RF SAFETY**: Only invoked from opt-in calibrated TX bring-up while `PHYRF + 0x1A1B4C`
/// PA mute is asserted; NEVER in default `v0.2` or `safe_passive_rx` Zero-PA passive RX paths.
pub fn apply_txfd_tx_ini<B: RfMmio>(bus: &mut B, phy: PhyId) {
    // 1. `BB_INIT_0 desc[3]`: 209 TXTD OFDM interpolator FIR & windowing registers.
    let mut i = 0usize;
    while i < crate::txfd_tx_ini::TXTD_BB_INIT_209.len() {
        let (off, val) = crate::txfd_tx_ini::TXTD_BB_INIT_209[i];
        bus.write32(
            phy.reg(crate::txfd_tx_ini::TXTD_BB_INIT_BASE + u32::from(off)),
            val,
        );
        i += 1;
    }

    // 2. `BB_INIT_0 desc[4]`: 9 TXFD baseband control registers + `BB_MODE desc[2]`
    //    (`0x4b4f4f78`: `+0x118dc0 = 0xbea5_6b33`, `+0x118dbc = 0x1306_0100` for 20/40/80 MHz).
    i = 0;
    while i < crate::txfd_tx_ini::TXFD_BB_INIT_CTRL_9.len() {
        let (reg, val) = crate::txfd_tx_ini::TXFD_BB_INIT_CTRL_9[i];
        bus.write32(phy.reg(reg), val);
        i += 1;
    }
    bus.write32(phy.reg(0x118dc0), 0xbea5_6b33);
    bus.write32(phy.reg(0x118dbc), 0x1306_0100);

    // 3. `BB_INIT_0 desc[5]`: 85 TXFD_MAC tone/pilot mapper registers.
    i = 0;
    while i < crate::txfd_tx_ini::TXFD_MAC_BB_INIT_85.len() {
        let (off, val) = crate::txfd_tx_ini::TXFD_MAC_BB_INIT_85[i];
        bus.write32(
            phy.reg(crate::txfd_tx_ini::TXFD_MAC_BB_BASE + u32::from(off)),
            val,
        );
        i += 1;
    }

    // 4. `BB_MODE desc[3]`: 901 TXFD_MAC OFDM/HT/HE tone & spectral-mask LUT registers.
    let is_2g = phy.is_2g();
    i = 0;
    while i < crate::txfd_tx_ini::TXFD_MAC_TONE_LUT_901.len() {
        let (off, val_2g, val_5g) = crate::txfd_tx_ini::TXFD_MAC_TONE_LUT_901[i];
        bus.write32(
            phy.reg(crate::txfd_tx_ini::TXFD_MAC_BB_BASE + u32::from(off)),
            if is_2g { val_2g } else { val_5g },
        );
        i += 1;
    }

    // 5. `TXFD` FFT/filter coefficient tables (`0x4b4fb5d8..0x4b4fc8f0`).
    let tables_common: [(u32, &[u32]); 4] = [
        (
            crate::txfd_tx_ini::TXFD_INI_TBL0_BASE,
            &crate::txfd_tx_ini::TXFD_INI_TBL0_1182A8,
        ),
        (
            crate::txfd_tx_ini::TXFD_INI_TBL1_BASE,
            &crate::txfd_tx_ini::TXFD_INI_TBL1_118428,
        ),
        (
            crate::txfd_tx_ini::TXFD_INI_TBL2_BASE,
            &crate::txfd_tx_ini::TXFD_INI_TBL2_1185A8,
        ),
        (
            crate::txfd_tx_ini::TXFD_INI_TBL3_BASE,
            &crate::txfd_tx_ini::TXFD_INI_TBL3_1187A8,
        ),
    ];
    let mut t = 0usize;
    while t < tables_common.len() {
        let (base, vals) = tables_common[t];
        let mut idx = 0usize;
        while idx < vals.len() {
            bus.write32(phy.reg(base + (idx as u32) * 4), vals[idx]);
            idx += 1;
        }
        t += 1;
    }

    if !is_2g {
        let tables_5g: [(u32, &[u32]); 2] = [
            (
                crate::txfd_tx_ini::TXFD_INI_TBL4_BASE,
                &crate::txfd_tx_ini::TXFD_INI_TBL4_1189A8,
            ),
            (
                crate::txfd_tx_ini::TXFD_INI_TBL5_BASE,
                &crate::txfd_tx_ini::TXFD_INI_TBL5_118BA8,
            ),
        ];
        let mut t5 = 0usize;
        while t5 < tables_5g.len() {
            let (base, vals) = tables_5g[t5];
            let mut idx = 0usize;
            while idx < vals.len() {
                bus.write32(phy.reg(base + (idx as u32) * 4), vals[idx]);
                idx += 1;
            }
            t5 += 1;
        }
    }
    bus.barrier();
}

/// Immediately re-assert `PHYRF + 0x1A1B4C` PA mute (`bit[14] = 1`) and disable `TXTD` digital
/// TX front-end outputs (`+0x88090/+98/+cc`) on `phy`.
///
/// Mandatory on `on_vdev_stop`, `shutdown_on_wlan_mode_off`, and any TX abort/fault path BEFORE
/// stopping PCU or halting PHYs.
pub fn mute_tx_pa<B: RfMmio>(bus: &mut B, phy: PhyId) {
    bus.write32(
        phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    let cur_dfe = bus.read32(phy.reg(phy_regs::TXTD_DFE_OUT_EN));
    bus.write32(phy.reg(phy_regs::TXTD_DFE_OUT_EN), cur_dfe & 0xff00_ffff);
    let cur_clk = bus.read32(phy.reg(phy_regs::TXTD_CLK_PATH_EN));
    bus.write32(phy.reg(phy_regs::TXTD_CLK_PATH_EN), cur_clk & 0x00ff_ffff);
    let cur_cm = bus.read32(phy.reg(phy_regs::TXTD_CHAINMASK_CTRL));
    bus.write32(
        phy.reg(phy_regs::TXTD_CHAINMASK_CTRL),
        cur_cm & !0x000f_0000,
    );
    bus.barrier();
}

/// Re-assert TX PA mute and disable `TXTD` across both `rf_phy` (first!) and `master_phy`
/// (handles HK09 coupled 5 GHz `PHYA0`+`PHYA1` as well as single-PHY `PHYB`).
pub fn mute_tx_pa_coupled<B: RfMmio>(bus: &mut B, master_phy: PhyId, rf_phy: PhyId) {
    mute_tx_pa(bus, rf_phy);
    if master_phy != rf_phy {
        mute_tx_pa(bus, master_phy);
    }
}

// ============================================================================
// 2. ZINC_RFA_CMN & PMM PLL_A / PLL_B / 12x WL_DAC Clock Control
// ============================================================================

/// Controller for `ZINC_RFA_CMN` (`0x0cb8_0000`) & `PMM` (`0x0cb7_0000`) analog PLLs and DACs.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZincRfaClocks;

impl ZincRfaClocks {
    /// Initialize all 12 `ZINC_RFA_CMN` `WL_DAC` chain slices (`PHYA0`/`PHYA1`/`PHYB` CH0..3)
    /// and lock `PLL_A` (`0x0cb7_01c4`, verified in `0x4b32ab74..0x4b32ac1c`).
    pub fn init_dac_biases_and_lock_pll_a<B: RfMmio>(
        bus: &mut B,
        max_polls: u32,
    ) -> RfCalResult<u32> {
        let phy_dac_bases = [
            rfa_clk_regs::ZINC_WL_DAC_PHYB_CH0,
            rfa_clk_regs::ZINC_WL_DAC_PHYA0_CH0,
            rfa_clk_regs::ZINC_WL_DAC_PHYA1_CH0,
        ];
        let mut p_idx = 0usize;
        while p_idx < phy_dac_bases.len() {
            let base = phy_dac_bases[p_idx];
            let mut ch = 0u32;
            while ch < u32::from(CHAINS_PER_PHY) {
                let slice = base + ch * rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE;
                bus.write32(
                    slice + rfa_clk_regs::WL_DAC_BIAS_REG0_OFF,
                    rfa_clk_regs::WL_DAC_BIAS_VAL0,
                );
                bus.write32(
                    slice + rfa_clk_regs::WL_DAC_BIAS_REG1_OFF,
                    rfa_clk_regs::WL_DAC_BIAS_VAL1,
                );
                bus.write32(
                    slice + rfa_clk_regs::WL_DAC_BIAS_REG2_OFF,
                    rfa_clk_regs::WL_DAC_BIAS_VAL2,
                );
                ch += 1;
            }
            p_idx += 1;
        }

        // Bypass PLL_B on PHYB root clock initially and clear PLL_B bias clock.
        let root = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            (root & rfa_clk_regs::ROOTCLKGEN_SEL_PLLB_MASK)
                | rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT,
        );
        let bias = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_BIASCLKS_B_CTRL,
            bias & rfa_clk_regs::BIASCLKS_B_BIAS_CLEAR_MASK,
        );

        // Assert PLL_A enable (bit 0) and poll bit 31 lock.
        let plla = bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT);
        bus.write32(
            rfa_clk_regs::PMM_PLL_A_CTL_STAT,
            (plla & rfa_clk_regs::PMM_PLL_LOCK_BIT) | rfa_clk_regs::PMM_PLL_ENABLE_BIT,
        );
        bus.barrier();

        let mut polls = 0u32;
        while polls < max_polls {
            let st = bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT);
            if (st & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0 {
                return Ok(polls + 1);
            }
            polls += 1;
        }
        Err(RfCalError::PllLockTimeout { pll_id: 0, polls })
    }

    /// Execute the verified `rfClkSwitch.c` (`0x4b3a2588..0x4b3a281c`) `PHYB` `PLL_B`
    /// power-cycle, bias divider setup, and lock-poll sequence.
    pub fn switch_phyb_pll_b<B: RfMmio>(
        bus: &mut B,
        is_2g: bool,
        max_polls: u32,
    ) -> RfCalResult<u32> {
        // 1. PMM pre-switch handshake + gate PHYB root clock.
        let hs = bus.read32(rfa_clk_regs::PMM_CLK_SWITCH_HS);
        bus.write32(
            rfa_clk_regs::PMM_CLK_SWITCH_HS,
            (hs & 0x0003_1d1f) | (1 << 9),
        );
        bus.delay_us(2);
        let root = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            root & rfa_clk_regs::ROOTCLKGEN_GATE_MASK,
        );

        // 2. If PLL_B is currently enabled, cleanly toggle PLL_B reset (`0x0cb8_2018`).
        let pllb = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
        if (pllb & rfa_clk_regs::PMM_PLL_ENABLE_BIT) != 0 {
            bus.write32(
                rfa_clk_regs::PMM_PLL_B_CTL_STAT,
                pllb & rfa_clk_regs::PMM_PLL_LOCK_BIT,
            );
            Self::pulse_pll_b_reset(bus);
            let pllb2 = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
            bus.write32(
                rfa_clk_regs::PMM_PLL_B_CTL_STAT,
                (pllb2 & rfa_clk_regs::PMM_PLL_LOCK_BIT) | rfa_clk_regs::PMM_PLL_ENABLE_BIT,
            );
            Self::pulse_pll_b_reset(bus);
            let pllb3 = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
            bus.write32(
                rfa_clk_regs::PMM_PLL_B_CTL_STAT,
                pllb3 & rfa_clk_regs::PMM_PLL_LOCK_BIT,
            );
        }

        // 3. Configure BIASCLKS_B (`0x0cb8_2114`) band divider and enable bits.
        let mut bias = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
        bias = (bias & 0x01ff_ffff) | rfa_clk_regs::BIASCLKS_B_EN_BIT;
        bus.write32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL, bias);
        let band_bits = if is_2g {
            0u32
        } else {
            rfa_clk_regs::BIASCLKS_B_5G_DIV_BITS
        };
        bias = (bias & rfa_clk_regs::BIASCLKS_B_DIV_CLEAR_MASK) | band_bits;
        bus.write32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL, bias);

        // 4. Verify PLL_B is NOT unexpectedly locked prior to enable.
        //    CRITICAL: ALWAYS ungate ROOTCLKGEN (bit 18) and release PMM handshake before returning
        //    so PHYB AHB/NoC accesses never stall (`0x4b3a27ec`).
        let pre_stat = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
        if (pre_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0 {
            Self::ungate_phyb_rootclk_and_release_hs(bus);
            return Err(RfCalError::UnexpectedPllLock);
        }

        // 5. Enable BIASCLKS_B bias clock (bit 13) and enable PLL_B WHILE keeping
        //    `ROOTCLKGEN_BYPASS_PLLB_BIT` (`bit[21]=1`, `PLL_A`) active until `PLL_B` locks!
        let bias2 = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_BIASCLKS_B_CTRL,
            (bias2 & rfa_clk_regs::BIASCLKS_B_BIAS_CLEAR_MASK)
                | rfa_clk_regs::BIASCLKS_B_BIAS_CLK_BIT,
        );
        bus.write32(
            rfa_clk_regs::PMM_PLL_B_CTL_STAT,
            (pre_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) | rfa_clk_regs::PMM_PLL_ENABLE_BIT,
        );
        bus.barrier();

        // 6. Bounded poll for PLL_B lock (`bit[31]`).
        let mut locked_polls: Option<u32> = None;
        let mut polls = 0u32;
        while polls < max_polls {
            let st = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
            if (st & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0 {
                locked_polls = Some(polls + 1);
                break;
            }
            polls += 1;
        }

        // 7. ONLY switch `ROOTCLKGEN` off `PLL_A` (`clear bit[21]`) AFTER `PLL_B` lock is
        //    confirmed; otherwise keep `bit[21] == 1` (`PLL_A`) so `PHYB` AHB NEVER stalls!
        if locked_polls.is_some() {
            let root2 = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
            bus.write32(
                rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
                (root2 & rfa_clk_regs::ROOTCLKGEN_SEL_PLLB_MASK)
                    | rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
            );
        }

        // 8. ALWAYS ungate ROOTCLKGEN output (bit 18) and release PMM handshake (clear bit 9)
        //    even on timeout, matching stock `0x4b3a27a4..0x4b3a281c`.
        Self::ungate_phyb_rootclk_and_release_hs(bus);

        match locked_polls {
            Some(c) => Ok(c),
            None => Err(RfCalError::PllLockTimeout { pll_id: 1, polls }),
        }
    }

    /// Initialize `ZINC_RFA_CMN` `WL_ADC` / `WL_DAC` analog slices for a single clocked PHY
    /// (`0x4b32ab68..0x4b32abb0`, table `0x4b45d170`), strictly capped to `CHAINS_PER_PHY` (4)
    /// chains matching `wcss_pwr.rs`:
    /// - `PHYB` (`0x0cb8_c180`, 4 chains `ch = 0..4` -> `0x0cb8_c194..0x0cb8_d9a0`)
    /// - `PHYA0` (`0x0cb8_8180`, 4 chains `ch = 0..4` -> `0x0cb8_8194..0x0cb8_99a0`, clear of `PHYA1`)
    /// - `PHYA1` (`0x0cb8_a180`, 4 chains `ch = 0..4` -> `0x0cb8_a194..0x0cb8_b9a0`, HK09 5 GHz only)
    pub fn init_wl_adc_for_phy<B: RfMmio>(bus: &mut B, phy: PhyId) {
        let base = match phy {
            PhyId::PhyB_2g => rfa_clk_regs::ZINC_WL_DAC_PHYB_CH0,
            PhyId::PhyA0_5gHi => rfa_clk_regs::ZINC_WL_DAC_PHYA0_CH0,
            PhyId::PhyA1_5gLo => rfa_clk_regs::ZINC_WL_DAC_PHYA1_CH0,
        };
        let mut ch = 0u32;
        while ch < u32::from(CHAINS_PER_PHY) {
            let slice = base + ch * rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE;
            bus.write32(
                slice + rfa_clk_regs::WL_DAC_BIAS_REG0_OFF,
                rfa_clk_regs::WL_DAC_BIAS_VAL0,
            );
            bus.write32(
                slice + rfa_clk_regs::WL_DAC_BIAS_REG1_OFF,
                rfa_clk_regs::WL_DAC_BIAS_VAL1,
            );
            bus.write32(
                slice + rfa_clk_regs::WL_DAC_BIAS_REG2_OFF,
                rfa_clk_regs::WL_DAC_BIAS_VAL2,
            );
            ch += 1;
        }
        bus.barrier();
    }

    /// Safely configure `ZINC_RFA_CMN` `PLL_B` 2.4 GHz bias (`0x0cb8_2114`) and attempt to lock
    /// `PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8 bit[0]=1 -> poll bit[31]==1`) on IPQ8074 DBS with
    /// strict `#111/#125/#182` clock-gate safety:
    /// - **NEVER** clears `0x0cb8_4008 bit[21]` (`ROOTCLKGEN_BYPASS_PLLB_BIT` — keeps `PHYB`
    ///   cleanly clocked by `PLL_A` on IPQ8074 DBS so `PHYB` AHB can NEVER stall on an unlocked `PLL_B`!).
    /// - **NEVER** clears `0x0cb8_4008 bit[18]` (`ROOTCLKGEN_OUT_EN_BIT`) on any path or timeout!
    /// - **NEVER** asserts `0x0cb7_0170 bit[9]` (`PMM_CLK_SWITCH_HS`) on any path or timeout!
    pub fn enable_and_lock_phyb_pll_b_safe<B: RfMmio>(
        bus: &mut B,
        max_polls: u32,
    ) -> RfCalResult<u32> {
        // 1. Keep `PHYB` safely on `PLL_A` (`bit[21] = 1`) and output ungated (`bit[18] = 1`).
        let root0 = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            root0 | rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT | rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
        );

        // 2. Program `ZINC_RFA_CMN` PLL_B 2.4 GHz divider/bias (`0x0cb8_2114`: `band_bits = 0`).
        let b0 = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_BIASCLKS_B_CTRL,
            (b0 & 0x01ff_ffff) | rfa_clk_regs::BIASCLKS_B_EN_BIT,
        );
        let b1 = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_BIASCLKS_B_CTRL,
            b1 & rfa_clk_regs::BIASCLKS_B_DIV_CLEAR_MASK,
        );

        // 3. If `PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`) is not yet locked, enable bias clock & PLL_B
        //    and bounded-poll `bit[31] == 1` WITHOUT switching `0x0cb8_4008 bit[21]` off `PLL_A`!
        let mut locked_polls: Option<u32> = None;
        let mut polls = 0u32;
        let pre_stat = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
        if (pre_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0 {
            locked_polls = Some(0);
        } else {
            let b2 = bus.read32(rfa_clk_regs::ZINC_BIASCLKS_B_CTRL);
            bus.write32(
                rfa_clk_regs::ZINC_BIASCLKS_B_CTRL,
                (b2 & rfa_clk_regs::BIASCLKS_B_BIAS_CLEAR_MASK)
                    | rfa_clk_regs::BIASCLKS_B_BIAS_CLK_BIT,
            );
            bus.write32(
                rfa_clk_regs::PMM_PLL_B_CTL_STAT,
                (pre_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) | rfa_clk_regs::PMM_PLL_ENABLE_BIT,
            );
            bus.barrier();

            while polls < max_polls {
                let st = bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
                if (st & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0 {
                    locked_polls = Some(polls + 1);
                    break;
                }
                polls += 1;
            }
        }

        // 4. ALWAYS keep `0x0cb8_4008 bit[21]=1 (PLL_A) | bit[18]=1` and `0x0cb7_0170 bit[9]=0, bit[8]=1`.
        let root_end = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            (root_end & rfa_clk_regs::ROOTCLKGEN_GATE_MASK)
                | rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT
                | rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
        );
        let hs2 = bus.read32(rfa_clk_regs::PMM_CLK_SWITCH_HS);
        bus.write32(
            rfa_clk_regs::PMM_CLK_SWITCH_HS,
            (hs2 & 0x0003_1d1f) | (1 << 8),
        );
        bus.barrier();
        bus.delay_us(2);

        match locked_polls {
            Some(c) => Ok(c),
            None => Err(RfCalError::PllLockTimeout { pll_id: 1, polls }),
        }
    }

    fn ungate_phyb_rootclk_and_release_hs<B: RfMmio>(bus: &mut B) {
        let pllb_locked =
            (bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT) & rfa_clk_regs::PMM_PLL_LOCK_BIT) != 0;
        let bypass_bit = if pllb_locked {
            0u32
        } else {
            rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT
        };
        let root3 = bus.read32(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        bus.write32(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            (root3 & rfa_clk_regs::ROOTCLKGEN_GATE_MASK)
                | rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT
                | bypass_bit,
        );
        let hs2 = bus.read32(rfa_clk_regs::PMM_CLK_SWITCH_HS);
        bus.write32(
            rfa_clk_regs::PMM_CLK_SWITCH_HS,
            (hs2 & 0x0003_1d1f) | (1 << 8),
        );
        bus.barrier();
        bus.delay_us(2);
    }

    fn pulse_pll_b_reset<B: RfMmio>(bus: &mut B) {
        let cur = bus.read32(rfa_clk_regs::ZINC_PLL_B_RST_CTRL);
        bus.write32(rfa_clk_regs::ZINC_PLL_B_RST_CTRL, (cur & 0x0f) | 0x20);
        let cur2 = bus.read32(rfa_clk_regs::ZINC_PLL_B_RST_CTRL);
        bus.write32(rfa_clk_regs::ZINC_PLL_B_RST_CTRL, (cur2 & 0x0f) | 0x30);
    }
}

// ============================================================================
// 3. Exact PLL Frequency Synthesis Math & 13-Subband VCO Tank Tuning
// ============================================================================

/// Hardware bandwidth encoding (`*(u8*)(phyInput + 0x02)` in `set_synth_channel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChannelBandwidth {
    /// 20 MHz channel bandwidth.
    Bw20 = 0,
    /// 40 MHz channel bandwidth.
    Bw40 = 1,
    /// 80 MHz channel bandwidth.
    Bw80 = 2,
    /// 160 MHz contiguous channel bandwidth.
    Bw160 = 3,
    /// 80+80 MHz non-contiguous dual-segment bandwidth.
    Bw80P80 = 4,
}

impl ChannelBandwidth {
    /// Convert a numeric bandwidth in MHz (`20`, `40`, `80`, or `160`) to [`ChannelBandwidth`].
    pub const fn from_mhz(bw_mhz: u16) -> RfCalResult<Self> {
        match bw_mhz {
            20 => Ok(ChannelBandwidth::Bw20),
            40 => Ok(ChannelBandwidth::Bw40),
            80 => Ok(ChannelBandwidth::Bw80),
            160 => Ok(ChannelBandwidth::Bw160),
            _ => Err(RfCalError::UnsupportedBandwidthMhz(bw_mhz)),
        }
    }

    /// Bandwidth in MHz (`80+80` reports `160`).
    pub const fn mhz(self) -> u16 {
        match self {
            ChannelBandwidth::Bw20 => 20,
            ChannelBandwidth::Bw40 => 40,
            ChannelBandwidth::Bw80 => 80,
            ChannelBandwidth::Bw160 | ChannelBandwidth::Bw80P80 => 160,
        }
    }

    /// Returns `true` for 160 MHz or 80+80 MHz dual-segment modes (`(bw - 3) < 2`).
    pub const fn is_wide_160(self) -> bool {
        matches!(self, ChannelBandwidth::Bw160 | ChannelBandwidth::Bw80P80)
    }

    /// Decode Linux `ath11k` `enum wmi_phy_mode` (`wmi_channel.info[5:0]`) to bandwidth in MHz:
    /// - `15` (`MODE_11AC_VHT160`), `20` (`MODE_11AX_HE160`) -> `160`
    /// - `10` (`MODE_11AC_VHT80`), `13` (`MODE_11AC_VHT80_2G`), `14` (`MODE_11AC_VHT80_80`),
    ///   `18` (`MODE_11AX_HE80`), `19` (`MODE_11AX_HE80_80`), `23` (`MODE_11AX_HE80_2G`) -> `80`
    /// - `6` (`MODE_11NA_HT40`), `7` (`MODE_11NG_HT40`), `9` (`MODE_11AC_VHT40`),
    ///   `12` (`MODE_11AC_VHT40_2G`), `17` (`MODE_11AX_HE40`), `22` (`MODE_11AX_HE40_2G`) -> `40`
    /// - All other modes (`0..=5`, `8`, `11`, `16` `MODE_11AX_HE20`, `21` `MODE_11AX_HE20_2G`) -> `20`
    pub const fn from_wmi_phy_mode_mhz(mode: u32) -> u16 {
        match mode {
            15 | 20 => 160,
            10 | 13 | 14 | 18 | 19 | 23 => 80,
            6 | 7 | 9 | 12 | 17 | 22 => 40,
            _ => 20,
        }
    }

    /// Resolve effective synthesizer tuning center frequency (MHz) from `WMI_TAG_CHANNEL`:
    /// for 160 MHz (`bw_mhz == 160`), Linux `ath11k` places the primary 80 MHz center (`5210`)
    /// in `band_center_freq1` and the full 160 MHz center (`5250`) in `band_center_freq2`.
    pub const fn resolve_wmi_tune_freq_mhz(
        mhz: u16,
        center1: u16,
        center2: u16,
        bw_mhz: u16,
    ) -> u16 {
        if bw_mhz == 160 && center2 >= 5000 {
            center2
        } else if center1 >= 2400 {
            center1
        } else {
            mhz
        }
    }

    /// Encode phySetPri20Chan (0x4b372df4). Narrower widths use the outer
    /// positions of the eight-entry selector for the upper half of the channel.
    pub const fn primary_20_selector(
        primary_mhz: u16,
        center_mhz: u16,
        width_mhz: u16,
    ) -> Option<u8> {
        if !matches!(width_mhz, 20 | 40 | 80 | 160) {
            return None;
        }
        let offset = primary_mhz as i32 - center_mhz as i32 + (width_mhz as i32 / 2 - 10);
        if offset < 0 || offset >= width_mhz as i32 || offset % 20 != 0 {
            return None;
        }
        let index = (offset / 20) as u8;
        match (width_mhz, index) {
            (40, 1) => Some(7),
            (80, 2 | 3) => Some(index | 4),
            _ => Some(index),
        }
    }
}

/// Synthesizer tuning mode selected for `IRON2G_SYNTH0_SDM_CFG` (`+0x1d6008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PllSynthMode {
    /// Hardware 5 MHz channel-grid LUT mode (`+0x1d6008 = 0x0042_aaaa`).
    Grid5Mhz,
    /// Direct Fractional-N Sigma-Delta Modulator override (`+0x1d6008 = 0x0242_aaaa`).
    FractionalSdm,
}

/// 13-subband per-chain RF front-end VCO/tank tuning register words (`0x4b3a37b0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcoTankTuning {
    /// Sub-band index (`0..=12`) for primary frequency.
    pub pri_band_idx: usize,
    /// Sub-band index (`0..=12`) for secondary frequency.
    pub sec_band_idx: usize,
    /// Word for `phyBase + 0x1e1500 + ch * 0x8000`.
    pub reg_1e1500: u32,
    /// Word for `phyBase + 0x1e158c + ch * 0x8000`.
    pub reg_1e158c: u32,
    /// Word for `phyBase + 0x1e1594 + ch * 0x8000`.
    pub reg_1e1594: u32,
    /// Word for `phyBase + 0x1e15a0 + ch * 0x8000`.
    pub reg_1e15a0: u32,
}

/// Exact 13-subband frequency breakpoints (MHz) from `0x4b3b9640..0x4b3b96dc`.
pub const VCO_TANK_BREAKPOINTS_MHZ: [u16; 12] = [
    5100, 5320, 5460, 5725, 5825, 5925, 6205, 6335, 6585, 6625, 6805, 6975,
];

/// Exact 13-entry tank tuning arrays extracted verbatim from `0x4b3a3ab0..0x4b3a3b94`.
pub const VCO_TANK_TABLE_1500: [u8; 13] = [
    0x19, 0x1b, 0x1b, 0x21, 0x26, 0x24, 0x18, 0x1c, 0x1c, 0x1c, 0x1c, 0x1c, 0x1f,
];
pub const VCO_TANK_TABLE_158C: [u8; 13] = [
    0x0d, 0x0a, 0x08, 0x06, 0x04, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
];
pub const VCO_TANK_TABLE_1594: [u8; 13] = [
    0x16, 0x13, 0x13, 0x15, 0x0f, 0x0e, 0x1f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x07,
];
pub const VCO_TANK_TABLE_15A0: [u8; 13] = [
    0x18, 0x16, 0x13, 0x03, 0x00, 0x00, 0x1f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
];

/// Complete pure-data PLL register configuration computed for a target channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PllConfig {
    /// Primary center frequency in MHz.
    pub center_freq1_mhz: u16,
    /// Secondary center frequency in MHz (equals `center_freq1_mhz` for single-segment modes).
    pub center_freq2_mhz: u16,
    /// Target channel bandwidth.
    pub bw: ChannelBandwidth,
    /// Selected synthesizer mode (5 MHz grid vs manual fractional-N SDM).
    pub synth_mode: PllSynthMode,
    /// Primary 8-bit hardware channel grid index (`bits[15:8]` of `+0x1d4188`).
    pub pri_chan_idx: u8,
    /// Secondary 8-bit hardware channel grid index (`bits[7:0]` of `+0x1d4188`).
    pub sec_chan_idx: u8,
    /// 9-bit integer divider `N_INT = floor(f / 144)`.
    pub n_int: u16,
    /// 23-bit fractional divider `N_FRAC = floor((f % 144) * 2^23 / 144)`.
    pub n_frac: u32,
    /// Packed `IRON2G_SYNTH0_SDM_N_FRAC` (`+0x1d6000`) word.
    pub reg_sdm_n_frac: u32,
    /// `IRON2G_SYNTH0_SDM_CFG` (`+0x1d6008`) word.
    pub reg_sdm_cfg: u32,
    /// `IRON2G_SYNTH_CHAN_CFG` (`+0x1d4188`) word.
    pub reg_synth_chan_cfg: u32,
    /// `IRON2G_SYNTH_MODE_CTRL` (`+0x1d418c`) word.
    pub reg_synth_mode_ctrl: u32,
    /// 13-subband VCO tank tuning words (populated for 5 GHz).
    pub tank_tuning: VcoTankTuning,
}

impl PllConfig {
    /// Compute the 8-bit hardware 5 MHz channel grid index for `freq_mhz`
    /// (`0x4b3b91e8..0x4b3b92b8`).
    ///
    /// - 2.4 GHz (`2412..=2483` MHz): `(f - 2407) / 5` (Ch 1 = 1 .. Ch 13 = 13)
    /// - 2.4 GHz Ch 14 (`2484` MHz): `14` (`0x0e`)
    /// - 4.9 GHz Japan (`4840..=4999` MHz): `256 - (5000 - f) / 5`
    /// - 5 GHz (`5000..=5924` MHz): `(f - 5000) / 5` (Ch 36 = 36 .. Ch 165 = 165)
    pub const fn grid_channel_index(freq_mhz: u16) -> RfCalResult<u8> {
        if freq_mhz >= 2412 && freq_mhz <= 2483 {
            let delta = freq_mhz - 2407;
            if !delta.is_multiple_of(5) {
                return Err(RfCalError::UnsupportedFrequencyMhz(freq_mhz));
            }
            Ok((delta / 5) as u8)
        } else if freq_mhz == 2484 {
            Ok(14)
        } else if freq_mhz >= 4840 && freq_mhz <= 4999 {
            let delta = 5000 - freq_mhz;
            if !delta.is_multiple_of(5) {
                return Err(RfCalError::UnsupportedFrequencyMhz(freq_mhz));
            }
            Ok((256u16 - (delta / 5)) as u8)
        } else if freq_mhz >= 5000 && freq_mhz <= 5924 {
            let delta = freq_mhz - 5000;
            if !delta.is_multiple_of(5) {
                return Err(RfCalError::UnsupportedFrequencyMhz(freq_mhz));
            }
            Ok((delta / 5) as u8)
        } else {
            Err(RfCalError::UnsupportedFrequencyMhz(freq_mhz))
        }
    }

    /// Compute exact Fractional-N SDM dividers `(N_INT, N_FRAC)` for `freq_mhz`
    /// (`0x4b3b9284..0x4b3b92f0`, effective step `f_STEP = 144 MHz`).
    ///
    /// When `half_mhz_offset` is `true`, adds `+0.5 MHz` (`| 0x40_0000` before dividing by 144),
    /// matching the `rf_flags & 2` fractional path in `q6_fw.elf`.
    pub const fn sdm_dividers(freq_mhz: u16, half_mhz_offset: bool) -> RfCalResult<(u16, u32)> {
        if freq_mhz < 2300 || freq_mhz > 7250 {
            return Err(RfCalError::UnsupportedFrequencyMhz(freq_mhz));
        }
        let f = freq_mhz as u64;
        let step = PLL_SDM_STEP_MHZ as u64;
        let n_int = (f / step) as u16;
        let rem_2x = 2u64 * (f - (n_int as u64) * step);
        let shifted = (rem_2x << 22) | if half_mhz_offset { 1u64 << 22 } else { 0u64 };
        let n_frac = (shifted / step) as u32;
        Ok((n_int, n_frac & PLL_SDM_FRAC_MASK))
    }

    /// Pack `(N_INT, N_FRAC)` into the 32-bit `IRON2G_SYNTH0_SDM_N_FRAC` (`+0x1d6000`) register word.
    pub const fn pack_sdm_reg(n_int: u16, n_frac: u32) -> u32 {
        (((n_int as u32) & PLL_SDM_N_INT_MASK) << PLL_SDM_FRAC_BITS) | (n_frac & PLL_SDM_FRAC_MASK)
    }

    /// Reconstruct the synthesized LO frequency in Hz from `(N_INT, N_FRAC)` for verification.
    pub const fn reconstruct_sdm_freq_hz(n_int: u16, n_frac: u32) -> u64 {
        let base_hz = (n_int as u64) * (PLL_SDM_STEP_MHZ as u64) * 1_000_000u64;
        let frac_hz =
            ((n_frac as u64) * (PLL_SDM_STEP_MHZ as u64) * 1_000_000u64) / PLL_SDM_FRAC_SCALE;
        base_hz + frac_hz
    }

    /// Map a frequency in MHz into the 13-subband VCO tank index (`0..=12`).
    pub const fn vco_subband_index(freq_mhz: u16) -> usize {
        let mut idx = 0usize;
        while idx < VCO_TANK_BREAKPOINTS_MHZ.len() {
            if freq_mhz <= VCO_TANK_BREAKPOINTS_MHZ[idx] {
                return idx;
            }
            idx += 1;
        }
        VCO_TANK_BREAKPOINTS_MHZ.len()
    }

    const fn pack_tank_6b(tbl: &[u8; 13], pri: usize, sec: usize) -> u32 {
        let v_p = (tbl[pri] as u32) & 0x3f;
        let v_s = (tbl[sec] as u32) & 0x3f;
        (v_p << 26) | (v_p << 20) | (v_p << 14) | (v_s << 8)
    }

    const fn pack_tank_5b(tbl: &[u8; 13], pri: usize, sec: usize) -> u32 {
        let v_p = (tbl[pri] as u32) & 0x1f;
        let v_s = (tbl[sec] as u32) & 0x1f;
        (v_p << 27) | (v_p << 22) | (v_p << 17) | (v_s << 12)
    }

    /// Compute the 4 packed 13-subband VCO tank tuning register words for `(freq1_mhz, freq2_mhz)`
    /// (`0x4b3a3ab0..0x4b3a3e30`).
    pub const fn vco_tank_tuning(freq1_mhz: u16, freq2_mhz: u16) -> VcoTankTuning {
        let pri = Self::vco_subband_index(freq1_mhz);
        let sec = Self::vco_subband_index(freq2_mhz);
        VcoTankTuning {
            pri_band_idx: pri,
            sec_band_idx: sec,
            reg_1e1500: Self::pack_tank_6b(&VCO_TANK_TABLE_1500, pri, sec),
            reg_1e158c: Self::pack_tank_5b(&VCO_TANK_TABLE_158C, pri, sec),
            reg_1e1594: Self::pack_tank_6b(&VCO_TANK_TABLE_1594, pri, sec),
            reg_1e15a0: Self::pack_tank_6b(&VCO_TANK_TABLE_15A0, pri, sec),
        }
    }

    /// Compute the `IRON2G_SYNTH_MODE_CTRL` (`+0x1d418c`) control word for band, BW, and mode.
    ///
    /// Verified against stock `q6_fw.elf` `set_synth_channel` (`0x4b3b959c..0x4b3b97e8`):
    /// - 2.4 GHz: `0x0000_0000`
    /// - 5 GHz 160 MHz / ADFS: `0xb400_0000` (after Step 1 `0x1400_0000`)
    /// - 5 GHz 20/40/80 MHz (`Grid5Mhz` AND `FractionalSdm`): **`0x2400_0000`** (`bit[26] = 1`
    ///   Synth0 enable, after Step 1 `0x0400_0000`; leaving `bit[26] = 0` `0x2000_0000` keeps
    ///   QCN5054 Synth0 unlocked in 20/40/80 MHz!).
    pub const fn synth_mode_ctrl_word(
        is_2g: bool,
        bw: ChannelBandwidth,
        _synth_mode: PllSynthMode,
        is_adfs: bool,
    ) -> u32 {
        if is_2g {
            0x0000_0000
        } else if is_adfs || bw.is_wide_160() {
            0xb400_0000
        } else {
            0x2400_0000
        }
    }

    /// Compute the `IRON2G_SYNTH_CHAN_CFG` (`+0x1d4188`) word packing channel indices and chain masks
    /// for a given band, bandwidth, and chain mask (`q6_fw.elf 0x4b37500c..4c -> 0x4b3a4a94
    /// (r18[+0x1b]=1) -> 0x4b3b93c0..e8 / 0x4b3b97ac`):
    /// - 2.4 GHz (`is_2g == true`): `m4 << 28` (`0xf000_0000`, SYNTH0).
    /// - 5 GHz coupled DBS 160/80+80 MHz (`bw >= 3`): `(m4 << 28) | (m4 << 20)` (`0xf0f0_0000`, SYNTH0 + SYNTH1).
    /// - 5 GHz coupled DBS 20/40/80 MHz (`bw < 3`): `m4 << 28` (`0xf000_0000`, SYNTH0; proven in `0.5tx254`/`0.5tx255`
    ///   while `0x00f0_xxxx` in `0.5tx256`/`0.5tx257` left BOTH `SYNTH0` and `SYNTH1` unlocked `arm_err=9`!).
    pub const fn synth_chan_cfg_word_for_band(
        is_2g: bool,
        pri_idx: u8,
        sec_idx: u8,
        bw: ChannelBandwidth,
        chain_mask: u8,
    ) -> u32 {
        let m4 = (chain_mask & 0x0f) as u32;
        let upper_mask = if !is_2g && bw.is_wide_160() {
            (m4 << 28) | (m4 << 20)
        } else {
            m4 << 28
        };
        upper_mask | ((pri_idx as u32) << 8) | (sec_idx as u32)
    }

    /// Compute the `IRON2G_SYNTH_CHAN_CFG` (`+0x1d4188`) word packing channel indices and chain masks.
    pub const fn synth_chan_cfg_word(
        pri_idx: u8,
        sec_idx: u8,
        bw: ChannelBandwidth,
        chain_mask: u8,
    ) -> u32 {
        Self::synth_chan_cfg_word_for_band(false, pri_idx, sec_idx, bw, chain_mask)
    }

    /// Build a complete [`PllConfig`] for `(is_2g, freq1_mhz, freq2_mhz, bw, chain_mask, force_sdm)`.
    pub const fn compute(
        is_2g: bool,
        center_freq1_mhz: u16,
        center_freq2_mhz: u16,
        bw: ChannelBandwidth,
        chain_mask: u8,
        force_sdm: bool,
    ) -> RfCalResult<Self> {
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }
        let sec_freq = if center_freq2_mhz == 0 {
            center_freq1_mhz
        } else {
            center_freq2_mhz
        };
        let (n_int, n_frac) = match Self::sdm_dividers(center_freq1_mhz, false) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let use_sdm = force_sdm || (!is_2g && center_freq1_mhz > 5924);
        let synth_mode = if use_sdm {
            PllSynthMode::FractionalSdm
        } else {
            PllSynthMode::Grid5Mhz
        };

        let pri_chan_idx = match Self::grid_channel_index(center_freq1_mhz) {
            Ok(idx) => idx,
            Err(e) => {
                if use_sdm {
                    0
                } else {
                    return Err(e);
                }
            }
        };
        let sec_chan_idx = match Self::grid_channel_index(sec_freq) {
            Ok(idx) => idx,
            Err(e) => {
                if use_sdm {
                    0
                } else {
                    return Err(e);
                }
            }
        };

        let reg_sdm_n_frac = Self::pack_sdm_reg(n_int, n_frac);
        let reg_sdm_cfg = match synth_mode {
            PllSynthMode::Grid5Mhz => SYNTH_SDM_CFG_GRID_MODE,
            PllSynthMode::FractionalSdm => SYNTH_SDM_CFG_MANUAL_SDM,
        };
        let reg_synth_mode_ctrl = Self::synth_mode_ctrl_word(is_2g, bw, synth_mode, false);
        let reg_synth_chan_cfg =
            Self::synth_chan_cfg_word_for_band(is_2g, pri_chan_idx, sec_chan_idx, bw, chain_mask);
        let tank_tuning = Self::vco_tank_tuning(center_freq1_mhz, sec_freq);

        Ok(Self {
            center_freq1_mhz,
            center_freq2_mhz: sec_freq,
            bw,
            synth_mode,
            pri_chan_idx,
            sec_chan_idx,
            n_int,
            n_frac,
            reg_sdm_n_frac,
            reg_sdm_cfg,
            reg_synth_chan_cfg,
            reg_synth_mode_ctrl,
            tank_tuning,
        })
    }
}

/// Execute the exact hardware synthesizer channel-tuning sequence (`rfaConfig.c:0x4b3a4a44` ->
/// `set_synth_channel 0x4b3b91bc` -> `0x4b3a37b0`) on `phy`.
///
/// Sequence:
/// 1. Gate all 4 chain synthesizers (`+0x1e0004/1e8004/1f0004/1f8004 = 0`).
/// 2. Reset Synth 0/1 calibration trigger words (`+0x1d60c0/+0x1d68c0 = 0x10000`).
/// 3. Write SDM mode (`+0x1d6008`), optional direct SDM word (`+0x1d6000`), mode ctrl (`+0x1d418c`),
///    and channel index/chain mask (`+0x1d4188`).
/// 4. For 5 GHz, program the 13-subband VCO tank tuning registers (`+0x1e1500/8c/94/a0`) across all 4 chains
///    and kick VCO calibration (`+0x1d6a00 = 0x1000_0000`, `+0x1d68c0 = 0x0281_0000`).
/// 5. Clear secondary synth select (`+0x1d4190 bit[5] = 0`).
/// 6. Ungate all 4 chain synthesizers (`+0x1e0004..1f8004 = 1`).
pub fn set_synth_channel<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq_mhz: u16,
    bw_mhz: u16,
    chain_mask: u8,
) -> RfCalResult<PllConfig> {
    let bw = ChannelBandwidth::from_mhz(bw_mhz)?;
    set_synth_channel_ex(bus, phy, freq_mhz, 0, bw, chain_mask, false)
}

/// Extended hardware synthesizer channel tune supporting secondary 80+80 MHz segment and SDM override.
pub fn set_synth_channel_ex<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq1_mhz: u16,
    freq2_mhz: u16,
    bw: ChannelBandwidth,
    chain_mask: u8,
    force_sdm: bool,
) -> RfCalResult<PllConfig> {
    let cfg = PllConfig::compute(phy.is_2g(), freq1_mhz, freq2_mhz, bw, chain_mask, force_sdm)?;

    // 1. Gate all 4 chain synthesizers before retuning.
    let mut ch = 0u8;
    while ch < CHAINS_PER_PHY {
        let en_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_SYNTH_EN, ch)?;
        bus.write32(en_reg, 0);
        ch += 1;
    }

    if phy.is_2g() {
        // 2.4 GHz (QCN5024) fast path (`0x4b3b947c..0x4b3b9498`).
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_SDM_CFG), cfg.reg_sdm_cfg);
        if cfg.synth_mode == PllSynthMode::FractionalSdm {
            bus.write32(
                phy.reg(phy_regs::IRON2G_SYNTH0_SDM_N_FRAC),
                cfg.reg_sdm_n_frac,
            );
        }
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_MODE_CTRL),
            cfg.reg_synth_mode_ctrl,
        );
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG),
            (cfg.pri_chan_idx as u32) << 8,
        );
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG),
            cfg.reg_synth_chan_cfg,
        );
    } else {
        // 5 GHz (QCN5054) full path (`0x4b3b949c..0x4b3b97b0`).
        // 2. Reset Synth 0/1 VCO cal triggers.
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_0), 0x0001_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_1), 0x0000_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_2), 0x0000_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_CAL_TRIG_0), 0x0001_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_CAL_TRIG_1), 0x0000_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_CAL_TRIG_2), 0x0000_0000);

        // 3. Exact stock 2-step 5 GHz QCN5054 pre-arm (`0x4b3b95e0..0x4b3b97e8`):
        //    - 160 MHz: `SYNTH1_SDM_CFG = 0x42aaaa`, step 1 `0x1400_0000` + `sec_idx`, gate 4
        //      chains, `SYNTH0_SDM_CFG`, step 2 `0xb400_0000` + `(pri_idx << 8) | sec_idx`.
        //    - 20/40/80 MHz (`0x4b3b97d8 -> 0x4b3b960c`): `SYNTH1_SDM_CFG = 0x42aaaa`, step 1
        //      `0x0400_0000` + `sec_idx`, gate 4 chains, `SYNTH0_SDM_CFG`, step 2 `0x2400_0000`
        //      (`bit[26] = 1`!) + `(pri_idx << 8) | sec_idx`.
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH1_SDM_CFG),
            SYNTH_SDM_CFG_GRID_MODE,
        );
        let pre_arm_mode = if cfg.bw.is_wide_160() {
            0x1400_0000u32
        } else {
            0x0400_0000u32
        };
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH_MODE_CTRL), pre_arm_mode);
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG),
            u32::from(cfg.sec_chan_idx),
        );
        let mut gch = 0u8;
        while gch < CHAINS_PER_PHY {
            let en_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_SYNTH_EN, gch)?;
            bus.write32(en_reg, 0);
            gch += 1;
        }
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_SDM_CFG), cfg.reg_sdm_cfg);
        if cfg.synth_mode == PllSynthMode::FractionalSdm {
            bus.write32(
                phy.reg(phy_regs::IRON2G_SYNTH0_SDM_N_FRAC),
                cfg.reg_sdm_n_frac,
            );
        }
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_MODE_CTRL),
            cfg.reg_synth_mode_ctrl,
        );
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG),
            (u32::from(cfg.pri_chan_idx) << 8) | u32::from(cfg.sec_chan_idx),
        );

        // 4. Program 13-subband per-chain VCO tank tuning (`0x4b3a37b0`).
        let mut tch = 0u8;
        while tch < CHAINS_PER_PHY {
            let r0 = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_VCO_TANK_0, tch)?;
            let r1 = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_VCO_TANK_1, tch)?;
            let r2 = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_VCO_TANK_2, tch)?;
            let r3 = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_VCO_TANK_3, tch)?;
            bus.write32(r2, cfg.tank_tuning.reg_1e1594);
            bus.write32(r3, cfg.tank_tuning.reg_1e15a0);
            bus.write32(r1, cfg.tank_tuning.reg_1e158c);
            bus.write32(r0, cfg.tank_tuning.reg_1e1500);
            tch += 1;
        }

        // 5. Gate all 4 chains again (`0x4b3b9748..5c`) and kick synth VCO calibration
        //    (`0x4b3b9760..0x4b3b97b0`).
        let mut kch = 0u8;
        while kch < CHAINS_PER_PHY {
            let en_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_SYNTH_EN, kch)?;
            bus.write32(en_reg, 0);
            kch += 1;
        }
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_0), 0x0001_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH0_CAL_TRIG_0), 0x0001_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_0), 0x0001_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH_GLOBAL_CAL_KICK), 0x1000_0000);
        bus.write32(phy.reg(phy_regs::IRON2G_SYNTH1_CAL_TRIG_0), 0x0281_0000);
        bus.write32(
            phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG),
            cfg.reg_synth_chan_cfg,
        );
    }

    // Select primary synthesizer (`bit[5] = 0`).
    let sel = bus.read32(phy.reg(phy_regs::IRON2G_SYNTH_SEL));
    bus.write32(phy.reg(phy_regs::IRON2G_SYNTH_SEL), sel & !(1 << 5));

    // 6. Ungate all 4 chain synthesizers (`0x4b3a4b44..0x4b3a4b98`).
    let mut uch = 0u8;
    while uch < CHAINS_PER_PHY {
        let en_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_SYNTH_EN, uch)?;
        bus.write32(en_reg, 1);
        uch += 1;
    }
    bus.barrier();

    Ok(cfg)
}

// ============================================================================
// 4. Calibration Engines: Trigger, RXDCO, TXLO/IQ, DPD, AGC/ANI/NF, TPC, CALDB
// ============================================================================

/// 16-bit hardware calibration bitmask (`*(u16*)(phyInput + 0x1e)` in `phyReset.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CalMask(pub u16);

impl CalMask {
    pub const RXDCO: u16 = 1 << 0;
    pub const COMB_IQ: u16 = 1 << 1;
    pub const TPC: u16 = 1 << 3;
    pub const TIADC: u16 = 1 << 4;
    pub const PKDET: u16 = 1 << 5;
    pub const RXBBF: u16 = 1 << 6;
    pub const TXBBF: u16 = 1 << 7;
    pub const PAL: u16 = 1 << 8;
    pub const NF: u16 = 1 << 9;
    pub const PDC: u16 = 1 << 11;

    /// Minimal bring-up mask: hardware-autonomous RXDCO + Noise Floor calibration.
    pub const MINIMAL_BRINGUP: Self = Self(Self::RXDCO | Self::NF);

    /// Returns `true` if all bits in `flag` are set.
    pub const fn contains(self, flag: u16) -> bool {
        (self.0 & flag) == flag
    }
}

/// Shared `PHYRF` hardware calibration trigger & busy-poller (`+0x1a1940 bit[6]`, `+0x1a1a70[3:0]`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CalHwTrigger;

impl CalHwTrigger {
    /// Default poll limit matching `phy_dev_RxDCOCal.c` (`0xfa0` = 4000 polls).
    pub const DEFAULT_RXDCO_POLLS: u32 = 4000;
    /// Default poll limit matching `phy_dev_fdmtCombCal.c` (`0xc8` = 200 polls x 100 us = 20 ms).
    pub const DEFAULT_COMBCAL_POLLS: u32 = 200;

    /// Configure `CAL_CHAIN_MASK` (`+0x1a1a70[3:0]`), assert `DO_CALIBRATE` (`+0x1a1940 bit[6]`),
    /// and poll with a strict bounded iteration count until hardware clears `bit[6]`.
    ///
    /// On timeout, clears `DO_CALIBRATE` before returning [`RfCalError::CalTimeout`].
    pub fn trigger_and_poll<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        chain_mask: u8,
        poll_delay_us: u32,
        max_polls: u32,
    ) -> RfCalResult<u32> {
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }

        let mask_reg = phy.reg(phy_regs::PHYRF_CAL_CHAIN_MASK);
        let cur_mask = bus.read32(mask_reg);
        bus.write32(mask_reg, (cur_mask & !0x0f) | u32::from(chain_mask));

        let ctrl_reg = phy.reg(phy_regs::PHYRF_CAL_CTRL);
        let cur_ctrl = bus.read32(ctrl_reg);
        bus.write32(ctrl_reg, cur_ctrl | phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT);
        bus.barrier();

        let mut polls = 0u32;
        while polls < max_polls {
            let st = bus.read32(ctrl_reg);
            if (st & phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT) == 0 {
                return Ok(polls + 1);
            }
            if poll_delay_us > 0 {
                bus.delay_us(poll_delay_us);
            }
            polls += 1;
        }

        // Clear DO_CALIBRATE on timeout as in `phy_dev_RxDCOCal.c` (`0x4b39ca08`).
        let stuck = bus.read32(ctrl_reg);
        bus.write32(ctrl_reg, stuck & !phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT);
        bus.barrier();
        Err(RfCalError::CalTimeout { polls })
    }

    /// Execute stock Zero-PA hardware RX DC Offset (`RXDCO`) calibration (`phy_dev_RxDCOCal.c`
    /// `0x4b39b89c..0x4b39d420`, `0x4b3b3314..0x4b3b3584`, `0x4b39ceb8..0x4b39d0b0`, `0x4b3896f0`,
    /// `0x4b3895bc`) for standalone `PHYB` (`master_phy == slave_phy`) or coupled HK09 5 GHz
    /// (`master_phy = PHYA0`, `slave_phy = PHYA1`).
    ///
    /// Configures the `PHYRF` RXDCO hardware sequencer (`+0x1a1940 bits[10:7] = 1`, `bits[15:11] = 7`,
    /// `+0x1a18a0/a8/ac/b0`, `+0x1a1950`, `+0x1a1978 bit[18]`, `+0x1a1a68`, `+0x1a1a70`, per-chain
    /// `+0x1b31a0..+0x1bf1a0`), asserts `SW_PHY_ON`, triggers & polls `+0x1a1940 bit[6] == 0`, reads
    /// per-chain hardware-converged `(dco_I, dco_Q)` from `+0x1a1bc8/+0x1a3bc8/+0x1a2bc8/+0x1a4bc8`
    /// (falling back to offset-binary mid-scale `0x0100, 0x0100` = zero DC offset if any gain step
    /// did not converge — NEVER leaving `0x0000_0000` full-scale `-256` rail DC offset!), programs
    /// all 4 `IRON2G` RXDCO LUT banks (`+0x1e4000..+0x1e4ffc`) + direct register (`+0x1e0094`), and
    /// restores all `PHYRF` / `PCSS` registers cleanly.
    ///
    /// **HARD SAFETY GUARANTEE**: Strictly Zero-PA passive RX — NEVER clears `+0x1a1b4c` or touches `TXTD`.
    pub fn run_hw_rxdco_cal<B: RfMmio>(
        bus: &mut B,
        master_phy: PhyId,
        slave_phy: PhyId,
        chain_mask: u8,
        max_polls: u32,
    ) -> RfCalResult<u32> {
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }

        let coupled = master_phy != slave_phy;
        let m_pcss_cfg = master_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L);
        let s_pcss_cfg = slave_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L);
        let m_pcss_sync = master_phy.reg(phy_regs::PCSS_PHY_STATE_SYNC);
        let s_pcss_sync = slave_phy.reg(phy_regs::PCSS_PHY_STATE_SYNC);
        let m_phyrf_stat = master_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT);
        let s_phyrf_stat = slave_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT);
        let m_cm_reg = master_phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK);
        let s_cm_reg = slave_phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK);

        // 1. Pre-cal setup (`0x4b3896f0`): save `+0x1a007c`, quiesce `RXTD_GLOBAL_CTRL[7:0]`,
        //    assert `+0x080068 bit[1] = 1`, set `+0x1a0090 bit[14] = 1`.
        let saved_m_cm = bus.read32(m_cm_reg);
        let saved_s_cm = bus.read32(s_cm_reg);

        let m_rxtd0 = bus.read32(master_phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
        bus.write32(
            master_phy.reg(phy_regs::RXTD_GLOBAL_CTRL),
            m_rxtd0 & 0x0101_0100,
        );
        let m_sync0 = bus.read32(m_pcss_sync);
        bus.write32(m_pcss_sync, (m_sync0 & 0x0000_0ffd) | (1 << 1));
        if coupled {
            let s_rxtd0 = bus.read32(slave_phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
            bus.write32(
                slave_phy.reg(phy_regs::RXTD_GLOBAL_CTRL),
                s_rxtd0 & 0x0101_0100,
            );
            let s_sync0 = bus.read32(s_pcss_sync);
            bus.write32(s_pcss_sync, (s_sync0 & 0x0000_0ffd) | (1 << 1));
        }
        let s_stat0 = bus.read32(s_phyrf_stat);
        bus.write32(s_phyrf_stat, (s_stat0 & 0x0000_3fff) | (1 << 14));
        bus.write32(s_cm_reg, saved_s_cm & 0xff00_0707);

        // 1b. Stock `0x4b39bb50..0x4b39bbe8`: set `+0x1e0088 = 0xc000` (HW+cal mode) and clear
        //     `+0x1e0094 bit[22..23]` before asserting `SW_PHY_ON` / `DO_CALIBRATE`.
        let mut pch = 0u8;
        while pch < CHAINS_PER_PHY {
            if let Ok(mux_reg) = slave_phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, pch) {
                let cur_m = bus.read32(mux_reg);
                bus.write32(mux_reg, (cur_m & 0xffff_4000) | 0x0000_c000);
            }
            if let Ok(dir_reg) = slave_phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_DIRECT, pch) {
                let cur_d = bus.read32(dir_reg);
                bus.write32(dir_reg, cur_d & 0x033f_ffff);
            }
            pch += 1;
        }
        bus.barrier();

        // 2. Program stock `PHYRF` RXDCO calibration engine (`0x4b3b3314`, `0x4b39ceb8`, `0x4b39d000`):
        let ctrl_reg = slave_phy.reg(phy_regs::PHYRF_CAL_CTRL);
        let cur_ctrl = bus.read32(ctrl_reg);
        let cal_ctrl =
            (cur_ctrl & !0x0000_ff80) | phy_regs::PHYRF_CAL_MODE_RXDCO_BIT | (7u32 << 11);
        bus.write32(ctrl_reg, cal_ctrl);

        let a0_reg = slave_phy.reg(phy_regs::PHYRF_CAL_CFG_A0);
        let cur_a0 = bus.read32(a0_reg);
        bus.write32(a0_reg, (cur_a0 & 0x000f_fc00) | 0x01e0_0000 | 0x0000_0384);

        let a8_reg = slave_phy.reg(phy_regs::PHYRF_CAL_SETTLE_A8);
        bus.write32(a8_reg, 0x0050_0000 | 0x0000_fa00);

        let ac_reg = slave_phy.reg(phy_regs::PHYRF_CAL_SETTLE_AC);
        bus.write32(ac_reg, 0x03e8_0000 | 0x0000_012c);

        let b0_reg = slave_phy.reg(phy_regs::PHYRF_CAL_SETTLE_B0);
        let cur_b0 = bus.read32(b0_reg);
        bus.write32(
            b0_reg,
            (cur_b0 & !0x003f_ffff) | (0x03e8u32 << 12) | 0x03e8u32,
        );

        let c950_reg = slave_phy.reg(phy_regs::PHYRF_CAL_CTRL_950);
        let cur_950 = bus.read32(c950_reg);
        bus.write32(c950_reg, cur_950 | 0x00ff_0000);

        let c978_reg = slave_phy.reg(phy_regs::PHYRF_CAL_RX_GATE);
        let cur_978 = bus.read32(c978_reg);
        bus.write32(c978_reg, (cur_978 & 0x7ffb_ffff) | (1 << 18));

        let ca68_reg = slave_phy.reg(phy_regs::PHYRF_CAL_CFG_A68);
        let cur_a68 = bus.read32(ca68_reg);
        bus.write32(ca68_reg, cur_a68 & !0x0000_00f0);

        let ca70_reg = slave_phy.reg(phy_regs::PHYRF_CAL_CHAIN_MASK);
        let cur_a70 = bus.read32(ca70_reg);
        bus.write32(
            ca70_reg,
            (cur_a70 & 0x00ff_0030) | 0x0000_b100 | u32::from(chain_mask & 0x0f),
        );

        let mut ch = 0u8;
        while ch < CHAINS_PER_PHY {
            if let Ok(rxdco_ctrl) = slave_phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RXDCO_CTRL, ch) {
                let cur_ch = bus.read32(rxdco_ctrl);
                let updated =
                    (cur_ch & 0x0000_fff0) | (u32::from(ch) << 16) | (1u32 << 2) | 0x0000_0003;
                bus.write32(rxdco_ctrl, updated);
            }
            ch += 1;
        }
        bus.barrier();

        // 3. Assert `SW_PHY_ON` (`+0x080000 bit[10]`: `0 -> 1`, poll `+0x1a0090 bit[10] == 1`).
        if coupled {
            let m_on = (bus.read32(m_pcss_cfg) & 0x0000_3bff) | (1 << 10);
            bus.write32(m_pcss_cfg, m_on);
        }
        let mut on_retry = 0u32;
        while on_retry < 200 {
            let cfg0 = bus.read32(s_pcss_cfg) & 0x0000_3bff;
            bus.write32(s_pcss_cfg, cfg0);
            bus.barrier();
            bus.delay_us(1);
            bus.write32(s_pcss_cfg, cfg0 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(s_phyrf_stat) >> 10) & 1) != 0 {
                break;
            }
            on_retry += 1;
        }

        // 4. Trigger `DO_CALIBRATE` (`+0x1a1940 bit[6] = 1`), wait 20 us, bounded-poll `bit[6] == 0`.
        let trig_cur = bus.read32(ctrl_reg);
        bus.write32(ctrl_reg, trig_cur | phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT);
        bus.barrier();
        bus.delay_us(20);

        let mut polls = 0u32;
        let mut hw_done = false;
        while polls < max_polls {
            if (bus.read32(ctrl_reg) & phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT) == 0 {
                hw_done = true;
                break;
            }
            bus.delay_us(50);
            polls += 1;
        }
        if !hw_done {
            let stuck = bus.read32(ctrl_reg);
            bus.write32(ctrl_reg, stuck & !phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT);
            bus.barrier();
        }

        // 5. Release `SW_PHY_ON` FIRST (`0x4b39c970 -> 0x4b39cc2c -> 0x4b389440(phy, 0)`) BEFORE
        //    reading calibration results or touching `IRON2G` LUT SRAM!
        let mut off_retry = 0u32;
        while off_retry < 200 {
            let cfg1 = bus.read32(s_pcss_cfg) & 0x0000_3bff;
            bus.write32(s_pcss_cfg, cfg1 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            bus.write32(s_pcss_cfg, cfg1);
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(s_phyrf_stat) >> 10) & 1) == 0 {
                break;
            }
            off_retry += 1;
        }
        if coupled {
            let m_off = bus.read32(m_pcss_cfg) & 0x0000_3bff;
            bus.write32(m_pcss_cfg, m_off);
            let mut m_wait = 0u32;
            while m_wait < 64 {
                if ((bus.read32(m_phyrf_stat) >> 10) & 1) == 0 {
                    break;
                }
                bus.delay_us(1);
                m_wait += 1;
            }
        }

        // Read per-chain hardware RXDCO results (`+0x1a1bc8 / +0x1a3bc8 / +0x1a2bc8 / +0x1a4bc8`,
        // stride `+0x10` for 7 gain steps) with safe fallback to mid-scale `0x0002_0100` (`I=256, Q=256`).
        let res_bases = [
            phy_regs::PHYRF_RXDCO_RES_CH0,
            phy_regs::PHYRF_RXDCO_RES_CH1,
            phy_regs::PHYRF_RXDCO_RES_CH2,
            phy_regs::PHYRF_RXDCO_RES_CH3,
        ];
        let mut cal_words = [RxdcoLut::MIDSCALE_WORD; 4];
        let mut c = 0usize;
        while c < 4 {
            if (chain_mask & (1u8 << c)) != 0 && hw_done {
                let mut g = 0u32;
                while g < 7 {
                    let w0 = bus.read32(slave_phy.reg(res_bases[c] + g * 0x10));
                    let converged = (w0 & 1) != 0;
                    let dco_i = ((w0 >> 1) & 0x01ff) as u16;
                    let dco_q = ((w0 >> 11) & 0x01ff) as u16;
                    if converged && (dco_i != 0 || dco_q != 0) {
                        cal_words[c] = RxdcoLut::pack_iq(dco_i, dco_q);
                        break;
                    }
                    g += 1;
                }
            }
            c += 1;
        }

        // Write calibrated RXDCO LUT SRAM per chain using stock `0x4b39c2e0..0x4b39c348` mux toggle
        // (`bit[15]=1, bit[14]=0` -> 20 us -> `bit[15]=0` -> 256 words per `0x4b39cde0` -> restore `0x8000`).
        let mut wch = 0u8;
        while wch < CHAINS_PER_PHY {
            if let Ok(mux_reg) = slave_phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, wch) {
                let prev_mux = bus.read32(mux_reg);
                let cleared = prev_mux & 0xffff_4000;
                bus.delay_us(20);
                bus.write32(mux_reg, cleared | RxdcoLut::MUX_HW_ACCESS_BIT);
                bus.barrier();
                bus.delay_us(20);
                bus.write32(mux_reg, cleared);
                bus.barrier();

                let lut_word = cal_words[wch as usize];
                if let Ok(lut_base) =
                    slave_phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_LUT_BASE, wch)
                {
                    let mut idx = 0u32;
                    while idx < 256 {
                        bus.write32(lut_base + idx * 4, lut_word);
                        idx += 1;
                    }
                }

                bus.write32(mux_reg, cleared | RxdcoLut::MUX_HW_ACCESS_BIT);
                bus.barrier();
            }
            wch += 1;
        }

        // 6. Post-cal restore (`0x4b3895bc`): clear cal mode/enables/gate, restore `+0x1a007c`,
        //    set `+0x080068 bit[0] = 1` (WMAC handoff).
        let end_ctrl = bus.read32(ctrl_reg);
        bus.write32(ctrl_reg, end_ctrl & !0x0000_07c0);

        let mut rch = 0u8;
        while rch < CHAINS_PER_PHY {
            if let Ok(rxdco_ctrl) = slave_phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RXDCO_CTRL, rch) {
                let cur_ch = bus.read32(rxdco_ctrl);
                bus.write32(rxdco_ctrl, cur_ch & !0x0000_0003);
            }
            rch += 1;
        }

        let end_978 = bus.read32(c978_reg);
        bus.write32(c978_reg, end_978 & 0x7ffb_ffff);
        let end_stat = bus.read32(s_phyrf_stat);
        bus.write32(s_phyrf_stat, end_stat & 0x0000_3fff);

        bus.write32(s_cm_reg, saved_s_cm);
        if coupled {
            bus.write32(m_cm_reg, saved_m_cm);
            let m_sync_end = bus.read32(m_pcss_sync);
            bus.write32(m_pcss_sync, (m_sync_end & 0x0000_0ffe) | 0x0000_0001);
        }
        let s_sync_end = bus.read32(s_pcss_sync);
        bus.write32(s_pcss_sync, (s_sync_end & 0x0000_0ffe) | 0x0000_0001);
        bus.barrier();

        Ok(polls.saturating_add(1))
    }
}

/// RX DC Offset (`RXDCO`) LUT SRAM controller (`+0x1e4000`, mux `+0x1e0088`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RxdcoLut;

impl RxdcoLut {
    /// Number of hardware LUT banks per chain (`table_idx = 0..=3`).
    pub const TABLE_COUNT: u8 = 4;
    /// Byte stride between LUT banks (`0x400` B = 256 words).
    pub const TABLE_STRIDE: u32 = 0x0400;
    /// `IRON2G_CH_RXDCO_MUX` (`+0x1e0088`) HW/SW access mux bit (`bit[15]`).
    pub const MUX_HW_ACCESS_BIT: u32 = 0x8000;
    /// 9-bit offset-binary mid-scale (zero DC offset) code (`0x100 = 256`, `phy_dev_RxDCOCal.c 0x4b39c52c`).
    pub const MIDSCALE_IQ: u16 = 0x0100;
    /// Packed mid-scale (zero DC offset) 32-bit RXDCO LUT word (`I = 256, Q = 256` -> `0x0002_0100`).
    pub const MIDSCALE_WORD: u32 = Self::pack_iq(Self::MIDSCALE_IQ, Self::MIDSCALE_IQ);

    /// Compute the exact physical address of an RXDCO LUT SRAM word:
    /// `phyBase + 0x1e4000 + chain * 0x8000 + table_idx * 0x400 + gain_idx * 4`.
    pub const fn entry_addr(
        phy: PhyId,
        chain: u8,
        table_idx: u8,
        gain_idx: u8,
    ) -> RfCalResult<u32> {
        if chain >= CHAINS_PER_PHY {
            return Err(RfCalError::InvalidChainIndex(chain));
        }
        if table_idx >= Self::TABLE_COUNT {
            return Err(RfCalError::InvalidRxdcoLutIndex {
                table_idx,
                gain_idx,
            });
        }
        let base = match phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_LUT_BASE, chain) {
            Ok(a) => a,
            Err(e) => return Err(e),
        };
        Ok(base + (table_idx as u32) * Self::TABLE_STRIDE + (gain_idx as u32) * 4)
    }

    /// Pack 9-bit I and 9-bit Q offsets into the hardware LUT word (`bits[17:9] = I`, `bits[8:0] = Q`).
    pub const fn pack_iq(i_offset: u16, q_offset: u16) -> u32 {
        (((i_offset as u32) & 0x01ff) << 9) | ((q_offset as u32) & 0x01ff)
    }

    /// Unpack `(i_offset, q_offset)` (each 9 bits) from a hardware RXDCO LUT word.
    pub const fn unpack_iq(word: u32) -> (u16, u16) {
        (((word >> 9) & 0x01ff) as u16, (word & 0x01ff) as u16)
    }

    /// Save one RXDCO LUT word from hardware SRAM, handling the `+0x1e0088 bit[15]` mux toggle.
    pub fn save_entry<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        chain: u8,
        table_idx: u8,
        gain_idx: u8,
    ) -> RfCalResult<(u16, u16)> {
        let mux_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, chain)?;
        let addr = Self::entry_addr(phy, chain, table_idx, gain_idx)?;

        let prev_mux = bus.read32(mux_reg);
        bus.write32(mux_reg, prev_mux & !Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        let word = bus.read32(addr);
        bus.write32(mux_reg, (prev_mux & 0xffff_4000) | Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        Ok(Self::unpack_iq(word))
    }

    /// Read one raw 32-bit RXDCO LUT SRAM word, handling the `+0x1e0088 bit[15]` HW/SW mux toggle.
    pub fn read_raw_word<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        chain: u8,
        table_idx: u8,
        gain_idx: u8,
    ) -> RfCalResult<u32> {
        let mux_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, chain)?;
        let addr = Self::entry_addr(phy, chain, table_idx, gain_idx)?;

        let prev_mux = bus.read32(mux_reg);
        bus.write32(mux_reg, prev_mux & !Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        bus.delay_us(20);
        let word = bus.read32(addr);
        bus.write32(mux_reg, prev_mux | Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        Ok(word)
    }

    /// Restore one RXDCO LUT word to hardware SRAM, handling the `+0x1e0088 bit[15]` mux toggle.
    pub fn restore_entry<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        chain: u8,
        table_idx: u8,
        gain_idx: u8,
        i_offset: u16,
        q_offset: u16,
    ) -> RfCalResult<()> {
        let mux_reg = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, chain)?;
        let addr = Self::entry_addr(phy, chain, table_idx, gain_idx)?;

        let prev_mux = bus.read32(mux_reg);
        bus.write32(mux_reg, prev_mux & !Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        bus.write32(addr, Self::pack_iq(i_offset, q_offset));
        bus.write32(mux_reg, (prev_mux & 0xffff_4000) | Self::MUX_HW_ACCESS_BIT);
        bus.barrier();
        Ok(())
    }
}

/// Per-chain TXLO / TXIQ / RXIQ correction coefficients (`+0x1b32a8..+0x1b32c0 + ch*0x4000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TxLoIqCoeffs {
    pub coeff_0: u32,
    pub coeff_1: u32,
    pub coeff_2: u32,
    pub coeff_3: u32,
}

impl TxLoIqCoeffs {
    /// Return the 4 physical MMIO register addresses for `(phy, chain)`.
    pub const fn chain_reg_addrs(phy: PhyId, chain: u8) -> RfCalResult<[u32; 4]> {
        let r0 = match phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_0, chain) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let r1 = match phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_1, chain) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let r2 = match phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_2, chain) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let r3 = match phy.phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_3, chain) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok([r0, r1, r2, r3])
    }

    /// Write all 4 TXLO/IQ coefficient words for `chain` and commit via `+0x1b3230/+0x1b3250`.
    pub fn write_chain<B: RfMmio>(&self, bus: &mut B, phy: PhyId, chain: u8) -> RfCalResult<()> {
        let addrs = Self::chain_reg_addrs(phy, chain)?;
        let bus_en = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RFA_BUS_EN, chain)?;
        let bus_commit = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT, chain)?;
        bus.write32(addrs[0], self.coeff_0);
        bus.write32(addrs[1], self.coeff_1);
        bus.write32(addrs[2], self.coeff_2);
        bus.write32(addrs[3], self.coeff_3);
        bus.write32(bus_en, 0x0000_07ff);
        bus.write32(bus_commit, 0x0000_0001);
        bus.barrier();
        Ok(())
    }
}

/// Decoded `PHYRF_PAPRD_TRAIN_STATUS` (`phyBase + 0x1a1a78`) snapshot (`0x4b399f40..0x4b39a034`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpdTrainStatus {
    /// Raw 32-bit status word.
    pub raw: u32,
    /// `bit[18]` — `DPD_AGC2_SIZE`.
    pub agc2_size: bool,
    /// `bits[17:10]` — signed `DPD_AGC2_PWR` (`field - 256` dB).
    pub agc2_pwr_db: i16,
    /// `bits[9:3]` — 7-bit loopback `DPD_RX_GAIN_IDX`.
    pub rx_gain_idx: u8,
    /// `bit[2]` — `DPD_TRAINING_ACTIVE`.
    pub training_active: bool,
    /// `bit[1]` — `DPD_TRAINING_INCOMPLETE`.
    pub training_incomplete: bool,
}

impl DpdTrainStatus {
    /// Decode a raw `PHYRF_PAPRD_TRAIN_STATUS` (`+0x1a1a78`) word.
    pub const fn decode(raw: u32) -> Self {
        let pwr_raw = ((raw >> 10) & 0xff) as i16;
        Self {
            raw,
            agc2_size: ((raw >> 18) & 1) != 0,
            agc2_pwr_db: pwr_raw - 256,
            rx_gain_idx: ((raw >> 3) & 0x7f) as u8,
            training_active: ((raw >> 2) & 1) != 0,
            training_incomplete: ((raw >> 1) & 1) != 0,
        }
    }
}

/// Digital Pre-Distortion (`DPD` / `PAPRD`) hardware controller (`+0x1b0000`, `+0x1a04e0`, `+0x1a1a78`, `+0x1b0190`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DpdController;

impl DpdController {
    /// `WFAX_PHYRF_PAPRD_CTRL_L_B0` (`+0x1b0000`) DPD enable bit (`bit[0]`).
    pub const DPD_ENABLE_BIT: u32 = 1 << 0;
    /// Clear mask matching `PAPRD: HWDISABLE CHAIN` (`0x4b3983e4`: `& 0x3fff_fffe`).
    pub const DPD_DISABLE_MASK: u32 = 0x3fff_fffe;
    /// DPD LUT `table_type` stride (`0x600` B = 1,536 B).
    pub const LUT_TYPE_STRIDE: u32 = 0x0600;
    /// DPD LUT `table_offset` stride (`0x100` B = 32 x 8-byte entries).
    pub const LUT_OFFSET_STRIDE: u32 = 0x0100;
    /// Maximum `table_type` (`0..=2`), `table_offset` (`0..=3`), and `entry_idx` (`0..=31`).
    pub const MAX_TABLE_TYPE: u8 = 2;
    pub const MAX_TABLE_OFFSET: u8 = 3;
    pub const MAX_ENTRY_IDX: u8 = 31;
    /// 2x 14-bit complex entry mask (`0x3fff_3fff`, verified at `0x4b3e9ea0`).
    pub const LUT_WORD_MASK: u32 = 0x3fff_3fff;

    /// Compute the physical address pair `(addr_l, addr_u)` of a DPD LUT entry in
    /// `WFAX_PHYRF_PAPRD_MEM_TAB_{L,U}_B0_n`:
    /// `addr_l = phyBase + 0x1b0190 + chain*0x4000 + table_type*0x600 + table_offset*0x100 + entry_idx*8`.
    pub const fn lut_entry_addrs(
        phy: PhyId,
        chain: u8,
        table_type: u8,
        table_offset: u8,
        entry_idx: u8,
    ) -> RfCalResult<(u32, u32)> {
        if chain >= CHAINS_PER_PHY {
            return Err(RfCalError::InvalidChainIndex(chain));
        }
        if table_type > Self::MAX_TABLE_TYPE
            || table_offset > Self::MAX_TABLE_OFFSET
            || entry_idx > Self::MAX_ENTRY_IDX
        {
            return Err(RfCalError::InvalidDpdLutIndex {
                table_type,
                table_offset,
                entry_idx,
            });
        }
        let base = match phy.phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_MEM_TAB_BASE, chain) {
            Ok(a) => a,
            Err(e) => return Err(e),
        };
        let addr_l = base
            + (table_type as u32) * Self::LUT_TYPE_STRIDE
            + (table_offset as u32) * Self::LUT_OFFSET_STRIDE
            + (entry_idx as u32) * 8;
        Ok((addr_l, addr_l + 4))
    }

    /// Enable or bypass DPD on `chain` (`WFAX_PHYRF_PAPRD_CTRL_L_B0 bit[0]`).
    pub fn set_chain_enable<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        chain: u8,
        enable: bool,
    ) -> RfCalResult<()> {
        let reg = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, chain)?;
        let cur = bus.read32(reg);
        let updated = if enable {
            cur | Self::DPD_ENABLE_BIT
        } else {
            cur & Self::DPD_DISABLE_MASK
        };
        bus.write32(reg, updated);
        bus.barrier();
        Ok(())
    }

    /// Bypass/disable DPD on all 4 chains of `phy` (recommended for clean-room bring-up).
    pub fn bypass_all_chains<B: RfMmio>(bus: &mut B, phy: PhyId) -> RfCalResult<()> {
        let mut ch = 0u8;
        while ch < CHAINS_PER_PHY {
            Self::set_chain_enable(bus, phy, ch, false)?;
            ch += 1;
        }
        Ok(())
    }

    /// Enable or disable the DPD hardware trainer (`WFAX_TXTD_PAPRD_TRAINER_CTRL_L +0x1a04e0 bit[0]`).
    pub fn set_trainer_enable<B: RfMmio>(bus: &mut B, phy: PhyId, enable: bool) {
        let reg = phy.reg(phy_regs::PHYRF_PAPRD_TRAINER_CTRL_L);
        let cur = bus.read32(reg);
        let updated = if enable { cur | 1 } else { cur & !1 };
        bus.write32(reg, updated);
        bus.barrier();
    }

    /// Program the DPD rate enable mask (`WFAX_PHYRF_PAPRD_RATE_MASK_L +0x1a00e8`, `bits[30:0]`).
    pub fn set_rate_mask<B: RfMmio>(bus: &mut B, phy: PhyId, rate_mask: u32) {
        bus.write32(
            phy.reg(phy_regs::PHYRF_PAPRD_RATE_MASK_L),
            rate_mask & 0x7fff_ffff,
        );
        bus.barrier();
    }

    /// Read and decode `PHYRF_PAPRD_TRAIN_STATUS` (`+0x1a1a78`).
    pub fn read_train_status<B: RfMmio>(bus: &B, phy: PhyId) -> DpdTrainStatus {
        let raw = bus.read32(phy.reg(phy_regs::PHYRF_PAPRD_TRAIN_STATUS));
        DpdTrainStatus::decode(raw)
    }
}

/// Baseband AGC / ANI / EDCCA / Noise Floor controller (`RXTD +0x1280d0..+0x1282e0`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AgcAniController;

impl AgcAniController {
    /// Pack 4 signed 8-bit RSSI detection thresholds into `RXTD_RSSI_THR_L` (`+0x1280d0`).
    pub const fn pack_rssi_thresholds(thr: [i8; 4]) -> u32 {
        (thr[0] as u8 as u32)
            | ((thr[1] as u8 as u32) << 8)
            | ((thr[2] as u8 as u32) << 16)
            | ((thr[3] as u8 as u32) << 24)
    }

    /// Unpack 4 signed 8-bit RSSI detection thresholds from `RXTD_RSSI_THR_L` (`+0x1280d0`).
    pub const fn unpack_rssi_thresholds(word: u32) -> [i8; 4] {
        [
            (word & 0xff) as u8 as i8,
            ((word >> 8) & 0xff) as u8 as i8,
            ((word >> 16) & 0xff) as u8 as i8,
            ((word >> 24) & 0xff) as u8 as i8,
        ]
    }

    /// Write the 4 packed OFDM/CCK RSSI detection thresholds to `RXTD_RSSI_THR_L` (`+0x1280d0`).
    pub fn write_rssi_thresholds<B: RfMmio>(bus: &mut B, phy: PhyId, thr: [i8; 4]) {
        bus.write32(
            phy.reg(phy_regs::RXTD_RSSI_THR_L),
            Self::pack_rssi_thresholds(thr),
        );
        bus.barrier();
    }

    /// Write primary and secondary EDCCA / energy-detect CCA thresholds (`+0x1280e8..+0x128130`).
    pub fn write_edcca_thresholds<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        edcca_thr_0: u32,
        max_ed_cca: u32,
    ) {
        bus.write32(phy.reg(phy_regs::RXTD_EDCCA_THR_0), edcca_thr_0);
        bus.write32(phy.reg(phy_regs::RXTD_ANI_MAX_ED_CCA_0), max_ed_cca);
        bus.write32(phy.reg(phy_regs::RXTD_ANI_MAX_ED_CCA_1), max_ed_cca);
        bus.write32(phy.reg(phy_regs::RXTD_ANI_MAX_ED_CCA_2), max_ed_cca);
        bus.barrier();
    }

    /// Latch hardware-measured Noise Floor from `RXTD_NFCAL_MEASURED` (`+0x1282e0`) into
    /// `RXTD_NFCAL_LOAD` (`+0x1282d8`), preserving 28-bit NF field (`0x4b3ac888..94`).
    pub fn latch_nf_cal<B: RfMmio>(bus: &mut B, phy: PhyId) -> u32 {
        let measured = bus.read32(phy.reg(phy_regs::RXTD_NFCAL_MEASURED)) & 0x0fff_ffff;
        bus.write32(phy.reg(phy_regs::RXTD_NFCAL_LOAD), measured);
        bus.barrier();
        measured
    }

    /// Sign-extend a 10-bit hardware Noise Floor field (`bits[9:0]` of `RXTD_CHn_NFCAL_MEASURED`
    /// `+0x12c078 + ch*0x1000`) into a signed `i16`.
    pub const fn sign_extend_nf10(raw: u32) -> i16 {
        let v = (raw & 0x03ff) as i16;
        if (v & 0x0200) != 0 {
            v | !0x03ff_i16
        } else {
            v
        }
    }

    /// Execute stock hardware Noise Floor measurement (`phy_dev_NFCal.c` `0x4b392058..0x4b392670`
    /// & `0x4b389440..0x4b3895b4`):
    /// 1. Assert `SW_PHY_ON` by pulsing `PHY + 0x080000 bit[10]` (`0 -> 1 us -> 1 -> 1 us`) and
    ///    polling `PHY + 0x1a0090 bit[10] == 1` (up to 200 retries).
    /// 2. Release RXTD NFCal clock gates: `+0x128040 bit[0] = 1` and `+0x128048 bit[0] = 1`.
    /// 3. Save `+0x1282d8` (`RXTD_ACTIVE_CHAIN_MASK`), copy `+0x1282e0 -> +0x1282d8`, delay 10 us.
    /// 4. Set `+0x128188 bit[8] = 1`, trigger `+0x128480 = 1`, bounded-poll `bit[0] == 0`, clear `bit[8]`.
    /// 5. Read 10-bit signed measured NF from `+0x12c078..+0x12f078`, load into true NFCal load
    ///    registers `+0x12c050..+0x12f050 bits[25:16]`, and restore `+0x1282d8 = saved_d8`.
    /// 6. Release `SW_PHY_ON` (`bit[10] = 1 -> 0`, poll `+0x1a0090 bit[10] == 0`), set
    ///    `+0x080068 bit[0] = 1` (WMAC handoff), and clear `+0x128040/+0x128048 bit[0]`.
    ///
    /// Returns `(hw_done, per_chain_nf_signed, ch0_nf10_raw)`.
    pub fn trigger_and_latch_nf_cal<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        max_polls: u32,
    ) -> (bool, [i16; 4], u32) {
        let pcss_cfg_reg = phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L);
        let pcss_sync_reg = phy.reg(phy_regs::PCSS_PHY_STATE_SYNC);
        let phyrf_stat_reg = phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT);
        let rxtd_ctrl0_reg = phy.reg(phy_regs::RXTD_NFCAL_CTRL_0);
        let rxtd_ctrl1_reg = phy.reg(phy_regs::RXTD_NFCAL_CTRL_1);
        let chain_d8_reg = phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK);
        let chain_e0_reg = phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A);
        let ctl_reg = phy.reg(phy_regs::RXTD_NFCAL_CTL);
        let start_reg = phy.reg(phy_regs::RXTD_NFCAL_START);

        // 1. Assert `SW_PHY_ON` (`PHY + 0x080000 bit[10]`: `0 -> 1`) ONLY if `+0x1a0090 bit[10] == 0`
        //    so a live PHY's `CF_ACTIVE` clock gate is never momentarily dropped while M3 is awake.
        if ((bus.read32(phyrf_stat_reg) >> 10) & 1) == 0 {
            let mut on_retry = 0u32;
            while on_retry < 200 {
                let cfg0 = bus.read32(pcss_cfg_reg) & 0x0000_3bff;
                bus.write32(pcss_cfg_reg, cfg0);
                bus.barrier();
                bus.delay_us(1);
                bus.write32(pcss_cfg_reg, cfg0 | (1 << 10));
                bus.barrier();
                bus.delay_us(1);
                if ((bus.read32(phyrf_stat_reg) >> 10) & 1) != 0 {
                    break;
                }
                on_retry += 1;
            }
        }

        // 2. Release RXTD NFCal clock gates (`+0x128040 bit[0] = 1`, `+0x128048 bit[0] = 1`).
        let c0 = bus.read32(rxtd_ctrl0_reg);
        bus.write32(rxtd_ctrl0_reg, (c0 & 0x0101_0100) | 0x0000_0001);
        let c1 = bus.read32(rxtd_ctrl1_reg);
        bus.write32(rxtd_ctrl1_reg, (c1 & 0x0000_0006) | 0x0000_0001);

        // 3. Save `+0x1282d8` active chain mask, copy `+0x1282e0 -> +0x1282d8`, settle 10 us.
        let saved_d8 = bus.read32(chain_d8_reg) & 0x0fff_ffff;
        let mask_e0 = bus.read32(chain_e0_reg) & 0x0fff_ffff;
        bus.write32(chain_d8_reg, mask_e0);
        bus.barrier();
        bus.delay_us(10);

        // 4. Trigger hardware NFCal (`+0x128188 bit[8] = 1`, `+0x128480 = 1`) and poll `bit[0] == 0`.
        let cur_ctl = bus.read32(ctl_reg);
        bus.write32(ctl_reg, (cur_ctl & 0xffff_000f) | (1 << 8));
        bus.write32(start_reg, 1);
        bus.barrier();

        let mut done = false;
        let mut polls = 0u32;
        while polls < max_polls {
            if (bus.read32(start_reg) & 1) == 0 {
                done = true;
                break;
            }
            bus.delay_us(10);
            polls += 1;
        }

        let post_ctl = bus.read32(ctl_reg);
        bus.write32(ctl_reg, post_ctl & 0xffff_000f);

        // 5. Read per-chain 10-bit signed NF (`+0x12c078..+0x12f078`) and load BOTH primary
        //    (`bits[9:0]`, `0x4b39265c`) AND ext/min CCA (`bits[25:16]`, `0x4b39260c`) into
        //    `+0x12c050..+0x12f050`, NEVER overwriting `+0x1282d8/+0x1282e0`!
        let mut ch_nf = [0i16; 4];
        let mut ch0_nf10 = 0u32;
        let mut ch = 0usize;
        while ch < 4 {
            let stride = (ch as u32) * phy_regs::RXTD_CH_NFCAL_STRIDE;
            let meas_raw = bus.read32(phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + stride));
            let nf10 = meas_raw & 0x03ff;
            if ch == 0 {
                ch0_nf10 = nf10;
            }
            ch_nf[ch] = Self::sign_extend_nf10(nf10);
            let load_reg = phy.reg(phy_regs::RXTD_CH0_NFCAL_LOAD + stride);
            let cur_load = bus.read32(load_reg);
            let updated = (cur_load & !((0x03ffu32 << 16) | 0x03ffu32)) | (nf10 << 16) | nf10;
            bus.write32(load_reg, updated);
            ch += 1;
        }

        // Restore `+0x1282d8` active chain mask (`0x4b392650`).
        bus.write32(chain_d8_reg, saved_d8);
        bus.barrier();
        bus.delay_us(10);

        // 6. Release `SW_PHY_ON` (`bit[10]`: `1 -> 0`), poll `+0x1a0090 bit[10] == 0`,
        //    set `+0x080068 bit[0] = 1` (WMAC handoff), and clear `+0x128040/+0x128048 bit[0]`.
        let mut off_retry = 0u32;
        while off_retry < 200 {
            let cfg1 = bus.read32(pcss_cfg_reg) & 0x0000_3bff;
            bus.write32(pcss_cfg_reg, cfg1 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            bus.write32(pcss_cfg_reg, cfg1);
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(phyrf_stat_reg) >> 10) & 1) == 0 {
                break;
            }
            off_retry += 1;
        }
        let sync_cur = bus.read32(pcss_sync_reg);
        bus.write32(pcss_sync_reg, (sync_cur & 0x0000_0ffe) | 0x0000_0001);
        let c0_end = bus.read32(rxtd_ctrl0_reg);
        bus.write32(rxtd_ctrl0_reg, c0_end & 0x0101_0100);
        let c1_end = bus.read32(rxtd_ctrl1_reg);
        bus.write32(rxtd_ctrl1_reg, c1_end & 0x0000_0006);
        bus.barrier();

        (done, ch_nf, ch0_nf10)
    }

    /// Execute stock HK09 coupled `PHYA0` (`master_phy`) + `PHYA1` (`slave_phy`) hardware Noise Floor
    /// measurement (`q6_fw.elf` `phy_dev_NFCal.c` `0x4b392240..0x4b3923f8`, `0x4b3aca10`):
    /// - Asserts `SW_PHY_ON` (`+0x080000 bit[10]`), releases `+0x128040/+0x128048 bit[0]`, and triggers
    ///   `RXTD_NFCAL_START (+0x128480 = 1)` on **`master_phy` (`PHYA0`)**!
    /// - Saves/copies `+0x1282e0 -> +0x1282d8` on `master_phy` AND `+0x1282e8 -> +0x1282d8` on `slave_phy`.
    /// - Reads measured 10-bit NF from `slave_phy` (`PHYA1` chains 4..7 `+0x12c078..+0x12f078`) and
    ///   loads BOTH `bits[9:0]` & `bits[25:16]` into `slave_phy + 0x12c050..+0x12f050` (and mirrors
    ///   valid NF onto `master_phy + 0x12c050..+0x12f050` when `master_phy` measured valid or vice-versa).
    /// - Releases `SW_PHY_ON` on `master_phy` and sets `+0x080068 bit[0] = 1` on BOTH PHYs.
    pub fn trigger_and_latch_nf_cal_coupled<B: RfMmio>(
        bus: &mut B,
        master_phy: PhyId,
        slave_phy: PhyId,
        max_polls: u32,
    ) -> (bool, [i16; 4], u32) {
        let m_pcss_cfg = master_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L);
        let s_pcss_cfg = slave_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L);
        let m_pcss_sync = master_phy.reg(phy_regs::PCSS_PHY_STATE_SYNC);
        let s_pcss_sync = slave_phy.reg(phy_regs::PCSS_PHY_STATE_SYNC);
        let m_phyrf_stat = master_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT);
        let m_ctrl0 = master_phy.reg(phy_regs::RXTD_NFCAL_CTRL_0);
        let m_ctrl1 = master_phy.reg(phy_regs::RXTD_NFCAL_CTRL_1);
        let s_ctrl0 = slave_phy.reg(phy_regs::RXTD_NFCAL_CTRL_0);
        let s_ctrl1 = slave_phy.reg(phy_regs::RXTD_NFCAL_CTRL_1);
        let m_d8 = master_phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK);
        let m_e0 = master_phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A);
        let m_e8 = master_phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_B);
        let s_d8 = slave_phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK);
        let s_e0 = slave_phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A);
        let s_e8 = slave_phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_B);
        let m_ctl = master_phy.reg(phy_regs::RXTD_NFCAL_CTL);
        let m_start = master_phy.reg(phy_regs::RXTD_NFCAL_START);

        // 1. Toggle `SW_PHY_ON` (`0 -> 1`) on BOTH `slave_phy` (`PHYA1`, hosting the QCN5054 RFIC!)
        //    and `master_phy` (`PHYA0`), polling `+0x1a0090 bit[10] == 1` on BOTH so `PHYA1` LNA/ADC
        //    chains are powered ON and streaming thermal noise samples into `PHYA0`/`PHYA1` RXTD.
        let s_phyrf_stat = slave_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT);
        let mut s_on_retry = 0u32;
        while s_on_retry < 200 {
            let scfg0 = bus.read32(s_pcss_cfg) & 0x0000_3bff;
            bus.write32(s_pcss_cfg, scfg0);
            bus.barrier();
            bus.delay_us(1);
            bus.write32(s_pcss_cfg, scfg0 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(s_phyrf_stat) >> 10) & 1) != 0 {
                break;
            }
            s_on_retry += 1;
        }
        let mut on_retry = 0u32;
        while on_retry < 200 {
            let cfg0 = bus.read32(m_pcss_cfg) & 0x0000_3bff;
            bus.write32(m_pcss_cfg, cfg0);
            bus.barrier();
            bus.delay_us(1);
            bus.write32(m_pcss_cfg, cfg0 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(m_phyrf_stat) >> 10) & 1) != 0 {
                break;
            }
            on_retry += 1;
        }

        // 2. Release RXTD NFCal clock gates on BOTH `master_phy` (`PHYA0`) and `slave_phy` (`PHYA1`).
        let c0 = bus.read32(m_ctrl0);
        bus.write32(m_ctrl0, (c0 & 0x0101_0100) | 0x0000_0001);
        let c1 = bus.read32(m_ctrl1);
        bus.write32(m_ctrl1, (c1 & 0x0000_0006) | 0x0000_0001);
        let sc0 = bus.read32(s_ctrl0);
        bus.write32(s_ctrl0, (sc0 & 0x0101_0100) | 0x0000_0001);
        let sc1 = bus.read32(s_ctrl1);
        bus.write32(s_ctrl1, (sc1 & 0x0000_0006) | 0x0000_0001);

        // 3. Exact stock 2-pass coupled 160 MHz NFCal (`q6_fw.elf phy_dev_NFCal 0x4b392160..0x4b3922f0`):
        //    - Save `+0x1282d8` on BOTH `PHYA0` and `PHYA1`.
        //    - Pass 1 (pri80): copy `+0x1282e0 -> +0x1282d8` on BOTH PHYs, settle 10 us, trigger
        //      `PHYA0 + 0x128480 = 1`, poll completion, snapshot Pass 1 per-chain readings.
        //    - Pass 2 (sec80): copy `+0x1282e8 -> +0x1282d8` on BOTH PHYs, settle 10 us, trigger
        //      `PHYA0 + 0x128480 = 1` when `PHYA0[+0x1282e8][15:8] != 0`, poll completion.
        let m_saved_d8 = bus.read32(m_d8) & 0x0fff_ffff;
        let s_saved_d8 = bus.read32(s_d8) & 0x0fff_ffff;
        let m_mask_e0 = bus.read32(m_e0) & 0x0fff_ffff;
        let s_mask_e0 = bus.read32(s_e0) & 0x0fff_ffff;
        let m_mask_e8 = bus.read32(m_e8) & 0x0fff_ffff;
        let s_mask_e8 = bus.read32(s_e8) & 0x0fff_ffff;

        // Pass 1 (`+0x1282e0` pri80 chains)
        bus.write32(m_d8, m_mask_e0);
        if s_mask_e0 != 0 {
            bus.write32(s_d8, s_mask_e0);
        }
        bus.barrier();
        bus.delay_us(10);

        let cur_ctl = bus.read32(m_ctl);
        // Stock `phy_dev_NFCal` (`0x4b3924d0..0x4b392508`): `bits[3:0]` is the hardware averaging
        // count (`N`); if `N == 0`, hardware exits immediately without updating `+0x12c078` (leaving
        // cold reset `0x039c = -100`!). Seed `bits[3:0] = 1` when `0` before pulsing `+0x128480 = 1`.
        let ctl_base = if (cur_ctl & 0x0000_000f) == 0 {
            (cur_ctl & 0xffff_0000) | 0x0000_0001
        } else {
            cur_ctl & 0xffff_000f
        };
        bus.write32(m_ctl, ctl_base | (1 << 8));
        bus.write32(m_start, 1);
        bus.barrier();

        let mut done = false;
        let mut polls = 0u32;
        while polls < max_polls {
            if (bus.read32(m_start) & 1) == 0 {
                done = true;
                break;
            }
            bus.delay_us(10);
            polls += 1;
        }
        let post_ctl = bus.read32(m_ctl);
        bus.write32(m_ctl, post_ctl & 0xffff_000f);

        let mut p1_s = [0u32; 4];
        let mut p1_m = [0u32; 4];
        let mut idx = 0usize;
        while idx < 4 {
            let stride = (idx as u32) * phy_regs::RXTD_CH_NFCAL_STRIDE;
            p1_s[idx] = bus.read32(slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + stride));
            p1_m[idx] = bus.read32(master_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + stride));
            idx += 1;
        }

        // Pass 2 (`+0x1282e8` sec80 chains, `0x4b39223c..0x4b3922b0`): only run if Pass 1 completed
        // so `WMI_VDEV_START` can never exceed Linux `ath11k`'s 1-second `-110` timeout!
        let is_160_coupled = ((m_mask_e8 >> 8) & 0xff) != 0;
        if done && is_160_coupled {
            bus.write32(m_d8, m_mask_e8);
            if s_mask_e8 != 0 {
                bus.write32(s_d8, s_mask_e8);
            }
            bus.barrier();
            bus.delay_us(10);

            let cur_ctl2 = bus.read32(m_ctl);
            let ctl2_base = if (cur_ctl2 & 0x0000_000f) == 0 {
                (cur_ctl2 & 0xffff_0000) | 0x0000_0001
            } else {
                cur_ctl2 & 0xffff_000f
            };
            bus.write32(m_ctl, ctl2_base | (1 << 8));
            bus.write32(m_start, 1);
            bus.barrier();

            let mut polls2 = 0u32;
            while polls2 < max_polls {
                if (bus.read32(m_start) & 1) == 0 {
                    done = true;
                    break;
                }
                bus.delay_us(10);
                polls2 += 1;
            }
            let post_ctl2 = bus.read32(m_ctl);
            bus.write32(m_ctl, post_ctl2 & 0xffff_000f);
        }

        // Valid live thermal NF sanity range (`RXTD_CHn_NFCAL_MEASURED` / `LOAD` use 0.5 dBm
        // Q9.1 signed 10-bit units: `-120.0..=-60.0 dBm` = `-240..=-120` half-dBm; cold reset
        // `0x039c` = `-100` half-dBm = `-50.0 dBm`; nominal fallback `-95.0 dBm` = `-190` = `0x0342`).
        const NOMINAL_5G_NF10: u32 = 0x0342;
        let is_valid_thermal_nf = |v: u32| -> bool {
            if v == 0 || v == 0x0200 {
                return false;
            }
            let half_dbm = Self::sign_extend_nf10(v);
            (-240..=-120).contains(&half_dbm)
        };
        let is_live_nf = |v: u32| -> bool { v != 0x039c && is_valid_thermal_nf(v) };

        // Fallback safety net (160 MHz coupled mode): if master-triggered coupled NFCal finished
        // without updating live thermal NF, also pulse `slave_phy` (`PHYA1 + 0x128480 = 1`).
        let s0_chk = bus.read32(slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED));
        let m0_chk = bus.read32(master_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED));
        let has_live_chk =
            |w: u32| -> bool { is_live_nf(w & 0x03ff) || is_live_nf((w >> 16) & 0x03ff) };
        if done
            && is_160_coupled
            && !has_live_chk(s0_chk)
            && !has_live_chk(m0_chk)
            && !has_live_chk(p1_s[0])
            && !has_live_chk(p1_m[0])
        {
            // Temporarily select local 4-chain mask (`0x0000_000f`, matching proven single-PHY
            // `PHYB` NFCal!) on `slave_phy` (`PHYA1`) before pulsing `PHYA1 + 0x128480 = 1`
            // (restored to `s_saved_d8` below after latching `+0x12c050..+0x12f050`).
            bus.write32(s_d8, 0x0000_000f);
            bus.barrier();
            bus.delay_us(10);
            let s_ctl = slave_phy.reg(phy_regs::RXTD_NFCAL_CTL);
            let s_start = slave_phy.reg(phy_regs::RXTD_NFCAL_START);
            let cur_s_ctl = bus.read32(s_ctl);
            let s_ctl_base = if (cur_s_ctl & 0x0000_000f) == 0 {
                (cur_s_ctl & 0xffff_0000) | 0x0000_0001
            } else {
                cur_s_ctl & 0xffff_000f
            };
            bus.write32(s_ctl, s_ctl_base | (1 << 8));
            bus.write32(s_start, 1);
            bus.barrier();
            let fb_polls = (max_polls / 2).max(50);
            let mut s_polls = 0u32;
            while s_polls < fb_polls {
                if (bus.read32(s_start) & 1) == 0 {
                    done = true;
                    break;
                }
                bus.delay_us(10);
                s_polls += 1;
            }
            let post_s_ctl = bus.read32(s_ctl);
            bus.write32(s_ctl, post_s_ctl & 0xffff_000f);
        }

        // 5. Read per-chain measured NF:
        //    - On 20/40/80 MHz (`!is_160_coupled`), stock `phy_dev_NFCal` (`0x4b392120..0x4b39215c`)
        //      routes all 4 `PHYA1` chains via Xbar into master `PHYA0`, so prioritize `PHYA0`
        //      (`m_meas` / `p1_m`) FIRST and never let bogus `PHYA1` readings poison `PHYA0`.
        //    - On 160 MHz (`is_160_coupled`), inspect `PHYA1` (`s_meas`) first, then `PHYA0`.
        //    - Clamp/validate to thermal range `-120.0..=-60.0 dBm` (`-240..=-120` half-dBm) with
        //      nominal `-95.0 dBm` (`-190` = `0x0342`) fallback so invalid readings can never
        //      permanently trip ED-CCA!
        let mut ch_nf = [0i16; 4];
        let mut ch0_nf10 = 0u32;
        let mut ch = 0usize;
        while ch < 4 {
            let stride = (ch as u32) * phy_regs::RXTD_CH_NFCAL_STRIDE;
            let s_meas = bus.read32(slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + stride));
            let m_meas = bus.read32(master_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + stride));
            let candidates = if is_160_coupled {
                [
                    s_meas & 0x03ff,
                    (s_meas >> 16) & 0x03ff,
                    p1_s[ch] & 0x03ff,
                    (p1_s[ch] >> 16) & 0x03ff,
                    m_meas & 0x03ff,
                    (m_meas >> 16) & 0x03ff,
                    p1_m[ch] & 0x03ff,
                    (p1_m[ch] >> 16) & 0x03ff,
                ]
            } else {
                [
                    m_meas & 0x03ff,
                    (m_meas >> 16) & 0x03ff,
                    p1_m[ch] & 0x03ff,
                    (p1_m[ch] >> 16) & 0x03ff,
                    s_meas & 0x03ff,
                    (s_meas >> 16) & 0x03ff,
                    p1_s[ch] & 0x03ff,
                    (p1_s[ch] >> 16) & 0x03ff,
                ]
            };
            let mut nf10 = NOMINAL_5G_NF10;
            let mut found = false;
            let mut ci = 0usize;
            while ci < candidates.len() {
                if is_live_nf(candidates[ci]) {
                    nf10 = candidates[ci];
                    found = true;
                    break;
                }
                ci += 1;
            }
            if !found {
                ci = 0;
                while ci < candidates.len() {
                    if is_valid_thermal_nf(candidates[ci]) {
                        nf10 = candidates[ci];
                        break;
                    }
                    ci += 1;
                }
            }
            if ch == 0 {
                ch0_nf10 = nf10;
            }
            ch_nf[ch] = Self::sign_extend_nf10(nf10);

            let s_load = slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_LOAD + stride);
            let cur_s = bus.read32(s_load);
            bus.write32(
                s_load,
                (cur_s & !((0x03ffu32 << 16) | 0x03ffu32)) | (nf10 << 16) | nf10,
            );
            let m_load = master_phy.reg(phy_regs::RXTD_CH0_NFCAL_LOAD + stride);
            let cur_m = bus.read32(m_load);
            bus.write32(
                m_load,
                (cur_m & !((0x03ffu32 << 16) | 0x03ffu32)) | (nf10 << 16) | nf10,
            );
            ch += 1;
        }

        // Restore `+0x1282d8` on BOTH PHYs.
        bus.write32(m_d8, m_saved_d8);
        bus.write32(s_d8, s_saved_d8);
        bus.barrier();
        bus.delay_us(10);

        // 6. Release `SW_PHY_ON` on BOTH `slave_phy` (`PHYA1`) and `master_phy` (`PHYA0`),
        //    set `+0x080068 bit[0] = 1` on BOTH PHYs, and clear `+0x128040/+0x128048 bit[0]`.
        let mut s_off_retry = 0u32;
        while s_off_retry < 200 {
            let scfg1 = bus.read32(s_pcss_cfg) & 0x0000_3bff;
            bus.write32(s_pcss_cfg, scfg1 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            bus.write32(s_pcss_cfg, scfg1);
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(s_phyrf_stat) >> 10) & 1) == 0 {
                break;
            }
            s_off_retry += 1;
        }
        let mut off_retry = 0u32;
        while off_retry < 200 {
            let cfg1 = bus.read32(m_pcss_cfg) & 0x0000_3bff;
            bus.write32(m_pcss_cfg, cfg1 | (1 << 10));
            bus.barrier();
            bus.delay_us(1);
            bus.write32(m_pcss_cfg, cfg1);
            bus.barrier();
            bus.delay_us(1);
            if ((bus.read32(m_phyrf_stat) >> 10) & 1) == 0 {
                break;
            }
            off_retry += 1;
        }
        let m_sync = bus.read32(m_pcss_sync);
        bus.write32(m_pcss_sync, (m_sync & 0x0000_0ffe) | 0x0000_0001);
        let s_sync = bus.read32(s_pcss_sync);
        bus.write32(s_pcss_sync, (s_sync & 0x0000_0ffe) | 0x0000_0001);
        let c0_end = bus.read32(m_ctrl0);
        bus.write32(m_ctrl0, c0_end & 0x0101_0100);
        let c1_end = bus.read32(m_ctrl1);
        bus.write32(m_ctrl1, c1_end & 0x0000_0006);
        let sc0_end = bus.read32(s_ctrl0);
        bus.write32(s_ctrl0, sc0_end & 0x0101_0100);
        let sc1_end = bus.read32(s_ctrl1);
        bus.write32(s_ctrl1, sc1_end & 0x0000_0006);
        bus.barrier();

        (done, ch_nf, ch0_nf10)
    }
}

/// TPC / AGC parameters extracted from an IPQ8074 BDF (Sections 2, 7, 12, 13, and 20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdfTpcAgcParams {
    /// Active TX chain mask from BDF Section 2 (`radio_index == phy as u8`).
    pub bdf_tx_chain_mask: u8,
    /// Active RX chain mask from BDF Section 2.
    pub bdf_rx_chain_mask: u8,
    /// Base per-rate target power in quarter-dBm (`0.25 dBm` units) from BDF Section 12.
    pub target_power_qdbm: u8,
    /// Regulatory CTL cap in quarter-dBm (`0.25 dBm` units) from BDF Section 13.
    pub ctl_max_power_qdbm: u8,
    /// Effective TX power limit in quarter-dBm (`min(target_power, ctl_max)`).
    pub effective_power_qdbm: u8,
    /// Initial OLPC gain index derived for `+0x1b2530 + ch * 0x4000`.
    pub olpc_init_gain_idx: u8,
    /// Leading RX gain / LNA calibration byte from BDF Section 20.
    pub rx_gain_lna_cal_0: u8,
    /// Four signed RSSI thresholds for `RXTD_RSSI_THR_L` (`+0x1280d0`).
    pub rssi_thresholds: [i8; 4],
}

impl BdfTpcAgcParams {
    /// Conservative bring-up defaults (14.0 dBm = `56` quarter-dBm, OLPC gain `0x18`, RSSI `-82`).
    pub const fn conservative_defaults(chain_mask: u8) -> Self {
        Self {
            bdf_tx_chain_mask: chain_mask & 0x0f,
            bdf_rx_chain_mask: chain_mask & 0x0f,
            target_power_qdbm: 56,
            ctl_max_power_qdbm: 80,
            effective_power_qdbm: 56,
            olpc_init_gain_idx: 0x18,
            rx_gain_lna_cal_0: 0,
            rssi_thresholds: [-82, -82, -82, -82],
        }
    }

    /// Extract TPC & AGC baseline parameters for `phy` from a validated IPQ8074 [`BdfImage`].
    pub fn from_bdf(bdf: &BdfImage<'_>, phy: PhyId) -> RfCalResult<Self> {
        let radios = bdf.radio_chain_masks()?;
        let radio_idx = phy as usize;
        let (tx_cm, rx_cm) = if radio_idx < radios.len() {
            let r = radios[radio_idx];
            (
                (r.active_tx_chain_mask() & 0x0f) as u8,
                (r.active_rx_chain_mask() & 0x0f) as u8,
            )
        } else {
            (0x0f, 0x0f)
        };

        // BDF Section 12: per-rate target power in 0.25 dBm units (e.g. 0x6c = 27.0 dBm, 0x50 = 20.0 dBm).
        let tgt_tbl = bdf.target_power_table()?;
        let target_power_qdbm = if tgt_tbl.is_empty() {
            56u8
        } else {
            let mut found = 56u8;
            let mut i = 0usize;
            while i < tgt_tbl.len() {
                let v = tgt_tbl[i];
                if v != 0 && v != 0xff {
                    found = v;
                    break;
                }
                i += 1;
            }
            found
        };

        // BDF Section 13: CTL regulatory header occupies +0x00..+0xb7 (mode indices & band-edge
        // piers `0x70, 0xac`), followed by CTL power limit bytes in 0.5 dBm steps at +0xb8
        // (`0x3f` = 31.5 dBm = 126 quarter-dBm).
        const CTL_POWER_TABLE_OFFSET: usize = 0xb8;
        let ctl_tbl = bdf.ctl_table()?;
        let ctl_max_power_qdbm = if ctl_tbl.is_empty() {
            120u8
        } else {
            let start = if ctl_tbl.len() > CTL_POWER_TABLE_OFFSET {
                CTL_POWER_TABLE_OFFSET
            } else {
                0
            };
            let mut found = 0x3fu8;
            let mut i = start;
            while i < ctl_tbl.len() {
                let v = ctl_tbl[i];
                if (0x10..=0x3f).contains(&v) {
                    found = v;
                    break;
                }
                i += 1;
            }
            // CTL entries are stored in 0.5 dBm steps (0x3f = 31.5 dBm); scale to 0.25 dBm.
            found.saturating_mul(2)
        };

        let effective_power_qdbm = if target_power_qdbm <= ctl_max_power_qdbm {
            target_power_qdbm
        } else {
            ctl_max_power_qdbm
        };

        // Map effective power (0.25 dBm) conservatively into a bounded OLPC LUT gain index (0..=63).
        let olpc_init_gain_idx = (effective_power_qdbm / 2).min(63);

        // BDF Section 20: RX Gain / LNA / FEM calibration table.
        let rxgain_tbl = bdf.rx_gain_lna_table()?;
        let rx_gain_lna_cal_0 = if rxgain_tbl.is_empty() {
            0u8
        } else {
            let mut found = 0u8;
            let mut i = 0usize;
            while i < rxgain_tbl.len() {
                let v = rxgain_tbl[i];
                if v != 0 {
                    found = v;
                    break;
                }
                i += 1;
            }
            found
        };

        // BDF Section 7: Noise Floor & CCA threshold baseline if present.
        let rssi_base: i8 = match bdf.section_by_kind(BdfSectionId::NfCcaThresh) {
            Ok(sec) => {
                if !sec.data.is_empty() {
                    let raw_nf = sec.data[0] as i8;
                    if (-110..=-60).contains(&raw_nf) {
                        raw_nf
                    } else {
                        -82
                    }
                } else {
                    -82
                }
            }
            Err(_) => -82,
        };

        Ok(Self {
            bdf_tx_chain_mask: tx_cm,
            bdf_rx_chain_mask: rx_cm,
            target_power_qdbm,
            ctl_max_power_qdbm,
            effective_power_qdbm,
            olpc_init_gain_idx,
            rx_gain_lna_cal_0,
            rssi_thresholds: [rssi_base, rssi_base, rssi_base, rssi_base],
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TxGainSample {
    measured: i16,
    gain: u8,
}

/// Open-loop gain measurements for PHYB chains `0..4`, indexed by the board's
/// calibration frequencies. The 2 GHz half of section 8 has 14 piers.
/// Each pier holds 4 chains of 16 records, followed by 4 thermal samples.
#[derive(Debug, Clone, Copy)]
pub struct TxGlut2g {
    frequencies: [u16; 14],
    entries: [[[TxGainSample; 8]; CHAINS_PER_PHY as usize]; 14],
    count: usize,
}

impl TxGlut2g {
    /// Only complete, ordered curves across all 4 chains may be selected for transmission.
    pub fn from_bdf(bdf: &BdfImage<'_>) -> Option<Self> {
        if bdf.raw().len() != crate::bdf::IPQ8074_BDF_SIZE {
            return None;
        }
        let section = bdf.section_by_kind(BdfSectionId::CalPierData).ok()?;
        let data = section.data;
        let mut result = Self {
            frequencies: [0; 14],
            entries: [[[TxGainSample::default(); 8]; CHAINS_PER_PHY as usize]; 14],
            count: 0,
        };
        for (pier, &bin) in data.get(..14)?.iter().enumerate() {
            if bin == 0 || bin == 0xff {
                break;
            }
            let frequency = 2300 + u16::from(bin);
            if !(2400..=2500).contains(&frequency)
                || (pier > 0 && frequency <= result.frequencies[pier - 1])
            {
                return None;
            }
            let pier_base = 16 + pier * (4 * 16 * 4 + 4);
            for (ch, chain_entries) in result.entries[pier].iter_mut().enumerate() {
                let start = pier_base + ch * 64;
                let samples = data.get(start..start + 32)?;
                let mut previous_power = 256;
                for (entry, sample) in chain_entries
                    .iter_mut()
                    .zip(samples.as_chunks::<4>().0.iter())
                {
                    let gain = sample[0];
                    let power = i16::from_le_bytes([sample[1], sample[2]]);
                    if gain > 63 || power < -256 || power >= previous_power {
                        return None;
                    }
                    *entry = TxGainSample {
                        measured: power,
                        gain,
                    };
                    previous_power = power;
                }
            }
            result.frequencies[pier] = frequency;
            result.count += 1;
        }
        (result.count != 0).then_some(result)
    }

    /// Program the active open-loop GLUT bank for `chain 0` while the PA is muted.
    fn program<B: RfMmio>(
        &self,
        bus: &mut B,
        frequency_mhz: u16,
        target_qdbm: u8,
    ) -> RfCalResult<u8> {
        self.program_chains(bus, frequency_mhz, target_qdbm, SINGLE_CHAIN_0_MASK)
    }

    /// Program the active open-loop GLUT bank for every chain set in `chain_mask` (`0x01..=0x0f`)
    /// while the PA is muted.
    ///
    /// Verified verbatim from stock `q6_fw.elf` (`0x4b3a0730..0x4b3a08d4`):
    /// - Per-chain `PHYRF` GLUT RAM base is `0x001a_0558 + ch * 0x80 + index * 8`
    ///   (`ch0 = 0x1a0558`, `ch1 = 0x1a05d8`, `ch2 = 0x1a0658`, `ch3 = 0x1a06d8`).
    /// - Upper words (`+4`) hold closed-loop error (zeroed for open-loop curves).
    /// - `0x001a_01f0` byte `ch` is cleared for every enabled chain.
    pub fn program_chains<B: RfMmio>(
        &self,
        bus: &mut B,
        frequency_mhz: u16,
        target_qdbm: u8,
        chain_mask: u8,
    ) -> RfCalResult<u8> {
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }
        if !(2400..=2500).contains(&frequency_mhz) {
            return Err(RfCalError::UnsupportedFrequencyMhz(frequency_mhz));
        }
        let pier = (0..self.count)
            .min_by_key(|&i| self.frequencies[i].abs_diff(frequency_mhz))
            .ok_or(RfCalError::UnsupportedFrequencyMhz(frequency_mhz))?;
        let phy = PhyId::PhyB_2g;
        let mut clear_settings_mask = 0u32;
        let mut ref_chain = 0usize;
        let mut found_ref = false;

        for ch in 0..CHAINS_PER_PHY {
            if (chain_mask & (1 << ch)) == 0 {
                continue;
            }
            if !found_ref {
                ref_chain = usize::from(ch);
                found_ref = true;
            }
            clear_settings_mask |= 0xffu32 << (u32::from(ch) * 8);
            let ch_base = 0x001a_0558 + u32::from(ch) * 0x80;
            for index in 0..16u32 {
                let address = phy.reg(ch_base + index * 8);
                // 9-bit signed measured power, valid flag and a 6-bit RFA gain index.
                let value = self.entries[pier][usize::from(ch)]
                    .get(index as usize)
                    .map_or(0, |sample| {
                        (u32::from(sample.measured as u16) & 0x1ff)
                            | (1 << 16)
                            | (u32::from(sample.gain) << 17)
                    });
                bus.write32(address + 4, 0);
                bus.write32(address, value);
            }
        }

        // Measurements use eighths of a dBm. Select four adjacent points
        // bracketing the board-clamped target, matching the PHYB search order.
        let target = i16::from(target_qdbm) * 2;
        let mut last = 3usize;
        while last < 7 {
            if self.entries[pier][ref_chain][last].measured <= target {
                break;
            }
            last += 1;
        }
        let first = (last - 3) as u32;
        let last = last as u32;
        // The four CCK/OFDM register pairs each contain four power ranges.
        // A single programmed byte would leave all higher ranges at index 0.
        for pair in 0..4 {
            let address = phy.reg(phy_regs::PHYRF_TPC_GLUT_RANGE_BASE + pair * 16);
            bus.write32(address, first * 0x0101_0101);
            bus.write32(address + 8, last * 0x0101_0101);
        }
        let ctrl = phy.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L);
        let gen = bus.read32(ctrl);
        bus.write32(ctrl, gen | TpcOlpcController::OLPC_MODE_BIT);
        let settings = phy.reg(0x001a_01f0);
        let current = bus.read32(settings);
        bus.write32(settings, current & !clear_settings_mask);
        bus.barrier();
        Ok(first as u8)
    }
}

/// Open-loop 5 GHz gain measurements (`QCN5054` / `PHYA0` / `PHYA1`) parsed from IPQ8074 BDF
/// Section 8 (`CalPierData` offset `+0x14d8` pier list, `+0x14f8` 4-chain curves).
///
/// Supports up to `32` calibration piers across UNII-1/2A/2C/3 (`4900..=5925 MHz`) and all 4
/// RF chains (`7..=8` monotonically decreasing gain/power points per pier/chain, verified on
/// all 11 real IPQ8074 BDFs).
#[derive(Debug, Clone, Copy)]
pub struct TxGlut5g {
    frequencies: [u16; Self::MAX_PIERS],
    entries: [[[TxGainSample; 8]; CHAINS_PER_PHY as usize]; Self::MAX_PIERS],
    point_counts: [[u8; CHAINS_PER_PHY as usize]; Self::MAX_PIERS],
    count: usize,
}

impl TxGlut5g {
    /// Maximum 5 GHz calibration piers in IPQ8074 BDF Section 8 (`+0x14d8..+0x14f8`).
    pub const MAX_PIERS: usize = 32;
    /// Byte offset of the 32-byte 5 GHz pier frequency array inside Section 8 (`CalPierData`).
    pub const SEC8_5G_PIER_OFFSET: usize = 0x14d8;
    /// Byte offset of the 5 GHz per-pier 4-chain curve array inside Section 8 (`CalPierData`).
    pub const SEC8_5G_DATA_OFFSET: usize = Self::SEC8_5G_PIER_OFFSET + Self::MAX_PIERS;

    /// Parse and validate all 5 GHz calibration piers and all 4 chains from an IPQ8074 BDF.
    /// Returns `None` if any pier frequency or chain curve is malformed or non-monotonic.
    pub fn from_bdf(bdf: &BdfImage<'_>) -> Option<Self> {
        if bdf.raw().len() != crate::bdf::IPQ8074_BDF_SIZE {
            return None;
        }
        let section = bdf.section_by_kind(BdfSectionId::CalPierData).ok()?;
        let data = section.data;
        let pier_bins = data.get(Self::SEC8_5G_PIER_OFFSET..Self::SEC8_5G_DATA_OFFSET)?;
        let mut result = Self {
            frequencies: [0; Self::MAX_PIERS],
            entries: [[[TxGainSample::default(); 8]; CHAINS_PER_PHY as usize]; Self::MAX_PIERS],
            point_counts: [[0; CHAINS_PER_PHY as usize]; Self::MAX_PIERS],
            count: 0,
        };
        for (pier, &bin) in pier_bins.iter().enumerate() {
            if bin == 0 || bin == 0xff {
                break;
            }
            let frequency = 4800 + 5 * u16::from(bin);
            if !(4900..=5925).contains(&frequency)
                || (pier > 0 && frequency <= result.frequencies[pier - 1])
            {
                return None;
            }
            let pier_base = Self::SEC8_5G_DATA_OFFSET + pier * (4 * 16 * 4 + 4);
            for (ch, chain_entries) in result.entries[pier].iter_mut().enumerate() {
                let start = pier_base + ch * 64;
                let samples = data.get(start..start + 32)?;
                let mut previous_power = 256;
                let mut valid_pts = 0usize;
                for (entry, sample) in chain_entries
                    .iter_mut()
                    .zip(samples.as_chunks::<4>().0.iter())
                {
                    let gain = sample[0];
                    let power = i16::from_le_bytes([sample[1], sample[2]]);
                    if gain == 0 && power == 0 && valid_pts >= 4 {
                        break;
                    }
                    if gain > 63 || power < -256 || power >= previous_power {
                        return None;
                    }
                    *entry = TxGainSample {
                        measured: power,
                        gain,
                    };
                    previous_power = power;
                    valid_pts += 1;
                }
                if valid_pts < 4 {
                    return None;
                }
                result.point_counts[pier][ch] = valid_pts as u8;
            }
            result.frequencies[pier] = frequency;
            result.count += 1;
        }
        (result.count != 0).then_some(result)
    }

    /// Number of valid 5 GHz calibration piers parsed from the BDF.
    pub const fn pier_count(&self) -> usize {
        self.count
    }

    /// Slice of valid 5 GHz pier center frequencies in MHz.
    pub fn frequencies(&self) -> &[u16] {
        &self.frequencies[..self.count]
    }

    /// Program the active 5 GHz open-loop GLUT bank on `phy` (`PHYA0` or `PHYA1`) for every
    /// chain set in `chain_mask` (`0x01..=0x0f`) while the PA is muted.
    pub fn program_chains<B: RfMmio>(
        &self,
        bus: &mut B,
        phy: PhyId,
        frequency_mhz: u16,
        target_qdbm: u8,
        chain_mask: u8,
    ) -> RfCalResult<u8> {
        if phy.is_2g() {
            return Err(RfCalError::InvalidPhyIndex(phy as u8));
        }
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }
        if !(4900..=5925).contains(&frequency_mhz) {
            return Err(RfCalError::UnsupportedFrequencyMhz(frequency_mhz));
        }
        let pier = (0..self.count)
            .min_by_key(|&i| self.frequencies[i].abs_diff(frequency_mhz))
            .ok_or(RfCalError::UnsupportedFrequencyMhz(frequency_mhz))?;
        let mut clear_settings_mask = 0u32;
        let mut ref_chain = 0usize;
        let mut found_ref = false;

        for ch in 0..CHAINS_PER_PHY {
            if (chain_mask & (1 << ch)) == 0 {
                continue;
            }
            let ch_idx = usize::from(ch);
            if !found_ref {
                ref_chain = ch_idx;
                found_ref = true;
            }
            clear_settings_mask |= 0xffu32 << (u32::from(ch) * 8);
            let ch_base = 0x001a_0558 + u32::from(ch) * 0x80;
            let n_pts = usize::from(self.point_counts[pier][ch_idx]);
            for index in 0..16u32 {
                let address = phy.reg(ch_base + index * 8);
                let value = if (index as usize) < n_pts {
                    let sample = self.entries[pier][ch_idx][index as usize];
                    (u32::from(sample.measured as u16) & 0x1ff)
                        | (1 << 16)
                        | (u32::from(sample.gain) << 17)
                } else {
                    0
                };
                bus.write32(address + 4, 0);
                bus.write32(address, value);
            }
        }

        // Select four adjacent calibration points bracketing `target` (in eighth-dBm).
        let target = i16::from(target_qdbm) * 2;
        let max_last = usize::from(self.point_counts[pier][ref_chain]).saturating_sub(1);
        let mut last = 3usize;
        while last < max_last {
            if self.entries[pier][ref_chain][last].measured <= target {
                break;
            }
            last += 1;
        }
        let first = (last - 3) as u32;
        let last = last as u32;
        for pair in 0..4 {
            let address = phy.reg(phy_regs::PHYRF_TPC_GLUT_RANGE_BASE + pair * 16);
            bus.write32(address, first * 0x0101_0101);
            bus.write32(address + 8, last * 0x0101_0101);
        }
        let ctrl = phy.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L);
        let gen = bus.read32(ctrl);
        bus.write32(ctrl, gen | TpcOlpcController::OLPC_MODE_BIT);
        let settings = phy.reg(0x001a_01f0);
        let current = bus.read32(settings);
        bus.write32(settings, current & !clear_settings_mask);
        bus.barrier();
        Ok(first as u8)
    }
}

/// Transmit Power Control (`TPC` / `OLPC` / `CLPC` / `GLUT`) controller
/// (`+0x1a0118`, `+0x1a0148`, `+0x1a0150`, `+0x1a01a8..e8`, `+0x1b2530`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TpcOlpcController;

impl TpcOlpcController {
    /// `REG_TPC_GEN_CTRL_L` (`+0x1a0148`) Open-Loop Power Control bit (`bit[0]`).
    pub const OLPC_MODE_BIT: u32 = 1 << 0;
    /// `TPC_CLPC_CTRL` (`+0x1a0150`) Closed-Loop enable (`bit[0]`) & Pdet mode (`bit[1]`).
    pub const CLPC_EN_BIT: u32 = 1 << 0;
    pub const CLPC_PDET_MODE_BIT: u32 = 1 << 1;
    /// `TPC_ALT_TBL_IDX` (`+0x1a0118`) ping-pong GLUT bank bit (`bit[1]`).
    pub const ALT_TBL_IDX_BIT: u32 = 1 << 1;

    /// Configure Open-Loop Power Control (`OLPC`) with target power (in `0.25 dBm` steps),
    /// per-chain initial gain indices (`+0x1b2530`), and uniform GLUT range indices (`+0x1a01a8..e8`).
    pub fn configure_olpc<B: RfMmio>(
        bus: &mut B,
        phy: PhyId,
        target_pwr_qdbm: u8,
        olpc_init_gain: u8,
        chain_mask: u8,
    ) -> RfCalResult<()> {
        if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
            return Err(RfCalError::InvalidChainMask(chain_mask));
        }

        // Disable CLPC before switching into OLPC mode (`+0x1a0150`).
        let clpc = bus.read32(phy.reg(phy_regs::PHYRF_TPC_CLPC_CTRL));
        bus.write32(
            phy.reg(phy_regs::PHYRF_TPC_CLPC_CTRL),
            clpc & !(Self::CLPC_EN_BIT | Self::CLPC_PDET_MODE_BIT),
        );

        // Select primary GLUT bank (`alt_tbl_idx = 0`).
        let alt = bus.read32(phy.reg(phy_regs::PHYRF_TPC_ALT_TBL_IDX));
        bus.write32(
            phy.reg(phy_regs::PHYRF_TPC_ALT_TBL_IDX),
            alt & !Self::ALT_TBL_IDX_BIT,
        );

        // Program `REG_TPC_GEN_CTRL_L` (`+0x1a0148`): `bit[0] = 1` (OLPC), `bits[30:23] = target_pwr`.
        let gen = bus.read32(phy.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L));
        let updated_gen =
            (gen & !(0xffu32 << 23)) | (u32::from(target_pwr_qdbm) << 23) | Self::OLPC_MODE_BIT;
        bus.write32(phy.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L), updated_gen);

        // Program the 9 GLUT power-range index registers (`+0x1a01a8..+0x1a01e8`, step `+0x08`).
        let low_nibble = u32::from(olpc_init_gain & 0x0f);
        let mut r = 0usize;
        while r < phy_regs::PHYRF_TPC_GLUT_RANGE_COUNT {
            let reg = phy.reg(
                phy_regs::PHYRF_TPC_GLUT_RANGE_BASE
                    + (r as u32) * phy_regs::PHYRF_TPC_GLUT_RANGE_STRIDE,
            );
            let cur = bus.read32(reg);
            bus.write32(reg, (cur & 0x0f0f_0f00) | low_nibble);
            r += 1;
        }

        // Program per-chain `REG_OLPC_INIT_SETTING_CH[0..3]` (`+0x1b2530 + ch*0x4000`).
        let mut ch = 0u8;
        while ch < CHAINS_PER_PHY {
            if (chain_mask & (1 << ch)) != 0 {
                let reg = phy.phyrf_chain_reg(phy_regs::PHYRF_CH_OLPC_INIT, ch)?;
                let cur = bus.read32(reg);
                bus.write32(reg, (cur & !0xff) | u32::from(olpc_init_gain));
            }
            ch += 1;
        }
        bus.barrier();
        Ok(())
    }

    /// Enable or disable Closed-Loop Power Control (`CLPC` at `+0x1a0150`).
    pub fn configure_clpc<B: RfMmio>(bus: &mut B, phy: PhyId, enable: bool, pdet_mode: bool) {
        let reg = phy.reg(phy_regs::PHYRF_TPC_CLPC_CTRL);
        let cur = bus.read32(reg) & !(Self::CLPC_EN_BIT | Self::CLPC_PDET_MODE_BIT);
        let mut bits = 0u32;
        if enable {
            bits |= Self::CLPC_EN_BIT;
        }
        if pdet_mode {
            bits |= Self::CLPC_PDET_MODE_BIT;
        }
        bus.write32(reg, cur | bits);
        bus.barrier();
    }
}

/// Per-PHY `CALDB` header descriptor (`0xd8` bytes per PHY, `XOR16 == 0xFFFF`, `0x4b2d60d4` / `0x4b2d8ca0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalDbHeader {
    /// Leading header word (`+0x00`, version/magic).
    pub magic_ver: u32,
    /// Descriptor/payload length word (`+0x04`).
    pub length_bytes: u32,
    /// Compensating 16-bit XOR checksum stored at `+0x08` (`u32`, low 16 bits used).
    pub checksum16: u16,
    /// Computed 16-bit XOR over the checked slice (equals `0xFFFF` when valid).
    pub computed_xor16: u16,
}

impl CalDbHeader {
    /// Parse and verify a `CALDB` slice (must be even-sized and at least `CALDB_PHY_DESC_STRIDE`).
    pub fn parse_and_verify(buf: &[u8]) -> RfCalResult<Self> {
        if buf.len() < CALDB_PHY_DESC_STRIDE || !buf.len().is_multiple_of(2) {
            return Err(RfCalError::CalDbLengthInvalid(buf.len()));
        }
        let magic_ver = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let length_bytes = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let checksum16 =
            u16::from_le_bytes([buf[CALDB_CHECKSUM_OFFSET], buf[CALDB_CHECKSUM_OFFSET + 1]]);
        let computed = compute_xor16_checksum(buf)?;
        if computed != BDF_XOR16_EXPECTED {
            return Err(RfCalError::CalDbInvalid {
                computed_xor16: computed,
            });
        }
        Ok(Self {
            magic_ver,
            length_bytes,
            checksum16,
            computed_xor16: computed,
        })
    }

    /// Recompute and store the compensating `XOR16 == 0xFFFF` checksum at `+0x08` in-place,
    /// matching `phyrf_caldb.c` (`0x4b2d8cb0..0x4b2d8ccc`).
    pub fn update_checksum_in_place(buf: &mut [u8]) -> RfCalResult<u16> {
        if buf.len() < CALDB_PHY_DESC_STRIDE || !buf.len().is_multiple_of(2) {
            return Err(RfCalError::CalDbLengthInvalid(buf.len()));
        }
        buf[CALDB_CHECKSUM_OFFSET] = 0;
        buf[CALDB_CHECKSUM_OFFSET + 1] = 0;
        buf[CALDB_CHECKSUM_OFFSET + 2] = 0;
        buf[CALDB_CHECKSUM_OFFSET + 3] = 0;
        let partial = compute_xor16_checksum(buf)?;
        let compensating = partial ^ BDF_XOR16_EXPECTED;
        let bytes = compensating.to_le_bytes();
        buf[CALDB_CHECKSUM_OFFSET] = bytes[0];
        buf[CALDB_CHECKSUM_OFFSET + 1] = bytes[1];
        Ok(compensating)
    }
}

// ============================================================================
// 5. High-Level Minimal RF Bring-Up Orchestrator
// ============================================================================

/// Summary returned by [`bring_up_phy_rf_minimal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimalBringUpReport {
    /// Decoded external RFIC chip ID (`+0x1c8004`).
    pub chip_id: RfChipId,
    /// Programmed synthesizer PLL configuration.
    pub pll: PllConfig,
    /// Applied TPC & AGC parameters (from BDF or conservative defaults).
    pub tpc_agc: BdfTpcAgcParams,
    /// Number of polls taken for hardware RXDCO calibration to clear `DO_CALIBRATE`.
    pub rxdco_cal_polls: u32,
    /// Latched 28-bit Noise Floor value (`RXTD_NFCAL_MEASURED` -> `RXTD_NFCAL_LOAD`).
    pub latched_nf: u32,
}

/// High-level clean-room minimal RF bring-up for a single IPQ8074 PHY:
///
/// 1. Enables `PHYRF`->`IRON2G` link framing (`rf_boot_sequence`).
/// 2. Reads & validates `RfChipId` from `phyBase + 0x1c8004` (rejecting `0xdead_c0de`).
/// 3. Tunes the RF synthesizer via [`set_synth_channel`].
/// 4. Bypasses DPD on all 4 chains (`WFAX_PHYRF_PAPRD_CTRL_L_B0 bit[0] = 0`).
/// 5. Loads TPC/AGC parameters from `bdf_opt` (BDF Sec 2/7/12/13/20) or conservative defaults
///    and configures `TpcOlpcController` (OLPC mode) + `AgcAniController`.
/// 6. Triggers hardware-autonomous `RXDCO` calibration (`+0x1a1940 bit[6]`) with bounded poll
///    timeout and latches `NFCal` (`+0x1282e0 -> +0x1282d8`).
pub fn bring_up_phy_rf_minimal<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq_mhz: u16,
    bw_mhz: u16,
    chain_mask: u8,
    bdf_opt: Option<&BdfImage<'_>>,
) -> RfCalResult<MinimalBringUpReport> {
    if chain_mask == 0 || (chain_mask & !0x0f) != 0 {
        return Err(RfCalError::InvalidChainMask(chain_mask));
    }

    // 1. Execute exact IPQ8074 DBS safe RFA wake (`WCMN + 0x002c`, band-accurate `rfBootSeq`,
    //    DBS lane mux `+0x1d4080..8c`; NEVER sets SW serial hijack `+0x1d430c bit[16]`).
    dbs_safe_rfa_wake(bus, phy);

    // 2. Verify external QCN5024/QCN5054 chip ID readback.
    let chip_id = RfChipId::read_from_hw(bus, phy)?;

    // 3. Tune synthesizer to requested (freq_mhz, bw_mhz, chain_mask).
    let pll = set_synth_channel(bus, phy, freq_mhz, bw_mhz, chain_mask)?;

    // 4. Bypass DPD on all 4 chains (no proprietary PAPRD curve-fitting required).
    DpdController::bypass_all_chains(bus, phy)?;

    // 5. Load BDF TPC/AGC parameters (or safe conservative bring-up defaults).
    let tpc_agc = match bdf_opt {
        Some(bdf) => BdfTpcAgcParams::from_bdf(bdf, phy)?,
        None => BdfTpcAgcParams::conservative_defaults(chain_mask),
    };
    TpcOlpcController::configure_olpc(
        bus,
        phy,
        tpc_agc.effective_power_qdbm,
        tpc_agc.olpc_init_gain_idx,
        chain_mask,
    )?;
    AgcAniController::write_rssi_thresholds(bus, phy, tpc_agc.rssi_thresholds);

    // 6. Trigger hardware-autonomous RXDCO cal with bounded timeout and latch NFCal.
    let rxdco_cal_polls = CalHwTrigger::trigger_and_poll(
        bus,
        phy,
        chain_mask,
        10,
        CalHwTrigger::DEFAULT_RXDCO_POLLS,
    )?;
    let latched_nf = AgcAniController::latch_nf_cal(bus, phy);

    Ok(MinimalBringUpReport {
        chip_id,
        pll,
        tpc_agc,
        rxdco_cal_polls,
        latched_nf,
    })
}

/// Summary returned by [`bring_up_phy_rx_only`] (ZERO TX PA / ZERO TXTD bring-up).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxOnlyBringUpReport {
    /// Decoded external RFIC chip ID (`+0x1c8004`).
    pub chip_id: RfChipId,
    /// Programmed synthesizer PLL configuration.
    pub pll: PllConfig,
    /// Applied 4-byte signed RXTD RSSI packet-detect thresholds (`+0x1280d0`).
    pub rssi_thresholds: [i8; 4],
    /// Number of polls taken for hardware RXDCO calibration to clear `DO_CALIBRATE`.
    pub rxdco_cal_polls: u32,
    /// Latched 28-bit Noise Floor value (`RXTD_NFCAL_MEASURED` -> `RXTD_NFCAL_LOAD`).
    pub latched_nf: u32,
}

/// Apply the strictly Zero-PA 2.4 GHz (`PHYB` `0x0c80_0000`) Baseband RX INI tables
/// (`phyRegIni 0x4b373f70`: `BB_INIT_0` RX-only, `BB_MODE_2G_20M`, `BB_POST`, `BB_4b536540[1]`,
/// plus `0x4b37417c`, `0x4b374740`, and 4-chain `0x4b375864`).
///
/// Strictly writes ONLY clocked `PHYB` registers at `offset >= 0x0008_0000` (ZERO `PCSS_PDMEM`,
/// ZERO `TXTD`, ZERO `TXFD`, ZERO `PHYRF + 0x1a0148` TPC, ZERO `PHYRF + 0x1a1b4c` clear).
pub fn apply_phyb_2g_rx_bb_ini<B: RfMmio>(bus: &mut B, phy: PhyId) {
    if !phy.is_2g() {
        return;
    }

    let mut i = 0usize;
    while i < crate::phyb_2g_rx_ini::PHYB_2G_BB_INIT_RX_ONLY.len() {
        let (off, val) = crate::phyb_2g_rx_ini::PHYB_2G_BB_INIT_RX_ONLY[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }

    let mut j = 0usize;
    while j < crate::phyb_2g_rx_ini::PHYB_2G_BB_MODE_20M_RX_ONLY.len() {
        let (off, val) = crate::phyb_2g_rx_ini::PHYB_2G_BB_MODE_20M_RX_ONLY[j];
        bus.write32(phy.reg(off), val);
        j += 1;
    }

    let mut k = 0usize;
    while k < crate::phyb_2g_rx_ini::PHYB_2G_BB_AGC_CCA_20M.len() {
        let (off, val) = crate::phyb_2g_rx_ini::PHYB_2G_BB_AGC_CCA_20M[k];
        bus.write32(phy.reg(off), val);
        k += 1;
    }

    // `phyRegIni` post-INI ROBE/DEMFRONT/PCSS setup (`0x4b37417c`, `0x4b374740`, `0x4b375864`).
    // NOTE (`0.4rx7c`): Keep `PHYB` 2G BB path strictly identical to silicon-proven `0.4rx6`
    // (do NOT touch `PHYB + 0x128110` here).
    let pcss = bus.read32(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
    bus.write32(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), pcss & 0x3ffc);

    let robe = bus.read32(phy.reg(phy_regs::ROBE_POST_INI_CTRL));
    bus.write32(
        phy.reg(phy_regs::ROBE_POST_INI_CTRL),
        (robe & 0x3f00_0101) | (1 << 17),
    );
    bus.write32(phy.reg(phy_regs::DEMFRONT_RX_CTRL), 0x0000_fec2);

    let rxtd140 = bus.read32(phy.reg(phy_regs::RXTD_POST_INI_MASK));
    bus.write32(phy.reg(phy_regs::RXTD_POST_INI_MASK), rxtd140 & 0x07ff_ffff);

    // 4-chain 2.4 GHz RXTD gain/CCA timing (`0x4b375864`, table `0x4b46136c` entry[4]: 0x37, 0x5a, 0x14).
    let g0 = bus.read32(phy.reg(phy_regs::RXTD_ANI_SEC_CCA));
    let g0_lo = (g0 & 0x01fe_01ff) | ((0x37u32 << 9) & 0x0001_fe00);
    let g0_final = (g0_lo & 0x0001_ffff) | ((0x5au32 << 17) & 0x01fe_0000);
    bus.write32(phy.reg(phy_regs::RXTD_ANI_SEC_CCA), g0_final);
    let g1 = bus.read32(phy.reg(phy_regs::RXTD_CHAIN_GAIN_1));
    bus.write32(
        phy.reg(phy_regs::RXTD_CHAIN_GAIN_1),
        (g1 & 0x07ff_ff00) | 0x0000_0014,
    );
    // Stock `phySetRxfePerNrx` 4-chain RXTD gain/CCA parameters (`0x4b375960..0x4b375b04`,
    // ROM tables `0x4b4613b4..0x4b4614f4` for `nrx == 4`).
    apply_phy_rxfe_per_nrx_4ch(bus, phy);
    bus.barrier();
}

/// Apply stock 4-chain `phySetRxfePerNrx` (`0x4b375960..0x4b375b04`, ROM tables `0x4b4613b4..0x4b4614f4`
/// for `nrx == 4`) to `phy`:
/// - `2.4 GHz` (`phy_id == 1` ONLY, `0x4b375980`): `+0x128308[7:0] = 0xc1`, `+0x128248[7:0] = 0xba`.
///   On 5 GHz, `+0x128308` keeps `BB_INIT_0`'s `0x7c00_00ca` (`0xca`, NOT `0xc1`!).
/// - All PHYs: `+0x128060[3:0] = 9`, `+0x128068[3:0] = 9`, `+0x1280c0[8:0] = 0x0a`, `+0x1281a8`.
/// - 5 GHz (`!phy.is_2g()`): also programs `+0x1281bc` (`RXTD_AGC_CCA_TIMING`) bits `[26:18] = 0xe6`,
///   `[17:9] = 0x80`, `[8:0] = 0x46` (`0x4b375ab8..0x4b375b04`, preserved across `apply_post_rfa_rx_bb_config`'s
///   `& 0x07ff_fe00 | 0x28` update).
pub fn apply_phy_rxfe_per_nrx_4ch<B: RfMmio>(bus: &mut B, phy: PhyId) {
    if phy.is_2g() {
        let r308 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_GAIN));
        bus.write32(
            phy.reg(phy_regs::RXTD_RXFE_NRX_GAIN),
            (r308 & !0xffu32) | 0x0000_00c1,
        );
        let r248 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_2G_THR));
        bus.write32(
            phy.reg(phy_regs::RXTD_RXFE_NRX_2G_THR),
            (r248 & !0xffu32) | 0x0000_00ba,
        );
    }
    let r060 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_0));
    bus.write32(
        phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_0),
        (r060 & !0x0fu32) | 9,
    );
    let r068 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_1));
    bus.write32(
        phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_1),
        (r068 & !0x0fu32) | 9,
    );
    let r0c0 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_2));
    bus.write32(
        phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_2),
        (r0c0 & !0x01ffu32) | 0x0a,
    );
    let r1a8 = bus.read32(phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_3));
    bus.write32(
        phy.reg(phy_regs::RXTD_RXFE_NRX_CTRL_3),
        (r1a8 & !((0xffu32 << 13) | (0xffu32 << 21))) | (0x14u32 << 13) | (0x1eu32 << 21),
    );
    if !phy.is_2g() {
        let r1bc = bus.read32(phy.reg(phy_regs::RXTD_AGC_CCA_TIMING));
        bus.write32(
            phy.reg(phy_regs::RXTD_AGC_CCA_TIMING),
            (r1bc & !0x07ff_ffffu32) | (0xe6u32 << 18) | (0x80u32 << 9) | 0x46u32,
        );
    }
}
/// RXDCO LUT SRAMs (`rfaConfig 0x4b3a3420`: `RFA_2G_COLD`, `RFA_2G_COMMON_20M`, `RFA_2G_BW_20M`).
///
/// Strictly omits TX PA gain/bias registers (`+0x1e1300..+0x1e137c`, `+0x1e1040..+0x1e105c`).
pub fn apply_phyb_2g_rx_rfa_ini<B: RfMmio>(bus: &mut B, phy: PhyId) {
    if !phy.is_2g() {
        return;
    }

    // 1. Switch all 4 chains' RXDCO/Gain LUT SRAM mux to SW access (`+0x1e0088..+0x1f8088 = 0`,
    //    matching `0x4b3a3460 -> 0x4b3a36b4`).
    let mut ch = 0u8;
    while ch < CHAINS_PER_PHY {
        if let Ok(mux_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, ch) {
            bus.write32(mux_reg, 0);
        }
        ch += 1;
    }

    // 2. Global 2.4 GHz Synth/VCO/PLL bias and RF bridge (`RFA_2G_COLD_GLOBAL`).
    let mut g = 0usize;
    while g < crate::phyb_2g_rx_ini::RFA_2G_COLD_GLOBAL.len() {
        let (off, val) = crate::phyb_2g_rx_ini::RFA_2G_COLD_GLOBAL[g];
        bus.write32(phy.reg(off), val);
        g += 1;
    }

    // 3. Broadcast RX-only cold analog/AGC/DCO config & LUT SRAMs to all 4 chains (`+0x1d4008 = 0x0f`).
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_000f);

    let mut c = 0usize;
    while c < crate::phyb_2g_rx_ini::RFA_2G_COLD_CH_RX_ONLY.len() {
        let (off, val) = crate::phyb_2g_rx_ini::RFA_2G_COLD_CH_RX_ONLY[c];
        bus.write32(phy.reg(off), val);
        c += 1;
    }

    // Seed RXDCO LUT SRAM (`+0x1e4000..+0x1e4ffc`, 1024 words) to offset-binary mid-scale
    // zero DC offset (`0x0002_0100`, `I=256, Q=256`) before HW RXDCO calibration (NEVER `0x0000_0000`
    // full-scale `-256` rail!) & zero aux LUT (`+0x1e5800..+0x1e5bfc`, 256 words).
    let mut w = 0u32;
    while w < 1024 {
        bus.write32(
            phy.reg(phy_regs::IRON2G_CH_RXDCO_LUT_BASE + w * 4),
            RxdcoLut::MIDSCALE_WORD,
        );
        w += 1;
    }
    let mut z = 0u32;
    while z < 256 {
        bus.write32(phy.reg(phy_regs::IRON2G_CH_RXGAIN_ZERO_BASE + z * 4), 0);
        z += 1;
    }

    // Load 192-word RX Gain dB LUT (`+0x1e5c00..+0x1e5efc`: 3 identical 64-word sub-band banks).
    let mut bank = 0u32;
    while bank < 3 {
        let mut idx = 0usize;
        while idx < 64 {
            let word_idx = bank * 64 + (idx as u32);
            bus.write32(
                phy.reg(phy_regs::IRON2G_CH_RXGAIN_DB_LUT_BASE + word_idx * 4),
                crate::phyb_2g_rx_ini::RFA_2G_RXGAIN_DB_LUT_BANK64[idx],
            );
            idx += 1;
        }
        bank += 1;
    }

    // Disable broadcast and write per-chain `+0x1e0024..+0x1f8024 = 0xf092`.
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0);
    let mut bch = 0u8;
    while bch < CHAINS_PER_PHY {
        if let Ok(bias_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_BIAS_24, bch) {
            bus.write32(bias_reg, 0x0000_f092);
        }
        bch += 1;
    }

    // 4. Write per-chain 20 MHz RX LNA/Mixer/TIA/ADC analog bias (`RFA_2G_COMMON_20M`).
    let mut ach = 0u8;
    while ach < CHAINS_PER_PHY {
        let mut r = 0usize;
        while r < crate::phyb_2g_rx_ini::RFA_2G_COMMON_20M_CH.len() {
            let (base_off, val) = crate::phyb_2g_rx_ini::RFA_2G_COMMON_20M_CH[r];
            if let Ok(reg_addr) = phy.iron2g_chain_reg(base_off, ach) {
                bus.write32(reg_addr, val);
            }
            r += 1;
        }
        ach += 1;
    }

    // 5. Broadcast 20 MHz RX Gain LUT (`RFA_2G_BW_20M`: `+0x1e0080/84` + 384-word `+0x1e5000..+0x1e55fc`).
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_000f);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_RX_GAIN_IDX), 0x003f_8000);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_RX_GAIN_CTRL), 0xbff4_5454);

    let mut gbank = 0u32;
    while gbank < 3 {
        let mut idx = 0usize;
        while idx < 128 {
            let word_idx = gbank * 128 + (idx as u32);
            bus.write32(
                phy.reg(phy_regs::IRON2G_CH_RXGAIN_20M_LUT_BASE + word_idx * 4),
                crate::phyb_2g_rx_ini::RFA_2G_RXGAIN_20M_LUT_BANK128[idx],
            );
            idx += 1;
        }
        gbank += 1;
    }
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0);

    // 6. Restore all 4 chains' RXDCO/Gain LUT SRAM mux to HW access (`0x8000`, `0x4b3a3698`).
    let mut rch = 0u8;
    while rch < CHAINS_PER_PHY {
        if let Ok(mux_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, rch) {
            bus.write32(mux_reg, RxdcoLut::MUX_HW_ACCESS_BIT);
        }
        rch += 1;
    }
    bus.barrier();
}

/// Apply the 4-register 2.4 GHz post-synth bridge commit (`0x4b4ee048` / `0x4b3a4d50`) and
/// `PHYRF` RFA bus commit (`0x4b3a3368..0x4b3a3390`).
pub fn apply_phyb_2g_post_synth<B: RfMmio>(bus: &mut B, phy: PhyId) {
    if !phy.is_2g() {
        return;
    }
    let mut i = 0usize;
    while i < crate::phyb_2g_rx_ini::RFA_2G_POST_SYNTH.len() {
        let (off, val) = crate::phyb_2g_rx_ini::RFA_2G_POST_SYNTH[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN), 0x0000_07ff);
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT), 0x0000_0001);
    bus.barrier();
    bus.delay_us(50);
}

/// Program stock `phySetRxChainMask` (`op=0x93`, `0x4b373b3c`), `phySetTxRxChainMask`
/// (`op=0x91`, `0x4b373e60`), `phySetPri20Chan` (`0x4b372df4`), and `PHYRF` unmask
/// (`0x4b3a6fbc`, `0x4b3a701c`) on `phy`. Strictly Zero-PA passive RX safe.
pub fn apply_phy_rx_chain_mask<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    rx_chain_mask: u8,
    pri20_idx: u8,
) {
    let cm = u32::from(rx_chain_mask & 0x0f);
    let p20 = u32::from(pri20_idx & 0x07);

    // 1. `PHYRF + 0x1a007c` (`bits[19:16]` = active RX chain mask; checked by `phy_dev_NFCal`).
    let cur_7c = bus.read32(phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK));
    bus.write32(
        phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK),
        (cur_7c & 0xff00_0707) | (cm << 16),
    );

    // 2. `DEMFRONT + 0x130498` (`bits[19:16]` = RX chain mask, `bits[10:8]` = pri20) & `RXTD + 0x128050`.
    let cur_df = bus.read32(phy.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20));
    bus.write32(
        phy.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20),
        (cur_df & 0x0100_0007) | (cm << 16) | (p20 << 8),
    );
    let cur_50 = bus.read32(phy.reg(phy_regs::RXTD_PRI20_CHAN));
    bus.write32(phy.reg(phy_regs::RXTD_PRI20_CHAN), (cur_50 & !0x7u32) | p20);

    // 3. `RXTD` active chain mask (`+0x1282d8`), NFCal chain mask A (`+0x1282e0`), mask B (`+0x1282e8`).
    bus.write32(phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK), cm);
    bus.write32(phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A), cm);
    bus.write32(phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_B), 0x0000_0000);

    // 4. `PHYRF` chain-to-ADC/RF routing map (`+0x1a0138 = 0x688`, `+0x1a0140 = (cur & 1) | 0xd10`).
    let cur_138 = bus.read32(phy.reg(phy_regs::PHYRF_CHAIN_ADC_MAP));
    bus.write32(
        phy.reg(phy_regs::PHYRF_CHAIN_ADC_MAP),
        (cur_138 & 0xff00_0000) | 0x0000_0688,
    );
    let cur_140 = bus.read32(phy.reg(phy_regs::PHYRF_RX_CHAIN_RF_MAP));
    bus.write32(
        phy.reg(phy_regs::PHYRF_RX_CHAIN_RF_MAP),
        (cur_140 & 0x0000_0001) | (0x0000_0688u32 << 1),
    );

    // 5. Unmask `PHYRF` RX/RF interface (`+0x1a0090 &= 0x3fff`) & cal gate (`+0x1a1978 &= 0x7ffb_ffff`).
    let cur_90 = bus.read32(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
    bus.write32(
        phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT),
        cur_90 & 0x0000_3fff,
    );
    let cur_978 = bus.read32(phy.reg(phy_regs::PHYRF_CAL_RX_GATE));
    bus.write32(phy.reg(phy_regs::PHYRF_CAL_RX_GATE), cur_978 & 0x7ffb_ffff);
    bus.barrier();
}

/// Apply stock missing QCN5024 Iron 2.4G per-chain RX analog/RXBB writes (`op=0x92` `0x4b3a4de4`,
/// `op=0x5a` `0x4b3a3ff4`) and post-RFA RXTD/ROBE/DEMFRONT finalize writes (`0x4b374740`,
/// `0x4b37c748`, `0x4b374964..0x4b374a34`, `0x4b3745f0`). Strictly Zero-PA passive RX safe.
pub fn apply_post_rfa_rx_bb_config<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq_mhz: u16,
    rx_chain_mask: u8,
) {
    // Stock `hca_HwComponentBbQca8074_reset` (`0x4b3edb20..0x4b3edb40`), Iron `op=0x92`
    // (`0x4b3a4de4..0x4b3a4eec`: `+0x1e001c..1f801c = 0x5000_0000`), and `op=0x5a`
    // (`0x4b3a3ff4..0x4b3a408c`): `memb(r0 + #0x16)` is `0` (normal mission RX, `.bss` zero-init)
    // on BOTH 2.4 GHz (`PHYB`) and 5 GHz (`PHYA1`), clearing `bit[2]` (`&= 0x3`)!
    // Setting `| 0x4` (`bit[2] = 1`, cal/test override) in `0.4rx14` saturated 5 GHz CCA to 0.00%.
    // NEVER touch `PHYA0` RFA (unpopulated on HK09!).
    if phy == PhyId::PhyB_2g || phy == PhyId::PhyA1_5gLo {
        let mut ch = 0u8;
        while ch < CHAINS_PER_PHY {
            if let Ok(mode_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RX_MODE_1C, ch) {
                bus.write32(mode_reg, 0x5000_0000);
            }
            if let Ok(ovr_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RX_OVERRIDE_10, ch) {
                let cur = bus.read32(ovr_reg);
                bus.write32(ovr_reg, cur & 0x0000_0003);
            }
            ch += 1;
        }
        let pcss = bus.read32(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
        bus.write32(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), pcss & 0x0000_3ffc);
        bus.barrier();
        bus.delay_us(4);
    }

    // Post-RFA ROBE / TXTD-IRQ-mask / DEMFRONT / RXTD finalize (`0x4b374740..0x4b374a34`, `0x4b37c748`).
    let robe = bus.read32(phy.reg(phy_regs::ROBE_POST_INI_CTRL));
    bus.write32(
        phy.reg(phy_regs::ROBE_POST_INI_CTRL),
        (robe & 0x3f00_0101) | (1 << 17),
    );
    let txtd_mask = bus.read32(phy.reg(phy_regs::TXTD_IRQ_MASK_POST_INI));
    bus.write32(
        phy.reg(phy_regs::TXTD_IRQ_MASK_POST_INI),
        txtd_mask & 0x0000_fec2,
    );
    bus.write32(phy.reg(phy_regs::DEMFRONT_RX_CTRL), 0x0000_fec2);

    let rxtd140 = bus.read32(phy.reg(phy_regs::RXTD_POST_INI_MASK));
    bus.write32(phy.reg(phy_regs::RXTD_POST_INI_MASK), rxtd140 & 0x07ff_ffff);

    let inv_freq = ((1u64 << 32) / u64::from(freq_mhz.max(1))) as u32;
    bus.write32(phy.reg(phy_regs::RXTD_INV_FREQ_MHZ), inv_freq);

    let rxtd1bc = bus.read32(phy.reg(phy_regs::RXTD_AGC_CCA_TIMING));
    bus.write32(
        phy.reg(phy_regs::RXTD_AGC_CCA_TIMING),
        (rxtd1bc & 0x07ff_fe00) | 0x0000_0028,
    );

    let active_cnt_minus1 = (rx_chain_mask & 0x0f).count_ones().saturating_sub(1) & 0x0f;
    let rxtd058 = bus.read32(phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_CNT));
    bus.write32(
        phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_CNT),
        (rxtd058 & 0x0000_3ff0) | active_cnt_minus1,
    );

    bus.write32(phy.reg(phy_regs::RXTD_CHAIN_COMBINE_MODE), 0x0000_0000);
    // Stock `phyRegIni` (`0x4b374538..0x4b374614`): `0x003f_fc06` on master `PHYA0`,
    // `0x013f_fc06` on 4-chain `PHYA1` (HK09 `rxChainMask == 0xf0`) & `PHYB` (2.4 GHz).
    let nfcal_sample_en = match phy {
        PhyId::PhyA0_5gHi => 0x003f_fc06u32,
        PhyId::PhyA1_5gLo | PhyId::PhyB_2g => 0x013f_fc06u32,
    };
    bus.write32(phy.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN), nfcal_sample_en);
    bus.barrier();
}

/// Execute the exact stock HK09 (`BDF[+0x3a] == 0x92`, QNAP 301w) 5 GHz QCN5054 RF boot wake
/// exclusively on **`PHYA1` (`0x0c60_0000`)** (`docs/ipq8074-phya0-rfa-re.md` Sec 6):
///
/// 1. Pulses `WCMN + 0x002c bit[1]` (`PHYA1` SW reset: set -> 2 us -> clear -> 1000 us settle)
///    while preserving coupled DBS mode (`bit[3] == 0`). Caller MUST have booted Cortex-M3 on
///    `PHYA1` first!
/// 2. Enables all 4 `PHYRF -> IRON2G` chains on `PHYA1` (`+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`,
///    `+0x1b32a8/b0/b8/c0`).
/// 3. Runs exact stock `rfBootSeq(PHYA1, mode=1, band=0)` (`0x4b3a2914..0x4b3a29f0`):
///    - `+0x1d410c = 0x87a0_a074`, `+0x1d4110 = 0x75d7_4000`, `+0x1d4118 = 0x1108_c000`,
///      `+0x1d4838 = 0x00e0_0000`, `+0x1d4890 = 0x03c0_0004`, **`+0x1d481c = 0x0c30_0000`**.
///    - Strictly **NO** `+0x1d4834`, **NO** `0x0c70_0000`, **NO** `+0x1d430c bit[16]`,
///      **NO** `+0x1d4080..8c`, **NO** `WMAC2`, **NO** `PCSS_PDMEM`, **NO** TX PA.
/// 4. Re-commits CH0 RFA bus (`+0x1b3230/+0x1b3250`) + `50 us` settle prior to `+0x1c8004` readback.
pub fn hk09_phya1_rf_boot_wake<B: RfMmio>(bus: &mut B) {
    hk09_phya1_rf_boot_wake_opts(bus, true);
}

/// Variant of [`hk09_phya1_rf_boot_wake`] allowing callers to skip pulsing `WCMN + 0x002c bit[1]`
/// when `PHYA1` has already been woken and M3 booted.
pub fn hk09_phya1_rf_boot_wake_opts<B: RfMmio>(bus: &mut B, pulse_wcmn_reset: bool) {
    let phy = PhyId::PhyA1_5gLo;

    if pulse_wcmn_reset {
        // 1. Pulse `WCMN + 0x002c bit[1]` (`PHYA1` reset) while keeping `bit[3] == 0` (coupled DBS).
        let wcmn_rst = bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
        let base = wcmn_rst & !rfa_clk_regs::WCMN_PHYA_SBS_MODE_BIT;
        bus.write32(
            rfa_clk_regs::WCMN_PHY_SW_RESET,
            base | rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
        );
        bus.barrier();
        bus.delay_us(2);
        bus.write32(
            rfa_clk_regs::WCMN_PHY_SW_RESET,
            base & !rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
        );
        bus.barrier();
        bus.delay_us(1000);
    }

    // 2. Enable all 4 PHYRF -> IRON2G digital chains on `PHYA1`.
    enable_all_chains_for_rfa(bus, phy);

    // 3. Exact stock `rfBootSeq(PHYA1, mode=1, band=0)` (`+0x1d481c = 0x0c30_0000`, NO `+0x1d4834`).
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_0), 0x87a0_a074);
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_1), 0x75d7_4000);
    bus.write32(phy.reg(phy_regs::IRON2G_LINK_CFG_2), 0x1108_c000);
    bus.write32(phy.reg(phy_regs::IRON2G_LANE_EN), 0x00e0_0000);
    bus.write32(phy.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL), 0x03c0_0004);
    bus.write32(phy.reg(phy_regs::IRON2G_LANE_MODE), 0x0c30_0000);

    // 4. Re-commit CH0 RFA bus immediately prior to `+0x1c8004` chip ID readback.
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN), 0x0000_07ff);
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT), 0x0000_0001);
    bus.barrier();
    bus.delay_us(50);
}

/// Apply the strictly Zero-PA 5 GHz 160 MHz Baseband RX INI (`BB_INIT_0` RX subset + `BB_MODE col=5`
/// + `BB_POST` + post-INI RMWs) to `phy` (`PHYA0` or `PHYA1`).
///
/// Strictly omits `PCSS_PDMEM`, `TXTD`, `TXFD`, `PHYRF + 0x1a0148` TPC, and `+0x1a1b4c` clear.
pub fn apply_phya_5g_160_rx_bb_ini<B: RfMmio>(bus: &mut B, phy: PhyId) {
    apply_phya_5g_rx_bb_ini_for_bw(bus, phy, 160);
}

/// Apply stock 5 GHz baseband RX INI (`BB_INIT_0` + bandwidth-matched `BB_MODE` `col 2/3/4/5`
/// + `BB_POST` + `sec80` when `bw_mhz == 160` + post-INI RMWs) to `phy` (`PHYA0` or `PHYA1`).
///
/// Strictly omits `PCSS_PDMEM`, `TXTD`, `TXFD`, `PHYRF + 0x1a0148` TPC, and `+0x1a1b4c` clear.
pub fn apply_phya_5g_rx_bb_ini_for_bw<B: RfMmio>(bus: &mut B, phy: PhyId, bw_mhz: u16) {
    if phy.is_2g() {
        return;
    }
    let mut i = 0usize;
    while i < crate::phya_5g_160_ini::PHYA_5G_BB_INIT_RX_ONLY.len() {
        let (off, val) = crate::phya_5g_160_ini::PHYA_5G_BB_INIT_RX_ONLY[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    let bb_mode: &[(u32, u32)] = match bw_mhz {
        20 => crate::phya_5g_160_ini::PHYA_5G_BB_MODE_20M_RX_ONLY,
        40 => crate::phya_5g_160_ini::PHYA_5G_BB_MODE_40M_RX_ONLY,
        80 => crate::phya_5g_160_ini::PHYA_5G_BB_MODE_80M_RX_ONLY,
        _ => crate::phya_5g_160_ini::PHYA_5G_BB_MODE_160M_RX_ONLY,
    };
    i = 0;
    while i < bb_mode.len() {
        let (off, val) = bb_mode[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    i = 0;
    while i < crate::phya_5g_160_ini::PHYA_5G_BB_POST_RX_ONLY.len() {
        let (off, val) = crate::phya_5g_160_ini::PHYA_5G_BB_POST_RX_ONLY[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    // Stock `6540[12]` (`0x4b4fb578`, 12 regs): secondary-80 MHz segment RXTD AGC/CCA thresholds
    // (`+0x1295c8..+0x129610`), written exclusively to master `PHYA0` in 160 MHz mode.
    if phy == PhyId::PhyA0_5gHi && bw_mhz == 160 {
        i = 0;
        while i < crate::phya_5g_160_ini::PHYA_5G_BB_SEC80_AGC_CCA.len() {
            let (off, val) = crate::phya_5g_160_ini::PHYA_5G_BB_SEC80_AGC_CCA[i];
            bus.write32(phy.reg(off), val);
            i += 1;
        }
    }

    // Stock post-INI RX-safe RMWs (`0x4b374080..0x4b374160`, `0x4b374740`; strictly omitting TXTD
    // +0x088060 and `HcaHwComponentBbQca8074_reset` +0x1a0228 / +0x130388):
    // On 5 GHz QCN5054, `phyRegIni` sets `RXTD_BAND_MODE_CTRL` bit[8] for 20 MHz (`0x100`, cleared
    // for 40/80/160 MHz) and ORs `0x50` (`0x150/0x151` for 20 MHz, `0x50/0x51` for 40/80/160 MHz).
    let rxtd110 = bus.read32(phy.reg(phy_regs::RXTD_BAND_MODE_CTRL));
    let band_bit8 = if bw_mhz == 20 { 0x0000_0100u32 } else { 0 };
    bus.write32(
        phy.reg(phy_regs::RXTD_BAND_MODE_CTRL),
        (rxtd110 & 0x0000_0001) | band_bit8 | 0x0000_0050,
    );
    let robe_b8 = bus.read32(phy.reg(0x1200b8));
    bus.write32(phy.reg(0x1200b8), (robe_b8 & 0x3f00_0101) | (1 << 17));
    bus.write32(phy.reg(0x130020), 0x0000_fec2);
    let rxtd_140 = bus.read32(phy.reg(0x128140));
    bus.write32(phy.reg(0x128140), rxtd_140 & 0x07ff_ffff);

    // Stock `phySetRxfePerNrx` 4-chain RXTD gain/CCA parameters (`0x4b375960..0x4b375b04`).
    apply_phy_rxfe_per_nrx_4ch(bus, phy);
    bus.barrier();
}

/// Apply stock HK09 coupled `PHYA0` (`0x0c40_0000`, master AMPI/RXTD) + `PHYA1` (`0x0c60_0000`,
/// QCN5054 chains 4..7 = `rxChainMask 0xf0`) routing, Xbar, and slave forwarding registers
/// (`q6_fw.elf` `phySetRxChainMask 0x4b373b3c..0x4b373e10`, `PHYA_160a 0x4b460810[7]`,
/// `PHYA_normB 0x4b460be0[15]`, `PHYA1 + 0x1a0060 = 0x000c_0002`). Strictly Zero-PA safe.
pub fn apply_hk09_coupled_rx_chain_mask<B: RfMmio>(bus: &mut B, bw_mhz: u16, pri20_idx: u8) {
    let phya0 = PhyId::PhyA0_5gHi;
    let phya1 = PhyId::PhyA1_5gLo;
    let p20 = u32::from(pri20_idx & 0x07);
    let is_160 = bw_mhz == 160;

    let (df_a0, df_a1, xbar_a0, d8_a0, e0_a0, e8_a0) = if is_160 {
        (
            0x03u32,
            0x03u32,
            0x0023_76acu32,
            0x0c00_1023u32,
            0x0000_0033u32,
            0x0800_3003u32,
        )
    } else {
        (
            0x0fu32,
            0x0fu32,
            0x0068_8facu32,
            0x0400_000fu32,
            0x0400_000fu32,
            0x0400_0000u32,
        )
    };

    // 1. `PHYRF + 0x1a007c` (`bits[23:16]`): `0xf0` on master `PHYA0`, `0x0f` on slave `PHYA1`.
    let a0_7c = bus.read32(phya0.reg(phy_regs::PHYRF_RX_CHAIN_MASK));
    bus.write32(
        phya0.reg(phy_regs::PHYRF_RX_CHAIN_MASK),
        (a0_7c & 0xff00_0707) | (0xf0u32 << 16),
    );
    let a1_7c = bus.read32(phya1.reg(phy_regs::PHYRF_RX_CHAIN_MASK));
    bus.write32(
        phya1.reg(phy_regs::PHYRF_RX_CHAIN_MASK),
        (a1_7c & 0xff00_0707) | (0x0fu32 << 16),
    );

    // 2. `DEMFRONT + 0x130498` & `RXTD + 0x128050`:
    //    Stock `phySetRxChainMask` (`0x4b373c70..0x4b373d54`, `PHYA_normB[15] w1 = 0x0f`): on
    //    `bw < 160` (`!is_160`), `w1 & 0xf0 == 0` so `PHYA1 + 0x130498[19:16]` is NOT enabled
    //    (only `pri20` bits `[10:8]` are updated on `PHYA1` to match `phySetPri20Chan`).
    let a0_df = bus.read32(phya0.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20));
    bus.write32(
        phya0.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20),
        (a0_df & 0x0100_0007) | (df_a0 << 16) | (p20 << 8),
    );
    let a1_df = bus.read32(phya1.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20));
    if is_160 {
        bus.write32(
            phya1.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20),
            (a1_df & 0x0100_0007) | (df_a1 << 16) | (p20 << 8),
        );
    } else {
        bus.write32(
            phya1.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20),
            (a1_df & !0x0000_0700) | (p20 << 8),
        );
    }
    let a0_50 = bus.read32(phya0.reg(phy_regs::RXTD_PRI20_CHAN));
    bus.write32(
        phya0.reg(phy_regs::RXTD_PRI20_CHAN),
        (a0_50 & !0x7u32) | p20,
    );
    let a1_50 = bus.read32(phya1.reg(phy_regs::RXTD_PRI20_CHAN));
    bus.write32(
        phya1.reg(phy_regs::RXTD_PRI20_CHAN),
        (a1_50 & !0x7u32) | p20,
    );

    // 3. `RXTD` active/NFCal chain masks (`+0x1282d8/+e0/+e8`):
    //    - Stock `phySetRxChainMask` (`0x4b373ca4..0x4b373ce8`): on `bw < 160` (`!is_160`), write
    //      `+0x1282d8/+e0/+e8` ONLY to master `PHYA0` (all 4 `PHYA1` chains are Xbar-routed into
    //      `PHYA0`). On `160 MHz` (`is_160`), keep both `PHYA0` and `PHYA1` programmed.
    bus.write32(phya0.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK), d8_a0);
    bus.write32(phya0.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A), e0_a0);
    bus.write32(phya0.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_B), e8_a0);
    if is_160 {
        bus.write32(phya1.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK), d8_a0);
        bus.write32(phya1.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A), e0_a0);
        bus.write32(phya1.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_B), e8_a0);
    }

    // 4. `PHYRF` Xbar routing (`+0x1a0138`, `+0x1a0140`) — exact stock `phySetTxRxChainMask`
    //    (`0x4b373f04..0x4b373f50`): write `xbar_a0 = 0x0023_76ac` ONLY to master `PHYA0`!
    //    NEVER overwrite `PHYA1 + 0x1a0138/+0x1a0140` with 2.4 GHz `0x0688` (`#454` Bug 2).
    let a0_138 = bus.read32(phya0.reg(phy_regs::PHYRF_CHAIN_ADC_MAP));
    bus.write32(
        phya0.reg(phy_regs::PHYRF_CHAIN_ADC_MAP),
        (a0_138 & 0xff00_0000) | xbar_a0,
    );
    let a0_140 = bus.read32(phya0.reg(phy_regs::PHYRF_RX_CHAIN_RF_MAP));
    bus.write32(
        phya0.reg(phy_regs::PHYRF_RX_CHAIN_RF_MAP),
        (a0_140 & 0x0000_0001) | (xbar_a0 << 1),
    );

    // 5. Slave coupled RX bus enable on `PHYA1 + 0x1a0060` (`0x4b373d60..0x4b373e0c`: `0x000c_0002`
    //    when `rxChainMask == 0xf0` — forwards `PHYA1` QCN5054 ADC samples to `PHYA0` RXTD!).
    let a1_60 = bus.read32(phya1.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL));
    let a1_60_s1 = (a1_60 & 0x000f_0300) | (1 << 1);
    let a1_60_s2 = a1_60_s1 & 0x000f_0003;
    let a1_60_final = (a1_60_s2 & 0x0000_0303) | 0x000c_0000;
    bus.write32(phya1.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL), a1_60_final);

    // 5b. Stock `phySetClockRate` (`q6_fw.elf 0x4b3741a0`, `case 0` = normal full-rate;
    //     `0x085e`/`0x0012_0002` in `case 2` is 10 MHz half-rate which froze `PHYA0` CCA at `0x8080_8000`!):
    //     - Clear `PCSS_GLOBAL_CONFIG_L bits[1:0]` (`&= 0x3ffc`) on BOTH `PHYA0` & `PHYA1` for ALL
    //       bandwidths (`20/40/80/160 MHz`), preserving full-rate `0x0bdc` (`-> 0x0fdc` with M3
    //       `CF_ACTIVE`) and `PHYRF_MODE_CTRL = 0x0036_0006`.
    //     - Stock `phyRegIni` (`0x4b374538..0x4b3746f4`, `rxChainMask == 0xf0` HK09 4x4):
    //       `PHYA0 + 0x1284b8 = 0x003f_fc06`, `PHYA1 + 0x1284b8 = 0x013f_fc06` for ALL bandwidths,
    //       plus `PHYA0 + 0x1295c8 = 0x00ff_fc06` (secondary-80M on master `PHYA0` only) on 160 MHz.
    let p0 = bus.read32(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
    bus.write32(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), p0 & 0x0000_3ffc);
    let p1 = bus.read32(phya1.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
    bus.write32(phya1.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), p1 & 0x0000_3ffc);

    bus.write32(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN), 0x003f_fc06);
    // Stock `phyRegIni` (`0x4b374568..0x4b374618`): `PHYA1 + 0x1284b8 = 0x013f_fc06` is ONLY for
    // `bw >= 3` (160 MHz); on `bw < 3` (20/40/80 MHz), stock writes `0x003f_fc06` (`0x4b4fb4a8`).
    bus.write32(
        phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN),
        if is_160 { 0x013f_fc06 } else { 0x003f_fc06 },
    );
    if is_160 {
        bus.write32(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN_SEC80), 0x00ff_fc06);
    }

    // 6. Unmask `PHYRF` RX/RF interface (`+0x1a0090 &= 0x3fff`) & cal gate (`+0x1a1978`) on BOTH.
    let a0_90 = bus.read32(phya0.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
    bus.write32(
        phya0.reg(phy_regs::PHYRF_SW_PHY_ON_STAT),
        a0_90 & 0x0000_3fff,
    );
    let a0_978 = bus.read32(phya0.reg(phy_regs::PHYRF_CAL_RX_GATE));
    bus.write32(phya0.reg(phy_regs::PHYRF_CAL_RX_GATE), a0_978 & 0x7ffb_ffff);
    let a1_90 = bus.read32(phya1.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
    bus.write32(
        phya1.reg(phy_regs::PHYRF_SW_PHY_ON_STAT),
        a1_90 & 0x0000_3fff,
    );
    let a1_978 = bus.read32(phya1.reg(phy_regs::PHYRF_CAL_RX_GATE));
    bus.write32(phya1.reg(phy_regs::PHYRF_CAL_RX_GATE), a1_978 & 0x7ffb_ffff);
    bus.barrier();
}

/// Apply the strictly Zero-PA 5 GHz 160 MHz QCN5054 RFA RX INI (`RFA_5G_COLD_v210` RX subset +
/// `RFA_5G_RXGAIN_DB_LUT` + `RFA_5G_COMMON col=4` + `RFA_5G_BW` RX Gain LUT SRAMs + `RFA_5G_FE`)
/// exclusively to **`PHYA1` (`0x0c60_0000`)**.
pub fn apply_phya1_5g_160_rx_rfa_ini<B: RfMmio>(bus: &mut B, bw_mhz: u16) {
    let phy = PhyId::PhyA1_5gLo;

    // 1. Pre-INI guard (`0x4b3a36b4`): clear per-chain RF SRAM mux (`+0x1e0088 + ch*0x8000 = 0`).
    let mut ch = 0u8;
    while ch < CHAINS_PER_PHY {
        if let Ok(reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, ch) {
            bus.write32(reg, 0x0000_0000);
        }
        ch += 1;
    }

    // 2. Global QCN5054 5 GHz Synth0/Synth1 VCO, PLL bias & FEM LUT (`+0x1d4080..8c = 0x0412_2200`).
    let mut i = 0usize;
    while i < crate::phya_5g_160_ini::RFA_5G_COLD_GLOBAL_RX_ONLY.len() {
        let (off, val) = crate::phya_5g_160_ini::RFA_5G_COLD_GLOBAL_RX_ONLY[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }

    // 3. Broadcast RX-only per-chain cold config, zero RXDCO SRAM, load 5G RX Gain dB LUT
    //    (`+0x1e5c00..+0x1e5efc`), common-160M RXBB filters, and 5G RX LNA/TIA/PGA Gain LUT
    //    (`+0x1e5000..+0x1e55fc`, `+0x1e0080 = 0x003f_8000`, `+0x1e0084 = 0xbff4_0000`).
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_000f);
    i = 0;
    while i < crate::phya_5g_160_ini::RFA_5G_COLD_CH_RX_ONLY.len() {
        let (off, val) = crate::phya_5g_160_ini::RFA_5G_COLD_CH_RX_ONLY[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }

    let mut w = 0u32;
    while w < 1024 {
        bus.write32(
            phy.reg(phy_regs::IRON2G_CH_RXDCO_LUT_BASE + w * 4),
            RxdcoLut::MIDSCALE_WORD,
        );
        w += 1;
    }
    let mut z = 0u32;
    while z < 256 {
        bus.write32(phy.reg(phy_regs::IRON2G_CH_RXGAIN_ZERO_BASE + z * 4), 0);
        z += 1;
    }

    let mut bank = 0u32;
    while bank < 3 {
        let mut idx = 0usize;
        while idx < 64 {
            let word_idx = bank * 64 + (idx as u32);
            bus.write32(
                phy.reg(phy_regs::IRON2G_CH_RXGAIN_DB_LUT_BASE + word_idx * 4),
                crate::phya_5g_160_ini::RFA_5G_RXGAIN_DB_LUT_BANK64[idx],
            );
            idx += 1;
        }
        bank += 1;
    }

    let rfa_common: &[(u32, u32)] = match bw_mhz {
        20 => crate::phya_5g_160_ini::RFA_5G_COMMON_20M_CH,
        40 => crate::phya_5g_160_ini::RFA_5G_COMMON_40M_CH,
        80 => crate::phya_5g_160_ini::RFA_5G_COMMON_80M_CH,
        _ => crate::phya_5g_160_ini::RFA_5G_COMMON_160M_CH,
    };
    i = 0;
    while i < rfa_common.len() {
        let (off, val) = rfa_common[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    // Stock `rfaConfig` (`0x4b3a35c0..0x4b3a3630`) + `RFA_5G_FE` (`0x4b4ede88`, `r23 = r22 + 3`):
    // cols 3/4/5 = `0xb040_0000` (20M), `0xc040_0000` (40M), `0xd040_0000` (80/160M).
    let fe_bw_val = match bw_mhz {
        40 => phy_regs::IRON2G_5G_RX_FE_BW_40M,
        80 => phy_regs::IRON2G_5G_RX_FE_BW_80M,
        160 => phy_regs::IRON2G_5G_RX_FE_BW_160M,
        _ => phy_regs::IRON2G_5G_RX_FE_BW_20M,
    };
    bus.write32(phy.reg(phy_regs::IRON2G_CH_RX_FE_BW), fe_bw_val);

    // Broadcast 5G RX Gain LUT SRAM (`5G_4b4ec610`: col 0 = 20 MHz, col 1/2 = 40/80/160 MHz),
    // followed by rows 385..386 (`+0x1e0080 = 0x003f_8000`, `+0x1e0084 = 0xbff4_0000`) in exact
    // stock order.
    let gain_lut = if bw_mhz == 20 {
        &crate::phya_5g_160_ini::RFA_5G_RXGAIN_20M_LUT_BANK128
    } else {
        &crate::phya_5g_160_ini::RFA_5G_RXGAIN_160M_LUT_BANK128
    };
    let mut gbank = 0u32;
    while gbank < 3 {
        let mut idx = 0usize;
        while idx < 128 {
            let word_idx = gbank * 128 + (idx as u32);
            bus.write32(
                phy.reg(phy_regs::IRON2G_CH_RXGAIN_20M_LUT_BASE + word_idx * 4),
                gain_lut[idx],
            );
            idx += 1;
        }
        gbank += 1;
    }
    bus.write32(phy.reg(phy_regs::IRON2G_CH_RX_GAIN_IDX), 0x003f_8000);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_RX_GAIN_CTRL), 0xbff4_0000);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_0000);

    // 4. Write per-chain `+0x1e0024..+0x1f8024 = 0xf092` (`5G_COLD` rows 128..131).
    let mut bch = 0u8;
    while bch < CHAINS_PER_PHY {
        if let Ok(bias_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_BIAS_24, bch) {
            bus.write32(bias_reg, 0x0000_f092);
        }
        bch += 1;
    }

    // 5. Post-INI release (`0x4b3a3698`): restore per-chain SRAM mux to HW access (`0x8000`).
    ch = 0;
    while ch < CHAINS_PER_PHY {
        if let Ok(reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RXDCO_MUX, ch) {
            bus.write32(reg, RxdcoLut::MUX_HW_ACCESS_BIT);
        }
        ch += 1;
    }
    bus.barrier();
}

/// Apply stock `POST_SYNTH_5G` (`0x4b4ee0c0`/`0x4b4ee180`) bridge commit on `PHYA1` (`0x0c60_0000`).
pub fn apply_phya1_5g_post_synth<B: RfMmio>(bus: &mut B) {
    let phy = PhyId::PhyA1_5gLo;
    let mut i = 0usize;
    while i < crate::phya_5g_160_ini::RFA_5G_POST_SYNTH.len() {
        let (off, val) = crate::phya_5g_160_ini::RFA_5G_POST_SYNTH[i];
        bus.write32(phy.reg(off), val);
        i += 1;
    }
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN), 0x0000_07ff);
    bus.write32(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT), 0x0000_0001);
    bus.barrier();
    bus.delay_us(50);
}

/// Zero-PA Passive RX-only 5 GHz 160 MHz bring-up for **HK09 (`BDF[+0x3a] == 0x92`, QNAP 301w)**:
///
/// 1. Wakes `PHYA1` (`0x0c60_0000`, QCN5054) via [`hk09_phya1_rf_boot_wake`] and reads `PHYA1 + 0x1c8004`.
/// 2. Applies exact stock 5 GHz 160 MHz Zero-PA BB RX INI to **BOTH `PHYA0` (`0x0c40_0000`, master
///    `AMPI` bridge to `WMAC0`) and `PHYA1` (`0x0c60_0000`, chains 4..7)** via [`apply_phya_5g_160_rx_bb_ini`].
/// 3. Applies QCN5054 5 GHz 160 MHz Zero-PA RFA RX INI exclusively to **`PHYA1`** via
///    [`apply_phya1_5g_160_rx_rfa_ini`].
/// 4. Tunes QCN5054 synthesizer on **`PHYA1`** to `freq_mhz` (e.g. `center1 = 5250 MHz` for ch 36 / 160 MHz)
///    and commits [`apply_phya1_5g_post_synth`].
/// 5. Bypasses DPD on `PHYA0` & `PHYA1`, applies `apply_rfa_support_rx_ini` on `PHYA1`, runs
///    `RXDCO` + `NFCal` on `PHYA1`.
///
/// **HARD SAFETY GUARANTEE**: ZERO `WMAC2`, ZERO `PCSS_PDMEM`, ZERO `TXTD`/`TXFD`, ZERO TX PA
/// (`+0x1a1b4c` stays muted, ZERO `+0x1e1300..+0x1e137c` or `+0x1e1040..+0x1e105c` writes).
pub fn bring_up_hk09_5g_phya1_rx_only_with_params<B: RfMmio>(
    bus: &mut B,
    freq_mhz: u16,
    bw_mhz: u16,
    rx_chain_mask: u8,
    tpc_agc: BdfTpcAgcParams,
) -> RfCalResult<RxOnlyBringUpReport> {
    bring_up_hk09_5g_phya1_rx_only_on_channel(bus, freq_mhz, bw_mhz, 0, rx_chain_mask, tpc_agc)
}

/// Select the primary 20 MHz segment on both PHYs before enabling reception.
pub fn bring_up_hk09_5g_phya1_rx_only_on_channel<B: RfMmio>(
    bus: &mut B,
    freq_mhz: u16,
    bw_mhz: u16,
    pri20_idx: u8,
    rx_chain_mask: u8,
    tpc_agc: BdfTpcAgcParams,
) -> RfCalResult<RxOnlyBringUpReport> {
    if rx_chain_mask == 0 || (rx_chain_mask & !0x0f) != 0 {
        return Err(RfCalError::InvalidChainMask(rx_chain_mask));
    }

    let phya0 = PhyId::PhyA0_5gHi;
    let phya1 = PhyId::PhyA1_5gLo;

    // Avoid re-pulsing `WCMN + 0x002c bit[1]` if `PHYA1` is already awake (protects live M3).
    // `PHYRF_CH_RFA_BUS_COMMIT` (`+0x1b3250`) is a self-clearing strobe (`read32 == 0`), so check
    // ONLY `WCMN_PHY_SW_RESET` (`#321`/`#322`).
    let wcmn_now = bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
    let already_awake = (wcmn_now & rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT) == 0;
    hk09_phya1_rf_boot_wake_opts(bus, !already_awake);
    let chip_id = RfChipId::read_from_hw(bus, phya1)?;

    // Initialize `ZINC_RFA_CMN` `WL_ADC` analog slices for clocked `PHYA0` & `PHYA1`.
    ZincRfaClocks::init_wl_adc_for_phy(bus, phya0);
    ZincRfaClocks::init_wl_adc_for_phy(bus, phya1);

    // Stock `ini_walker` (`0x4b3d0968`): broadcast bandwidth-matched 5 GHz BB INI to BOTH `PHYA0` & `PHYA1`.
    apply_phya_5g_rx_bb_ini_for_bw(bus, phya0, bw_mhz);
    apply_phya_5g_rx_bb_ini_for_bw(bus, phya1, bw_mhz);

    // Stock `phyRfaIni` (`0x4b3edaec`): QCN5054 RFA INI goes EXCLUSIVELY to `PHYA1`.
    apply_phya1_5g_160_rx_rfa_ini(bus, bw_mhz);

    // Stock `q6_fw.elf` `tbl6 @ 0x4b45b460` (`[5210, 5290, 5530, 5610, 5775, 5855]`) +
    // `set_synth_channel` (`0x4b3b95e0..0x4b3b963c`): QCN5054 160 MHz (`bw == 3`, `+0x1d418c =
    // 0xb400_0000`) is a dual-80 MHz synthesizer (`Synth0 = pri80` e.g. `5210 MHz`, `Synth1 =
    // sec80` e.g. `5290 MHz`), NOT single-center `5250+5250` (which shifts ch 36 5180 MHz to
    // -70 MHz outside Synth0's +/-40 MHz RXBB passband!).
    let (synth_freq1, synth_freq2) = if bw_mhz == 160 {
        match freq_mhz {
            5250 | 5210 => (5210u16, 5290u16),
            5570 | 5530 => (5530u16, 5610u16),
            5815 | 5775 => (5775u16, 5855u16),
            f if f >= 5040 => (f.saturating_sub(40), f.saturating_add(40)),
            f => (f, f),
        }
    } else {
        (freq_mhz, 0u16)
    };
    let bw_enum = ChannelBandwidth::from_mhz(bw_mhz)?;
    let pll = set_synth_channel_ex(
        bus,
        phya1,
        synth_freq1,
        synth_freq2,
        bw_enum,
        rx_chain_mask,
        false,
    )?;
    apply_phya1_5g_post_synth(bus);

    DpdController::bypass_all_chains(bus, phya0)?;
    DpdController::bypass_all_chains(bus, phya1)?;
    // Stock `phyLoadRfaSupportIni_qca8704` (`0x4b3a2a20..0x4b3a2a84`, `0x4b4e4ca8`) applies digital
    // RXTD EDCCA (`+0x1280e8/ec/f0`) and digital PHYRF support regs (`+0x1a1964/70/80`,
    // `+0x1b3190..bf190`) to BOTH `PHYA0` and `PHYA1` (zero `PHYA0` RFA writes!), followed by
    // stock `phyReset` tail EDCCA finalization (`0x4b375054..0x4b375148`):
    // `+0x1280e8 = 0x0007_c013`, `+0x1280f0 = 0x209c_402a` on BOTH `PHYA0` and `PHYA1`.
    apply_rfa_support_rx_ini(bus, phya0);
    apply_rfa_support_rx_ini(bus, phya1);
    for target_phy in [phya0, phya1] {
        bus.write32(target_phy.reg(phy_regs::RXTD_EDCCA_THR_0), 0x0007_c013);
        bus.write32(target_phy.reg(phy_regs::RXTD_EDCCA_THR_2), 0x209c_402a);
    }

    // Preserve stock 5 GHz `BB_POST` (`0x4b4fcd28`) packet-detect RSSI threshold word.
    bus.write32(phya0.reg(phy_regs::RXTD_RSSI_THR_L), 0x0c88_0a14);
    bus.write32(phya1.reg(phy_regs::RXTD_RSSI_THR_L), 0x0c88_0a14);

    // Stock HK09 coupled `phySetRxChainMask` + `phySetXbar` (`0x0023_76ac` 160M / `0x0068_8fac`
    // 20/40/80M, `PHYA1 + 0x1a0060 = 0x000c_0002`) + post-RFA BB config on BOTH `PHYA0` & `PHYA1`.
    apply_hk09_coupled_rx_chain_mask(bus, bw_mhz, pri20_idx);
    apply_post_rfa_rx_bb_config(bus, phya0, synth_freq1, rx_chain_mask);
    apply_post_rfa_rx_bb_config(bus, phya1, synth_freq1, rx_chain_mask);
    // Preserve stock `phyRegIni` (`0x4b374568..0x4b374618`) `PHYA1 + 0x1284b8 = 0x003f_fc06` on
    // `bw < 160` (20/40/80 MHz); `0x013f_fc06` is exclusively 160 MHz (`bw >= 3`).
    if bw_mhz < 160 {
        bus.write32(phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN), 0x003f_fc06);
    }

    // `0.4rx5b` (`#206`/`#207`): `apply_phya1_5g_160_rx_rfa_ini` already seeded all 1024 RXDCO
    // LUT entries on all 4 chains via broadcast (`+0x1d4008 = 0x0f`) to offset-binary mid-scale
    // zero DC offset (`0x0002_0100`, `I=256, Q=256`). Skip live `DO_CALIBRATE` here so `VDEV_START`
    // stays strictly on the silicon-proven `0.4rx4` RFA bus while unfreezing CCA cleanly.
    // Strictly cap coupled NFCal polls at `200` per pass (with early-exit if Pass 1 times out)
    // so `WMI_VDEV_START` completes in `< 50 ms` and NEVER hits Linux `ath11k`'s 1s `-110` timeout!
    let rxdco_cal_polls = 0u32;
    let (_nf_done, _ch_nf, latched_nf) =
        AgcAniController::trigger_and_latch_nf_cal_coupled(bus, phya0, phya1, 200);
    bus.barrier();

    Ok(RxOnlyBringUpReport {
        chip_id,
        pll,
        rssi_thresholds: tpc_agc.rssi_thresholds,
        rxdco_cal_polls,
        latched_nf,
    })
}

/// Convenience wrapper for [`bring_up_hk09_5g_phya1_rx_only_with_params`] taking an optional BDF.
pub fn bring_up_hk09_5g_phya1_rx_only<B: RfMmio>(
    bus: &mut B,
    freq_mhz: u16,
    bw_mhz: u16,
    rx_chain_mask: u8,
    bdf_opt: Option<&BdfImage<'_>>,
) -> RfCalResult<RxOnlyBringUpReport> {
    if rx_chain_mask == 0 || (rx_chain_mask & !0x0f) != 0 {
        return Err(RfCalError::InvalidChainMask(rx_chain_mask));
    }
    let tpc_agc = match bdf_opt {
        Some(bdf) => BdfTpcAgcParams::from_bdf(bdf, PhyId::PhyA1_5gLo)?,
        None => BdfTpcAgcParams::conservative_defaults(rx_chain_mask),
    };
    bring_up_hk09_5g_phya1_rx_only_with_params(bus, freq_mhz, bw_mhz, rx_chain_mask, tpc_agc)
}

/// Zero-PA Passive RX-only RF/PHY bring-up for IPQ8074 DBS (`docs/ipq8074-safe-rx-tx-re.md` Sec 2.1 & Sec 9):
///
/// 1. Wakes the `PHYRF <-> IRON2G` link via [`dbs_safe_rfa_wake`] (NO `+0x1d430c bit[16]` hijack).
/// 2. Reads & validates external RFIC chip ID from `phyBase + 0x1c8004`.
/// 3. On `PHYB` (2.4 GHz QCN5024), loads the strictly Zero-PA Baseband RX INI
///    ([`apply_phyb_2g_rx_bb_ini`]) and QCN5024 RFA RX/PLL/Gain-LUT INI
///    ([`apply_phyb_2g_rx_rfa_ini`]).
/// 4. Tunes the RF synthesizer via [`set_synth_channel`] and runs [`apply_phyb_2g_post_synth`].
/// 5. Bypasses DPD on all 4 chains (`WFAX_PHYRF_PAPRD_CTRL_L_B0 bit[0] = 0`).
/// 6. Applies `phyRegRfaSupportIni` RXTD/PHYRF front-end registers (`+0x1280e8/ec/f0`,
///    `+0x1a1964/70/80`, `+0x1b3190..bf190`) and per-chain `IRON2G_CH_RX_FE_BW` (`+0x1e0868`).
/// 7. Runs hardware-autonomous `RXDCO` calibration (`+0x1a1940 bit[6]`) and triggers real hardware
///    `NFCal` (`+0x128188 bit[8]`, `+0x128480 = 1`, reads `+0x12c078..+0x12f078`).
///
/// **HARD SAFETY GUARANTEE**: NEVER touches `TXTD` (`+0x88090/+98/+cc`), NEVER touches `TXFD`,
/// NEVER clears `PHYRF + 0x1a1b4c` TX PA mute, NEVER enables `TXPCU`, NEVER touches `PHYA1`/`WMAC2`/
/// `PCSS_PDMEM`. Zero RF TX power, zero PA draw.
pub fn bring_up_phy_rx_only<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq_mhz: u16,
    bw_mhz: u16,
    rx_chain_mask: u8,
    bdf_opt: Option<&BdfImage<'_>>,
) -> RfCalResult<RxOnlyBringUpReport> {
    if rx_chain_mask == 0 || (rx_chain_mask & !0x0f) != 0 {
        return Err(RfCalError::InvalidChainMask(rx_chain_mask));
    }

    let tpc_agc = match bdf_opt {
        Some(bdf) => BdfTpcAgcParams::from_bdf(bdf, phy)?,
        None => BdfTpcAgcParams::conservative_defaults(rx_chain_mask),
    };
    bring_up_phy_rx_only_with_params(bus, phy, freq_mhz, bw_mhz, rx_chain_mask, tpc_agc)
}

/// Zero-allocation variant of [`bring_up_phy_rx_only`] using pre-parsed [`BdfTpcAgcParams`]
/// cached once at boot (eliminates repeated 128 KiB BDF DDR parsing and heap `Vec` churn
/// on every `WMI_VDEV_START` / channel switch).
pub fn bring_up_phy_rx_only_with_params<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    freq_mhz: u16,
    bw_mhz: u16,
    rx_chain_mask: u8,
    tpc_agc: BdfTpcAgcParams,
) -> RfCalResult<RxOnlyBringUpReport> {
    if rx_chain_mask == 0 || (rx_chain_mask & !0x0f) != 0 {
        return Err(RfCalError::InvalidChainMask(rx_chain_mask));
    }

    // Avoid re-pulsing `WCMN + 0x002c` if `phy` is already awake (prevents wiping live M3 PCSS!).
    // `PHYRF_CH_RFA_BUS_COMMIT` (`+0x1b3250`) is a self-clearing strobe (`read32 == 0`), so check
    // ONLY `WCMN_PHY_SW_RESET` (`#321`/`#322`).
    let wcmn_now = bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
    let rst_bit = match phy {
        PhyId::PhyA0_5gHi => rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT,
        PhyId::PhyB_2g => rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT,
        PhyId::PhyA1_5gLo => rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
    };
    let already_awake = (wcmn_now & rst_bit) == 0;
    dbs_safe_rfa_wake_opts(bus, phy, !already_awake);
    let chip_id = RfChipId::read_from_hw(bus, phy)?;

    // Initialize `ZINC_RFA_CMN` `WL_ADC` analog slices for this clocked PHY and safely lock
    // `PMM_PLL_B` (`0x0cb7_01c8`) on `PHYB` without ever gating `0x0cb8_4008 bit[18]`.
    ZincRfaClocks::init_wl_adc_for_phy(bus, phy);
    if phy.is_2g() {
        let _ = ZincRfaClocks::enable_and_lock_phyb_pll_b_safe(
            bus,
            rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
        );
        apply_phyb_2g_rx_bb_ini(bus, phy);
        apply_phyb_2g_rx_rfa_ini(bus, phy);
    }

    let pll = set_synth_channel(bus, phy, freq_mhz, bw_mhz, rx_chain_mask)?;
    if phy.is_2g() {
        apply_phyb_2g_post_synth(bus, phy);
    }

    DpdController::bypass_all_chains(bus, phy)?;
    apply_rfa_support_rx_ini(bus, phy);

    // Program per-chain `IRON2G` RX baseband filter / ADC bandwidth (`rf_2g_fe 0x4b4eb068` /
    // `rf_5g_fe 0x4b4ede88`: `+0x1e0868 + ch*0x8000` inside clocked `IRON2G` chain aperture).
    let fe_bw_val = match bw_mhz {
        40 => phy_regs::IRON2G_RX_FE_BW_40M,
        80 => phy_regs::IRON2G_RX_FE_BW_80M,
        160 => phy_regs::IRON2G_RX_FE_BW_160M,
        _ => phy_regs::IRON2G_RX_FE_BW_20M,
    };
    let mut fe_ch = 0u8;
    while fe_ch < CHAINS_PER_PHY {
        if let Ok(fe_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RX_FE_BW, fe_ch) {
            bus.write32(fe_reg, fe_bw_val);
        }
        fe_ch += 1;
    }

    if phy.is_2g() {
        // Preserve stock 2.4 GHz `BB_POST` (`0x4b4fcd28`) packet-detect RSSI threshold word.
        bus.write32(phy.reg(phy_regs::RXTD_RSSI_THR_L), 0x0c88_0a14);
    } else {
        AgcAniController::write_rssi_thresholds(bus, phy, tpc_agc.rssi_thresholds);
    }

    // Program stock `phySetRxChainMask` (`+0x1a007c`, `+0x1282d8/e0/e8`, `+0x130498`, `+0x128050`,
    // `+0x1a0138/140`, `+0x1a0090`, `+0x1a1978`) and post-RFA IRON/RXTD/ROBE/DEMFRONT BB finalize.
    apply_phy_rx_chain_mask(bus, phy, rx_chain_mask, 0);
    apply_post_rfa_rx_bb_config(bus, phy, freq_mhz, rx_chain_mask);

    // `0.4rx5b` (`#206`/`#207`): `apply_phyb_2g_rx_rfa_ini` already seeded all 1024 RXDCO LUT
    // entries on all 4 chains via broadcast (`+0x1d4008 = 0x0f`) to offset-binary mid-scale
    // zero DC offset (`0x0002_0100`, `I=256, Q=256`). Skip live `DO_CALIBRATE` / per-chain
    // `+0x1e4000` loops on `PHYB` so `VDEV_START` never stalls the QCN5024 RFA AHB bridge!
    let rxdco_cal_polls = 0u32;
    let (_nf_done, _ch_nf, latched_nf) = AgcAniController::trigger_and_latch_nf_cal(bus, phy, 200);
    bus.barrier();

    Ok(RxOnlyBringUpReport {
        chip_id,
        pll,
        rssi_thresholds: if phy.is_2g() {
            AgcAniController::unpack_rssi_thresholds(0x0c88_0a14)
        } else {
            tpc_agc.rssi_thresholds
        },
        rxdco_cal_polls,
        latched_nf,
    })
}

/// Non-destructive live hardware readback snapshot of a PHY's RF/PLL/PHYRF/RXTD passive-RX state,
/// exported via `pdev_stats` X-ray telemetry on live routers without requiring `/dev/mem`.
///
/// Strictly reads ONLY verified-clocked `PHYA0` (`0x0c40_0000`) / `PHYB` (`0x0c80_0000`) /
/// `WCMN` (`0x0cb5_002c`) / `PMM` (`0x0cb7_01c4`) registers — NEVER `PHYA1` (`0x0c60_0000`)
/// and NEVER M3 `PCSS_PDMEM` (`+0x0000..+0x7ffff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RxPhyXraySnapshot {
    /// Live `phy + 0x1c8004` (`IRON2G_RFA_CHIP_ID`).
    pub chip_id_raw: u32,
    /// Live `phy + 0x1d4080` (`IRON2G_DBS_LANE_MUX_0`: `0x0012_2203` 5G / `0x0412_2200` 2.4G).
    pub dbs_lane_mux0: u32,
    /// Live `WCMN + 0x002c` (`0x0cb5_002c` PHY SW reset & DBS/SBS mode).
    pub wcmn_phy_sw_reset: u32,
    /// Live `PMM + 0x01c4` (`0x0cb7_01c4` `PLL_A` ctl/stat, `bit[31]` = locked).
    pub pmm_pll_a_stat: u32,
    /// Live `phy + 0x1a007c` (`PHYRF_RX_CHAIN_MASK`: active RX chain mask in `bits[23:16]`).
    pub phyrf_rx_chain_mask: u32,
    /// Live `phy + 0x1d4188` (`IRON2G_SYNTH_CHAN_CFG`: tuned channel index & chain mask).
    pub synth_chan_cfg: u32,
    /// Live `phy + 0x1a1b4c` (`PHYRF_PAPRD_ABORT_CTRL`: non-zero confirms TX PA muted).
    pub phyrf_pa_abort_ctrl: u32,
    /// Live `phy + 0x1280d0` (`RXTD_RSSI_THR_L`).
    pub rxtd_rssi_thr: u32,
    /// Live `phy + 0x1282d8` (`RXTD_NFCAL_LOAD`).
    pub rxtd_nfcal_load: u32,
    /// Live `phy + 0x1282e0` (`RXTD_NFCAL_MEASURED`).
    pub rxtd_nfcal_measured: u32,
    /// Live `phy + 0x1b3250` (`PHYRF_CH_RFA_BUS_COMMIT`).
    pub phyrf_rfa_bus_commit: u32,
    /// Live `phy + 0x1d430c` (`IRON2G_WL_RFA_CTRL`, `bit[16] == 0` confirms no SW serial hijack).
    pub wl_rfa_ctrl: u32,
    /// Live `phy + 0x1d6024` (`IRON2G_SYNTH0_PLL_STAT`, `bit[14]` = `0x4000` PLL locked).
    pub synth0_pll_stat: u32,
    /// Live `phy + 0x1d4114` (`IRON2G_RFA_SYNTH_STATUS`).
    pub rfa_synth_status: u32,
    /// Live `phy + 0x080000` (`WFAX_PCSS_GLOBAL_CONFIG_L`, `0x09c0` 2.4 GHz 20 MHz).
    pub pcss_global_cfg: u32,
    /// Live `phy + 0x128040` (`RXTD_GLOBAL_CTRL`, `0x0100` un-halted).
    pub rxtd_global_ctrl: u32,
    /// Live `phy + 0x128198` (`RXTD_CCA_CTRL`).
    pub rxtd_cca_ctrl: u32,
    /// Live `phy + 0x128498` (`RXTD_AGC_SNAP0` live AGC/CCA state).
    pub rxtd_agc_snap0: u32,
    /// Live `phy + 0x128480` (`RXTD_NFCAL_START`, `bit[0] == 0` done).
    pub rxtd_nfcal_start: u32,
    /// Live `phy + 0x12c078` (`RXTD_CH0_NFCAL_MEASURED`, `bits[9:0]` signed 10-bit NF).
    pub rxtd_ch0_nf_measured: u32,
    /// Live `phy + 0x12d078` (`RXTD_CH1_NFCAL_MEASURED`, `bits[9:0]` signed 10-bit NF).
    pub rxtd_ch1_nf_measured: u32,
    /// Live `phy + 0x1e0004` (`IRON2G_CH0_SYNTH_EN`, `1` = RF chain 0 ungated).
    pub ch0_synth_en: u32,
    /// Live `phy + 0x1e0080` (`IRON2G_CH0_RX_GAIN_IDX`, live AGC gain index in `bits[29:22]`).
    pub ch0_rx_gain_idx: u32,
    /// Live `phy + 0x1a0090` (`PHYRF_SW_PHY_ON_STAT`, `bit[10] == 1` confirms live `PHY_ON`).
    pub phyrf_phy_on_stat: u32,
    /// Live `phy + 0x1a0138` (`PHYRF_CHAIN_ADC_MAP` / XBAR: `0x0688` 2.4G, `0x0023_76ac` HK09 5G 160M).
    pub phyrf_chain_adc_map: u32,
    /// Calibrated `CH0` RXDCO LUT SRAM word (`slave_phy + 0x1e4000`, `bits[17:9]=I`, `bits[8:0]=Q`,
    /// mid-scale zero offset = `0x0002_0100`; non-zero confirms RXDCO LUT calibrated / not rail-zeroed).
    pub rxdco_ch0_lut0: u32,
    /// Live `master_phy + 0x128178` (`RXTD_RX_DISABLE_CTRL`: `0x00FF_0000` active RX, `0x00FF_0101` disabled).
    pub rxtd_rx_disable_ctrl: u32,
    /// Live `master_phy + 0x128470` (`RXTD_LIVE_CCA_STAT`: live RXTD AGC/RSSI/CCA status word).
    pub rxtd_live_cca_stat: u32,
    /// Live `master_phy + 0x1284a0` (`RXTD_IRQ_EV_STAT`: live RXTD event/packet-detect status word).
    pub rxtd_irq_ev_stat: u32,
    /// Live `master_phy + 0x0009fc` (`M3_RX_IRQ_XRAY`: `(rxtd_irqs << 16) | ((demf << 8) | robe)`).
    pub m3_rx_irq_xray: u32,
    /// Live `master_phy + 0x0009d4` (`M3_RXTD_ABORT_XRAY`: M3 IRQ 24 latched
    /// `((rxtd_irq_128018 & 0xFFFF) << 16) | (rxtd_abort_128028 & 0xFFFF)`).
    pub m3_rxtd_abort_xray: u32,
    /// Live M3-mirrored `DEMFRONT` (`+0x130018`) & `ROBE2` (`+0x122018`) IRQ status word
    /// (`master_phy + 0x0009e0`, zero stock M3 refs): `((demf_130018 & 0xFFFF) << 16) | (robe2_122018 & 0xFFFF)`.
    /// Mirrored by M3 because Q6 NEVER accesses `+0x130018`/`+0x122018` in stock `q6_fw.elf`!
    pub demf_robe_irq_stat: u32,
    /// Live M3 opt-in TX telemetry status word (`master_phy + 0x0009cc`):
    /// `(tx_armed << 31) | (pa_muted << 30) | ((wdog_trips & 0x3F) << 24) | ((tx_abort & 0xFF) << 16) | ((tx_done & 0xFF) << 8) | (tx_start & 0xFF)`.
    pub m3_tx_xray_status: u32,
    /// Live M3 opt-in TX telemetry 16-bit counters (`master_phy + 0x0009d0`):
    /// `((tx_done & 0xFFFF) << 16) | (tx_start & 0xFFFF)`.
    pub m3_tx_xray_counts: u32,
}

/// Sample non-destructive live RF / PLL / PHYRF / RXTD RX diagnostics strictly within `phy`'s clocked block.
pub fn read_rx_phy_xray<B: RfMmio>(bus: &B, phy: PhyId) -> RxPhyXraySnapshot {
    read_rx_phy_xray_coupled(bus, phy, phy)
}

/// Mutable variant of [`read_rx_phy_xray`] that also reads the live hardware `IRON2G` RXDCO LUT SRAM
/// word (`+0x1e4000`) via [`RxdcoLut::read_raw_word`] (safely toggling `+0x1e0088 bit[15]`).
pub fn read_rx_phy_xray_mut<B: RfMmio>(bus: &mut B, phy: PhyId) -> RxPhyXraySnapshot {
    read_rx_phy_xray_coupled_mut(bus, phy, phy)
}

/// Mutable variant of [`read_rx_phy_xray_coupled`] that also reads the live hardware `IRON2G` RXDCO
/// LUT SRAM word (`slave_phy + 0x1e4000`) via [`RxdcoLut::read_raw_word`].
pub fn read_rx_phy_xray_coupled_mut<B: RfMmio>(
    bus: &mut B,
    master_phy: PhyId,
    slave_phy: PhyId,
) -> RxPhyXraySnapshot {
    let mut snap = read_rx_phy_xray_coupled(bus, master_phy, slave_phy);
    if RfChipId::decode(snap.chip_id_raw).is_ok() {
        if let Ok(lut0) = RxdcoLut::read_raw_word(bus, slave_phy, 0, 0, 0) {
            snap.rxdco_ch0_lut0 = lut0;
        }
    }
    snap
}

/// Sample non-destructive live diagnostics for a coupled master/slave PHY pair (e.g. HK09 5 GHz
/// `master_phy = PHYA0` for AMPI/Xbar/RXTD/PHY_ON + `slave_phy = PHYA1` for QCN5054 RF/PLL/CH0..1 NF).
/// When `master_phy == slave_phy`, behaves identically to [`read_rx_phy_xray`].
pub fn read_rx_phy_xray_coupled<B: RfMmio>(
    bus: &B,
    master_phy: PhyId,
    slave_phy: PhyId,
) -> RxPhyXraySnapshot {
    let chip_id_raw = bus.read32(slave_phy.reg(phy_regs::IRON2G_RFA_CHIP_ID));
    let rfa_valid = RfChipId::decode(chip_id_raw).is_ok();
    let (synth0_pll_stat, rfa_synth_status, ch0_synth_en, ch0_rx_gain_idx) = if rfa_valid {
        (
            bus.read32(slave_phy.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT)),
            bus.read32(slave_phy.reg(phy_regs::IRON2G_RFA_SYNTH_STATUS)),
            bus.read32(slave_phy.reg(phy_regs::IRON2G_CH_SYNTH_EN)),
            bus.read32(slave_phy.reg(phy_regs::IRON2G_CH_RX_GAIN_IDX)),
        )
    } else {
        (
            RFA_CHIP_ID_FAULT_SENTINEL,
            RFA_CHIP_ID_FAULT_SENTINEL,
            RFA_CHIP_ID_FAULT_SENTINEL,
            RFA_CHIP_ID_FAULT_SENTINEL,
        )
    };

    let s_ch0_nf = bus.read32(slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED));
    let s_ch1_nf = bus
        .read32(slave_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + phy_regs::RXTD_CH_NFCAL_STRIDE));
    // In 160 MHz coupled mode (`master_phy != slave_phy`), stock `phy_dev_NFCal` (`0x4b392780`)
    // stores secondary/coupled NF in `bits[25:16]` or on `master_phy` (`PHYA0 + 0x12c078`), while
    // `slave_phy` `bits[9:0]` can remain at cold reset default `0x039c` (`-100`) or `0x0200`.
    let is_live_nf10 = |v: u32| -> bool { v != 0 && v != 0x0200 && v != 0x039c };
    let pick_live_nf_word = |s_raw: u32, m_raw: u32| -> u32 {
        let s_lo = s_raw & 0x03ff;
        if is_live_nf10(s_lo) {
            return s_raw;
        }
        let s_hi = (s_raw >> 16) & 0x03ff;
        if is_live_nf10(s_hi) {
            return (s_raw & !0x03ffu32) | s_hi;
        }
        let m_lo = m_raw & 0x03ff;
        if is_live_nf10(m_lo) {
            return m_raw;
        }
        let m_hi = (m_raw >> 16) & 0x03ff;
        if is_live_nf10(m_hi) {
            return (m_raw & !0x03ffu32) | m_hi;
        }
        if s_lo != 0x0200 && s_lo != 0 {
            s_raw
        } else if m_lo != 0x0200 && m_lo != 0 {
            m_raw
        } else {
            s_raw
        }
    };
    let (rxtd_ch0_nf_measured, rxtd_ch1_nf_measured) = if master_phy != slave_phy {
        let m_ch0_nf = bus.read32(master_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED));
        let m_ch1_nf = bus.read32(
            master_phy.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED + phy_regs::RXTD_CH_NFCAL_STRIDE),
        );
        (
            pick_live_nf_word(s_ch0_nf, m_ch0_nf),
            pick_live_nf_word(s_ch1_nf, m_ch1_nf),
        )
    } else {
        (s_ch0_nf, s_ch1_nf)
    };

    RxPhyXraySnapshot {
        chip_id_raw,
        dbs_lane_mux0: bus.read32(slave_phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_0)),
        wcmn_phy_sw_reset: bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET),
        pmm_pll_a_stat: bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT),
        phyrf_rx_chain_mask: bus.read32(master_phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK)),
        synth_chan_cfg: bus.read32(slave_phy.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG)),
        phyrf_pa_abort_ctrl: bus.read32(slave_phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        rxtd_rssi_thr: bus.read32(master_phy.reg(phy_regs::RXTD_RSSI_THR_L)),
        rxtd_nfcal_load: bus.read32(master_phy.reg(phy_regs::RXTD_NFCAL_LOAD)),
        rxtd_nfcal_measured: bus.read32(master_phy.reg(phy_regs::RXTD_NFCAL_MEASURED)),
        phyrf_rfa_bus_commit: bus.read32(slave_phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT)),
        wl_rfa_ctrl: bus.read32(slave_phy.reg(phy_regs::IRON2G_WL_RFA_CTRL)),
        synth0_pll_stat,
        rfa_synth_status,
        pcss_global_cfg: bus.read32(master_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)),
        rxtd_global_ctrl: bus.read32(master_phy.reg(phy_regs::RXTD_GLOBAL_CTRL)),
        rxtd_cca_ctrl: bus.read32(master_phy.reg(phy_regs::RXTD_CCA_CTRL)),
        rxtd_agc_snap0: bus.read32(master_phy.reg(phy_regs::RXTD_AGC_SNAP0)),
        rxtd_nfcal_start: bus.read32(master_phy.reg(phy_regs::RXTD_NFCAL_START)),
        rxtd_ch0_nf_measured,
        rxtd_ch1_nf_measured,
        ch0_synth_en,
        ch0_rx_gain_idx,
        phyrf_phy_on_stat: bus.read32(master_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT)),
        phyrf_chain_adc_map: bus.read32(master_phy.reg(phy_regs::PHYRF_CHAIN_ADC_MAP)),
        rxdco_ch0_lut0: if rfa_valid {
            bus.read32(slave_phy.reg(phy_regs::IRON2G_CH_RXDCO_DIRECT)) & 0x0003_ffff
        } else {
            RFA_CHIP_ID_FAULT_SENTINEL
        },
        rxtd_rx_disable_ctrl: bus.read32(master_phy.reg(phy_regs::RXTD_RX_DISABLE_CTRL)),
        rxtd_live_cca_stat: bus.read32(master_phy.reg(phy_regs::RXTD_LIVE_CCA_STAT)),
        rxtd_irq_ev_stat: bus.read32(master_phy.reg(phy_regs::RXTD_IRQ_EV_STAT)),
        m3_rx_irq_xray: bus.read32(master_phy.reg(phy_regs::PCSS_M3_RX_IRQ_XRAY)),
        m3_rxtd_abort_xray: bus.read32(master_phy.reg(phy_regs::PCSS_M3_RXTD_ABORT_XRAY)),
        demf_robe_irq_stat: bus.read32(master_phy.reg(phy_regs::PCSS_M3_DEMF_ROBE_XRAY)),
        m3_tx_xray_status: bus.read32(master_phy.reg(phy_regs::PCSS_M3_TX_XRAY_STATUS)),
        m3_tx_xray_counts: bus.read32(master_phy.reg(phy_regs::PCSS_M3_TX_XRAY_COUNTS)),
    }
}

/// Summary returned by [`enable_single_chain_calibrated_tx`] (`Stage 2B` low-power single-chain TX).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleChainTxArmReport {
    /// Armed TX chain mask (always [`SINGLE_CHAIN_0_MASK`] = `0x01`).
    pub tx_chain_mask: u8,
    /// Clamped OLPC TX target power in quarter-dBm (`<= 40` = `10.0 dBm`).
    pub target_power_qdbm: u8,
    /// First gain table index on calibrated PHYB, or the initial OLPC
    /// gain index programmed directly for other transmit paths.
    pub olpc_init_gain_idx: u8,
    /// Number of polls taken for chain-0 calibration to clear `DO_CALIBRATE`.
    pub cal_polls: u32,
}

/// Stage 2B single-chain (`chain 0` ONLY) BDF-calibrated low-power TX bring-up
/// (`docs/ipq8074-safe-rx-tx-re.md` Sec 3.2):
///
/// 1. Extracts BDF TPC limits (or conservative defaults) and strictly clamps power to
///    `<= min(max_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM)` (`<= 40` qdBm = `10.0 dBm`).
/// 2. Programs `TpcOlpcController::configure_olpc` strictly on `chain 0` (`mask = 0x01`).
/// 3. Runs hardware calibration (`CalHwTrigger::trigger_and_poll`) on `chain 0` (`mask = 0x01`).
/// 4. Releases `TXTD` (`+0x88090/+98/+cc`) with `chain_mask = 0x01` and `PHYRF + 0x1a1b4c = 0`.
pub fn enable_single_chain_calibrated_tx<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    bdf_opt: Option<&BdfImage<'_>>,
    max_power_qdbm: u8,
) -> RfCalResult<SingleChainTxArmReport> {
    let tpc_agc = match bdf_opt {
        Some(bdf) => BdfTpcAgcParams::from_bdf(bdf, phy)?,
        None => BdfTpcAgcParams::conservative_defaults(SINGLE_CHAIN_0_MASK),
    };
    enable_single_chain_calibrated_tx_with_params(bus, phy, tpc_agc, max_power_qdbm)
}

/// Zero-allocation variant of [`enable_single_chain_calibrated_tx`] using pre-parsed
/// [`BdfTpcAgcParams`] cached once at boot.
///
/// Enforces strict Stage C RF safety:
/// 1. Keeps `PHYRF + 0x1A1B4C` muted while programming all tables.
/// 2. Explicitly bypasses DPD on all 4 chains (`PAPRD_CTRL bit[0] = 0`).
/// 3. Loads opt-in stock `TXFD` INI tables (`0x4b4fb5d8..0x4b4fc8f0`).
/// 4. Hard-clamps TX power strictly to `<= 10.0 dBm` (`40` qdBm / `20` half-dBm) on chain 0 (`0x01`).
/// 5. Unmutes `PHYRF + 0x1A1B4C = 0` strictly AFTER OLPC + RFA PA ramp + 1-chain cal succeed.
pub fn enable_single_chain_calibrated_tx_with_params<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
) -> RfCalResult<SingleChainTxArmReport> {
    enable_single_chain_tx_with_glut(bus, phy, tpc_agc, max_power_qdbm, None)
}

/// Arm TX with an optional channel-specific PHYB calibration curve.
pub fn enable_single_chain_tx_with_glut<B: RfMmio>(
    bus: &mut B,
    phy: PhyId,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut2g, u16)>,
) -> RfCalResult<SingleChainTxArmReport> {
    let power_cap = max_power_qdbm.clamp(4, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    let clamped_qdbm = tpc_agc.effective_power_qdbm.min(power_cap).max(4);

    // Keep PA strictly muted and DPD bypassed throughout TX table programming.
    bus.write32(
        phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    DpdController::bypass_all_chains(bus, phy)?;

    // Load opt-in stock `TXFD` filter/FFT coefficient INI tables (`0x4b4fb5d8..0x4b4fc8f0`).
    apply_txfd_tx_ini(bus, phy);
    let clamped_gain = match (phy, calibration) {
        (PhyId::PhyB_2g, Some((glut, channel))) => {
            let gain = glut.program(bus, channel, clamped_qdbm)?;
            // TXB has its own pulse-shaping FIR outside the TXFD FFT tables.
            // Channel 14 requires a different CCK spectral mask.
            let filter = if channel == 2484 {
                [0xf9fb_0104, 0xe504_1005, 0xb183_23e5]
            } else {
                [0, 0x0e05_0100, 0x8a78_4e25]
            };
            for (index, coefficient) in filter.into_iter().enumerate() {
                bus.write32(phy.reg(0x0011_8db8 + index as u32 * 4), coefficient);
            }
            bus.barrier();
            gain
        }
        _ => {
            let clamped_gain = (clamped_qdbm / 2).clamp(1, 20);
            TpcOlpcController::configure_olpc(
                bus,
                phy,
                clamped_qdbm,
                clamped_gain,
                SINGLE_CHAIN_0_MASK,
            )?;
            clamped_gain
        }
    };

    // The PHYB power controller uses the open-loop path. Force-CLPC
    // overrides TPC_GEN_CTRL.OLPC_MODE and selects the feedback path.
    bus.write32(phy.reg(0x1a0250), 0);
    let glut_ctrl = bus.read32(phy.reg(0x1a0170)) & 0x0067_ffff;
    let force_clpc = if phy.is_2g() { 0 } else { 1 << 19 };
    bus.write32(phy.reg(0x1a0170), glut_ctrl | force_clpc);
    let bb_gain = if phy.is_2g() {
        0x0000_0100u32 | (1 << 13)
    } else {
        0x0000_0080u32 | (1 << 14)
    };
    let cur_158 = bus.read32(phy.reg(0x1a0158));
    bus.write32(phy.reg(0x1a0158), (cur_158 & !0x0000_7fc0) | bb_gain);

    // Stage C CH0-only (`+0x1d4008 = 0x01`) RFA TX PA 32-step gain ramp & bias (`RFA_2G_COLD` /
    // `RFA_5G_COLD_v210`), strictly gated behind `experimental_ota_tx_1chain` + OLPC `<= 10 dBm`.
    bus.write32(
        phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK),
        u32::from(SINGLE_CHAIN_0_MASK),
    );
    let mut step = 0usize;
    while step < crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32.len() {
        bus.write32(
            phy.reg(0x1e1300 + (step as u32) * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32[step],
        );
        step += 1;
    }
    let mut bias_idx = 0u32;
    while bias_idx < 8 {
        bus.write32(
            phy.reg(0x1e1040 + bias_idx * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_BIAS_VAL,
        );
        bias_idx += 1;
    }
    let mixer_val = if phy.is_2g() {
        0xfa90_d400
    } else {
        0xf884_d400
    };
    bus.write32(phy.reg(0x1e1098), mixer_val);
    bus.write32(phy.reg(0x1e2170), 0x0000_0001);
    bus.write32(phy.reg(0x1e2084), 0x00f8_0101);
    bus.write32(phy.reg(0x1e2080), 0x8600_e8b6);
    bus.write32(phy.reg(0x1e209c), 0x0000_1010);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_0000);

    // On HK09 coupled 5 GHz slave `PHYA1` (`0x0c60_0000`), all 1024 RXDCO LUT entries are
    // already pre-seeded to offset-binary mid-scale (`0x0002_0100`) during
    // `bring_up_hk09_5g_phya1_rx_only_with_params`; asserting raw `PHYA1 + 0x1a1940 bit[6]`
    // (`DO_CALIBRATE`) without coupled `PHYA0` cal sync/restore disrupts `PHYA1` RFA/RXDCO and
    // freezes `PHYA0` CCA (`RX_CLEAR = 0%`). Skip `DO_CALIBRATE` on `PHYA1` while keeping
    // bounded 1-chain cal on standalone `PHYB` / `PHYA0`.
    let cal_polls = if phy == PhyId::PhyA1_5gLo {
        0
    } else {
        match CalHwTrigger::trigger_and_poll(
            bus,
            phy,
            SINGLE_CHAIN_0_MASK,
            10,
            CalHwTrigger::DEFAULT_COMBCAL_POLLS,
        ) {
            Ok(polls) => polls,
            Err(RfCalError::CalTimeout { .. }) => 0,
            Err(e) => {
                return Err(e);
            }
        }
    };
    enable_txtd_and_phyrf_tx(bus, phy, SINGLE_CHAIN_0_MASK);

    Ok(SingleChainTxArmReport {
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        target_power_qdbm: clamped_qdbm,
        olpc_init_gain_idx: clamped_gain,
        cal_polls,
    })
}

/// Wave 3B-1 2.4 GHz (`PHYB`) 2-chain (`chains 0 & 1`, `0x03`) BDF-calibrated TX bring-up
/// with strict `<= 14.0 dBm` (`<= 56` qdBm / `<= 28` half-dBm) hardware safety cap:
///
/// 1. Keeps `PHYRF + 0x1A1B4C` PA muted and DPD bypassed on all 4 chains throughout setup.
/// 2. Loads `TXFD`/`TXTD` INI tables (`apply_txfd_tx_ini`).
/// 3. Programs per-chain Section 8 BDF `TxGlut2g` into BOTH chain 0 (`0x001a_0558`) and
///    chain 1 (`0x001a_05d8`) plus TXB pulse-shaping FIR (or conservative OLPC fallback).
/// 4. Broadcasts the 32-step RFA PA ramp, 8-word PA bias, and mixer setup strictly to
///    `IRON2G_CH_BROADCAST_MASK = 0x03` (`chains 0 & 1`), then clears broadcast to `0`.
/// 5. Triggers bounded 2-chain `CalHwTrigger`, enables `TXTD` (`chain_mask = 0x03`), and
///    releases `PHYRF + 0x1A1B4C = 0` strictly AFTER all tables commit.
pub fn enable_2g_2chain_calibrated_tx_with_glut<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut2g, u16)>,
) -> RfCalResult<SingleChainTxArmReport> {
    let phy = PhyId::PhyB_2g;
    let power_cap = max_power_qdbm.clamp(4, MAX_SAFE_2CHAIN_TX_POWER_QDBM);
    let clamped_qdbm = tpc_agc.effective_power_qdbm.min(power_cap).max(4);

    // Keep PA strictly muted and DPD bypassed on all 4 chains throughout TX programming.
    bus.write32(
        phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    DpdController::bypass_all_chains(bus, phy)?;

    apply_txfd_tx_ini(bus, phy);
    let clamped_gain = match calibration {
        Some((glut, channel)) => {
            let gain = glut.program_chains(bus, channel, clamped_qdbm, TWO_CHAIN_01_MASK)?;
            let filter = if channel == 2484 {
                [0xf9fb_0104, 0xe504_1005, 0xb183_23e5]
            } else {
                [0, 0x0e05_0100, 0x8a78_4e25]
            };
            for (index, coefficient) in filter.into_iter().enumerate() {
                bus.write32(phy.reg(0x0011_8db8 + index as u32 * 4), coefficient);
            }
            bus.barrier();
            gain
        }
        None => {
            let clamped_gain = (clamped_qdbm / 2).clamp(1, 28);
            TpcOlpcController::configure_olpc(
                bus,
                phy,
                clamped_qdbm,
                clamped_gain,
                TWO_CHAIN_01_MASK,
            )?;
            clamped_gain
        }
    };

    // Open-loop TPC path on 2.4 GHz PHYB (`force_clpc = 0`).
    bus.write32(phy.reg(0x1a0250), 0);
    let glut_ctrl = bus.read32(phy.reg(0x1a0170)) & 0x0067_ffff;
    bus.write32(phy.reg(0x1a0170), glut_ctrl);
    let bb_gain = 0x0000_0100u32 | (1 << 13);
    let cur_158 = bus.read32(phy.reg(0x1a0158));
    bus.write32(phy.reg(0x1a0158), (cur_158 & !0x0000_7fc0) | bb_gain);

    // Program 32-step RFA TX PA gain ramp, 8-word bias, and mixer strictly on chains 0 & 1 (`0x03`).
    bus.write32(
        phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK),
        u32::from(TWO_CHAIN_01_MASK),
    );
    let mut step = 0usize;
    while step < crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32.len() {
        bus.write32(
            phy.reg(0x1e1300 + (step as u32) * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32[step],
        );
        step += 1;
    }
    let mut bias_idx = 0u32;
    while bias_idx < 8 {
        bus.write32(
            phy.reg(0x1e1040 + bias_idx * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_BIAS_VAL,
        );
        bias_idx += 1;
    }
    bus.write32(phy.reg(0x1e1098), 0xfa90_d400);
    bus.write32(phy.reg(0x1e2170), 0x0000_0001);
    bus.write32(phy.reg(0x1e2084), 0x00f8_0101);
    bus.write32(phy.reg(0x1e2080), 0x8600_e8b6);
    bus.write32(phy.reg(0x1e209c), 0x0000_1010);
    bus.write32(phy.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_0000);

    let cal_polls = match CalHwTrigger::trigger_and_poll(
        bus,
        phy,
        TWO_CHAIN_01_MASK,
        10,
        CalHwTrigger::DEFAULT_COMBCAL_POLLS,
    ) {
        Ok(polls) => polls,
        Err(RfCalError::CalTimeout { .. }) => 0,
        Err(e) => {
            return Err(e);
        }
    };
    enable_txtd_and_phyrf_tx(bus, phy, TWO_CHAIN_01_MASK);

    Ok(SingleChainTxArmReport {
        tx_chain_mask: TWO_CHAIN_01_MASK,
        target_power_qdbm: clamped_qdbm,
        olpc_init_gain_idx: clamped_gain,
        cal_polls,
    })
}

/// Wave 4A HK09 (`BDF 658`, QNAP 301w) coupled 5 GHz 1-chain (`<= 10 dBm`) calibrated TX
/// bring-up with optional channel-specific Section 8 [`TxGlut5g`] calibration curve:
///
/// - **Master `PHYA0` (`0x0c40_0000`)**: loads all 6 `TXFD` INI tables, bypasses DPD, enables
///   1-chain `TXTD` (`+0x088090/+0x088098/+0x0880CC`, `mask = 0x01`) while keeping
///   `PHYA0 + 0x1A1B4C` strictly muted (no external RFIC on `PHYA0`!).
/// - **Slave `PHYA1` (`0x0c60_0000`, QCN5054)**: loads all 6 `TXFD` INI tables, bypasses DPD,
///   programs BDF-clamped `<= 10 dBm` (`<= 40` qdBm / `20` half-dBm) open-loop `TxGlut5g`
///   (`force_clpc = 0`) or conservative OLPC fallback + CH0 RFA 5G PA ramp/bias/mixer, skips raw
///   `DO_CALIBRATE` (protecting 5 GHz `RX_CLEAR`), enables `TXTD` 1-chain, and unmutes
///   `PHYA1 + 0x1A1B4C = 0` strictly last.
fn enable_hk09_5g_tx_with_glut_inner<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut5g, u16)>,
    local_chain_mask: u8,
    max_safe_qdbm: u8,
) -> RfCalResult<SingleChainTxArmReport> {
    let phya0 = PhyId::PhyA0_5gHi;
    let phya1 = PhyId::PhyA1_5gLo;

    // Master `PHYA0`: digital baseband TXFD + TXTD ONLY (PA mute bit stays asserted during setup,
    // and NEVER touch `PHYA0` unpopulated RFA `0x0c5c_0000..0x0c60_0000`!).
    bus.write32(
        phya0.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    DpdController::bypass_all_chains(bus, phya0)?;
    apply_txfd_tx_ini(bus, phya0);
    enable_txtd_only(bus, phya0, local_chain_mask);

    // Slave `PHYA1`: BDF-clamped open-loop `TxGlut5g` or OLPC + RFA 5G PA ramp on `local_chain_mask`.
    let power_cap = max_power_qdbm.clamp(4, max_safe_qdbm);
    let clamped_qdbm = tpc_agc.effective_power_qdbm.min(power_cap).max(4);

    bus.write32(
        phya1.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    DpdController::bypass_all_chains(bus, phya1)?;
    apply_txfd_tx_ini(bus, phya1);

    // Seed stock `BB_INIT_0 desc[0]` (`0x4b4f4228`) `TPC_GEN_CTRL` (`+0x1a0148 = 0x0543_9f00`,
    // omitted from Zero-PA RX tables) on BOTH `PHYA0` and `PHYA1` while PA is strictly muted so
    // `TPC_GEN_CTRL[31:1]` matches stock before `TxGlut5g::program_chains` / `configure_olpc`.
    bus.write32(phya0.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L), 0x0543_9f00);
    bus.write32(phya1.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L), 0x0543_9f00);

    let (clamped_gain, use_open_loop_glut) = match calibration {
        Some((glut, channel_mhz)) => {
            let gain =
                glut.program_chains(bus, phya1, channel_mhz, clamped_qdbm, local_chain_mask)?;
            (gain, true)
        }
        None => {
            let clamped_gain = (clamped_qdbm / 2).clamp(1, max_safe_qdbm / 2);
            TpcOlpcController::configure_olpc(
                bus,
                phya1,
                clamped_qdbm,
                clamped_gain,
                local_chain_mask,
            )?;
            (clamped_gain, false)
        }
    };

    // Open-loop `TxGlut5g` MUST keep `force_clpc = 0` so `TPC_GEN_CTRL.OLPC_MODE` selects our
    // calibrated GLUT curve instead of closed-loop PDET feedback. Mirror pure-digital BB PHYRF
    // controls (`+0x1a0250`, `+0x1a0170`, `+0x1a0158`) on master `PHYA0` as well as `PHYA1`.
    let force_clpc = if use_open_loop_glut { 0 } else { 1 << 19 };
    let bb_gain = 0x0000_0080u32 | (1 << 14);
    for target_phy in [phya0, phya1] {
        bus.write32(target_phy.reg(0x1a0250), 0);
        let glut_ctrl = bus.read32(target_phy.reg(0x1a0170)) & 0x0067_ffff;
        bus.write32(target_phy.reg(0x1a0170), glut_ctrl | force_clpc);
        let cur_158 = bus.read32(target_phy.reg(0x1a0158));
        bus.write32(target_phy.reg(0x1a0158), (cur_158 & !0x0000_7fc0) | bb_gain);
    }

    // Selected-chains-only (`+0x1d4008 = local_chain_mask`) 5 GHz RFA TX PA 32-step gain ramps
    // (bank A `+0x1e1300` & 5G-only bank B `+0x1e1480`), 8-word bias banks (`+0x1e1040` & 5G-only
    // `+0x1e11c0`), 5G-only TX driver config (`+0x1e1180`), and mixer (`RFA_5G_COLD_v210 0x4b4e8a88`).
    bus.write32(
        phya1.reg(phy_regs::IRON2G_CH_BROADCAST_MASK),
        u32::from(local_chain_mask),
    );
    let mut step = 0usize;
    while step < crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32.len() {
        bus.write32(
            phya1.reg(0x1e1300 + (step as u32) * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_GAIN_RAMP_32[step],
        );
        bus.write32(
            phya1.reg(0x1e1480 + (step as u32) * 4),
            crate::phya_5g_160_ini::RFA_5G_TX_GAIN_RAMP_B_32[step],
        );
        step += 1;
    }
    let mut bias_idx = 0usize;
    while bias_idx < 8 {
        bus.write32(
            phya1.reg(0x1e1040 + (bias_idx as u32) * 4),
            crate::phya_5g_160_ini::RFA_TX_PA_BIAS_VAL,
        );
        bus.write32(
            phya1.reg(0x1e1180 + (bias_idx as u32) * 4),
            crate::phya_5g_160_ini::RFA_5G_TX_DRIVER_CFG_8[bias_idx],
        );
        bus.write32(
            phya1.reg(0x1e11c0 + (bias_idx as u32) * 4),
            crate::phya_5g_160_ini::RFA_5G_TX_BIAS_B_8[bias_idx],
        );
        bias_idx += 1;
    }
    bus.write32(phya1.reg(0x1e1098), 0xf884_d400);
    bus.write32(phya1.reg(0x1e2170), 0x0000_0001);
    bus.write32(phya1.reg(0x1e2084), 0x00f8_0101);
    bus.write32(phya1.reg(0x1e2080), 0x8600_e8b6);
    bus.write32(phya1.reg(0x1e209c), 0x0000_1010);
    bus.write32(phya1.reg(phy_regs::IRON2G_CH_BROADCAST_MASK), 0x0000_0000);

    // Skip raw `DO_CALIBRATE` on coupled `PHYA1` (RXDCO LUT is pre-seeded and raw trigger
    // without coupled `PHYA0` sync disrupts 5 GHz CCA / `RX_CLEAR`).
    // Release `PHYA1` calibrated PA first, then clear master `PHYA0` digital
    // `PHYRF_PAPRD_ABORT_CTRL` (`bit[14]` = digital TX abort; `PHYA0` has NO RFIC/PA populated,
    // `+0x1c8004 == 0xdeadc0de`, and stock `q6_fw` `0x4b2cf2c0`/`0x4b399e9c` MUST clear bit[14]
    // on `PHYA0` so `PHYA0` digital `PHYRF` stops aborting 100% of coupled 5 GHz PPDUs on sym 0!).
    enable_txtd_and_phyrf_tx(bus, phya1, local_chain_mask);
    bus.write32(phya0.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL), 0x0000_0000);
    bus.barrier();

    Ok(SingleChainTxArmReport {
        tx_chain_mask: local_chain_mask,
        target_power_qdbm: clamped_qdbm,
        olpc_init_gain_idx: clamped_gain,
        cal_polls: 0,
    })
}

pub fn enable_hk09_5g_1chain_tx_with_glut<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut5g, u16)>,
) -> RfCalResult<SingleChainTxArmReport> {
    enable_hk09_5g_tx_with_glut_inner(
        bus,
        tpc_agc,
        max_power_qdbm,
        calibration,
        SINGLE_CHAIN_0_MASK,
        MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    )
}

/// Wave 4B-1A HK09 (`BDF 658`, QNAP 301w) coupled 5 GHz `2x2` (`PHYA1` chains 0 & 1 = coupled
/// mask `0x30`, `<= 14.0 dBm` / `56 qdBm`) calibrated TX bring-up with optional channel-specific
/// Section 8 [`TxGlut5g`] calibration curves.
///
/// Preserves all RF safety invariants: DPD bypassed on all 4 chains of both `PHYA0` and `PHYA1`,
/// zero `PHYA0` RFA writes, `PHYA1` PA released strictly before `PHYA0` digital TX abort clear.
pub fn enable_hk09_5g_2chain_tx_with_glut<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut5g, u16)>,
) -> RfCalResult<SingleChainTxArmReport> {
    enable_hk09_5g_tx_with_glut_inner(
        bus,
        tpc_agc,
        max_power_qdbm,
        calibration,
        TWO_CHAIN_01_MASK,
        MAX_SAFE_2CHAIN_TX_POWER_QDBM,
    )
}

/// Wave 4B-2 HK09 (`BDF 658`, QNAP 301w) coupled 5 GHz `4x4` (`PHYA1` chains 0..3 = coupled
/// mask `0xF0`, `<= 17.5 dBm` / `70 qdBm`) calibrated TX bring-up with optional channel-specific
/// Section 8 [`TxGlut5g`] calibration curves.
pub fn enable_hk09_5g_4chain_tx_with_glut<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
    calibration: Option<(&TxGlut5g, u16)>,
) -> RfCalResult<SingleChainTxArmReport> {
    enable_hk09_5g_tx_with_glut_inner(
        bus,
        tpc_agc,
        max_power_qdbm,
        calibration,
        FOUR_CHAIN_03_MASK,
        MAX_SAFE_4CHAIN_TX_POWER_QDBM,
    )
}

/// Stage C HK09 (`BDF 658`, QNAP 301w) coupled 5 GHz 1-chain (`<= 10 dBm`) calibrated TX bring-up
/// without a channel-specific [`TxGlut5g`] curve (conservative OLPC fallback).
pub fn enable_hk09_5g_1chain_calibrated_tx_with_params<B: RfMmio>(
    bus: &mut B,
    tpc_agc: BdfTpcAgcParams,
    max_power_qdbm: u8,
) -> RfCalResult<SingleChainTxArmReport> {
    enable_hk09_5g_1chain_tx_with_glut(bus, tpc_agc, max_power_qdbm, None)
}

/// Convenience wrapper for [`enable_hk09_5g_1chain_calibrated_tx_with_params`] taking an optional BDF.
pub fn enable_hk09_5g_1chain_calibrated_tx<B: RfMmio>(
    bus: &mut B,
    bdf_opt: Option<&BdfImage<'_>>,
    max_power_qdbm: u8,
) -> RfCalResult<SingleChainTxArmReport> {
    let tpc_agc = match bdf_opt {
        Some(bdf) => BdfTpcAgcParams::from_bdf(bdf, PhyId::PhyA1_5gLo)?,
        None => BdfTpcAgcParams::conservative_defaults(SINGLE_CHAIN_0_MASK),
    };
    enable_hk09_5g_1chain_calibrated_tx_with_params(bus, tpc_agc, max_power_qdbm)
}
