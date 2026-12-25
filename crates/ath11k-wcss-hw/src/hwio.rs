//! IPQ8074 (Hawkeye hw2.0) WCSS & SoC MMIO base constants and volatile register helpers.
//!
//! All addresses match Qualcomm's embedded DAL `HWIOBaseMap` (`0x4b508d30` / `0x4b5095d8`)
//! inside `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf`.

use core::ptr;

/// Base physical address of the 32 MiB IPQ8074 WCSS aperture (`WCSS_WCSS`).
pub const WCSS_PHYS_BASE: u32 = 0x0c00_0000;
/// Total size of the `WCSS_WCSS` MMIO aperture (32 MiB).
pub const WCSS_SIZE: u32 = 0x0200_0000;
/// Stock Qualcomm Q6 QURT virtual address mapped to `WCSS_PHYS_BASE`.
pub const WCSS_Q6_VIRT_BASE: u32 = 0xe500_0000;

/// SoC peripheral physical base addresses referenced by IPQ8074 Q6 firmware.
pub mod soc {
    /// `SECURITY_CONTROL` (QFPROM fuses, chip ID).
    pub const SECURITY_CONTROL_BASE: u32 = 0x000a_0000;
    pub const SECURITY_CONTROL_SIZE: u32 = 0x0001_0000;

    /// `PRNG_PRNG_TOP` hardware random number generator.
    pub const PRNG_BASE: u32 = 0x000e_4000;
    pub const PRNG_SIZE: u32 = 0x0000_1000;

    /// `MPM2_MPM` always-on sleep timer (`MPM2_SLP_CNTR` at `+0x3000`) & TSENS.
    pub const MPM2_BASE: u32 = 0x004a_0000;
    pub const MPM2_SIZE: u32 = 0x0001_0000;
    pub const MPM2_SLP_CNTR_OFFSET: u32 = 0x0000_3000;

    /// `CRYPTO0_CRYPTO_TOP` SoC crypto engine.
    pub const CRYPTO0_BASE: u32 = 0x0070_0000;
    pub const CRYPTO0_SIZE: u32 = 0x0004_0000;

    /// `TLMM` GPIO / RFFE / BLSP pinmux controller.
    pub const TLMM_BASE: u32 = 0x0100_0000;
    pub const TLMM_SIZE: u32 = 0x0040_0000;
    pub const TLMM_Q6_VIRT_BASE: u32 = 0xe180_0000;

    /// `CLK_CTL` (`GCC_CLK_CTL_REG`) Global Clock Controller.
    pub const GCC_BASE: u32 = 0x0180_0000;
    pub const GCC_SIZE: u32 = 0x0010_0000;
    pub const GCC_Q6_VIRT_BASE: u32 = 0xe1c0_0000;
    /// GCC WCSS clock/reset CSR accessed by Q6 (`0x0183_a000`).
    pub const GCC_WCSS_CSR: u32 = 0x0183_a000;

    /// `CORE_TOP_CSR` (`TCSR`) Top-Level Control & Status Registers.
    pub const TCSR_BASE: u32 = 0x0190_0000;
    pub const TCSR_SIZE: u32 = 0x0010_0000;
    pub const TCSR_Q6_VIRT_BASE: u32 = 0xe1d0_0000;
    /// `TCSR_TCSR_MUTEX` hardware spinlocks (used by SMEM).
    pub const TCSR_MUTEX_BASE: u32 = 0x0190_5000;
    pub const TCSR_MUTEX_SIZE: u32 = 0x0002_0000;
    /// `TCSR_TCSR_REGS` global status/halt CSR block.
    pub const TCSR_REGS_BASE: u32 = 0x0193_7000;
    pub const TCSR_REGS_SIZE: u32 = 0x0002_1000;
    /// WCSS halt/boot status registers polled by Q6 (`0x0193_d008`, `0x0193_d408`).
    pub const TCSR_WCSS_STATUS_0: u32 = 0x0193_d008;
    pub const TCSR_WCSS_STATUS_1: u32 = 0x0193_d408;

    /// `BLSP1_BLSP` UART0..5 & QUP0..5 SPI/I2C block.
    pub const BLSP1_BASE: u32 = 0x0788_0000;
    pub const BLSP1_SIZE: u32 = 0x0004_0000;

    /// `APCS_GLB` IPC register (APPS -> Q6 mailbox doorbell).
    pub const APCS_IPC_BASE: u32 = 0x0b11_1000;
    pub const APCS_IPC_Q6_REG: u32 = 0x0b11_1008;
}

/// Top-level `WCSS_WCSS` sub-block physical bases and sizes (`0x0c00_0000..0x0dff_ffff`).
pub mod wcss {
    use super::WCSS_PHYS_BASE;

    pub const ECAHB_OFFSET: u32 = 0x0000_8000;
    pub const ECAHB_BASE: u32 = WCSS_PHYS_BASE + ECAHB_OFFSET;
    pub const ECAHB_SIZE: u32 = 0x0000_00a0;

    pub const ECAHB_TSLV_OFFSET: u32 = 0x0000_9000;
    pub const ECAHB_TSLV_BASE: u32 = WCSS_PHYS_BASE + ECAHB_TSLV_OFFSET;
    pub const ECAHB_TSLV_SIZE: u32 = 0x0000_1000;

    pub const UMAC_NOC_OFFSET: u32 = 0x0014_0000;
    pub const UMAC_NOC_BASE: u32 = WCSS_PHYS_BASE + UMAC_NOC_OFFSET;
    pub const UMAC_NOC_SIZE: u32 = 0x0000_7080;

    /// `MPSS_TOP_MPSS` (UMAC Cortex-M3 512 KiB PDMEM + PCSS).
    pub const MPSS_TOP_OFFSET: u32 = 0x0020_0000;
    pub const MPSS_TOP_BASE: u32 = WCSS_PHYS_BASE + MPSS_TOP_OFFSET;
    pub const MPSS_TOP_SIZE: u32 = 0x0009_0000;
    pub const MPSS_PDMEM_BASE: u32 = WCSS_PHYS_BASE + 0x0020_0000;
    pub const MPSS_PDMEM_SIZE: u32 = 0x0008_0000;
    pub const MPSS_PCSS_BASE: u32 = WCSS_PHYS_BASE + 0x0028_0000;
    pub const MPSS_PCSS_DUAL_TIMER_BASE: u32 = WCSS_PHYS_BASE + 0x0028_1800;
    pub const MPSS_PCSS_WATCHDOG_BASE: u32 = WCSS_PHYS_BASE + 0x0028_1c00;

    /// Three PHY baseband instances (`0x0020_0000` stride).
    pub const PHYA0_OFFSET: u32 = 0x0040_0000;
    pub const PHYA0_BASE: u32 = WCSS_PHYS_BASE + PHYA0_OFFSET;
    pub const PHYA1_OFFSET: u32 = 0x0060_0000;
    pub const PHYA1_BASE: u32 = WCSS_PHYS_BASE + PHYA1_OFFSET;
    pub const PHYB_OFFSET: u32 = 0x0080_0000;
    pub const PHYB_BASE: u32 = WCSS_PHYS_BASE + PHYB_OFFSET;
    pub const PHY_STRIDE: u32 = 0x0020_0000;
    pub const PHY_CORE_SIZE: u32 = 0x001c_0000;

    /// UMAC top block (`0x0ca0_0000`).
    pub const UMAC_OFFSET: u32 = 0x00a0_0000;
    pub const UMAC_BASE: u32 = WCSS_PHYS_BASE + UMAC_OFFSET;
    pub const UMAC_SIZE: u32 = 0x0004_d000;

    /// Copy Engines CE0..CE11 (`0x0ca0_0000..0x0ca1_7fff`) + `CE_COMMON` (`0x0ca1_8000`).
    pub const UMAC_CE_OFFSET: u32 = 0x00a0_0000;
    pub const UMAC_CE_BASE: u32 = WCSS_PHYS_BASE + UMAC_CE_OFFSET;
    pub const UMAC_CE_SIZE: u32 = 0x0001_c000;
    pub const UMAC_CE_COMMON_OFFSET: u32 = 0x00a1_8000;
    pub const UMAC_CE_COMMON_BASE: u32 = WCSS_PHYS_BASE + UMAC_CE_COMMON_OFFSET;
    pub const UMAC_CE_COMMON_SIZE: u32 = 0x0000_1000;

    /// Coexistence top block (`UMAC_CXC_TOP_REG`).
    pub const UMAC_CXC_OFFSET: u32 = 0x00a2_0000;
    pub const UMAC_CXC_BASE: u32 = WCSS_PHYS_BASE + UMAC_CXC_OFFSET;
    pub const UMAC_CXC_SIZE: u32 = 0x0001_0000;

    /// MAC hardware tracer (`UMAC_MAC_TRACER_REG`).
    pub const UMAC_TRACER_OFFSET: u32 = 0x00a3_0000;
    pub const UMAC_TRACER_BASE: u32 = WCSS_PHYS_BASE + UMAC_TRACER_OFFSET;
    pub const UMAC_TRACER_SIZE: u32 = 0x0000_4000;

    /// Wireless Buffer Manager (`UMAC_WBM_REG`).
    pub const UMAC_WBM_OFFSET: u32 = 0x00a3_4000;
    pub const UMAC_WBM_BASE: u32 = WCSS_PHYS_BASE + UMAC_WBM_OFFSET;
    pub const UMAC_WBM_SIZE: u32 = 0x0000_4000;

    /// Receive Reorder Engine (`UMAC_REO_REG`).
    pub const UMAC_REO_OFFSET: u32 = 0x00a3_8000;
    pub const UMAC_REO_BASE: u32 = WCSS_PHYS_BASE + UMAC_REO_OFFSET;
    pub const UMAC_REO_SIZE: u32 = 0x0000_4000;

    /// Transmit Queue Manager (`UMAC_TQM_REG`).
    pub const UMAC_TQM_OFFSET: u32 = 0x00a3_c000;
    pub const UMAC_TQM_BASE: u32 = WCSS_PHYS_BASE + UMAC_TQM_OFFSET;
    pub const UMAC_TQM_SIZE: u32 = 0x0000_4000;

    /// UMAC Common (`UMAC_MAC_UMCMN_REG`).
    pub const UMAC_UMCMN_OFFSET: u32 = 0x00a4_0000;
    pub const UMAC_UMCMN_BASE: u32 = WCSS_PHYS_BASE + UMAC_UMCMN_OFFSET;
    pub const UMAC_UMCMN_SIZE: u32 = 0x0000_4000;

    /// Transmit Classification Layer (`UMAC_MAC_TCL_REG`).
    pub const UMAC_TCL_OFFSET: u32 = 0x00a4_4000;
    pub const UMAC_TCL_BASE: u32 = WCSS_PHYS_BASE + UMAC_TCL_OFFSET;
    pub const UMAC_TCL_SIZE: u32 = 0x0000_3000;

    /// UMAC Common Parser (`UMAC_MAC_CMN_PARSER_REG`).
    pub const UMAC_CMN_PARSER_OFFSET: u32 = 0x00a4_7000;
    pub const UMAC_CMN_PARSER_BASE: u32 = WCSS_PHYS_BASE + UMAC_CMN_PARSER_OFFSET;
    pub const UMAC_CMN_PARSER_SIZE: u32 = 0x0000_3000;

    /// UMAC Classification/Compare Engine (`UMAC_MAC_CCE_REG`).
    pub const UMAC_CCE_OFFSET: u32 = 0x00a4_a000;
    pub const UMAC_CCE_BASE: u32 = WCSS_PHYS_BASE + UMAC_CCE_OFFSET;
    pub const UMAC_CCE_SIZE: u32 = 0x0000_3000;

    /// Three LMAC instances (`WMAC0`, `WMAC1`, `WMAC2`, `0x0004_0000` stride).
    pub const WMAC0_OFFSET: u32 = 0x00a8_0000;
    pub const WMAC0_BASE: u32 = WCSS_PHYS_BASE + WMAC0_OFFSET;
    pub const WMAC1_OFFSET: u32 = 0x00ac_0000;
    pub const WMAC1_BASE: u32 = WCSS_PHYS_BASE + WMAC1_OFFSET;
    pub const WMAC2_OFFSET: u32 = 0x00b0_0000;
    pub const WMAC2_BASE: u32 = WCSS_PHYS_BASE + WMAC2_OFFSET;
    pub const WMAC_STRIDE: u32 = 0x0004_0000;

    /// `WCSS_APB_TSLV` timeout slave.
    pub const APB_TSLV_BASE: u32 = WCSS_PHYS_BASE + 0x00b4_0000;
    pub const APB_TSLV_SIZE: u32 = 0x0000_1000;

    /// `WCMN` WCSS Common CSR / global IRQ & reset block.
    pub const WCMN_OFFSET: u32 = 0x00b5_0000;
    pub const WCMN_BASE: u32 = WCSS_PHYS_BASE + WCMN_OFFSET;
    pub const WCMN_SIZE: u32 = 0x0000_2000;

    /// `WFSS_PMM` WFSS Power Management Module.
    pub const WFSS_PMM_OFFSET: u32 = 0x00b6_0000;
    pub const WFSS_PMM_BASE: u32 = WCSS_PHYS_BASE + WFSS_PMM_OFFSET;
    pub const WFSS_PMM_SIZE: u32 = 0x0000_2401;

    /// `PMM` WCSS Power Management / retention FSM.
    pub const PMM_OFFSET: u32 = 0x00b7_0000;
    pub const PMM_BASE: u32 = WCSS_PHYS_BASE + PMM_OFFSET;
    pub const PMM_SIZE: u32 = 0x0000_02e0;

    /// `ZINC_RFA_CMN` RF Analog Common (PLLs + 12x DAC/ADC chain slices).
    pub const ZINC_RFA_CMN_OFFSET: u32 = 0x00b8_0000;
    pub const ZINC_RFA_CMN_BASE: u32 = WCSS_PHYS_BASE + ZINC_RFA_CMN_OFFSET;
    pub const ZINC_RFA_CMN_SIZE: u32 = 0x0001_0000;

    /// `DBG` WCSS CoreSight debug aperture.
    pub const DBG_OFFSET: u32 = 0x00b9_0000;
    pub const DBG_BASE: u32 = WCSS_PHYS_BASE + DBG_OFFSET;
    pub const DBG_SIZE: u32 = 0x0008_0000;

    /// `RET_AHB` retention AHB block.
    pub const RET_AHB_BASE: u32 = WCSS_PHYS_BASE + 0x00c1_0000;
    pub const RET_AHB_SIZE: u32 = 0x0000_00a0;

    /// `WCSS_WAHB_TSLV` WAHB timeout slave.
    pub const WAHB_TSLV_BASE: u32 = WCSS_PHYS_BASE + 0x00c2_0000;
    pub const WAHB_TSLV_SIZE: u32 = 0x0000_1000;

    /// `CC` WCSS Local Clock & Reset Controller.
    pub const CC_OFFSET: u32 = 0x00c3_0000;
    pub const CC_BASE: u32 = WCSS_PHYS_BASE + CC_OFFSET;
    pub const CC_SIZE: u32 = 0x0001_0000;

    /// `ACMT` & `WRAPPER_ACMT` Address Conversion & Mapping Tables.
    pub const ACMT_BASE: u32 = WCSS_PHYS_BASE + 0x00c4_0000;
    pub const ACMT_SIZE: u32 = 0x0000_1000;
    pub const WRAPPER_ACMT_BASE: u32 = WCSS_PHYS_BASE + 0x00c6_0000;
    pub const WRAPPER_ACMT_SIZE: u32 = 0x0000_1000;

    /// `Q6SS_PUBCSR` QDSP6SS Public CSR.
    pub const Q6SS_PUBCSR_OFFSET: u32 = 0x00d0_0000;
    pub const Q6SS_PUBCSR_BASE: u32 = WCSS_PHYS_BASE + Q6SS_PUBCSR_OFFSET;
    pub const Q6SS_PUBCSR_SIZE: u32 = 0x0008_0000;
    pub const Q6SS_PUB_REG_SIZE: u32 = 0x0000_4040;

    /// `Q6SS_PRIVCSR` QDSP6SS Private CSR (`CSR`, `WDOG`, `L2VIC`, `QTMR`, `SAW2`).
    pub const Q6SS_PRIVCSR_OFFSET: u32 = 0x00d8_0000;
    pub const Q6SS_PRIVCSR_BASE: u32 = WCSS_PHYS_BASE + Q6SS_PRIVCSR_OFFSET;
    pub const Q6SS_PRIVCSR_SIZE: u32 = 0x0008_0000;
    pub const Q6SS_CSR_BASE: u32 = WCSS_PHYS_BASE + 0x00d8_0000;
    /// Q6 watchdog reset/control/status block inside `QDSP6SS_CSR` (`0x0cd8_2000`).
    pub const Q6SS_WDOG_BASE: u32 = WCSS_PHYS_BASE + 0x00d8_2000;
    pub const Q6SS_WDOG_RESET_OFFSET: u32 = 0x0000_0000;
    pub const Q6SS_WDOG_CTL_OFFSET: u32 = 0x0000_0004;
    pub const Q6SS_WDOG_STATUS_OFFSET: u32 = 0x0000_000c;
    pub const Q6SS_WDOG_BARK_TIME_OFFSET: u32 = 0x0000_0010;
    pub const Q6SS_WDOG_BITE_TIME_OFFSET: u32 = 0x0000_0014;
    /// Q6 -> APPS outbound IPC interrupt register (`0x0cd8_5000`).
    pub const Q6SS_IPC_OUT_REG: u32 = WCSS_PHYS_BASE + 0x00d8_5000;
    /// Q6 -> APPS SMP2P doorbell bit (`BIT(10) = 0x400`).
    pub const Q6SS_IPC_BIT_SMP2P: u32 = 1 << 10;
    /// Q6 -> APPS GLINK-SMEM doorbell bit (`BIT(11) = 0x800`).
    pub const Q6SS_IPC_BIT_GLINK: u32 = 1 << 11;
    /// `QDSP6SS_L2VIC` Level-2 Vector Interrupt Controller (`0x0cd9_0000`).
    pub const Q6SS_L2VIC_BASE: u32 = WCSS_PHYS_BASE + 0x00d9_0000;
    pub const Q6SS_L2VIC_SIZE: u32 = 0x0000_1000;
    /// `QDSP6SS_QTMR` Access Control & Frames F0..F2 (`0x0cda_0000..0x0cda_3fff`).
    pub const Q6SS_QTMR_AC_BASE: u32 = WCSS_PHYS_BASE + 0x00da_0000;
    pub const Q6SS_QTMR_F0_BASE: u32 = WCSS_PHYS_BASE + 0x00da_1000;
    pub const Q6SS_QTMR_F1_BASE: u32 = WCSS_PHYS_BASE + 0x00da_2000;
    pub const Q6SS_QTMR_F2_BASE: u32 = WCSS_PHYS_BASE + 0x00da_3000;
    /// `QDSP6SS_SAW2` SPM / AVS power wrapper (`0x0cdb_0000`).
    pub const Q6SS_SAW2_BASE: u32 = WCSS_PHYS_BASE + 0x00db_0000;
    pub const Q6SS_SAW2_SIZE: u32 = 0x0000_1000;
}

/// Static descriptor of a hardware MMIO aperture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    pub name: &'static str,
    pub phys_base: u32,
    pub size: u32,
}

impl MmioRegion {
    /// Construct a new `MmioRegion` descriptor.
    pub const fn new(name: &'static str, phys_base: u32, size: u32) -> Self {
        Self {
            name,
            phys_base,
            size,
        }
    }

    /// Return the inclusive start and exclusive end physical addresses.
    pub const fn phys_end(&self) -> u32 {
        self.phys_base.wrapping_add(self.size)
    }

    /// Check whether `phys_addr` falls within this MMIO region.
    pub const fn contains(&self, phys_addr: u32) -> bool {
        phys_addr >= self.phys_base && phys_addr < self.phys_end()
    }
}

/// Complete table of primary IPQ8074 WCSS hardware blocks extracted from `HWIOBaseMap`.
pub const IPQ8074_WCSS_REGIONS: &[MmioRegion] = &[
    MmioRegion::new("WCSS_ECAHB", wcss::ECAHB_BASE, wcss::ECAHB_SIZE),
    MmioRegion::new("WCSS_UMAC_NOC", wcss::UMAC_NOC_BASE, wcss::UMAC_NOC_SIZE),
    MmioRegion::new("MPSS_TOP_MPSS", wcss::MPSS_TOP_BASE, wcss::MPSS_TOP_SIZE),
    MmioRegion::new("PHYA0", wcss::PHYA0_BASE, wcss::PHY_CORE_SIZE),
    MmioRegion::new("PHYA1", wcss::PHYA1_BASE, wcss::PHY_CORE_SIZE),
    MmioRegion::new("PHYB", wcss::PHYB_BASE, wcss::PHY_CORE_SIZE),
    MmioRegion::new("UMAC_WFSS_CE_0_REG", wcss::UMAC_CE_BASE, wcss::UMAC_CE_SIZE),
    MmioRegion::new(
        "UMAC_CE_COMMON",
        wcss::UMAC_CE_COMMON_BASE,
        wcss::UMAC_CE_COMMON_SIZE,
    ),
    MmioRegion::new("UMAC_CXC_TOP_REG", wcss::UMAC_CXC_BASE, wcss::UMAC_CXC_SIZE),
    MmioRegion::new(
        "UMAC_MAC_TRACER_REG",
        wcss::UMAC_TRACER_BASE,
        wcss::UMAC_TRACER_SIZE,
    ),
    MmioRegion::new("UMAC_WBM_REG", wcss::UMAC_WBM_BASE, wcss::UMAC_WBM_SIZE),
    MmioRegion::new("UMAC_REO_REG", wcss::UMAC_REO_BASE, wcss::UMAC_REO_SIZE),
    MmioRegion::new("UMAC_TQM_REG", wcss::UMAC_TQM_BASE, wcss::UMAC_TQM_SIZE),
    MmioRegion::new(
        "UMAC_MAC_UMCMN_REG",
        wcss::UMAC_UMCMN_BASE,
        wcss::UMAC_UMCMN_SIZE,
    ),
    MmioRegion::new("UMAC_MAC_TCL_REG", wcss::UMAC_TCL_BASE, wcss::UMAC_TCL_SIZE),
    MmioRegion::new("WMAC0", wcss::WMAC0_BASE, wcss::WMAC_STRIDE),
    MmioRegion::new("WMAC1", wcss::WMAC1_BASE, wcss::WMAC_STRIDE),
    MmioRegion::new("WMAC2", wcss::WMAC2_BASE, wcss::WMAC_STRIDE),
    MmioRegion::new("WCMN", wcss::WCMN_BASE, wcss::WCMN_SIZE),
    MmioRegion::new("WFSS_PMM", wcss::WFSS_PMM_BASE, wcss::WFSS_PMM_SIZE),
    MmioRegion::new("PMM", wcss::PMM_BASE, wcss::PMM_SIZE),
    MmioRegion::new(
        "ZINC_RFA_CMN",
        wcss::ZINC_RFA_CMN_BASE,
        wcss::ZINC_RFA_CMN_SIZE,
    ),
    MmioRegion::new("DBG", wcss::DBG_BASE, wcss::DBG_SIZE),
    MmioRegion::new("CC", wcss::CC_BASE, wcss::CC_SIZE),
    MmioRegion::new(
        "Q6SS_PUBCSR",
        wcss::Q6SS_PUBCSR_BASE,
        wcss::Q6SS_PUBCSR_SIZE,
    ),
    MmioRegion::new(
        "Q6SS_PRIVCSR",
        wcss::Q6SS_PRIVCSR_BASE,
        wcss::Q6SS_PRIVCSR_SIZE,
    ),
];

/// Convert a physical address inside `WCSS_WCSS` (`0x0c00_0000..0x0dff_ffff`) into the
/// stock Qualcomm QURT virtual address (`0xe500_0000..0xe6ff_ffff`).
pub const fn wcss_phys_to_q6_virt(phys: u32) -> Option<u32> {
    if phys >= WCSS_PHYS_BASE && phys < WCSS_PHYS_BASE + WCSS_SIZE {
        Some((phys - WCSS_PHYS_BASE) + WCSS_Q6_VIRT_BASE)
    } else {
        None
    }
}

/// Convert a stock Qualcomm QURT WCSS virtual address (`0xe500_0000..0xe6ff_ffff`) back to
/// its physical address (`0x0c00_0000..0x0dff_ffff`).
pub const fn wcss_q6_virt_to_phys(virt: u32) -> Option<u32> {
    if virt >= WCSS_Q6_VIRT_BASE && virt < WCSS_Q6_VIRT_BASE + WCSS_SIZE {
        Some((virt - WCSS_Q6_VIRT_BASE) + WCSS_PHYS_BASE)
    } else {
        None
    }
}

/// Issue a full memory/device ordering barrier.
///
/// On Hexagon (`target_arch = "hexagon"`), emits `barrier; syncht` to guarantee posted
/// MMIO writes (such as CE/SRNG HP/TP doorbells and IPC kicks) complete before continuing.
#[inline(always)]
pub fn mmio_barrier() {
    #[cfg(target_arch = "hexagon")]
    {
        // SAFETY: `barrier` and `syncht` are architectural Hexagon ordering instructions
        // with no register or stack side effects.
        unsafe {
            core::arch::asm!("barrier", "syncht", options(nostack, preserves_flags));
        }
    }

    #[cfg(not(target_arch = "hexagon"))]
    {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Perform a volatile 32-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be a valid, 4-byte-aligned mapped MMIO register address whose clock and
/// power domain are ungated.
#[inline(always)]
pub unsafe fn mmio_read32(addr: usize) -> u32 {
    ptr::read_volatile(addr as *const u32)
}

/// Perform a volatile 32-bit MMIO write of `value` to `addr`.
///
/// # Safety
/// `addr` must be a valid, 4-byte-aligned mapped MMIO register address whose clock and
/// power domain are ungated.
#[inline(always)]
pub unsafe fn mmio_write32(addr: usize, value: u32) {
    ptr::write_volatile(addr as *mut u32, value);
}

/// Perform a volatile 32-bit MMIO write followed by a full device barrier (`barrier; syncht`).
///
/// # Safety
/// Same requirements as [`mmio_write32`].
#[inline(always)]
pub unsafe fn mmio_write32_barrier(addr: usize, value: u32) {
    mmio_write32(addr, value);
    mmio_barrier();
}

/// Read-modify-write a 32-bit MMIO register, setting all bits in `mask`.
///
/// # Safety
/// Same requirements as [`mmio_read32`] and [`mmio_write32`].
#[inline(always)]
pub unsafe fn mmio_set_bits32(addr: usize, mask: u32) -> u32 {
    let updated = mmio_read32(addr) | mask;
    mmio_write32(addr, updated);
    updated
}

/// Read-modify-write a 32-bit MMIO register, clearing all bits in `mask`.
///
/// # Safety
/// Same requirements as [`mmio_read32`] and [`mmio_write32`].
#[inline(always)]
pub unsafe fn mmio_clear_bits32(addr: usize, mask: u32) -> u32 {
    let updated = mmio_read32(addr) & !mask;
    mmio_write32(addr, updated);
    updated
}

/// Read-modify-write a 32-bit MMIO register, replacing bits in `clear_mask` with `set_bits`.
///
/// # Safety
/// Same requirements as [`mmio_read32`] and [`mmio_write32`].
#[inline(always)]
pub unsafe fn mmio_rmw32(addr: usize, clear_mask: u32, set_bits: u32) -> u32 {
    let updated = (mmio_read32(addr) & !clear_mask) | (set_bits & clear_mask);
    mmio_write32(addr, updated);
    updated
}
