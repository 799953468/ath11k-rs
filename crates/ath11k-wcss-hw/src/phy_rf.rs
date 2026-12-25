//! IPQ8074 (Hawkeye hw2.0) PHY (`PHYA0`/`PHYA1`/`PHYB`), RF Analog Common (`ZINC_RFA_CMN`),
//! Power/Clock/Reset (`WCMN`/`WFSS_PMM`/`PMM`/`CC`), and Q6 <-> Cortex-M3 PCSS IPC definitions.
//!
//! Verified against `q6_fw.elf` DAL `HWIOBaseMap` (`0x4b5095d8`) and `m3_fw.elf` Thumb-2 disassembly.

use crate::hwio::wcss;
use crate::{HwError, Result};

/// Number of PHY baseband instances (`PHYA0`, `PHYA1`, `PHYB`).
pub const PHY_COUNT: u8 = 3;

/// Number of RF antenna chains per PHY (`CH0..CH3`).
pub const CHAINS_PER_PHY: u8 = 4;

/// Stride between PHY instances (`2` MiB = `0x0020_0000`).
pub const PHY_STRIDE: u32 = wcss::PHY_STRIDE;

/// Hardware PHY instance identifier on IPQ8074.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PhyId {
    /// `PHYA0` (`0x0c40_0000`) — 5 GHz-High 4x4 PHY.
    PhyA0 = 0,
    /// `PHYA1` (`0x0c60_0000`) — 5 GHz-Low 4x4 PHY.
    PhyA1 = 1,
    /// `PHYB` (`0x0c80_0000`) — 2.4 GHz 4x4/2x2 PHY.
    PhyB = 2,
}

impl PhyId {
    /// Convert a numeric PHY index (`0..3`) into a typed `PhyId`.
    pub const fn from_index(idx: u8) -> Result<Self> {
        match idx {
            0 => Ok(PhyId::PhyA0),
            1 => Ok(PhyId::PhyA1),
            2 => Ok(PhyId::PhyB),
            _ => Err(HwError::InvalidRadioIndex(idx)),
        }
    }

    /// Physical base address of this PHY instance (`0x0c40_0000`, `0x0c60_0000`, or `0x0c80_0000`).
    pub const fn phys_base(self) -> u32 {
        wcss::PHYA0_BASE + (self as u32) * PHY_STRIDE
    }
}

/// All 16 sub-blocks inside each IPQ8074 PHY instance (`PHYA0`, `PHYA1`, `PHYB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhySubBlock {
    /// `PCSS_PDMEM` (`+0x000000`, `0x80000` B = 512 KiB) — M3 local SRAM.
    PcssPdmem,
    /// `PCSS` (`+0x080000`, `0x00400` B) — PHY M3 control/reset/IPC registers.
    Pcss,
    /// `PCSS_DMAC0` (`+0x080400`, `0x00400` B).
    Dmac0,
    /// `PCSS_DMAC1` (`+0x080800`, `0x00400` B).
    Dmac1,
    /// `PCSS_DMAC2` (`+0x080c00`, `0x00400` B).
    Dmac2,
    /// `PCSS_DMAC3` (`+0x081000`, `0x00400` B).
    Dmac3,
    /// `PCSS_DMAC4` (`+0x081400`, `0x00400` B).
    Dmac4,
    /// `PCSS_DUALT` (`+0x081800`, `0x00400` B) — Dual Timer.
    DualTimer,
    /// `PCSS_WDOG` (`+0x081c00`, `0x00d00` B) — Watchdog.
    Watchdog,
    /// `NOC` (`+0x084000`, `0x04000` B) — PHY internal NoC.
    Noc,
    /// `TXTD` (`+0x088000`, `0x08000` B) — TX Time-Domain (IFFT/DPD/IQ).
    Txtd,
    /// `TXFD` (`+0x100000`, `0x20000` B) — TX Frequency-Domain (LDPC/HE-SIG-B/TXBF).
    Txfd,
    /// `ROBE` (`+0x120000`, `0x08000` B) — RX Output Back-End.
    Robe,
    /// `RXTD` (`+0x128000`, `0x08000` B) — RX Time-Domain (AGC/FFT/RXDCO/DFS).
    Rxtd,
    /// `DEMFRONT` (`+0x130000`, `0x70000` B) — Demodulation Front-End (MIMO/OFDMA/CBF).
    Demfront,
    /// `PHYRF` (`+0x1a0000`, `0x20000` B) — PHY-RF Control (TPC/GLUT/FEM).
    Phyrf,
    /// `IRON2G` (`+0x1c0000`, `0x40000` B) — Iron2G RF transceiver digital bridge.
    Iron2g,
}

impl PhySubBlock {
    /// Byte offset relative to the PHY instance base (also equals M3's local address!).
    pub const fn offset(self) -> u32 {
        match self {
            PhySubBlock::PcssPdmem => 0x0000_0000,
            PhySubBlock::Pcss => 0x0008_0000,
            PhySubBlock::Dmac0 => 0x0008_0400,
            PhySubBlock::Dmac1 => 0x0008_0800,
            PhySubBlock::Dmac2 => 0x0008_0c00,
            PhySubBlock::Dmac3 => 0x0008_1000,
            PhySubBlock::Dmac4 => 0x0008_1400,
            PhySubBlock::DualTimer => 0x0008_1800,
            PhySubBlock::Watchdog => 0x0008_1c00,
            PhySubBlock::Noc => 0x0008_4000,
            PhySubBlock::Txtd => 0x0008_8000,
            PhySubBlock::Txfd => 0x0010_0000,
            PhySubBlock::Robe => 0x0012_0000,
            PhySubBlock::Rxtd => 0x0012_8000,
            PhySubBlock::Demfront => 0x0013_0000,
            PhySubBlock::Phyrf => 0x001a_0000,
            PhySubBlock::Iron2g => 0x001c_0000,
        }
    }

    /// Aperture size in bytes from Qualcomm's DAL `HWIOBaseMap`.
    pub const fn size(self) -> u32 {
        match self {
            PhySubBlock::PcssPdmem => 0x0008_0000,
            PhySubBlock::Pcss
            | PhySubBlock::Dmac0
            | PhySubBlock::Dmac1
            | PhySubBlock::Dmac2
            | PhySubBlock::Dmac3
            | PhySubBlock::Dmac4
            | PhySubBlock::DualTimer => 0x0000_0400,
            PhySubBlock::Watchdog => 0x0000_0d00,
            PhySubBlock::Noc => 0x0000_4000,
            PhySubBlock::Txtd | PhySubBlock::Robe | PhySubBlock::Rxtd => 0x0000_8000,
            PhySubBlock::Txfd | PhySubBlock::Phyrf => 0x0002_0000,
            PhySubBlock::Demfront => 0x0007_0000,
            PhySubBlock::Iron2g => 0x0004_0000,
        }
    }

    /// Physical base address of this sub-block on `phy`.
    pub const fn phys_base(self, phy: PhyId) -> u32 {
        phy.phys_base() + self.offset()
    }
}

/// `ZINC_RFA_CMN` (`0x0cb8_0000`) RF Analog Common PLL & 12-chain DAC/ADC/RBIST registers.
pub mod zinc_rfa {
    use super::{PhyId, CHAINS_PER_PHY};
    use crate::hwio::wcss;
    use crate::{HwError, Result};

    pub const BASE: u32 = wcss::ZINC_RFA_CMN_BASE;
    pub const PLL_A_BASE: u32 = BASE;
    pub const BIASCLKS_A_BASE: u32 = BASE + 0x0100;
    pub const PLL_B_BASE: u32 = BASE + 0x2000;
    pub const BIASCLKS_B_BASE: u32 = BASE + 0x2100;
    pub const PHYB_ROOTCLKGEN_BASE: u32 = BASE + 0x4000;

    /// Base of the 12 per-chain slices (`PHYA0 CH0..3`, `PHYA1 CH0..3`, `PHYB CH0..3`).
    pub const CHAIN_ARRAY_BASE: u32 = BASE + 0x8000;
    /// Byte stride per chain slice (`2` KiB = `0x800`).
    pub const CHAIN_STRIDE: u32 = 0x0800;

    /// Sub-block offsets inside each `0x800`-byte chain slice.
    pub const RBIST_TX_OFFSET: u32 = 0x0000;
    pub const RBIST_RX_OFFSET: u32 = 0x0100;
    pub const WL_DAC_OFFSET: u32 = 0x0180;
    pub const WL_DAC_DIG_CORRECTION_OFFSET: u32 = 0x01c0;
    pub const WL_DAC_MISC_OFFSET: u32 = 0x02c0;
    pub const WL_ADC_OFFSET: u32 = 0x0340;
    pub const WL_ADC_POSTPROC_I_EVEN_OFFSET: u32 = 0x0400;
    pub const WL_ADC_POSTPROC_I_ODD_OFFSET: u32 = 0x0440;
    pub const WL_ADC_POSTPROC_Q_EVEN_OFFSET: u32 = 0x0480;
    pub const WL_ADC_POSTPROC_Q_ODD_OFFSET: u32 = 0x04c0;
    pub const WL_ADC_POSTPROC_RO_OFFSET: u32 = 0x0500;
    pub const WL_BB_CLKGEN_OFFSET: u32 = 0x0600;

    /// Compute the physical base address of the `0x800`-byte DAC/ADC slice for `(phy, chain)`.
    pub const fn chain_slice_base(phy: PhyId, chain: u8) -> Result<u32> {
        if chain >= CHAINS_PER_PHY {
            return Err(HwError::InvalidChainIndex(chain));
        }
        let linear_idx = (phy as u32) * (CHAINS_PER_PHY as u32) + (chain as u32);
        Ok(CHAIN_ARRAY_BASE + linear_idx * CHAIN_STRIDE)
    }
}

/// WCSS Common, Power Management, and Local Clock/Reset Controller blocks.
pub mod power_clock {
    use crate::hwio::wcss;

    /// `WCMN` (`0x0cb5_0000`) — WCSS Common CSR, global IRQ & reset controls.
    pub const WCMN_BASE: u32 = wcss::WCMN_BASE;
    pub const WCMN_RESET_CTRL: u32 = WCMN_BASE + 0x000c;
    pub const WCMN_CLK_MISC_0: u32 = WCMN_BASE + 0x0028;
    pub const WCMN_CLK_MISC_1: u32 = WCMN_BASE + 0x002c;
    pub const WCMN_IRQ_STATUS: u32 = WCMN_BASE + 0x0420;
    pub const WCMN_CFG_STATUS: u32 = WCMN_BASE + 0x085c;

    /// `WFSS_PMM` (`0x0cb6_0000`) — WFSS Power Management Module.
    pub const WFSS_PMM_BASE: u32 = wcss::WFSS_PMM_BASE;
    pub const WFSS_PMM_CTRL_0: u32 = WFSS_PMM_BASE + 0x00d0;
    pub const WFSS_PMM_CTRL_1: u32 = WFSS_PMM_BASE + 0x2460;

    /// `PMM` (`0x0cb7_0000`) — WCSS Power / Retention FSM.
    pub const PMM_BASE: u32 = wcss::PMM_BASE;
    pub const PMM_SCRATCH_0: u32 = PMM_BASE + 0x0160;
    pub const PMM_SCRATCH_1: u32 = PMM_BASE + 0x0170;
    pub const PMM_DOMAIN_CTRL_0: u32 = PMM_BASE + 0x01c4;
    pub const PMM_DOMAIN_CTRL_1: u32 = PMM_BASE + 0x01c8;

    /// `CC` (`0x0cc3_0000`) — WCSS Local Clock & Reset Controller (84 Q6-verified offsets).
    pub const CC_BASE: u32 = wcss::CC_BASE;
    pub const CC_PRIMARY_RANGE_START: u32 = CC_BASE + 0x0058;
    pub const CC_PRIMARY_RANGE_END: u32 = CC_BASE + 0x02f0;
}

/// Q6 <-> Cortex-M3 (`m3_fw.elf`) PHY PCSS Shared PDMEM Mailbox & Doorbell Protocol.
pub mod pcss_m3_ipc {
    use super::{PhyId, PhySubBlock};

    /// M3 firmware image size (`320` KiB) loaded into `PCSS_PDMEM` (`0x0000_0000..0x0004_ffff`).
    pub const M3_IMAGE_SIZE: u32 = 0x0005_0000;
    /// M3 initial stack pointer (`0x0004_fff0`) and Reset_Handler Thumb entry (`0x0000_0401`).
    pub const M3_INITIAL_SP: u32 = 0x0004_fff0;
    pub const M3_RESET_HANDLER: u32 = 0x0000_0401;

    /// Shared Q6 <-> M3 IPC header range inside `PCSS_PDMEM` (`+0x0480..+0x09ff`).
    pub const PDMEM_IPC_HEADER_OFFSET: u32 = 0x0480;
    /// Offset where M3 startup (`0x27958`) writes its IPC descriptor table pointer (`0x0001_d17c`).
    pub const PDMEM_IPC_TABLE_PTR_OFFSET: u32 = 0x0490;
    /// Offset where M3 startup (`0x2796c`) writes its IPC ring count (`8`).
    pub const PDMEM_IPC_RING_COUNT_OFFSET: u32 = 0x0494;
    /// Q6-verified M3 status / telemetry / ring control offsets inside `PCSS_PDMEM`.
    pub const PDMEM_STATUS_0_OFFSET: u32 = 0x07d8;
    pub const PDMEM_STATUS_1_OFFSET: u32 = 0x0828;
    pub const PDMEM_STATUS_2_OFFSET: u32 = 0x0888;
    pub const PDMEM_IPC_RING_ACK_OFFSET: u32 = 0x093c;

    /// `PCSS` register offsets (`0x0008_0000` in M3 space, `PHY_BASE + 0x08_0000` in Q6 space).
    pub const PCSS_BOOT_CTRL_OFFSET: u32 = 0x0010;
    pub const PCSS_IPC_TRACE_OFFSET: u32 = 0x0030;
    pub const PCSS_IPC_DOORBELL_OFFSET: u32 = 0x0034;
    pub const PCSS_IPC_STATUS_OFFSET: u32 = 0x0038;

    /// UMAC M3 (`MPSS_TOP`) reset/kick control register (`0x0c28_0000`, `BIT(4)` set by Q6).
    pub const MPSS_PCSS_CTRL: u32 = crate::hwio::wcss::MPSS_PCSS_BASE;
    pub const MPSS_PCSS_KICK_BIT: u32 = 1 << 4;

    /// Physical address of `PCSS_PDMEM` + `offset` on `phy`.
    pub const fn pdmem_addr(phy: PhyId, offset: u32) -> u32 {
        PhySubBlock::PcssPdmem.phys_base(phy) + offset
    }

    /// Physical address of `PCSS` + `offset` on `phy`.
    pub const fn pcss_reg(phy: PhyId, offset: u32) -> u32 {
        PhySubBlock::Pcss.phys_base(phy) + offset
    }
}
