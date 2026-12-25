//! IPQ8074 (Hawkeye hw2.0) tri-radio LMAC (`WMAC0` / `WMAC1` / `WMAC2`) hardware
//! sub-block definitions (`0x0ca8_0000`, `0x0cac_0000`, `0x0cb0_0000`; `0x40000` stride).
//!
//! All 19 per-WMAC sub-blocks match Qualcomm's DAL `HWIOBaseMap` inside `q6_fw.elf`.

use crate::hwio::wcss;
use crate::{HwError, Result};

/// Number of hardware LMAC instances on IPQ8074.
pub const WMAC_COUNT: u8 = 3;

/// Byte stride between consecutive WMAC instances (`256` KiB).
pub const WMAC_STRIDE: u32 = wcss::WMAC_STRIDE;

/// Hardware LMAC radio identifier on IPQ8074.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WmacId {
    /// `WMAC0` (`0x0ca8_0000`) — 5 GHz-High radio.
    Wmac0 = 0,
    /// `WMAC1` (`0x0cac_0000`) — 2.4 GHz radio.
    Wmac1 = 1,
    /// `WMAC2` (`0x0cb0_0000`) — 5 GHz-Low radio.
    Wmac2 = 2,
}

impl WmacId {
    /// Convert a numeric MAC index (`0..3`) into a typed `WmacId`.
    pub const fn from_index(idx: u8) -> Result<Self> {
        match idx {
            0 => Ok(WmacId::Wmac0),
            1 => Ok(WmacId::Wmac1),
            2 => Ok(WmacId::Wmac2),
            _ => Err(HwError::InvalidRadioIndex(idx)),
        }
    }

    /// Physical base address of this LMAC instance (`0x0ca8_0000`, `0x0cac_0000`, or `0x0cb0_0000`).
    pub const fn phys_base(self) -> u32 {
        wcss::WMAC0_BASE + (self as u32) * WMAC_STRIDE
    }
}

/// All 19 sub-blocks inside each IPQ8074 `WMACn` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WmacSubBlock {
    /// `MAC_PDG_REG` (`+0x00000`, `0x3000` B) — Packet Data Generator.
    Pdg,
    /// `TXDMA_MAC_TXDMA_REG` (`+0x03000`, `0x3000` B) — TX DMA.
    Txdma,
    /// `RXDMA_MAC_RXDMA_REG` (`+0x06000`, `0x3000` B) — Primary RX DMA 0.
    Rxdma0,
    /// `MAC_MCMN_REG` (`+0x09000`, `0x3000` B) — MAC Common (TSF, BSSID, IRQs).
    Mcmn,
    /// `MAC_RXPCU_REG` (`+0x0c000`, `0x3000` B) — RX Protocol Control Unit.
    Rxpcu,
    /// `MAC_TXPCU_REG` (`+0x0f000`, `0x3000` B) — TX Protocol Control Unit.
    Txpcu,
    /// `MAC_AMPI_REG` (`+0x12000`, `0x3000` B) — AST / MAC-PHY Interface.
    Ampi,
    /// `RXOLE_MAC_RXOLE_REG` (`+0x15000`, `0x3000` B) — RX Offload Engine.
    Rxole,
    /// `A_RXOLE_PARSER_REG` (`+0x18000`, `0x3000` B) — RXOLE Parser.
    RxoleParser,
    /// `CCE_MAC_CCE_REG` (`+0x1b000`, `0x3000` B) — Per-MAC CCE.
    Cce,
    /// `TXOLE_MAC_TXOLE_REG` (`+0x1e000`, `0x3000` B) — TX Offload Engine.
    Txole,
    /// `A_TXOLE_PARSER_REG` (`+0x21000`, `0x3000` B) — TXOLE Parser.
    TxoleParser,
    /// `MAC_RRI_REG` (`+0x24000`, `0x3000` B) — Register Read/Write Interface.
    Rri,
    /// `MAC_CRYPTO_REG` (`+0x27000`, `0x3000` B) — Hardware AES-CCMP/GCMP/TKIP Crypto.
    Crypto,
    /// `MAC_HWSCH_REG` (`+0x2a000`, `0x6000` B) — Hardware Scheduler (`HWSCH`).
    Hwsch,
    /// `MAC_MXI_REG` (`+0x30000`, `0x3000` B) — MAC External Interface (`MXI`).
    Mxi,
    /// `MAC_SFM_REG` (`+0x33000`, `0x3000` B) — Shared Frame Memory (`SFM`).
    Sfm,
    /// `RXDMA1_MAC_RXDMA1_REG` (`+0x36000`, `0x3000` B) — Secondary / Monitor RX DMA 1.
    Rxdma1,
    /// `MAC_LPEC_REG` (`+0x39000`, `0x6000` B) — Low-Power Event Controller (`LPEC`).
    Lpec,
}

impl WmacSubBlock {
    /// Byte offset of this sub-block relative to its enclosing `WMACn` base.
    pub const fn offset(self) -> u32 {
        match self {
            WmacSubBlock::Pdg => 0x0000_0000,
            WmacSubBlock::Txdma => 0x0000_3000,
            WmacSubBlock::Rxdma0 => 0x0000_6000,
            WmacSubBlock::Mcmn => 0x0000_9000,
            WmacSubBlock::Rxpcu => 0x0000_c000,
            WmacSubBlock::Txpcu => 0x0000_f000,
            WmacSubBlock::Ampi => 0x0001_2000,
            WmacSubBlock::Rxole => 0x0001_5000,
            WmacSubBlock::RxoleParser => 0x0001_8000,
            WmacSubBlock::Cce => 0x0001_b000,
            WmacSubBlock::Txole => 0x0001_e000,
            WmacSubBlock::TxoleParser => 0x0002_1000,
            WmacSubBlock::Rri => 0x0002_4000,
            WmacSubBlock::Crypto => 0x0002_7000,
            WmacSubBlock::Hwsch => 0x0002_a000,
            WmacSubBlock::Mxi => 0x0003_0000,
            WmacSubBlock::Sfm => 0x0003_3000,
            WmacSubBlock::Rxdma1 => 0x0003_6000,
            WmacSubBlock::Lpec => 0x0003_9000,
        }
    }

    /// Aperture size in bytes reported by Qualcomm's DAL `HWIOBaseMap`.
    pub const fn size(self) -> u32 {
        match self {
            WmacSubBlock::Hwsch | WmacSubBlock::Lpec => 0x0000_6000,
            _ => 0x0000_3000,
        }
    }

    /// Physical base address of this sub-block on `mac`.
    pub const fn phys_base(self, mac: WmacId) -> u32 {
        mac.phys_base() + self.offset()
    }
}

/// Complete ordered list of all 19 sub-blocks inside each IPQ8074 `WMACn`.
pub const ALL_WMAC_SUB_BLOCKS: [WmacSubBlock; 19] = [
    WmacSubBlock::Pdg,
    WmacSubBlock::Txdma,
    WmacSubBlock::Rxdma0,
    WmacSubBlock::Mcmn,
    WmacSubBlock::Rxpcu,
    WmacSubBlock::Txpcu,
    WmacSubBlock::Ampi,
    WmacSubBlock::Rxole,
    WmacSubBlock::RxoleParser,
    WmacSubBlock::Cce,
    WmacSubBlock::Txole,
    WmacSubBlock::TxoleParser,
    WmacSubBlock::Rri,
    WmacSubBlock::Crypto,
    WmacSubBlock::Hwsch,
    WmacSubBlock::Mxi,
    WmacSubBlock::Sfm,
    WmacSubBlock::Rxdma1,
    WmacSubBlock::Lpec,
];

/// Typed MMIO helper for addressing registers within a specific LMAC instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmacMmio {
    mac: WmacId,
}

impl WmacMmio {
    /// Create a typed handle for `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// LMAC identifier.
    pub const fn id(&self) -> WmacId {
        self.mac
    }

    /// Base physical address of `sub_block` on this LMAC.
    pub const fn sub_block_base(&self, sub_block: WmacSubBlock) -> u32 {
        sub_block.phys_base(self.mac)
    }

    /// Physical address of a register at `reg_offset` inside `sub_block`.
    pub const fn reg(&self, sub_block: WmacSubBlock, reg_offset: u32) -> u32 {
        sub_block.phys_base(self.mac) + reg_offset
    }
}
