//! Hardware register architecture, DMA descriptors, M3 IPC layout, NSS offload
//! contract, and 128 KiB BDF TLV parser for Qualcomm **IPQ8074 (Hawkeye hw2.0)** WCSS.
//!
//! Every physical MMIO address, register offset, descriptor bitfield, and BDF TLV layout
//! in this crate is cross-verified directly against:
//! - Unpacked IPQ8074 hw2.0 Q6 Hexagon v55 firmware (`WLAN.HK.2.9.0.1-02146`) embedded
//!   DAL `HWIOBaseMap` (`0x4b508d30` / `0x4b5095d8`, 365 WCSS sub-blocks) and disassembly,
//! - Unpacked IPQ8074 hw2.0 Cortex-M3 PHY PCSS firmware (`m3_fw.elf`),
//! - Real IPQ8074 hw2.0 128 KiB `board-2.bin` BDF blobs, and
//! - Linux `drivers/net/wireless/ath/ath11k/` and OpenWrt `qca-nss-drv` (`nss_wifili`).

#![no_std]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod ap_rx;
pub mod ap_tx;
pub mod bdf;
pub mod ce_hw;
pub mod hwio;
pub mod lmac;
pub mod nss;
pub mod peer;
pub mod phy_rf;
pub mod phya_5g_160_ini;
pub mod phyb_2g_rx_ini;
pub mod rf_cal;
pub mod srng_hw;
pub mod txfd_tx_ini;
pub mod umac_lmac_hw;

use core::fmt;

/// Error type returned by hardware register / BDF parsing helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwError {
    /// Copy Engine index outside `0..12`.
    InvalidCeIndex(u8),
    /// Ring index outside the hardware block's supported count.
    InvalidRingIndex(u8),
    /// Radio / LMAC / PHY index outside `0..3`.
    InvalidRadioIndex(u8),
    /// RF chain index outside `0..4`.
    InvalidChainIndex(u8),
    /// MAC address slot index outside `0..6`.
    InvalidMacSlot(usize),
    /// Frame control, IV or the hardware key does not match this TX request.
    InvalidTxProtection,
    /// Buffer length is too short or does not match expected BDF size.
    InvalidLength { expected: usize, actual: usize },
    /// 16-bit XOR checksum across the BDF did not equal `0xFFFF`.
    ChecksumMismatch { computed: u16 },
    /// BDF TLV framing is malformed or extends beyond the buffer.
    MalformedTlv {
        offset: usize,
        section_id: u16,
        section_len: u16,
    },
    /// Requested BDF TLV section was not present.
    SectionNotFound(u16),
    /// Field offset out of range within a BDF section.
    OutOfBounds { offset: usize, len: usize },
}

impl fmt::Display for HwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            HwError::InvalidCeIndex(id) => {
                write!(f, "invalid Copy Engine index {id} (valid: 0..12)")
            }
            HwError::InvalidRingIndex(id) => {
                write!(f, "invalid SRNG ring index {id}")
            }
            HwError::InvalidRadioIndex(id) => {
                write!(f, "invalid IPQ8074 radio/LMAC/PHY index {id} (valid: 0..3)")
            }
            HwError::InvalidChainIndex(id) => {
                write!(f, "invalid RF chain index {id} (valid: 0..4)")
            }
            HwError::InvalidMacSlot(slot) => {
                write!(f, "invalid BDF MAC address slot {slot} (valid: 0..6)")
            }
            HwError::InvalidTxProtection => {
                write!(f, "invalid transmit protection parameters")
            }
            HwError::InvalidLength { expected, actual } => {
                write!(f, "invalid length: expected {expected} bytes, got {actual}")
            }
            HwError::ChecksumMismatch { computed } => {
                write!(
                    f,
                    "BDF XOR16 checksum mismatch: computed 0x{computed:04x}, expected 0xffff"
                )
            }
            HwError::MalformedTlv {
                offset,
                section_id,
                section_len,
            } => {
                write!(
                    f,
                    "malformed BDF TLV at 0x{offset:05x} (id={section_id}, len=0x{section_len:04x})"
                )
            }
            HwError::SectionNotFound(id) => {
                write!(f, "BDF TLV section {id} not found")
            }
            HwError::OutOfBounds { offset, len } => {
                write!(
                    f,
                    "out-of-bounds access at offset 0x{offset:x} (len=0x{len:x})"
                )
            }
        }
    }
}

/// Crate-wide `Result` alias.
pub type Result<T> = core::result::Result<T, HwError>;
