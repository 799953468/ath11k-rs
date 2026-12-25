//! Complete Qualcomm IPQ8074 (128 KiB, 30-section TLV) and IPQ6018 (64 KiB, 31-section TLV)
//! Board Data File (`BDF`) parser, `XOR16 == 0xFFFF` checksum verifier/recalculator,
//! structured section accessors, and safe in-place MAC/regDmn mutator.
//!
//! Verified against all 11 real IPQ8074 hw2.0 BDF blobs in `unpacked/IPQ8074/hw2.0/board/`.

use alloc::vec::Vec;

use crate::{HwError, Result};

/// Standard IPQ8074 hw2.0 BDF size in bytes (`128` KiB = `0x20000`).
pub const IPQ8074_BDF_SIZE: usize = 131_072;

/// Standard IPQ6018 hw1.0 BDF size in bytes (`64` KiB = `0x10000`).
pub const IPQ6018_BDF_SIZE: usize = 65_536;

/// Expected 16-bit XOR checksum across a valid Qualcomm BDF (`0xFFFF`).
pub const BDF_XOR16_EXPECTED: u16 = 0xffff;

/// Offset of the 16-bit compensating checksum field inside Section 1 (`0x000a..0x000b`).
pub const BDF_CHECKSUM_OFFSET: usize = 0x000a;

/// Number of factory default MAC address slots in Section 1 (`0x000e..0x0031`).
pub const BDF_MAC_SLOT_COUNT: usize = 6;

/// Well-known IPQ8074 BDF TLV section identifiers (`ID = 1..30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum BdfSectionId {
    /// Section 1 (`0x00000`, `1028` B): Base header, checksum, 6x MACs, board_id, regDmn, XTAL.
    BaseHeader = 1,
    /// Section 2 (`0x00408`, `508` B): Tri-radio (`3 x 168` B) chain masks & FEM config.
    RadioChainMasks = 2,
    /// Section 3 (`0x00608`, `524` B): PHY / spur / modal header.
    PhyModalSpur = 3,
    /// Section 4 (`0x00818`, `1052` B): 2G/5G FEM / antenna switch / gain config.
    FemAntennaCfg = 4,
    /// Section 5 (`0x00c38`, `704` B): Extended chain-mask & band capabilities.
    ChainMaskExt = 5,
    /// Section 7 (`0x011cc`, `280` B): 2G/5G Noise Floor (`NF`) & CCA thresholds.
    NfCcaThresh = 7,
    /// Section 8 (`0x012e8`, `39628` B): 2G/5G TX power calibration piers (`calPierData` / `CLPC`).
    CalPierData = 8,
    /// Section 9 (`0x0adb8`, `1832` B): TX gain / GLUT / DAC backoff tables.
    TxGainGlut = 9,
    /// Section 10 (`0x0b4e4`, `2052` B): 2G target power piers & base rates.
    TargetPwr2gPiers = 10,
    /// Section 11 (`0x0bcec`, `188` B): Thermal / slope / power-delta compensation.
    ThermalComp = 11,
    /// Section 12 (`0x0bdac`, `5124` B): Per-rate target power tables (`0.25 dBm` units).
    TargetPowerRates = 12,
    /// Section 13 (`0x0d1b4`, `37864` B): Conformance Test Limit (`CTL`) regulatory power tables.
    CtlTables = 13,
    /// Section 14 (`0x165a0`, `2052` B): 2G/5G PAPRD / DPD training config.
    PaprdDpdCfg = 14,
    /// Section 15 (`0x16da8`, `6148` B): SAR / extended regulatory limits.
    SarTables = 15,
    /// Section 18 (`0x18e28`, `340` B): TPC power measurement delay / closed-loop timing.
    TpcTiming = 18,
    /// Section 20 (`0x19788`, `7172` B): RX gain / LNA / FEM calibration & RSSI offsets.
    RxGainLna = 20,
    /// Section 21 (`0x1b390`, `84` B): Per-chain power delta / max Tx power caps.
    PerChainPwrCaps = 21,
    /// Section 24 (`0x1b5a8`, `652` B): Per-band RX gain temp comp.
    RxGainTempComp = 24,
    /// Section 25 (`0x1b838`, `92` B): 5 GHz one-point calibration frequency piers (`4800 + 5*b`).
    CalPiers5g = 25,
    /// Section 26 (`0x1b898`, `40` B): Band-edge / channel backoff LUT.
    BandEdgeBackoff = 26,
    /// Section 28 (`0x1bcac`, `14448` B): Pre-calibrated DPD / RxGain factory cal data.
    PreCalDpdRxGain = 28,
}

/// Zero-copy view of one TLV section inside a Qualcomm BDF binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdfSection<'a> {
    /// Section identifier (`1..30` on IPQ8074).
    pub id: u16,
    /// Starting byte offset of this TLV header within the BDF file.
    pub offset: usize,
    /// Section payload length after the 4-byte `(id, len)` header (includes the 4-byte reserved field).
    pub section_len: u16,
    /// 4-byte reserved/sub-version word immediately following `(id, len)`.
    pub reserved: u32,
    /// Section data bytes immediately following the 8-byte `(id, len, reserved)` header.
    pub data: &'a [u8],
}

/// Decoded Section 1 (`BaseHeader`, `0x00000..0x00407`) fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdfBaseHeader {
    /// Raw length word at `+0x0008` (`0x8000` dwords on IPQ8074 = 128 KiB; `0x0000` on IPQ6018).
    pub bdf_length_field: u16,
    /// 16-bit XOR checksum stored at `+0x000a`.
    pub checksum16: u16,
    /// BDF schema/template version at `+0x000c` (`0x0418` on IPQ8074 hw2.0; `0x0101` on IPQ6018).
    pub template_ver: u16,
    /// Six 6-byte factory default MAC addresses (`+0x000e..+0x0031`).
    pub mac_addrs: [[u8; 6]; BDF_MAC_SLOT_COUNT],
    /// Board ID low byte at `+0x003a` (e.g. `0x92` for `658 = 0x292`, `0x10` for `528 = 0x210`).
    pub board_id_lo: u8,
    /// Board SKU / revision tag at `+0x003b`.
    pub sku_rev_tag: u8,
    /// Board feature flags at `+0x0040`.
    pub board_flags: u32,
    /// Miscellaneous flags at `+0x0044`.
    pub misc_flags: u32,
    /// Regulatory domain words at `+0x0050..+0x0057`.
    pub reg_dmn: [u16; 4],
    /// XTAL / RF clock flags at `+0x007c`.
    pub xtal_flags: u32,
}

/// Decoded per-radio chain-mask block from Section 2 (`0x0408`, `168`-byte stride per radio).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BdfRadioChainMask {
    /// Radio index (`0` = 5G-High, `1` = 2.4G, `2` = 5G-Low on IPQ8074).
    pub radio_index: u8,
    /// Radio modal flags at `+0x00` of the 168-byte radio block (e.g. `0x1555` or `0x02aa`).
    pub flags: u16,
    /// 2.4 GHz TX chain bitmask at `+0x10` (non-zero on 2.4 GHz radio).
    pub tx_chain_mask_2g: u16,
    /// 2.4 GHz RX chain bitmask at `+0x12`.
    pub rx_chain_mask_2g: u16,
    /// 5 GHz TX chain bitmask at `+0x14` (non-zero on 5 GHz radios).
    pub tx_chain_mask_5g: u16,
    /// 5 GHz RX chain bitmask at `+0x16`.
    pub rx_chain_mask_5g: u16,
}

impl BdfRadioChainMask {
    /// Active TX chain mask across 2.4 GHz / 5 GHz (`tx_chain_mask_2g | tx_chain_mask_5g`).
    pub const fn active_tx_chain_mask(&self) -> u16 {
        self.tx_chain_mask_2g | self.tx_chain_mask_5g
    }

    /// Active RX chain mask across 2.4 GHz / 5 GHz (`rx_chain_mask_2g | rx_chain_mask_5g`).
    pub const fn active_rx_chain_mask(&self) -> u16 {
        self.rx_chain_mask_2g | self.rx_chain_mask_5g
    }
}

/// Compute the bitwise 16-bit little-endian XOR across all 16-bit words of `data`.
pub fn compute_xor16_checksum(data: &[u8]) -> Result<u16> {
    if data.is_empty() || !data.len().is_multiple_of(2) {
        return Err(HwError::InvalidLength {
            expected: data.len() + (data.len() % 2),
            actual: data.len(),
        });
    }
    let mut acc = 0u16;
    let mut off = 0usize;
    while off < data.len() {
        let word = u16::from_le_bytes([data[off], data[off + 1]]);
        acc ^= word;
        off += 2;
    }
    Ok(acc)
}

/// Verify that `XOR16(data) == 0xFFFF`.
pub fn verify_xor16_checksum(data: &[u8]) -> Result<()> {
    let computed = compute_xor16_checksum(data)?;
    if computed != BDF_XOR16_EXPECTED {
        return Err(HwError::ChecksumMismatch { computed });
    }
    Ok(())
}

/// Recalculate and write the compensating 16-bit XOR checksum at offset `0x000a` in-place so
/// that `XOR16(data) == 0xFFFF`.
pub fn recalculate_checksum_in_place(data: &mut [u8]) -> Result<u16> {
    if data.len() < BDF_CHECKSUM_OFFSET + 2 || !data.len().is_multiple_of(2) {
        return Err(HwError::InvalidLength {
            expected: IPQ8074_BDF_SIZE,
            actual: data.len(),
        });
    }
    data[BDF_CHECKSUM_OFFSET] = 0;
    data[BDF_CHECKSUM_OFFSET + 1] = 0;
    let partial = compute_xor16_checksum(data)?;
    let new_cksum = partial ^ BDF_XOR16_EXPECTED;
    let bytes = new_cksum.to_le_bytes();
    data[BDF_CHECKSUM_OFFSET] = bytes[0];
    data[BDF_CHECKSUM_OFFSET + 1] = bytes[1];
    Ok(new_cksum)
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    if off + 2 > buf.len() {
        return Err(HwError::OutOfBounds {
            offset: off,
            len: 2,
        });
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    if off + 4 > buf.len() {
        return Err(HwError::OutOfBounds {
            offset: off,
            len: 4,
        });
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Parsed zero-copy view over an IPQ8074 (128 KiB) or IPQ6018 (64 KiB) BDF binary.
#[derive(Debug, Clone)]
pub struct BdfImage<'a> {
    raw: &'a [u8],
    sections: Vec<BdfSection<'a>>,
}

impl<'a> BdfImage<'a> {
    /// Parse a BDF binary, verifying both TLV framing and `XOR16 == 0xFFFF`.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.len() != IPQ8074_BDF_SIZE && raw.len() != IPQ6018_BDF_SIZE {
            return Err(HwError::InvalidLength {
                expected: IPQ8074_BDF_SIZE,
                actual: raw.len(),
            });
        }
        verify_xor16_checksum(raw)?;
        let sections = parse_tlv_sections(raw)?;
        Ok(Self { raw, sections })
    }

    /// Parse a BDF binary without enforcing the checksum (useful for inspecting mutated blobs).
    pub fn parse_unchecked_checksum(raw: &'a [u8]) -> Result<Self> {
        if raw.len() < 0x0408 || !raw.len().is_multiple_of(2) {
            return Err(HwError::InvalidLength {
                expected: IPQ8074_BDF_SIZE,
                actual: raw.len(),
            });
        }
        let sections = parse_tlv_sections(raw)?;
        Ok(Self { raw, sections })
    }

    /// Underlying raw BDF bytes.
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// All parsed TLV sections in wire order.
    pub fn sections(&self) -> &[BdfSection<'a>] {
        &self.sections
    }

    /// Look up a TLV section by raw numeric ID.
    pub fn section(&self, id: u16) -> Result<BdfSection<'a>> {
        for sec in &self.sections {
            if sec.id == id {
                return Ok(*sec);
            }
        }
        Err(HwError::SectionNotFound(id))
    }

    /// Look up a TLV section by typed [`BdfSectionId`].
    pub fn section_by_kind(&self, kind: BdfSectionId) -> Result<BdfSection<'a>> {
        self.section(kind as u16)
    }

    /// Decode Section 1 (`BaseHeader`) fields.
    pub fn base_header(&self) -> Result<BdfBaseHeader> {
        let sec = self.section_by_kind(BdfSectionId::BaseHeader)?;
        if sec.offset != 0 || self.raw.len() < 0x0080 {
            return Err(HwError::OutOfBounds {
                offset: 0,
                len: 0x0080,
            });
        }
        let mut mac_addrs = [[0u8; 6]; BDF_MAC_SLOT_COUNT];
        let mut i = 0usize;
        while i < BDF_MAC_SLOT_COUNT {
            let base = 0x000e + i * 6;
            mac_addrs[i].copy_from_slice(&self.raw[base..base + 6]);
            i += 1;
        }
        let reg_dmn = [
            read_u16_le(self.raw, 0x0050)?,
            read_u16_le(self.raw, 0x0052)?,
            read_u16_le(self.raw, 0x0054)?,
            read_u16_le(self.raw, 0x0056)?,
        ];
        Ok(BdfBaseHeader {
            bdf_length_field: read_u16_le(self.raw, 0x0008)?,
            checksum16: read_u16_le(self.raw, 0x000a)?,
            template_ver: read_u16_le(self.raw, 0x000c)?,
            mac_addrs,
            board_id_lo: self.raw[0x003a],
            sku_rev_tag: self.raw[0x003b],
            board_flags: read_u32_le(self.raw, 0x0040)?,
            misc_flags: read_u32_le(self.raw, 0x0044)?,
            reg_dmn,
            xtal_flags: read_u32_le(self.raw, 0x007c)?,
        })
    }

    /// Decode Section 2 (`RadioChainMasks`) per-radio chain masks (`168`-byte stride per radio:
    /// 3 radios on IPQ8074, 2 radios on IPQ6018).
    pub fn radio_chain_masks(&self) -> Result<Vec<BdfRadioChainMask>> {
        let sec = self.section_by_kind(BdfSectionId::RadioChainMasks)?;
        const RADIO_BLOCK_STRIDE: usize = 0x00a8;
        let radio_count = sec.data.len() / RADIO_BLOCK_STRIDE;
        let mut out = Vec::with_capacity(radio_count);
        let mut idx = 0usize;
        while idx < radio_count {
            let base = idx * RADIO_BLOCK_STRIDE;
            let flags = read_u16_le(sec.data, base)?;
            let tx_chain_mask_2g = read_u16_le(sec.data, base + 0x10)?;
            let rx_chain_mask_2g = read_u16_le(sec.data, base + 0x12)?;
            let tx_chain_mask_5g = read_u16_le(sec.data, base + 0x14)?;
            let rx_chain_mask_5g = read_u16_le(sec.data, base + 0x16)?;
            out.push(BdfRadioChainMask {
                radio_index: idx as u8,
                flags,
                tx_chain_mask_2g,
                rx_chain_mask_2g,
                tx_chain_mask_5g,
                rx_chain_mask_5g,
            });
            idx += 1;
        }
        Ok(out)
    }

    /// Extract 2.4 GHz calibration frequency piers (in MHz, `2300 + byte`) from Section 8 (`CalPierData`).
    pub fn cal_piers_2g_mhz(&self) -> Result<Vec<u16>> {
        let sec = self.section_by_kind(BdfSectionId::CalPierData)?;
        let limit = if sec.data.len() < 16 {
            sec.data.len()
        } else {
            16
        };
        let mut piers = Vec::new();
        let mut i = 0usize;
        while i < limit {
            let b = sec.data[i];
            if b == 0 || b == 0xff {
                break;
            }
            piers.push(2300u16 + u16::from(b));
            i += 1;
        }
        Ok(piers)
    }

    /// Extract 5 GHz one-point calibration frequency piers (in MHz, `4800 + 5 * byte`) from Section 25 (`CalPiers5g`).
    pub fn cal_piers_5g_mhz(&self) -> Result<Vec<u16>> {
        let sec = self.section_by_kind(BdfSectionId::CalPiers5g)?;
        if sec.data.len() < 16 {
            return Err(HwError::OutOfBounds { offset: 8, len: 8 });
        }
        let mut piers = Vec::new();
        let mut i = 8usize;
        while i < 16 && i < sec.data.len() {
            let b = sec.data[i];
            if b == 0 || b == 0xff {
                break;
            }
            piers.push(4800u16 + 5u16 * u16::from(b));
            i += 1;
        }
        Ok(piers)
    }

    /// Raw per-rate target power table bytes from Section 12 (`TargetPowerRates`, `0.25 dBm` steps).
    pub fn target_power_table(&self) -> Result<&'a [u8]> {
        Ok(self.section_by_kind(BdfSectionId::TargetPowerRates)?.data)
    }

    /// Raw Conformance Test Limit (`CTL`) regulatory table bytes from Section 13 (`CtlTables`).
    pub fn ctl_table(&self) -> Result<&'a [u8]> {
        Ok(self.section_by_kind(BdfSectionId::CtlTables)?.data)
    }

    /// Raw RX Gain / LNA / FEM calibration table bytes from Section 20 (`RxGainLna`).
    pub fn rx_gain_lna_table(&self) -> Result<&'a [u8]> {
        Ok(self.section_by_kind(BdfSectionId::RxGainLna)?.data)
    }

    /// Check whether Section 28 (`PreCalDpdRxGain`) carries factory pre-calibrated DPD/RxGain data
    /// and return its leading `u16` MHz frequency pier header if populated.
    pub fn pre_cal_dpd_freqs_mhz(&self) -> Result<Vec<u16>> {
        let sec = self.section_by_kind(BdfSectionId::PreCalDpdRxGain)?;
        let mut freqs = Vec::new();
        let mut off = 0usize;
        while off + 2 <= sec.data.len() && freqs.len() < 32 {
            let f = read_u16_le(sec.data, off)?;
            if f == 0 {
                break;
            }
            if (2400..=6000).contains(&f) {
                freqs.push(f);
            } else {
                break;
            }
            off += 2;
        }
        Ok(freqs)
    }
}

/// Safe in-place mutator for IPQ8074/IPQ6018 BDF buffers with automatic `XOR16 == 0xFFFF` recalculation.
pub struct BdfImageMut<'a> {
    raw: &'a mut [u8],
}

impl<'a> BdfImageMut<'a> {
    /// Wrap a mutable BDF buffer after validating its size, TLV framing, and current checksum.
    pub fn new(raw: &'a mut [u8]) -> Result<Self> {
        let _ = BdfImage::parse(raw)?;
        Ok(Self { raw })
    }

    /// Update factory MAC address `slot` (`0..6`) at `0x000e + slot * 6` and update `checksum16`.
    pub fn set_mac_addr(&mut self, slot: usize, mac: [u8; 6]) -> Result<u16> {
        if slot >= BDF_MAC_SLOT_COUNT {
            return Err(HwError::InvalidMacSlot(slot));
        }
        let off = 0x000e + slot * 6;
        self.raw[off..off + 6].copy_from_slice(&mac);
        recalculate_checksum_in_place(self.raw)
    }

    /// Update the 4 regulatory domain `u16` words at `0x0050..0x0057` and update `checksum16`.
    pub fn set_reg_dmn(&mut self, reg_dmn: [u16; 4]) -> Result<u16> {
        let mut i = 0usize;
        while i < 4 {
            let off = 0x0050 + i * 2;
            let bytes = reg_dmn[i].to_le_bytes();
            self.raw[off] = bytes[0];
            self.raw[off + 1] = bytes[1];
            i += 1;
        }
        recalculate_checksum_in_place(self.raw)
    }

    /// Re-verify and recalculate the `XOR16 == 0xFFFF` checksum at `0x000a`.
    pub fn recalculate_checksum(&mut self) -> Result<u16> {
        recalculate_checksum_in_place(self.raw)
    }

    /// Borrow as an immutable [`BdfImage`] after verifying checksum and TLV framing.
    pub fn as_image(&self) -> Result<BdfImage<'_>> {
        BdfImage::parse(self.raw)
    }
}

fn parse_tlv_sections(raw: &[u8]) -> Result<Vec<BdfSection<'_>>> {
    let mut sections = Vec::new();
    let mut off = 0usize;

    while off < raw.len() {
        if off + 4 > raw.len() {
            return Err(HwError::MalformedTlv {
                offset: off,
                section_id: 0,
                section_len: 0,
            });
        }
        let id = read_u16_le(raw, off)?;
        let section_len = read_u16_le(raw, off + 2)?;
        if id == 0 && section_len == 0 {
            return Err(HwError::MalformedTlv {
                offset: off,
                section_id: id,
                section_len,
            });
        }
        if section_len < 4 {
            return Err(HwError::MalformedTlv {
                offset: off,
                section_id: id,
                section_len,
            });
        }
        let next = off + 4 + (section_len as usize);
        if next > raw.len() {
            return Err(HwError::MalformedTlv {
                offset: off,
                section_id: id,
                section_len,
            });
        }
        let reserved = read_u32_le(raw, off + 4)?;
        let data = &raw[off + 8..next];
        sections.push(BdfSection {
            id,
            offset: off,
            section_len,
            reserved,
            data,
        });
        off = next;
    }

    Ok(sections)
}
