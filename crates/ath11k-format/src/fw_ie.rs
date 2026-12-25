use alloc::vec::Vec;
use core::fmt;

use crate::error::FormatError;
use crate::util::{padding_len_4, read_slice, read_u32_le};

/// Upstream Linux `drivers/net/wireless/ath/ath11k/fw.h` magic string (`"QCOM-ATH11K-FW"`).
pub const ATH11K_FIRMWARE_MAGIC_QCOM: &[u8] = b"QCOM-ATH11K-FW";
/// Alternative/legacy magic string (`"QCA-ATH11K-FW"`).
pub const ATH11K_FIRMWARE_MAGIC_QCA: &[u8] = b"QCA-ATH11K-FW";
/// Fixed 4-byte-aligned magic header length for `firmware-2.bin` (`ALIGN(15, 4) = 16`).
pub const ATH11K_FIRMWARE_HEADER_LEN: usize = 16;

/// Magic header variant observed in a `firmware-2.bin` container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwContainerMagic {
    /// `"QCOM-ATH11K-FW\0\0"` (Linux upstream `ATH11K_FIRMWARE_MAGIC`).
    QcomAth11kFw,
    /// `"QCA-ATH11K-FW\0\0\0"`.
    QcaAth11kFw,
}

impl FwContainerMagic {
    /// Encode this magic variant into its exact 16-byte header.
    pub fn to_header_bytes(self) -> [u8; ATH11K_FIRMWARE_HEADER_LEN] {
        let mut buf = [0u8; ATH11K_FIRMWARE_HEADER_LEN];
        let src = match self {
            Self::QcomAth11kFw => ATH11K_FIRMWARE_MAGIC_QCOM,
            Self::QcaAth11kFw => ATH11K_FIRMWARE_MAGIC_QCA,
        };
        buf[..src.len()].copy_from_slice(src);
        buf
    }
}

impl fmt::Display for FwContainerMagic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QcomAth11kFw => write!(f, "QCOM-ATH11K-FW"),
            Self::QcaAth11kFw => write!(f, "QCA-ATH11K-FW"),
        }
    }
}

/// Information Element (IE) type IDs in `firmware-2.bin` (`enum ath11k_fw_ie_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FwIeType {
    /// `ATH11K_FW_IE_TIMESTAMP` (0): Little-endian `u32` UNIX build timestamp.
    Timestamp,
    /// `ATH11K_FW_IE_FEATURES` (1): Little-endian feature flag bitmask bytes.
    Features,
    /// `ATH11K_FW_IE_AMSS_IMAGE` (2): Embedded AMSS / Q6 firmware image bytes.
    AmssImage,
    /// `ATH11K_FW_IE_M3_IMAGE` (3): Embedded M3 firmware image bytes.
    M3Image,
    /// Extended IE (4): Firmware API version (`u32` LE).
    ApiVersion,
    /// Extended IE (5): WMI operation version (`u32` LE).
    WmiOpVersion,
    /// Extended IE (6): HTT operation version (`u32` LE).
    HttOpVersion,
    /// Extended IE (7): Raw firmware data payload.
    FirmwareData,
    /// Unrecognized IE ID preserved losslessly.
    Unknown(u32),
}

impl FwIeType {
    /// Decode an IE ID from its wire `u32` value.
    pub fn from_raw(id: u32) -> Self {
        match id {
            0 => Self::Timestamp,
            1 => Self::Features,
            2 => Self::AmssImage,
            3 => Self::M3Image,
            4 => Self::ApiVersion,
            5 => Self::WmiOpVersion,
            6 => Self::HttOpVersion,
            7 => Self::FirmwareData,
            other => Self::Unknown(other),
        }
    }

    /// Encode this IE type to its wire `u32` value.
    pub fn to_raw(self) -> u32 {
        match self {
            Self::Timestamp => 0,
            Self::Features => 1,
            Self::AmssImage => 2,
            Self::M3Image => 3,
            Self::ApiVersion => 4,
            Self::WmiOpVersion => 5,
            Self::HttOpVersion => 6,
            Self::FirmwareData => 7,
            Self::Unknown(other) => other,
        }
    }
}

impl fmt::Display for FwIeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timestamp => write!(f, "TIMESTAMP(0)"),
            Self::Features => write!(f, "FEATURES(1)"),
            Self::AmssImage => write!(f, "AMSS_IMAGE(2)"),
            Self::M3Image => write!(f, "M3_IMAGE(3)"),
            Self::ApiVersion => write!(f, "API_VERSION(4)"),
            Self::WmiOpVersion => write!(f, "WMI_OP_VERSION(5)"),
            Self::HttOpVersion => write!(f, "HTT_OP_VERSION(6)"),
            Self::FirmwareData => write!(f, "FIRMWARE_DATA(7)"),
            Self::Unknown(id) => write!(f, "UNKNOWN({})", id),
        }
    }
}

/// A single TLV entry inside a `firmware-2.bin` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwIeEntry {
    pub ie_type: FwIeType,
    pub data: Vec<u8>,
    /// Observed 4-byte alignment padding bytes (defaults to `0x00` when constructing new entries).
    pub padding: Vec<u8>,
}

impl FwIeEntry {
    /// Construct a new IE entry with zero-byte 4-byte alignment padding.
    pub fn new(ie_type: FwIeType, data: Vec<u8>) -> Self {
        let pad_len = padding_len_4(data.len());
        Self {
            ie_type,
            data,
            padding: alloc::vec![0u8; pad_len],
        }
    }

    /// Decode this IE's payload as a little-endian `u32` if its length is exactly 4 bytes.
    pub fn as_u32_le(&self) -> Option<u32> {
        if self.data.len() == 4 {
            Some(u32::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ]))
        } else {
            None
        }
    }
}

/// Parsed Qualcomm `firmware-2.bin` (`QCOM-ATH11K-FW` / `QCA-ATH11K-FW`) IE container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwContainer {
    pub magic: FwContainerMagic,
    /// Exact 16-byte header preserved verbatim for lossless round-trip serialization.
    pub header_bytes: [u8; ATH11K_FIRMWARE_HEADER_LEN],
    pub entries: Vec<FwIeEntry>,
}

impl FwContainer {
    /// Create a new empty `firmware-2.bin` container with the specified magic variant.
    pub fn new(magic: FwContainerMagic) -> Self {
        Self {
            magic,
            header_bytes: magic.to_header_bytes(),
            entries: Vec::new(),
        }
    }

    /// Parse a `firmware-2.bin` container from bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let header = read_slice(
            bytes,
            0,
            ATH11K_FIRMWARE_HEADER_LEN,
            "firmware-2.bin header",
        )?;

        let magic = if header.starts_with(ATH11K_FIRMWARE_MAGIC_QCOM)
            && header[ATH11K_FIRMWARE_MAGIC_QCOM.len()] == 0
        {
            FwContainerMagic::QcomAth11kFw
        } else if header.starts_with(ATH11K_FIRMWARE_MAGIC_QCA)
            && header[ATH11K_FIRMWARE_MAGIC_QCA.len()] == 0
        {
            FwContainerMagic::QcaAth11kFw
        } else {
            return Err(FormatError::InvalidMagic {
                context: "firmware-2.bin header",
                expected: "QCOM-ATH11K-FW or QCA-ATH11K-FW",
            });
        };

        let mut header_bytes = [0u8; ATH11K_FIRMWARE_HEADER_LEN];
        header_bytes.copy_from_slice(header);

        let mut entries = Vec::new();
        let mut offset = ATH11K_FIRMWARE_HEADER_LEN;

        while offset < bytes.len() {
            let ie_id = read_u32_le(bytes, offset, "firmware-2.bin IE id")?;
            let ie_len = read_u32_le(bytes, offset + 4, "firmware-2.bin IE len")? as usize;
            let payload_offset = offset + 8;
            let payload = read_slice(bytes, payload_offset, ie_len, "firmware-2.bin IE payload")?;

            let pad_len = padding_len_4(ie_len);
            let pad_offset =
                payload_offset
                    .checked_add(ie_len)
                    .ok_or(FormatError::LengthOverflow {
                        context: "firmware-2.bin IE padding",
                    })?;

            let padding = if pad_len == 0 {
                Vec::new()
            } else if pad_offset + pad_len <= bytes.len() {
                bytes[pad_offset..pad_offset + pad_len].to_vec()
            } else {
                bytes[pad_offset..].to_vec()
            };

            let next_offset =
                pad_offset
                    .checked_add(padding.len())
                    .ok_or(FormatError::LengthOverflow {
                        context: "firmware-2.bin IE next offset",
                    })?;

            entries.push(FwIeEntry {
                ie_type: FwIeType::from_raw(ie_id),
                data: payload.to_vec(),
                padding,
            });

            offset = next_offset;
        }

        Ok(Self {
            magic,
            header_bytes,
            entries,
        })
    }

    /// Serialize this container back into `firmware-2.bin` wire format.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.header_bytes);

        for entry in &self.entries {
            out.extend_from_slice(&entry.ie_type.to_raw().to_le_bytes());
            out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&entry.data);

            let needed_pad = padding_len_4(entry.data.len());
            if needed_pad > 0 {
                if entry.padding.len() == needed_pad {
                    out.extend_from_slice(&entry.padding);
                } else {
                    out.resize(out.len() + needed_pad, 0u8);
                }
            }
        }

        out
    }

    /// Append a raw IE entry.
    pub fn push_ie(&mut self, ie_type: FwIeType, data: Vec<u8>) {
        self.entries.push(FwIeEntry::new(ie_type, data));
    }

    /// Append a `u32` little-endian IE entry (timestamp, API version, WMI/HTT op version).
    pub fn push_u32_ie(&mut self, ie_type: FwIeType, value: u32) {
        self.push_ie(ie_type, value.to_le_bytes().to_vec());
    }

    /// Find the first IE entry of the given type.
    pub fn find_ie(&self, ie_type: FwIeType) -> Option<&FwIeEntry> {
        self.entries.iter().find(|entry| entry.ie_type == ie_type)
    }

    /// Return the UNIX timestamp from `ATH11K_FW_IE_TIMESTAMP`, if present.
    pub fn timestamp(&self) -> Option<u32> {
        self.find_ie(FwIeType::Timestamp)?.as_u32_le()
    }

    /// Return the raw feature bitmask bytes from `ATH11K_FW_IE_FEATURES`, if present.
    pub fn features_raw(&self) -> Option<&[u8]> {
        Some(self.find_ie(FwIeType::Features)?.data.as_slice())
    }

    /// Check whether feature bit `bit_index` (0-based, little-endian bit order) is set.
    pub fn has_feature(&self, bit_index: usize) -> bool {
        let raw = match self.features_raw() {
            Some(bytes) => bytes,
            None => return false,
        };
        let byte_idx = bit_index / 8;
        let bit_offset = bit_index % 8;
        if byte_idx >= raw.len() {
            return false;
        }
        (raw[byte_idx] & (1u8 << bit_offset)) != 0
    }

    /// Return the indices of all set feature bits in `ATH11K_FW_IE_FEATURES`.
    pub fn set_feature_bits(&self) -> Vec<usize> {
        let mut bits = Vec::new();
        if let Some(raw) = self.features_raw() {
            for (byte_idx, byte) in raw.iter().enumerate() {
                for bit_offset in 0..8 {
                    if (*byte & (1u8 << bit_offset)) != 0 {
                        bits.push(byte_idx * 8 + bit_offset);
                    }
                }
            }
        }
        bits
    }

    /// Return the AMSS firmware image bytes from `ATH11K_FW_IE_AMSS_IMAGE`, if present.
    pub fn amss_image(&self) -> Option<&[u8]> {
        Some(self.find_ie(FwIeType::AmssImage)?.data.as_slice())
    }

    /// Return the M3 firmware image bytes from `ATH11K_FW_IE_M3_IMAGE`, if present.
    pub fn m3_image(&self) -> Option<&[u8]> {
        Some(self.find_ie(FwIeType::M3Image)?.data.as_slice())
    }

    /// Return the API version from `FwIeType::ApiVersion`, if present.
    pub fn api_version(&self) -> Option<u32> {
        self.find_ie(FwIeType::ApiVersion)?.as_u32_le()
    }

    /// Return the WMI operation version from `FwIeType::WmiOpVersion`, if present.
    pub fn wmi_op_version(&self) -> Option<u32> {
        self.find_ie(FwIeType::WmiOpVersion)?.as_u32_le()
    }

    /// Return the HTT operation version from `FwIeType::HttOpVersion`, if present.
    pub fn htt_op_version(&self) -> Option<u32> {
        self.find_ie(FwIeType::HttOpVersion)?.as_u32_le()
    }

    /// Return the raw firmware data blob from `FwIeType::FirmwareData`, if present.
    pub fn firmware_data(&self) -> Option<&[u8]> {
        Some(self.find_ie(FwIeType::FirmwareData)?.data.as_slice())
    }
}
