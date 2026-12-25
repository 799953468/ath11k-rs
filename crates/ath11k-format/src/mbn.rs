use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest, Sha256, Sha384};

use crate::error::FormatError;
use crate::util::{read_slice, read_u32_le};

/// MBN v3 and v5 header length in bytes (10 x `u32`).
pub const MBN_HEADER_V3_V5_LEN: usize = 40;
/// MBN v6 header length in bytes (12 x `u32`).
pub const MBN_HEADER_V6_LEN: usize = 48;

/// Cryptographic digest algorithm used in a Qualcomm MBN hash table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256 (32-byte digests).
    Sha256,
    /// SHA-384 (48-byte digests).
    Sha384,
}

impl HashAlgorithm {
    /// Digest size in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Compute the digest of `data` using this algorithm.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut hasher = Sha256::new();
                hasher.update(data);
                hasher.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut hasher = Sha384::new();
                hasher.update(data);
                hasher.finalize().to_vec()
            }
        }
    }

    /// Determine the hash algorithm from a per-segment digest length.
    pub fn from_digest_len(digest_len: usize) -> Result<Self, FormatError> {
        match digest_len {
            32 => Ok(Self::Sha256),
            48 => Ok(Self::Sha384),
            other => Err(FormatError::UnsupportedHashAlgorithm { digest_len: other }),
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256 => write!(f, "SHA-256"),
            Self::Sha384 => write!(f, "SHA-384"),
        }
    }
}

/// Parsed Qualcomm MBN hash segment header supporting versions 3, 5, and 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbnHeader {
    /// Subsystem / image identifier (`image_id`).
    pub image_id: u32,
    /// MBN header format version (`3`, `5`, or `6`).
    pub header_vsn: u32,
    /// Header size in bytes (`40` for v3/v5, `48` for v6).
    pub header_len: usize,
    /// Legacy v3 flash source offset (`0` for v5/v6).
    pub image_src: u32,
    /// Legacy v3 destination load pointer (`0` for v5/v6).
    pub image_dest_ptr: u32,
    /// Total image size reported in header (`image_size`).
    pub image_size: u32,
    /// Hash table byte size (`code_size`).
    pub code_size: u32,
    /// Signature pointer / reserved field (`sig_ptr`).
    pub sig_ptr: u32,
    /// OEM signature size in bytes (`sig_size`).
    pub sig_size: u32,
    /// Certificate chain pointer / reserved field (`cert_chain_ptr`).
    pub cert_chain_ptr: u32,
    /// OEM certificate chain size in bytes (`cert_chain_size`).
    pub cert_chain_size: u32,
    /// Qualcomm (QTI) signature size in bytes (v5/v6; `0` in v3).
    pub qti_sig_size: u32,
    /// Qualcomm (QTI) certificate chain size in bytes (v5/v6; `0` in v3).
    pub qti_cert_chain_size: u32,
    /// Qualcomm (QTI) metadata size in bytes (v6; `0` in v3/v5).
    pub qti_metadata_size: u32,
    /// OEM metadata size in bytes (v6; `0` in v3/v5).
    pub oem_metadata_size: u32,
}

impl MbnHeader {
    /// Combined metadata size (`qti_metadata_size + oem_metadata_size`) for v6 headers.
    pub fn metadata_size(&self) -> u32 {
        self.qti_metadata_size
            .saturating_add(self.oem_metadata_size)
    }

    /// Parse an MBN v3, v5, or v6 header from the beginning of a hash segment.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let _ = read_slice(bytes, 0, MBN_HEADER_V3_V5_LEN, "MBN header")?;

        let image_id = read_u32_le(bytes, 0x00, "MBN image_id")?;
        let header_vsn = read_u32_le(bytes, 0x04, "MBN header_vsn")?;

        match header_vsn {
            3 => {
                let image_src = read_u32_le(bytes, 0x08, "MBN v3 image_src")?;
                let image_dest_ptr = read_u32_le(bytes, 0x0c, "MBN v3 image_dest_ptr")?;
                let image_size = read_u32_le(bytes, 0x10, "MBN v3 image_size")?;
                let code_size = read_u32_le(bytes, 0x14, "MBN v3 code_size")?;
                let sig_ptr = read_u32_le(bytes, 0x18, "MBN v3 sig_ptr")?;
                let sig_size = read_u32_le(bytes, 0x1c, "MBN v3 sig_size")?;
                let cert_chain_ptr = read_u32_le(bytes, 0x20, "MBN v3 cert_chain_ptr")?;
                let cert_chain_size = read_u32_le(bytes, 0x24, "MBN v3 cert_chain_size")?;

                Ok(Self {
                    image_id,
                    header_vsn,
                    header_len: MBN_HEADER_V3_V5_LEN,
                    image_src,
                    image_dest_ptr,
                    image_size,
                    code_size,
                    sig_ptr,
                    sig_size,
                    cert_chain_ptr,
                    cert_chain_size,
                    qti_sig_size: 0,
                    qti_cert_chain_size: 0,
                    qti_metadata_size: 0,
                    oem_metadata_size: 0,
                })
            }
            5 => {
                let qti_sig_size = read_u32_le(bytes, 0x08, "MBN v5 qti_sig_size")?;
                let qti_cert_chain_size = read_u32_le(bytes, 0x0c, "MBN v5 qti_cert_chain_size")?;
                let image_size = read_u32_le(bytes, 0x10, "MBN v5 image_size")?;
                let code_size = read_u32_le(bytes, 0x14, "MBN v5 code_size")?;
                let sig_ptr = read_u32_le(bytes, 0x18, "MBN v5 sig_ptr")?;
                let sig_size = read_u32_le(bytes, 0x1c, "MBN v5 sig_size")?;
                let cert_chain_ptr = read_u32_le(bytes, 0x20, "MBN v5 cert_chain_ptr")?;
                let cert_chain_size = read_u32_le(bytes, 0x24, "MBN v5 cert_chain_size")?;

                Ok(Self {
                    image_id,
                    header_vsn,
                    header_len: MBN_HEADER_V3_V5_LEN,
                    image_src: 0,
                    image_dest_ptr: 0,
                    image_size,
                    code_size,
                    sig_ptr,
                    sig_size,
                    cert_chain_ptr,
                    cert_chain_size,
                    qti_sig_size,
                    qti_cert_chain_size,
                    qti_metadata_size: 0,
                    oem_metadata_size: 0,
                })
            }
            6 => {
                let _ = read_slice(bytes, 0, MBN_HEADER_V6_LEN, "MBN v6 header")?;
                let qti_sig_size = read_u32_le(bytes, 0x08, "MBN v6 qti_sig_size")?;
                let qti_cert_chain_size = read_u32_le(bytes, 0x0c, "MBN v6 qti_cert_chain_size")?;
                let image_size = read_u32_le(bytes, 0x10, "MBN v6 image_size")?;
                let code_size = read_u32_le(bytes, 0x14, "MBN v6 code_size")?;
                let sig_ptr = read_u32_le(bytes, 0x18, "MBN v6 sig_ptr")?;
                let sig_size = read_u32_le(bytes, 0x1c, "MBN v6 sig_size")?;
                let cert_chain_ptr = read_u32_le(bytes, 0x20, "MBN v6 cert_chain_ptr")?;
                let cert_chain_size = read_u32_le(bytes, 0x24, "MBN v6 cert_chain_size")?;
                let qti_metadata_size = read_u32_le(bytes, 0x28, "MBN v6 qti_metadata_size")?;
                let oem_metadata_size = read_u32_le(bytes, 0x2c, "MBN v6 oem_metadata_size")?;

                Ok(Self {
                    image_id,
                    header_vsn,
                    header_len: MBN_HEADER_V6_LEN,
                    image_src: 0,
                    image_dest_ptr: 0,
                    image_size,
                    code_size,
                    sig_ptr,
                    sig_size,
                    cert_chain_ptr,
                    cert_chain_size,
                    qti_sig_size,
                    qti_cert_chain_size,
                    qti_metadata_size,
                    oem_metadata_size,
                })
            }
            other => Err(FormatError::UnsupportedVersion {
                context: "MBN hash segment header",
                version: other,
            }),
        }
    }
}

/// Fully parsed Qualcomm MBN hash segment (header, metadata, hash table, signatures, certificates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MbnHashSegment {
    pub header: MbnHeader,
    pub qti_metadata: Vec<u8>,
    pub oem_metadata: Vec<u8>,
    pub hash_table_raw: Vec<u8>,
    pub qti_signature: Vec<u8>,
    pub qti_cert_chain: Vec<u8>,
    pub oem_signature: Vec<u8>,
    pub oem_cert_chain: Vec<u8>,
}

impl MbnHashSegment {
    /// Parse a Qualcomm MBN hash segment (`.b01` or `.mdt` hash section).
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let header = MbnHeader::parse(bytes)?;
        let mut cursor = header.header_len;

        let qti_metadata = take_section(
            bytes,
            &mut cursor,
            header.qti_metadata_size as usize,
            "MBN qti_metadata",
        )?;
        let oem_metadata = take_section(
            bytes,
            &mut cursor,
            header.oem_metadata_size as usize,
            "MBN oem_metadata",
        )?;
        let hash_table_raw = take_section(
            bytes,
            &mut cursor,
            header.code_size as usize,
            "MBN hash_table (code_size)",
        )?;
        let qti_signature = take_optional_section(
            bytes,
            &mut cursor,
            header.qti_sig_size as usize,
            "MBN qti_signature",
        )?;
        let qti_cert_chain = take_optional_section(
            bytes,
            &mut cursor,
            header.qti_cert_chain_size as usize,
            "MBN qti_cert_chain",
        )?;
        let oem_signature = take_optional_section(
            bytes,
            &mut cursor,
            header.sig_size as usize,
            "MBN oem_signature",
        )?;
        let oem_cert_chain = take_optional_section(
            bytes,
            &mut cursor,
            header.cert_chain_size as usize,
            "MBN oem_cert_chain",
        )?;

        Ok(Self {
            header,
            qti_metadata,
            oem_metadata,
            hash_table_raw,
            qti_signature,
            qti_cert_chain,
            oem_signature,
            oem_cert_chain,
        })
    }

    /// Split `hash_table_raw` into `segment_count` per-segment digests and detect the
    /// cryptographic hash algorithm (SHA-256 or SHA-384).
    pub fn segment_hashes(
        &self,
        segment_count: usize,
    ) -> Result<(HashAlgorithm, Vec<Vec<u8>>), FormatError> {
        if segment_count == 0 {
            return Err(FormatError::InvalidField {
                context: "MBN hash table",
                detail: "segment_count must be greater than 0".into(),
            });
        }

        let raw_len = self.hash_table_raw.len();
        if raw_len == 0 {
            return Err(FormatError::InvalidField {
                context: "MBN hash table",
                detail: "MBN code_size (hash table length) is 0".into(),
            });
        }

        let digest_len = if raw_len.is_multiple_of(segment_count) {
            raw_len / segment_count
        } else if raw_len >= segment_count * 48 && (raw_len - segment_count * 48) < 48 {
            48
        } else if raw_len >= segment_count * 32 && (raw_len - segment_count * 32) < 32 {
            32
        } else {
            return Err(FormatError::InvalidField {
                context: "MBN hash table",
                detail: format!(
                    "hash table size {} bytes does not match {} segments with SHA-256 or SHA-384",
                    raw_len, segment_count
                ),
            });
        };

        let algorithm = HashAlgorithm::from_digest_len(digest_len)?;
        let mut hashes = Vec::with_capacity(segment_count);
        for index in 0..segment_count {
            let start = index * digest_len;
            let end = start + digest_len;
            hashes.push(self.hash_table_raw[start..end].to_vec());
        }

        Ok((algorithm, hashes))
    }
}

fn take_section(
    bytes: &[u8],
    cursor: &mut usize,
    len: usize,
    context: &'static str,
) -> Result<Vec<u8>, FormatError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let slice = read_slice(bytes, *cursor, len, context)?;
    *cursor = cursor
        .checked_add(len)
        .ok_or(FormatError::LengthOverflow { context })?;
    Ok(slice.to_vec())
}

fn take_optional_section(
    bytes: &[u8],
    cursor: &mut usize,
    len: usize,
    context: &'static str,
) -> Result<Vec<u8>, FormatError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    // Some stripped/unsigned firmware images declare non-zero signature/cert sizes or
    // truncate after the hash table; read if present, otherwise check bounds cleanly.
    if *cursor >= bytes.len() {
        return Ok(Vec::new());
    }
    let available = bytes.len() - *cursor;
    let take_len = if len <= available { len } else { available };
    let slice = read_slice(bytes, *cursor, take_len, context)?;
    *cursor = cursor
        .checked_add(take_len)
        .ok_or(FormatError::LengthOverflow { context })?;
    Ok(slice.to_vec())
}
