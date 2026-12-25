use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Error type returned by all `ath11k-format` parsers, verifiers, and packers.
#[derive(Debug)]
pub enum FormatError {
    /// Input buffer ended before the required number of bytes could be read.
    UnexpectedEof {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// File or container magic signature did not match the expected value.
    InvalidMagic {
        context: &'static str,
        expected: &'static str,
    },
    /// A header or metadata field held an invalid or inconsistent value.
    InvalidField {
        context: &'static str,
        detail: String,
    },
    /// Header or container format version is not supported.
    UnsupportedVersion { context: &'static str, version: u32 },
    /// A structure or payload violated required alignment rules.
    InvalidAlignment {
        context: &'static str,
        offset: usize,
        align: usize,
    },
    /// A byte slice expected to contain UTF-8 text was not valid UTF-8.
    InvalidUtf8 { context: &'static str },
    /// Arithmetic overflow occurred while computing offsets or lengths.
    LengthOverflow { context: &'static str },
    /// A required split-ELF segment file (`.bXX`) was not provided.
    MissingSegment { index: usize },
    /// A split-ELF segment's actual byte length did not match `p_filesz`.
    SegmentSizeMismatch {
        index: usize,
        expected: usize,
        actual: usize,
    },
    /// No Qualcomm hash segment (`QCOM_MDT_TYPE_HASH`) was found in the ELF program headers.
    MissingHashSegment,
    /// Cryptographic hash digest for an ELF segment did not match the MBN hash table.
    HashMismatch {
        segment_index: usize,
        expected: Vec<u8>,
        actual: Vec<u8>,
    },
    /// MBN hash table entry size did not match SHA-256 (32 bytes) or SHA-384 (48 bytes).
    UnsupportedHashAlgorithm { digest_len: usize },
    /// Requested board, regdb, or IE entry was not found.
    NotFound { detail: String },
    /// Filesystem I/O error (available when the `std` feature is enabled).
    #[cfg(feature = "std")]
    Io(std::io::Error),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof {
                context,
                needed,
                available,
            } => {
                write!(
                    f,
                    "{}: unexpected EOF (needed {} bytes, only {} available)",
                    context, needed, available
                )
            }
            Self::InvalidMagic { context, expected } => {
                write!(f, "{}: invalid magic (expected {})", context, expected)
            }
            Self::InvalidField { context, detail } => {
                write!(f, "{}: invalid field: {}", context, detail)
            }
            Self::UnsupportedVersion { context, version } => {
                write!(f, "{}: unsupported version {}", context, version)
            }
            Self::InvalidAlignment {
                context,
                offset,
                align,
            } => {
                write!(
                    f,
                    "{}: offset {} is not aligned to {} bytes",
                    context, offset, align
                )
            }
            Self::InvalidUtf8 { context } => {
                write!(f, "{}: invalid UTF-8 string", context)
            }
            Self::LengthOverflow { context } => {
                write!(
                    f,
                    "{}: integer overflow computing offset or length",
                    context
                )
            }
            Self::MissingSegment { index } => {
                write!(f, "missing split-ELF segment .b{:02}", index)
            }
            Self::SegmentSizeMismatch {
                index,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "segment .b{:02} size mismatch: expected {} bytes, got {} bytes",
                    index, expected, actual
                )
            }
            Self::MissingHashSegment => {
                write!(
                    f,
                    "no Qualcomm MBN hash segment found in ELF program headers"
                )
            }
            Self::HashMismatch {
                segment_index,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "hash mismatch for segment {} (expected {:02x?}, actual {:02x?})",
                    segment_index, expected, actual
                )
            }
            Self::UnsupportedHashAlgorithm { digest_len } => {
                write!(
                    f,
                    "unsupported MBN hash digest length {} bytes (expected 32 or 48)",
                    digest_len
                )
            }
            Self::NotFound { detail } => {
                write!(f, "not found: {}", detail)
            }
            #[cfg(feature = "std")]
            Self::Io(err) => {
                write!(f, "I/O error: {}", err)
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FormatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for FormatError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
