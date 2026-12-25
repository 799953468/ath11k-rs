use std::fmt;

use ath11k_format::FormatError;
use ath11k_ipq_fw::FwError;

/// Unified error type for the `ath11k-fw` CLI.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Io {
        context: String,
        source: std::io::Error,
    },
    Format {
        context: String,
        source: FormatError,
    },
    Firmware(FwError),
    Manifest(String),
    VerificationFailed(String),
    Other(String),
}

impl CliError {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub fn format(context: impl Into<String>, source: FormatError) -> Self {
        Self::Format {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(msg) => {
                write!(f, "usage error: {}", msg)
            }
            CliError::Io { context, source } => {
                write!(f, "I/O error ({}): {}", context, source)
            }
            CliError::Format { context, source } => {
                write!(f, "format error ({}): {}", context, source)
            }
            CliError::Firmware(err) => {
                write!(f, "firmware simulation error: {}", err)
            }
            CliError::Manifest(msg) => {
                write!(f, "manifest error: {}", msg)
            }
            CliError::VerificationFailed(msg) => {
                write!(f, "verification failed: {}", msg)
            }
            CliError::Other(msg) => {
                write!(f, "{}", msg)
            }
        }
    }
}

impl std::error::Error for CliError {}

impl From<FwError> for CliError {
    fn from(err: FwError) -> Self {
        CliError::Firmware(err)
    }
}

pub type CliResult<T> = Result<T, CliError>;
