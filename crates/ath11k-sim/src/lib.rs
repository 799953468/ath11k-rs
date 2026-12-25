//! Pure-Rust local IPQ8074 WCSS hardware MMIO, power/clock safety verification bus,
//! virtual over-the-air 802.11ax radio & Wi-Fi 6 client simulator, and firmware binary
//! safety auditor.

pub mod binary_audit;
pub mod ota_sim;
pub mod wcss_bus;

use std::fmt;

use ath11k_format::FormatError;
use ath11k_wcss_hw::rf_cal::RfCalError;
use ath11k_wcss_hw::HwError;

use crate::wcss_bus::SafetyViolation;

/// Unified error type for local hardware simulation and safety verification.
#[derive(Debug)]
pub enum SimError {
    /// Underlying WCSS hardware register or BDF parsing error.
    Hw(HwError),
    /// Underlying RF/PLL/calibration driver error.
    RfCal(RfCalError),
    /// Underlying firmware container / MBN / ELF format error.
    Format(FormatError),
    /// Filesystem I/O error while reading local BDF or `dist/` firmware artifacts.
    Io(std::io::Error),
    /// Hardware safety or brownout rule violation detected by `WcssSimBus`.
    Safety(Vec<SafetyViolation>),
    /// Protocol, descriptor, or simulation assertion failure.
    Protocol {
        context: &'static str,
        detail: String,
    },
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimError::Hw(err) => {
                write!(f, "WCSS hardware error: {err}")
            }
            SimError::RfCal(err) => {
                write!(f, "RF/PLL/Cal error: {err}")
            }
            SimError::Format(err) => {
                write!(f, "firmware format error: {err}")
            }
            SimError::Io(err) => {
                write!(f, "I/O error: {err}")
            }
            SimError::Safety(violations) => {
                write!(
                    f,
                    "detected {} hardware safety violation(s):",
                    violations.len()
                )?;
                for v in violations {
                    write!(f, " [{v}]")?;
                }
                Ok(())
            }
            SimError::Protocol { context, detail } => {
                write!(f, "simulation protocol error ({context}): {detail}")
            }
        }
    }
}

impl std::error::Error for SimError {}

impl From<HwError> for SimError {
    fn from(err: HwError) -> Self {
        SimError::Hw(err)
    }
}

impl From<RfCalError> for SimError {
    fn from(err: RfCalError) -> Self {
        SimError::RfCal(err)
    }
}

impl From<FormatError> for SimError {
    fn from(err: FormatError) -> Self {
        SimError::Format(err)
    }
}

impl From<std::io::Error> for SimError {
    fn from(err: std::io::Error) -> Self {
        SimError::Io(err)
    }
}

/// Crate-wide `Result` alias.
pub type SimResult<T> = Result<T, SimError>;
