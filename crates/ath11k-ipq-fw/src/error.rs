//! Error types for the Qualcomm IPQ8074 / IPQ6018 ath11k firmware stack.

use core::fmt;

/// Convenience result alias used across `ath11k-ipq-fw`.
pub type Result<T> = core::result::Result<T, FwError>;

/// Structured error enum for all protocol, state-machine, and ring-buffer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwError {
    /// Operation attempted in an incompatible firmware or protocol state.
    InvalidState {
        current: &'static str,
        expected: &'static str,
    },
    /// Invalid parameter or configuration value supplied by caller.
    InvalidArgument(&'static str),
    /// Wire buffer is shorter than required for decoding a header or payload.
    BufferTooShort { expected: usize, actual: usize },
    /// Wire payload or descriptor exceeds the maximum permitted capacity.
    BufferOverflow { capacity: usize, required: usize },
    /// Unexpected magic number or protocol signature.
    InvalidMagic { expected: u32, actual: u32 },
    /// Unknown or unsupported hardware revision identifier.
    UnsupportedHardware(u32),
    /// Firmware image metadata failed validation during boot loading.
    InvalidBootImage(&'static str),
    /// Firmware image MBN hash verification was not satisfied.
    HashVerificationFailed,
    /// QMI WLANFW v01 protocol or state-machine error.
    QmiProtocolError { msg_id: u16, reason: &'static str },
    /// QMI TLV wire encoding/decoding error.
    QmiTlvError(&'static str),
    /// HAL SRNG ring buffer has no free descriptor slots.
    RingFull { ring_id: u32 },
    /// HAL SRNG ring buffer has no pending descriptors to consume.
    RingEmpty { ring_id: u32 },
    /// Unknown HAL SRNG ring identifier.
    RingNotFound { ring_id: u32 },
    /// Copy Engine pipe index is out of range or has an incompatible direction.
    InvalidCopyEngine(u8),
    /// HTC framing or EP0 control protocol error.
    HtcProtocolError(&'static str),
    /// HTC frame addressed an endpoint that has not been connected.
    EndpointNotConnected(u8),
    /// Sender attempted to transmit on an HTC endpoint without sufficient credits.
    InsufficientCredits {
        endpoint: u8,
        needed: u8,
        available: u8,
    },
    /// WMI-TLV command decoding or execution error.
    WmiProtocolError { cmd_id: u32, reason: &'static str },
    /// Referenced PDEV index does not exist on this hardware target.
    PdevNotFound(u32),
    /// Referenced VDEV identifier does not exist.
    VdevNotFound(u32),
    /// VDEV table capacity reached.
    VdevLimitReached(usize),
    /// Referenced peer MAC address does not exist.
    PeerNotFound([u8; 6]),
    /// Peer table capacity reached.
    PeerLimitReached(usize),
    /// HTT control message encoding, decoding, or state error.
    HttProtocolError(&'static str),
    /// Data Path TX/RX descriptor or DMA buffer error.
    DataPathError(&'static str),
}

impl fmt::Display for FwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FwError::InvalidState { current, expected } => {
                write!(
                    f,
                    "invalid state: current '{}', expected '{}'",
                    current, expected
                )
            }
            FwError::InvalidArgument(reason) => {
                write!(f, "invalid argument: {}", reason)
            }
            FwError::BufferTooShort { expected, actual } => {
                write!(
                    f,
                    "buffer too short: expected at least {} bytes, got {}",
                    expected, actual
                )
            }
            FwError::BufferOverflow { capacity, required } => {
                write!(
                    f,
                    "buffer overflow: capacity {} bytes, required {} bytes",
                    capacity, required
                )
            }
            FwError::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "invalid magic: expected 0x{:08x}, got 0x{:08x}",
                    expected, actual
                )
            }
            FwError::UnsupportedHardware(rev) => {
                write!(f, "unsupported hardware revision: 0x{:08x}", rev)
            }
            FwError::InvalidBootImage(reason) => {
                write!(f, "invalid boot image: {}", reason)
            }
            FwError::HashVerificationFailed => {
                write!(f, "firmware MBN hash verification failed")
            }
            FwError::QmiProtocolError { msg_id, reason } => {
                write!(f, "QMI error (msg_id 0x{:04x}): {}", msg_id, reason)
            }
            FwError::QmiTlvError(reason) => {
                write!(f, "QMI TLV error: {}", reason)
            }
            FwError::RingFull { ring_id } => {
                write!(f, "SRNG ring {} is full", ring_id)
            }
            FwError::RingEmpty { ring_id } => {
                write!(f, "SRNG ring {} is empty", ring_id)
            }
            FwError::RingNotFound { ring_id } => {
                write!(f, "SRNG ring {} not found", ring_id)
            }
            FwError::InvalidCopyEngine(ce_id) => {
                write!(f, "invalid or unusable Copy Engine CE{}", ce_id)
            }
            FwError::HtcProtocolError(reason) => {
                write!(f, "HTC protocol error: {}", reason)
            }
            FwError::EndpointNotConnected(ep) => {
                write!(f, "HTC endpoint {} is not connected", ep)
            }
            FwError::InsufficientCredits {
                endpoint,
                needed,
                available,
            } => {
                write!(
                    f,
                    "insufficient HTC credits on endpoint {}: needed {}, available {}",
                    endpoint, needed, available
                )
            }
            FwError::WmiProtocolError { cmd_id, reason } => {
                write!(f, "WMI error (cmd_id 0x{:04x}): {}", cmd_id, reason)
            }
            FwError::PdevNotFound(pdev_id) => {
                write!(f, "pdev {} not found", pdev_id)
            }
            FwError::VdevNotFound(vdev_id) => {
                write!(f, "vdev {} not found", vdev_id)
            }
            FwError::VdevLimitReached(limit) => {
                write!(f, "vdev limit reached (max {})", limit)
            }
            FwError::PeerNotFound(mac) => {
                write!(
                    f,
                    "peer {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} not found",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                )
            }
            FwError::PeerLimitReached(limit) => {
                write!(f, "peer limit reached (max {})", limit)
            }
            FwError::HttProtocolError(reason) => {
                write!(f, "HTT protocol error: {}", reason)
            }
            FwError::DataPathError(reason) => {
                write!(f, "data path error: {}", reason)
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FwError {}
