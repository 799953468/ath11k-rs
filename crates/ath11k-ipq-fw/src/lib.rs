//! `#![no_std]` Qualcomm IPQ8074 (hw2.0) and IPQ6018 (hw1.0) AHB ath11k firmware protocol
//! stack and runtime simulator.
//!
//! Faithfully implements the Linux kernel `drivers/net/wireless/ath/ath11k/` host-firmware
//! architecture:
//! - [`hw`]: Hardware profiles, radio/pdev topologies, 802.11ax HE capabilities, CE0..CE11 pipes,
//!   and HAL SRNG ring specifications.
//! - [`boot`]: Remoteproc/PIL boot state machine (`Cold` -> `MdtLoaded` -> `M3Booted` -> `Q6Booted`
//!   -> `QmiReady` -> `MissionMode` | `FtmMode`) with ELF/MBN metadata and BDF/regdb blobs.
//! - [`qmi`]: QMI WLANFW v01 wire codec and firmware-side server state machine.
//! - [`srng`] & [`ce`]: HAL SRNG circular descriptor rings and 12-pipe Copy Engine subsystem.
//! - [`htc`]: HTC framing, trailer credit reports, and EP0 control protocol.
//! - [`wmi`]: WMI-TLV packet codec and firmware command/event engine with radio/vdev/peer state tables.
//! - [`htt`] & [`dp`]: HTT control messaging and TCL/WBM/REO Data Path packet engine.
//! - [`runtime`] & [`sim`]: Unified [`IpqFirmware`] runtime and Linux-style [`HostDriverSim`].

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod boot;
pub mod ce;
pub mod dp;
pub mod error;
pub mod htc;
pub mod htt;
pub mod hw;
pub mod qmi;
pub mod runtime;
pub mod sim;
pub mod srng;
pub mod wmi;

pub use boot::{
    crc32, BoardDataBlob, BootStage, BootStateMachine, BootTransition, FirmwareImageMeta,
    RegdbBlob, ELF_MACHINE_386, ELF_MACHINE_ARM, ELF_MACHINE_HEXAGON,
};
pub use ce::{CeDescriptor, CePipe, CeSubsystem};
pub use dp::{
    DpEngine, DpProcessStats, HalReoDestRingDesc, HalTclDataCmd, HalWbmCompletionRingTx,
    RxDeliveredFrame, TxReleaseStatus,
};
pub use error::{FwError, Result};
pub use htc::{
    HtcControlMsg, HtcCreditReport, HtcEndpoint, HtcFrame, HtcFrameHeader, HtcLayer, HtcMsgId,
    HtcTrailerRecord,
};
pub use htt::{
    HttEngine, HttH2tMessage, HttH2tMsgType, HttPpduStatsCfg, HttRxRingSelectionCfg,
    HttSringSetupCmd, HttT2hMessage, HttT2hMsgType,
};
pub use hw::{
    BusType, CeDirection, CePipeConfig, CePipeFlags, CeServiceId, HalRingType, HardwareProfile,
    HardwareTarget, HeCapabilities, PdevProfile, QmiMemRegionSpec, RadioBand, ServiceToCeMapping,
    SrngRingSpec, CE_COUNT, DP_REO_DST_RING_COUNT, DP_TCL_DATA_RING_COUNT,
    DP_WBM_TX_COMP_RING_COUNT,
};
pub use qmi::{
    QmiBdfFileType, QmiCePipeConfig, QmiHeader, QmiMemSegment, QmiMemSegmentType, QmiPacket,
    QmiRuntimeEvent, QmiServer, QmiServerReply, QmiSvcToPipeMapping, QmiTargetCapInfo, QmiTlv,
    QmiWlanMode,
};
pub use runtime::{FirmwareSnapshot, FirmwareTelemetry, IpqFirmware, IpqFirmwareConfig};
pub use sim::{BootSimReport, HostDriverSim, SimFirmwareInput};
pub use srng::{HalSrngRing, SrngRegistry};
pub use wmi::{
    PdevState, PeerState, ScanRecord, VdevLifecycle, VdevState, WmiCmdHeader, WmiEngine, WmiPacket,
    WmiTlv, WmiVdevType,
};
