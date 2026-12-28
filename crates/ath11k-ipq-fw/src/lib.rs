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
//! - [`ba`]: Zero-allocation IEEE 802.11 BlockAck Action frame codec and TX BA session table.
//! - [`regdomain`]: Zero-allocation dynamic regdomain parsers and 2.4 GHz channel/rule tables.
//! - [`scan`]: Zero-allocation 2.4 GHz active/passive scan scheduler state machine.
//! - [`htt`] & [`dp`]: HTT control messaging and TCL/WBM/REO Data Path packet engine.
//! - [`runtime`] & [`sim`]: Unified [`IpqFirmware`] runtime and Linux-style [`HostDriverSim`].

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod ba;
pub mod boot;
pub mod ce;
pub mod dp;
pub mod error;
pub mod htc;
pub mod htt;
pub mod hw;
pub mod qmi;
pub mod regdomain;
pub mod runtime;
pub mod scan;
pub mod sim;
pub mod srng;
pub mod wmi;

pub use ba::{
    build_addba_req, build_addba_resp, build_delba, classify_block_ack_action_frame,
    parse_addba_req, parse_addba_req_body, parse_addba_resp, parse_addba_resp_body, parse_delba,
    parse_delba_body, AddbaRequestParams, AddbaResponse, BaTransition, DelbaFrame,
    TxBaSessionState, TxBaSessionTable, ACTION_ADDBA_REQ, ACTION_ADDBA_RESP, ACTION_DELBA,
    ADDBA_REQ_FRAME_LEN, ADDBA_RESP_FRAME_LEN, BA_DEFAULT_WIN_SIZE, BA_MAX_HT_WIN_SIZE,
    BA_MAX_PEERS, BA_NUM_TIDS, BA_STATUS_REQUEST_DECLINED, BA_STATUS_SUCCESS, CATEGORY_BLOCK_ACK,
    DELBA_FRAME_LEN, DELBA_REASON_END_BA, DELBA_REASON_TIMEOUT, DELBA_REASON_UNKNOWN_BA,
};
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
pub use regdomain::{
    channel_to_freq_2g, freq_2g_to_channel, parse_linux_init_country,
    parse_linux_pdev_set_regdomain, parse_linux_set_current_country, LinuxInitCountryCmd,
    LinuxPdevSetRegdomainCmd, LinuxSetCurrentCountryCmd, Regdomain2g, Regdomain2gChannel,
    RegdomainRegion, WmiRegRule2g,
};
pub use runtime::{FirmwareSnapshot, FirmwareTelemetry, IpqFirmware, IpqFirmwareConfig};
pub use scan::{
    build_probe_req_2g, parse_linux_start_scan_cmd, parse_linux_stop_scan_cmd, LinuxStartScan2gCmd,
    LinuxStopScanCmd, ScanAction, ScanEventReport, ScanScheduler2g, ScanSsid,
};
pub use sim::{BootSimReport, HostDriverSim, SimFirmwareInput};
pub use srng::{HalSrngRing, SrngRegistry};
pub use wmi::{
    PdevState, PeerState, ScanRecord, VdevLifecycle, VdevState, WmiCmdHeader, WmiEngine, WmiPacket,
    WmiTlv, WmiVdevType,
};
