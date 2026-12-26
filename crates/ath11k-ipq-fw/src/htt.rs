//! Host Target Transport (HTT) control protocol codec and firmware handler.
//!
//! Matches Linux `drivers/net/wireless/ath/ath11k/dp.h` and `dp_tx.c`:
//! - `VERSION_REQ` -> `VERSION_CONF`
//! - `SRING_SETUP`
//! - `RX_RING_SELECTION_CFG`
//! - `PPDU_STATS_CFG`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{HalRingType, HardwareProfile};

/// HTT Host-to-Target control message types (`enum htt_h2t_msg_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttH2tMsgType {
    VersionReq = 0x00,
    SringSetup = 0x0B,
    RxRingSelectionCfg = 0x0C,
    PpduStatsCfg = 0x11,
}

impl HttH2tMsgType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(HttH2tMsgType::VersionReq),
            0x0B => Some(HttH2tMsgType::SringSetup),
            0x0C => Some(HttH2tMsgType::RxRingSelectionCfg),
            0x11 => Some(HttH2tMsgType::PpduStatsCfg),
            _ => None,
        }
    }
}

/// HTT Target-to-Host control message types (`enum htt_t2h_msg_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttT2hMsgType {
    VersionConf = 0x00,
    PpduStatsInd = 0x1D,
    PeerMap = 0x1E,
    PeerUnmap = 0x1F,
}

impl HttT2hMsgType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(HttT2hMsgType::VersionConf),
            0x1D => Some(HttT2hMsgType::PpduStatsInd),
            0x1E => Some(HttT2hMsgType::PeerMap),
            0x1F => Some(HttT2hMsgType::PeerUnmap),
            _ => None,
        }
    }
}

/// Linux HTT peer map v2 puts the hardware index next to the high MAC
/// bytes. The lower half of the next word is the search hash.
pub fn encode_peer_map2(
    vdev_id: u8,
    peer_id: u16,
    mac: [u8; 6],
    hw_peer_id: u16,
    ast_hash: u16,
) -> [u8; 20] {
    let mut event = [0u8; 20];
    event[0] = HttT2hMsgType::PeerMap as u8;
    event[1] = vdev_id;
    event[2..4].copy_from_slice(&peer_id.to_le_bytes());
    event[4..10].copy_from_slice(&mac);
    event[10..12].copy_from_slice(&hw_peer_id.to_le_bytes());
    event[12..14].copy_from_slice(&ast_hash.to_le_bytes());
    event
}

/// Linux htt_t2h_peer_unmap_event, including the vdev and unicast peer address.
pub fn encode_peer_unmap2(vdev_id: u8, peer_id: u16, mac: [u8; 6]) -> [u8; 12] {
    let mut event = [0u8; 12];
    event[0] = HttT2hMsgType::PeerUnmap as u8;
    event[1] = vdev_id;
    event[2..4].copy_from_slice(&peer_id.to_le_bytes());
    event[4..10].copy_from_slice(&mac);
    event
}

/// HTT `SRING_SETUP` parameters sent by host to bind a HAL SRNG ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttSringSetupCmd {
    pub pdev_id: u8,
    pub ring_type: HalRingType,
    pub ring_id: u32,
    pub base_paddr: u64,
    pub ring_size: u32,
    pub entry_size: u32,
    pub intr_batch_counter_th: u16,
    pub intr_timer_th_us: u16,
}

/// HTT `RX_RING_SELECTION_CFG` parameters controlling RX TLV delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttRxRingSelectionCfg {
    pub pdev_id: u8,
    pub ring_id: u32,
    pub tlv_filter_flags: u32,
    pub pkt_offset: u16,
    pub header_offset: u16,
    pub mpdu_start_offset: u16,
    pub msdu_end_offset: u16,
    pub rx_pkt_tlv_size: u16,
}

/// HTT `PPDU_STATS_CFG` parameters enabling firmware PPDU telemetry masks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttPpduStatsCfg {
    pub pdev_mask: u8,
    pub stats_type_mask: u32,
}

/// Decoded HTT Host-to-Target control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttH2tMessage {
    VersionReq,
    SringSetup(HttSringSetupCmd),
    RxRingSelectionCfg(HttRxRingSelectionCfg),
    PpduStatsCfg(HttPpduStatsCfg),
}

impl HttH2tMessage {
    /// Serialize an HTT H2T control message to wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            HttH2tMessage::VersionReq => {
                out.extend_from_slice(&(HttH2tMsgType::VersionReq as u32).to_le_bytes());
            }
            HttH2tMessage::SringSetup(cfg) => {
                let word0: u32 = u32::from(HttH2tMsgType::SringSetup as u8)
                    | (u32::from(cfg.pdev_id) << 8)
                    | (u32::from(cfg.ring_type as u8) << 16);
                out.extend_from_slice(&word0.to_le_bytes());
                out.extend_from_slice(&cfg.ring_id.to_le_bytes());
                out.extend_from_slice(&cfg.base_paddr.to_le_bytes());
                out.extend_from_slice(&cfg.ring_size.to_le_bytes());
                out.extend_from_slice(&cfg.entry_size.to_le_bytes());
                out.extend_from_slice(&cfg.intr_batch_counter_th.to_le_bytes());
                out.extend_from_slice(&cfg.intr_timer_th_us.to_le_bytes());
            }
            HttH2tMessage::RxRingSelectionCfg(cfg) => {
                let word0: u32 = u32::from(HttH2tMsgType::RxRingSelectionCfg as u8)
                    | (u32::from(cfg.pdev_id) << 8);
                out.extend_from_slice(&word0.to_le_bytes());
                out.extend_from_slice(&cfg.ring_id.to_le_bytes());
                out.extend_from_slice(&cfg.tlv_filter_flags.to_le_bytes());
                out.extend_from_slice(&cfg.pkt_offset.to_le_bytes());
                out.extend_from_slice(&cfg.header_offset.to_le_bytes());
                out.extend_from_slice(&cfg.mpdu_start_offset.to_le_bytes());
                out.extend_from_slice(&cfg.msdu_end_offset.to_le_bytes());
                out.extend_from_slice(&cfg.rx_pkt_tlv_size.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
            }
            HttH2tMessage::PpduStatsCfg(cfg) => {
                let word0: u32 =
                    u32::from(HttH2tMsgType::PpduStatsCfg as u8) | (u32::from(cfg.pdev_mask) << 8);
                out.extend_from_slice(&word0.to_le_bytes());
                out.extend_from_slice(&cfg.stats_type_mask.to_le_bytes());
            }
        }
        out
    }

    /// Decode an HTT H2T control message from wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(FwError::BufferTooShort {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let word0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let msg_type = HttH2tMsgType::from_u8((word0 & 0xFF) as u8)
            .ok_or(FwError::HttProtocolError("unknown HTT H2T message type"))?;

        match msg_type {
            HttH2tMsgType::VersionReq => Ok(HttH2tMessage::VersionReq),
            HttH2tMsgType::SringSetup => {
                if bytes.len() < 28 {
                    return Err(FwError::BufferTooShort {
                        expected: 28,
                        actual: bytes.len(),
                    });
                }
                let pdev_id = ((word0 >> 8) & 0xFF) as u8;
                let ring_type_raw = ((word0 >> 16) & 0xFF) as u8;
                let ring_type = HalRingType::from_u8(ring_type_raw).ok_or(
                    FwError::HttProtocolError("invalid HAL ring type in SRING_SETUP"),
                )?;
                let ring_id = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let base_paddr = u64::from_le_bytes([
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                    bytes[15],
                ]);
                let ring_size = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
                let entry_size = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
                let intr_batch_counter_th = u16::from_le_bytes([bytes[24], bytes[25]]);
                let intr_timer_th_us = u16::from_le_bytes([bytes[26], bytes[27]]);

                Ok(HttH2tMessage::SringSetup(HttSringSetupCmd {
                    pdev_id,
                    ring_type,
                    ring_id,
                    base_paddr,
                    ring_size,
                    entry_size,
                    intr_batch_counter_th,
                    intr_timer_th_us,
                }))
            }
            HttH2tMsgType::RxRingSelectionCfg => {
                if bytes.len() < 22 {
                    return Err(FwError::BufferTooShort {
                        expected: 22,
                        actual: bytes.len(),
                    });
                }
                let pdev_id = ((word0 >> 8) & 0xFF) as u8;
                let ring_id = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let tlv_filter_flags =
                    u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
                let pkt_offset = u16::from_le_bytes([bytes[12], bytes[13]]);
                let header_offset = u16::from_le_bytes([bytes[14], bytes[15]]);
                let mpdu_start_offset = u16::from_le_bytes([bytes[16], bytes[17]]);
                let msdu_end_offset = u16::from_le_bytes([bytes[18], bytes[19]]);
                let rx_pkt_tlv_size = u16::from_le_bytes([bytes[20], bytes[21]]);

                Ok(HttH2tMessage::RxRingSelectionCfg(HttRxRingSelectionCfg {
                    pdev_id,
                    ring_id,
                    tlv_filter_flags,
                    pkt_offset,
                    header_offset,
                    mpdu_start_offset,
                    msdu_end_offset,
                    rx_pkt_tlv_size,
                }))
            }
            HttH2tMsgType::PpduStatsCfg => {
                if bytes.len() < 8 {
                    return Err(FwError::BufferTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                let pdev_mask = ((word0 >> 8) & 0xFF) as u8;
                let stats_type_mask = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                Ok(HttH2tMessage::PpduStatsCfg(HttPpduStatsCfg {
                    pdev_mask,
                    stats_type_mask,
                }))
            }
        }
    }
}

/// Decoded HTT Target-to-Host control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttT2hMessage {
    VersionConf { major: u8, minor: u8 },
}

impl HttT2hMessage {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            HttT2hMessage::VersionConf { major, minor } => {
                let word0: u32 = u32::from(HttT2hMsgType::VersionConf as u8)
                    | (u32::from(*minor) << 8)
                    | (u32::from(*major) << 16);
                word0.to_le_bytes().to_vec()
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(FwError::BufferTooShort {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let word0 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let msg_type = HttT2hMsgType::from_u8((word0 & 0xFF) as u8)
            .ok_or(FwError::HttProtocolError("unknown HTT T2H message type"))?;
        match msg_type {
            HttT2hMsgType::VersionConf => {
                let minor = ((word0 >> 8) & 0xFF) as u8;
                let major = ((word0 >> 16) & 0xFF) as u8;
                Ok(HttT2hMessage::VersionConf { major, minor })
            }
            _ => Err(FwError::HttProtocolError(
                "unsupported HTT T2H message type",
            )),
        }
    }
}

/// Firmware-side HTT control engine.
#[derive(Debug, Clone)]
pub struct HttEngine {
    pub version_major: u8,
    pub version_minor: u8,
    pub version_negotiated: bool,
    pub configured_srings: BTreeMap<u32, HttSringSetupCmd>,
    pub rx_ring_filters: BTreeMap<u32, HttRxRingSelectionCfg>,
    pub ppdu_stats_mask: BTreeMap<u8, u32>,
}

impl HttEngine {
    /// Initialize an HTT engine using version numbers from `profile`.
    pub fn new(profile: &HardwareProfile) -> Self {
        Self {
            version_major: profile.htt_version_major,
            version_minor: profile.htt_version_minor,
            version_negotiated: false,
            configured_srings: BTreeMap::new(),
            rx_ring_filters: BTreeMap::new(),
            ppdu_stats_mask: BTreeMap::new(),
        }
    }

    /// Process an encoded HTT H2T message and return an optional encoded HTT T2H reply.
    pub fn handle_h2t_message(&mut self, raw: &[u8]) -> Result<Option<Vec<u8>>> {
        let msg = HttH2tMessage::decode(raw)?;
        match msg {
            HttH2tMessage::VersionReq => {
                self.version_negotiated = true;
                let resp = HttT2hMessage::VersionConf {
                    major: self.version_major,
                    minor: self.version_minor,
                };
                Ok(Some(resp.encode()))
            }
            HttH2tMessage::SringSetup(cfg) => {
                if cfg.ring_size < 2 || cfg.entry_size == 0 {
                    return Err(FwError::HttProtocolError(
                        "SRING_SETUP requires ring_size >= 2 and entry_size > 0",
                    ));
                }
                self.configured_srings.insert(cfg.ring_id, cfg);
                Ok(None)
            }
            HttH2tMessage::RxRingSelectionCfg(cfg) => {
                self.rx_ring_filters.insert(cfg.ring_id, cfg);
                Ok(None)
            }
            HttH2tMessage::PpduStatsCfg(cfg) => {
                self.ppdu_stats_mask
                    .insert(cfg.pdev_mask, cfg.stats_type_mask);
                Ok(None)
            }
        }
    }
}
