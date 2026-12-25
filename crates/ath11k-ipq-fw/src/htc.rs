//! Host Target Communications (HTC) framing and EP0 control protocol.
//!
//! Faithfully models Linux `drivers/net/wireless/ath/ath11k/htc.h` and `htc.c`:
//! - 8-byte HTC frame header (`endpoint_id`, `flags`, `payload_len`, `control_bytes`)
//! - Trailer records (`CREDIT_REPORT`, `LOOKAHEAD`)
//! - EP0 control messages (`READY`, `CONNECT_SERVICE`, `CONFIG_PIPE`, `SETUP_COMPLETE_EX`)
//! - Service-to-endpoint and Copy Engine routing with TX credit accounting.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{CeDirection, CeServiceId, HardwareProfile};

/// Wire length of the HTC frame header in bytes.
pub const HTC_HDR_LEN: usize = 8;

/// EP0 is always reserved for HTC control messages.
pub const HTC_ENDPOINT_CTRL: u8 = 0;

/// Maximum number of HTC endpoints supported (`EP0..EP7`).
pub const HTC_MAX_ENDPOINTS: u8 = 8;

/// HTC frame header flags (`ATH11K_HTC_FLAG_*`).
pub const HTC_FLAG_NEED_CREDIT_UPDATE: u8 = 0x01;
pub const HTC_FLAG_TRAILER_PRESENT: u8 = 0x02;

/// HTC trailer record IDs.
pub const HTC_RECORD_NULL: u8 = 0;
pub const HTC_RECORD_CREDITS: u8 = 1;
pub const HTC_RECORD_LOOKAHEAD: u8 = 2;

/// HTC EP0 control message IDs matching `enum ath11k_htc_msg_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HtcMsgId {
    Ready = 1,
    ConnectService = 2,
    ConnectServiceResp = 3,
    SetupComplete = 4,
    SetupCompleteEx = 5,
    ConfigPipe = 7,
    ConfigPipeResp = 8,
}

impl HtcMsgId {
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            1 => Some(HtcMsgId::Ready),
            2 => Some(HtcMsgId::ConnectService),
            3 => Some(HtcMsgId::ConnectServiceResp),
            4 => Some(HtcMsgId::SetupComplete),
            5 => Some(HtcMsgId::SetupCompleteEx),
            7 => Some(HtcMsgId::ConfigPipe),
            8 => Some(HtcMsgId::ConfigPipeResp),
            _ => None,
        }
    }
}

/// Status codes returned in `CONNECT_SERVICE_RESP` and `CONFIG_PIPE_RESP`.
pub const HTC_SVC_SUCCESS: u8 = 0;
pub const HTC_SVC_NOT_FOUND: u8 = 1;
pub const HTC_SVC_NO_RESOURCES: u8 = 2;

/// 8-byte HTC frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcFrameHeader {
    pub endpoint_id: u8,
    pub flags: u8,
    /// Total length following the 8-byte header (`payload.len() + trailer_bytes.len()`).
    pub payload_len: u16,
    /// `control_bytes[0]` holds `trailer_len` when `HTC_FLAG_TRAILER_PRESENT` is set.
    pub control_bytes: [u8; 4],
}

impl HtcFrameHeader {
    pub fn encode(&self) -> [u8; HTC_HDR_LEN] {
        let mut out = [0u8; HTC_HDR_LEN];
        out[0] = self.endpoint_id;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.payload_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.control_bytes);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HTC_HDR_LEN {
            return Err(FwError::BufferTooShort {
                expected: HTC_HDR_LEN,
                actual: bytes.len(),
            });
        }
        let endpoint_id = bytes[0];
        let flags = bytes[1];
        let payload_len = u16::from_le_bytes([bytes[2], bytes[3]]);
        let mut control_bytes = [0u8; 4];
        control_bytes.copy_from_slice(&bytes[4..8]);
        Ok(Self {
            endpoint_id,
            flags,
            payload_len,
            control_bytes,
        })
    }
}

/// Single endpoint credit replenishment tuple inside an HTC trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcCreditReport {
    pub endpoint_id: u8,
    pub credits: u8,
}

/// HTC control trailer record appended after the frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtcTrailerRecord {
    CreditReport(Vec<HtcCreditReport>),
    Lookahead([u8; 4]),
}

/// Complete HTC frame containing header, service payload, and optional control trailers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtcFrame {
    pub header: HtcFrameHeader,
    pub payload: Vec<u8>,
    pub trailers: Vec<HtcTrailerRecord>,
}

impl HtcFrame {
    /// Construct a new HTC frame, automatically setting trailer flags and lengths.
    pub fn new(
        endpoint_id: u8,
        flags: u8,
        payload: Vec<u8>,
        trailers: Vec<HtcTrailerRecord>,
    ) -> Self {
        let trailer_bytes = encode_trailers(&trailers);
        let mut hdr_flags = flags;
        let mut control_bytes = [0u8; 4];
        if !trailer_bytes.is_empty() {
            hdr_flags |= HTC_FLAG_TRAILER_PRESENT;
            control_bytes[0] = trailer_bytes.len() as u8;
        }
        let total_len = (payload.len() + trailer_bytes.len()) as u16;
        Self {
            header: HtcFrameHeader {
                endpoint_id,
                flags: hdr_flags,
                payload_len: total_len,
                control_bytes,
            },
            payload,
            trailers,
        }
    }

    /// Encode this HTC frame to wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let trailer_bytes = encode_trailers(&self.trailers);
        if trailer_bytes.len() > u8::MAX as usize {
            return Err(FwError::BufferOverflow {
                capacity: u8::MAX as usize,
                required: trailer_bytes.len(),
            });
        }
        let total_payload_len = self.payload.len() + trailer_bytes.len();
        if total_payload_len > u16::MAX as usize {
            return Err(FwError::BufferOverflow {
                capacity: u16::MAX as usize,
                required: total_payload_len,
            });
        }

        let mut flags = self.header.flags;
        let mut control_bytes = self.header.control_bytes;
        if !trailer_bytes.is_empty() {
            flags |= HTC_FLAG_TRAILER_PRESENT;
            control_bytes[0] = trailer_bytes.len() as u8;
        } else {
            flags &= !HTC_FLAG_TRAILER_PRESENT;
            control_bytes[0] = 0;
        }

        let hdr = HtcFrameHeader {
            endpoint_id: self.header.endpoint_id,
            flags,
            payload_len: total_payload_len as u16,
            control_bytes,
        };

        let mut out = Vec::with_capacity(HTC_HDR_LEN + total_payload_len);
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&trailer_bytes);
        Ok(out)
    }

    /// Decode an HTC frame from wire bytes, separating payload from control trailers.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let header = HtcFrameHeader::decode(bytes)?;
        let total_body = header.payload_len as usize;
        if bytes.len() < HTC_HDR_LEN + total_body {
            return Err(FwError::BufferTooShort {
                expected: HTC_HDR_LEN + total_body,
                actual: bytes.len(),
            });
        }

        let body = &bytes[HTC_HDR_LEN..HTC_HDR_LEN + total_body];
        let has_trailer = (header.flags & HTC_FLAG_TRAILER_PRESENT) != 0;
        let trailer_len = if has_trailer {
            header.control_bytes[0] as usize
        } else {
            0
        };

        if trailer_len > body.len() {
            return Err(FwError::HtcProtocolError(
                "HTC trailer length exceeds frame payload length",
            ));
        }

        let payload_end = body.len() - trailer_len;
        let payload = body[..payload_end].to_vec();
        let trailers = if trailer_len > 0 {
            decode_trailers(&body[payload_end..])?
        } else {
            Vec::new()
        };

        Ok(Self {
            header,
            payload,
            trailers,
        })
    }
}

/// Decoded EP0 control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HtcControlMsg {
    Ready {
        credit_count: u16,
        credit_size: u16,
        max_endpoints: u8,
    },
    ConnectService {
        service_id: u16,
        conn_flags: u16,
        metadata: Vec<u8>,
    },
    ConnectServiceResp {
        service_id: u16,
        status: u8,
        endpoint_id: u8,
        max_msg_size: u16,
        metadata: Vec<u8>,
    },
    SetupComplete,
    SetupCompleteEx {
        flags: u32,
        max_msgs_per_bundled_recv: u8,
    },
    ConfigPipe {
        pipe_id: u8,
        credits: u8,
    },
    ConfigPipeResp {
        pipe_id: u8,
        status: u8,
    },
}

impl HtcControlMsg {
    /// Encode an EP0 control message into HTC payload bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            HtcControlMsg::Ready {
                credit_count,
                credit_size,
                max_endpoints,
            } => {
                out.extend_from_slice(&(HtcMsgId::Ready as u16).to_le_bytes());
                out.extend_from_slice(&credit_count.to_le_bytes());
                out.extend_from_slice(&credit_size.to_le_bytes());
                out.push(*max_endpoints);
                out.push(0); // pad
            }
            HtcControlMsg::ConnectService {
                service_id,
                conn_flags,
                metadata,
            } => {
                out.extend_from_slice(&(HtcMsgId::ConnectService as u16).to_le_bytes());
                out.extend_from_slice(&service_id.to_le_bytes());
                out.extend_from_slice(&conn_flags.to_le_bytes());
                out.push(metadata.len() as u8);
                out.push(0); // pad
                out.extend_from_slice(metadata);
            }
            HtcControlMsg::ConnectServiceResp {
                service_id,
                status,
                endpoint_id,
                max_msg_size,
                metadata,
            } => {
                out.extend_from_slice(&(HtcMsgId::ConnectServiceResp as u16).to_le_bytes());
                out.extend_from_slice(&service_id.to_le_bytes());
                out.push(*status);
                out.push(*endpoint_id);
                out.extend_from_slice(&max_msg_size.to_le_bytes());
                out.push(metadata.len() as u8);
                out.push(0); // pad
                out.extend_from_slice(metadata);
            }
            HtcControlMsg::SetupComplete => {
                out.extend_from_slice(&(HtcMsgId::SetupComplete as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
            }
            HtcControlMsg::SetupCompleteEx {
                flags,
                max_msgs_per_bundled_recv,
            } => {
                out.extend_from_slice(&(HtcMsgId::SetupCompleteEx as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.push(*max_msgs_per_bundled_recv);
                out.extend_from_slice(&[0u8; 3]);
            }
            HtcControlMsg::ConfigPipe { pipe_id, credits } => {
                out.extend_from_slice(&(HtcMsgId::ConfigPipe as u16).to_le_bytes());
                out.push(*pipe_id);
                out.push(*credits);
            }
            HtcControlMsg::ConfigPipeResp { pipe_id, status } => {
                out.extend_from_slice(&(HtcMsgId::ConfigPipeResp as u16).to_le_bytes());
                out.push(*pipe_id);
                out.push(*status);
            }
        }
        out
    }

    /// Decode an EP0 control message from HTC payload bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(FwError::BufferTooShort {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let msg_id_raw = u16::from_le_bytes([bytes[0], bytes[1]]);
        let msg_id = HtcMsgId::from_u16(msg_id_raw).ok_or(FwError::HtcProtocolError(
            "unknown HTC EP0 control message ID",
        ))?;

        match msg_id {
            HtcMsgId::Ready => {
                if bytes.len() < 8 {
                    return Err(FwError::BufferTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                let credit_count = u16::from_le_bytes([bytes[2], bytes[3]]);
                let credit_size = u16::from_le_bytes([bytes[4], bytes[5]]);
                let max_endpoints = bytes[6];
                Ok(HtcControlMsg::Ready {
                    credit_count,
                    credit_size,
                    max_endpoints,
                })
            }
            HtcMsgId::ConnectService => {
                if bytes.len() < 8 {
                    return Err(FwError::BufferTooShort {
                        expected: 8,
                        actual: bytes.len(),
                    });
                }
                let service_id = u16::from_le_bytes([bytes[2], bytes[3]]);
                let conn_flags = u16::from_le_bytes([bytes[4], bytes[5]]);
                let meta_len = bytes[6] as usize;
                if bytes.len() < 8 + meta_len {
                    return Err(FwError::BufferTooShort {
                        expected: 8 + meta_len,
                        actual: bytes.len(),
                    });
                }
                Ok(HtcControlMsg::ConnectService {
                    service_id,
                    conn_flags,
                    metadata: bytes[8..8 + meta_len].to_vec(),
                })
            }
            HtcMsgId::ConnectServiceResp => {
                if bytes.len() < 10 {
                    return Err(FwError::BufferTooShort {
                        expected: 10,
                        actual: bytes.len(),
                    });
                }
                let service_id = u16::from_le_bytes([bytes[2], bytes[3]]);
                let status = bytes[4];
                let endpoint_id = bytes[5];
                let max_msg_size = u16::from_le_bytes([bytes[6], bytes[7]]);
                let meta_len = bytes[8] as usize;
                if bytes.len() < 10 + meta_len {
                    return Err(FwError::BufferTooShort {
                        expected: 10 + meta_len,
                        actual: bytes.len(),
                    });
                }
                Ok(HtcControlMsg::ConnectServiceResp {
                    service_id,
                    status,
                    endpoint_id,
                    max_msg_size,
                    metadata: bytes[10..10 + meta_len].to_vec(),
                })
            }
            HtcMsgId::SetupComplete => Ok(HtcControlMsg::SetupComplete),
            HtcMsgId::SetupCompleteEx => {
                if bytes.len() < 9 {
                    return Err(FwError::BufferTooShort {
                        expected: 9,
                        actual: bytes.len(),
                    });
                }
                let flags = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let max_msgs_per_bundled_recv = bytes[8];
                Ok(HtcControlMsg::SetupCompleteEx {
                    flags,
                    max_msgs_per_bundled_recv,
                })
            }
            HtcMsgId::ConfigPipe => Ok(HtcControlMsg::ConfigPipe {
                pipe_id: bytes[2],
                credits: bytes[3],
            }),
            HtcMsgId::ConfigPipeResp => Ok(HtcControlMsg::ConfigPipeResp {
                pipe_id: bytes[2],
                status: bytes[3],
            }),
        }
    }
}

/// Active HTC endpoint binding maintained by firmware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtcEndpoint {
    pub endpoint_id: u8,
    pub service_id: CeServiceId,
    pub h2t_ce_id: u8,
    pub t2h_ce_id: u8,
    pub max_msg_size: u16,
    pub tx_credits_total: u8,
    pub tx_credits_available: u8,
    pub tx_frames: u64,
    pub rx_frames: u64,
}

/// Result of handling an EP0 control frame on firmware.
#[derive(Debug, Clone)]
pub struct HtcEp0Result {
    /// Optional encoded HTC response frame to send on CE1.
    pub response_frame: Option<Vec<u8>>,
    /// Set to `true` when host finishes HTC setup (`SETUP_COMPLETE` / `SETUP_COMPLETE_EX`).
    pub setup_just_completed: bool,
}

/// Firmware-side HTC protocol engine.
#[derive(Debug, Clone)]
pub struct HtcLayer {
    pub total_credits: u16,
    pub credit_size: u16,
    pub ready_sent: bool,
    pub setup_complete: bool,
    pub max_msgs_per_bundled_recv: u8,
    endpoints: BTreeMap<u8, HtcEndpoint>,
    configured_pipe_credits: BTreeMap<u8, u8>,
    next_endpoint_id: u8,
}

impl HtcLayer {
    /// Create a new HTC engine with EP0 pre-bound to `CeServiceId::HtcCtrl`.
    pub fn new(profile: &HardwareProfile) -> Self {
        let mut endpoints = BTreeMap::new();
        let h2t_ce = profile
            .find_ce_for_service(CeServiceId::HtcCtrl, CeDirection::HostToTarget)
            .unwrap_or(0);
        let t2h_ce = profile
            .find_ce_for_service(CeServiceId::HtcCtrl, CeDirection::TargetToHost)
            .unwrap_or(1);

        endpoints.insert(
            HTC_ENDPOINT_CTRL,
            HtcEndpoint {
                endpoint_id: HTC_ENDPOINT_CTRL,
                service_id: CeServiceId::HtcCtrl,
                h2t_ce_id: h2t_ce,
                t2h_ce_id: t2h_ce,
                max_msg_size: 2048,
                tx_credits_total: 16,
                tx_credits_available: 16,
                tx_frames: 0,
                rx_frames: 0,
            },
        );

        Self {
            total_credits: 64,
            credit_size: 2048,
            ready_sent: false,
            setup_complete: false,
            max_msgs_per_bundled_recv: 1,
            endpoints,
            configured_pipe_credits: BTreeMap::new(),
            next_endpoint_id: 1,
        }
    }

    /// Generate the firmware's initial EP0 `READY` HTC frame (sent on CE1).
    pub fn generate_ready_frame(&mut self) -> Result<Vec<u8>> {
        self.ready_sent = true;
        let msg = HtcControlMsg::Ready {
            credit_count: self.total_credits,
            credit_size: self.credit_size,
            max_endpoints: HTC_MAX_ENDPOINTS,
        };
        let frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, msg.encode(), Vec::new());
        frame.encode()
    }

    /// Process an incoming Host->Target EP0 control frame.
    pub fn handle_ep0_frame(
        &mut self,
        frame: &HtcFrame,
        profile: &HardwareProfile,
    ) -> Result<HtcEp0Result> {
        if frame.header.endpoint_id != HTC_ENDPOINT_CTRL {
            return Err(FwError::HtcProtocolError(
                "non-EP0 frame passed to handle_ep0_frame",
            ));
        }

        let ctrl = HtcControlMsg::decode(&frame.payload)?;
        match ctrl {
            HtcControlMsg::ConnectService {
                service_id,
                conn_flags: _,
                metadata: _,
            } => {
                let resp = match CeServiceId::from_u16(service_id) {
                    Some(svc) => {
                        let h2t = profile.find_ce_for_service(svc, CeDirection::HostToTarget);
                        let t2h = profile.find_ce_for_service(svc, CeDirection::TargetToHost);
                        match (h2t, t2h) {
                            (Some(h2t_ce), Some(t2h_ce)) => {
                                if let Some(existing) = self.find_endpoint_for_service(svc) {
                                    HtcControlMsg::ConnectServiceResp {
                                        service_id,
                                        status: HTC_SVC_SUCCESS,
                                        endpoint_id: existing.endpoint_id,
                                        max_msg_size: existing.max_msg_size,
                                        metadata: Vec::new(),
                                    }
                                } else if self.next_endpoint_id >= HTC_MAX_ENDPOINTS {
                                    HtcControlMsg::ConnectServiceResp {
                                        service_id,
                                        status: HTC_SVC_NO_RESOURCES,
                                        endpoint_id: 0xFF,
                                        max_msg_size: 0,
                                        metadata: Vec::new(),
                                    }
                                } else {
                                    let eid = self.next_endpoint_id;
                                    self.next_endpoint_id += 1;
                                    let ep = HtcEndpoint {
                                        endpoint_id: eid,
                                        service_id: svc,
                                        h2t_ce_id: h2t_ce,
                                        t2h_ce_id: t2h_ce,
                                        max_msg_size: 2048,
                                        tx_credits_total: 16,
                                        tx_credits_available: 16,
                                        tx_frames: 0,
                                        rx_frames: 0,
                                    };
                                    self.endpoints.insert(eid, ep);
                                    HtcControlMsg::ConnectServiceResp {
                                        service_id,
                                        status: HTC_SVC_SUCCESS,
                                        endpoint_id: eid,
                                        max_msg_size: 2048,
                                        metadata: Vec::new(),
                                    }
                                }
                            }
                            _ => HtcControlMsg::ConnectServiceResp {
                                service_id,
                                status: HTC_SVC_NOT_FOUND,
                                endpoint_id: 0xFF,
                                max_msg_size: 0,
                                metadata: Vec::new(),
                            },
                        }
                    }
                    None => HtcControlMsg::ConnectServiceResp {
                        service_id,
                        status: HTC_SVC_NOT_FOUND,
                        endpoint_id: 0xFF,
                        max_msg_size: 0,
                        metadata: Vec::new(),
                    },
                };

                let resp_frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, resp.encode(), Vec::new());
                Ok(HtcEp0Result {
                    response_frame: Some(resp_frame.encode()?),
                    setup_just_completed: false,
                })
            }
            HtcControlMsg::ConfigPipe { pipe_id, credits } => {
                let status = if (pipe_id as usize) < profile.ce_configs.len() {
                    self.configured_pipe_credits.insert(pipe_id, credits);
                    HTC_SVC_SUCCESS
                } else {
                    HTC_SVC_NOT_FOUND
                };
                let resp = HtcControlMsg::ConfigPipeResp { pipe_id, status };
                let resp_frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, resp.encode(), Vec::new());
                Ok(HtcEp0Result {
                    response_frame: Some(resp_frame.encode()?),
                    setup_just_completed: false,
                })
            }
            HtcControlMsg::SetupComplete => {
                let first_time = !self.setup_complete;
                self.setup_complete = true;
                Ok(HtcEp0Result {
                    response_frame: None,
                    setup_just_completed: first_time,
                })
            }
            HtcControlMsg::SetupCompleteEx {
                flags: _,
                max_msgs_per_bundled_recv,
            } => {
                let first_time = !self.setup_complete;
                self.setup_complete = true;
                self.max_msgs_per_bundled_recv = max_msgs_per_bundled_recv;
                Ok(HtcEp0Result {
                    response_frame: None,
                    setup_just_completed: first_time,
                })
            }
            _ => Err(FwError::HtcProtocolError(
                "unexpected host-to-target EP0 control message",
            )),
        }
    }

    /// Validate an incoming Host->Target service frame, update endpoint stats, and return its service.
    pub fn accept_h2t_service_frame(&mut self, frame: &HtcFrame) -> Result<(CeServiceId, u8)> {
        let eid = frame.header.endpoint_id;
        let ep = self
            .endpoints
            .get_mut(&eid)
            .ok_or(FwError::EndpointNotConnected(eid))?;

        ep.rx_frames += 1;
        Ok((ep.service_id, ep.t2h_ce_id))
    }

    /// Wrap a Target->Host service payload into an HTC frame with an optional credit report.
    pub fn build_t2h_service_frame(
        &mut self,
        service: CeServiceId,
        payload: Vec<u8>,
        replenish_credits: u8,
    ) -> Result<(u8, Vec<u8>)> {
        let (eid, t2h_ce) = {
            let ep = self
                .find_endpoint_for_service_mut(service)
                .ok_or(FwError::HtcProtocolError("service endpoint not connected"))?;
            ep.tx_frames += 1;
            (ep.endpoint_id, ep.t2h_ce_id)
        };

        let trailers = if replenish_credits > 0 {
            vec![HtcTrailerRecord::CreditReport(vec![HtcCreditReport {
                endpoint_id: eid,
                credits: replenish_credits,
            }])]
        } else {
            Vec::new()
        };

        let frame = HtcFrame::new(eid, 0, payload, trailers);
        Ok((t2h_ce, frame.encode()?))
    }

    /// Look up an endpoint by endpoint ID.
    pub fn endpoint(&self, endpoint_id: u8) -> Option<&HtcEndpoint> {
        self.endpoints.get(&endpoint_id)
    }

    /// Look up a connected endpoint by service ID.
    pub fn find_endpoint_for_service(&self, service: CeServiceId) -> Option<&HtcEndpoint> {
        self.endpoints.values().find(|ep| ep.service_id == service)
    }

    fn find_endpoint_for_service_mut(&mut self, service: CeServiceId) -> Option<&mut HtcEndpoint> {
        self.endpoints
            .values_mut()
            .find(|ep| ep.service_id == service)
    }

    /// Return all connected endpoints (excluding EP0 control).
    pub fn connected_service_endpoints(&self) -> Vec<(CeServiceId, u8)> {
        let mut out = Vec::new();
        for ep in self.endpoints.values() {
            if ep.endpoint_id != HTC_ENDPOINT_CTRL {
                out.push((ep.service_id, ep.endpoint_id));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Trailer wire encoding / decoding helpers
// ---------------------------------------------------------------------------

fn encode_trailers(trailers: &[HtcTrailerRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for rec in trailers {
        match rec {
            HtcTrailerRecord::CreditReport(reports) => {
                let len = (reports.len() * 2) as u8;
                out.push(HTC_RECORD_CREDITS);
                out.push(len);
                for r in reports {
                    out.push(r.endpoint_id);
                    out.push(r.credits);
                }
            }
            HtcTrailerRecord::Lookahead(bytes) => {
                out.push(HTC_RECORD_LOOKAHEAD);
                out.push(4);
                out.extend_from_slice(bytes);
            }
        }
    }
    out
}

fn decode_trailers(bytes: &[u8]) -> Result<Vec<HtcTrailerRecord>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if offset + 2 > bytes.len() {
            return Err(FwError::HtcProtocolError("truncated HTC trailer header"));
        }
        let rec_id = bytes[offset];
        let rec_len = bytes[offset + 1] as usize;
        offset += 2;
        if offset + rec_len > bytes.len() {
            return Err(FwError::HtcProtocolError("truncated HTC trailer body"));
        }
        let body = &bytes[offset..offset + rec_len];
        offset += rec_len;

        match rec_id {
            HTC_RECORD_NULL => {}
            HTC_RECORD_CREDITS => {
                if !body.len().is_multiple_of(2) {
                    return Err(FwError::HtcProtocolError(
                        "HTC credit report trailer length must be even",
                    ));
                }
                let mut reports = Vec::with_capacity(body.len() / 2);
                let mut i = 0usize;
                while i < body.len() {
                    reports.push(HtcCreditReport {
                        endpoint_id: body[i],
                        credits: body[i + 1],
                    });
                    i += 2;
                }
                out.push(HtcTrailerRecord::CreditReport(reports));
            }
            HTC_RECORD_LOOKAHEAD => {
                if body.len() < 4 {
                    return Err(FwError::HtcProtocolError(
                        "HTC lookahead trailer shorter than 4 bytes",
                    ));
                }
                let mut val = [0u8; 4];
                val.copy_from_slice(&body[..4]);
                out.push(HtcTrailerRecord::Lookahead(val));
            }
            _ => {
                // Unknown trailer record skipped safely for forward compatibility.
            }
        }
    }
    Ok(out)
}
