//! Qualcomm IPC Router (QRTR v1) endpoint over GLINK `"IPCRTR"`.
//!
//! Matches Linux `net/qrtr/af_qrtr.c`, `net/qrtr/ns.c`, and `net/qrtr/smd.c` byte-for-byte:
//! - 32-byte `qrtr_hdr_v1` (`8 * u32 LE`) + payload padded to 4-byte boundary.
//! - Q6/WCSS node = `7`, APPS node = `1`, control port = `0xffff_fffe`,
//!   Q6 WLFW QMI server port = `0x0100`.
//! - Waits for APPS's `QRTR_TYPE_HELLO` before sending Q6's `QRTR_TYPE_HELLO` +
//!   `QRTR_TYPE_NEW_SERVER` (`service = 0x45`, `instance = 0x0201`, `node = 7`, `port = 0x0100`),
//!   because router `qrtr-smd.ko` drops packets arriving before `qcom_smd_qrtr_probe` completes.
//! - Replies `QRTR_TYPE_RESUME_TX` whenever an incoming `DATA` frame sets `confirm_rx != 0`.

use crate::ce_dma::CeDmaEngine;
use crate::qmi_live::QmiLiveService;

/// QRTR wire protocol version 1.
pub const QRTR_PROTO_VER_1: u32 = 1;

/// Size of `qrtr_hdr_v1` in bytes.
pub const QRTR_HDR_V1_SIZE: usize = 32;

/// Size of `qrtr_ctrl_pkt` in bytes (`5 * u32`).
pub const QRTR_CTRL_PKT_SIZE: usize = 20;

/// Maximum serialized QRTR frame emitted by Q6 (fits comfortably inside APPS 1024 B intents).
pub const QRTR_MAX_TX_FRAME: usize = 512;

/// Maximum outgoing QRTR frames generated in response to a single incoming packet.
pub const QRTR_MAX_BATCH_FRAMES: usize = 4;

/// Node and port assignments verified on IPQ8074/IPQ6018.
pub const QRTR_NODE_APPS: u32 = 1;
pub const QRTR_NODE_Q6: u32 = 7;
pub const QRTR_NODE_BCAST: u32 = 0xffff_ffff;
pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
pub const QRTR_PORT_Q6_WLFW: u32 = 0x0100;

/// QMI WLANFW v01 service identity announced via `QRTR_TYPE_NEW_SERVER`.
pub const QMI_SERVICE_ID_WLFW: u32 = 0x0000_0045;

/// Packed instance = `(qmi_service_ins_id=0x02 << 8) | qmi_vers=0x01 = 0x0201`.
pub const QMI_WLFW_INSTANCE_PACKED: u32 = (0x02 << 8) | 0x01;

/// QRTR packet / control command types.
const QRTR_TYPE_DATA: u32 = 1;
const QRTR_TYPE_HELLO: u32 = 2;
const QRTR_TYPE_BYE: u32 = 3;
const QRTR_TYPE_NEW_SERVER: u32 = 4;
const QRTR_TYPE_RESUME_TX: u32 = 7;
const QRTR_TYPE_PING: u32 = 9;
const QRTR_TYPE_NEW_LOOKUP: u32 = 10;

/// Diagnostic bitflags for QRTR telemetry.
pub const QRTR_DIAG_HELLO_RX: u32 = 1 << 0;
pub const QRTR_DIAG_SERVER_SENT: u32 = 1 << 1;

#[inline]
fn align_up_4(len: usize) -> usize {
    (len.saturating_add(3)) & !3usize
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
}

/// Fixed-capacity batch of serialized QRTR v1 frames emitted in response to one RX frame.
pub struct QrtrTxBatch {
    pub count: usize,
    pub lens: [usize; QRTR_MAX_BATCH_FRAMES],
    pub frames: [[u8; QRTR_MAX_TX_FRAME]; QRTR_MAX_BATCH_FRAMES],
}

impl QrtrTxBatch {
    const fn empty() -> Self {
        Self {
            count: 0,
            lens: [0; QRTR_MAX_BATCH_FRAMES],
            frames: [[0u8; QRTR_MAX_TX_FRAME]; QRTR_MAX_BATCH_FRAMES],
        }
    }

    fn push_packet(
        &mut self,
        pkt_type: u32,
        src_node: u32,
        src_port: u32,
        confirm_rx: u32,
        dst_node: u32,
        dst_port: u32,
        payload: &[u8],
    ) {
        if self.count >= QRTR_MAX_BATCH_FRAMES || payload.is_empty() {
            return;
        }
        let padded_payload = align_up_4(payload.len());
        let total_len = QRTR_HDR_V1_SIZE.saturating_add(padded_payload);
        if total_len > QRTR_MAX_TX_FRAME {
            return;
        }

        let dst = &mut self.frames[self.count];
        write_u32_le(dst, 0x00, QRTR_PROTO_VER_1);
        write_u32_le(dst, 0x04, pkt_type);
        write_u32_le(dst, 0x08, src_node);
        write_u32_le(dst, 0x0c, src_port);
        write_u32_le(dst, 0x10, confirm_rx);
        write_u32_le(dst, 0x14, payload.len() as u32);
        write_u32_le(dst, 0x18, dst_node);
        write_u32_le(dst, 0x1c, dst_port);

        let payload_end = QRTR_HDR_V1_SIZE + payload.len();
        dst[QRTR_HDR_V1_SIZE..payload_end].copy_from_slice(payload);
        let mut p = payload_end;
        while p < total_len {
            dst[p] = 0;
            p += 1;
        }

        self.lens[self.count] = total_len;
        self.count += 1;
    }

    fn push_ctrl(
        &mut self,
        pkt_type: u32,
        src_port: u32,
        dst_node: u32,
        dst_port: u32,
        words: [u32; 5],
    ) {
        let mut ctrl = [0u8; QRTR_CTRL_PKT_SIZE];
        write_u32_le(&mut ctrl, 0, words[0]);
        write_u32_le(&mut ctrl, 4, words[1]);
        write_u32_le(&mut ctrl, 8, words[2]);
        write_u32_le(&mut ctrl, 12, words[3]);
        write_u32_le(&mut ctrl, 16, words[4]);
        self.push_packet(
            pkt_type,
            QRTR_NODE_Q6,
            src_port,
            0,
            dst_node,
            dst_port,
            &ctrl,
        );
    }
}

/// QRTR v1 endpoint state machine bound to GLINK `"IPCRTR"`.
pub struct QrtrRouter {
    apps_node: u32,
    hello_received: bool,
    diag_flags: u32,
}

impl QrtrRouter {
    pub const fn new() -> Self {
        Self {
            apps_node: QRTR_NODE_APPS,
            hello_received: false,
            diag_flags: 0,
        }
    }

    pub fn diag_flags(&self) -> u32 {
        self.diag_flags
    }

    pub fn reset(&mut self) {
        self.hello_received = false;
    }

    /// Process one incoming GLINK `"IPCRTR"` packet and return zero or more outgoing QRTR frames.
    pub fn on_rx_packet(
        &mut self,
        packet: &[u8],
        qmi: &mut QmiLiveService,
        ce_dma: &mut CeDmaEngine,
    ) -> QrtrTxBatch {
        let mut out = QrtrTxBatch::empty();
        if packet.len() < QRTR_HDR_V1_SIZE {
            return out;
        }

        let version = read_u32_le(packet, 0x00);
        if version != QRTR_PROTO_VER_1 {
            return out;
        }

        let pkt_type = read_u32_le(packet, 0x04);
        let src_node = read_u32_le(packet, 0x08);
        let src_port = read_u32_le(packet, 0x0c);
        let confirm_rx = read_u32_le(packet, 0x10);
        let payload_len = read_u32_le(packet, 0x14) as usize;
        let dst_node = read_u32_le(packet, 0x18);
        let dst_port = read_u32_le(packet, 0x1c);

        let payload_end = match QRTR_HDR_V1_SIZE.checked_add(payload_len) {
            Some(end) => end,
            None => {
                return out;
            }
        };
        if payload_end > packet.len() {
            return out;
        }
        let payload = &packet[QRTR_HDR_V1_SIZE..payload_end];

        match pkt_type {
            QRTR_TYPE_HELLO => {
                if src_node != QRTR_NODE_BCAST && src_node != QRTR_NODE_Q6 {
                    self.apps_node = src_node;
                }
                self.hello_received = true;
                self.diag_flags |= QRTR_DIAG_HELLO_RX;

                // Reply Q6 HELLO followed immediately by NEW_SERVER for QMI WLANFW v01.
                out.push_ctrl(
                    QRTR_TYPE_HELLO,
                    QRTR_PORT_CTRL,
                    self.apps_node,
                    QRTR_PORT_CTRL,
                    [QRTR_TYPE_HELLO, 0, 0, 0, 0],
                );
                out.push_ctrl(
                    QRTR_TYPE_NEW_SERVER,
                    QRTR_PORT_CTRL,
                    self.apps_node,
                    QRTR_PORT_CTRL,
                    [
                        QRTR_TYPE_NEW_SERVER,
                        QMI_SERVICE_ID_WLFW,
                        QMI_WLFW_INSTANCE_PACKED,
                        QRTR_NODE_Q6,
                        QRTR_PORT_Q6_WLFW,
                    ],
                );
                self.diag_flags |= QRTR_DIAG_SERVER_SENT;
            }
            QRTR_TYPE_NEW_LOOKUP => {
                if payload.len() >= 12 {
                    let req_service = read_u32_le(payload, 4);
                    let req_instance = read_u32_le(payload, 8);
                    let service_ok = req_service == 0 || req_service == QMI_SERVICE_ID_WLFW;
                    let instance_ok = req_instance == 0 || req_instance == QMI_WLFW_INSTANCE_PACKED;
                    if service_ok && instance_ok {
                        let reply_node = if src_node == QRTR_NODE_BCAST {
                            self.apps_node
                        } else {
                            src_node
                        };
                        let reply_port = if src_port == 0 {
                            QRTR_PORT_CTRL
                        } else {
                            src_port
                        };
                        out.push_ctrl(
                            QRTR_TYPE_NEW_SERVER,
                            QRTR_PORT_CTRL,
                            reply_node,
                            reply_port,
                            [
                                QRTR_TYPE_NEW_SERVER,
                                QMI_SERVICE_ID_WLFW,
                                QMI_WLFW_INSTANCE_PACKED,
                                QRTR_NODE_Q6,
                                QRTR_PORT_Q6_WLFW,
                            ],
                        );
                        self.diag_flags |= QRTR_DIAG_SERVER_SENT;
                    }
                }
            }
            QRTR_TYPE_BYE => {
                if src_node == self.apps_node {
                    self.hello_received = false;
                }
            }
            QRTR_TYPE_PING => {
                let reply_node = if src_node == QRTR_NODE_BCAST {
                    self.apps_node
                } else {
                    src_node
                };
                out.push_ctrl(
                    QRTR_TYPE_PING,
                    QRTR_PORT_CTRL,
                    reply_node,
                    src_port,
                    [QRTR_TYPE_PING, 0, 0, 0, 0],
                );
            }
            QRTR_TYPE_DATA => {
                if confirm_rx != 0 {
                    out.push_ctrl(
                        QRTR_TYPE_RESUME_TX,
                        dst_port,
                        src_node,
                        src_port,
                        [QRTR_TYPE_RESUME_TX, QRTR_NODE_Q6, dst_port, 0, 0],
                    );
                }

                let for_q6 = dst_node == QRTR_NODE_Q6 || dst_node == QRTR_NODE_BCAST;
                if for_q6 && dst_port == QRTR_PORT_Q6_WLFW {
                    let replies = qmi.handle_packet(src_node, src_port, payload, ce_dma);
                    let mut idx = 0usize;
                    while idx < replies.count {
                        let msg_len = replies.lens[idx];
                        out.push_packet(
                            QRTR_TYPE_DATA,
                            QRTR_NODE_Q6,
                            QRTR_PORT_Q6_WLFW,
                            0,
                            src_node,
                            src_port,
                            &replies.msgs[idx][..msg_len],
                        );
                        idx += 1;
                    }
                }
            }
            _ => {}
        }

        out
    }
}
