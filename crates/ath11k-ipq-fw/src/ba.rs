//! Zero-allocation `#![no_std]` IEEE 802.11 BlockAck Action frame builders, parsers, and
//! per-peer/per-TID TX BlockAck session state machine (`Wave 3A-1`).
//!
//! Implements IEEE 802.11-2020 §9.6.5 (Category `3` = Block Ack):
//! - Action `0`: ADDBA Request (§9.6.5.2, 24-byte MAC header + 9-byte body = 33 bytes)
//! - Action `1`: ADDBA Response (§9.6.5.3, 24-byte MAC header + 9-byte body = 33 bytes)
//! - Action `2`: DELBA (§9.6.5.4, 24-byte MAC header + 6-byte body = 30 bytes)
//!
//! All data structures are fixed-size, `const`-constructible for bare-metal Q6 `.bss` storage,
//! and perform zero heap allocations.

/// IEEE 802.11 Management Action Frame Control (`type = 0`, `subtype = 13` / `0xD`).
pub const FC_MGMT_ACTION: u16 = 0x00d0;
/// Frame Control Protected Frame bit (`bit 14`).
const FC_PROTECTED: u16 = 1 << 14;
/// Frame Control Order / +HTC bit (`bit 15`), adding a 4-byte HT Control field to the MAC header.
const FC_ORDER: u16 = 1 << 15;
/// Standard 802.11 Management MAC header size (without +HTC or FCS).
pub const MGMT_HDR_LEN: usize = 24;

/// IEEE 802.11 Table 9-52 Action Category: Block Ack (`3`).
pub const CATEGORY_BLOCK_ACK: u8 = 3;
/// Block Ack Action code: ADDBA Request (`0`).
pub const ACTION_ADDBA_REQ: u8 = 0;
/// Block Ack Action code: ADDBA Response (`1`).
pub const ACTION_ADDBA_RESP: u8 = 1;
/// Block Ack Action code: DELBA (`2`).
pub const ACTION_DELBA: u8 = 2;

/// Wire length of an ADDBA Request Action body (Category ..= SSN).
pub const ADDBA_REQ_BODY_LEN: usize = 9;
/// Wire length of a full 802.11 ADDBA Request frame (24-byte MAC header + 9-byte body, no FCS).
pub const ADDBA_REQ_FRAME_LEN: usize = MGMT_HDR_LEN + ADDBA_REQ_BODY_LEN;

/// Wire length of an ADDBA Response Action body (Category ..= Timeout).
pub const ADDBA_RESP_BODY_LEN: usize = 9;
/// Wire length of a full 802.11 ADDBA Response frame (24-byte MAC header + 9-byte body, no FCS).
pub const ADDBA_RESP_FRAME_LEN: usize = MGMT_HDR_LEN + ADDBA_RESP_BODY_LEN;

/// Wire length of a DELBA Action body (Category ..= Reason Code).
pub const DELBA_BODY_LEN: usize = 6;
/// Wire length of a full 802.11 DELBA frame (24-byte MAC header + 6-byte body, no FCS).
pub const DELBA_FRAME_LEN: usize = MGMT_HDR_LEN + DELBA_BODY_LEN;

/// IEEE 802.11 ADDBA status code: Success (`0`).
pub const BA_STATUS_SUCCESS: u16 = 0;
/// IEEE 802.11 ADDBA status code: Request declined (`37`).
pub const BA_STATUS_REQUEST_DECLINED: u16 = 37;
/// IEEE 802.11 ADDBA status code: Invalid parameters (`38`).
pub const BA_STATUS_INVALID_PARAMETERS: u16 = 38;

/// IEEE 802.11 DELBA reason code: End BA / STA is leaving or no longer using mechanism (`37`).
pub const DELBA_REASON_END_BA: u16 = 37;
/// IEEE 802.11 DELBA reason code: Unknown BA / mechanism required (`38`).
pub const DELBA_REASON_UNKNOWN_BA: u16 = 38;
/// IEEE 802.11 DELBA reason code: Timeout (`39`).
pub const DELBA_REASON_TIMEOUT: u16 = 39;

/// Maximum peer IDs tracked by [`TxBaSessionTable`] (1-indexed `1..=128`, matching Q6 `MAX_PEERS`).
pub const BA_MAX_PEERS: usize = 128;
/// Number of QoS TIDs tracked per peer (`TID 0..=7`).
pub const BA_NUM_TIDS: usize = 8;
/// Maximum HT (802.11n) Immediate BlockAck reorder buffer window size (64 MPDUs).
pub const BA_MAX_HT_WIN_SIZE: u16 = 64;
/// Default requested Immediate BlockAck buffer window size (64 MPDUs).
pub const BA_DEFAULT_WIN_SIZE: u16 = 64;
/// Maximum failure backoff shift (`1 << 3 = 8x` base retry cooldown).
const BA_MAX_BACKOFF_SHIFT: u32 = 3;

/// Block Ack Parameter Set bitfields (IEEE 802.11-2020 §9.4.1.14).
const BA_PARAM_AMSDU_SUPPORTED: u16 = 1 << 0;
const BA_PARAM_IMMEDIATE_POLICY: u16 = 1 << 1;
const BA_PARAM_TID_SHIFT: u32 = 2;
const BA_PARAM_TID_MASK: u16 = 0x000f;
const BA_PARAM_BUF_SIZE_SHIFT: u32 = 6;
const BA_PARAM_BUF_SIZE_MASK: u16 = 0x03ff;

/// DELBA Parameter Set bitfields (IEEE 802.11-2020 §9.4.1.16).
const DELBA_PARAM_INITIATOR_BIT: u16 = 1 << 11;
const DELBA_PARAM_TID_SHIFT: u32 = 12;

/// Parsed or outbound IEEE 802.11 ADDBA Request parameters (§9.6.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaRequestParams {
    pub dialog_token: u8,
    pub tid: u8,
    pub buffer_size: u16,
    pub timeout_tu: u16,
    /// 12-bit Starting Sequence Number (`0..=4095`).
    pub ssn: u16,
    /// `true` = Immediate Block Ack (`1`), `false` = Delayed Block Ack (`0`).
    pub immediate_ba: bool,
    /// `true` = A-MSDU inside A-MPDU supported (`bit 0`).
    pub amsdu_supported: bool,
}

impl AddbaRequestParams {
    /// Construct a standard Immediate BlockAck ADDBA Request for a QoS TID.
    pub const fn immediate(dialog_token: u8, tid: u8, buffer_size: u16, ssn: u16) -> Self {
        Self {
            dialog_token,
            tid: tid & 0x07,
            buffer_size,
            timeout_tu: 0,
            ssn: ssn & 0x0fff,
            immediate_ba: true,
            amsdu_supported: false,
        }
    }

    /// Encode the 16-bit Block Ack Parameter Set field (§9.4.1.14).
    pub const fn pack_param_set(&self) -> u16 {
        let amsdu = if self.amsdu_supported {
            BA_PARAM_AMSDU_SUPPORTED
        } else {
            0
        };
        let policy = if self.immediate_ba {
            BA_PARAM_IMMEDIATE_POLICY
        } else {
            0
        };
        let tid = ((self.tid as u16) & BA_PARAM_TID_MASK) << BA_PARAM_TID_SHIFT;
        let buf_size = (self.buffer_size & BA_PARAM_BUF_SIZE_MASK) << BA_PARAM_BUF_SIZE_SHIFT;
        amsdu | policy | tid | buf_size
    }

    /// Encode the 16-bit Block Ack Starting Sequence Control field (§9.4.1.15, fragment = 0).
    pub const fn pack_start_seq_ctrl(&self) -> u16 {
        (self.ssn & 0x0fff) << 4
    }
}

/// Parsed or outbound IEEE 802.11 ADDBA Response parameters (§9.6.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaResponse {
    pub dialog_token: u8,
    pub status_code: u16,
    pub tid: u8,
    pub buffer_size: u16,
    pub timeout_tu: u16,
    pub immediate_ba: bool,
    pub amsdu_supported: bool,
}

impl AddbaResponse {
    /// Encode the 16-bit Block Ack Parameter Set field (§9.4.1.14).
    pub const fn pack_param_set(&self) -> u16 {
        let amsdu = if self.amsdu_supported {
            BA_PARAM_AMSDU_SUPPORTED
        } else {
            0
        };
        let policy = if self.immediate_ba {
            BA_PARAM_IMMEDIATE_POLICY
        } else {
            0
        };
        let tid = ((self.tid as u16) & BA_PARAM_TID_MASK) << BA_PARAM_TID_SHIFT;
        let buf_size = (self.buffer_size & BA_PARAM_BUF_SIZE_MASK) << BA_PARAM_BUF_SIZE_SHIFT;
        amsdu | policy | tid | buf_size
    }
}

/// Parsed or outbound IEEE 802.11 DELBA parameters (§9.6.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelbaFrame {
    pub tid: u8,
    /// `true` (`1`) = sent by Originator (tearing down sender's TX BA),
    /// `false` (`0`) = sent by Recipient (tearing down receiver's RX BA / peer's TX BA).
    pub initiator: bool,
    pub reason_code: u16,
}

impl DelbaFrame {
    /// Construct a DELBA frame sent by the AP as Originator tearing down its own TX BA.
    pub const fn from_originator(tid: u8, reason_code: u16) -> Self {
        Self {
            tid: tid & 0x07,
            initiator: true,
            reason_code,
        }
    }

    /// Construct a DELBA frame sent by a Recipient tearing down the peer's TX BA.
    pub const fn from_recipient(tid: u8, reason_code: u16) -> Self {
        Self {
            tid: tid & 0x07,
            initiator: false,
            reason_code,
        }
    }

    /// Encode the 16-bit DELBA Parameter Set field (§9.4.1.16).
    pub const fn pack_param_set(&self) -> u16 {
        let init = if self.initiator {
            DELBA_PARAM_INITIATOR_BIT
        } else {
            0
        };
        let tid = ((self.tid as u16) & BA_PARAM_TID_MASK) << DELBA_PARAM_TID_SHIFT;
        init | tid
    }
}

#[inline]
fn write_mgmt_action_hdr(out: &mut [u8], da: [u8; 6], sa: [u8; 6], bssid: [u8; 6], seq_num: u16) {
    out[0..2].copy_from_slice(&FC_MGMT_ACTION.to_le_bytes());
    out[2..4].copy_from_slice(&0u16.to_le_bytes());
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    let seq_ctrl = (seq_num & 0x0fff) << 4;
    out[22..24].copy_from_slice(&seq_ctrl.to_le_bytes());
}

/// Extract the Action body slice from a full 802.11 Management Action frame (unprotected).
///
/// Supports both standard 24-byte Management headers and 28-byte `+HTC` (`FC_ORDER`) headers.
/// Returns `None` if the frame is not an Action frame, is still encrypted (`FC_PROTECTED`), or
/// is truncated.
#[inline]
pub fn action_frame_body(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < MGMT_HDR_LEN + 2 {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    // Type = 0 (Mgmt, bits[3:2]) and Subtype = 13 (Action, bits[7:4]).
    if (fc & 0x00fc) != FC_MGMT_ACTION {
        return None;
    }
    // Reject still-encrypted frames; caller must pass decrypted body or frame.
    if (fc & FC_PROTECTED) != 0 {
        return None;
    }
    let hdr_len = if (fc & FC_ORDER) != 0 {
        MGMT_HDR_LEN + 4
    } else {
        MGMT_HDR_LEN
    };
    if frame.len() < hdr_len + 2 {
        return None;
    }
    Some(&frame[hdr_len..])
}

/// Fast O(1) classifier returning `Some(action_code)` (`0` = ADDBA Req, `1` = ADDBA Resp,
/// `2` = DELBA) when `frame` is a Category 3 BlockAck Action frame.
pub fn classify_block_ack_action_frame(frame: &[u8]) -> Option<u8> {
    let body = action_frame_body(frame)?;
    if body[0] != CATEGORY_BLOCK_ACK {
        return None;
    }
    match body[1] {
        ACTION_ADDBA_REQ | ACTION_ADDBA_RESP | ACTION_DELBA => Some(body[1]),
        _ => None,
    }
}

/// Build a wire-exact 33-byte IEEE 802.11 ADDBA Request Management Action frame (no FCS)
/// into `out`, returning `Some(33)` on success.
///
/// Rejects invalid TIDs (`>= 8`), zero dialog tokens, zero buffer sizes, or undersized `out`.
pub fn build_addba_req(
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq_num: u16,
    params: &AddbaRequestParams,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < ADDBA_REQ_FRAME_LEN
        || params.tid >= BA_NUM_TIDS as u8
        || params.dialog_token == 0
        || params.buffer_size == 0
        || params.buffer_size > BA_PARAM_BUF_SIZE_MASK
    {
        return None;
    }
    write_mgmt_action_hdr(out, da, sa, bssid, seq_num);
    let body = &mut out[MGMT_HDR_LEN..ADDBA_REQ_FRAME_LEN];
    body[0] = CATEGORY_BLOCK_ACK;
    body[1] = ACTION_ADDBA_REQ;
    body[2] = params.dialog_token;
    body[3..5].copy_from_slice(&params.pack_param_set().to_le_bytes());
    body[5..7].copy_from_slice(&params.timeout_tu.to_le_bytes());
    body[7..9].copy_from_slice(&params.pack_start_seq_ctrl().to_le_bytes());
    Some(ADDBA_REQ_FRAME_LEN)
}

/// Parse an ADDBA Request from its raw Action body (starting at Category `3`).
pub fn parse_addba_req_body(body: &[u8]) -> Option<AddbaRequestParams> {
    if body.len() < ADDBA_REQ_BODY_LEN
        || body[0] != CATEGORY_BLOCK_ACK
        || body[1] != ACTION_ADDBA_REQ
    {
        return None;
    }
    let dialog_token = body[2];
    let param_set = u16::from_le_bytes([body[3], body[4]]);
    let timeout_tu = u16::from_le_bytes([body[5], body[6]]);
    let start_seq_ctrl = u16::from_le_bytes([body[7], body[8]]);
    let tid = ((param_set >> BA_PARAM_TID_SHIFT) & BA_PARAM_TID_MASK) as u8;
    if tid >= BA_NUM_TIDS as u8 {
        return None;
    }
    Some(AddbaRequestParams {
        dialog_token,
        tid,
        buffer_size: (param_set >> BA_PARAM_BUF_SIZE_SHIFT) & BA_PARAM_BUF_SIZE_MASK,
        timeout_tu,
        ssn: (start_seq_ctrl >> 4) & 0x0fff,
        immediate_ba: (param_set & BA_PARAM_IMMEDIATE_POLICY) != 0,
        amsdu_supported: (param_set & BA_PARAM_AMSDU_SUPPORTED) != 0,
    })
}

/// Parse an ADDBA Request from a full 802.11 Management Action frame (no FCS required).
pub fn parse_addba_req(frame: &[u8]) -> Option<AddbaRequestParams> {
    parse_addba_req_body(action_frame_body(frame)?)
}

/// Build a wire-exact 33-byte IEEE 802.11 ADDBA Response Management Action frame (no FCS)
/// into `out`, returning `Some(33)` on success.
pub fn build_addba_resp(
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq_num: u16,
    resp: &AddbaResponse,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < ADDBA_RESP_FRAME_LEN
        || resp.tid >= BA_NUM_TIDS as u8
        || resp.buffer_size > BA_PARAM_BUF_SIZE_MASK
    {
        return None;
    }
    write_mgmt_action_hdr(out, da, sa, bssid, seq_num);
    let body = &mut out[MGMT_HDR_LEN..ADDBA_RESP_FRAME_LEN];
    body[0] = CATEGORY_BLOCK_ACK;
    body[1] = ACTION_ADDBA_RESP;
    body[2] = resp.dialog_token;
    body[3..5].copy_from_slice(&resp.status_code.to_le_bytes());
    body[5..7].copy_from_slice(&resp.pack_param_set().to_le_bytes());
    body[7..9].copy_from_slice(&resp.timeout_tu.to_le_bytes());
    Some(ADDBA_RESP_FRAME_LEN)
}

/// Parse an ADDBA Response from its raw Action body (starting at Category `3`).
pub fn parse_addba_resp_body(body: &[u8]) -> Option<AddbaResponse> {
    if body.len() < ADDBA_RESP_BODY_LEN
        || body[0] != CATEGORY_BLOCK_ACK
        || body[1] != ACTION_ADDBA_RESP
    {
        return None;
    }
    let dialog_token = body[2];
    let status_code = u16::from_le_bytes([body[3], body[4]]);
    let param_set = u16::from_le_bytes([body[5], body[6]]);
    let timeout_tu = u16::from_le_bytes([body[7], body[8]]);
    let tid = ((param_set >> BA_PARAM_TID_SHIFT) & BA_PARAM_TID_MASK) as u8;
    if tid >= BA_NUM_TIDS as u8 {
        return None;
    }
    Some(AddbaResponse {
        dialog_token,
        status_code,
        tid,
        buffer_size: (param_set >> BA_PARAM_BUF_SIZE_SHIFT) & BA_PARAM_BUF_SIZE_MASK,
        timeout_tu,
        immediate_ba: (param_set & BA_PARAM_IMMEDIATE_POLICY) != 0,
        amsdu_supported: (param_set & BA_PARAM_AMSDU_SUPPORTED) != 0,
    })
}

/// Parse an ADDBA Response from a full 802.11 Management Action frame (no FCS required).
pub fn parse_addba_resp(frame: &[u8]) -> Option<AddbaResponse> {
    parse_addba_resp_body(action_frame_body(frame)?)
}

/// Build a wire-exact 30-byte IEEE 802.11 DELBA Management Action frame (no FCS) into `out`,
/// returning `Some(30)` on success.
pub fn build_delba(
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq_num: u16,
    delba: &DelbaFrame,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < DELBA_FRAME_LEN || delba.tid >= BA_NUM_TIDS as u8 {
        return None;
    }
    write_mgmt_action_hdr(out, da, sa, bssid, seq_num);
    let body = &mut out[MGMT_HDR_LEN..DELBA_FRAME_LEN];
    body[0] = CATEGORY_BLOCK_ACK;
    body[1] = ACTION_DELBA;
    body[2..4].copy_from_slice(&delba.pack_param_set().to_le_bytes());
    body[4..6].copy_from_slice(&delba.reason_code.to_le_bytes());
    Some(DELBA_FRAME_LEN)
}

/// Parse a DELBA frame from its raw Action body (starting at Category `3`).
pub fn parse_delba_body(body: &[u8]) -> Option<DelbaFrame> {
    if body.len() < DELBA_BODY_LEN || body[0] != CATEGORY_BLOCK_ACK || body[1] != ACTION_DELBA {
        return None;
    }
    let param_set = u16::from_le_bytes([body[2], body[3]]);
    let reason_code = u16::from_le_bytes([body[4], body[5]]);
    let tid = ((param_set >> DELBA_PARAM_TID_SHIFT) & BA_PARAM_TID_MASK) as u8;
    if tid >= BA_NUM_TIDS as u8 {
        return None;
    }
    Some(DelbaFrame {
        tid,
        initiator: (param_set & DELBA_PARAM_INITIATOR_BIT) != 0,
        reason_code,
    })
}

/// Parse a DELBA frame from a full 802.11 Management Action frame (no FCS required).
pub fn parse_delba(frame: &[u8]) -> Option<DelbaFrame> {
    parse_delba_body(action_frame_body(frame)?)
}

/// Per-`(peer_id, tid)` TX BlockAck session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxBaSessionState {
    /// No active TX BlockAck agreement. `cooldown == 0` indicates eligibility for a new ADDBA.
    Idle { cooldown: u16 },
    /// ADDBA Request sent; awaiting matching peer ADDBA Response before `cooldown` expires.
    Pending {
        dialog_token: u8,
        ssn: u16,
        requested_win_size: u16,
        cooldown: u16,
    },
    /// Negotiated Immediate TX BlockAck agreement active for A-MPDU aggregation.
    Active {
        win_size: u16,
        dialog_token: u8,
        ssn: u16,
        amsdu_supported: bool,
    },
}

impl TxBaSessionState {
    pub const fn idle() -> Self {
        Self::Idle { cooldown: 0 }
    }
}

/// Outcome of feeding an inbound ADDBA Response, DELBA, or teardown into [`TxBaSessionTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaTransition {
    /// Frame did not match an active/pending TX BA session (invalid peer/TID, token mismatch,
    /// or DELBA for peer's own TX BA rather than ours).
    Ignored,
    /// `Pending -> Active` on successful Immediate BlockAck ADDBA Response.
    Activated {
        tid: u8,
        win_size: u16,
        ssn: u16,
        amsdu_supported: bool,
    },
    /// `Pending -> Idle { cooldown }` on peer decline, delayed-BA policy, or zero buffer size.
    Rejected {
        tid: u8,
        status_code: u16,
        cooldown: u16,
    },
    /// `Pending | Active -> Idle { cooldown }` on recipient DELBA or local teardown.
    TornDown {
        tid: u8,
        reason_code: u16,
        cooldown: u16,
    },
}

/// Zero-allocation `[BA_MAX_PEERS + 1][BA_NUM_TIDS]` TX BlockAck session table for Q6 `.bss`.
///
/// Tracks `Idle { cooldown } -> Pending { dialog_token, ssn, requested_win_size, cooldown }
/// -> Active { win_size, dialog_token, ssn, amsdu_supported }` transitions with bounded
/// exponential retry cooldowns and clean `retire_peer` teardown.
pub struct TxBaSessionTable {
    sessions: [[TxBaSessionState; BA_NUM_TIDS]; BA_MAX_PEERS + 1],
    fail_streak: [[u8; BA_NUM_TIDS]; BA_MAX_PEERS + 1],
    next_dialog_token: u8,
}

impl Default for TxBaSessionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TxBaSessionTable {
    /// Const-constructible empty table suitable for static bare-metal Q6 `.bss`.
    pub const fn new() -> Self {
        Self {
            sessions: [[TxBaSessionState::idle(); BA_NUM_TIDS]; BA_MAX_PEERS + 1],
            fail_streak: [[0u8; BA_NUM_TIDS]; BA_MAX_PEERS + 1],
            next_dialog_token: 1,
        }
    }

    #[inline]
    fn valid_indices(peer_id: u16, tid: u8) -> Option<(usize, usize)> {
        let p = usize::from(peer_id);
        let t = usize::from(tid);
        if (1..=BA_MAX_PEERS).contains(&p) && t < BA_NUM_TIDS {
            Some((p, t))
        } else {
            None
        }
    }

    #[inline]
    fn alloc_dialog_token(&mut self) -> u8 {
        let token = if self.next_dialog_token == 0 {
            1
        } else {
            self.next_dialog_token
        };
        let next = token.wrapping_add(1);
        self.next_dialog_token = if next == 0 { 1 } else { next };
        token
    }

    #[inline]
    fn bounded_backoff(base_cooldown: u16, streak: u8) -> u16 {
        let shift = u32::from(streak).min(BA_MAX_BACKOFF_SHIFT);
        let factor = 1u16 << shift;
        base_cooldown.saturating_mul(factor)
    }

    /// Return the current session state for `(peer_id, tid)` (`Idle { cooldown: 0 }` if invalid).
    pub fn state(&self, peer_id: u16, tid: u8) -> TxBaSessionState {
        let Some((p, t)) = Self::valid_indices(peer_id, tid) else {
            return TxBaSessionState::idle();
        };
        self.sessions[p][t]
    }

    /// Return `true` iff `(peer_id, tid)` has an `Active` TX BlockAck agreement.
    pub fn is_active(&self, peer_id: u16, tid: u8) -> bool {
        matches!(self.state(peer_id, tid), TxBaSessionState::Active { .. })
    }

    /// Return the negotiated TX BlockAck window size when `Active`.
    pub fn active_win_size(&self, peer_id: u16, tid: u8) -> Option<u16> {
        match self.state(peer_id, tid) {
            TxBaSessionState::Active { win_size, .. } => Some(win_size),
            _ => None,
        }
    }

    /// Return `true` iff `(peer_id, tid)` is `Idle { cooldown: 0 }` and eligible to send ADDBA.
    pub fn can_initiate(&self, peer_id: u16, tid: u8) -> bool {
        let Some((p, t)) = Self::valid_indices(peer_id, tid) else {
            return false;
        };
        matches!(self.sessions[p][t], TxBaSessionState::Idle { cooldown: 0 })
    }

    /// Transition `(peer_id, tid)` from `Idle { cooldown: 0 }` to `Pending` and return the
    /// wire-ready [`AddbaRequestParams`] to transmit.
    pub fn begin_addba(
        &mut self,
        peer_id: u16,
        tid: u8,
        ssn: u16,
        requested_win_size: u16,
        pending_timeout: u16,
    ) -> Option<AddbaRequestParams> {
        let (p, t) = Self::valid_indices(peer_id, tid)?;
        if !matches!(self.sessions[p][t], TxBaSessionState::Idle { cooldown: 0 }) {
            return None;
        }
        let win = requested_win_size.clamp(1, BA_MAX_HT_WIN_SIZE);
        let timeout = pending_timeout.max(1);
        let token = self.alloc_dialog_token();
        let ssn_12 = ssn & 0x0fff;
        self.sessions[p][t] = TxBaSessionState::Pending {
            dialog_token: token,
            ssn: ssn_12,
            requested_win_size: win,
            cooldown: timeout,
        };
        Some(AddbaRequestParams::immediate(token, tid, win, ssn_12))
    }

    /// Process a peer's inbound ADDBA Response for `peer_id`.
    ///
    /// - Matching `dialog_token` + `status_code == 0` + Immediate BA + `buffer_size > 0`:
    ///   transitions `Pending -> Active` with `win_size = min(resp.buffer_size, requested)`.
    /// - Matching `dialog_token` with failure/decline/non-Immediate BA:
    ///   transitions `Pending -> Idle { cooldown }` using bounded exponential retry backoff.
    /// - Unsolicited/stale token or non-Pending session: returns [`BaTransition::Ignored`].
    pub fn on_addba_resp(
        &mut self,
        peer_id: u16,
        resp: &AddbaResponse,
        retry_cooldown: u16,
    ) -> BaTransition {
        let Some((p, t)) = Self::valid_indices(peer_id, resp.tid) else {
            return BaTransition::Ignored;
        };
        let TxBaSessionState::Pending {
            dialog_token,
            ssn,
            requested_win_size,
            ..
        } = self.sessions[p][t]
        else {
            return BaTransition::Ignored;
        };
        if resp.dialog_token != dialog_token {
            return BaTransition::Ignored;
        }
        if resp.status_code == BA_STATUS_SUCCESS && resp.immediate_ba && resp.buffer_size > 0 {
            let negotiated_win = resp
                .buffer_size
                .min(requested_win_size)
                .clamp(1, BA_MAX_HT_WIN_SIZE);
            self.fail_streak[p][t] = 0;
            self.sessions[p][t] = TxBaSessionState::Active {
                win_size: negotiated_win,
                dialog_token,
                ssn,
                amsdu_supported: resp.amsdu_supported,
            };
            BaTransition::Activated {
                tid: resp.tid,
                win_size: negotiated_win,
                ssn,
                amsdu_supported: resp.amsdu_supported,
            }
        } else {
            let streak = self.fail_streak[p][t];
            let cooldown = Self::bounded_backoff(retry_cooldown, streak);
            self.fail_streak[p][t] = streak.saturating_add(1).min(BA_MAX_BACKOFF_SHIFT as u8);
            self.sessions[p][t] = TxBaSessionState::Idle { cooldown };
            BaTransition::Rejected {
                tid: resp.tid,
                status_code: resp.status_code,
                cooldown,
            }
        }
    }

    /// Process a peer's inbound DELBA frame for `peer_id`.
    ///
    /// Per IEEE 802.11 §9.6.5.4, a DELBA sent by the **Recipient** to tear down our TX BA has
    /// `delba.initiator == false` (`0`). DELBAs with `initiator == true` target the peer's own
    /// TX BA (our RX BA) and are ignored by this TX session table.
    pub fn on_delba(
        &mut self,
        peer_id: u16,
        delba: &DelbaFrame,
        retry_cooldown: u16,
    ) -> BaTransition {
        if delba.initiator {
            return BaTransition::Ignored;
        }
        let Some((p, t)) = Self::valid_indices(peer_id, delba.tid) else {
            return BaTransition::Ignored;
        };
        match self.sessions[p][t] {
            TxBaSessionState::Pending { .. } | TxBaSessionState::Active { .. } => {
                self.sessions[p][t] = TxBaSessionState::Idle {
                    cooldown: retry_cooldown,
                };
                BaTransition::TornDown {
                    tid: delba.tid,
                    reason_code: delba.reason_code,
                    cooldown: retry_cooldown,
                }
            }
            TxBaSessionState::Idle { .. } => BaTransition::Ignored,
        }
    }

    /// Tear down an `Active` or `Pending` TX BA session locally (e.g. before sending Originator
    /// DELBA on excessive BA failures or key rekey). Returns a ready-to-send [`DelbaFrame`] when
    /// a session was active or pending.
    pub fn teardown_local(
        &mut self,
        peer_id: u16,
        tid: u8,
        reason_code: u16,
        retry_cooldown: u16,
    ) -> Option<DelbaFrame> {
        let (p, t) = Self::valid_indices(peer_id, tid)?;
        match self.sessions[p][t] {
            TxBaSessionState::Pending { .. } | TxBaSessionState::Active { .. } => {
                self.sessions[p][t] = TxBaSessionState::Idle {
                    cooldown: retry_cooldown,
                };
                Some(DelbaFrame::from_originator(tid, reason_code))
            }
            TxBaSessionState::Idle { .. } => None,
        }
    }

    /// Advance the tracked Starting Sequence Number (`0..=4095`) on an `Active` session.
    pub fn update_active_ssn(&mut self, peer_id: u16, tid: u8, new_ssn: u16) {
        let Some((p, t)) = Self::valid_indices(peer_id, tid) else {
            return;
        };
        if let TxBaSessionState::Active { ssn, .. } = &mut self.sessions[p][t] {
            *ssn = new_ssn & 0x0fff;
        }
    }

    /// Advance cooldown and pending-timeout counters for one peer by 1 tick.
    ///
    /// Returns the number of `Pending` sessions that timed out into `Idle { cooldown }` on this
    /// tick.
    pub fn tick_peer(&mut self, peer_id: u16, retry_cooldown: u16) -> u8 {
        let p = usize::from(peer_id);
        if !(1..=BA_MAX_PEERS).contains(&p) {
            return 0;
        }
        let mut expired = 0u8;
        let mut t = 0usize;
        while t < BA_NUM_TIDS {
            match self.sessions[p][t] {
                TxBaSessionState::Idle { cooldown } if cooldown > 0 => {
                    self.sessions[p][t] = TxBaSessionState::Idle {
                        cooldown: cooldown - 1,
                    };
                }
                TxBaSessionState::Pending {
                    dialog_token,
                    ssn,
                    requested_win_size,
                    cooldown,
                } => {
                    if cooldown <= 1 {
                        let streak = self.fail_streak[p][t];
                        let backoff = Self::bounded_backoff(retry_cooldown, streak);
                        self.fail_streak[p][t] =
                            streak.saturating_add(1).min(BA_MAX_BACKOFF_SHIFT as u8);
                        self.sessions[p][t] = TxBaSessionState::Idle { cooldown: backoff };
                        expired = expired.saturating_add(1);
                    } else {
                        self.sessions[p][t] = TxBaSessionState::Pending {
                            dialog_token,
                            ssn,
                            requested_win_size,
                            cooldown: cooldown - 1,
                        };
                    }
                }
                _ => {}
            }
            t += 1;
        }
        expired
    }

    /// Advance cooldown and pending-timeout counters across all peers by 1 tick.
    ///
    /// Returns total `Pending` sessions that expired on this tick.
    pub fn tick_all(&mut self, retry_cooldown: u16) -> u16 {
        let mut expired = 0u16;
        let mut p = 1u16;
        while p <= BA_MAX_PEERS as u16 {
            expired = expired.saturating_add(u16::from(self.tick_peer(p, retry_cooldown)));
            p += 1;
        }
        expired
    }

    /// Clear all 8 TID sessions and failure backoff streaks for `peer_id` on `WMI_PEER_DELETE`.
    pub fn retire_peer(&mut self, peer_id: u16) {
        let p = usize::from(peer_id);
        if !(1..=BA_MAX_PEERS).contains(&p) {
            return;
        }
        self.sessions[p] = [TxBaSessionState::idle(); BA_NUM_TIDS];
        self.fail_streak[p] = [0u8; BA_NUM_TIDS];
    }

    /// Reset all peers and TIDs back to cold idle state.
    pub fn reset(&mut self) {
        let mut p = 0usize;
        while p <= BA_MAX_PEERS {
            self.sessions[p] = [TxBaSessionState::idle(); BA_NUM_TIDS];
            self.fail_streak[p] = [0u8; BA_NUM_TIDS];
            p += 1;
        }
        self.next_dialog_token = 1;
    }
}

/// Decoded hardware 64-bit Compressed BlockAck status from IPQ8074 `HWSCH` Ring 9
/// `WIFITX_FES_STATUS_ACK_OR_BA_E` (TLV tag `0x0e9`, payload length 40 bytes).
///
/// Verified against stock IPQ8074 `hw2.0` `q6_fw.elf` (`#429`, `0x4b240b70` + `0x4b242fb4`):
/// - `w1[1:0]`: `ack_ba_status` (`0` = Basic ACK / empty bitmap, `3` = Compressed BA bitmap valid)
/// - `w1[27:16]`: 12-bit BlockAck Starting Sequence Number (`ssn`, `0..=4095`)
/// - `w3`: `ba_bitmap[31:0]`
/// - `w4`: `ba_bitmap[63:32]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompressedBaStatus {
    /// Hardware `ack_ba_status` (`0` = Basic ACK, `3` = valid Compressed BA bitmap).
    pub status: u8,
    /// 12-bit Starting Sequence Number (`0..=4095`).
    pub ssn: u16,
    /// 64-bit Compressed BlockAck bitmap (`bit[k]` = ACK for `(ssn + k) & 0x0fff`).
    pub bitmap: u64,
}

impl CompressedBaStatus {
    /// Hardware TLV tag for `WIFITX_FES_STATUS_ACK_OR_BA_E`.
    pub const TLV_TAG: u16 = 0x0e9;
    /// Hardware `w1[1:0]` value for a Basic ACK (no BlockAck bitmap).
    pub const STATUS_BASIC_ACK: u8 = 0;
    /// Hardware `w1[1:0]` value for a valid Compressed BlockAck bitmap (`q6_fw.elf 0x4b242fb4`).
    pub const STATUS_BA_VALID: u8 = 3;

    /// Decode `WIFITX_FES_STATUS_ACK_OR_BA_E` payload words (`w1`, `w3`, `w4`).
    pub const fn from_hw_words(w1: u32, w3: u32, w4: u32) -> Self {
        Self {
            status: (w1 & 0x03) as u8,
            ssn: ((w1 >> 16) & 0x0fff) as u16,
            bitmap: (w3 as u64) | ((w4 as u64) << 32),
        }
    }

    /// Returns `true` when hardware reported a valid Compressed BA bitmap (`status == 3`).
    pub const fn is_valid(&self) -> bool {
        self.status == Self::STATUS_BA_VALID
    }

    /// Returns `true` when hardware reported a Basic ACK (`status == 0`, no BA bitmap).
    pub const fn is_basic_ack(&self) -> bool {
        self.status == Self::STATUS_BASIC_ACK
    }

    /// Returns `true` iff 12-bit 802.11 sequence number `seq_num` is acknowledged inside
    /// `[ssn, ssn + 64)` modulo 4096.
    pub const fn is_seq_acked(&self, seq_num: u16) -> bool {
        if !self.is_valid() {
            return false;
        }
        let delta = seq_num.wrapping_sub(self.ssn) & 0x0fff;
        delta < 64 && ((self.bitmap >> delta) & 1) != 0
    }

    /// Count how many sequence numbers in `seqs` were acknowledged by this Compressed BA.
    pub fn count_acked(&self, seqs: &[u16]) -> usize {
        let mut acked = 0usize;
        for &seq in seqs {
            if self.is_seq_acked(seq) {
                acked += 1;
            }
        }
        acked
    }
}
