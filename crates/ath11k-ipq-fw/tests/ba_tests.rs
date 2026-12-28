//! Unit tests for zero-allocation IEEE 802.11 BlockAck Action frame codecs and
//! `TxBaSessionTable` (`Wave 3A-1`).

use ath11k_ipq_fw::ba::{
    action_frame_body, build_addba_req, build_addba_resp, build_delba,
    classify_block_ack_action_frame, parse_addba_req, parse_addba_req_body, parse_addba_resp,
    parse_addba_resp_body, parse_delba, parse_delba_body, AddbaRequestParams, AddbaResponse,
    BaTransition, DelbaFrame, TxBaSessionState, TxBaSessionTable, ACTION_ADDBA_REQ,
    ACTION_ADDBA_RESP, ACTION_DELBA, ADDBA_REQ_FRAME_LEN, ADDBA_RESP_FRAME_LEN,
    BA_DEFAULT_WIN_SIZE, BA_MAX_HT_WIN_SIZE, BA_MAX_PEERS, BA_STATUS_INVALID_PARAMETERS,
    BA_STATUS_REQUEST_DECLINED, BA_STATUS_SUCCESS, CATEGORY_BLOCK_ACK, DELBA_FRAME_LEN,
    DELBA_REASON_END_BA, DELBA_REASON_TIMEOUT, DELBA_REASON_UNKNOWN_BA, FC_MGMT_ACTION,
    MGMT_HDR_LEN,
};

const STA_MAC: [u8; 6] = [0xd6, 0x1f, 0xa0, 0x91, 0x68, 0x04];
const AP_BSSID: [u8; 6] = [0x88, 0xc3, 0x97, 0x3b, 0x77, 0x52];

#[test]
fn addba_request_matches_ieee_80211_table_9_52_wire_layout() {
    let params = AddbaRequestParams {
        dialog_token: 0x07,
        tid: 5,
        buffer_size: BA_DEFAULT_WIN_SIZE, // 64
        timeout_tu: 500,
        ssn: 0x0abc,
        immediate_ba: true,
        amsdu_supported: true,
    };

    let mut frame = [0xeeu8; 40];
    let len = build_addba_req(STA_MAC, AP_BSSID, AP_BSSID, 0x0123, &params, &mut frame)
        .expect("build_addba_req");
    assert_eq!(len, ADDBA_REQ_FRAME_LEN);
    assert_eq!(len, 33);

    // 24-byte 802.11 Management Action header
    assert_eq!(u16::from_le_bytes([frame[0], frame[1]]), FC_MGMT_ACTION);
    assert_eq!(u16::from_le_bytes([frame[2], frame[3]]), 0);
    assert_eq!(&frame[4..10], &STA_MAC);
    assert_eq!(&frame[10..16], &AP_BSSID);
    assert_eq!(&frame[16..22], &AP_BSSID);
    assert_eq!(u16::from_le_bytes([frame[22], frame[23]]), 0x0123 << 4);

    // 9-byte ADDBA Request body (IEEE 802.11-2020 §9.6.5.2)
    let body = &frame[MGMT_HDR_LEN..ADDBA_REQ_FRAME_LEN];
    assert_eq!(body[0], CATEGORY_BLOCK_ACK); // Category 3
    assert_eq!(body[1], ACTION_ADDBA_REQ); // Action 0
    assert_eq!(body[2], 0x07); // Dialog Token
                               // BA Parameter Set: (64 << 6) | (5 << 2) | (1 << 1) | 1 = 0x1017
    assert_eq!(
        u16::from_le_bytes([body[3], body[4]]),
        (64 << 6) | (5 << 2) | (1 << 1) | 1
    );
    assert_eq!(u16::from_le_bytes([body[5], body[6]]), 500);
    // Starting Sequence Control: (0x0abc << 4) | frag 0 = 0xabc0
    assert_eq!(u16::from_le_bytes([body[7], body[8]]), 0xabc0);

    assert_eq!(
        classify_block_ack_action_frame(&frame[..len]),
        Some(ACTION_ADDBA_REQ)
    );
    assert_eq!(parse_addba_req(&frame[..len]), Some(params));
    assert_eq!(parse_addba_req_body(body), Some(params));

    // Standard Immediate BA (TID 0, win 64, A-MSDU 0) -> param set 0x1002
    let std_be = AddbaRequestParams::immediate(1, 0, 64, 42);
    assert_eq!(std_be.pack_param_set(), 0x1002);
    assert_eq!(std_be.pack_start_seq_ctrl(), 42 << 4);
}

#[test]
fn addba_response_wire_round_trip_and_htc_header_support() {
    let resp = AddbaResponse {
        dialog_token: 0x19,
        status_code: BA_STATUS_SUCCESS,
        tid: 0,
        buffer_size: 32,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: false,
    };

    let mut frame = [0u8; ADDBA_RESP_FRAME_LEN];
    let len = build_addba_resp(AP_BSSID, STA_MAC, AP_BSSID, 9, &resp, &mut frame)
        .expect("build_addba_resp");
    assert_eq!(len, 33);

    let body = &frame[MGMT_HDR_LEN..];
    assert_eq!(body[0], CATEGORY_BLOCK_ACK);
    assert_eq!(body[1], ACTION_ADDBA_RESP);
    assert_eq!(body[2], 0x19);
    assert_eq!(u16::from_le_bytes([body[3], body[4]]), BA_STATUS_SUCCESS);
    // (32 << 6) | (0 << 2) | (1 << 1) | 0 = 0x0802
    assert_eq!(u16::from_le_bytes([body[5], body[6]]), 0x0802);
    assert_eq!(u16::from_le_bytes([body[7], body[8]]), 0);

    assert_eq!(
        classify_block_ack_action_frame(&frame),
        Some(ACTION_ADDBA_RESP)
    );
    assert_eq!(parse_addba_resp(&frame), Some(resp));
    assert_eq!(parse_addba_resp_body(body), Some(resp));

    // Verify 28-byte +HTC (FC_ORDER bit 15) Action frame parses cleanly.
    let mut htc_frame = [0u8; ADDBA_RESP_FRAME_LEN + 4];
    htc_frame[..MGMT_HDR_LEN].copy_from_slice(&frame[..MGMT_HDR_LEN]);
    let fc_order = FC_MGMT_ACTION | (1 << 15);
    htc_frame[0..2].copy_from_slice(&fc_order.to_le_bytes());
    htc_frame[MGMT_HDR_LEN..MGMT_HDR_LEN + 4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    htc_frame[MGMT_HDR_LEN + 4..].copy_from_slice(body);
    assert_eq!(parse_addba_resp(&htc_frame), Some(resp));

    // Protected (still encrypted) Action frame must be rejected by full-frame parser.
    let mut enc_frame = frame;
    let fc_prot = FC_MGMT_ACTION | (1 << 14);
    enc_frame[0..2].copy_from_slice(&fc_prot.to_le_bytes());
    assert!(action_frame_body(&enc_frame).is_none());
    assert!(parse_addba_resp(&enc_frame).is_none());
}

#[test]
fn delba_matches_ieee_80211_wire_layout_for_originator_and_recipient() {
    let orig = DelbaFrame::from_originator(6, DELBA_REASON_TIMEOUT);
    let mut orig_frame = [0u8; DELBA_FRAME_LEN];
    let len = build_delba(STA_MAC, AP_BSSID, AP_BSSID, 77, &orig, &mut orig_frame)
        .expect("build_delba originator");
    assert_eq!(len, 30);
    // DELBA Parameter Set: (tid=6 << 12) | (initiator=1 << 11) = 0x6800
    assert_eq!(u16::from_le_bytes([orig_frame[26], orig_frame[27]]), 0x6800);
    assert_eq!(
        u16::from_le_bytes([orig_frame[28], orig_frame[29]]),
        DELBA_REASON_TIMEOUT
    );
    assert_eq!(
        classify_block_ack_action_frame(&orig_frame),
        Some(ACTION_DELBA)
    );
    assert_eq!(parse_delba(&orig_frame), Some(orig));

    let recip = DelbaFrame::from_recipient(3, DELBA_REASON_END_BA);
    let mut recip_frame = [0u8; DELBA_FRAME_LEN];
    build_delba(AP_BSSID, STA_MAC, AP_BSSID, 78, &recip, &mut recip_frame)
        .expect("build_delba recipient");
    // DELBA Parameter Set: (tid=3 << 12) | (initiator=0 << 11) = 0x3000
    assert_eq!(
        u16::from_le_bytes([recip_frame[26], recip_frame[27]]),
        0x3000
    );
    assert_eq!(parse_delba(&recip_frame), Some(recip));
    assert_eq!(parse_delba_body(&recip_frame[MGMT_HDR_LEN..]), Some(recip));
}

#[test]
fn malformed_and_out_of_range_ba_frames_are_rejected_cleanly() {
    let valid_req = AddbaRequestParams::immediate(1, 0, 64, 0);
    let mut short = [0u8; ADDBA_REQ_FRAME_LEN - 1];
    assert!(build_addba_req(STA_MAC, AP_BSSID, AP_BSSID, 0, &valid_req, &mut short).is_none());

    let mut buf = [0u8; 64];
    // Invalid TID >= 8, zero dialog token, zero buffer size
    assert!(build_addba_req(
        STA_MAC,
        AP_BSSID,
        AP_BSSID,
        0,
        &AddbaRequestParams {
            tid: 8,
            ..valid_req
        },
        &mut buf
    )
    .is_none());
    assert!(build_addba_req(
        STA_MAC,
        AP_BSSID,
        AP_BSSID,
        0,
        &AddbaRequestParams {
            dialog_token: 0,
            ..valid_req
        },
        &mut buf
    )
    .is_none());
    assert!(build_addba_req(
        STA_MAC,
        AP_BSSID,
        AP_BSSID,
        0,
        &AddbaRequestParams {
            buffer_size: 0,
            ..valid_req
        },
        &mut buf
    )
    .is_none());

    // Wrong frame type (Beacon 0x0080), wrong category (Public Action 4), wrong action (3)
    let mut bad_frame = [0u8; 33];
    bad_frame[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
    bad_frame[24] = CATEGORY_BLOCK_ACK;
    bad_frame[25] = ACTION_ADDBA_RESP;
    assert!(classify_block_ack_action_frame(&bad_frame).is_none());
    assert!(parse_addba_resp(&bad_frame).is_none());

    bad_frame[0..2].copy_from_slice(&FC_MGMT_ACTION.to_le_bytes());
    bad_frame[24] = 4; // Public Action
    assert!(classify_block_ack_action_frame(&bad_frame).is_none());

    bad_frame[24] = CATEGORY_BLOCK_ACK;
    bad_frame[25] = 3; // Unknown BA action
    assert!(classify_block_ack_action_frame(&bad_frame).is_none());

    // Truncated bodies
    assert!(parse_addba_req_body(&[3, 0, 1, 2, 0, 0, 0, 0]).is_none());
    assert!(parse_addba_resp_body(&[3, 1, 1, 0, 0, 2, 0, 0]).is_none());
    assert!(parse_delba_body(&[3, 2, 0, 0, 37]).is_none());

    // Invalid TID=9 inside ADDBA Resp / DELBA wire bodies
    let bad_tid_resp = [3, 1, 1, 0, 0, (9 << 2) | 2, 0x10, 0, 0];
    assert!(parse_addba_resp_body(&bad_tid_resp).is_none());
    let bad_tid_delba = [3, 2, 0, 0x90, 37, 0];
    assert!(parse_delba_body(&bad_tid_delba).is_none());
}

#[test]
fn tx_ba_session_table_full_lifecycle_backoff_delba_and_retire() {
    let mut table = TxBaSessionTable::new();
    // Static Q6 `.bss` footprint stays compact (< 16 KiB).
    assert!(core::mem::size_of::<TxBaSessionTable>() <= 16 * 1024);

    // Invalid peer_id (0 or > BA_MAX_PEERS) and invalid TID (>= 8) are rejected safely.
    assert!(!table.can_initiate(0, 0));
    assert!(!table.can_initiate((BA_MAX_PEERS + 1) as u16, 0));
    assert!(!table.can_initiate(1, 8));
    assert!(table.begin_addba(0, 0, 10, 64, 5).is_none());

    // 1. Idle -> Pending -> Active (window clamped to min(requested, peer_buf_size))
    assert!(table.can_initiate(3, 0));
    let req = table
        .begin_addba(3, 0, 0x0555, 64, 4)
        .expect("begin_addba peer 3 tid 0");
    assert_eq!(req.dialog_token, 1);
    assert_eq!(req.tid, 0);
    assert_eq!(req.buffer_size, 64);
    assert_eq!(req.ssn, 0x0555);
    assert!(req.immediate_ba);
    assert!(!table.can_initiate(3, 0));
    assert_eq!(
        table.state(3, 0),
        TxBaSessionState::Pending {
            dialog_token: 1,
            ssn: 0x0555,
            requested_win_size: 64,
            cooldown: 4,
        }
    );

    // Wrong dialog token is ignored without perturbing Pending state.
    let wrong_tok = AddbaResponse {
        dialog_token: 99,
        status_code: BA_STATUS_SUCCESS,
        tid: 0,
        buffer_size: 32,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: false,
    };
    assert_eq!(
        table.on_addba_resp(3, &wrong_tok, 10),
        BaTransition::Ignored
    );
    assert!(!table.is_active(3, 0));

    // Matching ADDBA Response with peer buffer_size=32 activates with negotiated win_size=32.
    let ok_resp = AddbaResponse {
        dialog_token: req.dialog_token,
        status_code: BA_STATUS_SUCCESS,
        tid: 0,
        buffer_size: 32,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: true,
    };
    assert_eq!(
        table.on_addba_resp(3, &ok_resp, 10),
        BaTransition::Activated {
            tid: 0,
            win_size: 32,
            ssn: 0x0555,
            amsdu_supported: true,
        }
    );
    assert!(table.is_active(3, 0));
    assert_eq!(table.active_win_size(3, 0), Some(32));

    // Window SSN advancement wraps cleanly at 12 bits.
    table.update_active_ssn(3, 0, 0x1005);
    assert_eq!(
        table.state(3, 0),
        TxBaSessionState::Active {
            win_size: 32,
            dialog_token: 1,
            ssn: 0x0005,
            amsdu_supported: true,
        }
    );

    // 2. Originator-flagged DELBA (peer tearing down ITS TX BA) is ignored by our TX BA table.
    let peer_orig_delba = DelbaFrame::from_originator(0, DELBA_REASON_END_BA);
    assert_eq!(
        table.on_delba(3, &peer_orig_delba, 5),
        BaTransition::Ignored
    );
    assert!(table.is_active(3, 0));

    // Recipient-flagged DELBA tears down our Active TX BA -> Idle { cooldown: 5 }.
    let recip_delba = DelbaFrame::from_recipient(0, DELBA_REASON_UNKNOWN_BA);
    assert_eq!(
        table.on_delba(3, &recip_delba, 5),
        BaTransition::TornDown {
            tid: 0,
            reason_code: DELBA_REASON_UNKNOWN_BA,
            cooldown: 5,
        }
    );
    assert!(!table.is_active(3, 0));
    assert_eq!(table.state(3, 0), TxBaSessionState::Idle { cooldown: 5 });

    // Cooldown ticks down cleanly to 0 before re-initiation is allowed.
    for _ in 0..4 {
        assert_eq!(table.tick_peer(3, 5), 0);
        assert!(!table.can_initiate(3, 0));
    }
    assert_eq!(table.tick_peer(3, 5), 0);
    assert!(table.can_initiate(3, 0));

    // 3. Pending timeout + bounded exponential backoff on repeated declines/timeouts.
    let req2 = table.begin_addba(3, 0, 100, 128, 2).expect("req2");
    assert_eq!(req2.buffer_size, BA_MAX_HT_WIN_SIZE); // clamped to 64
    assert_eq!(req2.dialog_token, 2);
    assert_eq!(table.tick_peer(3, 4), 0); // cooldown 2 -> 1
    assert_eq!(table.tick_peer(3, 4), 1); // cooldown 1 -> expires -> Idle { cooldown: 4 }
    assert_eq!(table.state(3, 0), TxBaSessionState::Idle { cooldown: 4 });

    for _ in 0..4 {
        table.tick_peer(3, 4);
    }
    let req3 = table.begin_addba(3, 0, 101, 64, 3).expect("req3");
    let decline = AddbaResponse {
        dialog_token: req3.dialog_token,
        status_code: BA_STATUS_REQUEST_DECLINED,
        tid: 0,
        buffer_size: 0,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: false,
    };
    // 2nd consecutive failure -> 2x backoff (8 ticks).
    assert_eq!(
        table.on_addba_resp(3, &decline, 4),
        BaTransition::Rejected {
            tid: 0,
            status_code: BA_STATUS_REQUEST_DECLINED,
            cooldown: 8,
        }
    );

    // Delayed BA policy even with status=0 must be rejected.
    for _ in 0..8 {
        table.tick_all(4);
    }
    let req4 = table.begin_addba(3, 0, 102, 64, 3).expect("req4");
    let delayed_resp = AddbaResponse {
        dialog_token: req4.dialog_token,
        status_code: BA_STATUS_SUCCESS,
        tid: 0,
        buffer_size: 64,
        timeout_tu: 0,
        immediate_ba: false,
        amsdu_supported: false,
    };
    // 3rd consecutive failure -> 4x backoff (16 ticks).
    assert_eq!(
        table.on_addba_resp(3, &delayed_resp, 4),
        BaTransition::Rejected {
            tid: 0,
            status_code: BA_STATUS_SUCCESS,
            cooldown: 16,
        }
    );

    // 4. Local teardown produces Originator DELBA; retire_peer clears all TIDs + fail streaks.
    let req_tid6 = table.begin_addba(3, 6, 7, 64, 5).expect("req tid 6");
    let delba_out = table
        .teardown_local(3, 6, BA_STATUS_INVALID_PARAMETERS, 3)
        .expect("teardown_local");
    assert_eq!(delba_out.tid, 6);
    assert!(delba_out.initiator);
    assert_eq!(delba_out.reason_code, BA_STATUS_INVALID_PARAMETERS);
    assert_eq!(req_tid6.tid, 6);

    table.retire_peer(3);
    for tid in 0..8 {
        assert_eq!(table.state(3, tid), TxBaSessionState::Idle { cooldown: 0 });
        assert!(table.can_initiate(3, tid));
    }
    // Verify fail streak reset after retire_peer (1st failure backoff = 1x = 4, not 32).
    let req_fresh = table.begin_addba(3, 0, 1, 64, 1).expect("req_fresh");
    assert_eq!(req_fresh.tid, 0);
    assert_eq!(table.tick_peer(3, 4), 1);
    assert_eq!(table.state(3, 0), TxBaSessionState::Idle { cooldown: 4 });
}

#[test]
fn dialog_token_wraps_skipping_zero_and_reset_clears_table() {
    let mut table = TxBaSessionTable::new();
    for i in 1u16..=260 {
        let req = table.begin_addba(1, 0, i, 64, 1).expect("begin_addba");
        assert_ne!(
            req.dialog_token, 0,
            "IEEE 802.11 dialog token must be non-zero"
        );
        if i == 255 {
            assert_eq!(req.dialog_token, 255);
        } else if i == 256 {
            assert_eq!(req.dialog_token, 1);
        }
        table.retire_peer(1);
    }

    let _ = table.begin_addba(2, 4, 10, 64, 5).expect("pending peer 2");
    table.reset();
    assert_eq!(table.state(2, 4), TxBaSessionState::Idle { cooldown: 0 });
    let after_reset = table.begin_addba(2, 4, 10, 64, 5).expect("after reset");
    assert_eq!(after_reset.dialog_token, 1);
}

#[test]
fn compressed_ba_status_decodes_hw_0xe9_words_and_12bit_wraparound() {
    use ath11k_ipq_fw::ba::CompressedBaStatus;

    // Valid Compressed BA (`w1[1:0] == 3`, stock `q6_fw.elf 0x4b242fb4`) with SSN=4094 (0xffe)
    // and 6-MPDU batch [4094, 4095, 0, 1, 2, 3] where bits 0, 1, 3, 5 + bit 63 (seq 61) are ACKed.
    let w1 = (0x0ffe_u32 << 16) | u32::from(CompressedBaStatus::STATUS_BA_VALID);
    let w3 = (1u32 << 0) | (1u32 << 1) | (1u32 << 3) | (1u32 << 5);
    let w4 = 1u32 << 31; // bit 63
    let ba = CompressedBaStatus::from_hw_words(w1, w3, w4);
    assert!(ba.is_valid());
    assert!(!ba.is_basic_ack());
    assert_eq!(ba.ssn, 4094);
    assert!(ba.is_seq_acked(4094));
    assert!(ba.is_seq_acked(4095));
    assert!(!ba.is_seq_acked(0));
    assert!(ba.is_seq_acked(1));
    assert!(!ba.is_seq_acked(2));
    assert!(ba.is_seq_acked(3));
    assert!(ba.is_seq_acked((4094 + 63) & 0x0fff));
    assert!(!ba.is_seq_acked(4093)); // behind SSN -> delta=4095 >= 64
    assert!(!ba.is_seq_acked((4094 + 64) & 0x0fff)); // past 64-bit window
    assert_eq!(ba.count_acked(&[4094, 4095, 0, 1, 2, 3]), 4);

    // Basic ACK (`w1[1:0] == 0`) carries no BA bitmap.
    let basic_ack = CompressedBaStatus::from_hw_words(0x0ffe_u32 << 16, u32::MAX, u32::MAX);
    assert!(basic_ack.is_basic_ack());
    assert!(!basic_ack.is_valid());
    assert!(!basic_ack.is_seq_acked(4094));

    // Other non-3 hardware status values reject all sequence numbers.
    let err_ba = CompressedBaStatus::from_hw_words((0x0ffe_u32 << 16) | 0x02, u32::MAX, u32::MAX);
    assert!(!err_ba.is_valid());
    assert!(!err_ba.is_basic_ack());
    assert!(!err_ba.is_seq_acked(4094));
    assert_eq!(err_ba.count_acked(&[4094, 4095]), 0);
}
