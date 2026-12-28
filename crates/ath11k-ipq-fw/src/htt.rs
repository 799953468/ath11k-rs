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
    ExtStatsCfg = 0x10,
    PpduStatsCfg = 0x11,
}

impl HttH2tMsgType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(HttH2tMsgType::VersionReq),
            0x0B => Some(HttH2tMsgType::SringSetup),
            0x0C => Some(HttH2tMsgType::RxRingSelectionCfg),
            0x10 => Some(HttH2tMsgType::ExtStatsCfg),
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
    ExtStatsConf = 0x1C,
    PpduStatsInd = 0x1D,
    PeerMap = 0x1E,
    PeerUnmap = 0x1F,
}

impl HttT2hMsgType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(HttT2hMsgType::VersionConf),
            0x1C => Some(HttT2hMsgType::ExtStatsConf),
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

// ---------------------------------------------------------------------------
// Linux `ath11k` `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1D)` Zero-Alloc Encoder
// ---------------------------------------------------------------------------

/// Linux `enum htt_ppdu_stats_tag_type` (`drivers/net/wireless/ath/ath11k/dp.h`).
pub const HTT_PPDU_STATS_TAG_COMMON: u16 = 0;
pub const HTT_PPDU_STATS_TAG_USR_RATE: u16 = 2;
pub const HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON: u16 = 6;
pub const HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS: u16 = 9;

/// Non-QoS / management TID sentinel (`HTT_PPDU_STATS_NON_QOS_TID`).
pub const HTT_PPDU_STATS_NON_QOS_TID: u8 = 16;

/// `WMI_RATE_PREAMBLE_*` values carried inside `USR_RATE.rate_flags[23:20]`.
pub const HTT_PPDU_STATS_PREAMBLE_OFDM: u8 = 0;
pub const HTT_PPDU_STATS_PREAMBLE_CCK: u8 = 1;
pub const HTT_PPDU_STATS_PREAMBLE_HT: u8 = 2;
pub const HTT_PPDU_STATS_PREAMBLE_VHT: u8 = 3;
pub const HTT_PPDU_STATS_PREAMBLE_HE: u8 = 4;

/// `enum HTT_PPDU_STATS_BW` values carried inside `USR_RATE.rate_flags[11:8]` and `COMMON.flags[19:16]`.
pub const HTT_PPDU_STATS_BW_20MHZ: u8 = 2;
pub const HTT_PPDU_STATS_BW_40MHZ: u8 = 3;
pub const HTT_PPDU_STATS_BW_80MHZ: u8 = 4;
pub const HTT_PPDU_STATS_BW_160MHZ: u8 = 5;

/// `enum htt_ppdu_stats_usr_compln_status` values.
pub const HTT_PPDU_STATS_USER_STATUS_OK: u8 = 0;
pub const HTT_PPDU_STATS_USER_STATUS_FILTERED: u8 = 1;
pub const HTT_PPDU_STATS_USER_STATUS_RESP_TIMEOUT: u8 = 2;
pub const HTT_PPDU_STATS_USER_STATUS_RESP_MISMATCH: u8 = 3;
pub const HTT_PPDU_STATS_USER_STATUS_ABORT: u8 = 4;

/// Exact byte sizes of the 4 PPDU stats TLVs emitted per TX completion:
/// `COMMON (4+40) + USR_RATE (4+28) + USR_COMPLTN_COMMON (4+16) + USR_COMPLTN_ACK_BA_STATUS (4+20) = 120`.
pub const HTT_PPDU_STATS_IND_PAYLOAD_LEN: usize = (4 + 40) + (4 + 28) + (4 + 16) + (4 + 20);
/// Exact byte size of `struct ath11k_htt_ppdu_stats_msg` (16 B) + 4 TLVs (`120` B) = `136` B.
pub const HTT_PPDU_STATS_IND_TOTAL_LEN: usize = 16 + HTT_PPDU_STATS_IND_PAYLOAD_LEN;

/// Single-user TX completion sample serialized into `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1D)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttPpduStatsSample {
    /// 1-based Linux `pdev_id` (`1` = 5 GHz, `2` = 2.4 GHz).
    pub pdev_id: u8,
    /// 0-based hardware `mac_id` (`0` = 5 GHz, `1` = 2.4 GHz).
    pub mac_id: u8,
    /// Monotonic 32-bit PPDU identifier.
    pub ppdu_id: u32,
    /// Hardware scheduler command ID (`HWSCH` schedule ID).
    pub sched_cmdid: u16,
    /// Hardware scheduler ring ID (`9` for data/mgmt).
    pub ring_id: u8,
    /// Lower 32 bits of hardware TSF (`TSF1_LIVE_LO`).
    pub tsf_l32: u32,
    /// Software peer ID (`1..=MAX_PEERS`).
    pub sw_peer_id: u16,
    /// QoS TID (`0..15`), or `HTT_PPDU_STATS_NON_QOS_TID` (`16`) for non-QoS / mgmt frames.
    pub tid: u8,
    /// `HTT_PPDU_STATS_PREAMBLE_*` (`0=OFDM, 1=CCK, 2=HT, 3=VHT, 4=HE`).
    pub preamble: u8,
    /// Hardware rate code (`0..=7` matching `ATH11K_HW_RATE_*`) for OFDM/CCK, or MCS for HT/VHT/HE.
    pub mcs_or_rate_code: u8,
    /// Number of spatial streams (`1..=4`, encoded as `nss - 1` on wire).
    pub nss: u8,
    /// Channel bandwidth in MHz (`20`, `40`, `80`, `160`).
    pub bw_mhz: u16,
    /// Guard interval (`0` = 0.8 us LGI, `1` = 0.4 us SGI).
    pub gi: u8,
    /// `HTT_PPDU_STATS_USER_STATUS_*`.
    pub status: u8,
    /// ACK RSSI in dB above noise floor.
    pub ack_rssi_db: u32,
    /// Number of MPDUs attempted (`>= 1`).
    pub mpdu_tried: u16,
    /// Number of MPDUs acknowledged (`0` or `1` for SU single MPDU).
    pub mpdu_success: u16,
    /// Long retry count (`0..=15`).
    pub long_retries: u8,
    /// Short retry count (`0..=15`).
    pub short_retries: u8,
    /// Number of MSDUs acknowledged.
    pub msdu_success: u16,
    /// Total acknowledged bytes (`ack_ba.success_bytes`).
    pub success_bytes: u32,
    /// Measured/estimated FES airtime duration in microseconds (`common.fes_duration_us`).
    pub fes_duration_us: u32,
    /// 802.11 sequence number (`0..=4095`).
    pub seq_num: u16,
    /// `true` when transmitted as an A-MPDU.
    pub is_ampdu: bool,
}

impl HttPpduStatsSample {
    /// Zeroed default placeholder for static `#![no_std]` ring buffers.
    pub const fn empty() -> Self {
        Self {
            pdev_id: 1,
            mac_id: 0,
            ppdu_id: 0,
            sched_cmdid: 0,
            ring_id: 0,
            tsf_l32: 0,
            sw_peer_id: 0,
            tid: HTT_PPDU_STATS_NON_QOS_TID,
            preamble: HTT_PPDU_STATS_PREAMBLE_OFDM,
            mcs_or_rate_code: 3, // 6 Mbps OFDM
            nss: 1,
            bw_mhz: 20,
            gi: 0,
            status: HTT_PPDU_STATS_USER_STATUS_OK,
            ack_rssi_db: 0,
            mpdu_tried: 0,
            mpdu_success: 0,
            long_retries: 0,
            short_retries: 0,
            msdu_success: 0,
            success_bytes: 0,
            fes_duration_us: 0,
            seq_num: 0,
            is_ampdu: false,
        }
    }
}

#[inline]
const fn htt_bw_from_mhz(bw_mhz: u16) -> u8 {
    match bw_mhz {
        160 => HTT_PPDU_STATS_BW_160MHZ,
        80 => HTT_PPDU_STATS_BW_80MHZ,
        40 => HTT_PPDU_STATS_BW_40MHZ,
        _ => HTT_PPDU_STATS_BW_20MHZ,
    }
}

#[inline]
const fn htt_phy_mode(preamble: u8, mac_id: u8, bw_mhz: u16) -> u16 {
    match preamble {
        HTT_PPDU_STATS_PREAMBLE_CCK => 2, // MODE_11B
        HTT_PPDU_STATS_PREAMBLE_OFDM => {
            if mac_id == 0 {
                0 // MODE_11A
            } else {
                1 // MODE_11G
            }
        }
        HTT_PPDU_STATS_PREAMBLE_HT => {
            if bw_mhz >= 40 {
                5 // MODE_11NG_HT40 / 11NA_HT40
            } else {
                4 // MODE_11NG_HT20 / 11NA_HT20
            }
        }
        HTT_PPDU_STATS_PREAMBLE_VHT => 7, // MODE_11AC_VHT20
        HTT_PPDU_STATS_PREAMBLE_HE => 13, // MODE_11AX_HE20
        _ => 1,
    }
}

#[inline]
const fn htt_tlv_hdr(tag: u16, len: u16) -> u32 {
    (tag as u32 & 0x0fff) | (((len as u32) & 0x0fff) << 12)
}

#[inline]
fn put_u16_le(out: &mut [u8], off: usize, val: u16) {
    out[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn put_u32_le(out: &mut [u8], off: usize, val: u32) {
    out[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Decoded Linux `struct htt_ppdu_stats_cfg_cmd` (`4` bytes, `drivers/net/wireless/ath/ath11k/dp.h:552`).
///
/// Wire layout of word 0:
/// - `[7:0]`   = `0x11` (`HTT_H2T_MSG_TYPE_PPDU_STATS_CFG`)
/// - `[8]`     = `soc_stats`
/// - `[15:9]`  = `pdev_mask` (`1 << pdev_idx`, e.g. `0x01` = 5 GHz, `0x02` = 2.4 GHz)
/// - `[31:16]` = `tlv_type_bitmask` (e.g. `HTT_PPDU_STATS_TAG_DEFAULT = 0x0e4d`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxHttPpduStatsCfg {
    pub soc_stats: bool,
    pub pdev_mask: u8,
    pub tlv_type_mask: u32,
}

/// Decoded Linux `struct htt_ext_stats_cfg_cmd` (`32` bytes, `drivers/net/wireless/ath/ath11k/dp.h`).
///
/// Wire layout:
/// - `+0..+4`:   `hdr` (`[7:0] = 0x10` `HTT_H2T_MSG_TYPE_EXT_STATS_CFG`, `[15:8] = pdev_mask`,
///   `[23:16] = stats_type`)
/// - `+4..+20`:  `cfg_param0..3`
/// - `+20..+24`: `reserved`
/// - `+24..+28`: `cookie_lsb`
/// - `+28..+32`: `cookie_msb`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxHttExtStatsCfg {
    pub pdev_mask: u8,
    pub stats_type: u8,
    pub cookie_lsb: u32,
    pub cookie_msb: u32,
}

/// `HTT_T2H_EXT_STATS_INFO1_DONE` (`BIT(11)` in Linux `drivers/net/wireless/ath/ath11k/dp.h`).
pub const HTT_T2H_EXT_STATS_INFO1_DONE: u32 = 1 << 11;

/// Zero-allocation parser for Linux `HTT_H2T_MSG_TYPE_EXT_STATS_CFG (0x10)` (32-byte wire format).
pub fn parse_linux_ext_stats_cfg(payload: &[u8]) -> Option<LinuxHttExtStatsCfg> {
    if payload.len() < 32 || payload[0] != HttH2tMsgType::ExtStatsCfg as u8 {
        return None;
    }
    let cookie_lsb = u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]);
    let cookie_msb = u32::from_le_bytes([payload[28], payload[29], payload[30], payload[31]]);
    Some(LinuxHttExtStatsCfg {
        pdev_mask: payload[1],
        stats_type: payload[2],
        cookie_lsb,
        cookie_msb,
    })
}

/// Encode a 16-byte `HTT_T2H_MSG_TYPE_EXT_STATS_CONF (0x1C)` completion header matching Linux
/// `struct ath11k_htt_extd_stats_msg` (`info0 = 0x1c`, `cookie = (cookie_msb<<32)|cookie_lsb`,
/// `info1 = BIT(11) [DONE] | (0 << 16) [LENGTH]`).
pub const fn encode_ext_stats_conf(cookie_lsb: u32, cookie_msb: u32) -> [u8; 16] {
    let b0 = (HttT2hMsgType::ExtStatsConf as u32).to_le_bytes();
    let b1 = cookie_lsb.to_le_bytes();
    let b2 = cookie_msb.to_le_bytes();
    let b3 = HTT_T2H_EXT_STATS_INFO1_DONE.to_le_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3],
    ]
}

/// Zero-allocation parser for Linux `HTT_H2T_MSG_TYPE_PPDU_STATS_CFG (0x11)` (4-byte wire format,
/// with backward-compatible fallback for 8-byte synthetic test frames).
pub fn parse_linux_ppdu_stats_cfg(payload: &[u8]) -> Option<LinuxHttPpduStatsCfg> {
    if payload.len() < 4 || payload[0] != HttH2tMsgType::PpduStatsCfg as u8 {
        return None;
    }
    let d0 = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let soc_stats = (d0 & (1 << 8)) != 0;
    let pdev_mask = ((d0 >> 9) & 0x7f) as u8;
    let mut tlv_type_mask = (d0 >> 16) & 0xffff;
    if tlv_type_mask == 0 && payload.len() >= 8 {
        // Fallback for 8-byte synthetic codec frames (`pdev_mask` in byte 1, `mask` in word 1).
        let d1 = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
        return Some(LinuxHttPpduStatsCfg {
            soc_stats: false,
            pdev_mask: ((d0 >> 8) & 0xff) as u8,
            tlv_type_mask: d1,
        });
    }
    if tlv_type_mask == 0 && soc_stats {
        tlv_type_mask = 0;
    }
    Some(LinuxHttPpduStatsCfg {
        soc_stats,
        pdev_mask,
        tlv_type_mask,
    })
}

/// Encode an empty-payload 16-byte `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1D)` heartbeat matching
/// Linux `struct ath11k_htt_ppdu_stats_msg` (`pdev_id` in `info[11:10]`, `payload_size = 0`).
pub const fn encode_ppdu_stats_heartbeat(
    pdev_id: u8,
    mac_id: u8,
    ppdu_id: u32,
    tsf_l32: u32,
) -> [u8; 16] {
    let info = (HttT2hMsgType::PpduStatsInd as u32)
        | (((mac_id & 0x03) as u32) << 8)
        | (((pdev_id & 0x03) as u32) << 10);
    let b0 = info.to_le_bytes();
    let b1 = ppdu_id.to_le_bytes();
    let b2 = tsf_l32.to_le_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], 0, 0,
        0, 0,
    ]
}

/// Zero-allocation encoder for a full 4-TLV `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1D)` frame
/// (`136` bytes) parsed verbatim by Linux `ath11k_htt_pull_ppdu_stats` (`dp_rx.c`).
pub fn encode_ppdu_stats_ind(sample: &HttPpduStatsSample, out: &mut [u8]) -> Option<usize> {
    if out.len() < HTT_PPDU_STATS_IND_TOTAL_LEN {
        return None;
    }
    out[..HTT_PPDU_STATS_IND_TOTAL_LEN].fill(0);

    let htt_bw = htt_bw_from_mhz(sample.bw_mhz);
    let nss_m1 = sample.nss.saturating_sub(1).min(3);
    let pdev_id = sample.pdev_id.clamp(1, 3);
    let mac_id = sample.mac_id & 0x03;

    // 1. `struct ath11k_htt_ppdu_stats_msg` (16 bytes at +0..+16)
    let info = u32::from(HttT2hMsgType::PpduStatsInd as u8)
        | (u32::from(mac_id) << 8)
        | (u32::from(pdev_id) << 10)
        | ((HTT_PPDU_STATS_IND_PAYLOAD_LEN as u32) << 16);
    put_u32_le(out, 0, info);
    put_u32_le(out, 4, sample.ppdu_id);
    put_u32_le(out, 8, sample.tsf_l32);
    put_u32_le(out, 12, 0);

    // 2. TLV 1: `HTT_PPDU_STATS_TAG_COMMON (0)`, len = 40 (at +16..+60)
    let mut off = 16usize;
    put_u32_le(out, off, htt_tlv_hdr(HTT_PPDU_STATS_TAG_COMMON, 40));
    off += 4;
    put_u32_le(out, off, sample.ppdu_id);
    put_u16_le(out, off + 4, sample.sched_cmdid);
    out[off + 6] = sample.ring_id;
    out[off + 7] = 1; // num_users = 1
    let cmn_flags = u32::from(htt_bw) << 16;
    put_u32_le(out, off + 8, cmn_flags);
    put_u32_le(out, off + 12, 1); // chain_mask = 1 (single chain)
    put_u32_le(out, off + 16, sample.fes_duration_us);
    let start_tsf = sample.tsf_l32.wrapping_sub(sample.fes_duration_us);
    put_u32_le(out, off + 20, start_tsf); // ppdu_sch_eval_start_tstmp_us
    put_u32_le(out, off + 24, sample.tsf_l32); // ppdu_sch_end_tstmp_us
    put_u32_le(out, off + 28, start_tsf); // ppdu_start_tstmp_us
    put_u16_le(
        out,
        off + 32,
        htt_phy_mode(sample.preamble, mac_id, sample.bw_mhz),
    );
    put_u16_le(out, off + 34, sample.bw_mhz);
    // +36..+40: reserved/padding (zeroed)
    off += 40;

    // 3. TLV 2: `HTT_PPDU_STATS_TAG_USR_RATE (2)`, len = 28 (at +60..+92)
    put_u32_le(out, off, htt_tlv_hdr(HTT_PPDU_STATS_TAG_USR_RATE, 28));
    off += 4;
    out[off] = sample.tid;
    out[off + 1] = 0;
    put_u16_le(out, off + 2, sample.sw_peer_id);
    // info0 (+4), ru_end (+8), ru_start (+10), resp_ru_end (+12), resp_ru_start (+14), info1 (+16) = 0
    let rate_flags = (u32::from(htt_bw) << 8)
        | (u32::from(nss_m1) << 12)
        | (u32::from(sample.mcs_or_rate_code & 0x0f) << 16)
        | (u32::from(sample.preamble & 0x0f) << 20)
        | (u32::from(sample.gi & 0x0f) << 24);
    put_u32_le(out, off + 20, rate_flags);
    put_u32_le(out, off + 24, 0); // resp_rate_flags
    off += 28;

    // 4. TLV 3: `HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON (6)`, len = 16 (at +92..+112)
    put_u32_le(
        out,
        off,
        htt_tlv_hdr(HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON, 16),
    );
    off += 4;
    out[off] = sample.status;
    out[off + 1] = sample.tid;
    put_u16_le(out, off + 2, sample.sw_peer_id);
    put_u32_le(out, off + 4, sample.ack_rssi_db);
    put_u16_le(out, off + 8, sample.mpdu_tried);
    put_u16_le(out, off + 10, sample.mpdu_success);
    let cmpltn_flags = u32::from(sample.long_retries & 0x0f)
        | (u32::from(sample.short_retries & 0x0f) << 4)
        | (u32::from(sample.is_ampdu) << 8);
    put_u32_le(out, off + 12, cmpltn_flags);
    off += 16;

    // 5. TLV 4: `HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS (9)`, len = 20 (at +112..+136)
    put_u32_le(
        out,
        off,
        htt_tlv_hdr(HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS, 20),
    );
    off += 4;
    put_u32_le(out, off, sample.ppdu_id);
    put_u16_le(out, off + 4, sample.sw_peer_id);
    put_u16_le(out, off + 6, 0);
    let ack_ba_info = u32::from(sample.mpdu_success & 0x01ff)
        | (u32::from(sample.msdu_success) << 9)
        | (u32::from(sample.tid & 0x7f) << 25);
    put_u32_le(out, off + 8, ack_ba_info);
    put_u16_le(out, off + 12, sample.seq_num & 0x0fff);
    put_u16_le(out, off + 14, sample.seq_num & 0x0fff);
    put_u32_le(out, off + 16, sample.success_bytes);

    Some(HTT_PPDU_STATS_IND_TOTAL_LEN)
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
    ExtStatsCfg(LinuxHttExtStatsCfg),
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
            HttH2tMessage::ExtStatsCfg(cfg) => {
                let word0: u32 = u32::from(HttH2tMsgType::ExtStatsCfg as u8)
                    | (u32::from(cfg.pdev_mask) << 8)
                    | (u32::from(cfg.stats_type) << 16);
                out.extend_from_slice(&word0.to_le_bytes());
                out.extend_from_slice(&[0u8; 20]); // cfg_param0..3 + reserved
                out.extend_from_slice(&cfg.cookie_lsb.to_le_bytes());
                out.extend_from_slice(&cfg.cookie_msb.to_le_bytes());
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
            HttH2tMsgType::ExtStatsCfg => {
                let cfg = parse_linux_ext_stats_cfg(bytes).ok_or(FwError::BufferTooShort {
                    expected: 32,
                    actual: bytes.len(),
                })?;
                Ok(HttH2tMessage::ExtStatsCfg(cfg))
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
            HttH2tMessage::ExtStatsCfg(cfg) => Ok(Some(
                encode_ext_stats_conf(cfg.cookie_lsb, cfg.cookie_msb).to_vec(),
            )),
            HttH2tMessage::PpduStatsCfg(cfg) => {
                self.ppdu_stats_mask
                    .insert(cfg.pdev_mask, cfg.stats_type_mask);
                Ok(None)
            }
        }
    }
}
