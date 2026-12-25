//! Live QMI WLANFW v01 wire codec and state machine for Linux `ath11k_ahb`.
//!
//! Matches Linux `drivers/soc/qcom/qmi_encdec.c` and `drivers/net/wireless/ath/ath11k/qmi.{c,h}`
//! verbatim for IPQ8074 hw2.0 (QNAP 301w) and IPQ6018 hw1.0:
//! - 7-byte packed LE QMI header: `type: u8, txn_id: u16, msg_id: u16, msg_len: u16`
//! - TLV header: `type: u8, len: u16 LE, value[len]`
//! - Strict `qmi_encdec.c` string rules:
//!   - Top-level `QMI_STRING` (TLV `0x14` `fw_build_id`): raw ASCII, NO length prefix, NO NUL.
//!   - Nested `QMI_STRING` inside `QMI_STRUCT` (TLV `0x13` `fw_build_timestamp`): `u8` length
//!     prefix + raw ASCII, NO NUL.
//! - `REQUEST_MEM_IND (0x0035)` requests ONLY 2 segments (`type=2 BDF 0x40000`,
//!   `type=4 CALDB 0x480000`) — NEVER `type=1 HOST_DDR`.
//! - Supports both Boot 1 (Cold Boot Cal: `WLAN_MODE(7)` -> `COLD_BOOT_CAL_DONE_IND (0x003E)`)
//!   and Boot 2 (Mission Mode: `WLAN_CFG (0x0023)` -> `WLAN_MODE(0)`).

use crate::ce_dma::CeDmaEngine;
use crate::mailbox;
use crate::radio_hw;
use crate::wcss_pwr;

/// QMI packet header size (7 bytes, packed LE).
const QMI_HDR_SIZE: usize = 7;

/// QMI control flags (`type` byte at offset 0).
const QMI_TYPE_REQ: u8 = 0x00;
const QMI_TYPE_RESP: u8 = 0x02;
const QMI_TYPE_IND: u8 = 0x04;

/// QMI WLANFW v01 message IDs.
const QMI_WLANFW_IND_REGISTER: u16 = 0x0020;
const QMI_WLANFW_WLAN_MODE: u16 = 0x0022;
const QMI_WLANFW_WLAN_CFG: u16 = 0x0023;
const QMI_WLANFW_CAP: u16 = 0x0024;
const QMI_WLANFW_BDF_DOWNLOAD: u16 = 0x0025;
const QMI_WLANFW_WLAN_INI: u16 = 0x002F;
const QMI_WLANFW_HOST_CAP: u16 = 0x0034;
const QMI_WLANFW_REQUEST_MEM_IND: u16 = 0x0035;
const QMI_WLANFW_RESPOND_MEM: u16 = 0x0036;
const QMI_WLANFW_FW_MEM_READY_IND: u16 = 0x0037;
const QMI_WLANFW_FW_INIT_DONE_IND: u16 = 0x0038;
const QMI_WLANFW_M3_INFO: u16 = 0x003C;
const QMI_WLANFW_COLD_BOOT_CAL_DONE_IND: u16 = 0x003E;

/// `ATH11K_FIRMWARE_MODE_*` constants carried in `WLAN_MODE_REQ` TLV `0x01`.
const WLAN_MODE_NORMAL: u32 = 0;
const WLAN_MODE_FTM: u32 = 1;
const WLAN_MODE_OFF: u32 = 4;
const WLAN_MODE_COLD_BOOT: u32 = 7;

/// QMI memory region types (`qmi_wlanfw_mem_type_enum_v01`).
const MEM_TYPE_BDF: i32 = 2;
const MEM_TYPE_CALDB: i32 = 4;

/// Requested memory sizes matching QNAP 301w IPQ8074 hw2.0 DT/driver limits.
const BDF_MEM_SIZE: u32 = 0x0004_0000;
const CALDB_MEM_SIZE: u32 = 0x0048_0000;

/// Target capability values matching IPQ8074 hw2.0 (QNAP 301w) and IPQ6018 hw1.0 `board-2.bin`.
const TARGET_CHIP_ID: u32 = 0x0000_0000;
const TARGET_CHIP_FAMILY: u32 = 0x0000_0000;
#[cfg(feature = "ipq8074")]
const TARGET_BOARD_ID: u32 = 0x0000_00ff;
#[cfg(feature = "ipq6018")]
const TARGET_BOARD_ID: u32 = 0x0000_0020;
const TARGET_SOC_ID: u32 = 0xffff_ffff;
const TARGET_FW_VERSION: u32 = 0x290b_84a5;
const TARGET_FW_TIMESTAMP: &[u8] = b"2026-12-24 12:00";
const TARGET_NUM_MACS: u8 = 2;

/// Standard 7-byte QMI `SUCCESS` TLV `0x02` (`qmi_response_type_v01`: result=0, error=0).
const QMI_TLV_SUCCESS: [u8; 7] = [0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Maximum size of one outgoing QMI message (header + TLVs).
pub const QMI_MAX_REPLY_LEN: usize = 256;

/// Maximum outgoing QMI messages produced per incoming QMI request (e.g. RESP + IND).
pub const QMI_MAX_REPLY_BATCH: usize = 2;

/// Diagnostic bitflags for live QMI progress in `Q6ShmControl`.
pub const QMI_DIAG_IND_REG: u32 = 1 << 0;
pub const QMI_DIAG_HOST_CAP: u32 = 1 << 1;
pub const QMI_DIAG_MEM_READY: u32 = 1 << 2;
pub const QMI_DIAG_TARGET_CAP: u32 = 1 << 3;
pub const QMI_DIAG_BDF_DL: u32 = 1 << 4;
pub const QMI_DIAG_INIT_DONE: u32 = 1 << 5;
pub const QMI_DIAG_COLD_BOOT_DONE: u32 = 1 << 6;
pub const QMI_DIAG_WLAN_CFG: u32 = 1 << 7;
pub const QMI_DIAG_MISSION_MODE: u32 = 1 << 8;

/// Copy Engine target pipe configuration captured from `WLAN_CFG_REQ (0x0023)` TLV `0x11`.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct HostCePipeCfg {
    pub pipe_num: u32,
    pub pipe_dir: u32,
    pub nentries: u32,
    pub nbytes_max: u32,
    pub flags: u32,
}

impl HostCePipeCfg {
    const fn zeroed() -> Self {
        Self {
            pipe_num: 0,
            pipe_dir: 0,
            nentries: 0,
            nbytes_max: 0,
            flags: 0,
        }
    }
}

/// Fixed-capacity batch of outgoing QMI messages returned by `QmiLiveService::handle_packet`.
pub struct QmiReplyBatch {
    pub count: usize,
    pub lens: [usize; QMI_MAX_REPLY_BATCH],
    pub msgs: [[u8; QMI_MAX_REPLY_LEN]; QMI_MAX_REPLY_BATCH],
}

impl QmiReplyBatch {
    const fn empty() -> Self {
        Self {
            count: 0,
            lens: [0; QMI_MAX_REPLY_BATCH],
            msgs: [[0u8; QMI_MAX_REPLY_LEN]; QMI_MAX_REPLY_BATCH],
        }
    }

    fn push_msg(&mut self, msg_type: u8, txn_id: u16, msg_id: u16, tlv_payload: &[u8]) {
        if self.count >= QMI_MAX_REPLY_BATCH {
            return;
        }
        let total = QMI_HDR_SIZE.saturating_add(tlv_payload.len());
        if total > QMI_MAX_REPLY_LEN {
            return;
        }
        let dst = &mut self.msgs[self.count];
        dst[0] = msg_type;
        let txn_b = txn_id.to_le_bytes();
        dst[1] = txn_b[0];
        dst[2] = txn_b[1];
        let id_b = msg_id.to_le_bytes();
        dst[3] = id_b[0];
        dst[4] = id_b[1];
        let len_b = (tlv_payload.len() as u16).to_le_bytes();
        dst[5] = len_b[0];
        dst[6] = len_b[1];
        if !tlv_payload.is_empty() {
            dst[QMI_HDR_SIZE..total].copy_from_slice(tlv_payload);
        }
        self.lens[self.count] = total;
        self.count += 1;
    }

    fn push_success_resp(&mut self, txn_id: u16, msg_id: u16) {
        self.push_msg(QMI_TYPE_RESP, txn_id, msg_id, &QMI_TLV_SUCCESS);
    }
}

/// Helper for sequentially encoding QMI TLVs into a fixed buffer.
struct TlvWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> TlvWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn push_tlv(&mut self, tlv_type: u8, val: &[u8]) -> bool {
        let needed = 3usize.saturating_add(val.len());
        if self.pos.saturating_add(needed) > self.buf.len() {
            return false;
        }
        self.buf[self.pos] = tlv_type;
        let len_b = (val.len() as u16).to_le_bytes();
        self.buf[self.pos + 1] = len_b[0];
        self.buf[self.pos + 2] = len_b[1];
        let start = self.pos + 3;
        let end = start + val.len();
        self.buf[start..end].copy_from_slice(val);
        self.pos = end;
        true
    }

    fn push_raw(&mut self, raw: &[u8]) -> bool {
        if self.pos.saturating_add(raw.len()) > self.buf.len() {
            return false;
        }
        let start = self.pos;
        let end = start + raw.len();
        self.buf[start..end].copy_from_slice(raw);
        self.pos = end;
        true
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

/// Iterator over QMI TLVs in an incoming request payload.
struct TlvIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TlvIter<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn next_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        if self.pos.saturating_add(3) > self.buf.len() {
            return None;
        }
        let tlv_type = self.buf[self.pos];
        let tlv_len = u16::from_le_bytes([self.buf[self.pos + 1], self.buf[self.pos + 2]]) as usize;
        let val_start = self.pos + 3;
        let val_end = val_start.checked_add(tlv_len)?;
        if val_end > self.buf.len() {
            return None;
        }
        self.pos = val_end;
        Some((tlv_type, &self.buf[val_start..val_end]))
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Live QMI WLANFW v01 server state maintained over QRTR.
pub struct QmiLiveService {
    client_node: u32,
    client_port: u32,
    next_ind_txn_id: u16,

    cal_done: u8,
    mem_cfg_mode: u32,

    bdf_addr: u64,
    bdf_size: u32,
    caldb_addr: u64,
    caldb_size: u32,
    m3_addr: u32,
    m3_size: u32,

    bdf_download_count: u32,
    ce_cfg_count: usize,
    ce_cfgs: [HostCePipeCfg; 16],
    svc_cfg_count: usize,

    mission_mode_active: bool,
    stopped: bool,
    diag_flags: u32,
}

impl QmiLiveService {
    pub const fn new() -> Self {
        Self {
            client_node: 0,
            client_port: 0,
            next_ind_txn_id: 1,
            cal_done: 0,
            mem_cfg_mode: 0,
            bdf_addr: 0,
            bdf_size: 0,
            caldb_addr: 0,
            caldb_size: 0,
            m3_addr: 0,
            m3_size: 0,
            bdf_download_count: 0,
            ce_cfg_count: 0,
            ce_cfgs: [HostCePipeCfg::zeroed(); 16],
            svc_cfg_count: 0,
            mission_mode_active: false,
            stopped: false,
            diag_flags: 0,
        }
    }

    pub fn diag_flags(&self) -> u32 {
        self.diag_flags
    }

    pub fn is_mission_mode(&self) -> bool {
        self.mission_mode_active
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    pub fn ce_cfg_count(&self) -> usize {
        self.ce_cfg_count
    }

    fn alloc_ind_txn_id(&mut self) -> u16 {
        let id = self.next_ind_txn_id;
        let next = id.wrapping_add(1);
        self.next_ind_txn_id = if next == 0 { 1 } else { next };
        id
    }

    /// Parse `HOST_CAP_REQ (0x0034)` optional TLVs (`0x1A` `cal_done`, `0x1C` `mem_cfg_mode`).
    fn parse_host_cap(&mut self, tlvs: &[u8]) {
        let mut iter = TlvIter::new(tlvs);
        while let Some((t, v)) = iter.next_tlv() {
            if t == 0x1a && !v.is_empty() {
                self.cal_done = v[0];
            } else if t == 0x1c && v.len() >= 4 {
                self.mem_cfg_mode = read_u32_le(v, 0);
            }
        }
    }

    /// Encode `REQUEST_MEM_IND (0x0035)` requesting ONLY segments 2 (BDF) and 4 (CALDB).
    fn build_request_mem_ind(&mut self, out: &mut QmiReplyBatch) {
        // TLV 0x01: mem_seg_len (1B = 2) + 2 * 9B structs = 19B value, 22B total TLV.
        let mut seg_val = [0u8; 19];
        seg_val[0] = 2;

        // Seg 0: BDF_MEM_REGION_TYPE (2), size = 0x0004_0000, mem_cfg_len = 0
        seg_val[1..5].copy_from_slice(&BDF_MEM_SIZE.to_le_bytes());
        seg_val[5..9].copy_from_slice(&MEM_TYPE_BDF.to_le_bytes());
        seg_val[9] = 0;

        // Seg 1: CALDB_MEM_REGION_TYPE (4), size = 0x0048_0000, mem_cfg_len = 0
        seg_val[10..14].copy_from_slice(&CALDB_MEM_SIZE.to_le_bytes());
        seg_val[14..18].copy_from_slice(&MEM_TYPE_CALDB.to_le_bytes());
        seg_val[18] = 0;

        let mut payload = [0u8; 24];
        let mut w = TlvWriter::new(&mut payload);
        let _ = w.push_tlv(0x01, &seg_val);

        let ind_txn = self.alloc_ind_txn_id();
        out.push_msg(
            QMI_TYPE_IND,
            ind_txn,
            QMI_WLANFW_REQUEST_MEM_IND,
            w.as_slice(),
        );
    }

    /// Parse `RESPOND_MEM_REQ (0x0036)` TLV `0x01` and record assigned BDF/CALDB addresses.
    fn parse_respond_mem(&mut self, tlvs: &[u8]) {
        let mut iter = TlvIter::new(tlvs);
        while let Some((t, v)) = iter.next_tlv() {
            if t == 0x01 && !v.is_empty() {
                let count = v[0] as usize;
                let mut idx = 0usize;
                let mut off = 1usize;
                while idx < count && off.saturating_add(17) <= v.len() {
                    let addr = read_u64_le(v, off);
                    let size = read_u32_le(v, off + 8);
                    let mem_type = read_i32_le(v, off + 12);
                    if mem_type == MEM_TYPE_BDF {
                        self.bdf_addr = addr;
                        self.bdf_size = size;
                    } else if mem_type == MEM_TYPE_CALDB {
                        self.caldb_addr = addr;
                        self.caldb_size = size;
                    }
                    off += 17;
                    idx += 1;
                }
            }
        }
    }

    /// Parse `M3_INFO_REQ (0x003C)` TLVs (`0x01` addr: u64, `0x02` size: u32).
    fn parse_m3_info(&mut self, tlvs: &[u8]) {
        let mut iter = TlvIter::new(tlvs);
        while let Some((t, v)) = iter.next_tlv() {
            if t == 0x01 && v.len() >= 8 {
                let addr64 = read_u64_le(v, 0);
                if addr64 <= u64::from(u32::MAX) {
                    self.m3_addr = addr64 as u32;
                }
            } else if t == 0x02 && v.len() >= 4 {
                self.m3_size = read_u32_le(v, 0);
            }
        }
    }

    /// Encode `TARGET_CAP_RESP (0x0024)` matching `qmi_encdec.c` string rules verbatim.
    fn build_target_cap_resp(&self, txn_id: u16, build_id: &[u8], out: &mut QmiReplyBatch) {
        let mut payload = [0u8; QMI_MAX_REPLY_LEN - QMI_HDR_SIZE];
        let mut w = TlvWriter::new(&mut payload);

        // TLV 0x02: SUCCESS
        let _ = w.push_raw(&QMI_TLV_SUCCESS);

        // TLV 0x10: chip_info { chip_id: u32, chip_family: u32 }
        let mut chip_info = [0u8; 8];
        chip_info[0..4].copy_from_slice(&TARGET_CHIP_ID.to_le_bytes());
        chip_info[4..8].copy_from_slice(&TARGET_CHIP_FAMILY.to_le_bytes());
        let _ = w.push_tlv(0x10, &chip_info);

        // TLV 0x11: board_info { board_id: u32 = 0xff }
        let _ = w.push_tlv(0x11, &TARGET_BOARD_ID.to_le_bytes());

        // TLV 0x12: soc_info { soc_id: u32 = 0xffff_ffff }
        let _ = w.push_tlv(0x12, &TARGET_SOC_ID.to_le_bytes());

        // TLV 0x13: fw_version_info { fw_version: u32, ts_len: u8, ts_ascii[ts_len] }
        // Nested QMI_STRING inside QMI_STRUCT has a u8 length prefix and NO NUL terminator.
        let mut fw_ver_buf = [0u8; 40];
        fw_ver_buf[0..4].copy_from_slice(&TARGET_FW_VERSION.to_le_bytes());
        let ts_len = TARGET_FW_TIMESTAMP.len().min(32);
        fw_ver_buf[4] = ts_len as u8;
        fw_ver_buf[5..5 + ts_len].copy_from_slice(&TARGET_FW_TIMESTAMP[..ts_len]);
        let _ = w.push_tlv(0x13, &fw_ver_buf[..5 + ts_len]);

        // TLV 0x14: fw_build_id (top-level QMI_STRING: raw ASCII, NO len prefix, NO NUL)
        let build_id_len = build_id.len().min(120);
        let _ = w.push_tlv(0x14, &build_id[..build_id_len]);

        // TLV 0x15: num_macs: u8 = 2
        let _ = w.push_tlv(0x15, &[TARGET_NUM_MACS]);

        out.push_msg(QMI_TYPE_RESP, txn_id, QMI_WLANFW_CAP, w.as_slice());
    }

    /// Parse `WLAN_CFG_REQ (0x0023)` TLVs (`0x11` target CE configs, `0x12` svc-to-CE map).
    fn parse_wlan_cfg(&mut self, tlvs: &[u8]) {
        let mut iter = TlvIter::new(tlvs);
        while let Some((t, v)) = iter.next_tlv() {
            if t == 0x11 && !v.is_empty() {
                let count = (v[0] as usize).min(self.ce_cfgs.len());
                let mut idx = 0usize;
                let mut off = 1usize;
                let mut parsed = 0usize;
                while idx < count && off.saturating_add(20) <= v.len() {
                    self.ce_cfgs[idx] = HostCePipeCfg {
                        pipe_num: read_u32_le(v, off),
                        pipe_dir: read_u32_le(v, off + 4),
                        nentries: read_u32_le(v, off + 8),
                        nbytes_max: read_u32_le(v, off + 12),
                        flags: read_u32_le(v, off + 16),
                    };
                    off += 20;
                    idx += 1;
                    parsed += 1;
                }
                self.ce_cfg_count = parsed;
            } else if t == 0x12 && !v.is_empty() {
                self.svc_cfg_count = v[0] as usize;
            }
        }
    }

    /// Parse `WLAN_MODE_REQ (0x0022)` TLV `0x01` (`mode: u32 LE`).
    fn parse_wlan_mode(tlvs: &[u8]) -> Option<u32> {
        let mut iter = TlvIter::new(tlvs);
        while let Some((t, v)) = iter.next_tlv() {
            if t == 0x01 && v.len() >= 4 {
                return Some(read_u32_le(v, 0));
            }
        }
        None
    }

    /// Handle one incoming QMI WLANFW v01 frame over QRTR and return 0..=2 outgoing QMI frames.
    pub fn handle_packet(
        &mut self,
        src_node: u32,
        src_port: u32,
        pkt: &[u8],
        ce_dma: &mut CeDmaEngine,
    ) -> QmiReplyBatch {
        let mut out = QmiReplyBatch::empty();
        if pkt.len() < QMI_HDR_SIZE {
            return out;
        }

        let msg_type = pkt[0];
        let txn_id = read_u16_le(pkt, 1);
        let msg_id = read_u16_le(pkt, 3);
        let msg_len = read_u16_le(pkt, 5) as usize;

        if msg_type != QMI_TYPE_REQ {
            return out;
        }
        let body_end = match QMI_HDR_SIZE.checked_add(msg_len) {
            Some(end) => end,
            None => {
                return out;
            }
        };
        if body_end > pkt.len() {
            return out;
        }

        let tlvs = &pkt[QMI_HDR_SIZE..body_end];
        self.client_node = src_node;
        self.client_port = src_port;
        mailbox::inc_qmi_counters(1, 0, 0);

        match msg_id {
            QMI_WLANFW_IND_REGISTER => {
                self.diag_flags |= QMI_DIAG_IND_REG;
                out.push_success_resp(txn_id, msg_id);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
            QMI_WLANFW_HOST_CAP => {
                self.parse_host_cap(tlvs);
                self.diag_flags |= QMI_DIAG_HOST_CAP;
                out.push_success_resp(txn_id, msg_id);
                self.build_request_mem_ind(&mut out);
                mailbox::inc_qmi_counters(0, 1, 1);
            }
            QMI_WLANFW_RESPOND_MEM => {
                self.parse_respond_mem(tlvs);
                self.diag_flags |= QMI_DIAG_MEM_READY;
                out.push_success_resp(txn_id, msg_id);
                let ind_txn = self.alloc_ind_txn_id();
                out.push_msg(QMI_TYPE_IND, ind_txn, QMI_WLANFW_FW_MEM_READY_IND, &[]);
                mailbox::inc_qmi_counters(0, 1, 1);
            }
            QMI_WLANFW_CAP => {
                self.diag_flags |= QMI_DIAG_TARGET_CAP;
                let build_id = if self.cal_done != 0 {
                    // Boot 2 (Mission Mode): idempotent WCSS power/clock bring-up + early M3/RF/PLL probe
                    // so live hardware readouts appear verbatim in `dmesg` `fw_build_id`.
                    let _pwr_diag = wcss_pwr::bring_up_umac_and_ce();
                    radio_hw::early_hardware_probe(self.m3_addr, self.m3_size)
                } else {
                    radio_hw::default_build_id()
                };
                self.build_target_cap_resp(txn_id, build_id, &mut out);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
            QMI_WLANFW_BDF_DOWNLOAD => {
                self.bdf_download_count = self.bdf_download_count.wrapping_add(1);
                self.diag_flags |= QMI_DIAG_BDF_DL;
                out.push_success_resp(txn_id, msg_id);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
            QMI_WLANFW_M3_INFO => {
                self.parse_m3_info(tlvs);
                self.diag_flags |= QMI_DIAG_INIT_DONE;
                out.push_success_resp(txn_id, msg_id);
                let ind_txn = self.alloc_ind_txn_id();
                out.push_msg(QMI_TYPE_IND, ind_txn, QMI_WLANFW_FW_INIT_DONE_IND, &[]);
                mailbox::inc_qmi_counters(0, 1, 1);
            }
            QMI_WLANFW_WLAN_CFG => {
                self.parse_wlan_cfg(tlvs);
                self.diag_flags |= QMI_DIAG_WLAN_CFG;
                out.push_success_resp(txn_id, msg_id);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
            QMI_WLANFW_WLAN_MODE => {
                let parsed_mode = Self::parse_wlan_mode(tlvs);

                // For Mission Mode (NORMAL) or FTM, bring up WCSS UMAC/CE power, clocks,
                // resets, and ACMT AND arm Q6's hardware Copy Engine rings BEFORE sending
                // `WLAN_MODE_RESP(SUCCESS)` so APPS `ath11k_ce_init_pipes()` never hits an
                // AXI SError on `0x0ca0_0034`!
                if parsed_mode == Some(WLAN_MODE_NORMAL) || parsed_mode == Some(WLAN_MODE_FTM) {
                    let _pwr_diag = wcss_pwr::bring_up_umac_and_ce();
                    ce_dma.arm_all();
                    if parsed_mode == Some(WLAN_MODE_NORMAL) {
                        radio_hw::init_mission_mode(
                            self.bdf_addr,
                            self.bdf_size,
                            self.m3_addr,
                            self.m3_size,
                        );
                    }
                }

                // Reply RESP(SUCCESS) before any follow-up indication.
                out.push_success_resp(txn_id, msg_id);
                match parsed_mode {
                    Some(WLAN_MODE_COLD_BOOT) => {
                        let ind_txn = self.alloc_ind_txn_id();
                        out.push_msg(
                            QMI_TYPE_IND,
                            ind_txn,
                            QMI_WLANFW_COLD_BOOT_CAL_DONE_IND,
                            &[],
                        );
                        self.diag_flags |= QMI_DIAG_COLD_BOOT_DONE;
                        mailbox::inc_qmi_counters(0, 1, 1);
                    }
                    Some(WLAN_MODE_NORMAL) => {
                        self.mission_mode_active = true;
                        self.stopped = false;
                        self.diag_flags |= QMI_DIAG_MISSION_MODE;
                        mailbox::set_boot_phase(mailbox::BOOT_PHASE_MISSION_MODE);
                        mailbox::inc_qmi_counters(0, 1, 0);
                    }
                    Some(WLAN_MODE_FTM) => {
                        self.mission_mode_active = false;
                        self.stopped = false;
                        mailbox::set_boot_phase(mailbox::BOOT_PHASE_FTM_MODE);
                        mailbox::inc_qmi_counters(0, 1, 0);
                    }
                    Some(WLAN_MODE_OFF) => {
                        self.mission_mode_active = false;
                        self.stopped = true;
                        #[cfg(any(
                            feature = "hk09_5g_phya1",
                            feature = "experimental_ota_tx_1chain"
                        ))]
                        {
                            radio_hw::shutdown_on_wlan_mode_off();
                        }
                        ce_dma.disarm();
                        mailbox::inc_qmi_counters(0, 1, 0);
                    }
                    _ => {
                        mailbox::inc_qmi_counters(0, 1, 0);
                    }
                }
            }
            QMI_WLANFW_WLAN_INI => {
                out.push_success_resp(txn_id, msg_id);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
            _ => {
                out.push_success_resp(txn_id, msg_id);
                mailbox::inc_qmi_counters(0, 1, 0);
            }
        }

        out
    }
}
