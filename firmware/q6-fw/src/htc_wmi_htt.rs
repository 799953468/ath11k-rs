//! Bare-metal live HTC + WMI-TLV + HTT control-plane engine over IPQ8074 hardware Copy Engine.
//!
//! Matches Linux 7.3.9 `ath11k.ko` (`drivers/net/wireless/ath/ath11k/{htc,wmi,dp,dp_rx,dp_tx}`)
//! verbatim on QNAP 301w (IPQ8074 hw2.0):
//! - **HTC (`CE0` H2T / `CE1` T2H, `eid=0`)**:
//!   - Waits until APPS `ath11k_hif_start()` posts `CE1` RX buffers (`CE1_DST_HP > 0`),
//!     then sends `ATH11K_HTC_MSG_READY_ID (1)` (`credit_count=32`, `credit_size=2048`, `max_ep=8`).
//!   - Accepts all 4 IPQ8074 `CONNECT_SERVICE` requests (`0x0300 -> eid=1`, `0x0100 -> eid=2`,
//!     `0x0105 -> eid=3`, `0x0106 -> eid=4`) with `status=0, max_msg_size=2048`.
//!   - On `SETUP_COMPLETE_EX (5)`, immediately emits `WMI_SERVICE_READY_EVENTID (0x0001)` and
//!     `WMI_SERVICE_READY_EXT_EVENTID (0x4009)` on `CE2` (`eid=2`).
//! - **WMI-TLV (`CE3`/`CE7`/`CE9` H2T / `CE2` T2H)**:
//!   - Declares 2-radio DBS (PHY 0 = 5 GHz 5180..5825 MHz, PHY 1 = 2.4 GHz 2412..2472 MHz)
//!     matching QNAP 301w (`phy0` + `phy1`) so `ath11k_pull_svc_ready_ext()` succeeds cleanly.
//!   - Replies `WMI_READY_EVENTID (0x0002)` on `WMI_INIT_CMDID (0x0001)`.
//!   - Handles post-ready blocking WMI commands (`VDEV_START/STOP/DELETE/INSTALL_KEY`,
//!     `PEER_CREATE -> HTT_PEER_MAP2`, `PEER_ASSOC/DELETE`, `START_SCAN`, `GET_TEMPERATURE`).
//! - **HTT (`CE4` H2T / `CE1` T2H, `eid=1`)**:
//!   - Replies `HTT_T2H_MSG_TYPE_VERSION_CONF (0x0003_0000)` (`major=3, minor=0`) to
//!     `HTT_H2T_MSG_TYPE_VERSION_REQ (0x00)`.
//!   - Records `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` and consumes `RX_RING_SELECTION_CFG (0x0c)`
//!     and `PPDU_STATS_CFG (0x11)`.

use core::cell::UnsafeCell;

use ath11k_ipq_fw::htt::{
    encode_ext_stats_conf, encode_ppdu_stats_heartbeat, encode_ppdu_stats_ind,
    parse_linux_ext_stats_cfg, parse_linux_ppdu_stats_cfg, HTT_PPDU_STATS_IND_TOTAL_LEN,
};
use ath11k_ipq_fw::regdomain::{
    parse_linux_init_country, parse_linux_pdev_set_regdomain, parse_linux_set_current_country,
    Regdomain2g, RegdomainRegion, WmiRegRule2g, REGDMN_CN_2G, REGDMN_ETSI_2G, REGDMN_FCC_2G,
    REGDMN_MKK_2G, REGDMN_WORLD_2G,
};
use ath11k_ipq_fw::scan::{
    parse_linux_start_scan_cmd, parse_linux_stop_scan_cmd, ScanAction, ScanScheduler2g,
};
use ath11k_ipq_fw::wmi::{
    linux_peer_param, linux_stats_id, linux_vdev_param, parse_linux_pdev_set_param,
    parse_linux_pdev_wmm_params, parse_linux_peer_assoc_full, parse_linux_peer_set_param,
    parse_linux_vdev_down, parse_linux_vdev_set_param, parse_linux_vdev_wmm_params,
    LinuxKeyInstall, LinuxPeerAssocFull, LinuxPeerCapabilities, LinuxPeerPort, LinuxWmiBcnStats,
    LINUX_WMI_BCN_STATS_SIZE, LINUX_WMI_PEER_STATS_SIZE, LINUX_WMI_VDEV_STATS_SIZE,
};

use crate::boot_asm;
use crate::ce_dma::{CeDmaEngine, CE_BUF_SIZE};
use crate::mailbox;
use crate::radio_hw;
use crate::smem;
use crate::smp2p;

/// 8-byte HTC header size prepended to every CE frame.
const HTC_HDR_SIZE: usize = 8;

/// HTC header flags (`htc_info[15:8]`).
const HTC_FLAG_NEED_CREDIT_UPDATE: u8 = 0x01;
const HTC_FLAG_TRAILER_PRESENT: u8 = 0x02;

/// HTC trailer record ID for credit replenishment (`[1, 2, eid, credits]`).
const HTC_RECORD_CREDITS: u8 = 1;

/// Maximum tracked active peers (advertised verbatim in `WMI_READY_EVENTID::num_total_peers`).
pub(crate) const MAX_PEERS: usize = 128;

/// Minimum free `CE2` T2H slots reserved for critical control/completion events before allowing
/// best-effort `WMI_MGMT_RX_EVENTID` bursts to transmit.
const CE2_MGMT_RX_RESERVE_SLOTS: usize = 4;

/// Static `.bss` bounded retry queue for critical T2H control/completion frames (`16 * 768 B = 12 KiB`).
const T2H_RETRY_SLOTS: usize = 16;
const T2H_RETRY_MAX_FRAME: usize = 768;

/// HTC control message IDs on EP0 (`CE0` H2T / `CE1` T2H).
const HTC_MSG_READY_ID: u16 = 1;
const HTC_MSG_CONNECT_SERVICE_ID: u16 = 2;
const HTC_MSG_CONNECT_SERVICE_RESP_ID: u16 = 3;
const HTC_MSG_SETUP_COMPLETE_ID: u16 = 4;
const HTC_MSG_SETUP_COMPLETE_EX_ID: u16 = 5;

/// HTC service IDs verified from Linux `ath11k/htc.h`.
const HTC_SVC_WMI_CONTROL: u16 = 0x0100;
const HTC_SVC_WMI_CONTROL_MAC1: u16 = 0x0105;
const HTC_SVC_WMI_CONTROL_MAC2: u16 = 0x0106;
const HTC_SVC_HTT_DATA_MSG: u16 = 0x0300;

/// Assigned HTC endpoint IDs.
const EP_CTRL: u8 = 0;
const EP_HTT: u8 = 1;
const EP_WMI0: u8 = 2;
const EP_WMI1: u8 = 3;
const EP_WMI2: u8 = 4;
const EP_FALLBACK: u8 = 5;

/// Copy Engine pipe IDs on IPQ8074.
const CE_HTC_H2T: u8 = 0;
const CE_HTC_HTT_T2H: u8 = 1;
const CE_WMI_T2H: u8 = 2;
const CE_WMI0_H2T: u8 = 3;
const CE_HTT_H2T: u8 = 4;
const CE_WMI1_H2T: u8 = 7;
const CE_WMI2_H2T: u8 = 9;

/// WMI-TLV command & event IDs verified from Linux `ath11k/wmi.h`.
const WMI_INIT_CMDID: u32 = 0x0000_0001;
const WMI_SERVICE_READY_EVENTID: u32 = 0x0000_0001;
const WMI_READY_EVENTID: u32 = 0x0000_0002;
const WMI_START_SCAN_CMDID: u32 = 0x0000_3001;
const WMI_STOP_SCAN_CMDID: u32 = 0x0000_3002;
const WMI_SCAN_EVENTID: u32 = 0x0000_3001;
const WMI_PDEV_SET_REGDOMAIN_CMDID: u32 = 0x0000_4001;
const WMI_PDEV_SET_PARAM_CMDID: u32 = 0x0000_4003;
const WMI_PDEV_SET_WMM_PARAMS_CMDID: u32 = 0x0000_4006;
const WMI_PDEV_TEMPERATURE_EVENTID: u32 = 0x0000_4008;
const WMI_SERVICE_READY_EXT_EVENTID: u32 = 0x0000_4009;
const WMI_PDEV_GET_TEMPERATURE_CMDID: u32 = 0x0000_4010;
const WMI_VDEV_CREATE_CMDID: u32 = 0x0000_5001;
const WMI_VDEV_START_RESP_EVENTID: u32 = 0x0000_5001;
const WMI_VDEV_DELETE_CMDID: u32 = 0x0000_5002;
const WMI_VDEV_STOPPED_EVENTID: u32 = 0x0000_5002;
const WMI_VDEV_START_REQUEST_CMDID: u32 = 0x0000_5003;
const WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID: u32 = 0x0000_5003;
const WMI_VDEV_RESTART_REQUEST_CMDID: u32 = 0x0000_5004;
const WMI_VDEV_UP_CMDID: u32 = 0x0000_5005;
const WMI_VDEV_STOP_CMDID: u32 = 0x0000_5006;
const WMI_VDEV_DELETE_RESP_EVENTID: u32 = 0x0000_5006;
const WMI_VDEV_DOWN_CMDID: u32 = 0x0000_5007;
const WMI_VDEV_SET_PARAM_CMDID: u32 = 0x0000_5008;
const WMI_VDEV_INSTALL_KEY_CMDID: u32 = 0x0000_5009;
const WMI_VDEV_SET_WMM_PARAMS_CMDID: u32 = 0x0000_500d;
const WMI_PEER_CREATE_CMDID: u32 = 0x0000_6001;
const WMI_PEER_DELETE_CMDID: u32 = 0x0000_6002;
const WMI_PEER_SET_PARAM_CMDID: u32 = 0x0000_6004;
const WMI_PEER_ASSOC_CMDID: u32 = 0x0000_6005;
const WMI_PEER_ASSOC_CONF_EVENTID: u32 = 0x0000_6006;
const WMI_PEER_DELETE_RESP_EVENTID: u32 = 0x0000_6007;
const WMI_PEER_REORDER_QUEUE_SETUP_CMDID: u32 = 0x0000_6013;
const WMI_PEER_REORDER_QUEUE_REMOVE_CMDID: u32 = 0x0000_6014;
const WMI_MGMT_RX_EVENTID: u32 = 0x0000_7001;
const WMI_BCN_TMPL_CMDID: u32 = 0x0000_7003;
const WMI_MGMT_TX_COMPLETION_EVENTID: u32 = 0x0000_7006;
const WMI_MGMT_TX_SEND_CMDID: u32 = 0x0000_7008;
const WMI_REQUEST_STATS_CMDID: u32 = 0x0001_6001;
const WMI_UPDATE_STATS_EVENTID: u32 = 0x0001_d004;
const WMI_SET_CURRENT_COUNTRY_CMDID: u32 = 0x0003_a001;
const WMI_SET_INIT_COUNTRY_CMDID: u32 = 0x0003_a004;
const WMI_REG_CHAN_LIST_CC_EVENTID: u32 = 0x0003_a001;

/// WMI-TLV tags verified from Linux `ath11k/wmi.h` and `/lib/modules/7.3.9/ath11k.ko`.
const WMI_TAG_ARRAY_UINT32: u16 = 0x0010;
const WMI_TAG_ARRAY_BYTE: u16 = 0x0011;
const WMI_TAG_ARRAY_STRUCT: u16 = 0x0012;
const WMI_TAG_ARRAY_FIXED_STRUCT: u16 = 0x0013;
const WMI_TAG_SERVICE_READY_EVENT: u16 = 0x0020;
const WMI_TAG_READY_EVENT: u16 = 0x0023;
const WMI_TAG_SCAN_EVENT: u16 = 0x0024;
const WMI_TAG_VDEV_START_RESPONSE_EVENT: u16 = 0x0028;
const WMI_TAG_VDEV_STOPPED_EVENT: u16 = 0x0029;
const WMI_TAG_VDEV_INSTALL_KEY_COMPLETE_EVENT: u16 = 0x002a;
const WMI_TAG_STATS_EVENT: u16 = 0x0046;
const WMI_TAG_PDEV_TEMPERATURE_EVENT: u16 = 0x0157;
const WMI_TAG_MGMT_TX_COMPL_EVENT: u16 = 0x01a7;
const WMI_TAG_SERVICE_READY_EXT_EVENT: u16 = 0x01ac;
const WMI_TAG_PEER_ASSOC_CONF_EVENT: u16 = 0x01b2;
const WMI_TAG_VDEV_DELETE_RESP_EVENT: u16 = 0x01c2;
const WMI_TAG_PEER_DELETE_RESP_EVENT: u16 = 0x01c3;
const WMI_TAG_MAC_PHY_CAPABILITIES: u16 = 0x0210;
const WMI_TAG_HW_MODE_CAPABILITIES: u16 = 0x0211;
const WMI_TAG_SOC_MAC_PHY_HW_MODE_CAPS: u16 = 0x0212;
const WMI_TAG_HAL_REG_CAPABILITIES_EXT: u16 = 0x0213;
const WMI_TAG_SOC_HAL_REG_CAPABILITIES: u16 = 0x0214;
const WMI_TAG_REG_CHAN_LIST_CC_EVENT: u16 = 0x0261;
const WMI_TAG_REG_RULE: u16 = 0x0262;

/// HTT message types (`CE4` H2T / `CE1` T2H on `eid=1`).
const HTT_H2T_MSG_TYPE_VERSION_REQ: u8 = 0x00;
const HTT_H2T_MSG_TYPE_SRING_SETUP: u8 = 0x0b;
const HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG: u8 = 0x0c;
const HTT_H2T_MSG_TYPE_EXT_STATS_CFG: u8 = 0x10;
const HTT_H2T_MSG_TYPE_PPDU_STATS_CFG: u8 = 0x11;
const HTT_T2H_MSG_TYPE_VERSION_CONF: u32 = 0x0003_0000; // major=3, minor=0, type=0

/// AST search hash advertised in `HTT_T2H_MSG_TYPE_PEER_MAP2` (aligned with `peer::AST_HASH`).
const PEER_AST_HASH: u16 = 0;

#[cfg(feature = "ipq8074")]
const _: () = assert!(PEER_AST_HASH == ath11k_wcss_hw::peer::AST_HASH);

/// Poll iterations to wait after `CE1_DST_HP > 0` so `ath11k_hif_start()` finishes enabling IRQs.
const CE1_READY_SETTLE_POLLS: u32 = 4_000;

/// Poll iterations after `CE0_SRC_HP > 0` (or fallback after `HTC_MSG_READY`) before emitting
/// one-shot SMEM `421` (`WCSS_CRASH_REASON`) + SMP2P `fatal` register X-ray ONLY if
/// `SETUP_COMPLETE` has still not arrived. Fires at ~400-700ms (100x slower than healthy
/// ~5ms HTC connect, yet before APPS's 1.0s `ath11k_hif_stop()` tears down CE rings).
const HTC_STALL_AFTER_CE0_POLLS: u32 = 15_000;
const HTC_STALL_FALLBACK_POLLS: u32 = 40_000;

/// Exact serialized byte sizes of startup WMI events (including 8B HTC hdr + 4B WMI hdr):
/// - `WMI_SERVICE_READY_EVENTID`: `8 + 4 + (4 + 128) + (4 + 128) = 276` bytes.
/// - `WMI_SERVICE_READY_EXT_EVENTID`: `8 + 4 + 80 + 12 + 20 + 484 + 8 + 92 = 708` bytes.
/// - `WMI_READY_EVENTID`: `8 + 4 + 64 + 20 = 96` bytes.
pub const WMI_SVC_READY_TOTAL_LEN: usize = 276;
pub const WMI_SVC_READY_EXT_TOTAL_LEN: usize = 708;
pub const WMI_READY_TOTAL_LEN: usize = 96;

const _: () = assert!(WMI_SVC_READY_TOTAL_LEN <= CE_BUF_SIZE);
const _: () = assert!(WMI_SVC_READY_EXT_TOTAL_LEN <= CE_BUF_SIZE);
const _: () = assert!(WMI_READY_TOTAL_LEN <= CE_BUF_SIZE);
const _: () = assert!(WMI_SVC_READY_EXT_TOTAL_LEN + 4 <= T2H_RETRY_MAX_FRAME);

/// Single queued critical T2H control/completion frame awaiting `CE1`/`CE2` ring space.
#[derive(Clone, Copy)]
struct T2hRetrySlot {
    ce_id: u8,
    len: u16,
    data: [u8; T2H_RETRY_MAX_FRAME],
}

impl T2hRetrySlot {
    const fn empty() -> Self {
        Self {
            ce_id: 0,
            len: 0,
            data: [0u8; T2H_RETRY_MAX_FRAME],
        }
    }
}

/// Zero-heap static FIFO retry queue ensuring critical WMI/HTT/HTC replies and completions are
/// never silently dropped under transient `CE1`/`CE2` ring-full backpressure.
struct T2hRetryQueue {
    slots: [T2hRetrySlot; T2H_RETRY_SLOTS],
    head: usize,
    tail: usize,
    count: usize,
}

impl T2hRetryQueue {
    const fn new() -> Self {
        Self {
            slots: [T2hRetrySlot::empty(); T2H_RETRY_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    fn is_empty_for(&self, ce_id: u8) -> bool {
        let mut i = 0usize;
        while i < self.count {
            let idx = (self.head + i) % T2H_RETRY_SLOTS;
            if self.slots[idx].ce_id == ce_id {
                return false;
            }
            i += 1;
        }
        true
    }

    fn push(&mut self, ce_id: u8, frame: &[u8]) -> bool {
        if self.count >= T2H_RETRY_SLOTS || frame.is_empty() || frame.len() > T2H_RETRY_MAX_FRAME {
            return false;
        }
        let slot = &mut self.slots[self.tail];
        slot.ce_id = ce_id;
        slot.len = frame.len() as u16;
        slot.data[..frame.len()].copy_from_slice(frame);
        self.tail = (self.tail + 1) % T2H_RETRY_SLOTS;
        self.count += 1;
        true
    }

    /// Drain queued T2H frames while preserving strict FIFO order *within* each CE pipe
    /// without allowing a transiently full `CE1` (`HTT`) to head-of-line block `CE2` (`WMI`)
    /// or vice versa.
    fn flush(&mut self, ce_dma: &mut CeDmaEngine) {
        let mut blocked_ce_mask = 0u32;
        let mut pos = 0usize;
        while pos < self.count {
            let idx = (self.head + pos) % T2H_RETRY_SLOTS;
            let ce_id = self.slots[idx].ce_id;
            let ce_bit = 1u32 << (u32::from(ce_id) & 31);
            if (blocked_ce_mask & ce_bit) != 0 {
                pos += 1;
                continue;
            }
            let len = (self.slots[idx].len as usize).min(T2H_RETRY_MAX_FRAME);
            if !ce_dma.send_t2h(ce_id, &self.slots[idx].data[..len]) {
                blocked_ce_mask |= ce_bit;
                pos += 1;
                continue;
            }
            // Remove entry `pos` cleanly while preserving relative order of remaining entries.
            if pos == 0 {
                self.head = (self.head + 1) % T2H_RETRY_SLOTS;
                self.count -= 1;
            } else {
                let mut k = pos;
                while k + 1 < self.count {
                    let dst = (self.head + k) % T2H_RETRY_SLOTS;
                    let src = (self.head + k + 1) % T2H_RETRY_SLOTS;
                    self.slots[dst] = self.slots[src];
                    k += 1;
                }
                self.tail = (self.tail + T2H_RETRY_SLOTS - 1) % T2H_RETRY_SLOTS;
                self.count -= 1;
            }
        }
    }
}

struct T2hRetryCell(UnsafeCell<T2hRetryQueue>);
// SAFETY: Single-threaded bare-metal Q6 T0 execution.
unsafe impl Sync for T2hRetryCell {}

static T2H_RETRY_QUEUE: T2hRetryCell = T2hRetryCell(UnsafeCell::new(T2hRetryQueue::new()));

#[inline]
fn t2h_retry_is_empty_for(ce_id: u8) -> bool {
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe { (*T2H_RETRY_QUEUE.0.get()).is_empty_for(ce_id) }
}

#[inline]
fn t2h_retry_clear() {
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe {
        (*T2H_RETRY_QUEUE.0.get()).clear();
    }
}

#[inline]
fn t2h_retry_flush(ce_dma: &mut CeDmaEngine) {
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe {
        (*T2H_RETRY_QUEUE.0.get()).flush(ce_dma);
    }
}

#[inline]
fn t2h_retry_push(ce_id: u8, frame: &[u8]) -> bool {
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe { (*T2H_RETRY_QUEUE.0.get()).push(ce_id, frame) }
}

/// Recorded HTT SRING configuration from `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)`.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct HttSringRecord {
    pub pdev_id: u8,
    pub ring_id: u8,
    pub ring_type: u8,
    pub base_paddr: u64,
    pub ring_size_dw: u16,
    pub entry_sz_dw: u8,
}

impl HttSringRecord {
    const fn zeroed() -> Self {
        Self {
            pdev_id: 0,
            ring_id: 0,
            ring_type: 0,
            base_paddr: 0,
            ring_size_dw: 0,
            entry_sz_dw: 0,
        }
    }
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

#[inline]
fn tlv_hdr(tag: u16, len: u16) -> u32 {
    ((tag as u32) << 16) | (len as u32)
}

#[inline]
fn write_htc_hdr(buf: &mut [u8], eid: u8, payload_len: usize) {
    let htc_info = (eid as u32) | (((payload_len as u32) & 0xffff) << 16);
    write_u32_le(buf, 0, htc_info);
    write_u32_le(buf, 4, 0);
}

#[inline]
fn write_htc_hdr_full(buf: &mut [u8], eid: u8) {
    let payload_len = buf.len().saturating_sub(HTC_HDR_SIZE);
    write_htc_hdr(buf, eid, payload_len);
}

/// Minimal zero-allocation stack ASCII buffer for SMEM `421` (`WCSS_CRASH_REASON`) telemetry.
struct AsciiBuf {
    buf: [u8; 128],
    len: usize,
}

impl AsciiBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    fn push_bytes(&mut self, s: &[u8]) {
        let mut i = 0usize;
        while i < s.len() && self.len < self.buf.len() - 1 {
            self.buf[self.len] = s[i];
            self.len += 1;
            i += 1;
        }
    }

    fn push_hex(&mut self, val: u32) {
        const HEX: [u8; 16] = *b"0123456789abcdef";
        if val == 0 {
            self.push_bytes(b"0");
            return;
        }
        let mut tmp = [0u8; 8];
        let mut n = 0usize;
        let mut v = val;
        while v != 0 && n < 8 {
            tmp[n] = HEX[(v & 0xf) as usize];
            v >>= 4;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            if self.len < self.buf.len() - 1 {
                self.buf[self.len] = tmp[n];
                self.len += 1;
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Tracked active vdev metadata (`WMI_VDEV_CREATE_CMDID`).
#[derive(Clone, Copy)]
struct VdevRecord {
    active: bool,
    up: bool,
    is_ap: bool,
    pdev_id: u32,
    chan_freq_mhz: u16,
    chan_bw_mhz: u16,
    mac: [u8; 6],
}

impl VdevRecord {
    const fn empty() -> Self {
        Self {
            active: false,
            up: false,
            is_ap: false,
            pdev_id: 1,
            chan_freq_mhz: 0,
            chan_bw_mhz: 20,
            mac: [0x02, 0x80, 0x74, 0x52, 0x55, 0x54],
        }
    }
}

/// Tracked active peer mapping (`WMI_PEER_CREATE_CMDID` <-> `WMI_PEER_DELETE_CMDID`).
#[derive(Clone, Copy)]
struct PeerRecord {
    active: bool,
    port: LinuxPeerPort,
    caps: LinuxPeerCapabilities,
    smps_mode: u8,
    pdev_id: u32,
    vdev_id: u8,
    sw_peer_id: u16,
    hw_peer_id: u16,
    mac: [u8; 6],
}

impl PeerRecord {
    const fn empty() -> Self {
        Self {
            active: false,
            port: LinuxPeerPort::closed(),
            caps: LinuxPeerCapabilities::empty(),
            smps_mode: 0,
            pdev_id: 1,
            vdev_id: 0,
            sw_peer_id: 0,
            hw_peer_id: 0,
            mac: [0; 6],
        }
    }
}

#[derive(Clone, Copy)]
struct PendingScanComplete {
    active: bool,
    ticks_left: u32,
    reply_eid: u8,
    scan_id: u32,
    scan_req_id: u32,
    vdev_id: u32,
    pdev_id: u32,
    scan_freq: u32,
}

impl PendingScanComplete {
    const fn empty() -> Self {
        Self {
            active: false,
            ticks_left: 0,
            reply_eid: EP_WMI0,
            scan_id: 0,
            scan_req_id: 0,
            vdev_id: 0,
            pdev_id: 1,
            scan_freq: 5180,
        }
    }
}

/// Defer `WMI_SCAN_EVENT_COMPLETED (0x2)` behind `WMI_SCAN_EVENT_STARTED (0x1)` so Linux
/// `ath11k_mac_op_hw_scan()` finishes `wait_for_completion(&ar->scan.started)` and transitions
/// `mac80211` into `SCAN_RUNNING` cleanly (eliminating the `-EINVAL (-22)` `HT_SCAN` race!).
const SCAN_COMPLETE_DELAY_TICKS: u32 = 4_000;

/// Live HTC + WMI-TLV + HTT protocol controller running over `CeDmaEngine`.
pub struct HtcWmiHttEngine {
    ce1_dst_seen: bool,
    ce1_settle_polls: u32,
    htc_ready_sent: bool,
    htc_setup_complete: bool,
    wmi_svc_ready_sent: bool,
    wmi_ready_sent: bool,
    htt_ver_conf_sent: bool,
    next_peer_id: u16,
    sring_count: usize,
    srings: [HttSringRecord; 16],
    vdevs: [VdevRecord; 16],
    peers: [PeerRecord; MAX_PEERS],
    regdomain_2g: Regdomain2g,
    scan_2g: ScanScheduler2g,
    scan_2g_reply_eid: u8,
    scan_2g_tick_div: u16,
    pending_scans: [PendingScanComplete; 4],
    ppdu_stats_cfg_mask: [u32; 3],
    ppdu_stats_seq: u32,
    pending_credits: [u8; 8],
    t2h_drops: u32,
    ce2_mgmt_drops: u32,
    diag_flags: u32,
    last_ce0_len: u32,
    last_ce0_words: [u32; 4],
    telemetry_ticks: u32,
    post_ready_polls: u32,
    post_ce0_src_polls: u32,
    stall_diag_sent: bool,
}

impl HtcWmiHttEngine {
    pub const fn new() -> Self {
        Self {
            ce1_dst_seen: false,
            ce1_settle_polls: 0,
            htc_ready_sent: false,
            htc_setup_complete: false,
            wmi_svc_ready_sent: false,
            wmi_ready_sent: false,
            htt_ver_conf_sent: false,
            next_peer_id: 1,
            sring_count: 0,
            srings: [HttSringRecord::zeroed(); 16],
            vdevs: [VdevRecord::empty(); 16],
            peers: [PeerRecord::empty(); MAX_PEERS],
            regdomain_2g: Regdomain2g::us(),
            scan_2g: ScanScheduler2g::new(),
            scan_2g_reply_eid: EP_WMI1,
            scan_2g_tick_div: 0,
            pending_scans: [PendingScanComplete::empty(); 4],
            ppdu_stats_cfg_mask: [0; 3],
            ppdu_stats_seq: 0,
            pending_credits: [0; 8],
            t2h_drops: 0,
            ce2_mgmt_drops: 0,
            diag_flags: 0,
            last_ce0_len: 0,
            last_ce0_words: [0; 4],
            telemetry_ticks: 0,
            post_ready_polls: 0,
            post_ce0_src_polls: 0,
            stall_diag_sent: false,
        }
    }

    /// Transmit a critical T2H control/completion frame without silently dropping on transient
    /// CE ring backpressure; falls back to the static `.bss` FIFO retry queue per CE pipe.
    fn send_t2h_reliable(&mut self, ce_dma: &mut CeDmaEngine, ce_id: u8, frame: &[u8]) -> bool {
        t2h_retry_flush(ce_dma);
        if t2h_retry_is_empty_for(ce_id) && ce_dma.send_t2h(ce_id, frame) {
            return true;
        }
        if t2h_retry_push(ce_id, frame) {
            return true;
        }
        self.t2h_drops = self.t2h_drops.saturating_add(1);
        false
    }

    /// Transmit a critical T2H frame, piggybacking an `HTC_RECORD_CREDITS` trailer (`4` bytes)
    /// when `pending_credits[credit_eid] > 0` so host `ath11k` never starves of HTC TX credits.
    fn send_t2h_with_credits(
        &mut self,
        ce_dma: &mut CeDmaEngine,
        ce_id: u8,
        credit_eid: u8,
        frame: &[u8],
    ) -> bool {
        let eid_idx = credit_eid as usize;
        if eid_idx < self.pending_credits.len()
            && self.pending_credits[eid_idx] > 0
            && frame.len() >= HTC_HDR_SIZE
            && frame.len() + 4 <= T2H_RETRY_MAX_FRAME
        {
            let credits = self.pending_credits[eid_idx];
            self.pending_credits[eid_idx] = 0;

            let mut out = [0u8; T2H_RETRY_MAX_FRAME];
            let base_len = frame.len();
            out[..base_len].copy_from_slice(frame);
            let old_info = read_u32_le(&out, 0);
            let old_eid = old_info & 0xff;
            let old_flags = ((old_info >> 8) & 0xff) as u8;
            let old_payload_len = (old_info >> 16) & 0xffff;
            let new_flags = old_flags | HTC_FLAG_TRAILER_PRESENT;
            let new_payload_len = old_payload_len.saturating_add(4);
            let new_info = old_eid | (u32::from(new_flags) << 8) | (new_payload_len << 16);
            write_u32_le(&mut out, 0, new_info);
            out[4] = 4; // control_bytes[0] = trailer_len
            out[base_len] = HTC_RECORD_CREDITS;
            out[base_len + 1] = 2;
            out[base_len + 2] = credit_eid;
            out[base_len + 3] = credits;
            return self.send_t2h_reliable(ce_dma, ce_id, &out[..base_len + 4]);
        }
        self.send_t2h_reliable(ce_dma, ce_id, frame)
    }

    /// Emit a standalone 12-byte HTC credit-update frame when host requests credits
    /// (`HTC_FLAG_NEED_CREDIT_UPDATE`) or accumulated unreturned credits reach threshold.
    fn maybe_flush_credits(&mut self, ce_dma: &mut CeDmaEngine, ce_id: u8, eid: u8, force: bool) {
        let idx = eid as usize;
        if idx >= self.pending_credits.len() || self.pending_credits[idx] == 0 {
            return;
        }
        if !force && self.pending_credits[idx] < 4 {
            return;
        }
        let credits = self.pending_credits[idx];
        self.pending_credits[idx] = 0;

        let mut frame = [0u8; HTC_HDR_SIZE + 4];
        let htc_info = u32::from(eid) | (u32::from(HTC_FLAG_TRAILER_PRESENT) << 8) | (4u32 << 16);
        write_u32_le(&mut frame, 0, htc_info);
        write_u32_le(&mut frame, 4, 4); // control_bytes[0] = trailer_len (4 bytes)
        frame[8] = HTC_RECORD_CREDITS;
        frame[9] = 2;
        frame[10] = eid;
        frame[11] = credits;
        let _ = self.send_t2h_reliable(ce_dma, ce_id, &frame);
    }

    fn is_peer_id_active(&self, peer_id: u16) -> bool {
        let mut i = 0usize;
        while i < self.peers.len() {
            if self.peers[i].active && self.peers[i].sw_peer_id == peer_id {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Allocate a collision-free `sw_peer_id` in `1..=MAX_PEERS`, skipping all active peers
    /// (such as long-lived AP self-peers with `peer_id = 1`) even after 100,000+ cycles.
    fn alloc_peer_id(&mut self) -> Option<u16> {
        let max_id = MAX_PEERS as u16;
        let mut candidate = if self.next_peer_id == 0 || self.next_peer_id > max_id {
            1
        } else {
            self.next_peer_id
        };
        let mut attempts = 0usize;
        while attempts < MAX_PEERS {
            if !self.is_peer_id_active(candidate) {
                let next_id = if candidate >= max_id {
                    1
                } else {
                    candidate + 1
                };
                self.next_peer_id = next_id;
                return Some(candidate);
            }
            candidate = if candidate >= max_id {
                1
            } else {
                candidate + 1
            };
            attempts += 1;
        }
        None
    }

    fn has_other_up_vdev_on_pdev(&self, pdev_id: u32, skip_idx: usize) -> bool {
        let mut i = 0usize;
        while i < self.vdevs.len() {
            if i != skip_idx
                && self.vdevs[i].active
                && self.vdevs[i].up
                && self.vdevs[i].pdev_id == pdev_id
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn has_other_up_vdev_same_channel(
        &self,
        pdev_id: u32,
        skip_idx: usize,
        freq_mhz: u16,
        bw_mhz: u16,
    ) -> bool {
        let mut i = 0usize;
        while i < self.vdevs.len() {
            if i != skip_idx
                && self.vdevs[i].active
                && self.vdevs[i].up
                && self.vdevs[i].pdev_id == pdev_id
                && (freq_mhz == 0 || self.vdevs[i].chan_freq_mhz == freq_mhz)
                && self.vdevs[i].chan_bw_mhz == bw_mhz
            {
                return true;
            }
            i += 1;
        }
        false
    }

    fn vdev_pdev_and_mac(&self, vdev_id: u32, fallback_eid: u8) -> (u32, [u8; 6]) {
        let idx = (vdev_id as usize) & 0x0f;
        if self.vdevs[idx].active {
            return (self.vdevs[idx].pdev_id, self.vdevs[idx].mac);
        }
        let pdev = if fallback_eid == EP_WMI1 {
            2
        } else if fallback_eid == EP_WMI2 {
            3
        } else {
            1
        };
        let default_mac = if pdev == 2 {
            [0x02, 0x80, 0x74, 0x52, 0x55, 0x55]
        } else {
            [0x02, 0x80, 0x74, 0x52, 0x55, 0x54]
        };
        (pdev, default_mac)
    }

    fn peer_slot(&self, vdev_id: u8, mac: [u8; 6]) -> Option<usize> {
        self.peers
            .iter()
            .position(|p| p.active && p.vdev_id == vdev_id && p.mac == mac)
    }

    fn protected_mgmt_peer(&self, vdev_id: u32, header: &[u8]) -> Option<u16> {
        let vdev = self.vdevs.get(vdev_id as usize)?;
        if !vdev.active || !vdev.up || header.get(10..16)? != vdev.mac {
            return None;
        }
        let ra = header.get(4..10)?.try_into().ok()?;
        let slot = self.peer_slot(vdev_id as u8, ra)?;
        let peer = &self.peers[slot];
        if peer.pdev_id != vdev.pdev_id || !peer.port.pmf_active() {
            return None;
        }
        Some(peer.sw_peer_id)
    }

    fn lookup_peer_id(&self, vdev_id: u8, mac: [u8; 6]) -> Option<u16> {
        self.peer_slot(vdev_id, mac)
            .map(|slot| self.peers[slot].sw_peer_id)
    }

    fn record_peer(
        &mut self,
        pdev_id: u32,
        vdev_id: u8,
        sw_peer_id: u16,
        hw_peer_id: u16,
        mac: [u8; 6],
    ) {
        let mut free_slot = None;
        let mut i = 0usize;
        while i < self.peers.len() {
            if self.peers[i].active && self.peers[i].vdev_id == vdev_id && self.peers[i].mac == mac
            {
                self.peers[i].pdev_id = pdev_id;
                self.peers[i].sw_peer_id = sw_peer_id;
                self.peers[i].hw_peer_id = hw_peer_id;
                return;
            }
            if !self.peers[i].active && free_slot.is_none() {
                free_slot = Some(i);
            }
            i += 1;
        }
        if let Some(slot) = free_slot {
            self.peers[slot] = PeerRecord {
                active: true,
                port: LinuxPeerPort::closed(),
                caps: LinuxPeerCapabilities::empty(),
                smps_mode: 0,
                pdev_id,
                vdev_id,
                sw_peer_id,
                hw_peer_id,
                mac,
            };
        }
    }

    fn associate_peer(&mut self, full: &LinuxPeerAssocFull) -> bool {
        let assoc = &full.assoc;
        let Some(vdev) = self.vdevs.get(usize::from(assoc.vdev_id)) else {
            return false;
        };
        let Some(slot) = self.peer_slot(assoc.vdev_id, assoc.mac) else {
            return false;
        };
        let peer = &mut self.peers[slot];
        if !vdev.active || peer.pdev_id != vdev.pdev_id || (vdev.is_ap && assoc.mac == vdev.mac) {
            return false;
        }
        let mut port = peer.port;
        port.associate(assoc, vdev.is_ap);
        if port != peer.port
            && !radio_hw::on_peer_assoc(
                peer.pdev_id,
                peer.vdev_id,
                peer.sw_peer_id,
                peer.mac,
                assoc.aid,
                !peer.port.associated(),
                &port,
            )
        {
            return false;
        }
        peer.port = port;
        peer.caps = full.caps;
        radio_hw::on_peer_caps_update(peer.pdev_id, peer.vdev_id, peer.sw_peer_id, &full.caps);
        true
    }

    fn install_peer_key(&mut self, request: LinuxKeyInstall<'_>) -> bool {
        let Some(vdev) = self.vdevs.get(usize::from(request.vdev_id)) else {
            return false;
        };
        let is_local = request.mac == vdev.mac;
        if !vdev.active || (vdev.is_ap && request.pairwise == is_local) {
            return false;
        }
        let Some(slot) = self.peer_slot(request.vdev_id, request.mac) else {
            // A late remove can arrive after the corresponding peer was freed.
            return request.cipher == 0;
        };
        let peer = &mut self.peers[slot];
        if peer.pdev_id != vdev.pdev_id {
            return false;
        }
        radio_hw::on_install_key(peer.pdev_id, peer.sw_peer_id, &mut peer.port, request)
    }

    fn update_peer_param(&mut self, vdev_id: u8, mac: [u8; 6], param_id: u32, value: u32) {
        let Some(slot) = self.peer_slot(vdev_id, mac) else {
            return;
        };
        let peer = &mut self.peers[slot];
        match param_id {
            linux_peer_param::AUTHORIZE => {
                let mut port = peer.port;
                port.set_authorized(value != 0);
                let hw_value = u32::from(port.authorized());
                if radio_hw::on_peer_set_param(
                    peer.pdev_id,
                    u32::from(vdev_id),
                    mac,
                    peer.sw_peer_id,
                    param_id,
                    hw_value,
                ) || value == 0
                {
                    peer.port = port;
                }
            }
            linux_peer_param::USE_4ADDR => {
                let _ = radio_hw::on_peer_set_param(
                    peer.pdev_id,
                    u32::from(vdev_id),
                    mac,
                    peer.sw_peer_id,
                    param_id,
                    value,
                );
            }
            linux_peer_param::CHWIDTH => {
                peer.caps.bw_mhz = match value {
                    linux_peer_param::CHWIDTH_40MHZ => 40,
                    linux_peer_param::CHWIDTH_80MHZ => 80,
                    linux_peer_param::CHWIDTH_160MHZ => 160,
                    _ => 20,
                };
                radio_hw::on_peer_caps_update(
                    peer.pdev_id,
                    peer.vdev_id,
                    peer.sw_peer_id,
                    &peer.caps,
                );
            }
            linux_peer_param::NSS => {
                if (1..=8).contains(&value) {
                    peer.caps.nss = value as u8;
                    radio_hw::on_peer_caps_update(
                        peer.pdev_id,
                        peer.vdev_id,
                        peer.sw_peer_id,
                        &peer.caps,
                    );
                }
            }
            linux_peer_param::PHYMODE => {
                peer.caps.phymode = value;
                radio_hw::on_peer_caps_update(
                    peer.pdev_id,
                    peer.vdev_id,
                    peer.sw_peer_id,
                    &peer.caps,
                );
            }
            linux_peer_param::MIMO_PS_STATE => {
                peer.smps_mode = (value & 0xff) as u8;
            }
            linux_peer_param::AMPDU => {
                peer.caps.mpdu_density = (value & 0xff) as u8;
            }
            linux_peer_param::FIXED_RATE => {
                radio_hw::on_peer_fixed_rate(peer.pdev_id, peer.sw_peer_id, value);
            }
            _ => {}
        }
    }

    fn remove_peer(&mut self, ce_dma: &mut CeDmaEngine, slot: usize) {
        let peer = self.peers[slot];
        let payload =
            ath11k_ipq_fw::htt::encode_peer_unmap2(peer.vdev_id, peer.sw_peer_id, peer.mac);
        let mut unmap = [0u8; HTC_HDR_SIZE + 12];
        write_htc_hdr_full(&mut unmap, EP_HTT);
        unmap[HTC_HDR_SIZE..].copy_from_slice(&payload);
        if self.send_t2h_reliable(ce_dma, CE_HTC_HTT_T2H, &unmap) {
            radio_hw::on_peer_delete(peer.pdev_id, peer.sw_peer_id, peer.port.associated());
            self.peers[slot] = PeerRecord::empty();
        }
    }

    /// Map a Linux `ath11k` `enum wmi_phy_mode` value (`wmi_channel.info[5:0]`) to bandwidth in MHz
    /// (mirrors `ath11k_wcss_hw::rf_cal::ChannelBandwidth::from_wmi_phy_mode_mhz`; kept self-contained
    /// so `ipq6018` builds without `ath11k-wcss-hw`).
    pub(crate) const fn wmi_chan_mode_to_bw_mhz(mode: u32) -> u16 {
        match mode {
            15 | 20 => 160,
            10 | 13 | 14 | 18 | 19 | 23 => 80,
            6 | 7 | 9 | 12 | 17 | 22 => 40,
            _ => 20,
        }
    }

    /// Resolve effective synthesizer tuning center frequency (MHz) from `WMI_TAG_CHANNEL`
    /// (mirrors `ath11k_wcss_hw::rf_cal::ChannelBandwidth::resolve_wmi_tune_freq_mhz`).
    pub(crate) const fn wmi_chan_tune_freq_mhz(
        mhz: u16,
        center1: u16,
        center2: u16,
        bw_mhz: u16,
    ) -> u16 {
        if bw_mhz == 160 && center2 >= 5000 {
            center2
        } else if center1 >= 2400 {
            center1
        } else {
            mhz
        }
    }

    /// Reset ALL transient and session-owned table state cleanly on `WLAN_MODE(OFF)` or `SMP2P stop`.
    pub fn reset(&mut self) {
        self.ce1_dst_seen = false;
        self.ce1_settle_polls = 0;
        self.htc_ready_sent = false;
        self.htc_setup_complete = false;
        self.wmi_svc_ready_sent = false;
        self.wmi_ready_sent = false;
        self.htt_ver_conf_sent = false;
        self.next_peer_id = 1;
        self.sring_count = 0;
        let mut i = 0usize;
        while i < self.srings.len() {
            self.srings[i] = HttSringRecord::zeroed();
            i += 1;
        }
        let mut v = 0usize;
        while v < self.vdevs.len() {
            #[cfg(feature = "ipq8074")]
            if self.vdevs[v].active {
                radio_hw::clear_vdev_group_key(self.vdevs[v].pdev_id, v as u32);
            }
            self.vdevs[v] = VdevRecord::empty();
            v += 1;
        }
        let mut p = 0usize;
        while p < self.peers.len() {
            if self.peers[p].active {
                radio_hw::on_peer_delete(
                    self.peers[p].pdev_id,
                    self.peers[p].sw_peer_id,
                    self.peers[p].port.associated(),
                );
            }
            self.peers[p] = PeerRecord::empty();
            p += 1;
        }
        let mut s = 0usize;
        while s < self.pending_scans.len() {
            self.pending_scans[s] = PendingScanComplete::empty();
            s += 1;
        }
        self.ppdu_stats_cfg_mask = [0; 3];
        self.ppdu_stats_seq = 0;
        self.pending_credits = [0; 8];
        self.t2h_drops = 0;
        self.ce2_mgmt_drops = 0;
        t2h_retry_clear();
        self.post_ready_polls = 0;
        self.post_ce0_src_polls = 0;
        self.stall_diag_sent = false;
    }

    /// True if `HTC_MSG_READY` was sent, `SETUP_COMPLETE` never arrived, and crash diag has not yet fired.
    pub fn is_stalled_before_setup(&self) -> bool {
        self.htc_ready_sent && !self.htc_setup_complete && !self.stall_diag_sent
    }

    /// One-shot SMEM `421` (`WCSS_CRASH_REASON`) + SMP2P `fatal` X-ray diagnostic helper.
    ///
    /// ONLY invoked if `htc_ready_sent && !htc_setup_complete` stalls past the timeout (or
    /// right before `WLAN_MODE(OFF)` teardown after a core-start timeout). Captures exact live
    /// `CE0`/`CE1` hardware registers BEFORE and AFTER a live `CE1` packet-#2 `send_t2h()` test,
    /// writes a compact NUL-terminated ASCII string into SMEM item `421`, and asserts SMP2P
    /// `fatal` (`0x01`) + kicks `0x0cd8_5000 = 0x400` so Linux `q6v5_fatal_interrupt()` prints
    /// the register dump verbatim in `dmesg`.
    pub fn emit_smem_crash_diag_once(&mut self, ce_dma: &mut CeDmaEngine) {
        if self.stall_diag_sent {
            return;
        }
        self.stall_diag_sent = true;

        let mut regs = [0u32; 16];
        ce_dma.snapshot_debug_regs(&mut regs);
        let (stat0_flags, c1_stat_misc) = ce_dma.ce0_status_mem_words();

        // Execute a live CE1 packet-#2 test send and capture CE1 pointers AFTER hardware settles.
        let mut test_pkt = [0u8; 12];
        write_htc_hdr(&mut test_pkt, EP_CTRL, 0x2000 - HTC_HDR_SIZE);
        let send2_ok = ce_dma.send_t2h(CE_HTC_HTT_T2H, &test_pkt);
        let mut wait = 0u32;
        while wait < 500 {
            boot_asm::cpu_pause();
            wait += 1;
        }
        let mut regs_after = [0u32; 16];
        ce_dma.snapshot_debug_regs(&mut regs_after);

        let mut msg = AsciiBuf::new();
        msg.push_bytes(b"df=");
        msg.push_hex(self.diag_flags);
        msg.push_bytes(b" c0=");
        msg.push_hex(regs[0]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[1]);
        msg.push_bytes(b",");
        msg.push_hex(regs[2]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[3]);
        msg.push_bytes(b",");
        msg.push_hex(regs[4]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[5]);
        msg.push_bytes(b" c1=");
        msg.push_hex(regs[6]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[7]);
        msg.push_bytes(b",");
        msg.push_hex(regs[8]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[9]);
        msg.push_bytes(b",");
        msg.push_hex(regs[10]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[11]);
        msg.push_bytes(b" f0=");
        msg.push_hex(stat0_flags);
        msg.push_bytes(b" l0=");
        msg.push_hex(self.last_ce0_len);
        msg.push_bytes(b" s2=");
        msg.push_hex(if send2_ok { 1 } else { 0 });
        msg.push_bytes(b" a1=");
        msg.push_hex(regs_after[6]);
        msg.push_bytes(b"/");
        msg.push_hex(regs_after[7]);
        msg.push_bytes(b"/");
        msg.push_hex(regs_after[10]);
        msg.push_bytes(b" c0m=");
        msg.push_hex(regs[12]);
        msg.push_bytes(b"/");
        msg.push_hex(regs[13]);
        msg.push_bytes(b" c1m=");
        msg.push_hex(regs[14]);
        msg.push_bytes(b"/");
        msg.push_hex(c1_stat_misc);
        msg.push_bytes(b" gxi=");
        msg.push_hex(regs[15]);

        let _ = smem::write_crash_reason_smem(msg.as_slice());
        smem::mem_barrier();
        smp2p::Smp2pSession::signal_fatal_best_effort();
    }

    /// Publish compact live CE/HTC telemetry into `Q6ShmControl::q2h_buf` for live debugging.
    fn publish_telemetry(&self, ce_dma: &CeDmaEngine) {
        let mut regs = [0u32; 16];
        ce_dma.snapshot_debug_regs(&mut regs);
        let mut buf = [0u8; 96];
        write_u32_le(&mut buf, 0, 0x4345_4447); // "GDEC"
        write_u32_le(&mut buf, 4, self.diag_flags);
        write_u32_le(&mut buf, 8, self.last_ce0_len);
        write_u32_le(&mut buf, 12, self.last_ce0_words[0]);
        write_u32_le(&mut buf, 16, self.last_ce0_words[1]);
        write_u32_le(&mut buf, 20, self.last_ce0_words[2]);
        write_u32_le(&mut buf, 24, self.last_ce0_words[3]);
        write_u32_le(&mut buf, 28, self.sring_count as u32);
        let mut i = 0usize;
        while i < 16 {
            write_u32_le(&mut buf, 32 + i * 4, regs[i]);
            i += 1;
        }
        mailbox::write_q2h_message(mailbox::Q2H_CE_T2H_FRAME, 0, &buf);
    }

    /// Poll hardware Copy Engine H2T rings (`CE0`, `CE3`, `CE4`, `CE7`, `CE9`) and advance
    /// the HTC -> WMI-TLV -> HTT bring-up state machine.
    pub fn tick(&mut self, ce_dma: &mut CeDmaEngine, rx_scratch: &mut [u8; CE_BUF_SIZE]) {
        if !ce_dma.is_armed() {
            return;
        }

        // Step 0: Drain any queued critical T2H control/completion frames first.
        t2h_retry_flush(ce_dma);

        let prev_diag = self.diag_flags;

        // Step 1: Wait until APPS `ath11k_hif_start()` posts CE1 DST RX buffers (`CE1_DST_HP > 0`),
        // settle briefly so APPS finishes enabling CE IRQs, then transmit `HTC_MSG_READY`.
        if !self.htc_ready_sent {
            if !self.ce1_dst_seen {
                if ce_dma.ce_dst_hp(CE_HTC_HTT_T2H) > 0 {
                    self.ce1_dst_seen = true;
                    self.ce1_settle_polls = 0;
                    self.diag_flags |= 1 << 0;
                }
            } else {
                self.ce1_settle_polls = self.ce1_settle_polls.saturating_add(1);
                if self.ce1_settle_polls >= CE1_READY_SETTLE_POLLS {
                    if self.send_htc_ready(ce_dma) {
                        self.htc_ready_sent = true;
                        self.diag_flags |= 1 << 1;
                    }
                }
            }
        }

        // Step 2: Drain CE0 (HTC EP0 control H2T), up to 8 frames per tick.
        let mut c0 = 0usize;
        while c0 < 8 {
            if let Some(len) = ce_dma.poll_h2t(CE_HTC_H2T, rx_scratch) {
                self.diag_flags |= 1 << 2;
                self.last_ce0_len = len as u32;
                let mut w = 0usize;
                while w < 4 {
                    if (w + 1) * 4 <= len {
                        self.last_ce0_words[w] = read_u32_le(rx_scratch, w * 4);
                    }
                    w += 1;
                }
                self.handle_htc_ctrl(ce_dma, &rx_scratch[..len]);
                c0 += 1;
            } else {
                break;
            }
        }

        // Step 3: Drain CE3, CE7, CE9 (WMI MAC0/1/2 H2T).
        const WMI_H2T_CES: [u8; 3] = [CE_WMI0_H2T, CE_WMI1_H2T, CE_WMI2_H2T];
        let mut w_idx = 0usize;
        while w_idx < WMI_H2T_CES.len() {
            let ce_id = WMI_H2T_CES[w_idx];
            let mut cw = 0usize;
            while cw < 8 {
                if let Some(len) = ce_dma.poll_h2t(ce_id, rx_scratch) {
                    self.handle_wmi_cmd(ce_dma, &rx_scratch[..len]);
                    cw += 1;
                } else {
                    break;
                }
            }
            w_idx += 1;
        }

        // Step 4: Drain CE4 (HTT control H2T) — handles 12-packet SRING_SETUP bursts cleanly.
        let mut c4 = 0usize;
        while c4 < 8 {
            if let Some(len) = ce_dma.poll_h2t(CE_HTT_H2T, rx_scratch) {
                self.handle_htt_h2t(ce_dma, &rx_scratch[..len]);
                c4 += 1;
            } else {
                break;
            }
        }

        // Step 5: Drive deferred `WMI_SCAN_EVENT_COMPLETED` timers + live OTA hardware Beacon/HWSCH TX
        // + RXDMA0 FW_DEST Management RX.
        // ALWAYS run `radio_hw::poll_ota_tx_rx` unconditionally so FW-owned `RXDMA0` SRC rings
        // (`LOCAL_STATUS`, `LOCAL_LINK_DESC`, `LOCAL_PKT`) are refilled and `FW_DEST` is drained
        // on every tick even during transient `CE2` backpressure; reserve `CE2_MGMT_RX_RESERVE_SLOTS`
        // strictly on the `CE2` emit so control replies are never starved.
        if self.wmi_ready_sent {
            if self.scan_2g.is_active() {
                self.scan_2g_tick_div = self.scan_2g_tick_div.wrapping_add(1);
                if self.scan_2g_tick_div & 0x00ff == 0 {
                    let mut step_delta = 20u32;
                    let mut step_guard = 0usize;
                    while step_guard < 4 && self.scan_2g.is_active() {
                        match self.scan_2g.advance(step_delta) {
                            ScanAction::None => break,
                            ScanAction::EmitEvent(ev) => {
                                self.emit_scan_event(
                                    ce_dma,
                                    self.scan_2g_reply_eid,
                                    ev.event_type,
                                    ev.reason,
                                    u32::from(ev.channel_freq),
                                    ev.scan_req_id,
                                    ev.scan_id,
                                    ev.vdev_id,
                                    2,
                                );
                            }
                            ScanAction::TuneChannel { .. }
                            | ScanAction::SendProbeReq { .. }
                            | ScanAction::ReturnHomeChannel { .. } => {}
                        }
                        step_delta = 0;
                        step_guard += 1;
                    }
                }
            }

            let mut ps_idx = 0usize;
            while ps_idx < self.pending_scans.len() {
                if self.pending_scans[ps_idx].active {
                    if self.pending_scans[ps_idx].ticks_left > 0 {
                        self.pending_scans[ps_idx].ticks_left -= 1;
                    } else {
                        let ps = self.pending_scans[ps_idx];
                        self.pending_scans[ps_idx].active = false;
                        self.emit_scan_event(
                            ce_dma,
                            ps.reply_eid,
                            0x2, // WMI_SCAN_EVENT_COMPLETED
                            0,   // WMI_SCAN_REASON_COMPLETED
                            ps.scan_freq,
                            ps.scan_req_id,
                            ps.scan_id,
                            ps.vdev_id,
                            ps.pdev_id,
                        );
                    }
                }
                ps_idx += 1;
            }

            let mut ota_rx_count = 0usize;
            while ota_rx_count < 4 {
                if let Some(meta) = radio_hw::poll_ota_tx_rx(rx_scratch) {
                    let delivered = t2h_retry_is_empty_for(CE_WMI_T2H)
                        && ce_dma.t2h_free_slots(CE_WMI_T2H) >= CE2_MGMT_RX_RESERVE_SLOTS
                        && self.send_wmi_mgmt_rx(ce_dma, &meta, rx_scratch);
                    if !delivered {
                        self.ce2_mgmt_drops = self.ce2_mgmt_drops.saturating_add(1);
                    }
                    ota_rx_count += 1;
                } else {
                    break;
                }
            }

            // Drain real hardware `HWSCH` Ring 9 Mgmt TX completions and emit
            // `WMI_MGMT_TX_COMPLETION_EVENTID` with real TX status & `ppdu_id`.
            let mut tx_comp_cnt = 0usize;
            while tx_comp_cnt < 8 {
                if let Some(comp) = radio_hw::poll_mgmt_tx_completion() {
                    self.send_wmi_mgmt_tx_completion(
                        ce_dma,
                        comp.reply_eid,
                        comp.desc_id,
                        comp.status,
                        comp.pdev_id,
                        comp.ppdu_id,
                        comp.ack_rssi,
                    );
                    tx_comp_cnt += 1;
                } else {
                    break;
                }
            }

            // Drain real hardware data TX PPDU completion samples and emit 4-TLV
            // `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1d)` on `CE1` while keeping headroom for HTC/HTT.
            let mut ppdu_cnt = 0usize;
            while ppdu_cnt < 4 && ce_dma.t2h_free_slots(CE_HTC_HTT_T2H) >= 4 {
                let Some(sample) = radio_hw::poll_ppdu_stats_sample() else {
                    break;
                };
                let cfg_idx = usize::from(sample.pdev_id.saturating_sub(1));
                let enabled = self.ppdu_stats_cfg_mask.get(cfg_idx).copied().unwrap_or(0) != 0;
                if enabled {
                    let mut ind = [0u8; HTC_HDR_SIZE + HTT_PPDU_STATS_IND_TOTAL_LEN];
                    write_htc_hdr(&mut ind, EP_HTT, HTT_PPDU_STATS_IND_TOTAL_LEN);
                    if let Some(n) = encode_ppdu_stats_ind(&sample, &mut ind[HTC_HDR_SIZE..]) {
                        let _ = self.send_t2h_with_credits(
                            ce_dma,
                            CE_HTC_HTT_T2H,
                            EP_HTT,
                            &ind[..HTC_HDR_SIZE + n],
                        );
                    }
                }
                ppdu_cnt += 1;
            }
        }

        self.telemetry_ticks = self.telemetry_ticks.wrapping_add(1);
        if self.htc_ready_sent && !self.htc_setup_complete && !self.stall_diag_sent {
            self.post_ready_polls = self.post_ready_polls.saturating_add(1);
            if ce_dma.ce_src_hp(CE_HTC_H2T) > 0 {
                self.post_ce0_src_polls = self.post_ce0_src_polls.saturating_add(1);
            }
            if self.post_ce0_src_polls >= HTC_STALL_AFTER_CE0_POLLS
                || self.post_ready_polls >= HTC_STALL_FALLBACK_POLLS
            {
                self.emit_smem_crash_diag_once(ce_dma);
            }
        }
        if self.diag_flags != prev_diag || (self.telemetry_ticks & 0x3ff) == 0 {
            self.publish_telemetry(ce_dma);
        }
    }

    /// Send `ATH11K_HTC_MSG_READY_ID (1)` on `CE1` (`eid=0`): `credit_count=32, credit_size=2048, max_ep=8`.
    fn send_htc_ready(&self, ce_dma: &mut CeDmaEngine) -> bool {
        let mut frame = [0u8; HTC_HDR_SIZE + 12];
        write_htc_hdr(&mut frame, EP_CTRL, 12);
        write_u32_le(&mut frame, 8, (32u32 << 16) | u32::from(HTC_MSG_READY_ID));
        write_u32_le(&mut frame, 12, (8u32 << 16) | 2048u32);
        write_u32_le(&mut frame, 16, (1u32 << 8) | 1u32);
        ce_dma.send_t2h(CE_HTC_HTT_T2H, &frame)
    }

    /// Handle incoming EP0 HTC control messages on `CE0`.
    fn handle_htc_ctrl(&mut self, ce_dma: &mut CeDmaEngine, pkt: &[u8]) {
        if pkt.len() < HTC_HDR_SIZE + 4 {
            return;
        }
        let htc_info = read_u32_le(pkt, 0);
        let payload_len = ((htc_info >> 16) & 0xffff) as usize;
        let payload_end = HTC_HDR_SIZE.saturating_add(payload_len).min(pkt.len());
        if payload_end < HTC_HDR_SIZE + 4 {
            return;
        }
        let payload = &pkt[HTC_HDR_SIZE..payload_end];
        let w0 = read_u32_le(payload, 0);
        let msg_id = (w0 & 0xffff) as u16;

        match msg_id {
            HTC_MSG_CONNECT_SERVICE_ID => {
                self.diag_flags |= 1 << 3;
                let svc_id = ((w0 >> 16) & 0xffff) as u16;
                let assigned_eid = match svc_id {
                    HTC_SVC_HTT_DATA_MSG => EP_HTT,
                    HTC_SVC_WMI_CONTROL => EP_WMI0,
                    HTC_SVC_WMI_CONTROL_MAC1 => EP_WMI1,
                    HTC_SVC_WMI_CONTROL_MAC2 => EP_WMI2,
                    _ => EP_FALLBACK,
                };
                let mut resp = [0u8; HTC_HDR_SIZE + 12];
                write_htc_hdr(&mut resp, EP_CTRL, 12);
                write_u32_le(
                    &mut resp,
                    8,
                    (u32::from(svc_id) << 16) | u32::from(HTC_MSG_CONNECT_SERVICE_RESP_ID),
                );
                write_u32_le(
                    &mut resp,
                    12,
                    (2048u32 << 16) | (u32::from(assigned_eid) << 8),
                );
                write_u32_le(&mut resp, 16, 0);
                if self.send_t2h_reliable(ce_dma, CE_HTC_HTT_T2H, &resp) {
                    self.diag_flags |= 1 << 4;
                } else {
                    self.diag_flags |= 1 << 5;
                }
            }
            HTC_MSG_SETUP_COMPLETE_ID | HTC_MSG_SETUP_COMPLETE_EX_ID => {
                self.htc_setup_complete = true;
                self.diag_flags |= 1 << 6;
                mailbox::set_htc_ready(1);
                if !self.wmi_svc_ready_sent {
                    self.send_wmi_service_ready(ce_dma);
                    self.send_wmi_service_ready_ext(ce_dma);
                    self.wmi_svc_ready_sent = true;
                    self.diag_flags |= 1 << 7;
                }
            }
            _ => {}
        }
    }

    /// Emit `WMI_SERVICE_READY_EVENTID (0x0000_0001)` (276 bytes total) on `CE2` (`eid=2`).
    fn send_wmi_service_ready(&mut self, ce_dma: &mut CeDmaEngine) {
        let mut buf = [0u8; WMI_SVC_READY_TOTAL_LEN];
        write_htc_hdr(&mut buf, EP_WMI0, WMI_SVC_READY_TOTAL_LEN - HTC_HDR_SIZE);
        write_u32_le(&mut buf, 8, WMI_SERVICE_READY_EVENTID);

        // TLV 1: WMI_TAG_SERVICE_READY_EVENT (0x0020), len = 128
        let mut off = 12usize;
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_SERVICE_READY_EVENT, 128));
        off += 4;
        write_u32_le(&mut buf, off + 0x00, 0x290b_84a5); // fw_build_vers
        write_u32_le(&mut buf, off + 0x1c, 3); // phy_capability (2G|5G)
        write_u32_le(&mut buf, off + 0x24, 4); // num_rf_chains
        write_u32_le(&mut buf, off + 0x28, 0x0000_0001); // ht_cap_info (WMI_HT_CAP_ENABLED)
        write_u32_le(&mut buf, off + 0x2c, 0x339b_79f6); // vht_cap_info (+160M + SGI160)
        write_u32_le(&mut buf, off + 0x30, 0xffea_ffea); // vht_supp_mcs
        write_u32_le(&mut buf, off + 0x34, 0); // hw_min_tx_power
        write_u32_le(&mut buf, off + 0x38, 63); // hw_max_tx_power (31.5 dBm)
        write_u32_le(&mut buf, off + 0x68, 2); // max_supported_macs
        write_u32_le(&mut buf, off + 0x70, 1); // num_dbs_hw_modes
        write_u32_le(&mut buf, off + 0x74, 0x0f0f_0f0f); // txrx_chainmask
        write_u32_le(&mut buf, off + 0x78, 1); // default_dbs_hw_mode_index
        write_u32_le(&mut buf, off + 0x7c, 0x400); // num_msdu_desc
        off += 128;

        // TLV 2: WMI_TAG_ARRAY_UINT32 (0x0010), len = 128 (32 * u32 zero service bitmap)
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_ARRAY_UINT32, 128));

        let _ = self.send_t2h_reliable(ce_dma, CE_WMI_T2H, &buf);
    }

    /// Emit `WMI_SERVICE_READY_EXT_EVENTID (0x0000_4009)` (708 bytes total) on `CE2` (`eid=2`).
    /// Declares IPQ8074 2-radio DBS (`PHY 0`: 5 GHz 5180..5825 MHz, `PHY 1`: 2.4 GHz 2412..2472 MHz).
    fn send_wmi_service_ready_ext(&mut self, ce_dma: &mut CeDmaEngine) {
        let mut buf = [0u8; WMI_SVC_READY_EXT_TOTAL_LEN];
        write_htc_hdr(
            &mut buf,
            EP_WMI0,
            WMI_SVC_READY_EXT_TOTAL_LEN - HTC_HDR_SIZE,
        );
        write_u32_le(&mut buf, 8, WMI_SERVICE_READY_EXT_EVENTID);

        let mut off = 12usize;

        // 1. Tag 0x01ac (WMI_TAG_SERVICE_READY_EXT_EVENT), len = 76 (zeros)
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_SERVICE_READY_EXT_EVENT, 76));
        off += 4 + 76;

        // 2. Tag 0x0212 (WMI_TAG_SOC_MAC_PHY_HW_MODE_CAPS), len = 8
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_SOC_MAC_PHY_HW_MODE_CAPS, 8));
        off += 4;
        write_u32_le(&mut buf, off + 0, 1); // num_hw_modes = 1
        write_u32_le(&mut buf, off + 4, 0); // num_chainmask_tables = 0
        off += 8;

        // 3. Tag 0x0012 (WMI_TAG_ARRAY_STRUCT #1: hw_mode_caps), len = 16
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_ARRAY_STRUCT, 16));
        off += 4;
        write_u32_le(
            &mut buf,
            off + 0x00,
            tlv_hdr(WMI_TAG_HW_MODE_CAPABILITIES, 12),
        );
        write_u32_le(&mut buf, off + 0x04, 1); // hw_mode_id = WMI_HOST_HW_MODE_DBS
        write_u32_le(&mut buf, off + 0x08, 0x3); // phy_id_map = 0b11 (2 contiguous PHYs)
        write_u32_le(&mut buf, off + 0x0c, 1); // hw_mode_config_type = WMI_HOST_HW_MODE_DBS
        off += 16;

        // 4. Tag 0x0012 (WMI_TAG_ARRAY_STRUCT #2: mac_phy_caps), len = 2 * (4 + 236) = 480
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_ARRAY_STRUCT, 480));
        off += 4;

        // PHY 0: 5 GHz (pdev_id=1, phy_id=0, lmac_id=0)
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_MAC_PHY_CAPABILITIES, 236));
        off += 4;
        write_u32_le(&mut buf, off + 0x00, 1); // hw_mode_id
        write_u32_le(&mut buf, off + 0x04, 1); // pdev_id (1-based)
        write_u32_le(&mut buf, off + 0x08, 0); // phy_id (0-based)
        write_u32_le(&mut buf, off + 0x10, 2); // supported_bands = WMI_HOST_WLAN_5G_CAP
        write_u32_le(&mut buf, off + 0x38, 3); // max_bw_supported_5g (160 MHz)
        write_u32_le(&mut buf, off + 0x3c, 0x0000_3043); // ht_cap_info_5g (ENABLED|HT20_SGI|LDPC|RX/TX_LDPC)
        write_u32_le(&mut buf, off + 0x40, 0x339b_79f6); // vht_cap_info_5g (+160M + SGI160)
        write_u32_le(&mut buf, off + 0x44, 0xffea_ffea); // vht_supp_mcs_5g
        write_u32_le(&mut buf, off + 0x48, 0x0801_0009); // he_cap_info_5g[0] (HTC_HE | TWT_RESP | BSR | OM_CTRL)
        write_u32_le(&mut buf, off + 0x4c, 0xffaa_ffaa); // he_supp_mcs_5g
        write_u32_le(&mut buf, off + 0x50, 0x0f); // tx_chain_mask_5g
        write_u32_le(&mut buf, off + 0x54, 0x0f); // rx_chain_mask_5g
                                                  // he_cap_phy_info_5g[0]: byte0=0x0c (HE_PHY_CAP0: 40/80MHz + 160MHz in 5G — mandatory when HT 40MHz enabled!),
                                                  // byte1=0x20 (LDPC), byte2=0x02 (UL_MU_FULL_MIMO).
        write_u32_le(&mut buf, off + 0x64, 0x0002_200c);
        write_u32_le(&mut buf, off + 0xc4, 0); // lmac_id
        write_u32_le(&mut buf, off + 0xe0, 5180); // low_5ghz_chan_freq
        write_u32_le(&mut buf, off + 0xe4, 5825); // high_5ghz_chan_freq
        off += 236;

        // PHY 1: 2.4 GHz (pdev_id=2, phy_id=1, lmac_id=1)
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_MAC_PHY_CAPABILITIES, 236));
        off += 4;
        write_u32_le(&mut buf, off + 0x00, 1); // hw_mode_id
        write_u32_le(&mut buf, off + 0x04, 2); // pdev_id (1-based)
        write_u32_le(&mut buf, off + 0x08, 1); // phy_id (0-based)
        write_u32_le(&mut buf, off + 0x10, 1); // supported_bands = WMI_HOST_WLAN_2G_CAP
        write_u32_le(&mut buf, off + 0x18, 1); // max_bw_supported_2g (40 MHz)
        write_u32_le(&mut buf, off + 0x1c, 0x0000_3043); // ht_cap_info_2g (ENABLED|HT20_SGI|LDPC|RX/TX_LDPC)
        write_u32_le(&mut buf, off + 0x28, 0x0801_0009); // he_cap_info_2g[0] (HTC_HE | TWT_RESP | BSR | OM_CTRL)
        write_u32_le(&mut buf, off + 0x2c, 0xffaa_ffaa); // he_supp_mcs_2g
        write_u32_le(&mut buf, off + 0x30, 0x0f); // tx_chain_mask_2g
        write_u32_le(&mut buf, off + 0x34, 0x0f); // rx_chain_mask_2g
                                                  // he_cap_phy_info_2g[0]: byte0=0x02 (HE_PHY_CAP0: 40MHz in 2G — mandatory when HT 40MHz enabled!),
                                                  // byte1=0x20 (LDPC).
        write_u32_le(&mut buf, off + 0x58, 0x0000_2002);
        write_u32_le(&mut buf, off + 0xc4, 1); // lmac_id
        write_u32_le(&mut buf, off + 0xd8, 2412); // low_2ghz_chan_freq
        write_u32_le(&mut buf, off + 0xdc, 2472); // high_2ghz_chan_freq
        off += 236;

        // 5. Tag 0x0214 (WMI_TAG_SOC_HAL_REG_CAPABILITIES), len = 4
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_SOC_HAL_REG_CAPABILITIES, 4));
        off += 4;
        write_u32_le(&mut buf, off, 2); // num_phy = 2
        off += 4;

        // 6. Tag 0x0012 (WMI_TAG_ARRAY_STRUCT #3: ext_hal_reg_caps), len = 2 * 44 = 88
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_ARRAY_STRUCT, 88));
        off += 4;

        // ext_hal_reg_caps[0]: PHY 0 (5 GHz, < 5935 so 6 GHz stays disabled)
        write_u32_le(
            &mut buf,
            off + 0x00,
            tlv_hdr(WMI_TAG_HAL_REG_CAPABILITIES_EXT, 40),
        );
        write_u32_le(&mut buf, off + 0x04, 0); // phy_id = 0
        write_u32_le(&mut buf, off + 0x24, 5180); // low_5ghz_chan
        write_u32_le(&mut buf, off + 0x28, 5825); // high_5ghz_chan
        off += 44;

        // ext_hal_reg_caps[1]: PHY 1 (2.4 GHz)
        write_u32_le(
            &mut buf,
            off + 0x00,
            tlv_hdr(WMI_TAG_HAL_REG_CAPABILITIES_EXT, 40),
        );
        write_u32_le(&mut buf, off + 0x04, 1); // phy_id = 1
        write_u32_le(&mut buf, off + 0x1c, 2412); // low_2ghz_chan
        write_u32_le(&mut buf, off + 0x20, 2472); // high_2ghz_chan

        let _ = self.send_t2h_reliable(ce_dma, CE_WMI_T2H, &buf);
    }

    /// Emit `WMI_READY_EVENTID (0x0000_0002)` (96 bytes total) on `CE2` (`eid=2`).
    fn send_wmi_ready(&mut self, ce_dma: &mut CeDmaEngine) {
        let mut buf = [0u8; WMI_READY_TOTAL_LEN];
        write_htc_hdr(&mut buf, EP_WMI0, WMI_READY_TOTAL_LEN - HTC_HDR_SIZE);
        write_u32_le(&mut buf, 8, WMI_READY_EVENTID);

        // TLV 1: WMI_TAG_READY_EVENT (0x0023), len = 60
        let mut off = 12usize;
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_READY_EVENT, 60));
        off += 4;
        // Base unicast locally-administered MAC `02:80:74:52:55:53` + 2B pad
        buf[off + 0x18..off + 0x20].copy_from_slice(&[0x02, 0x80, 0x74, 0x52, 0x55, 0x53, 0, 0]);
        write_u32_le(&mut buf, off + 0x20, 0); // status = WMI_FW_STAUS_SUCCESS
        write_u32_le(&mut buf, off + 0x24, 0); // num_dscp_table
        write_u32_le(&mut buf, off + 0x28, 2); // num_extra_mac_addr
        write_u32_le(&mut buf, off + 0x2c, MAX_PEERS as u32); // num_total_peers (matches table cap)
        write_u32_le(&mut buf, off + 0x30, 0); // num_extra_peers
        write_u32_le(&mut buf, off + 0x34, 4096); // max_ast_index
        write_u32_le(&mut buf, off + 0x38, 0); // pktlog_defs_checksum
        off += 60;

        // TLV 2: WMI_TAG_ARRAY_FIXED_STRUCT (0x0013), len = 16 (2 x 8B extra MACs)
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_ARRAY_FIXED_STRUCT, 16));
        off += 4;
        buf[off..off + 8].copy_from_slice(&[0x02, 0x80, 0x74, 0x52, 0x55, 0x54, 0, 0]);
        buf[off + 8..off + 16].copy_from_slice(&[0x02, 0x80, 0x74, 0x52, 0x55, 0x55, 0, 0]);

        let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, EP_WMI0, &buf);
    }

    /// Emit `WMI_REG_CHAN_LIST_CC_EVENTID (0x0003_a001)` (`140` or `156` bytes total) on `CE2`
    /// (`eid=2`) for `phy_id` (`0` = 5 GHz, `1` = 2.4 GHz), reflecting the active dynamic
    /// `self.regdomain_2g` rules plus full non-DFS 5 GHz 160 MHz + UNII-3 rules.
    fn send_wmi_reg_chan_list_cc(&mut self, ce_dma: &mut CeDmaEngine, phy_id: u32) {
        let rd = self.regdomain_2g;
        let mut rules_2g = [WmiRegRule2g {
            start_freq_mhz: 2402,
            end_freq_mhz: 2472,
            max_bw_mhz: 40,
            max_eirp_dbm: 30,
            flags: 0,
        }; 2];
        let num_2g_rules = rd.wmi_reg_rules_2g(&mut rules_2g);
        let total_rules = num_2g_rules + 3;
        let total_len = HTC_HDR_SIZE + 4 + 60 + 4 + total_rules * 16;

        // 8B HTC + 4B WMI + (4+56)B tag 0x0261 + 4B tag 0x0012 + (4|5)*(4+12)B tag 0x0262
        let mut buf = [0u8; HTC_HDR_SIZE + 4 + 60 + 4 + 5 * 16];
        write_htc_hdr(&mut buf, EP_WMI0, total_len - HTC_HDR_SIZE);
        write_u32_le(&mut buf, 8, WMI_REG_CHAN_LIST_CC_EVENTID);

        let alpha2_u32 = u32::from(rd.alpha2[0]) | (u32::from(rd.alpha2[1]) << 8);
        let (country_id, domain_code) = match rd.region {
            RegdomainRegion::UsFcc => (840u32, REGDMN_FCC_2G),
            RegdomainRegion::Cn => (156u32, REGDMN_CN_2G),
            RegdomainRegion::EuEtsi => (276u32, REGDMN_ETSI_2G),
            RegdomainRegion::JpMkk => (392u32, REGDMN_MKK_2G),
            RegdomainRegion::World => (0u32, REGDMN_WORLD_2G),
        };

        // TLV 1: WMI_TAG_REG_CHAN_LIST_CC_EVENT (0x0261), len = 56
        let mut off = 12usize;
        write_u32_le(&mut buf, off, tlv_hdr(WMI_TAG_REG_CHAN_LIST_CC_EVENT, 56));
        off += 4;
        write_u32_le(&mut buf, off + 0x00, 0); // status_code = PASS
        write_u32_le(&mut buf, off + 0x04, phy_id); // phy_id (0 or 1)
        write_u32_le(&mut buf, off + 0x08, alpha2_u32);
        write_u32_le(&mut buf, off + 0x0c, 2); // num_phy = 2
        write_u32_le(&mut buf, off + 0x10, country_id);
        write_u32_le(&mut buf, off + 0x14, domain_code);
        write_u32_le(&mut buf, off + 0x18, rd.dfs_region);
        write_u32_le(&mut buf, off + 0x1c, 0); // phybitmap
        write_u32_le(&mut buf, off + 0x20, 5); // min_bw_2g
        write_u32_le(&mut buf, off + 0x24, 40); // max_bw_2g
        write_u32_le(&mut buf, off + 0x28, 5); // min_bw_5g
        write_u32_le(&mut buf, off + 0x2c, 160); // max_bw_5g
        write_u32_le(&mut buf, off + 0x30, num_2g_rules as u32);
        write_u32_le(&mut buf, off + 0x34, 3); // num_5g_reg_rules = 3
        off += 56;

        // TLV 2: WMI_TAG_ARRAY_STRUCT (0x0012), len = total_rules * 16
        write_u32_le(
            &mut buf,
            off,
            tlv_hdr(WMI_TAG_ARRAY_STRUCT, (total_rules * 16) as u16),
        );
        off += 4;

        let mut r2 = 0usize;
        while r2 < num_2g_rules {
            let rule = rules_2g[r2];
            write_u32_le(&mut buf, off + 0x00, tlv_hdr(WMI_TAG_REG_RULE, 12));
            write_u32_le(
                &mut buf,
                off + 0x04,
                (u32::from(rule.end_freq_mhz) << 16) | u32::from(rule.start_freq_mhz),
            );
            write_u32_le(
                &mut buf,
                off + 0x08,
                (6u32 << 24) | (u32::from(rule.max_eirp_dbm) << 16) | u32::from(rule.max_bw_mhz),
            );
            write_u32_le(&mut buf, off + 0x0c, rule.flags);
            off += 16;
            r2 += 1;
        }

        // 5G Rule 0 (UNII-1 + UNII-2A): 5170..5330 MHz, max_bw=160, reg_pwr=30 dBm, ant_gain=6, flags=0
        write_u32_le(&mut buf, off + 0x00, tlv_hdr(WMI_TAG_REG_RULE, 12));
        write_u32_le(&mut buf, off + 0x04, (5330u32 << 16) | 5170u32);
        write_u32_le(&mut buf, off + 0x08, (6u32 << 24) | (30u32 << 16) | 160u32);
        write_u32_le(&mut buf, off + 0x0c, 0);
        off += 16;

        // 5G Rule 1 (UNII-2C): 5490..5730 MHz, max_bw=160, reg_pwr=30 dBm, ant_gain=6, flags=0
        write_u32_le(&mut buf, off + 0x00, tlv_hdr(WMI_TAG_REG_RULE, 12));
        write_u32_le(&mut buf, off + 0x04, (5730u32 << 16) | 5490u32);
        write_u32_le(&mut buf, off + 0x08, (6u32 << 24) | (30u32 << 16) | 160u32);
        write_u32_le(&mut buf, off + 0x0c, 0);
        off += 16;

        // 5G Rule 2 (UNII-3): 5735..5835 MHz, max_bw=80, reg_pwr=30 dBm, ant_gain=6, flags=0
        write_u32_le(&mut buf, off + 0x00, tlv_hdr(WMI_TAG_REG_RULE, 12));
        write_u32_le(&mut buf, off + 0x04, (5835u32 << 16) | 5735u32);
        write_u32_le(&mut buf, off + 0x08, (6u32 << 24) | (30u32 << 16) | 80u32);
        write_u32_le(&mut buf, off + 0x0c, 0);

        let _ = self.send_t2h_reliable(ce_dma, CE_WMI_T2H, &buf[..total_len]);
    }

    /// Emit `WMI_MGMT_RX_EVENTID (0x0000_7001)` (`tag 0x002c` 68 B + `tag 0x0011` raw 802.11 frame)
    /// on `CE2` (`eid = EP_WMI0`), verified from `q6_fw.elf` (`0x4b135e68..0x4b136324`).
    fn send_wmi_mgmt_rx(
        &self,
        ce_dma: &mut CeDmaEngine,
        meta: &radio_hw::OtaRxMgmtMeta,
        frame: &[u8],
    ) -> bool {
        let Some(frame) = frame.get(..meta.frame_len) else {
            return false;
        };
        #[cfg(feature = "ipq8074")]
        if let Some(protection) = meta.protection {
            let Some(peer) = self.peers.iter().find(|peer| {
                peer.active
                    && peer.sw_peer_id == protection.sw_peer_id
                    && peer.pdev_id == meta.header.pdev_id
                    && peer.port.pmf_active()
            }) else {
                return false;
            };
            let Some(vdev) = self.vdevs.get(usize::from(peer.vdev_id)) else {
                return false;
            };
            let bssid = if vdev.is_ap { vdev.mac } else { peer.mac };
            if !vdev.active
                || !vdev.up
                || vdev.pdev_id != peer.pdev_id
                || frame.get(4..10) != Some(vdev.mac.as_slice())
                || frame.get(10..16) != Some(peer.mac.as_slice())
                || frame.get(16..22) != Some(bssid.as_slice())
                || !radio_hw::accept_protected_mgmt_rx(protection, peer.vdev_id, peer.mac)
            {
                return false;
            }
        }
        let mut buf = [0u8; CE_BUF_SIZE];
        let Some(tlv_len) = meta
            .header
            .encode_linux_rx_tlvs(frame, &mut buf[HTC_HDR_SIZE + 4..])
        else {
            return false;
        };
        write_htc_hdr(&mut buf, EP_WMI0, 4 + tlv_len);
        write_u32_le(&mut buf, 8, WMI_MGMT_RX_EVENTID);
        ce_dma.send_t2h(CE_WMI_T2H, &buf[..HTC_HDR_SIZE + 4 + tlv_len])
    }

    /// Emit `WMI_MGMT_TX_COMPLETION_EVENTID (0x0000_7006)` (`tag 0x01a7`, len 20) on `CE2`.
    #[allow(clippy::too_many_arguments)]
    fn send_wmi_mgmt_tx_completion(
        &mut self,
        ce_dma: &mut CeDmaEngine,
        reply_eid: u8,
        desc_id: u32,
        status: u32,
        pdev_id: u32,
        ppdu_id: u32,
        ack_rssi: u32,
    ) {
        let mut compl = [0u8; HTC_HDR_SIZE + 4 + 4 + 20];
        write_htc_hdr_full(&mut compl, reply_eid);
        write_u32_le(&mut compl, 8, WMI_MGMT_TX_COMPLETION_EVENTID);
        write_u32_le(&mut compl, 12, tlv_hdr(WMI_TAG_MGMT_TX_COMPL_EVENT, 20));
        write_u32_le(&mut compl, 16, desc_id);
        write_u32_le(&mut compl, 20, status);
        write_u32_le(&mut compl, 24, pdev_id);
        write_u32_le(&mut compl, 28, ppdu_id);
        write_u32_le(&mut compl, 32, ack_rssi);
        let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &compl);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_scan_event(
        &mut self,
        ce_dma: &mut CeDmaEngine,
        reply_eid: u8,
        event_type: u32,
        reason: u32,
        scan_freq: u32,
        scan_req_id: u32,
        scan_id: u32,
        vdev_id: u32,
        pdev_id: u32,
    ) {
        let mut ev = [0u8; HTC_HDR_SIZE + 4 + 4 + 36];
        write_htc_hdr_full(&mut ev, reply_eid);
        write_u32_le(&mut ev, 8, WMI_SCAN_EVENTID);
        write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_SCAN_EVENT, 36));
        write_u32_le(&mut ev, 16, event_type);
        write_u32_le(&mut ev, 20, reason);
        write_u32_le(&mut ev, 24, scan_freq);
        write_u32_le(&mut ev, 28, scan_req_id);
        write_u32_le(&mut ev, 32, scan_id);
        write_u32_le(&mut ev, 36, vdev_id);
        write_u32_le(&mut ev, 40, 0); // tsf
        write_u32_le(&mut ev, 44, pdev_id);
        write_u32_le(&mut ev, 48, 0);
        let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
    }

    /// Handle incoming WMI-TLV commands on `CE3`, `CE7`, or `CE9`.
    fn handle_wmi_cmd(&mut self, ce_dma: &mut CeDmaEngine, pkt: &[u8]) {
        if pkt.len() < HTC_HDR_SIZE + 4 {
            return;
        }
        let htc_info = read_u32_le(pkt, 0);
        let rx_eid = (htc_info & 0xff) as u8;
        let htc_flags = ((htc_info >> 8) & 0xff) as u8;
        let reply_eid = if rx_eid >= EP_WMI0 && rx_eid <= EP_WMI2 {
            rx_eid
        } else {
            EP_WMI0
        };
        if (reply_eid as usize) < self.pending_credits.len() {
            self.pending_credits[reply_eid as usize] =
                self.pending_credits[reply_eid as usize].saturating_add(1);
        }
        let need_credit_update = (htc_flags & HTC_FLAG_NEED_CREDIT_UPDATE) != 0;
        let payload_len = ((htc_info >> 16) & 0xffff) as usize;
        let payload_end = HTC_HDR_SIZE.saturating_add(payload_len).min(pkt.len());
        if payload_end < HTC_HDR_SIZE + 4 {
            return;
        }
        let wmi = &pkt[HTC_HDR_SIZE..payload_end];
        let cmd_id = read_u32_le(wmi, 0) & 0x00ff_ffff;
        let tlv_stream: &[u8] = if wmi.len() >= 4 { &wmi[4..] } else { &[] };
        let first_tlv_body: &[u8] = if wmi.len() >= 8 { &wmi[8..] } else { &[] };

        match cmd_id {
            WMI_INIT_CMDID => {
                self.send_wmi_ready(ce_dma);
                self.send_wmi_reg_chan_list_cc(ce_dma, 0);
                self.send_wmi_reg_chan_list_cc(ce_dma, 1);
                self.wmi_ready_sent = true;
                self.diag_flags |= 1 << 8;
                mailbox::set_wmi_ready(1);
            }
            WMI_VDEV_CREATE_CMDID => {
                if first_tlv_body.len() >= 32
                    && read_u32_le(first_tlv_body, 0) < self.vdevs.len() as u32
                {
                    let vdev_id = read_u32_le(first_tlv_body, 0);
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&first_tlv_body[12..18]);
                    let pdev_id = read_u32_le(first_tlv_body, 24);
                    let idx = vdev_id as usize;
                    self.vdevs[idx] = VdevRecord {
                        active: true,
                        up: false,
                        is_ap: read_u32_le(first_tlv_body, 4) == 1,
                        pdev_id: if pdev_id == 0 { 1 } else { pdev_id },
                        chan_freq_mhz: 0,
                        chan_bw_mhz: 20,
                        mac,
                    };
                }
            }
            WMI_PDEV_SET_REGDOMAIN_CMDID => {
                if let Some(cmd) = parse_linux_pdev_set_regdomain(tlv_stream) {
                    self.regdomain_2g = Regdomain2g::from_wmi_regdomain(&cmd);
                    let phy_id = if cmd.pdev_id == 2 { 1 } else { 0 };
                    self.send_wmi_reg_chan_list_cc(ce_dma, phy_id);
                }
            }
            WMI_SET_CURRENT_COUNTRY_CMDID => {
                if let Some(cmd) = parse_linux_set_current_country(tlv_stream) {
                    self.regdomain_2g = Regdomain2g::from_alpha2(cmd.alpha2);
                    let phy_id = if cmd.pdev_id == 2 { 1 } else { 0 };
                    self.send_wmi_reg_chan_list_cc(ce_dma, phy_id);
                }
            }
            WMI_SET_INIT_COUNTRY_CMDID => {
                if let Some(cmd) = parse_linux_init_country(tlv_stream) {
                    self.regdomain_2g = Regdomain2g::from_init_country(&cmd);
                    let phy_id = if cmd.pdev_id == 2 { 1 } else { 0 };
                    self.send_wmi_reg_chan_list_cc(ce_dma, phy_id);
                }
            }
            WMI_PDEV_SET_PARAM_CMDID => {
                if let Some(p) = parse_linux_pdev_set_param(tlv_stream) {
                    let pdev_id = if p.pdev_id != 0 {
                        p.pdev_id
                    } else if reply_eid == EP_WMI1 {
                        2
                    } else {
                        1
                    };
                    radio_hw::on_pdev_set_param(pdev_id, p.param_id, p.param_value);
                }
            }
            WMI_PDEV_SET_WMM_PARAMS_CMDID => {
                if let Some(wmm) = parse_linux_pdev_wmm_params(tlv_stream) {
                    let pdev_id = if wmm.pdev_id != 0 {
                        wmm.pdev_id
                    } else if reply_eid == EP_WMI1 {
                        2
                    } else {
                        1
                    };
                    radio_hw::on_wmm_params(pdev_id, wmm.ac);
                }
            }
            WMI_VDEV_SET_PARAM_CMDID => {
                if let Some(vp) = parse_linux_vdev_set_param(tlv_stream) {
                    if usize::from(vp.vdev_id) < self.vdevs.len() {
                        let (pdev_id, _) = self.vdev_pdev_and_mac(u32::from(vp.vdev_id), reply_eid);
                        radio_hw::on_vdev_set_param(
                            pdev_id,
                            vp.vdev_id,
                            vp.param_id,
                            vp.param_value,
                        );
                    }
                }
            }
            WMI_VDEV_SET_WMM_PARAMS_CMDID => {
                if let Some(wmm) = parse_linux_vdev_wmm_params(tlv_stream) {
                    if usize::from(wmm.vdev_id) < self.vdevs.len() {
                        let (pdev_id, _) =
                            self.vdev_pdev_and_mac(u32::from(wmm.vdev_id), reply_eid);
                        radio_hw::on_wmm_params(pdev_id, wmm.ac);
                    }
                }
            }
            WMI_VDEV_START_REQUEST_CMDID | WMI_VDEV_RESTART_REQUEST_CMDID => {
                let is_restart = cmd_id == WMI_VDEV_RESTART_REQUEST_CMDID;
                let vdev_id = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0
                };
                let requestor_id = if first_tlv_body.len() >= 8 {
                    read_u32_le(first_tlv_body, 4)
                } else {
                    0
                };
                let bcn_intval = if first_tlv_body.len() >= 12 {
                    read_u32_le(first_tlv_body, 8)
                } else {
                    100
                };
                let dtim_period = if first_tlv_body.len() >= 16 {
                    read_u32_le(first_tlv_body, 12)
                } else {
                    0
                };

                // TLV 2 (`WMI_TAG_CHANNEL`, 0x0050) begins at offset 0x6c from `tlv_stream` start:
                // `+0x70 = mhz`, `+0x74 = band_center_freq1`, `+0x78 = band_center_freq2`,
                // `+0x7c = info ([5:0] = enum wmi_phy_mode)`.
                let channel = if tlv_stream.len() >= 0x80 {
                    let mhz = read_u32_le(tlv_stream, 0x70) as u16;
                    let center1 = read_u32_le(tlv_stream, 0x74) as u16;
                    let center2 = read_u32_le(tlv_stream, 0x78) as u16;
                    let info = read_u32_le(tlv_stream, 0x7c);
                    let bw = Self::wmi_chan_mode_to_bw_mhz(info & 0x3f);
                    let tune_freq = Self::wmi_chan_tune_freq_mhz(mhz, center1, center2, bw);
                    radio_hw::VdevChannel {
                        primary_mhz: mhz,
                        tune_mhz: tune_freq,
                        width_mhz: bw,
                    }
                } else {
                    radio_hw::VdevChannel {
                        primary_mhz: 0,
                        tune_mhz: 0,
                        width_mhz: 20,
                    }
                };

                let (pdev_id, vdev_mac) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                let idx = (vdev_id as usize) & 0x0f;
                if (vdev_id as usize) < self.vdevs.len() {
                    self.vdevs[idx].chan_freq_mhz = channel.tune_mhz;
                    self.vdevs[idx].chan_bw_mhz = channel.width_mhz;
                }
                if (1..=255).contains(&dtim_period) && (vdev_id as usize) < self.vdevs.len() {
                    radio_hw::on_vdev_set_param(
                        pdev_id,
                        vdev_id as u8,
                        linux_vdev_param::DTIM_PERIOD,
                        dtim_period,
                    );
                }
                // Live bug fix (#21/#22): Do NOT re-run RX-only PHY INI (which mutes the TX PA!)
                // when a secondary VAP starts on the SAME channel as an already-UP live sibling VAP!
                let sibling_live_same_chan = !is_restart
                    && self.has_other_up_vdev_same_channel(
                        pdev_id,
                        idx,
                        channel.tune_mhz,
                        channel.width_mhz,
                    );
                if !sibling_live_same_chan {
                    Self::dispatch_vdev_start(
                        ce_dma, reply_eid, pdev_id, vdev_id, channel, bcn_intval, vdev_mac,
                    );
                }

                // `wmi_tlv_policies[0x28]` in Linux 7.3.9 `ath11k.ko` enforces `min_len == 40` bytes (`10 * u32`).
                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 40];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_VDEV_START_RESP_EVENTID);
                write_u32_le(
                    &mut resp,
                    12,
                    tlv_hdr(WMI_TAG_VDEV_START_RESPONSE_EVENT, 40),
                );
                write_u32_le(&mut resp, 16, vdev_id);
                write_u32_le(&mut resp, 20, requestor_id);
                write_u32_le(&mut resp, 24, if is_restart { 1 } else { 0 });
                write_u32_le(&mut resp, 28, 0); // status = OK
                write_u32_le(&mut resp, 32, 0x0f); // chain_mask
                write_u32_le(&mut resp, 36, 0); // smps_mode
                write_u32_le(&mut resp, 40, if pdev_id > 0 { pdev_id - 1 } else { 0 }); // mac_id
                write_u32_le(&mut resp, 44, 4); // cfgd_tx_streams
                write_u32_le(&mut resp, 48, 4); // cfgd_rx_streams
                write_u32_le(&mut resp, 52, 30); // max_allowed_tx_power (dBm)
                let _ = self.send_vdev_start_resp(ce_dma, reply_eid, pdev_id, &resp);
            }
            WMI_VDEV_UP_CMDID => {
                if first_tlv_body.len() >= 14
                    && read_u32_le(first_tlv_body, 0) < self.vdevs.len() as u32
                {
                    let vdev_id = read_u32_le(first_tlv_body, 0);
                    let mut bssid = [0u8; 6];
                    bssid.copy_from_slice(&first_tlv_body[8..14]);
                    let (pdev_id, vdev_mac) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                    let idx = vdev_id as usize;
                    self.vdevs[idx].active = true;
                    self.vdevs[idx].up = true;
                    self.vdevs[idx].pdev_id = pdev_id;
                    Self::dispatch_vdev_up(
                        ce_dma,
                        reply_eid,
                        pdev_id,
                        vdev_mac,
                        bssid,
                        self.vdevs[idx].is_ap,
                    );
                }
            }
            WMI_BCN_TMPL_CMDID => {
                if let Some((vdev_id, frame)) =
                    ath11k_ipq_fw::wmi::parse_linux_beacon_template(tlv_stream)
                {
                    let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                    radio_hw::on_bcn_tmpl(pdev_id, vdev_id, frame);
                }
            }
            WMI_MGMT_TX_SEND_CMDID => {
                // TLV 1 (`0x01a6`, typically 4+32B = 36B): vdev_id +0x04, desc_id +0x08,
                //   chanfreq +0x0c, paddr_lo +0x10, paddr_hi +0x14, frame_len +0x18, buf_len +0x1c.
                // TLV 2 (`0x0011`): inline preview bytes (`<= 64` B), located dynamically by
                //   walking TLV 1's header length so variable TLV 1 sizes never shift the payload.
                // Full 802.11 mgmt frames (180-400 B Probe Resp / Assoc Resp / EAPOL) reside in Host
                // DDR at `paddr_lo` (`frame_len` bytes) and MUST be copied out before completion!
                let vdev_id = if tlv_stream.len() >= 0x08 {
                    read_u32_le(tlv_stream, 0x04)
                } else {
                    0
                };
                let desc_id = if tlv_stream.len() >= 0x0c {
                    read_u32_le(tlv_stream, 0x08)
                } else {
                    0
                };
                let paddr_lo = if tlv_stream.len() >= 0x14 {
                    read_u32_le(tlv_stream, 0x10)
                } else {
                    0
                };
                let paddr_hi = if tlv_stream.len() >= 0x18 {
                    read_u32_le(tlv_stream, 0x14)
                } else {
                    0
                };
                let frame_len = if tlv_stream.len() >= 0x1c {
                    read_u32_le(tlv_stream, 0x18) as usize
                } else {
                    0
                };
                let hdr_buf_len = if tlv_stream.len() >= 0x20 {
                    read_u32_le(tlv_stream, 0x1c) as usize
                } else {
                    0
                };
                let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);

                let fixed_len = if tlv_stream.len() >= 4 {
                    (read_u32_le(tlv_stream, 0) & 0xffff) as usize
                } else {
                    0
                };
                let mut inline_bytes: &[u8] = &[];
                let array_offset = 4 + ((fixed_len + 3) & !3);
                if array_offset + 4 <= tlv_stream.len() {
                    let header = read_u32_le(tlv_stream, array_offset);
                    let len = (header & 0xffff) as usize;
                    let body = array_offset + 4;
                    if (header >> 16) as u16 == WMI_TAG_ARRAY_BYTE
                        && hdr_buf_len <= len
                        && body + len <= tlv_stream.len()
                    {
                        inline_bytes = &tlv_stream[body..body + hdr_buf_len];
                    }
                }
                let mut deferred_hw_comp = false;
                let protected = inline_bytes.get(1).is_some_and(|fc| fc & 0x40 != 0);
                let pmf_peer = if protected {
                    self.protected_mgmt_peer(vdev_id, inline_bytes)
                } else {
                    None
                };
                if vdev_id < self.vdevs.len() as u32
                    && (!protected || pmf_peer.is_some())
                    && fixed_len >= 28
                    && fixed_len + 4 <= tlv_stream.len()
                    && frame_len >= 24
                {
                    deferred_hw_comp = radio_hw::on_mgmt_tx(
                        pdev_id,
                        vdev_id,
                        desc_id,
                        reply_eid,
                        paddr_lo,
                        paddr_hi,
                        frame_len,
                        inline_bytes,
                        pmf_peer,
                    );
                }

                // Stage C must report a rejected submission as DISCARD to mac80211.
                if !deferred_hw_comp {
                    let status =
                        u32::from(protected || cfg!(feature = "experimental_ota_tx_1chain"));
                    self.send_wmi_mgmt_tx_completion(
                        ce_dma, reply_eid, desc_id, status, pdev_id, 0, 0,
                    );
                }
            }
            WMI_VDEV_STOP_CMDID
                if first_tlv_body.len() >= 4
                    && read_u32_le(first_tlv_body, 0) < self.vdevs.len() as u32 =>
            {
                let vdev_id = read_u32_le(first_tlv_body, 0);
                let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                let idx = vdev_id as usize;
                let was_up = self.vdevs[idx].up;
                self.vdevs[idx].up = false;
                if !self.has_other_up_vdev_on_pdev(pdev_id, idx) {
                    if was_up {
                        radio_hw::on_vdev_stop(pdev_id, vdev_id);
                    }
                } else {
                    radio_hw::on_secondary_vdev_stop(pdev_id, vdev_id);
                }
                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 4];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_VDEV_STOPPED_EVENTID);
                write_u32_le(&mut resp, 12, tlv_hdr(WMI_TAG_VDEV_STOPPED_EVENT, 4));
                write_u32_le(&mut resp, 16, vdev_id);
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &resp);
            }
            WMI_VDEV_DOWN_CMDID => {
                if let Some(vdev_u8) = parse_linux_vdev_down(tlv_stream) {
                    let vdev_id = u32::from(vdev_u8);
                    let idx = usize::from(vdev_u8);
                    if idx < self.vdevs.len() {
                        let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                        let was_up = self.vdevs[idx].up;
                        self.vdevs[idx].up = false;
                        if !self.has_other_up_vdev_on_pdev(pdev_id, idx) {
                            if was_up {
                                radio_hw::on_vdev_stop(pdev_id, vdev_id);
                            }
                        } else {
                            radio_hw::on_secondary_vdev_stop(pdev_id, vdev_id);
                        }
                    }
                }
            }
            WMI_VDEV_DELETE_CMDID
                if first_tlv_body.len() >= 4
                    && read_u32_le(first_tlv_body, 0) < self.vdevs.len() as u32 =>
            {
                let vdev_id = read_u32_le(first_tlv_body, 0);
                let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                let idx = vdev_id as usize;
                let was_up = self.vdevs[idx].up;
                #[cfg(feature = "ipq8074")]
                radio_hw::clear_vdev_group_key(pdev_id, vdev_id);
                self.vdevs[idx].up = false;
                self.vdevs[idx].active = false;
                if !self.has_other_up_vdev_on_pdev(pdev_id, idx) {
                    if was_up {
                        radio_hw::on_vdev_stop(pdev_id, vdev_id);
                    }
                } else {
                    radio_hw::on_secondary_vdev_stop(pdev_id, vdev_id);
                }

                // Purge any orphaned peers still attached to this vdev so peer slots never leak.
                let vdev_u8 = (vdev_id & 0xff) as u8;
                let mut p_idx = 0usize;
                while p_idx < self.peers.len() {
                    if self.peers[p_idx].active && self.peers[p_idx].vdev_id == vdev_u8 {
                        self.remove_peer(ce_dma, p_idx);
                    }
                    p_idx += 1;
                }

                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 4];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_VDEV_DELETE_RESP_EVENTID);
                write_u32_le(&mut resp, 12, tlv_hdr(WMI_TAG_VDEV_DELETE_RESP_EVENT, 4));
                write_u32_le(&mut resp, 16, vdev_id);
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &resp);
            }
            WMI_VDEV_INSTALL_KEY_CMDID => {
                let vdev_id = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0
                };
                let mut peer_mac = [0u8; 8];
                if first_tlv_body.len() >= 12 {
                    peer_mac.copy_from_slice(&first_tlv_body[4..12]);
                }
                let key_ix = if first_tlv_body.len() >= 16 {
                    read_u32_le(first_tlv_body, 12)
                } else {
                    0
                };
                let key_flags = if first_tlv_body.len() >= 20 {
                    read_u32_le(first_tlv_body, 16)
                } else {
                    0
                };
                let installed = ath11k_ipq_fw::wmi::parse_linux_key_install(tlv_stream)
                    .is_some_and(|request| self.install_peer_key(request));

                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 24];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID);
                write_u32_le(
                    &mut resp,
                    12,
                    tlv_hdr(WMI_TAG_VDEV_INSTALL_KEY_COMPLETE_EVENT, 24),
                );
                write_u32_le(&mut resp, 16, vdev_id);
                resp[20..28].copy_from_slice(&peer_mac);
                write_u32_le(&mut resp, 28, key_ix);
                write_u32_le(&mut resp, 32, key_flags);
                write_u32_le(&mut resp, 36, u32::from(!installed));
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &resp);
            }
            WMI_PEER_CREATE_CMDID
                if first_tlv_body.len() >= 12
                    && read_u32_le(first_tlv_body, 0) < self.vdevs.len() as u32
                    && self.vdevs[read_u32_le(first_tlv_body, 0) as usize].active =>
            {
                let vdev_id = read_u32_le(first_tlv_body, 0);
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&first_tlv_body[4..10]);
                let existing = self.lookup_peer_id(vdev_id as u8, mac);
                let Some(peer_id) = existing.or_else(|| self.alloc_peer_id()) else {
                    self.maybe_flush_credits(ce_dma, CE_WMI_T2H, reply_eid, true);
                    return;
                };
                let hw_peer_id = peer_id - 1;
                if existing.is_none() {
                    let (pdev_id, local_mac) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                    if !radio_hw::on_peer_create(
                        pdev_id,
                        vdev_id as u8,
                        peer_id,
                        hw_peer_id,
                        mac,
                        local_mac == mac,
                    ) {
                        self.maybe_flush_credits(ce_dma, CE_WMI_T2H, reply_eid, true);
                        return;
                    }
                    self.record_peer(pdev_id, vdev_id as u8, peer_id, hw_peer_id, mac);
                }

                let payload = ath11k_ipq_fw::htt::encode_peer_map2(
                    vdev_id as u8,
                    peer_id,
                    mac,
                    hw_peer_id,
                    PEER_AST_HASH,
                );
                let mut map2 = [0u8; HTC_HDR_SIZE + 20];
                write_htc_hdr_full(&mut map2, EP_HTT);
                map2[HTC_HDR_SIZE..].copy_from_slice(&payload);
                let _ = self.send_t2h_reliable(ce_dma, CE_HTC_HTT_T2H, &map2);
            }
            WMI_PEER_SET_PARAM_CMDID => {
                if let Some(pp) = parse_linux_peer_set_param(tlv_stream) {
                    if usize::from(pp.vdev_id) < self.vdevs.len() {
                        self.update_peer_param(pp.vdev_id, pp.mac, pp.param_id, pp.param_value);
                    }
                }
            }
            WMI_PEER_ASSOC_CMDID => {
                let Some(full) = parse_linux_peer_assoc_full(tlv_stream)
                    .filter(|full| self.associate_peer(full))
                else {
                    self.maybe_flush_credits(ce_dma, CE_WMI_T2H, reply_eid, true);
                    return;
                };
                let assoc = full.assoc;
                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 12];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_PEER_ASSOC_CONF_EVENTID);
                write_u32_le(&mut resp, 12, tlv_hdr(WMI_TAG_PEER_ASSOC_CONF_EVENT, 12));
                write_u32_le(&mut resp, 16, u32::from(assoc.vdev_id));
                resp[20..26].copy_from_slice(&assoc.mac);
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &resp);
            }
            WMI_PEER_REORDER_QUEUE_SETUP_CMDID => {
                if let Some(setup) = ath11k_ipq_fw::wmi::parse_linux_reorder_queue(tlv_stream) {
                    if let Some(peer_id) = self.lookup_peer_id(setup.vdev_id, setup.mac) {
                        radio_hw::on_peer_reorder_queue_setup(
                            u32::from(setup.vdev_id),
                            setup.mac,
                            peer_id,
                            setup.tid,
                            setup.queue_paddr,
                            setup.queue_number,
                        );
                    }
                }
            }
            WMI_PEER_REORDER_QUEUE_REMOVE_CMDID => {
                if let Some((vdev_id, mac, mask)) =
                    ath11k_ipq_fw::wmi::parse_linux_reorder_remove(tlv_stream)
                {
                    if let Some(peer_id) = self.lookup_peer_id(vdev_id, mac) {
                        radio_hw::on_peer_reorder_queue_remove(vdev_id, mac, peer_id, mask);
                    }
                }
            }
            WMI_PEER_DELETE_CMDID => {
                let vdev_id = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0
                };
                let mut peer_mac = [0u8; 8];
                if first_tlv_body.len() >= 12 {
                    peer_mac.copy_from_slice(&first_tlv_body[4..12]);
                }
                let mut mac6 = [0u8; 6];
                mac6.copy_from_slice(&peer_mac[0..6]);
                if let Some(slot) = self.peers.iter().position(|peer| {
                    peer.active && u32::from(peer.vdev_id) == vdev_id && peer.mac == mac6
                }) {
                    self.remove_peer(ce_dma, slot);
                }

                let mut resp = [0u8; HTC_HDR_SIZE + 4 + 4 + 12];
                write_htc_hdr_full(&mut resp, reply_eid);
                write_u32_le(&mut resp, 8, WMI_PEER_DELETE_RESP_EVENTID);
                write_u32_le(&mut resp, 12, tlv_hdr(WMI_TAG_PEER_DELETE_RESP_EVENT, 12));
                write_u32_le(&mut resp, 16, vdev_id);
                resp[20..28].copy_from_slice(&peer_mac);
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &resp);
            }
            WMI_START_SCAN_CMDID => {
                let scan_id = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0
                };
                let scan_req_id = if first_tlv_body.len() >= 8 {
                    read_u32_le(first_tlv_body, 4)
                } else {
                    0
                };
                let vdev_id = if first_tlv_body.len() >= 12 {
                    read_u32_le(first_tlv_body, 8)
                } else {
                    0
                };
                let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                let mut handled_2g = false;
                if pdev_id == 2 {
                    if let Some(cmd) = parse_linux_start_scan_cmd(tlv_stream) {
                        let home_freq = self
                            .vdevs
                            .get(vdev_id as usize)
                            .filter(|v| v.active && (2412..=2484).contains(&v.chan_freq_mhz))
                            .map(|v| v.chan_freq_mhz)
                            .unwrap_or(2412);
                        match self.scan_2g.start(&cmd, home_freq, &self.regdomain_2g) {
                            Ok(()) => {
                                self.scan_2g_reply_eid = reply_eid;
                                self.scan_2g_tick_div = 0;
                                if let ScanAction::EmitEvent(ev) = self.scan_2g.advance(0) {
                                    self.emit_scan_event(
                                        ce_dma,
                                        reply_eid,
                                        ev.event_type,
                                        ev.reason,
                                        u32::from(ev.channel_freq),
                                        ev.scan_req_id,
                                        ev.scan_id,
                                        ev.vdev_id,
                                        2,
                                    );
                                }
                            }
                            Err(ev) => {
                                self.emit_scan_event(
                                    ce_dma,
                                    reply_eid,
                                    ev.event_type,
                                    ev.reason,
                                    u32::from(ev.channel_freq),
                                    ev.scan_req_id,
                                    ev.scan_id,
                                    ev.vdev_id,
                                    2,
                                );
                            }
                        }
                        handled_2g = true;
                    }
                }
                if !handled_2g {
                    let mut scan_freq = if pdev_id == 2 { 2412 } else { 5180 };
                    let mut cur_off = 12usize;
                    while cur_off + 4 <= payload_end {
                        let th = read_u32_le(pkt, cur_off);
                        let tag = ((th >> 16) & 0xffff) as u16;
                        let len = (th & 0xffff) as usize;
                        let body_start = cur_off + 4;
                        let next_off = body_start.saturating_add((len + 3) & !3);
                        if tag == WMI_TAG_ARRAY_UINT32 && len >= 4 && body_start + 4 <= payload_end
                        {
                            let f = read_u32_le(pkt, body_start);
                            if (2412..=5900).contains(&f) {
                                scan_freq = f;
                            }
                            break;
                        }
                        if next_off <= cur_off {
                            break;
                        }
                        cur_off = next_off;
                    }
                    self.emit_scan_event(
                        ce_dma,
                        reply_eid,
                        0x1, // WMI_SCAN_EVENT_STARTED
                        0,
                        scan_freq,
                        scan_req_id,
                        scan_id,
                        vdev_id,
                        pdev_id,
                    );
                    let mut queued = false;
                    let mut ps_idx = 0usize;
                    while ps_idx < self.pending_scans.len() {
                        if !self.pending_scans[ps_idx].active
                            || self.pending_scans[ps_idx].vdev_id == vdev_id
                        {
                            self.pending_scans[ps_idx] = PendingScanComplete {
                                active: true,
                                ticks_left: SCAN_COMPLETE_DELAY_TICKS,
                                reply_eid,
                                scan_id,
                                scan_req_id,
                                vdev_id,
                                pdev_id,
                                scan_freq,
                            };
                            queued = true;
                            break;
                        }
                        ps_idx += 1;
                    }
                    if !queued {
                        self.emit_scan_event(
                            ce_dma,
                            reply_eid,
                            0x2,
                            0,
                            scan_freq,
                            scan_req_id,
                            scan_id,
                            vdev_id,
                            pdev_id,
                        );
                    }
                }
            }
            WMI_STOP_SCAN_CMDID => {
                let mut handled_2g = false;
                if let Some(stop_cmd) = parse_linux_stop_scan_cmd(tlv_stream) {
                    let (pdev_id, _) = self.vdev_pdev_and_mac(stop_cmd.vdev_id, reply_eid);
                    if pdev_id == 2 && self.scan_2g.is_active() {
                        let target_id = if stop_cmd.scan_id != 0 {
                            Some(stop_cmd.scan_id)
                        } else {
                            None
                        };
                        if self.scan_2g.cancel(target_id) {
                            let mut drain = 0usize;
                            while drain < 6 && self.scan_2g.is_active() {
                                match self.scan_2g.advance(0) {
                                    ScanAction::None => break,
                                    ScanAction::EmitEvent(ev) => {
                                        self.emit_scan_event(
                                            ce_dma,
                                            reply_eid,
                                            ev.event_type,
                                            ev.reason,
                                            u32::from(ev.channel_freq),
                                            ev.scan_req_id,
                                            ev.scan_id,
                                            ev.vdev_id,
                                            2,
                                        );
                                    }
                                    ScanAction::TuneChannel { .. }
                                    | ScanAction::SendProbeReq { .. }
                                    | ScanAction::ReturnHomeChannel { .. } => {}
                                }
                                drain += 1;
                            }
                            handled_2g = true;
                        }
                    }
                }
                if !handled_2g {
                    let requestor = if first_tlv_body.len() >= 4 {
                        read_u32_le(first_tlv_body, 0)
                    } else {
                        0
                    };
                    let scan_id = if first_tlv_body.len() >= 8 {
                        read_u32_le(first_tlv_body, 4)
                    } else {
                        0
                    };
                    let vdev_id = if first_tlv_body.len() >= 16 {
                        read_u32_le(first_tlv_body, 12)
                    } else {
                        0
                    };
                    let mut ps_idx = 0usize;
                    while ps_idx < self.pending_scans.len() {
                        if self.pending_scans[ps_idx].active
                            && self.pending_scans[ps_idx].vdev_id == vdev_id
                        {
                            self.pending_scans[ps_idx].active = false;
                        }
                        ps_idx += 1;
                    }
                    let (pdev_id, _) = self.vdev_pdev_and_mac(vdev_id, reply_eid);
                    let scan_freq = if pdev_id == 2 { 2412 } else { 5180 };
                    self.emit_scan_event(
                        ce_dma, reply_eid, 0x2, // WMI_SCAN_EVENT_COMPLETED
                        1,   // reason = WMI_SCAN_REASON_CANCELLED
                        scan_freq, requestor, scan_id, vdev_id, pdev_id,
                    );
                }
            }
            WMI_REQUEST_STATS_CMDID => {
                // Verified from `/lib/modules/7.3.9/ath11k.ko`:
                // - Request (`0x0001_6001`): `stats_id` at `+0x00`, `vdev_id` at `+0x04`, `pdev_id` at `+0x10`.
                // - Response (`WMI_UPDATE_STATS_EVENTID = 0x0001_d004`):
                //   - TLV 1: `WMI_TAG_STATS_EVENT (0x0046)`, `min_len = 44` (`pdev_id` at `+0x1c`).
                //   - TLV 2: `WMI_TAG_ARRAY_BYTE (0x0011)` holding 1x PDEV (`228` B) or 1x VDEV (`164` B)
                //     stat block (or 0 B for BCN stats) so `ath11k_wmi_tlv_fw_stats_parse` sets
                //     `stats->stats_id` and signals `complete(&ar->fw_stats_done)`.
                let req_stats_id = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0x04
                };
                let req_vdev_id = if first_tlv_body.len() >= 8 {
                    read_u32_le(first_tlv_body, 4)
                } else {
                    0
                };
                let req_pdev_id = if first_tlv_body.len() >= 20 {
                    let p = read_u32_le(first_tlv_body, 16);
                    if p == 0 {
                        if reply_eid == EP_WMI1 {
                            2
                        } else {
                            1
                        }
                    } else {
                        p
                    }
                } else if reply_eid == EP_WMI1 {
                    2
                } else {
                    1
                };

                let is_bcn_req =
                    (req_stats_id & (linux_stats_id::BCN_STAT | linux_stats_id::BCNFLT_STAT)) != 0
                        && (req_stats_id & (linux_stats_id::PDEV_STAT | linux_stats_id::VDEV_STAT))
                            == 0;
                let is_vdev_req = (req_stats_id & linux_stats_id::VDEV_STAT) != 0
                    && (req_stats_id & linux_stats_id::PDEV_STAT) == 0;
                let is_peer_req = (req_stats_id & linux_stats_id::PEER_STAT) != 0
                    && (req_stats_id
                        & (linux_stats_id::PDEV_STAT
                            | linux_stats_id::VDEV_STAT
                            | linux_stats_id::BCN_STAT))
                        == 0;

                if is_bcn_req {
                    // Beacon stats (`0x0800 = WMI_REQUEST_BCN_STAT`): Linux `ath11k_open_bcn_stats`
                    // queries once per UP `arvif` with `req_vdev_id`, and `ath11k_debugfs_fw_stats_process`
                    // rejects empty lists (`list_empty(&stats->bcn)` -> 3s timeout). Always emit 1
                    // matching `wmi_bcn_stats` block for `req_vdev_id`.
                    let mut bcn_list = [LinuxWmiBcnStats {
                        vdev_id: 0,
                        tx_bcn_succ_cnt: 0,
                        tx_bcn_outage_cnt: 0,
                    }; 4];
                    let cnt = radio_hw::bcn_stats_snapshot(req_pdev_id, &mut bcn_list);
                    let mut chosen = LinuxWmiBcnStats {
                        vdev_id: req_vdev_id,
                        tx_bcn_succ_cnt: 0,
                        tx_bcn_outage_cnt: 0,
                    };
                    let mut i = 0usize;
                    while i < cnt {
                        if bcn_list[i].vdev_id == req_vdev_id {
                            chosen = bcn_list[i];
                            break;
                        }
                        i += 1;
                    }
                    let mut ev = [0u8; HTC_HDR_SIZE + 4 + 4 + 44 + 4 + LINUX_WMI_BCN_STATS_SIZE];
                    write_htc_hdr_full(&mut ev, reply_eid);
                    write_u32_le(&mut ev, 8, WMI_UPDATE_STATS_EVENTID);
                    write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_STATS_EVENT, 44));
                    write_u32_le(&mut ev, 16 + 0x00, linux_stats_id::BCN_STAT);
                    write_u32_le(&mut ev, 16 + 0x1c, req_pdev_id);
                    write_u32_le(&mut ev, 16 + 0x20, 1); // num_bcn_stats = 1
                    write_u32_le(
                        &mut ev,
                        60,
                        tlv_hdr(WMI_TAG_ARRAY_BYTE, LINUX_WMI_BCN_STATS_SIZE as u16),
                    );
                    let _ = chosen.encode(&mut ev[64..64 + LINUX_WMI_BCN_STATS_SIZE]);
                    let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
                } else if is_vdev_req {
                    // VDEV stats (`0x0008 = WMI_REQUEST_VDEV_STAT`): Linux `ath11k_update_stats_event`
                    // increments `ar->fw_stats.num_vdev_recvd` once per event until `total_vdevs_started`,
                    // so emit one 164-byte `wmi_vdev_stats` event per active UP VDEV across all radios
                    // (falling back to `req_vdev_id` if none are UP yet).
                    let mut emitted = 0usize;
                    let mut vidx = 0usize;
                    while vidx < self.vdevs.len() {
                        let v = self.vdevs[vidx];
                        if v.active && v.up {
                            let vdev_stats = radio_hw::vdev_stats_snapshot(v.pdev_id, vidx as u32);
                            let mut ev =
                                [0u8; HTC_HDR_SIZE + 4 + 4 + 44 + 4 + LINUX_WMI_VDEV_STATS_SIZE];
                            write_htc_hdr_full(&mut ev, reply_eid);
                            write_u32_le(&mut ev, 8, WMI_UPDATE_STATS_EVENTID);
                            write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_STATS_EVENT, 44));
                            write_u32_le(&mut ev, 16 + 0x00, linux_stats_id::VDEV_STAT);
                            write_u32_le(&mut ev, 16 + 0x08, 1); // num_vdev_stats = 1
                            write_u32_le(&mut ev, 16 + 0x1c, req_pdev_id);
                            write_u32_le(
                                &mut ev,
                                60,
                                tlv_hdr(WMI_TAG_ARRAY_BYTE, LINUX_WMI_VDEV_STATS_SIZE as u16),
                            );
                            let _ = vdev_stats.encode(&mut ev[64..64 + LINUX_WMI_VDEV_STATS_SIZE]);
                            let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
                            emitted += 1;
                        }
                        vidx += 1;
                    }
                    if emitted == 0 {
                        let vdev_stats = radio_hw::vdev_stats_snapshot(req_pdev_id, req_vdev_id);
                        let mut ev =
                            [0u8; HTC_HDR_SIZE + 4 + 4 + 44 + 4 + LINUX_WMI_VDEV_STATS_SIZE];
                        write_htc_hdr_full(&mut ev, reply_eid);
                        write_u32_le(&mut ev, 8, WMI_UPDATE_STATS_EVENTID);
                        write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_STATS_EVENT, 44));
                        write_u32_le(&mut ev, 16 + 0x00, linux_stats_id::VDEV_STAT);
                        write_u32_le(&mut ev, 16 + 0x08, 1); // num_vdev_stats = 1
                        write_u32_le(&mut ev, 16 + 0x1c, req_pdev_id);
                        write_u32_le(
                            &mut ev,
                            60,
                            tlv_hdr(WMI_TAG_ARRAY_BYTE, LINUX_WMI_VDEV_STATS_SIZE as u16),
                        );
                        let _ = vdev_stats.encode(&mut ev[64..64 + LINUX_WMI_VDEV_STATS_SIZE]);
                        let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
                    }
                } else if is_peer_req {
                    // PEER stats (`0x0001 = WMI_REQUEST_PEER_STAT`): up to 16 live `wmi_peer_stats` (20 B each).
                    const MAX_STATS_PEERS: usize = 16;
                    let mut ev = [0u8; HTC_HDR_SIZE
                        + 4
                        + 4
                        + 44
                        + 4
                        + MAX_STATS_PEERS * LINUX_WMI_PEER_STATS_SIZE];
                    let mut cnt = 0usize;
                    let mut idx = 0usize;
                    while idx < self.peers.len() && cnt < MAX_STATS_PEERS {
                        let p = self.peers[idx];
                        if p.active && p.pdev_id == req_pdev_id {
                            let ps =
                                radio_hw::peer_stats_snapshot(req_pdev_id, p.sw_peer_id, p.mac);
                            let off = 64 + cnt * LINUX_WMI_PEER_STATS_SIZE;
                            let _ = ps.encode(&mut ev[off..off + LINUX_WMI_PEER_STATS_SIZE]);
                            cnt += 1;
                        }
                        idx += 1;
                    }
                    let data_len = cnt * LINUX_WMI_PEER_STATS_SIZE;
                    let total_len = HTC_HDR_SIZE + 4 + 4 + 44 + 4 + data_len;
                    write_htc_hdr(&mut ev[..total_len], reply_eid, total_len - HTC_HDR_SIZE);
                    write_u32_le(&mut ev, 8, WMI_UPDATE_STATS_EVENTID);
                    write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_STATS_EVENT, 44));
                    write_u32_le(&mut ev, 16 + 0x00, linux_stats_id::PEER_STAT);
                    write_u32_le(&mut ev, 16 + 0x0c, cnt as u32); // num_peer_stats
                    write_u32_le(&mut ev, 16 + 0x1c, req_pdev_id);
                    write_u32_le(&mut ev, 60, tlv_hdr(WMI_TAG_ARRAY_BYTE, data_len as u16));
                    let _ =
                        self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev[..total_len]);
                } else {
                    // PDEV stats (`0x04`, also used as default): 1x `wmi_pdev_stats` (`228` B = `0xe4`).
                    let (rx_pkts, rx_bytes) = radio_hw::rx_telemetry_counters();
                    let mut ev = [0u8; HTC_HDR_SIZE + 4 + 4 + 44 + 4 + 228];
                    write_htc_hdr_full(&mut ev, reply_eid);
                    write_u32_le(&mut ev, 8, WMI_UPDATE_STATS_EVENTID);
                    write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_STATS_EVENT, 44));
                    write_u32_le(&mut ev, 16 + 0x00, 0x04); // stats_id = WMI_REQUEST_PDEV_STAT
                    write_u32_le(&mut ev, 16 + 0x04, 1); // num_pdev_stats = 1
                    write_u32_le(&mut ev, 16 + 0x1c, req_pdev_id); // pdev_id
                    write_u32_le(&mut ev, 60, tlv_hdr(WMI_TAG_ARRAY_BYTE, 228));
                    // Default baseline counters at `wmi_pdev_stats_rx::{loc_msdus,loc_mpdus}` (`+0xc8/+0xcc`).
                    write_u32_le(&mut ev, 64 + 0xc8, rx_pkts);
                    write_u32_le(&mut ev, 64 + 0xcc, rx_bytes);
                    // Populate live HW X-ray + Q6 heap/drop telemetry for `req_pdev_id`.
                    #[cfg(feature = "hk09_5g_phya1")]
                    {
                        let ce2_free = (ce_dma.t2h_free_slots(CE_WMI_T2H) as u16) & 0x1f;
                        let retry_ok = if t2h_retry_is_empty_for(CE_WMI_T2H) {
                            1u16 << 13
                        } else {
                            0u16
                        };
                        let diag16 =
                            retry_ok | (ce2_free << 8) | ((self.ce2_mgmt_drops & 0xff) as u16);
                        radio_hw::set_ce2_rx_diag(diag16);
                    }
                    radio_hw::fill_pdev_stats_xray(
                        req_pdev_id,
                        &mut ev[64..64 + 228],
                        self.t2h_drops,
                    );
                    let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
                }
            }
            WMI_PDEV_GET_TEMPERATURE_CMDID => {
                let raw_pdev = if first_tlv_body.len() >= 4 {
                    read_u32_le(first_tlv_body, 0)
                } else {
                    0
                };
                let pdev_id = if raw_pdev != 0 {
                    raw_pdev
                } else if reply_eid == EP_WMI1 {
                    2
                } else {
                    1
                };
                let temp_c = radio_hw::read_pdev_temperature_c(pdev_id);
                let mut ev = [0u8; HTC_HDR_SIZE + 4 + 4 + 8];
                write_htc_hdr_full(&mut ev, reply_eid);
                write_u32_le(&mut ev, 8, WMI_PDEV_TEMPERATURE_EVENTID);
                write_u32_le(&mut ev, 12, tlv_hdr(WMI_TAG_PDEV_TEMPERATURE_EVENT, 8));
                write_u32_le(&mut ev, 16, temp_c as u32);
                write_u32_le(&mut ev, 20, pdev_id);
                let _ = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, &ev);
            }
            _ => {
                // Fire-and-forget commands (PDEV_SET_PARAM, VDEV_CREATE/UP/DOWN, etc.) need no event.
            }
        }

        // Replenish HTC credits for fire-and-forget WMI commands if requested or accumulated.
        self.maybe_flush_credits(ce_dma, CE_WMI_T2H, reply_eid, need_credit_update);
    }

    /// Handle incoming HTT H2T control messages on `CE4` (`eid=1`).
    fn handle_htt_h2t(&mut self, ce_dma: &mut CeDmaEngine, pkt: &[u8]) {
        if pkt.len() < HTC_HDR_SIZE + 4 {
            return;
        }
        let htc_info = read_u32_le(pkt, 0);
        let htc_flags = ((htc_info >> 8) & 0xff) as u8;
        let need_credit_update = (htc_flags & HTC_FLAG_NEED_CREDIT_UPDATE) != 0;
        self.pending_credits[EP_HTT as usize] =
            self.pending_credits[EP_HTT as usize].saturating_add(1);
        let payload_len = ((htc_info >> 16) & 0xffff) as usize;
        let payload_end = HTC_HDR_SIZE.saturating_add(payload_len).min(pkt.len());
        if payload_end < HTC_HDR_SIZE + 4 {
            return;
        }
        let payload = &pkt[HTC_HDR_SIZE..payload_end];
        let msg_type = payload[0];

        match msg_type {
            HTT_H2T_MSG_TYPE_VERSION_REQ => {
                let mut conf = [0u8; HTC_HDR_SIZE + 4];
                write_htc_hdr(&mut conf, EP_HTT, 4);
                write_u32_le(&mut conf, 8, HTT_T2H_MSG_TYPE_VERSION_CONF);
                if self.send_t2h_with_credits(ce_dma, CE_HTC_HTT_T2H, EP_HTT, &conf) {
                    self.htt_ver_conf_sent = true;
                    self.diag_flags |= 1 << 9;
                }
            }
            HTT_H2T_MSG_TYPE_SRING_SETUP => {
                if payload.len() >= 16 {
                    let d0 = read_u32_le(payload, 0);
                    let d1 = read_u32_le(payload, 4);
                    let d2 = read_u32_le(payload, 8);
                    let d3 = read_u32_le(payload, 12);
                    // Linux `ath11k` `struct htt_srng_setup_cmd` (`dp.h:483-486`):
                    // byte +0x01 = pdev_id, byte +0x02 = ring_id, byte +0x03 = ring_type.
                    let pdev_id = ((d0 >> 8) & 0xff) as u8;
                    let ring_id = ((d0 >> 16) & 0xff) as u8;
                    let ring_type = ((d0 >> 24) & 0xff) as u8;
                    let base_paddr = u64::from(d1) | (u64::from(d2) << 32);
                    let ring_size_dw = (d3 & 0xffff) as u16;
                    let entry_sz_dw = ((d3 >> 16) & 0xff) as u8;
                    if self.sring_count < self.srings.len() {
                        self.srings[self.sring_count] = HttSringRecord {
                            pdev_id,
                            ring_id,
                            ring_type,
                            base_paddr,
                            ring_size_dw,
                            entry_sz_dw,
                        };
                    }
                    radio_hw::on_htt_sring_setup_raw(payload);
                    self.sring_count = self.sring_count.saturating_add(1);
                    mailbox::set_htt_srings_configured(self.sring_count as u32);
                }
            }
            HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG => {
                radio_hw::on_htt_rx_ring_selection_cfg_raw(payload);
            }
            HTT_H2T_MSG_TYPE_EXT_STATS_CFG => {
                // Linux `ath11k` debugfs `htt_stats` sends 32-byte `struct htt_ext_stats_cfg_cmd`
                // (`msg_type = 0x10`, `cookie_lsb` at `+24`, `cookie_msb` at `+28`) and waits 3 s
                // for `HTT_T2H_MSG_TYPE_EXT_STATS_CONF (0x1c)` with `info1 = BIT(11)` (`DONE`).
                if let Some(cfg) = parse_linux_ext_stats_cfg(payload) {
                    let body = encode_ext_stats_conf(cfg.cookie_lsb, cfg.cookie_msb);
                    let mut conf = [0u8; HTC_HDR_SIZE + 16];
                    write_htc_hdr(&mut conf, EP_HTT, 16);
                    conf[HTC_HDR_SIZE..].copy_from_slice(&body);
                    let _ = self.send_t2h_with_credits(ce_dma, CE_HTC_HTT_T2H, EP_HTT, &conf);
                }
            }
            HTT_H2T_MSG_TYPE_PPDU_STATS_CFG => {
                // Linux `struct htt_ppdu_stats_cfg_cmd` is 4 bytes (`dp.h:552-559`):
                // `[7:0]=0x11`, `[8]=soc_stats`, `[15:9]=pdev_mask (1<<pdev_idx)`, `[31:16]=tlv_mask`.
                if let Some(cfg) = parse_linux_ppdu_stats_cfg(payload) {
                    let mut idx = 0usize;
                    while idx < self.ppdu_stats_cfg_mask.len() {
                        if cfg.pdev_mask == 0 || (cfg.pdev_mask & (1u8 << idx)) != 0 {
                            self.ppdu_stats_cfg_mask[idx] = cfg.tlv_type_mask;
                        }
                        idx += 1;
                    }
                    // Emit an initial empty-payload 16-byte `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1d)`
                    // heartbeat (`pdev_id` in `info[11:10]`, `payload_size = 0`) when CE1 has headroom.
                    if cfg.tlv_type_mask != 0 && ce_dma.t2h_free_slots(CE_HTC_HTT_T2H) >= 4 {
                        let pdev_id = if (cfg.pdev_mask & 0x02) != 0 {
                            2u8
                        } else {
                            1u8
                        };
                        let mac_id = pdev_id.saturating_sub(1);
                        self.ppdu_stats_seq = self.ppdu_stats_seq.wrapping_add(1).max(1);
                        let hb = encode_ppdu_stats_heartbeat(
                            pdev_id,
                            mac_id,
                            self.ppdu_stats_seq,
                            self.telemetry_ticks,
                        );
                        let mut ind = [0u8; HTC_HDR_SIZE + 16];
                        write_htc_hdr(&mut ind, EP_HTT, 16);
                        ind[HTC_HDR_SIZE..].copy_from_slice(&hb);
                        let _ = self.send_t2h_with_credits(ce_dma, CE_HTC_HTT_T2H, EP_HTT, &ind);
                    }
                }
            }
            _ => {}
        }

        // Replenish HTC credits for fire-and-forget HTT commands (e.g. 12-packet SRING_SETUP bursts).
        self.maybe_flush_credits(ce_dma, CE_HTC_HTT_T2H, EP_HTT, need_credit_update);
    }

    /// Inter-phase `mem_barrier()` + `50_000`-`cpu_pause()` settle on `PHYB` bring-up (`0.4rx9l`..
    /// `0.5tx26`): preserves proven 100% Attempt-1 PASS timing with ZERO synthetic `msdu_id: 9000..`
    /// `WMI_MGMT_TX_COMPLETION_EVENTID` noise in Linux `dmesg` on BOTH Stage B and Stage C!
    #[cfg(feature = "hk09_5g_phya1")]
    #[inline(never)]
    fn emit_phyb_breadcrumb(ce_dma: &mut CeDmaEngine, reply_eid: u8, desc_id: u32) {
        let _ = (ce_dma, reply_eid, desc_id);
        crate::smem::mem_barrier();
        let mut spin = 0u32;
        while spin < 50_000 {
            boot_asm::cpu_pause();
            spin += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn dispatch_vdev_start(
        ce_dma: &mut CeDmaEngine,
        reply_eid: u8,
        pdev_id: u32,
        vdev_id: u32,
        channel: radio_hw::VdevChannel,
        bcn_intval: u32,
        vdev_mac: [u8; 6],
    ) {
        #[cfg(feature = "hk09_5g_phya1")]
        {
            if pdev_id == 2 {
                Self::emit_phyb_breadcrumb(ce_dma, reply_eid, 9000);
            }
            radio_hw::on_vdev_start_traced(
                pdev_id,
                vdev_id,
                channel,
                bcn_intval,
                vdev_mac,
                |step| {
                    if pdev_id == 2 {
                        Self::emit_phyb_breadcrumb(ce_dma, reply_eid, 9000 + step);
                    }
                },
            );
        }
        #[cfg(not(feature = "hk09_5g_phya1"))]
        {
            let _ = (ce_dma, reply_eid);
            radio_hw::on_vdev_start(
                pdev_id,
                vdev_id,
                channel.tune_mhz,
                channel.width_mhz,
                bcn_intval,
                vdev_mac,
            );
        }
    }

    #[inline(always)]
    fn send_vdev_start_resp(
        &mut self,
        ce_dma: &mut CeDmaEngine,
        reply_eid: u8,
        pdev_id: u32,
        resp: &[u8],
    ) -> bool {
        let ok = self.send_t2h_with_credits(ce_dma, CE_WMI_T2H, reply_eid, resp);
        #[cfg(feature = "hk09_5g_phya1")]
        {
            if pdev_id == 2 {
                Self::emit_phyb_breadcrumb(ce_dma, reply_eid, 9012);
            }
        }
        #[cfg(not(feature = "hk09_5g_phya1"))]
        {
            let _ = pdev_id;
        }
        ok
    }

    #[inline(always)]
    fn dispatch_vdev_up(
        ce_dma: &mut CeDmaEngine,
        reply_eid: u8,
        pdev_id: u32,
        vdev_mac: [u8; 6],
        bssid: [u8; 6],
        is_ap: bool,
    ) {
        #[cfg(feature = "hk09_5g_phya1")]
        {
            if pdev_id == 2 {
                Self::emit_phyb_breadcrumb(ce_dma, reply_eid, 9020);
            }
            radio_hw::on_vdev_up(pdev_id, vdev_mac, bssid, is_ap);
            if pdev_id == 2 {
                Self::emit_phyb_breadcrumb(ce_dma, reply_eid, 9021);
            }
        }
        #[cfg(not(feature = "hk09_5g_phya1"))]
        {
            let _ = (ce_dma, reply_eid);
            radio_hw::on_vdev_up(pdev_id, vdev_mac, bssid, is_ap);
        }
    }
}
