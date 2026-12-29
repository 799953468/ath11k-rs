//! Qualcomm IPQ8074 / IPQ6018 bare-metal GLINK-SMEM transport (`"IPCRTR"`).
//!
//! Implements the exact hardware-verified wire protocol matching Linux
//! `drivers/rpmsg/qcom_glink_smem.c` and `drivers/rpmsg/qcom_glink_native.c`:
//! - SMEM item `478` (`0x1de`): 32-byte `smem_glink_xprt_desc` (`descs[0..4]`)
//!   - `descs[0]`: Q6 RX tail (APPS->Q6 TX tail, Q6 writes)
//!   - `descs[1]`: Q6 RX head (APPS->Q6 TX head, APPS writes)
//!   - `descs[2]`: Q6 TX tail (Q6->APPS RX tail, APPS writes)
//!   - `descs[3]`: Q6 TX head (Q6->APPS RX head, Q6 writes)
//! - SMEM item `479` (`0x1df`): `FIFO_0` (APPS->Q6 RX FIFO, lazily acquired after APPS init)
//! - SMEM item `480` (`0x1e0`): `FIFO_1` (16384 B Q6->APPS TX FIFO, allocated by Q6)
//! - Q6 -> APPS GLINK IPC doorbell: MMIO `0x0cd8_5000 = 0x0000_0800` (`BIT(11)`, GIC SPI 321).
//! - Warm-restart safe: `prepare_before_smp2p_ready()` MUST be called BEFORE
//!   `Smp2pSession::bring_up()`, zeroing ONLY Q6's pointers (`descs[0]` and `descs[3]`)
//!   and waiting for APPS to reset `descs[1]`/`descs[2]` before consuming `FIFO_0`.

use core::ptr;

use crate::ce_dma::CeDmaEngine;
use crate::qmi_live::QmiLiveService;
use crate::qrtr::{QrtrRouter, QRTR_MAX_TX_FRAME};
use crate::smem;

/// SMEM item ID for `smem_glink_xprt_desc` (32 bytes = `8 * u32`).
pub const SMEM_ITEM_GLINK_DESC: u16 = 478;

/// SMEM item ID for APPS -> Q6 `FIFO_0` (16384 bytes, allocated by APPS).
pub const SMEM_ITEM_GLINK_APPS_TO_Q6: u16 = 479;

/// SMEM item ID for Q6 -> APPS `FIFO_1` (16384 bytes, allocated by Q6).
pub const SMEM_ITEM_GLINK_Q6_TO_APPS: u16 = 480;

/// Exact descriptor table size in bytes.
const GLINK_DESC_SIZE: usize = 32;

/// Stock Q6 `FIFO_1` size (`0x4000` = 16384 bytes, verified from `q6_fw.elf`).
const GLINK_TX_FIFO_DEFAULT_SIZE: usize = 16384;

/// Reserved space in circular TX FIFO (`FIFO_FULL_RESERVE(8) + TX_BLOCKED_CMD_RESERVE(8)`).
const GLINK_TX_FIFO_RESERVE: usize = 16;

/// Exact IPQ8074/IPQ6018 WCSS Q6 -> APPS IPC doorbell MMIO address.
pub const Q6_TO_APPS_IPC_DOORBELL_ADDR: usize = 0x0cd8_5000;

/// Exact Q6 -> APPS IPC bit for GLINK-SMEM (`int_id = 3` -> `BIT(11)` = `0x0800` -> GIC SPI 321).
pub const Q6_TO_APPS_IPC_GLINK_BIT: u32 = 1 << 11;

/// GLINK protocol version and intent-reuse feature flag.
const GLINK_VERSION_1: u16 = 1;
const GLINK_FEATURE_INTENT_REUSE: u32 = 1 << 0;

/// GLINK native command IDs (`qcom_glink_native.c`).
const CMD_VERSION: u16 = 0;
const CMD_VERSION_ACK: u16 = 1;
const CMD_OPEN: u16 = 2;
const CMD_CLOSE: u16 = 3;
const CMD_OPEN_ACK: u16 = 4;
const CMD_INTENT: u16 = 5;
const CMD_RX_DONE: u16 = 6;
const CMD_RX_INTENT_REQ: u16 = 7;
const CMD_RX_INTENT_REQ_ACK: u16 = 8;
const CMD_TX_DATA: u16 = 9;
const CMD_CLOSE_ACK: u16 = 11;
const CMD_TX_DATA_CONT: u16 = 12;
const CMD_READ_NOTIF: u16 = 13;
const CMD_RX_DONE_W_REUSE: u16 = 14;
const CMD_SIGNALS: u16 = 15;

/// Uppercase NUL-terminated GLINK channel name required by Linux `qrtr-smd.ko`.
const IPCRTR_CHANNEL_NAME_Z: &[u8] = b"IPCRTR\0";
const IPCRTR_CHANNEL_NAME: &[u8] = b"IPCRTR";

/// Local channel ID assigned by Q6 for `"IPCRTR"`.
const Q6_IPCRTR_LCID: u16 = 1;

/// Maximum reassembled incoming GLINK packet size (matches advertised 8192 B intents).
const MAX_RX_PACKET_SIZE: usize = 8192;

/// Maximum number of remote APPS intents tracked simultaneously.
const MAX_REMOTE_INTENTS: usize = 32;

/// Maximum number of queued Q6 -> APPS TX packets awaiting remote intent or FIFO space.
const TX_QUEUE_CAPACITY: usize = 16;

/// Maximum commands processed per `GlinkTransport::poll()` call to keep SMP2P responsive.
const MAX_RX_CMDS_PER_POLL: usize = 32;

/// Warm-restart settle thresholds when verifying APPS reset of `descs[1]` / `descs[2]`.
const WARM_RESET_SETTLE_POLLS: u32 = 100_000;
const WARM_RESET_FALLBACK_POLLS: u32 = 10_000_000;

/// Diagnostic bitflags for live GLINK-SMEM telemetry in `Q6ShmControl`.
pub const GLINK_DIAG_PREPARED: u32 = 1 << 0;
pub const GLINK_DIAG_APPS_RESET_SEEN: u32 = 1 << 1;
pub const GLINK_DIAG_VERSION_ACKED: u32 = 1 << 2;
pub const GLINK_DIAG_IPCRTR_OPEN: u32 = 1 << 3;

#[derive(Clone, Copy)]
struct RemoteIntent {
    valid: bool,
    in_use: bool,
    iid: u32,
    size: u32,
}

impl RemoteIntent {
    const fn empty() -> Self {
        Self {
            valid: false,
            in_use: false,
            iid: 0,
            size: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct LocalIntent {
    iid: u32,
    size: u32,
}

struct TxQueueSlot {
    len: usize,
    buf: [u8; QRTR_MAX_TX_FRAME],
}

impl TxQueueSlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            buf: [0u8; QRTR_MAX_TX_FRAME],
        }
    }
}

/// Trigger the Q6 -> APPS GLINK-SMEM IPC doorbell (`0x0cd8_5000 = 1 << 11`, GIC SPI 321).
#[inline(never)]
pub fn kick_apps_glink() {
    smem::mem_barrier();
    // SAFETY: Hardware-verified IPQ8074/IPQ6018 WCSS->APPS IPC doorbell MMIO register
    // (`0x0cd8_5000`, `BIT(11) = 0x0800` -> GIC SPI 321 / IRQ 353 `glink-smem`).
    unsafe {
        ptr::write_volatile(
            Q6_TO_APPS_IPC_DOORBELL_ADDR as *mut u32,
            Q6_TO_APPS_IPC_GLINK_BIT,
        );
    }
    smem::mem_barrier();
}

#[inline]
fn align_up_8(len: usize) -> usize {
    (len.saturating_add(7)) & !7usize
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
fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
}

/// Bare-metal GLINK-SMEM transport managing SMEM 478/479/480 and channel `"IPCRTR"`.
pub struct GlinkTransport {
    desc_ptr: *mut u32,
    rx_fifo_ptr: *mut u8,
    rx_fifo_len: usize,
    tx_fifo_ptr: *mut u8,
    tx_fifo_len: usize,

    prepared: bool,
    initial_rx_head: u32,
    initial_tx_tail: u32,
    apps_reset_seen: bool,
    reset_settle_polls: u32,

    intent_reuse: bool,
    version_sent: bool,
    version_acked: bool,

    local_open_sent: bool,
    local_open_acked: bool,
    remote_opened: bool,
    remote_lcid: u16,
    intents_advertised: bool,
    next_local_iid: u32,
    local_intents: [LocalIntent; 16],
    local_intent_count: usize,
    intent_req_pending: bool,

    remote_intents: [RemoteIntent; MAX_REMOTE_INTENTS],

    pending_rx_done: [(u32, bool); 16],
    pending_rx_done_head: usize,
    pending_rx_done_tail: usize,
    pending_rx_done_count: usize,

    rx_pkt_active: bool,
    rx_pkt_overflow: bool,
    rx_pkt_lcid: u16,
    rx_pkt_iid: u32,
    rx_pkt_len: usize,
    rx_pkt_buf: [u8; MAX_RX_PACKET_SIZE],

    tx_queue: [TxQueueSlot; TX_QUEUE_CAPACITY],
    tx_q_head: usize,
    tx_q_tail: usize,
    tx_q_count: usize,

    diag_flags: u32,
}

impl GlinkTransport {
    /// Construct an uninitialized GLINK-SMEM transport instance.
    pub const fn new() -> Self {
        Self {
            desc_ptr: ptr::null_mut(),
            rx_fifo_ptr: ptr::null_mut(),
            rx_fifo_len: 0,
            tx_fifo_ptr: ptr::null_mut(),
            tx_fifo_len: 0,
            prepared: false,
            initial_rx_head: 0,
            initial_tx_tail: 0,
            apps_reset_seen: false,
            reset_settle_polls: 0,
            intent_reuse: true,
            version_sent: false,
            version_acked: false,
            local_open_sent: false,
            local_open_acked: false,
            remote_opened: false,
            remote_lcid: 0,
            intents_advertised: false,
            next_local_iid: 1,
            local_intents: [LocalIntent { iid: 0, size: 0 }; 16],
            local_intent_count: 0,
            intent_req_pending: false,
            remote_intents: [RemoteIntent::empty(); MAX_REMOTE_INTENTS],
            pending_rx_done: [(0, true); 16],
            pending_rx_done_head: 0,
            pending_rx_done_tail: 0,
            pending_rx_done_count: 0,
            rx_pkt_active: false,
            rx_pkt_overflow: false,
            rx_pkt_lcid: 0,
            rx_pkt_iid: 0,
            rx_pkt_len: 0,
            rx_pkt_buf: [0u8; MAX_RX_PACKET_SIZE],
            tx_queue: [const { TxQueueSlot::empty() }; TX_QUEUE_CAPACITY],
            tx_q_head: 0,
            tx_q_tail: 0,
            tx_q_count: 0,
            diag_flags: 0,
        }
    }

    /// Return diagnostic status bits for `Q6ShmControl`.
    pub fn diag_flags(&self) -> u32 {
        self.diag_flags
    }

    /// Prepare SMEM items `478` (32 B desc) and `480` (16384 B Q6->APPS TX FIFO)
    /// BEFORE `Smp2pSession::bring_up()` asserts `ready` to APPS.
    ///
    /// Zeroes ONLY Q6's owned pointers (`descs[0]` and `descs[3]`), preserving APPS's
    /// `descs[1]` and `descs[2]` so we can detect APPS's warm-restart reset cleanly.
    #[inline(never)]
    pub fn prepare_before_smp2p_ready(&mut self) -> bool {
        let desc_raw = match smem::smem_get_or_alloc(SMEM_ITEM_GLINK_DESC, GLINK_DESC_SIZE) {
            Some(p) => p,
            None => {
                return false;
            }
        };

        let (tx_ptr, tx_len) = match smem::smem_get(SMEM_ITEM_GLINK_Q6_TO_APPS) {
            Some((p, len)) if len >= 1024 => (p, len & !7usize),
            _ => match smem::smem_get_or_alloc(
                SMEM_ITEM_GLINK_Q6_TO_APPS,
                GLINK_TX_FIFO_DEFAULT_SIZE,
            ) {
                Some(p) => (p, GLINK_TX_FIFO_DEFAULT_SIZE),
                None => {
                    return false;
                }
            },
        };

        self.desc_ptr = desc_raw as *mut u32;
        self.tx_fifo_ptr = tx_ptr;
        self.tx_fifo_len = tx_len;

        // Snapshot APPS's existing pointers before zeroing Q6's pointers.
        smem::mem_barrier();
        self.initial_rx_head = self.read_desc(1);
        self.initial_tx_tail = self.read_desc(2);

        // Zero ONLY Q6's pointers: descs[0] (Q6 RX tail) and descs[3] (Q6 TX head).
        self.write_desc(0, 0);
        self.write_desc(3, 0);
        smem::mem_barrier();

        self.apps_reset_seen = self.initial_rx_head == 0 && self.initial_tx_tail == 0;
        self.reset_settle_polls = 0;
        self.prepared = true;
        self.diag_flags |= GLINK_DIAG_PREPARED;
        if self.apps_reset_seen {
            self.diag_flags |= GLINK_DIAG_APPS_RESET_SEEN;
        }
        true
    }

    #[inline]
    fn read_desc(&self, index: usize) -> u32 {
        // SAFETY: `desc_ptr` points to validated 32-byte SMEM item 478; `index < 8`.
        unsafe { ptr::read_volatile(self.desc_ptr.add(index)) }
    }

    #[inline]
    fn write_desc(&self, index: usize, value: u32) {
        // SAFETY: `desc_ptr` points to validated 32-byte SMEM item 478; `index < 8`.
        unsafe {
            ptr::write_volatile(self.desc_ptr.add(index), value);
        }
    }

    /// Number of unread bytes currently in `FIFO_0` (APPS -> Q6).
    fn rx_avail(&self) -> usize {
        if self.rx_fifo_ptr.is_null() || self.rx_fifo_len == 0 {
            return 0;
        }
        smem::mem_barrier();
        let tail = self.read_desc(0) as usize;
        let head = self.read_desc(1) as usize;
        if head >= self.rx_fifo_len || tail >= self.rx_fifo_len {
            return 0;
        }
        if head >= tail {
            head - tail
        } else {
            self.rx_fifo_len - tail + head
        }
    }

    /// Copy `dst.len()` bytes from `FIFO_0` starting at `(descs[0] + offset) % rx_fifo_len`.
    fn rx_peek_raw(
        desc_ptr: *mut u32,
        rx_fifo_ptr: *mut u8,
        rx_fifo_len: usize,
        offset: usize,
        dst: &mut [u8],
    ) {
        if desc_ptr.is_null() || rx_fifo_ptr.is_null() || rx_fifo_len == 0 || dst.is_empty() {
            return;
        }
        // SAFETY: `desc_ptr` points to validated 32-byte SMEM item 478.
        let tail = unsafe { ptr::read_volatile(desc_ptr) } as usize;
        let mut pos = tail.wrapping_add(offset);
        if pos >= rx_fifo_len {
            pos %= rx_fifo_len;
        }
        let mut idx = 0usize;
        // SAFETY: `pos` is strictly bounded within `0..rx_fifo_len` on SMEM item 479.
        unsafe {
            while idx < dst.len() {
                dst[idx] = ptr::read_volatile(rx_fifo_ptr.add(pos));
                pos += 1;
                if pos >= rx_fifo_len {
                    pos = 0;
                }
                idx += 1;
            }
        }
    }

    /// Copy `dst.len()` bytes from `FIFO_0` starting at `(descs[0] + offset) % rx_fifo_len`.
    fn rx_peek(&self, offset: usize, dst: &mut [u8]) {
        Self::rx_peek_raw(
            self.desc_ptr,
            self.rx_fifo_ptr,
            self.rx_fifo_len,
            offset,
            dst,
        );
    }

    /// Advance `descs[0]` (Q6 RX tail) by `align_up_8(count)` bytes with circular wrap-around.
    fn rx_advance(&self, count: usize) {
        if self.rx_fifo_len == 0 {
            return;
        }
        smem::mem_barrier();
        let step = align_up_8(count);
        let tail = self.read_desc(0) as usize;
        let mut next = tail.wrapping_add(step);
        if next >= self.rx_fifo_len {
            next %= self.rx_fifo_len;
        }
        self.write_desc(0, next as u32);
        smem::mem_barrier();
    }

    /// Number of writable bytes available in `FIFO_1` (Q6 -> APPS), excluding 16B reserve.
    fn tx_avail(&self) -> usize {
        if self.tx_fifo_ptr.is_null() || self.tx_fifo_len <= GLINK_TX_FIFO_RESERVE {
            return 0;
        }
        smem::mem_barrier();
        let tail = self.read_desc(2) as usize;
        let head = self.read_desc(3) as usize;
        if head >= self.tx_fifo_len || tail >= self.tx_fifo_len {
            return 0;
        }
        let raw_avail = if head < tail {
            tail - head
        } else {
            self.tx_fifo_len - head + tail
        };
        raw_avail.saturating_sub(GLINK_TX_FIFO_RESERVE)
    }

    /// Write `hdr` + `payload` (zero-padded to 8-byte alignment) into `FIFO_1`,
    /// update `descs[3]`, and kick the GLINK IPC doorbell (`0x0cd8_5000 = 0x800`).
    fn tx_write_raw(&self, hdr: &[u8], payload: &[u8]) -> bool {
        let total = hdr.len().saturating_add(payload.len());
        let aligned = align_up_8(total);
        if aligned == 0 || aligned > self.tx_avail() {
            return false;
        }

        let mut pos = self.read_desc(3) as usize;
        if pos >= self.tx_fifo_len {
            return false;
        }

        // SAFETY: `pos` is strictly bounded within `0..self.tx_fifo_len` on SMEM item 480.
        unsafe {
            let mut i = 0usize;
            while i < hdr.len() {
                ptr::write_volatile(self.tx_fifo_ptr.add(pos), hdr[i]);
                pos += 1;
                if pos >= self.tx_fifo_len {
                    pos = 0;
                }
                i += 1;
            }
            let mut j = 0usize;
            while j < payload.len() {
                ptr::write_volatile(self.tx_fifo_ptr.add(pos), payload[j]);
                pos += 1;
                if pos >= self.tx_fifo_len {
                    pos = 0;
                }
                j += 1;
            }
            let mut pad = total;
            while pad < aligned {
                ptr::write_volatile(self.tx_fifo_ptr.add(pos), 0u8);
                pos += 1;
                if pos >= self.tx_fifo_len {
                    pos = 0;
                }
                pad += 1;
            }
        }

        smem::mem_barrier();
        self.write_desc(3, pos as u32);
        kick_apps_glink();
        true
    }

    /// Send an 8-byte header-only GLINK control command.
    fn send_cmd8(&self, cmd: u16, param1: u16, param2: u32) -> bool {
        let mut hdr = [0u8; 8];
        write_u16_le(&mut hdr, 0, cmd);
        write_u16_le(&mut hdr, 2, param1);
        write_u32_le(&mut hdr, 4, param2);
        self.tx_write_raw(&hdr, &[])
    }

    /// Send `CMD_OPEN` for `"IPCRTR\0"`.
    fn send_open_ipcrtr(&mut self) -> bool {
        let mut hdr = [0u8; 8];
        write_u16_le(&mut hdr, 0, CMD_OPEN);
        write_u16_le(&mut hdr, 2, Q6_IPCRTR_LCID);
        write_u32_le(&mut hdr, 4, IPCRTR_CHANNEL_NAME_Z.len() as u32);
        if self.tx_write_raw(&hdr, IPCRTR_CHANNEL_NAME_Z) {
            self.local_open_sent = true;
            return true;
        }
        false
    }

    /// Advertise Q6's initial pool of reusable RX intents (4x2048 B + 2x8192 B).
    fn advertise_initial_intents(&mut self) -> bool {
        const INITIAL_SIZES: [u32; 6] = [2048, 2048, 2048, 2048, 8192, 8192];
        let mut hdr = [0u8; 8];
        let mut body = [0u8; 6 * 8];
        write_u16_le(&mut hdr, 0, CMD_INTENT);
        write_u16_le(&mut hdr, 2, Q6_IPCRTR_LCID);
        write_u32_le(&mut hdr, 4, INITIAL_SIZES.len() as u32);

        let mut i = 0usize;
        while i < INITIAL_SIZES.len() {
            let iid = self.next_local_iid;
            let size = INITIAL_SIZES[i];
            // Wire order: size FIRST (+0), iid SECOND (+4).
            write_u32_le(&mut body, i * 8, size);
            write_u32_le(&mut body, i * 8 + 4, iid);
            if self.local_intent_count < self.local_intents.len() {
                self.local_intents[self.local_intent_count] = LocalIntent { iid, size };
                self.local_intent_count += 1;
            }
            self.next_local_iid = self.next_local_iid.wrapping_add(1);
            i += 1;
        }

        if self.tx_write_raw(&hdr, &body) {
            self.intents_advertised = true;
            self.diag_flags |= GLINK_DIAG_IPCRTR_OPEN;
            return true;
        }
        false
    }

    /// Advertise a single additional Q6 RX intent (used for `RX_INTENT_REQ` or non-reuse fallback).
    fn send_single_local_intent(&mut self, size: u32) -> bool {
        let iid = self.next_local_iid;
        let mut hdr = [0u8; 8];
        let mut body = [0u8; 8];
        write_u16_le(&mut hdr, 0, CMD_INTENT);
        write_u16_le(&mut hdr, 2, Q6_IPCRTR_LCID);
        write_u32_le(&mut hdr, 4, 1);
        write_u32_le(&mut body, 0, size);
        write_u32_le(&mut body, 4, iid);
        if self.tx_write_raw(&hdr, &body) {
            if self.local_intent_count < self.local_intents.len() {
                self.local_intents[self.local_intent_count] = LocalIntent { iid, size };
                self.local_intent_count += 1;
            } else {
                let slot = (iid as usize) % self.local_intents.len();
                self.local_intents[slot] = LocalIntent { iid, size };
            }
            self.next_local_iid = self.next_local_iid.wrapping_add(1);
            return true;
        }
        false
    }

    fn lookup_local_intent_size(&self, iid: u32) -> u32 {
        let mut i = 0usize;
        while i < self.local_intent_count {
            if self.local_intents[i].iid == iid {
                return self.local_intents[i].size;
            }
            i += 1;
        }
        2048
    }

    fn record_remote_intent(&mut self, iid: u32, size: u32) {
        let mut free_slot: Option<usize> = None;
        let mut i = 0usize;
        while i < self.remote_intents.len() {
            if self.remote_intents[i].valid && self.remote_intents[i].iid == iid {
                self.remote_intents[i].size = size;
                self.remote_intents[i].in_use = false;
                self.intent_req_pending = false;
                return;
            }
            if !self.remote_intents[i].valid && free_slot.is_none() {
                free_slot = Some(i);
            }
            i += 1;
        }
        if let Some(slot) = free_slot {
            self.remote_intents[slot] = RemoteIntent {
                valid: true,
                in_use: false,
                iid,
                size,
            };
            self.intent_req_pending = false;
        }
    }

    fn complete_remote_intent(&mut self, iid: u32, reuse: bool) {
        let mut i = 0usize;
        while i < self.remote_intents.len() {
            if self.remote_intents[i].valid && self.remote_intents[i].iid == iid {
                if reuse {
                    self.remote_intents[i].in_use = false;
                } else {
                    self.remote_intents[i].valid = false;
                    self.remote_intents[i].in_use = false;
                }
                return;
            }
            i += 1;
        }
    }

    fn clear_remote_intents(&mut self) {
        let mut i = 0usize;
        while i < self.remote_intents.len() {
            self.remote_intents[i] = RemoteIntent::empty();
            i += 1;
        }
    }

    /// Pick the smallest free remote intent whose size is `>= min_size`.
    fn find_free_remote_intent(&self, min_size: usize) -> Option<usize> {
        let mut best_idx: Option<usize> = None;
        let mut best_size: u32 = u32::MAX;
        let mut i = 0usize;
        while i < self.remote_intents.len() {
            let ri = self.remote_intents[i];
            if ri.valid && !ri.in_use && (ri.size as usize) >= min_size && ri.size <= best_size {
                best_idx = Some(i);
                best_size = ri.size;
            }
            i += 1;
        }
        best_idx
    }

    fn has_any_remote_intent_for(&self, min_size: usize) -> bool {
        let mut i = 0usize;
        while i < self.remote_intents.len() {
            let ri = self.remote_intents[i];
            if ri.valid && (ri.size as usize) >= min_size {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Queue a QRTR frame for transmission over `"IPCRTR"`.
    pub fn enqueue_tx(&mut self, data: &[u8]) -> bool {
        if data.is_empty() || data.len() > QRTR_MAX_TX_FRAME || self.tx_q_count >= TX_QUEUE_CAPACITY
        {
            return false;
        }
        let slot = &mut self.tx_queue[self.tx_q_tail];
        slot.buf[..data.len()].copy_from_slice(data);
        slot.len = data.len();
        self.tx_q_tail = (self.tx_q_tail + 1) % TX_QUEUE_CAPACITY;
        self.tx_q_count += 1;
        true
    }

    /// Queue a deferred `CMD_RX_DONE` / `CMD_RX_DONE_W_REUSE` when `FIFO_1` is temporarily full.
    fn enqueue_pending_rx_done(&mut self, iid: u32, reuse: bool) {
        if self.pending_rx_done_count >= self.pending_rx_done.len() {
            return;
        }
        self.pending_rx_done[self.pending_rx_done_tail] = (iid, reuse);
        self.pending_rx_done_tail = (self.pending_rx_done_tail + 1) % self.pending_rx_done.len();
        self.pending_rx_done_count += 1;
    }

    /// Flush deferred `CMD_RX_DONE` / `CMD_RX_DONE_W_REUSE` commands into `FIFO_1` so APPS never
    /// leaks RX intent slots under transient TX FIFO backpressure.
    fn flush_pending_rx_done(&mut self) {
        while self.pending_rx_done_count > 0 {
            let (iid, reuse) = self.pending_rx_done[self.pending_rx_done_head];
            let sent = if reuse {
                self.send_cmd8(CMD_RX_DONE_W_REUSE, Q6_IPCRTR_LCID, iid)
            } else if self.tx_avail() >= 24 {
                let ok = self.send_cmd8(CMD_RX_DONE, Q6_IPCRTR_LCID, iid);
                if ok {
                    let sz = self.lookup_local_intent_size(iid);
                    let _ = self.send_single_local_intent(sz);
                }
                ok
            } else {
                false
            };
            if !sent {
                break;
            }
            self.pending_rx_done_head =
                (self.pending_rx_done_head + 1) % self.pending_rx_done.len();
            self.pending_rx_done_count -= 1;
        }
    }

    /// Drain queued TX frames into `FIFO_1` whenever `"IPCRTR"` is open, a matching APPS
    /// remote intent is free, and TX FIFO space is available.
    fn flush_tx_queue(&mut self) {
        if !(self.local_open_acked && self.remote_opened) {
            return;
        }
        self.flush_pending_rx_done();
        while self.tx_q_count > 0 {
            let pkt_len = self.tx_queue[self.tx_q_head].len;
            let needed_fifo = align_up_8(16 + pkt_len);
            if self.tx_avail() < needed_fifo {
                break;
            }
            let intent_idx = match self.find_free_remote_intent(pkt_len) {
                Some(idx) => idx,
                None => {
                    if !self.has_any_remote_intent_for(pkt_len) && !self.intent_req_pending {
                        if self.send_cmd8(CMD_RX_INTENT_REQ, Q6_IPCRTR_LCID, pkt_len as u32) {
                            self.intent_req_pending = true;
                        }
                    }
                    break;
                }
            };

            let remote_iid = self.remote_intents[intent_idx].iid;
            let mut hdr = [0u8; 16];
            write_u16_le(&mut hdr, 0, CMD_TX_DATA);
            write_u16_le(&mut hdr, 2, Q6_IPCRTR_LCID);
            write_u32_le(&mut hdr, 4, remote_iid);
            write_u32_le(&mut hdr, 8, pkt_len as u32);
            write_u32_le(&mut hdr, 12, 0u32);

            let sent = self.tx_write_raw(&hdr, &self.tx_queue[self.tx_q_head].buf[..pkt_len]);
            if !sent {
                break;
            }

            self.remote_intents[intent_idx].in_use = true;
            self.tx_q_head = (self.tx_q_head + 1) % TX_QUEUE_CAPACITY;
            self.tx_q_count -= 1;
        }
    }

    fn maybe_complete_channel_open(&mut self) {
        if self.local_open_acked && self.remote_opened && !self.intents_advertised {
            let _ = self.advertise_initial_intents();
        }
    }

    /// Wait until APPS has executed `qcom_glink_smem_register()` and reset its pointers.
    fn check_apps_reset(&mut self) -> bool {
        if self.apps_reset_seen {
            return true;
        }
        smem::mem_barrier();
        let cur_rx_head = self.read_desc(1);
        let cur_tx_tail = self.read_desc(2);

        if self.initial_tx_tail != 0 {
            if cur_tx_tail == 0 {
                if cur_rx_head == 0 || cur_rx_head != self.initial_rx_head {
                    self.apps_reset_seen = true;
                    self.diag_flags |= GLINK_DIAG_APPS_RESET_SEEN;
                    return true;
                }
                self.reset_settle_polls = self.reset_settle_polls.saturating_add(1);
                if self.reset_settle_polls >= WARM_RESET_SETTLE_POLLS {
                    self.apps_reset_seen = true;
                    self.diag_flags |= GLINK_DIAG_APPS_RESET_SEEN;
                    return true;
                }
            }
            return false;
        }

        // Edge case: previous boot left descs[2] == 0 and descs[1] != 0.
        if cur_rx_head == 0 || cur_rx_head != self.initial_rx_head {
            self.apps_reset_seen = true;
            self.diag_flags |= GLINK_DIAG_APPS_RESET_SEEN;
            return true;
        }
        self.reset_settle_polls = self.reset_settle_polls.saturating_add(1);
        if self.reset_settle_polls >= WARM_RESET_FALLBACK_POLLS {
            self.apps_reset_seen = true;
            self.diag_flags |= GLINK_DIAG_APPS_RESET_SEEN;
            return true;
        }
        false
    }

    /// Poll GLINK-SMEM RX/TX FIFOs, drive the GLINK handshake, and dispatch complete
    /// `"IPCRTR"` packets to QRTR and QMI.
    pub fn poll(
        &mut self,
        qrtr: &mut QrtrRouter,
        qmi: &mut QmiLiveService,
        ce_dma: &mut CeDmaEngine,
    ) {
        if !self.prepared {
            return;
        }
        if !self.check_apps_reset() {
            return;
        }

        // Lazily acquire APPS->Q6 FIFO_0 (SMEM 479) once APPS has written into it.
        if self.rx_fifo_ptr.is_null() {
            smem::mem_barrier();
            let rx_tail = self.read_desc(0);
            let rx_head = self.read_desc(1);
            if rx_head == rx_tail {
                return;
            }
            match smem::smem_get(SMEM_ITEM_GLINK_APPS_TO_Q6) {
                Some((ptr_raw, len)) if len >= 64 => {
                    self.rx_fifo_ptr = ptr_raw;
                    self.rx_fifo_len = len & !7usize;
                }
                _ => {
                    return;
                }
            }
        }

        let mut processed = 0usize;
        while processed < MAX_RX_CMDS_PER_POLL {
            let avail = self.rx_avail();
            if avail < 8 {
                break;
            }

            let mut hdr = [0u8; 8];
            self.rx_peek(0, &mut hdr);
            let cmd = read_u16_le(&hdr, 0);
            let param1 = read_u16_le(&hdr, 2);
            let param2 = read_u32_le(&hdr, 4);

            match cmd {
                CMD_VERSION => {
                    self.rx_advance(8);
                    let negotiated = param2 & GLINK_FEATURE_INTENT_REUSE;
                    self.intent_reuse = (negotiated & GLINK_FEATURE_INTENT_REUSE) != 0;
                    let _ = self.send_cmd8(CMD_VERSION_ACK, GLINK_VERSION_1, negotiated);
                    if !self.version_sent {
                        if self.send_cmd8(CMD_VERSION, GLINK_VERSION_1, negotiated) {
                            self.version_sent = true;
                        }
                    }
                }
                CMD_VERSION_ACK => {
                    self.rx_advance(8);
                    let negotiated = param2 & GLINK_FEATURE_INTENT_REUSE;
                    self.intent_reuse = (negotiated & GLINK_FEATURE_INTENT_REUSE) != 0;
                    self.version_acked = true;
                    self.diag_flags |= GLINK_DIAG_VERSION_ACKED;
                    if !self.local_open_sent {
                        let _ = self.send_open_ipcrtr();
                    }
                }
                CMD_OPEN => {
                    let name_len = (param2 & 0xffff) as usize;
                    let total_aligned = align_up_8(8usize.saturating_add(name_len));
                    if total_aligned > self.rx_fifo_len || avail < total_aligned {
                        break;
                    }
                    let mut name_buf = [0u8; 32];
                    let copy_len = name_len.min(name_buf.len());
                    if copy_len > 0 {
                        self.rx_peek(8, &mut name_buf[..copy_len]);
                    }
                    self.rx_advance(8usize.saturating_add(name_len));

                    let mut trimmed = copy_len;
                    while trimmed > 0 && name_buf[trimmed - 1] == 0 {
                        trimmed -= 1;
                    }
                    if &name_buf[..trimmed] == IPCRTR_CHANNEL_NAME {
                        self.remote_lcid = param1;
                        self.remote_opened = true;
                        let _ = self.send_cmd8(CMD_OPEN_ACK, param1, 0);
                        if !self.local_open_sent {
                            let _ = self.send_open_ipcrtr();
                        }
                        self.maybe_complete_channel_open();
                    }
                }
                CMD_OPEN_ACK => {
                    self.rx_advance(8);
                    if param1 == Q6_IPCRTR_LCID {
                        self.local_open_acked = true;
                        self.maybe_complete_channel_open();
                    }
                }
                CMD_CLOSE => {
                    self.rx_advance(8);
                    let _ = self.send_cmd8(CMD_CLOSE_ACK, param1, 0);
                    if self.remote_opened && param1 == self.remote_lcid {
                        self.remote_opened = false;
                        self.intents_advertised = false;
                        self.local_intent_count = 0;
                        self.intent_req_pending = false;
                        self.tx_q_head = 0;
                        self.tx_q_tail = 0;
                        self.tx_q_count = 0;
                        self.rx_pkt_active = false;
                        self.rx_pkt_len = 0;
                        self.rx_pkt_overflow = false;
                        self.pending_rx_done_head = 0;
                        self.pending_rx_done_tail = 0;
                        self.pending_rx_done_count = 0;
                        self.clear_remote_intents();
                        qrtr.reset();
                        if self.local_open_sent {
                            let _ = self.send_cmd8(CMD_CLOSE, Q6_IPCRTR_LCID, 0);
                            self.local_open_sent = false;
                            self.local_open_acked = false;
                        }
                    }
                }
                CMD_CLOSE_ACK => {
                    self.rx_advance(8);
                }
                CMD_INTENT => {
                    let count = param2 as usize;
                    let body_bytes = match count.checked_mul(8) {
                        Some(v) => v,
                        None => {
                            break;
                        }
                    };
                    let total_aligned = match 8usize.checked_add(body_bytes) {
                        Some(v) => v,
                        None => {
                            break;
                        }
                    };
                    if total_aligned > self.rx_fifo_len || avail < total_aligned {
                        break;
                    }

                    let is_ipcrtr = self.remote_opened && param1 == self.remote_lcid;
                    let mut idx = 0usize;
                    while idx < count {
                        let mut item_buf = [0u8; 8];
                        self.rx_peek(8 + idx * 8, &mut item_buf);
                        if is_ipcrtr {
                            let size = read_u32_le(&item_buf, 0);
                            let iid = read_u32_le(&item_buf, 4);
                            self.record_remote_intent(iid, size);
                        }
                        idx += 1;
                    }
                    self.rx_advance(total_aligned);
                }
                CMD_RX_DONE => {
                    self.rx_advance(8);
                    if self.remote_opened && param1 == self.remote_lcid {
                        self.complete_remote_intent(param2, false);
                    }
                }
                CMD_RX_DONE_W_REUSE => {
                    self.rx_advance(8);
                    if self.remote_opened && param1 == self.remote_lcid {
                        self.complete_remote_intent(param2, true);
                    }
                }
                CMD_RX_INTENT_REQ => {
                    self.rx_advance(8);
                    if self.remote_opened && param1 == self.remote_lcid {
                        let req_size = param2 as usize;
                        if req_size <= MAX_RX_PACKET_SIZE {
                            let grant_size = (req_size.max(2048)) as u32;
                            // Order per spec: send CMD_INTENT first, then CMD_RX_INTENT_REQ_ACK(1).
                            if self.send_single_local_intent(grant_size) {
                                let _ = self.send_cmd8(CMD_RX_INTENT_REQ_ACK, Q6_IPCRTR_LCID, 1);
                            } else {
                                let _ = self.send_cmd8(CMD_RX_INTENT_REQ_ACK, Q6_IPCRTR_LCID, 0);
                            }
                        } else {
                            let _ = self.send_cmd8(CMD_RX_INTENT_REQ_ACK, Q6_IPCRTR_LCID, 0);
                        }
                    }
                }
                CMD_RX_INTENT_REQ_ACK => {
                    self.rx_advance(8);
                    if param2 == 0 {
                        self.intent_req_pending = false;
                    }
                }
                CMD_TX_DATA | CMD_TX_DATA_CONT => {
                    if avail < 16 {
                        break;
                    }
                    let mut ext_hdr = [0u8; 8];
                    self.rx_peek(8, &mut ext_hdr);
                    let chunk_size = read_u32_le(&ext_hdr, 0) as usize;
                    let left_size = read_u32_le(&ext_hdr, 4) as usize;

                    let total_raw = match 16usize.checked_add(chunk_size) {
                        Some(v) => v,
                        None => {
                            break;
                        }
                    };
                    let total_aligned = align_up_8(total_raw);
                    if total_aligned > self.rx_fifo_len || avail < total_aligned {
                        break;
                    }

                    if cmd == CMD_TX_DATA {
                        self.rx_pkt_active = true;
                        self.rx_pkt_overflow = false;
                        self.rx_pkt_lcid = param1;
                        self.rx_pkt_iid = param2;
                        self.rx_pkt_len = 0;
                    }

                    let matching_pkt = self.rx_pkt_active
                        && self.rx_pkt_lcid == param1
                        && self.rx_pkt_iid == param2;

                    if matching_pkt && !self.rx_pkt_overflow {
                        if self.rx_pkt_len.saturating_add(chunk_size) <= MAX_RX_PACKET_SIZE {
                            let start = self.rx_pkt_len;
                            let end = start + chunk_size;
                            if chunk_size > 0 {
                                Self::rx_peek_raw(
                                    self.desc_ptr,
                                    self.rx_fifo_ptr,
                                    self.rx_fifo_len,
                                    16,
                                    &mut self.rx_pkt_buf[start..end],
                                );
                            }
                            self.rx_pkt_len = end;
                        } else {
                            self.rx_pkt_overflow = true;
                        }
                    }

                    self.rx_advance(total_raw);

                    if left_size == 0 && matching_pkt {
                        let pkt_len = self.rx_pkt_len;
                        let pkt_iid = self.rx_pkt_iid;
                        let pkt_lcid = self.rx_pkt_lcid;
                        let overflow = self.rx_pkt_overflow;
                        self.rx_pkt_active = false;
                        self.rx_pkt_len = 0;
                        self.rx_pkt_overflow = false;

                        if self.remote_opened && pkt_lcid == self.remote_lcid {
                            // Recycle Q6's RX intent cleanly back to APPS; defer if FIFO_1 is full.
                            if self.intent_reuse {
                                if !self.send_cmd8(CMD_RX_DONE_W_REUSE, Q6_IPCRTR_LCID, pkt_iid) {
                                    self.enqueue_pending_rx_done(pkt_iid, true);
                                }
                            } else if self.tx_avail() >= 24
                                && self.send_cmd8(CMD_RX_DONE, Q6_IPCRTR_LCID, pkt_iid)
                            {
                                let sz = self.lookup_local_intent_size(pkt_iid);
                                let _ = self.send_single_local_intent(sz);
                            } else {
                                self.enqueue_pending_rx_done(pkt_iid, false);
                            }

                            if !overflow && pkt_len > 0 {
                                let batch =
                                    qrtr.on_rx_packet(&self.rx_pkt_buf[..pkt_len], qmi, ce_dma);
                                let mut b_idx = 0usize;
                                while b_idx < batch.count {
                                    let frame_len = batch.lens[b_idx];
                                    let _ = self.enqueue_tx(&batch.frames[b_idx][..frame_len]);
                                    b_idx += 1;
                                }
                            }
                        }
                    }
                }
                CMD_READ_NOTIF => {
                    self.rx_advance(8);
                    kick_apps_glink();
                }
                CMD_SIGNALS => {
                    self.rx_advance(8);
                }
                _ => {
                    self.rx_advance(8);
                }
            }

            processed += 1;
        }

        self.flush_tx_queue();
    }
}
