//! Single-producer AP data TX. Management frames take priority on ring 9.
//! TCL owns the host mapping until FW2WBM has accepted its completion.

use super::super::{group_slot, PEER_KEYS};
use super::{
    copy_to_ddr, mac_idx_to_wmac, mgmt_cmd_ring_paddr, submit_hwsch_cmd, zero_ddr, HwschController,
    MacSafeState, PhysMmio, VdevBeaconSlot, AMPDU_FRAME_BASE, AMPDU_FRAME_CAPACITY,
    HWSCH_CMD_TYPE2_TLV_BUF_SIZE, HWSCH_RING_MGMT, MGMT_TX_TIMEOUT_TICKS,
};
use crate::htc_wmi_htt::MAX_PEERS;
use crate::smem;
use ath11k_ipq_fw::ba::{
    classify_block_ack_action_frame, parse_addba_resp, parse_delba, AddbaRequestParams,
    CompressedBaStatus, TxBaSessionTable, ACTION_ADDBA_RESP, ACTION_DELBA, BA_DEFAULT_WIN_SIZE,
    DELBA_REASON_END_BA,
};
use ath11k_ipq_fw::wmi::{
    beacon_tim_dtim_info, mark_beacon_tim_group_buffered, Adaptive2gRateControl, Legacy2gRate,
    LinuxPeerCapabilities, Rate2gChoice,
};
use ath11k_wcss_hw::ap_tx::{
    ApBss, ApTxPacket, ApTxRings, ApTxSchedule, TclExit, DATA_FRAME_BASE, DATA_TLV_BASE,
    FRAME_CAPACITY, TCL_EXIT_BASE,
};
use ath11k_wcss_hw::rf_cal::{
    COUPLED_5G_2CHAIN_45_MASK, COUPLED_5G_CHAIN_4_MASK, SINGLE_CHAIN_0_MASK, TWO_CHAIN_01_MASK,
};
use ath11k_wcss_hw::umac_lmac_hw::{
    HtTxRate, HwschTxEvent, LegacyTxRate, PendingHwschTx, TxRate, TxRateSpec,
    HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS,
};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::slice;

/// Zero-allocation cached `.bss` staging buffers for building MPDUs, checksums, and HWSCH TLV
/// chains in L1/L2 cache before a single 64-bit aligned `copy_to_ddr()` burst into uncached DDR.
/// Lives in its own static (outside `State`) so `State::init()` never allocates 20 KiB on stack.
#[repr(align(8))]
struct CachedTxStage {
    tlv: [u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE],
    frame: [u8; FRAME_CAPACITY],
    ampdu: [u8; AMPDU_FRAME_CAPACITY],
}

struct CachedTxStageCell(UnsafeCell<CachedTxStage>);
// SAFETY: Single-threaded bare-metal Q6 T0 execution owns `data_tx`.
unsafe impl Sync for CachedTxStageCell {}

static TX_STAGE_CACHE: CachedTxStageCell = CachedTxStageCell(UnsafeCell::new(CachedTxStage {
    tlv: [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE],
    frame: [0; FRAME_CAPACITY],
    ampdu: [0; AMPDU_FRAME_CAPACITY],
}));

const CMD_STATUS_FLUSHED: u8 = 7;
const MAX_SINGLE_FLUSH_RETRIES: u8 = 2;
const MAX_AMPDU_FLUSH_RETRIES: u8 = 1;

const PM_POLL_US: u32 = 500;
const DTIM_CABQ_SLOTS: usize = 4;
const DTIM_CABQ_MAX_MSDU: usize = 1600;
const DTIM_CABQ_MAX_DTIMS: u8 = 2;
const DATA_UNICAST_RETRIES: u8 = 6;
const FC_MORE_DATA_HI_BIT: u8 = 1 << 5;
/// Initiate Immediate TX BlockAck after this many consecutive ACKed QoS data frames on a TID.
const BA_ADDBA_TRIGGER_ACKS: u8 = 4;
/// Wait up to 10 TBTTs (~1 s) for an inbound ADDBA Response before backing off.
const BA_PENDING_TIMEOUT_BCNS: u16 = 10;
/// Base retry cooldown in TBTTs (~3 s, backed off up to 8x) after rejection/timeout/DELBA.
const BA_RETRY_COOLDOWN_BCNS: u16 = 30;

/// Pending Q6-originated IEEE 802.11 ADDBA Request queued for Ring 9 Mgmt TX.
#[derive(Clone, Copy)]
pub(super) struct PendingAddbaTx {
    pub vdev_id: u8,
    pub peer_id: u16,
    pub params: AddbaRequestParams,
}

const _: () = assert!(super::RX_PEER_DDR_BASE + MAX_PEERS as u32 * 448 <= TCL_EXIT_BASE);
const _: () = assert!(DATA_FRAME_BASE + FRAME_CAPACITY as u32 <= super::BCN_TMPL_DDR_BASE);

/// Convert `ath11k_ipq_fw::wmi::Legacy2gRate` to `ath11k_wcss_hw::umac_lmac_hw::LegacyTxRate`.
fn legacy_2g_to_hw_rate(rate: Legacy2gRate) -> LegacyTxRate {
    match (rate.pkt_type, rate.hw_rate_code) {
        (1, 3) => LegacyTxRate::Cck1M,
        (1, 2) => LegacyTxRate::Cck2M,
        (1, 1) => LegacyTxRate::Cck5_5M,
        (1, 0) => LegacyTxRate::Cck11M,
        (1, 6) => LegacyTxRate::Cck2MShort,
        (1, 5) => LegacyTxRate::Cck5_5MShort,
        (1, 4) => LegacyTxRate::Cck11MShort,
        (0, 3) => LegacyTxRate::Ofdm6M,
        (0, 7) => LegacyTxRate::Ofdm9M,
        (0, 2) => LegacyTxRate::Ofdm12M,
        (0, 6) => LegacyTxRate::Ofdm18M,
        (0, 1) => LegacyTxRate::Ofdm24M,
        (0, 5) => LegacyTxRate::Ofdm36M,
        (0, 0) => LegacyTxRate::Ofdm48M,
        (0, 4) => LegacyTxRate::Ofdm54M,
        _ => LegacyTxRate::Ofdm6M,
    }
}

/// Convert `Rate2gChoice` (HT20 1SS/2SS or 11g OFDM / 11b CCK) into `ath11k-wcss-hw` `TxRate`,
/// clamping spatial streams strictly to `max_nss` (`chain_mask.count_ones()`).
fn rate_2g_to_hw_tx_rate(choice: Rate2gChoice, max_nss: u8) -> TxRate {
    match choice {
        Rate2gChoice::Legacy(r) => TxRate::Legacy(legacy_2g_to_hw_rate(r)),
        Rate2gChoice::Ht20 {
            mcs,
            short_gi,
            ldpc,
        } => {
            let eff_mcs = if max_nss >= 2 { mcs & 0x0f } else { mcs & 0x07 };
            let ht = HtTxRate::new(eff_mcs, short_gi, ldpc).unwrap_or_else(HtTxRate::mcs0);
            TxRate::Ht20(ht)
        }
    }
}

/// Completed data TX outcome reported to `radio_hw` for live station & VDEV telemetry.
#[derive(Clone, Copy)]
pub(super) struct DataTxOutcome {
    pub status: u8,
    pub peer_id: u16,
    pub vdev_id: u8,
    pub tid: u8,
    pub seq_num: u16,
    pub success_bytes: u32,
    pub mpdu_tried: u8,
    pub mpdu_success: u8,
    pub is_ampdu: bool,
    pub preamble: u8,
    pub mcs_or_rate_code: u8,
    pub nss: u8,
    pub rate_kbps: u32,
    pub bw_mhz: u16,
    pub gi: u8,
    pub is_group: bool,
    pub started_tsf: u32,
    pub sched_cmdid: u16,
    pub retries: u8,
}

/// Static zero-allocation DTIM CABQ slot holding one copied broadcast/multicast MSDU
/// while one or more stations are in power save (host DMA mapping released immediately).
#[derive(Clone, Copy)]
struct DtimCabqSlot {
    active: bool,
    ready: bool,
    vdev_id: u8,
    remaining_dtims: u8,
    msdu_len: u16,
    exit: TclExit,
    msdu: [u8; DTIM_CABQ_MAX_MSDU],
}

impl DtimCabqSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            ready: false,
            vdev_id: 0,
            remaining_dtims: 0,
            msdu_len: 0,
            exit: TclExit { words: [0; 46] },
            msdu: [0; DTIM_CABQ_MAX_MSDU],
        }
    }
}

#[derive(Clone, Copy)]
enum Transfer {
    Idle,
    Scheduled {
        mac_idx: usize,
        tx: PendingHwschTx,
        peer_id: u16,
        vdev_id: u8,
        tid: u8,
        seq_num: u16,
        frame_len: u16,
        preamble: u8,
        mcs_or_rate_code: u8,
        nss: u8,
        rate_kbps: u32,
        bw_mhz: u16,
        gi: u8,
        bufferable: bool,
        is_group: bool,
        is_eapol: bool,
        from_cabq: bool,
        started: u32,
        ticks: u32,
    },
    ScheduledBatch {
        mac_idx: usize,
        tx: PendingHwschTx,
        peer_id: u16,
        vdev_id: u8,
        tid: u8,
        count: u8,
        seqs: [u16; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS],
        mpdu_lens: [u16; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS],
        staged_bytes: u16,
        preamble: u8,
        mcs_or_rate_code: u8,
        nss: u8,
        rate_kbps: u32,
        bw_mhz: u16,
        gi: u8,
        started: u32,
        ticks: u32,
    },
    Releasing {
        peer_id: u16,
        delivered: bool,
    },
    ReleasingBatch {
        peer_id: u16,
        count: u8,
        acked_mask: u8,
    },
}

pub(super) struct State {
    rings: ApTxRings,
    transfer: Transfer,
    active_gtk: [Option<u8>; 16],
    /// Per-peer `(sw_peer_id, tid)` 12-bit 802.11 sequence counters (`1..=MAX_PEERS`).
    peer_sequences: [[u16; 17]; MAX_PEERS + 1],
    /// Per-vdev (`0..16`) group/multicast/broadcast sequence counters.
    group_sequences: [u16; 16],
    /// Per-peer 2.4 GHz adaptive HT20 -> 11g OFDM -> 11b CCK rate control (`1..=MAX_PEERS`).
    peer_rc: [Adaptive2gRateControl; MAX_PEERS + 1],
    /// Per-vdev (`0..16`) preamble, SGI, LDPC, and fixed-rate overrides from `WMI_VDEV_SET_PARAM`.
    vdev_short_preamble: [bool; 16],
    vdev_allow_sgi: [bool; 16],
    vdev_allow_ldpc: [bool; 16],
    vdev_fixed_rate: [Option<u32>; 16],
    /// Per-MAC bounded DTIM CABQ for broadcast/multicast frames while any STA sleeps.
    cabq: [[DtimCabqSlot; DTIM_CABQ_SLOTS]; 2],
    cabq_last_dtim_vdev: [Option<u8>; 2],
    wake_at: [Option<u32>; 2],
    /// Per-`(peer_id, tid)` TX Immediate BlockAck session table (`Wave 3A-1`, zero heap).
    tx_ba: [TxBaSessionTable; 2],
    /// Per-`(peer_id, tid)` consecutive ACKed QoS data frame count used to trigger ADDBA.
    ba_tx_ok_streak: [[u8; 8]; MAX_PEERS + 1],
    /// Pending Q6-originated ADDBA Request awaiting Ring 9 submission on each MAC.
    pending_addba: [Option<PendingAddbaTx>; 2],
    /// Most recent decoded `0x0e9` 64-bit Compressed BlockAck status per MAC.
    last_ba_status: [Option<CompressedBaStatus>; 2],
    /// Bounded retry count for transient `cmd_status == 7` (`FLUSHED`, e.g. `flush = 0x46`
    /// RX-collision) frames kept at `rings.front()` without dropping or penalizing RC.
    flush_retry_count: [u8; 2],
}

impl State {
    pub(super) const fn new() -> Self {
        Self {
            rings: ApTxRings::new(),
            transfer: Transfer::Idle,
            active_gtk: [None; 16],
            peer_sequences: [[0; 17]; MAX_PEERS + 1],
            group_sequences: [0; 16],
            peer_rc: [Adaptive2gRateControl::default_2g(); MAX_PEERS + 1],
            vdev_short_preamble: [false; 16],
            vdev_allow_sgi: [true; 16],
            vdev_allow_ldpc: [true; 16],
            vdev_fixed_rate: [None; 16],
            cabq: [[DtimCabqSlot::empty(); DTIM_CABQ_SLOTS]; 2],
            cabq_last_dtim_vdev: [None; 2],
            wake_at: [None; 2],
            tx_ba: [TxBaSessionTable::new(), TxBaSessionTable::new()],
            ba_tx_ok_streak: [[0; 8]; MAX_PEERS + 1],
            pending_addba: [None; 2],
            last_ba_status: [None; 2],
            flush_retry_count: [0; 2],
        }
    }

    pub(super) fn init(&mut self, io: &mut PhysMmio) {
        *self = Self::new();
        zero_ddr(
            TCL_EXIT_BASE,
            (super::BCN_TMPL_DDR_BASE - TCL_EXIT_BASE) as usize,
        );
        self.rings.init(io);
    }

    pub(super) fn update_group_key(&mut self, vdev: u8, key_id: u8, installed: bool) {
        let Some(active) = self.active_gtk.get_mut(usize::from(vdev)) else {
            return;
        };
        if installed {
            *active = Some(key_id);
        } else if *active == Some(key_id) {
            *active = None;
        }
    }

    pub(super) fn update_peer_caps(
        &mut self,
        mac_idx: usize,
        vdev_id: u8,
        peer_id: u16,
        caps: &LinuxPeerCapabilities,
        max_tx_nss: u8,
    ) {
        let slot = usize::from(peer_id);
        if !(1..=MAX_PEERS).contains(&slot) {
            return;
        }
        let mut rc = if mac_idx == 0 {
            Adaptive2gRateControl::from_capabilities_5g(caps, max_tx_nss)
        } else {
            Adaptive2gRateControl::from_capabilities_with_nss(caps, max_tx_nss)
        };
        let vidx = usize::from(vdev_id);
        if let Some(&short_p) = self.vdev_short_preamble.get(vidx) {
            if short_p {
                rc.legacy.short_preamble = true;
            }
        }
        if let Some(&allow_sgi) = self.vdev_allow_sgi.get(vidx) {
            rc.allow_sgi = allow_sgi;
        }
        if let Some(&allow_ldpc) = self.vdev_allow_ldpc.get(vidx) {
            rc.allow_ldpc = allow_ldpc;
        }
        if let Some(Some(fixed)) = self.vdev_fixed_rate.get(vidx).copied() {
            rc.set_fixed_wmi_rate(fixed);
        }
        self.peer_rc[slot] = rc;
    }

    pub(super) fn set_peer_fixed_rate(&mut self, peer_id: u16, wmi_rate: u32) {
        let slot = usize::from(peer_id);
        if (1..=MAX_PEERS).contains(&slot) {
            self.peer_rc[slot].set_fixed_wmi_rate(wmi_rate);
        }
    }

    pub(super) fn set_vdev_short_preamble(&mut self, vdev_id: u8, short_preamble: bool) {
        if let Some(flag) = self.vdev_short_preamble.get_mut(usize::from(vdev_id)) {
            *flag = short_preamble;
        }
    }

    pub(super) fn set_vdev_sgi(&mut self, vdev_id: u8, allow_sgi: bool) {
        if let Some(flag) = self.vdev_allow_sgi.get_mut(usize::from(vdev_id)) {
            *flag = allow_sgi;
        }
    }

    pub(super) fn set_vdev_ldpc(&mut self, vdev_id: u8, allow_ldpc: bool) {
        if let Some(flag) = self.vdev_allow_ldpc.get_mut(usize::from(vdev_id)) {
            *flag = allow_ldpc;
        }
    }

    pub(super) fn set_vdev_fixed_rate(&mut self, vdev_id: u8, wmi_rate: u32) {
        if let Some(slot) = self.vdev_fixed_rate.get_mut(usize::from(vdev_id)) {
            *slot = if wmi_rate == ath11k_ipq_fw::wmi::linux_vdev_param::FIXED_RATE_NONE {
                None
            } else {
                Some(wmi_rate)
            };
        }
    }

    pub(super) fn clear_vdev(&mut self, index: usize, vdev_id: u8) {
        if let Some(seq) = self.group_sequences.get_mut(usize::from(vdev_id)) {
            *seq = 0;
        }
        if let Some(slots) = self.cabq.get_mut(index) {
            for slot in slots.iter_mut() {
                if slot.active && slot.vdev_id == vdev_id {
                    *slot = DtimCabqSlot::empty();
                }
            }
        }
        if self.cabq_last_dtim_vdev[index] == Some(vdev_id) {
            self.cabq_last_dtim_vdev[index] = None;
        }
    }

    fn has_cabq_for_vdev(&self, index: usize, vdev_id: u8) -> bool {
        self.cabq[index]
            .iter()
            .any(|slot| slot.active && slot.vdev_id == vdev_id)
    }

    fn enqueue_cabq(&mut self, index: usize, vdev_id: u8, exit: &TclExit, msdu: &[u8]) -> bool {
        if msdu.len() > DTIM_CABQ_MAX_MSDU {
            return false;
        }
        let Some(slot) = self.cabq[index].iter_mut().find(|s| !s.active) else {
            return false;
        };
        slot.active = true;
        slot.ready = false;
        slot.vdev_id = vdev_id;
        slot.remaining_dtims = DTIM_CABQ_MAX_DTIMS;
        slot.msdu_len = msdu.len() as u16;
        slot.exit = *exit;
        slot.msdu[..msdu.len()].copy_from_slice(msdu);
        true
    }

    /// Assemble one per-VDEV beacon with live TIM + DTIM CABQ marker directly into the
    /// inactive uncached DDR ping-pong slot (`target_ddr`). Keeps every VDEV's static template
    /// intact across concurrent SSIDs and key rotations.
    pub(super) fn beacon_slot(
        &mut self,
        index: usize,
        bcn: &VdevBeaconSlot,
        target_ddr: u32,
    ) -> (u32, u16) {
        let stride = super::BCN_TMPL_SLOT_SIZE as usize;
        let tmpl_len = usize::from(bcn.len).min(super::MAX_BCN_TMPL_BYTES);
        self.cabq_last_dtim_vdev[index] = None;
        let template = &bcn.template[..tmpl_len];
        // SAFETY: the scheduler calls this with Ring 8 idle on `target_ddr`, which is one
        // of this MAC's two reserved uncached DDR beacon slots (`0x4b95_8000..=0x4b95_9fff`).
        let dst = unsafe { slice::from_raw_parts_mut(target_ddr as *mut u8, stride) };
        let len = if let Some(with_tim_len) =
            self.rings
                .beacon_with_tim(index as u8 + 1, template, dst, bcn.tx_ok)
        {
            with_tim_len
        } else {
            dst[..tmpl_len].copy_from_slice(template);
            tmpl_len
        };
        let is_dtim = matches!(beacon_tim_dtim_info(&dst[..len]), Some((0, _)));
        if is_dtim {
            self.cabq_last_dtim_vdev[index] = Some(bcn.vdev_id);
            if self.has_cabq_for_vdev(index, bcn.vdev_id) {
                let _ = mark_beacon_tim_group_buffered(&mut dst[..len]);
            }
        }
        smem::mem_barrier();
        (target_ddr, len as u16)
    }

    pub(super) fn beacon_complete(&mut self, index: usize, vdev_id: u8, sent: bool) {
        if sent && self.cabq_last_dtim_vdev[index] == Some(vdev_id) {
            for slot in &mut self.cabq[index] {
                if !slot.active || slot.vdev_id != vdev_id {
                    continue;
                }
                if slot.remaining_dtims == 0 {
                    *slot = DtimCabqSlot::empty();
                } else {
                    slot.remaining_dtims -= 1;
                    slot.ready = true;
                }
            }
        }
        if sent && self.rings.has_buffered(index as u8 + 1) {
            let hw = HwschController::new(mac_idx_to_wmac(index));
            let delay = if index == 1 { PM_POLL_US } else { 3_000 };
            self.wake_at[index] = Some(hw.read_tsf1_lo(&PhysMmio).wrapping_add(delay));
        }
    }

    pub(super) fn beacon_tick(&mut self, index: usize) {
        self.rings.beacon_tick(index as u8 + 1);
        if let Some(ba) = self.tx_ba.get_mut(index) {
            let _ = ba.tick_all(BA_RETRY_COOLDOWN_BCNS);
        }
    }

    /// Pop a Q6-originated ADDBA Request ready for Ring 9 Mgmt TX on `index`.
    pub(super) fn take_pending_addba(&mut self, index: usize) -> Option<PendingAddbaTx> {
        self.pending_addba.get_mut(index)?.take()
    }

    /// Feed an inbound decrypted Management Action frame from `peer_id` into `index`'s TX BA table.
    pub(super) fn on_rx_block_ack_action(&mut self, index: usize, peer_id: u16, frame: &[u8]) {
        let Some(ba) = self.tx_ba.get_mut(index) else {
            return;
        };
        match classify_block_ack_action_frame(frame) {
            Some(ACTION_ADDBA_RESP) => {
                if let Some(resp) = parse_addba_resp(frame) {
                    let _ = ba.on_addba_resp(peer_id, &resp, BA_RETRY_COOLDOWN_BCNS);
                }
            }
            Some(ACTION_DELBA) => {
                if let Some(delba) = parse_delba(frame) {
                    let _ = ba.on_delba(peer_id, &delba, BA_RETRY_COOLDOWN_BCNS);
                }
            }
            _ => {}
        }
    }

    /// Record the latest valid hardware `0x0e9` 64-bit Compressed BlockAck status for `index`.
    pub(super) fn on_hw_compressed_ba(&mut self, index: usize, ba: CompressedBaStatus) {
        if ba.is_valid() {
            if let Some(slot) = self.last_ba_status.get_mut(index) {
                *slot = Some(ba);
            }
        }
    }

    /// Return the negotiated TX BlockAck window size when `(peer_id, tid)` is active on `index`.
    #[allow(dead_code)]
    pub(super) fn active_ba_win_size(&self, index: usize, peer_id: u16, tid: u8) -> Option<u16> {
        self.tx_ba.get(index)?.active_win_size(peer_id, tid)
    }

    /// Discard PS-buffered frames for `peer` (e.g. on PTK install/rekey) while preserving
    /// peer sequence counters and adaptive HT20/OFDM rate control capabilities.
    pub(super) fn discard_buffered_for_peer(&mut self, index: usize, peer: u16) {
        self.rings.discard_buffered(index as u8 + 1, Some(peer));
        let slot = usize::from(peer);
        if (1..=MAX_PEERS).contains(&slot) {
            if let Some(ba) = self.tx_ba.get_mut(index) {
                let mut tid = 0u8;
                while tid < 8 {
                    let _ =
                        ba.teardown_local(peer, tid, DELBA_REASON_END_BA, BA_PENDING_TIMEOUT_BCNS);
                    self.ba_tx_ok_streak[slot][usize::from(tid)] = 0;
                    tid += 1;
                }
            }
        }
        if let Transfer::Scheduled {
            mac_idx,
            peer_id,
            bufferable,
            ..
        } = &mut self.transfer
        {
            if *mac_idx == index && *peer_id == peer {
                *bufferable = false;
            }
        }
    }

    /// Full peer teardown on `WMI_PEER_DELETE_CMDID`: discard buffered frames AND reset
    /// sequence numbers, TX BlockAck sessions, and adaptive rate control state for `peer`.
    pub(super) fn retire_peer(&mut self, index: usize, peer: u16) {
        self.discard_buffered_for_peer(index, peer);
        if let Some(ba) = self.tx_ba.get_mut(index) {
            ba.retire_peer(peer);
        }
        if let Some(pending) = self.pending_addba.get_mut(index) {
            if pending.is_some_and(|req| req.peer_id == peer) {
                *pending = None;
            }
        }
        let slot = usize::from(peer);
        if (1..=MAX_PEERS).contains(&slot) {
            self.peer_sequences[slot] = [0; 17];
            self.ba_tx_ok_streak[slot] = [0; 8];
            self.peer_rc[slot] = Adaptive2gRateControl::default_2g();
        }
    }

    pub(super) fn scheduled(&self, index: usize) -> bool {
        matches!(
            self.transfer,
            Transfer::Scheduled { mac_idx, .. } | Transfer::ScheduledBatch { mac_idx, .. }
                if mac_idx == index
        )
    }

    pub(super) fn observe(&mut self, index: usize, event: HwschTxEvent) -> Option<DataTxOutcome> {
        if let Transfer::ScheduledBatch {
            mac_idx,
            tx,
            peer_id,
            vdev_id,
            tid,
            count,
            seqs,
            mpdu_lens,
            staged_bytes,
            preamble,
            mcs_or_rate_code,
            nss,
            rate_kbps,
            bw_mhz,
            gi,
            started,
            ..
        } = &mut self.transfer
        {
            if *mac_idx != index {
                return None;
            }
            let sched_cmdid = (tx.schedule_id & 0xffff) as u16;
            let status = tx.observe(event)?;
            clear_ampdu_staging(usize::from(*staged_bytes));

            let pid = *peer_id;
            let vid = *vdev_id;
            let tx_tid = *tid;
            let cnt = usize::from(*count).min(HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS);
            let seq_copy = *seqs;
            let len_copy = *mpdu_lens;
            let pre = *preamble;
            let mcs = *mcs_or_rate_code;
            let nss_val = *nss;
            let kbps = *rate_kbps;
            let bw = *bw_mhz;
            let gi_val = *gi;
            let started_tsf = *started;

            let ba = self.last_ba_status[index].take();
            let mut acked_mask = 0u8;
            let mut mpdu_acked = 0u8;
            let mut success_bytes = 0u32;
            if let Some(ba) = ba {
                let mut i = 0usize;
                while i < cnt {
                    if ba.is_seq_acked(seq_copy[i]) {
                        acked_mask |= 1u8 << i;
                        mpdu_acked = mpdu_acked.saturating_add(1);
                        success_bytes = success_bytes.saturating_add(u32::from(len_copy[i]));
                    }
                    i += 1;
                }
            } else if status == 0 {
                acked_mask = if cnt >= 8 { 0xff } else { (1u8 << cnt) - 1 };
                mpdu_acked = cnt as u8;
                let mut i = 0usize;
                while i < cnt {
                    success_bytes = success_bytes.saturating_add(u32::from(len_copy[i]));
                    i += 1;
                }
            }

            if mpdu_acked == 0
                && status == CMD_STATUS_FLUSHED
                && self.flush_retry_count[index] < MAX_AMPDU_FLUSH_RETRIES
            {
                let slot = usize::from(pid);
                if (1..=MAX_PEERS).contains(&slot) && tx_tid < 8 {
                    // Flushed before reaching the air: restore sequence start so receiver's
                    // BA reorder window sees no gap; fresh strictly-increasing CCMP PNs are
                    // still allocated on retry.
                    self.peer_sequences[slot][usize::from(tx_tid)] = seq_copy[0];
                }
                self.flush_retry_count[index] += 1;
                self.transfer = Transfer::Idle;
                return None;
            }
            self.flush_retry_count[index] = 0;

            let slot = usize::from(pid);
            if (1..=MAX_PEERS).contains(&slot) {
                let mut i = 0usize;
                while i < cnt {
                    let ok = (acked_mask & (1u8 << i)) != 0;
                    self.peer_rc[slot].on_tx_result(ok);
                    i += 1;
                }
                if mpdu_acked > 0 && tx_tid < 8 && cnt > 0 {
                    let next_ssn = seq_copy[cnt - 1].wrapping_add(1) & 0x0fff;
                    if let Some(ba) = self.tx_ba.get_mut(index) {
                        ba.update_active_ssn(pid, tx_tid, next_ssn);
                    }
                }
            }

            self.transfer = Transfer::ReleasingBatch {
                peer_id: pid,
                count: cnt as u8,
                acked_mask,
            };
            return Some(DataTxOutcome {
                status: if mpdu_acked > 0 { 0 } else { status.max(1) },
                peer_id: pid,
                vdev_id: vid,
                tid: tx_tid,
                seq_num: seq_copy[0],
                success_bytes,
                mpdu_tried: cnt as u8,
                mpdu_success: mpdu_acked,
                is_ampdu: true,
                preamble: pre,
                mcs_or_rate_code: mcs,
                nss: nss_val,
                rate_kbps: kbps,
                bw_mhz: bw,
                gi: gi_val,
                is_group: false,
                started_tsf,
                sched_cmdid,
                retries: if usize::from(mpdu_acked) == cnt {
                    0
                } else {
                    DATA_UNICAST_RETRIES
                },
            });
        }

        let Transfer::Scheduled {
            mac_idx,
            tx,
            peer_id,
            vdev_id,
            tid,
            seq_num,
            frame_len,
            preamble,
            mcs_or_rate_code,
            nss,
            rate_kbps,
            bw_mhz,
            gi,
            bufferable,
            is_group,
            is_eapol,
            from_cabq,
            started,
            ..
        } = &mut self.transfer
        else {
            return None;
        };
        if *mac_idx != index {
            return None;
        }
        let sched_cmdid = (tx.schedule_id & 0xffff) as u16;
        let status = tx.observe(event)?;
        clear_staging(usize::from(*frame_len));
        // A QCU filter result precedes PHY transmission. Retain only the
        // host mapping and revalidate the controlled port on each retry.
        const QCU_FILTERED: u8 = 5;
        if !*from_cabq
            && status == QCU_FILTERED
            && *bufferable
            && (1..=MAX_PEERS).contains(&usize::from(*peer_id))
        {
            let (ast, _) = super::peer_addresses(*peer_id);
            // SAFETY: the peer is live and its AST slot is owned by Q6.
            let aid = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ast).words[10])) };
            if self
                .rings
                .defer_filtered(&mut PhysMmio, *peer_id, (aid & 0x1fff) as u16)
            {
                if index == 1 && self.wake_at[index].is_none() {
                    let hw = HwschController::new(mac_idx_to_wmac(index));
                    self.wake_at[index] = Some(hw.read_tsf1_lo(&PhysMmio).wrapping_add(PM_POLL_US));
                }
                self.transfer = Transfer::Idle;
                return None;
            }
        }
        // Retry transient Ring 9 RX-collision flushes (`cmd_status == 7`, e.g. `flush = 0x46`)
        // in place without dropping the TCP segment or penalizing rate control; fresh PN allocated
        // on re-submission because `bufferable == true` guarantees `raw_iv.is_none()`.
        if !*from_cabq
            && !*is_group
            && *bufferable
            && status == CMD_STATUS_FLUSHED
            && self.flush_retry_count[index] < MAX_SINGLE_FLUSH_RETRIES
        {
            let slot = usize::from(*peer_id);
            if (1..=MAX_PEERS).contains(&slot) && *tid < 8 {
                self.peer_sequences[slot][usize::from(*tid)] = *seq_num;
            }
            self.flush_retry_count[index] += 1;
            self.transfer = Transfer::Idle;
            return None;
        }
        self.flush_retry_count[index] = 0;
        let outcome = DataTxOutcome {
            status,
            peer_id: *peer_id,
            vdev_id: *vdev_id,
            tid: *tid,
            seq_num: *seq_num,
            success_bytes: if status == 0 {
                u32::from(*frame_len)
            } else {
                0
            },
            mpdu_tried: 1,
            mpdu_success: u8::from(status == 0),
            is_ampdu: false,
            preamble: *preamble,
            mcs_or_rate_code: *mcs_or_rate_code,
            nss: *nss,
            rate_kbps: *rate_kbps,
            bw_mhz: *bw_mhz,
            gi: *gi,
            is_group: *is_group,
            started_tsf: *started,
            sched_cmdid,
            retries: if status == 0 || *is_group {
                0
            } else {
                DATA_UNICAST_RETRIES
            },
        };
        // Feed unicast delivery outcomes into 2.4 GHz adaptive HT20/11g/11b rate control
        // and advance / initiate per-`(peer, tid)` Immediate TX BlockAck sessions.
        let pid = *peer_id;
        let vid = *vdev_id;
        let tx_tid = *tid;
        let tx_seq = *seq_num;
        let group = *is_group;
        let eapol = *is_eapol;
        let cabq = *from_cabq;
        let slot = usize::from(pid);
        if !group && (1..=MAX_PEERS).contains(&slot) {
            if eapol {
                self.peer_rc[slot].on_eapol_tx_result(status == 0);
            } else {
                self.peer_rc[slot].on_tx_result(status == 0);
                if tx_tid < 8 {
                    let tid_idx = usize::from(tx_tid);
                    if status == 0 {
                        let next_ssn = tx_seq.wrapping_add(1) & 0x0fff;
                        if let Some(ba) = self.tx_ba.get_mut(index) {
                            if ba.is_active(pid, tx_tid) {
                                ba.update_active_ssn(pid, tx_tid, next_ssn);
                            } else if self.peer_rc[slot].ht_supported
                                && ba.can_initiate(pid, tx_tid)
                            {
                                let streak = self.ba_tx_ok_streak[slot][tid_idx].saturating_add(1);
                                self.ba_tx_ok_streak[slot][tid_idx] = streak;
                                if streak >= BA_ADDBA_TRIGGER_ACKS
                                    && self.pending_addba[index].is_none()
                                {
                                    let ssn = self.peer_sequences[slot][tid_idx];
                                    if let Some(params) = ba.begin_addba(
                                        pid,
                                        tx_tid,
                                        ssn,
                                        BA_DEFAULT_WIN_SIZE,
                                        BA_PENDING_TIMEOUT_BCNS,
                                    ) {
                                        self.ba_tx_ok_streak[slot][tid_idx] = 0;
                                        self.pending_addba[index] = Some(PendingAddbaTx {
                                            vdev_id: vid,
                                            peer_id: pid,
                                            params,
                                        });
                                    }
                                }
                            }
                        }
                    } else {
                        self.ba_tx_ok_streak[slot][tid_idx] = 0;
                    }
                }
            }
        }
        let _ = self.last_ba_status[index].take();
        if cabq {
            self.transfer = Transfer::Idle;
        } else {
            self.transfer = Transfer::Releasing {
                peer_id: pid,
                delivered: status == 0,
            };
        }
        Some(outcome)
    }

    pub(super) fn stop(&mut self, index: usize) {
        self.wake_at[index] = None;
        self.cabq_last_dtim_vdev[index] = None;
        self.cabq[index] = [DtimCabqSlot::empty(); DTIM_CABQ_SLOTS];
        self.pending_addba[index] = None;
        self.last_ba_status[index] = None;
        self.flush_retry_count[index] = 0;
        if let Some(ba) = self.tx_ba.get_mut(index) {
            ba.reset();
        }
        if index == 1 {
            self.ba_tx_ok_streak = [[0; 8]; MAX_PEERS + 1];
        }
        self.rings.discard_buffered(index as u8 + 1, None);
        self.cancel(index);
    }

    pub(super) fn cancel(&mut self, index: usize) {
        self.flush_retry_count[index] = 0;
        match self.transfer {
            Transfer::Scheduled {
                mac_idx,
                peer_id,
                frame_len,
                from_cabq,
                ..
            } if index == mac_idx => {
                clear_staging(usize::from(frame_len));
                self.transfer = if from_cabq {
                    Transfer::Idle
                } else {
                    Transfer::Releasing {
                        peer_id,
                        delivered: false,
                    }
                };
            }
            Transfer::ScheduledBatch {
                mac_idx,
                peer_id,
                count,
                staged_bytes,
                ..
            } if index == mac_idx => {
                clear_ampdu_staging(usize::from(staged_bytes));
                self.transfer = Transfer::ReleasingBatch {
                    peer_id,
                    count,
                    acked_mask: 0,
                };
            }
            _ => {}
        }
    }

    pub(super) fn expired(&mut self, io: &PhysMmio) -> Option<usize> {
        let (mac_idx, tx, started, ticks) = match &mut self.transfer {
            Transfer::Scheduled {
                mac_idx,
                tx,
                started,
                ticks,
                ..
            }
            | Transfer::ScheduledBatch {
                mac_idx,
                tx,
                started,
                ticks,
                ..
            } => (*mac_idx, tx, *started, ticks),
            _ => return None,
        };
        *ticks = ticks.saturating_add(1);
        let clock = HwschController::new(mac_idx_to_wmac(mac_idx)).read_tsf1_lo(io);
        if clock.wrapping_sub(started) >= 500_000 || *ticks >= MGMT_TX_TIMEOUT_TICKS {
            if tx.command_seen() {
                // A missing SU response cannot pin the host cookie after TXDMA retired.
                self.cancel(mac_idx);
                return None;
            }
            return Some(mac_idx);
        }
        None
    }

    pub(super) fn poll(&mut self, io: &mut PhysMmio, macs: &mut [MacSafeState; 2]) {
        match self.transfer {
            Transfer::Scheduled { .. } | Transfer::ScheduledBatch { .. } => return,
            Transfer::Releasing { delivered, peer_id } => {
                if !self.rings.finish(io, delivered, peer_id) {
                    return;
                }
                self.transfer = Transfer::Idle;
            }
            Transfer::ReleasingBatch {
                peer_id,
                count,
                acked_mask,
            } => {
                if !self
                    .rings
                    .finish_batch(io, acked_mask, usize::from(count), peer_id)
                {
                    return;
                }
                self.transfer = Transfer::Idle;
            }
            Transfer::Idle => {}
        }
        for (index, wake) in self.wake_at.iter_mut().enumerate() {
            let Some(due) = *wake else {
                continue;
            };
            let hw = HwschController::new(mac_idx_to_wmac(index));
            let now = hw.read_tsf1_lo(io);
            if now.wrapping_sub(due) >= 0x8000_0000 {
                continue;
            }
            let pdev = index as u8 + 1;
            *wake = None;
            if !self.rings.has_buffered(pdev) {
                continue;
            }
            if index == 1 {
                self.rings.wake_buffered(pdev, &hw.sleeping_peers(io));
                *wake = Some(now.wrapping_add(PM_POLL_US));
            } else {
                self.rings.after_beacon(pdev);
            }
        }

        // Priority 1 after DTIM beacon: drain ready CABQ group/broadcast frames so sleeping STAs
        // receive ARP/DHCP/mDNS immediately following their VDEV's DTIM beacon with MoreData set.
        for index in 0..2 {
            let Some(slot_idx) = self.cabq[index]
                .iter()
                .position(|slot| slot.active && slot.ready)
            else {
                continue;
            };
            let mac = &mut macs[index];
            let hwsch = HwschController::new(mac_idx_to_wmac(index));
            if !mac.vdev_up
                || !mac.has_active_bcn()
                || !mac.tx_armed
                || mac.pending_mgmt.is_some()
                || mac.pending_bcn.is_some()
                || hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).ok() != Some(mac.hwsch_mgmt_hp)
            {
                continue;
            }
            let slot = self.cabq[index][slot_idx];
            self.cabq[index][slot_idx] = DtimCabqSlot::empty();
            let more_cabq = self.cabq[index]
                .iter()
                .any(|s| s.active && s.ready && s.vdev_id == slot.vdev_id);
            if let Some(bcn) = mac.find_bcn_slot(slot.vdev_id).copied() {
                let len = usize::from(slot.msdu_len).min(DTIM_CABQ_MAX_MSDU);
                if let Some(transfer) = self.submit_payload(
                    io,
                    mac,
                    &bcn,
                    index,
                    &slot.exit,
                    &slot.msdu[..len],
                    true,
                    more_cabq,
                ) {
                    self.transfer = transfer;
                    return;
                }
            }
        }

        let Some(exit) = self.rings.front(io).copied() else {
            return;
        };
        let target = usize::from(exit.pdev_id()).checked_sub(1).and_then(|idx| {
            let mac = macs.get(idx)?;
            let vdev_id = exit.vdev_id()?;
            if self.rings.retry_expired() || !mac.vdev_up || !mac.tx_armed {
                return None;
            }
            let bcn = mac.find_bcn_slot(vdev_id).copied()?;
            Some((idx, bcn))
        });
        if let Some((index, bcn)) = target {
            let mac = &mut macs[index];
            let hwsch = HwschController::new(mac_idx_to_wmac(index));
            if mac.pending_mgmt.is_some()
                || mac.pending_bcn.is_some()
                || hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).ok() != Some(mac.hwsch_mgmt_hp)
            {
                return;
            }
            if let Some(transfer) = self.try_submit_ampdu_batch(io, mac, &bcn, index) {
                self.transfer = transfer;
                return;
            }
            if let Some(transfer) = self.submit(io, mac, &bcn, index, &exit) {
                self.transfer = transfer;
                return;
            }
        }
        self.transfer = Transfer::Releasing {
            peer_id: 0,
            delivered: false,
        };
    }

    /// Try to aggregate `2..=6` consecutive same-`(pdev, vdev, peer, tid)` QoS unicast MPDUs
    /// into one 2.4 GHz HT20 A-MPDU (`BA_64BIT`, `response_type = 4`) when Immediate TX BlockAck
    /// is negotiated and active for `(peer_id, tid)`. Returns `None` cleanly (falling back to
    /// 1-MPDU `submit()`) if fewer than 2 eligible frames are queued or the rate is non-HT.
    fn try_submit_ampdu_batch(
        &mut self,
        io: &mut PhysMmio,
        mac: &mut MacSafeState,
        bcn: &VdevBeaconSlot,
        index: usize,
    ) -> Option<Transfer> {
        let mut exits = [TclExit { words: [0; 46] }; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        let peeked = self.rings.peek_batch(io, &mut exits);
        if peeked < 2 {
            return None;
        }

        let target_pdev = index as u8 + 1;
        let bss = ApBss {
            bssid: bcn.mac_addr,
            vdev_id: bcn.vdev_id,
            privacy: bcn.privacy,
        };
        let (addr0, len0) = exits[0].host_buffer()?;
        // SAFETY: TCL validated this direct DMA mapping; Linux holds it immutable until WBM release.
        let msdu0 = unsafe { slice::from_raw_parts(addr0 as *const u8, len0) };
        let pkt0 = ApTxPacket::parse(bss, &exits[0], msdu0)?;
        if pkt0.is_group() || !pkt0.can_buffer() {
            return None;
        }
        let tid = pkt0.tid()?;
        if tid >= 8 {
            return None;
        }
        let receiver = pkt0.receiver();
        let slot = (1..=MAX_PEERS).find(|&s| {
            // SAFETY: Single-threaded Q6 T0 execution.
            let peer = unsafe { &PEER_KEYS[s] };
            peer.matches_peer(bss.vdev_id, s as u16, receiver)
        })?;
        let peer_id = slot as u16;
        let win_size = self.tx_ba.get(index)?.active_win_size(peer_id, tid)?;
        if win_size < 2 {
            return None;
        }

        let ofdm_only = index == 0 || bcn.ofdm_only;
        let choice = self.peer_rc[slot].select_rate(false, false, ofdm_only);
        if !matches!(choice, Rate2gChoice::Ht20 { .. }) {
            return None;
        }

        let max_mpdus = usize::from(win_size).min(HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS);
        let scan_limit = peeked.min(max_mpdus);
        let mut pkt_slots: [MaybeUninit<ApTxPacket<'_>>; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS] =
            [const { MaybeUninit::uninit() }; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        pkt_slots[0].write(pkt0);
        let mut count = 1usize;

        while count < scan_limit {
            let ex = &exits[count];
            if ex.pdev_id() != target_pdev || ex.vdev_id() != Some(bss.vdev_id) {
                break;
            }
            let Some((addr, len)) = ex.host_buffer() else {
                break;
            };
            // SAFETY: TCL validated this direct DMA mapping; Linux holds it immutable until WBM release.
            let msdu = unsafe { slice::from_raw_parts(addr as *const u8, len) };
            let Some(pkt) = ApTxPacket::parse(bss, ex, msdu) else {
                break;
            };
            if pkt.is_group()
                || !pkt.can_buffer()
                || pkt.receiver() != receiver
                || pkt.tid() != Some(tid)
            {
                break;
            }
            pkt_slots[count].write(pkt);
            count += 1;
        }

        if count < 2 {
            return None;
        }

        // SAFETY: `pkt_slots[..count]` are initialized and `ApTxPacket` has no Drop glue.
        let packets: &[ApTxPacket<'_>] =
            unsafe { slice::from_raw_parts(pkt_slots.as_ptr() as *const ApTxPacket<'_>, count) };

        let tid_idx = usize::from(tid);
        let base_seq = self.peer_sequences[slot][tid_idx];
        let ppdu_id = mac.ppdu_seq.max(1);
        let chain_mask = if index == 1 && mac.active_tx_chain_mask == TWO_CHAIN_01_MASK {
            TWO_CHAIN_01_MASK
        } else if index == 0 && mac.active_tx_chain_mask == COUPLED_5G_2CHAIN_45_MASK {
            COUPLED_5G_2CHAIN_45_MASK
        } else if index == 0 && mac.active_tx_chain_mask == COUPLED_5G_CHAIN_4_MASK {
            COUPLED_5G_CHAIN_4_MASK
        } else {
            SINGLE_CHAIN_0_MASK
        };
        let max_pwr = if chain_mask == TWO_CHAIN_01_MASK || chain_mask == COUPLED_5G_2CHAIN_45_MASK
        {
            28
        } else {
            20
        };
        let max_nss = chain_mask.count_ones() as u8;
        let schedule = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: AMPDU_FRAME_BASE,
            ppdu_id,
            mac_id: index as u8,
            ring_idx: HWSCH_RING_MGMT,
            seq_num: base_seq,
            chain_mask,
            power_half_dbm: mac.tx_power_half_dbm.min(max_pwr),
        };
        let hw_tx = rate_2g_to_hw_tx_rate(choice, max_nss);
        let tx_nss = hw_tx.nss();
        let spec = TxRateSpec::new(hw_tx, DATA_UNICAST_RETRIES);
        // Build MPDUs + IP/TCP/UDP checksums + HWSCH TLV chain in L1/L2 cached `.bss`, then burst
        // out to uncached DDR via 64-bit aligned `copy_to_ddr()` (~20x fewer AXI beats!).
        // SAFETY: Single-threaded Q6 T0 owns `PEER_KEYS[slot]` and `TX_STAGE_CACHE`.
        let (batch, staged_bytes) = unsafe {
            let peer = &mut PEER_KEYS[slot];
            let cache = &mut *TX_STAGE_CACHE.0.get();
            let built = ApTxPacket::build_ampdu_batch(
                packets,
                schedule,
                spec,
                Some(peer),
                &mut cache.ampdu,
                &mut cache.tlv,
            );
            let Ok(batch) = built else {
                cache.tlv[0x208..0x240].fill(0);
                return None;
            };
            let mut staged_end = AMPDU_FRAME_BASE;
            for &(addr, len) in &batch.mpdu_addrs[..batch.count] {
                let end = addr.saturating_add(u32::from(len));
                if end > staged_end {
                    staged_end = end;
                }
            }
            let staged_bytes = staged_end
                .saturating_sub(AMPDU_FRAME_BASE)
                .min(AMPDU_FRAME_CAPACITY as u32) as usize;
            copy_to_ddr(AMPDU_FRAME_BASE, &cache.ampdu[..staged_bytes]);
            copy_to_ddr(DATA_TLV_BASE, &cache.tlv);
            cache.tlv[0x208..0x240].fill(0);
            (batch, staged_bytes as u16)
        };

        let started = HwschController::new(mac_idx_to_wmac(index)).read_tsf1_lo(io);
        self.last_ba_status[index] = None;
        if submit_hwsch_cmd(
            io,
            index,
            HWSCH_RING_MGMT,
            mgmt_cmd_ring_paddr(index),
            &mut mac.hwsch_mgmt_hp,
            &batch.command,
        )
        .is_none()
        {
            clear_ampdu_staging(usize::from(staged_bytes));
            return None;
        }

        mac.ppdu_seq = ppdu_id.wrapping_add(1).max(1);
        self.peer_sequences[slot][tid_idx] = base_seq.wrapping_add(batch.count as u16) & 0x0fff;
        let mut seqs = [0u16; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        let mut mpdu_lens = [0u16; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        let mut i = 0usize;
        while i < batch.count {
            seqs[i] = base_seq.wrapping_add(i as u16) & 0x0fff;
            mpdu_lens[i] = batch.mpdu_addrs[i].1;
            i += 1;
        }

        Some(Transfer::ScheduledBatch {
            mac_idx: index,
            tx: PendingHwschTx::new(batch.command.schedule_id, true),
            peer_id,
            vdev_id: bss.vdev_id,
            tid,
            count: batch.count as u8,
            seqs,
            mpdu_lens,
            staged_bytes,
            preamble: choice.preamble(),
            mcs_or_rate_code: choice.mcs_or_rate_code(),
            nss: tx_nss,
            rate_kbps: choice.rate_kbps(),
            bw_mhz: mac.chan_bw_mhz.max(20),
            gi: u8::from(choice.short_gi()),
            started,
            ticks: 0,
        })
    }

    fn submit(
        &mut self,
        io: &mut PhysMmio,
        mac: &mut MacSafeState,
        bcn: &VdevBeaconSlot,
        index: usize,
        exit: &TclExit,
    ) -> Option<Transfer> {
        let (address, length) = exit.host_buffer()?;
        // SAFETY: TCL validated this direct DMA mapping. Linux keeps the
        // buffer immutable and mapped through the WBM completion.
        let msdu = unsafe { slice::from_raw_parts(address as *const u8, length) };
        self.submit_payload(io, mac, bcn, index, exit, msdu, false, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_payload(
        &mut self,
        io: &mut PhysMmio,
        mac: &mut MacSafeState,
        bcn: &VdevBeaconSlot,
        index: usize,
        exit: &TclExit,
        msdu: &[u8],
        from_cabq: bool,
        more_cabq: bool,
    ) -> Option<Transfer> {
        let bss = ApBss {
            bssid: bcn.mac_addr,
            vdev_id: bcn.vdev_id,
            privacy: bcn.privacy,
        };
        let mut packet = ApTxPacket::parse(bss, exit, msdu)?;

        // Buffer broadcast/multicast frames until the next DTIM beacon whenever any STA
        // on this radio is currently in power save (or has buffered PS traffic).
        if !from_cabq && packet.is_group() {
            let pdev = index as u8 + 1;
            let hwsch = HwschController::new(mac_idx_to_wmac(index));
            let any_sleeping = self.rings.has_buffered(pdev)
                || hwsch.sleeping_peers(io).iter().any(|&peer| peer != 0);
            if any_sleeping && self.enqueue_cabq(index, bss.vdev_id, exit, msdu) {
                // Host DMA buffer has been copied into static CABQ; release host mapping now.
                return Some(Transfer::Releasing {
                    peer_id: 0,
                    delivered: true,
                });
            }
        }

        packet.set_more_data(self.rings.more_data());
        let slot = if packet.is_group() {
            if bss.privacy {
                let id = self.active_gtk[usize::from(bss.vdev_id)]?;
                Some(group_slot(bss.vdev_id, id))
            } else {
                None
            }
        } else {
            let slot = (1..=MAX_PEERS).find(|&slot| {
                // SAFETY: the WMI dispatcher and this poll run on the same Q6 thread.
                let peer = unsafe { &PEER_KEYS[slot] };
                peer.matches_peer(bss.vdev_id, slot as u16, packet.receiver())
            })?;
            Some(slot)
        };
        // SAFETY: one key slot per peer or GTK, selected above, with no other
        // live references during PN allocation.
        let peer = slot.map(|slot| unsafe { &mut PEER_KEYS[slot] });
        let peer_id = peer.as_deref().map_or(0, |key| key.sw_peer_id);
        let is_group = packet.is_group();
        let tid = packet.tid().unwrap_or(16);
        let tid_idx = usize::from(tid);
        let seq_num = if is_group {
            self.group_sequences[usize::from(bss.vdev_id) & 0x0f]
        } else if (1..=MAX_PEERS).contains(&usize::from(peer_id)) {
            self.peer_sequences[usize::from(peer_id)][tid_idx]
        } else {
            0
        };
        let ppdu_id = mac.ppdu_seq.max(1);
        let chain_mask = if index == 1 && mac.active_tx_chain_mask == TWO_CHAIN_01_MASK {
            TWO_CHAIN_01_MASK
        } else if index == 0 && mac.active_tx_chain_mask == COUPLED_5G_2CHAIN_45_MASK {
            COUPLED_5G_2CHAIN_45_MASK
        } else if index == 0 && mac.active_tx_chain_mask == COUPLED_5G_CHAIN_4_MASK {
            COUPLED_5G_CHAIN_4_MASK
        } else {
            SINGLE_CHAIN_0_MASK
        };
        let max_pwr = if chain_mask == TWO_CHAIN_01_MASK || chain_mask == COUPLED_5G_2CHAIN_45_MASK
        {
            28
        } else {
            20
        };
        let max_nss = chain_mask.count_ones() as u8;
        let schedule = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id,
            mac_id: index as u8,
            ring_idx: HWSCH_RING_MGMT,
            seq_num,
            chain_mask,
            power_half_dbm: mac.tx_power_half_dbm.min(max_pwr),
        };
        // Select adaptive dual-band TX rate:
        // - 5 GHz (`index == 0`): 11n HT20 -> 11a OFDM (`ofdm_only = true`, ZERO 11b CCK!)
        // - 2.4 GHz (`index == 1`): 11n HT20 (1SS/2SS) -> 11g OFDM -> 11b CCK
        let is_eapol = !is_group && !packet.can_buffer();
        let ofdm_only = index == 0 || bcn.ofdm_only;
        let (rate_spec, preamble, mcs_or_rate_code, nss, rate_kbps, gi) = {
            let choice = if is_group {
                if ofdm_only {
                    Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[4])
                // 6M OFDM
                } else {
                    Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[1])
                    // 2M CCK
                }
            } else if (1..=MAX_PEERS).contains(&usize::from(peer_id)) {
                self.peer_rc[usize::from(peer_id)].select_rate(is_eapol, false, ofdm_only)
            } else if ofdm_only {
                Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[4])
            } else {
                Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[1])
            };
            let retries = if is_group { 0 } else { DATA_UNICAST_RETRIES };
            let hw_tx = rate_2g_to_hw_tx_rate(choice, max_nss);
            let tx_nss = hw_tx.nss();
            (
                Some(TxRateSpec::new(hw_tx, retries)),
                choice.preamble(),
                choice.mcs_or_rate_code(),
                tx_nss,
                choice.rate_kbps(),
                u8::from(choice.short_gi()),
            )
        };
        // Build MPDU + IP/TCP/UDP checksums + HWSCH TLV chain in L1/L2 cached `.bss`, then burst
        // out to uncached DDR via 64-bit aligned `copy_to_ddr()` (~20x faster than uncached builds).
        // SAFETY: Single-threaded Q6 T0 owns `TX_STAGE_CACHE` and the two reserved DDR buffers.
        let (command, frame_bytes) = unsafe {
            let cache = &mut *TX_STAGE_CACHE.0.get();
            let built = if let Some(spec) = rate_spec {
                packet.build_with_tx_rate(schedule, spec, peer, &mut cache.frame, &mut cache.tlv)
            } else {
                packet.build(schedule, peer, &mut cache.frame, &mut cache.tlv)
            };
            let Ok((command, frame_bytes)) = built else {
                cache.tlv[0x208..0x240].fill(0);
                return None;
            };
            if from_cabq && more_cabq {
                // Set 802.11 MoreData bit on intermediate DTIM CABQ group frames (CCMP/GCMP AAD
                // masks MoreData to 0 per IEEE 802.11-2020 §12.5.3.3.3).
                cache.frame[1] |= FC_MORE_DATA_HI_BIT;
            }
            let copy_len = frame_bytes.min(FRAME_CAPACITY);
            copy_to_ddr(DATA_FRAME_BASE, &cache.frame[..copy_len]);
            copy_to_ddr(DATA_TLV_BASE, &cache.tlv);
            cache.tlv[0x208..0x240].fill(0);
            (command, frame_bytes)
        };
        let started = HwschController::new(mac_idx_to_wmac(index)).read_tsf1_lo(io);
        if submit_hwsch_cmd(
            io,
            index,
            HWSCH_RING_MGMT,
            mgmt_cmd_ring_paddr(index),
            &mut mac.hwsch_mgmt_hp,
            &command,
        )
        .is_none()
        {
            clear_staging(frame_bytes);
            return None;
        }
        mac.ppdu_seq = ppdu_id.wrapping_add(1).max(1);
        let next_seq = seq_num.wrapping_add(1) & 0xfff;
        if is_group {
            self.group_sequences[usize::from(bss.vdev_id) & 0x0f] = next_seq;
        } else if (1..=MAX_PEERS).contains(&usize::from(peer_id)) {
            self.peer_sequences[usize::from(peer_id)][tid_idx] = next_seq;
        }
        Some(Transfer::Scheduled {
            mac_idx: index,
            tx: PendingHwschTx::new(command.schedule_id, !is_group),
            peer_id,
            vdev_id: bss.vdev_id,
            tid,
            seq_num,
            frame_len: frame_bytes.min(usize::from(u16::MAX)) as u16,
            preamble,
            mcs_or_rate_code,
            nss,
            rate_kbps,
            bw_mhz: mac.chan_bw_mhz.max(20),
            gi,
            bufferable: packet.can_buffer(),
            is_group,
            is_eapol,
            from_cabq,
            started,
            ticks: 0,
        })
    }
}

fn clear_staging(frame_bytes: usize) {
    let clear_len = frame_bytes.saturating_add(7).min(FRAME_CAPACITY);
    zero_ddr(DATA_TLV_BASE, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
    zero_ddr(DATA_FRAME_BASE, clear_len);
}

fn clear_ampdu_staging(staged_bytes: usize) {
    let clear_len = staged_bytes.saturating_add(7).min(AMPDU_FRAME_CAPACITY);
    zero_ddr(DATA_TLV_BASE, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
    zero_ddr(AMPDU_FRAME_BASE, clear_len);
}
