//! Single-producer AP data TX. Management frames take priority on ring 9.
//! TCL owns the host mapping until FW2WBM has accepted its completion.

use super::super::{group_slot, PEER_KEYS};
use super::{
    mac_idx_to_wmac, mgmt_cmd_ring_paddr, submit_hwsch_cmd, zero_ddr, HwschController,
    MacSafeState, PhysMmio, VdevBeaconSlot, HWSCH_CMD_TYPE2_TLV_BUF_SIZE, HWSCH_RING_MGMT,
    MGMT_TX_TIMEOUT_TICKS,
};
use crate::htc_wmi_htt::MAX_PEERS;
use crate::smem;
use ath11k_ipq_fw::wmi::{
    beacon_tim_dtim_info, mark_beacon_tim_group_buffered, Adaptive2gRateControl, Legacy2gRate,
    LinuxPeerCapabilities, Rate2gChoice,
};
use ath11k_wcss_hw::ap_tx::{
    ApBss, ApTxPacket, ApTxRings, ApTxSchedule, TclExit, DATA_FRAME_BASE, DATA_TLV_BASE,
    FRAME_CAPACITY, TCL_EXIT_BASE,
};
use ath11k_wcss_hw::rf_cal::SINGLE_CHAIN_0_MASK;
use ath11k_wcss_hw::umac_lmac_hw::{
    HtTxRate, HwschTxEvent, LegacyTxRate, PendingHwschTx, TxRate, TxRateSpec,
};
use core::slice;

const PM_POLL_US: u32 = 500;
const DTIM_CABQ_SLOTS: usize = 4;
const DTIM_CABQ_MAX_MSDU: usize = 1600;
const DTIM_CABQ_MAX_DTIMS: u8 = 2;
const DATA_UNICAST_RETRIES: u8 = 6;
const FC_MORE_DATA_HI_BIT: u8 = 1 << 5;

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

/// Convert `Rate2gChoice` (HT20 1SS or 11g OFDM / 11b CCK) into `ath11k-wcss-hw` `TxRate`.
fn rate_2g_to_hw_tx_rate(choice: Rate2gChoice) -> TxRate {
    match choice {
        Rate2gChoice::Legacy(r) => TxRate::Legacy(legacy_2g_to_hw_rate(r)),
        Rate2gChoice::Ht20 {
            mcs,
            short_gi,
            ldpc,
        } => {
            let ht = HtTxRate::new(mcs & 0x07, short_gi, ldpc).unwrap_or_else(HtTxRate::mcs0);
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
    pub frame_len: u16,
    pub preamble: u8,
    pub mcs_or_rate_code: u8,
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
    Releasing {
        peer_id: u16,
        delivered: bool,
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
        vdev_id: u8,
        peer_id: u16,
        caps: &LinuxPeerCapabilities,
    ) {
        let slot = usize::from(peer_id);
        if !(1..=MAX_PEERS).contains(&slot) {
            return;
        }
        let mut rc = Adaptive2gRateControl::from_capabilities(caps);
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
    }

    /// Discard PS-buffered frames for `peer` (e.g. on PTK install/rekey) while preserving
    /// peer sequence counters and adaptive HT20/OFDM rate control capabilities.
    pub(super) fn discard_buffered_for_peer(&mut self, index: usize, peer: u16) {
        self.rings.discard_buffered(index as u8 + 1, Some(peer));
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
    /// sequence numbers and adaptive rate control state for `peer`.
    pub(super) fn retire_peer(&mut self, index: usize, peer: u16) {
        self.discard_buffered_for_peer(index, peer);
        let slot = usize::from(peer);
        if (1..=MAX_PEERS).contains(&slot) {
            self.peer_sequences[slot] = [0; 17];
            self.peer_rc[slot] = Adaptive2gRateControl::default_2g();
        }
    }

    pub(super) fn scheduled(&self, index: usize) -> bool {
        matches!(self.transfer, Transfer::Scheduled { mac_idx, .. } if mac_idx == index)
    }

    pub(super) fn observe(&mut self, index: usize, event: HwschTxEvent) -> Option<DataTxOutcome> {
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
        clear_staging();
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
        let outcome = DataTxOutcome {
            status,
            peer_id: *peer_id,
            vdev_id: *vdev_id,
            tid: *tid,
            seq_num: *seq_num,
            frame_len: *frame_len,
            preamble: *preamble,
            mcs_or_rate_code: *mcs_or_rate_code,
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
        // Feed unicast delivery outcomes into 2.4 GHz adaptive HT20/11g/11b rate control.
        let pid = *peer_id;
        let group = *is_group;
        let eapol = *is_eapol;
        let cabq = *from_cabq;
        if index == 1 && !group && (1..=MAX_PEERS).contains(&usize::from(pid)) {
            if eapol {
                self.peer_rc[usize::from(pid)].on_eapol_tx_result(status == 0);
            } else {
                self.peer_rc[usize::from(pid)].on_tx_result(status == 0);
            }
        }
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
        self.rings.discard_buffered(index as u8 + 1, None);
        self.cancel(index);
    }

    fn cancel(&mut self, index: usize) {
        if let Transfer::Scheduled {
            mac_idx,
            peer_id,
            from_cabq,
            ..
        } = self.transfer
        {
            if index == mac_idx {
                clear_staging();
                self.transfer = if from_cabq {
                    Transfer::Idle
                } else {
                    Transfer::Releasing {
                        peer_id,
                        delivered: false,
                    }
                };
            }
        }
    }

    pub(super) fn expired(&mut self, io: &PhysMmio) -> Option<usize> {
        let Transfer::Scheduled {
            mac_idx,
            tx,
            started,
            ticks,
            ..
        } = &mut self.transfer
        else {
            return None;
        };
        *ticks = ticks.saturating_add(1);
        let clock = HwschController::new(mac_idx_to_wmac(*mac_idx)).read_tsf1_lo(io);
        if clock.wrapping_sub(*started) >= 100_000 || *ticks >= MGMT_TX_TIMEOUT_TICKS {
            if tx.command_seen() {
                // A missing SU response cannot pin the host cookie after TXDMA retired.
                let index = *mac_idx;
                self.cancel(index);
                return None;
            }
            return Some(*mac_idx);
        }
        None
    }

    pub(super) fn poll(&mut self, io: &mut PhysMmio, macs: &mut [MacSafeState; 2]) {
        match self.transfer {
            Transfer::Scheduled { .. } => return,
            Transfer::Releasing { delivered, peer_id } => {
                if !self.rings.finish(io, delivered, peer_id) {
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
        let schedule = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id,
            mac_id: index as u8,
            ring_idx: HWSCH_RING_MGMT,
            seq_num,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: mac.tx_power_half_dbm.min(20),
        };
        // Select adaptive 2.4 GHz 11n HT20 -> 11g OFDM -> 11b CCK TX rate (preserving 5 GHz default).
        let is_eapol = !is_group && !packet.can_buffer();
        let (rate_spec, preamble, mcs_or_rate_code, rate_kbps, gi) = if index == 1 {
            let choice = if is_group {
                if bcn.ofdm_only {
                    Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[4])
                // 6M OFDM
                } else {
                    Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[1])
                    // 2M CCK
                }
            } else if (1..=MAX_PEERS).contains(&usize::from(peer_id)) {
                self.peer_rc[usize::from(peer_id)].select_rate(is_eapol, false, bcn.ofdm_only)
            } else if bcn.ofdm_only {
                Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[4])
            } else {
                Rate2gChoice::Legacy(ath11k_ipq_fw::wmi::LEGACY_2G_RATES[1])
            };
            let retries = if is_group { 0 } else { DATA_UNICAST_RETRIES };
            let hw_tx = rate_2g_to_hw_tx_rate(choice);
            (
                Some(TxRateSpec::new(hw_tx, retries)),
                choice.preamble(),
                choice.mcs_or_rate_code(),
                choice.rate_kbps(),
                u8::from(choice.short_gi()),
            )
        } else {
            // 5 GHz default path uses 6 Mbps OFDM (`ATH11K_HW_RATE_OFDM_6M = 3`).
            (None, 0u8, 3u8, 6_000u32, 0u8)
        };
        // SAFETY: the two reserved, non-overlapping Q6 buffers are idle
        // until the HWSCH doorbell below. No other ring uses this storage.
        let built = unsafe {
            let frame_buf = slice::from_raw_parts_mut(DATA_FRAME_BASE as *mut u8, FRAME_CAPACITY);
            let tlv_buf =
                slice::from_raw_parts_mut(DATA_TLV_BASE as *mut u8, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
            if let Some(spec) = rate_spec {
                packet.build_with_tx_rate(schedule, spec, peer, frame_buf, tlv_buf)
            } else {
                packet.build(schedule, peer, frame_buf, tlv_buf)
            }
        };
        let Ok((command, frame_bytes)) = built else {
            clear_staging();
            return None;
        };
        if from_cabq && more_cabq {
            // Set 802.11 MoreData bit on intermediate DTIM CABQ group frames (CCMP/GCMP AAD
            // masks MoreData to 0 per IEEE 802.11-2020 §12.5.3.3.3).
            // SAFETY: DATA_FRAME_BASE holds the freshly built 802.11 header before HWSCH doorbell.
            unsafe {
                let fc_hi = (DATA_FRAME_BASE + 1) as *mut u8;
                let cur = core::ptr::read_volatile(fc_hi);
                core::ptr::write_volatile(fc_hi, cur | FC_MORE_DATA_HI_BIT);
            }
        }
        let started = HwschController::new(mac_idx_to_wmac(index)).read_tsf1_lo(io);
        smem::mem_barrier();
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
            clear_staging();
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

fn clear_staging() {
    zero_ddr(DATA_TLV_BASE, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
    zero_ddr(DATA_FRAME_BASE, FRAME_CAPACITY);
}
