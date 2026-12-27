//! Single-producer AP data TX. Management frames take priority on ring 9.
//! TCL owns the host mapping until FW2WBM has accepted its completion.

use super::super::{group_slot, PEER_KEYS};
use super::{
    mac_idx_to_wmac, mgmt_cmd_ring_paddr, submit_hwsch_cmd, zero_ddr, HwschController,
    MacSafeState, PhysMmio, HWSCH_CMD_TYPE2_TLV_BUF_SIZE, HWSCH_RING_MGMT, MGMT_TX_TIMEOUT_TICKS,
};
use crate::htc_wmi_htt::MAX_PEERS;
use crate::smem;
use ath11k_wcss_hw::ap_tx::{
    ApBss, ApTxPacket, ApTxRings, ApTxSchedule, TclExit, DATA_FRAME_BASE, DATA_TLV_BASE,
    FRAME_CAPACITY, TCL_EXIT_BASE,
};
use ath11k_wcss_hw::rf_cal::SINGLE_CHAIN_0_MASK;
use ath11k_wcss_hw::umac_lmac_hw::{HwschTxEvent, PendingHwschTx};
use core::slice;

const PM_POLL_US: u32 = 500;

const _: () = assert!(super::RX_PEER_DDR_BASE + MAX_PEERS as u32 * 448 <= TCL_EXIT_BASE);
const _: () = assert!(DATA_FRAME_BASE + FRAME_CAPACITY as u32 <= super::BCN_TMPL_DDR_BASE);

#[derive(Clone, Copy)]
enum Transfer {
    Idle,
    Scheduled {
        mac_idx: usize,
        tx: PendingHwschTx,
        peer_id: u16,
        bufferable: bool,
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
    sequences: [[u16; 17]; 2],
    wake_at: [Option<u32>; 2],
}

impl State {
    pub(super) const fn new() -> Self {
        Self {
            rings: ApTxRings::new(),
            transfer: Transfer::Idle,
            active_gtk: [None; 16],
            sequences: [[0; 17]; 2],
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

    /// Use the other per-radio beacon slot for each live TIM. The firmware
    /// keeps the host's template intact for the next TBTT and key rotation.
    pub(super) fn beacon(&self, index: usize, mac: &MacSafeState) -> (u32, u16) {
        let stride = super::BCN_TMPL_SLOT_SIZE;
        let first = super::BCN_TMPL_DDR_BASE + index as u32 * 2 * stride;
        let target = if mac.bcn_paddr == first {
            first + stride
        } else {
            first
        };
        let original = (mac.bcn_paddr, mac.bcn_len);
        if !matches!(mac.bcn_paddr.checked_sub(first), Some(offset) if offset == 0 || offset == stride)
            || u32::from(mac.bcn_len) > stride
        {
            return original;
        }
        // SAFETY: the scheduler calls this with both TX rings idle. These
        // non-overlapping slots are reserved for this MAC in the DDR map.
        let (template, dst) = unsafe {
            (
                slice::from_raw_parts(mac.bcn_paddr as *const u8, usize::from(mac.bcn_len)),
                slice::from_raw_parts_mut(target as *mut u8, stride as usize),
            )
        };
        let Some(len) = self
            .rings
            .beacon_with_tim(index as u8 + 1, template, dst, mac.bcn_tx_ok)
        else {
            return original;
        };
        smem::mem_barrier();
        (target, len as u16)
    }

    pub(super) fn beacon_complete(&mut self, index: usize, sent: bool) {
        if sent && self.rings.has_buffered(index as u8 + 1) {
            let hw = HwschController::new(mac_idx_to_wmac(index));
            let delay = if index == 1 { PM_POLL_US } else { 3_000 };
            self.wake_at[index] = Some(hw.read_tsf1_lo(&PhysMmio).wrapping_add(delay));
        }
    }

    pub(super) fn beacon_tick(&mut self, index: usize) {
        self.rings.beacon_tick(index as u8 + 1);
    }

    pub(super) fn retire_peer(&mut self, index: usize, peer: u16) {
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

    pub(super) fn scheduled(&self, index: usize) -> bool {
        matches!(self.transfer, Transfer::Scheduled { mac_idx, .. } if mac_idx == index)
    }

    pub(super) fn observe(&mut self, index: usize, event: HwschTxEvent) -> Option<u8> {
        let Transfer::Scheduled {
            mac_idx,
            tx,
            peer_id,
            bufferable,
            ..
        } = &mut self.transfer
        else {
            return None;
        };
        if *mac_idx != index {
            return None;
        }
        let status = tx.observe(event)?;
        clear_staging();
        // A QCU filter result precedes PHY transmission. Retain only the
        // host mapping and revalidate the controlled port on each retry.
        const QCU_FILTERED: u8 = 5;
        if status == QCU_FILTERED && *bufferable && (1..=MAX_PEERS).contains(&usize::from(*peer_id))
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
        self.transfer = Transfer::Releasing {
            peer_id: *peer_id,
            delivered: status == 0,
        };
        Some(status)
    }

    pub(super) fn stop(&mut self, index: usize) {
        self.wake_at[index] = None;
        self.rings.discard_buffered(index as u8 + 1, None);
        self.cancel(index);
    }

    fn cancel(&mut self, index: usize) {
        if let Transfer::Scheduled {
            mac_idx, peer_id, ..
        } = self.transfer
        {
            if index == mac_idx {
                clear_staging();
                self.transfer = Transfer::Releasing {
                    peer_id,
                    delivered: false,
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
        let Some(exit) = self.rings.front(io).copied() else {
            return;
        };
        let index = usize::from(exit.pdev_id()).checked_sub(1).filter(|&idx| {
            let Some(mac) = macs.get(idx) else {
                return false;
            };
            !self.rings.retry_expired()
                && mac.vdev_up
                && mac.bcn_active
                && mac.tx_armed
                && exit.vdev_id() == Some(mac.bcn_vdev_id)
        });
        if let Some(index) = index {
            let mac = &mut macs[index];
            let hwsch = HwschController::new(mac_idx_to_wmac(index));
            if mac.pending_mgmt.is_some()
                || mac.pending_bcn.is_some()
                || hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).ok() != Some(mac.hwsch_mgmt_hp)
            {
                return;
            }
            if let Some(transfer) = self.submit(io, mac, index, &exit) {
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
        index: usize,
        exit: &TclExit,
    ) -> Option<Transfer> {
        let (address, length) = exit.host_buffer()?;
        let bss = ApBss {
            bssid: mac.mac_addr,
            vdev_id: mac.bcn_vdev_id,
            privacy: mac.bcn_privacy,
        };
        // SAFETY: TCL validated this direct DMA mapping. Linux keeps the
        // buffer immutable and mapped through the WBM completion.
        let msdu = unsafe { slice::from_raw_parts(address as *const u8, length) };
        let mut packet = ApTxPacket::parse(bss, exit, msdu)?;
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
        let seq = &mut self.sequences[index][usize::from(packet.tid().unwrap_or(16))];
        let ppdu_id = mac.ppdu_seq.max(1);
        let schedule = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id,
            mac_id: index as u8,
            ring_idx: HWSCH_RING_MGMT,
            seq_num: *seq,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: mac.tx_power_half_dbm.min(20),
        };
        // SAFETY: the two reserved, non-overlapping Q6 buffers are idle
        // until the HWSCH doorbell below. No other ring uses this storage.
        let built = unsafe {
            packet.build(
                schedule,
                peer,
                slice::from_raw_parts_mut(DATA_FRAME_BASE as *mut u8, FRAME_CAPACITY),
                slice::from_raw_parts_mut(DATA_TLV_BASE as *mut u8, HWSCH_CMD_TYPE2_TLV_BUF_SIZE),
            )
        };
        let Ok((command, _)) = built else {
            clear_staging();
            return None;
        };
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
        *seq = seq.wrapping_add(1) & 0xfff;
        Some(Transfer::Scheduled {
            mac_idx: index,
            tx: PendingHwschTx::new(command.schedule_id, !packet.is_group()),
            peer_id,
            bufferable: packet.can_buffer(),
            started,
            ticks: 0,
        })
    }
}

fn clear_staging() {
    zero_ddr(DATA_TLV_BASE, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
    zero_ddr(DATA_FRAME_BASE, FRAME_CAPACITY);
}
