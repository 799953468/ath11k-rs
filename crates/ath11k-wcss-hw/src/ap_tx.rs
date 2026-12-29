//! IPQ8074 AP transmit path from TCL2FW to a single local HWSCH command.
//! The Linux driver owns each DMA mapping until its FW2WBM completion.

use crate::srng_hw::{r0_field, tcl, wbm};
use crate::umac_lmac_hw::{
    build_local_ampdu_tx_with_tx_rate, build_local_tx_with_tx_rate, set_local_ampdu_tx_key,
    set_local_tx_key, tcl_reg, wbm_umcmn_reg, HwCipherType, HwPeerEntry, HwschSchedulerCmd,
    HwschTxFrameParams, RegIo, TxRateAttempt, TxRateSpec, HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS,
    HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
};
use crate::{HwError, Result};

pub const TCL_EXIT_DWORDS: usize = 46;
pub const WBM_RELEASE_DWORDS: usize = 8;
pub const MAX_MSDU: usize = 2304;
pub const FRAME_CAPACITY: usize = MAX_MSDU + 64;

const FC_PROTECTED: u16 = 1 << 14;
const FC_MORE_DATA: u16 = 1 << 13;
const FC_FROM_DS: u16 = 1 << 9;
const FC_QOS: u16 = 1 << 7;
const DATA_FROM_AP: u16 = FC_FROM_DS | 0x08;
const EAPOL: u16 = 0x888e;
const SNAP: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];

/// The first two words are opaque to firmware when returning a buffer. They
/// include the host's 21-bit descriptor ID and its return buffer manager.
#[derive(Clone, Copy)]
pub struct TclExit {
    pub words: [u32; TCL_EXIT_DWORDS],
}

impl TclExit {
    pub fn has_host_owner(&self) -> bool {
        let manager = (self.words[1] >> 8) & 7;
        (3..=5).contains(&manager)
    }

    /// Validate a single direct Linux DMA mapping before reading any packet bytes.
    pub fn host_buffer(&self) -> Option<(u32, usize)> {
        let addr = self.words[0];
        let flags = self.words[2];
        let length = (self.words[25] >> 9) & 0xffff;
        let end = addr.checked_add(length)?;
        if !self.has_host_owner()
            || self.words[1] & 0xff != 0
            || flags & ((1 << 16) | (1 << 23) | (1 << 31)) != 0
            || self.words[25] & (1 << 31) != 0
            || !(14..=MAX_MSDU as u32).contains(&length)
            || addr < 0x4000_0000
            || end > 0x8000_0000
            || (addr < 0x4b98_0000 && end > 0x4b00_0000)
        {
            return None;
        }
        Some((addr, length as usize))
    }

    /// Emit a `hal_wbm_release_ring` TX completion descriptor for `FW2WBM_RELEASE`:
    /// - `info0` (`words[2]`): `HAL_WBM_REL_SRC_MODULE_TQM` (`0`) so both upstream `ath11k` and
    ///   OpenWrt NSS `wifili` (`pstats->tx.tx_ucast_cnt`/`bytes`) account delivered frames, with
    ///   `TQM_RELEASE_REASON` (`bits[16:13]`) = `FRAME_ACKED` (`0`) when `delivered` or
    ///   `CMD_REMOVE_TX` (`2`) when failed/dropped.
    /// - `info2` (`words[4]`): `FIRST_MSDU | LAST_MSDU` (`bits[10:9]`).
    /// - `info3` (`words[7]`): `peer_id` (`bits[15:0]`) and `tid` (`bits[19:16]`).
    pub fn release(&self, delivered: bool, peer_id: u16) -> [u32; WBM_RELEASE_DWORDS] {
        let mut words = [0u32; WBM_RELEASE_DWORDS];
        words[0] = self.words[0];
        words[1] = self.words[1];
        words[2] = if delivered { 0 } else { 2 << 13 };
        words[4] = (1 << 9) | (1 << 10);
        let tid = (self.words[2] >> 27) & 0xf;
        words[7] = u32::from(peer_id) | (tid << 16);
        words
    }

    pub fn pdev_id(&self) -> u8 {
        ((self.words[2] >> 10) & 3) as u8
    }

    /// Linux stores its vdev metadata in the TCL command number. Peer-based
    /// metadata belongs to the four-address forwarding path.
    pub fn vdev_id(&self) -> Option<u8> {
        let metadata = self.words[2] as u16;
        if metadata & 3 != 1 {
            return None;
        }
        Some((metadata >> 2) as u8)
    }
}

#[derive(Clone, Copy)]
pub struct ApBss {
    pub vdev_id: u8,
    pub bssid: [u8; 6],
    pub privacy: bool,
}

/// Enforce strict band-aware hardware RF TX safety envelopes:
/// - 1-chain (`0x01` on `mac_id` 0/1, or `0x10` HK09 coupled 5 GHz `mac_id == 0` ch 4):
///   `2..=20` half-dBm (`1.0..=10.0 dBm`), `nss <= 1`.
/// - 2-chain (`0x03` on `mac_id` 0/1, or `0x30` HK09 coupled 5 GHz `mac_id == 0` ch 4+5):
///   `2..=28` half-dBm (`1.0..=14.0 dBm`), `nss <= 2`.
/// - 4-chain (`0x0F` / `0xF0` strictly on 5 GHz `mac_id == 0`; 2.4 GHz `PHYB` is 2x2-only):
///   `2..=35` half-dBm (`1.0..=17.5 dBm`), `nss <= 4`.
const fn valid_tx_rf_schedule(mac_id: u8, chain_mask: u8, power_half_dbm: u8, nss: u8) -> bool {
    match (mac_id, chain_mask) {
        (0 | 1, 0x01) | (0, 0x10) => power_half_dbm >= 2 && power_half_dbm <= 20 && nss <= 1,
        (0 | 1, 0x03) | (0, 0x30) => power_half_dbm >= 2 && power_half_dbm <= 28 && nss <= 2,
        (0, 0x0f | 0xf0) => power_half_dbm >= 2 && power_half_dbm <= 35 && nss <= 4,
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub struct ApTxSchedule {
    pub tlv_paddr: u32,
    pub frame_paddr: u32,
    pub ppdu_id: u8,
    pub ring_idx: u8,
    pub mac_id: u8,
    pub seq_num: u16,
    pub chain_mask: u8,
    pub power_half_dbm: u8,
}

pub struct ApTxPacket<'a> {
    bss: ApBss,
    receiver: [u8; 6],
    source: [u8; 6],
    tid: Option<u8>,
    ethertype: u16,
    payload: &'a [u8],
    checksum_flags: u8,
    protected: bool,
    more_data: bool,
    raw_iv: Option<[u8; 8]>,
}

/// Result of [`ApTxPacket::build_ampdu_batch`]: ready-to-submit `cmd_type = 2` HT20 A-MPDU
/// scheduler command plus `(paddr, len_no_fcs)` for each staged subframe in `mpdu_addrs[..count]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApTxAmpduBatch {
    pub command: HwschSchedulerCmd,
    pub mpdu_addrs: [(u32, u16); HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS],
    pub count: usize,
}

impl<'a> ApTxPacket<'a> {
    pub fn parse(bss: ApBss, exit: &TclExit, msdu: &'a [u8]) -> Option<Self> {
        let (_, length) = exit.host_buffer()?;
        if length != msdu.len()
            || exit.vdev_id()? != bss.vdev_id
            || bss.bssid[0] & 1 != 0
            || bss.bssid == [0; 6]
        {
            return None;
        }
        let encap = (exit.words[2] >> 17) & 3;
        let mut tid = ((exit.words[2] >> 27) & 15) as u8;
        let mut raw_iv = None;
        let mut protect = false;
        let mut qos = exit.words[25] & (1 << 30) != 0;
        let (receiver, source, ethertype, payload) = match encap {
            0 | 1 => {
                // ath11k strips QoS control for Native Wi-Fi and passes its
                // TID in TCL. Raw frames retain the original QoS header.
                let fc = u16::from_le_bytes(msdu.get(..2)?.try_into().ok()?);
                if fc & (0x87ff & !FC_QOS) != DATA_FROM_AP
                    || msdu.get(10..16)? != bss.bssid
                    || msdu.get(22)? & 15 != 0
                {
                    return None;
                }
                let mut offset = 24;
                if encap == 0 {
                    qos = fc & FC_QOS != 0;
                }
                if fc & FC_QOS != 0 {
                    let qos = *msdu.get(offset)?;
                    if qos & 0x80 != 0 {
                        return None;
                    }
                    tid = qos & 15;
                    offset += 2;
                }
                protect = fc & FC_PROTECTED != 0;
                let mut end = msdu.len();
                if encap == 0 && protect {
                    // ath11k reserves eight bytes of MIC space in raw mode.
                    raw_iv = Some(msdu.get(offset..offset + 8)?.try_into().ok()?);
                    offset += 8;
                    end = end.checked_sub(8)?;
                }
                let llc = msdu.get(offset..end)?;
                if llc.get(..6)? != SNAP && llc.get(..6)? != [0xaa, 0xaa, 3, 0, 0, 0xf8] {
                    return None;
                }
                (
                    &msdu[4..10],
                    &msdu[16..22],
                    u16::from_be_bytes(llc.get(6..8)?.try_into().ok()?),
                    llc.get(8..)?,
                )
            }
            2 => (
                &msdu[..6],
                &msdu[6..12],
                u16::from_be_bytes([msdu[12], msdu[13]]),
                &msdu[14..],
            ),
            _ => return None,
        };
        let group = receiver[0] & 1 != 0;
        if ethertype < 0x0600
            || payload.is_empty()
            || source[0] & 1 != 0
            || receiver == [0; 6]
            || source == [0; 6]
            || receiver == bss.bssid
        {
            return None;
        }
        if ethertype == EAPOL {
            if group
                || payload.len() < 4
                || !matches!(payload[0], 1..=3)
                || payload[1] > 4
                || usize::from(u16::from_be_bytes([payload[2], payload[3]])) + 4 > payload.len()
            {
                return None;
            }
        } else {
            protect |= bss.privacy;
        }
        if protect && !bss.privacy {
            return None;
        }
        qos = qos && !group && ethertype != EAPOL;
        Some(Self {
            bss,
            receiver: receiver.try_into().ok()?,
            source: source.try_into().ok()?,
            tid: qos.then_some(tid),
            ethertype,
            payload,
            checksum_flags: ((exit.words[25] >> 25) & 0x1f) as u8,
            protected: protect,
            raw_iv,
            more_data: false,
        })
    }

    pub fn receiver(&self) -> [u8; 6] {
        self.receiver
    }

    pub fn is_group(&self) -> bool {
        self.receiver[0] & 1 != 0
    }

    pub fn tid(&self) -> Option<u8> {
        self.tid
    }

    /// Firmware can assign a fresh PN when replaying a filtered Ethernet
    /// or native frame. Raw frames with a host IV retain their original owner.
    pub fn can_buffer(&self) -> bool {
        !self.is_group() && self.ethertype != EAPOL && self.raw_iv.is_none()
    }

    pub fn set_more_data(&mut self, pending: bool) {
        self.more_data = pending && self.can_buffer();
    }

    fn check_port(&self, peer: Option<&HwPeerEntry>) -> Result<()> {
        if self.is_group() && !self.protected && peer.is_none() {
            return Ok(());
        }
        let peer = peer.ok_or(HwError::InvalidTxProtection)?;
        let owner = if self.is_group() {
            self.bss.bssid
        } else {
            self.receiver
        };
        if peer.sw_peer_id == 0 || !peer.matches_peer(self.bss.vdev_id, peer.sw_peer_id, owner) {
            return Err(HwError::InvalidTxProtection);
        }
        if !self.is_group() {
            if peer.flags & HwPeerEntry::FLAG_ASSOCIATED == 0 {
                return Err(HwError::InvalidTxProtection);
            }
            if self.ethertype != EAPOL && peer.flags & HwPeerEntry::FLAG_AUTHORIZED == 0 {
                return Err(HwError::InvalidTxProtection);
            }
        }
        if self.protected {
            let pairwise = peer.flags & HwPeerEntry::FLAG_PAIRWISE != 0;
            if pairwise == self.is_group() || peer.flags & HwPeerEntry::FLAG_PTK_RETIRED != 0 {
                return Err(HwError::InvalidTxProtection);
            }
        } else if self.ethertype != EAPOL && peer.key_type != HwCipherType::Open as u8 {
            return Err(HwError::InvalidTxProtection);
        }
        Ok(())
    }

    /// Assemble an AP FromDS MPDU. Only the local hardware crypto engine writes
    /// ciphertext and MIC. A failed scheduling attempt still consumes its PN.
    pub fn build(
        &self,
        schedule: ApTxSchedule,
        peer: Option<&mut HwPeerEntry>,
        frame: &mut [u8],
        tlvs: &mut [u8],
    ) -> Result<(HwschSchedulerCmd, usize)> {
        self.build_internal(schedule, None, peer, frame, tlvs)
    }

    /// Explicit-rate variant of [`Self::build`] supporting 802.11b CCK (`1..11 Mbps`)
    /// and 802.11a/g OFDM (`6..54 Mbps`) plus caller-controlled retry budget, while
    /// enforcing the same 1-chain `<= 10 dBm` RF safety ceiling and port/crypto checks.
    pub fn build_with_rate(
        &self,
        schedule: ApTxSchedule,
        attempt: TxRateAttempt,
        peer: Option<&mut HwPeerEntry>,
        frame: &mut [u8],
        tlvs: &mut [u8],
    ) -> Result<(HwschSchedulerCmd, usize)> {
        self.build_internal(schedule, Some(TxRateSpec::from(attempt)), peer, frame, tlvs)
    }

    /// Unified-rate variant of [`Self::build`] supporting 802.11b CCK, 802.11a/g OFDM,
    /// and 802.11n HT20 1SS/2SS (`MCS 0..=15`, Long/Short GI, BCC/LDPC), while enforcing the
    /// strict RF safety envelope (`0x01 <= 10 dBm`, `0x03 <= 14 dBm`).
    pub fn build_with_tx_rate(
        &self,
        schedule: ApTxSchedule,
        spec: TxRateSpec,
        peer: Option<&mut HwPeerEntry>,
        frame: &mut [u8],
        tlvs: &mut [u8],
    ) -> Result<(HwschSchedulerCmd, usize)> {
        self.build_internal(schedule, Some(spec), peer, frame, tlvs)
    }

    /// Assemble `1..=6` QoS unicast MPDUs for the same `(vdev, receiver, tid, protected)` into a
    /// single contiguous 4-byte-aligned DDR staging buffer and build one `cmd_type = 2` HT20
    /// A-MPDU (`BA_64BIT`, `response_type = 4`) scheduler command.
    ///
    /// Returns [`ApTxAmpduBatch`] where `mpdu_addrs[..count]` holds `(paddr, len_no_fcs)`
    /// for each staged subframe. Consumes `count` sequential PNs on protected peers.
    pub fn build_ampdu_batch(
        packets: &[Self],
        schedule: ApTxSchedule,
        spec: TxRateSpec,
        peer: Option<&mut HwPeerEntry>,
        stage_buf: &mut [u8],
        tlvs: &mut [u8],
    ) -> Result<ApTxAmpduBatch> {
        let count = packets.len();
        if count == 0 || count > HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS {
            return Err(HwError::InvalidLength {
                expected: HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS,
                actual: count,
            });
        }
        if schedule.mac_id > 1
            || !valid_tx_rf_schedule(
                schedule.mac_id,
                schedule.chain_mask,
                schedule.power_half_dbm,
                spec.rate.nss(),
            )
        {
            return Err(HwError::InvalidTxProtection);
        }
        let is_5ghz = schedule.mac_id == 0;
        if !spec.rate.is_ht() || !spec.rate.is_valid_for_band(is_5ghz) {
            return Err(HwError::InvalidTxProtection);
        }

        let first = &packets[0];
        let Some(tid) = first.tid else {
            return Err(HwError::InvalidTxProtection);
        };
        if first.is_group() {
            return Err(HwError::InvalidTxProtection);
        }

        let mut mpdu_addrs = [(0u32, 0u16); HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        let mut pns = [0u64; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        let mut key_id_byte = 0u8;
        let mut offset = 0usize;
        let mut first_fc = 0u16;

        // Snapshot starting PN so each subframe advances strictly monotonically without
        // mutating `peer.tx_pn` until all subframes validate cleanly.
        let mut next_pn = if first.protected {
            let key = peer.as_deref().ok_or(HwError::InvalidTxProtection)?;
            let pn = u64::from_le_bytes(key.tx_pn);
            if pn == 0 {
                return Err(HwError::InvalidTxProtection);
            }
            Some(pn)
        } else {
            None
        };

        for (slot, pkt) in packets.iter().enumerate() {
            if pkt.bss.vdev_id != first.bss.vdev_id
                || pkt.receiver != first.receiver
                || pkt.tid != Some(tid)
                || pkt.protected != first.protected
                || pkt.is_group()
            {
                return Err(HwError::InvalidTxProtection);
            }
            pkt.check_port(peer.as_deref())?;

            let protection = if pkt.protected {
                let key = peer.as_deref().ok_or(HwError::InvalidTxProtection)?;
                let mut tmp_key = *key;
                let pn = next_pn.ok_or(HwError::InvalidTxProtection)?;
                tmp_key.tx_pn = pn.to_le_bytes();
                let iv = TxIv::for_key(&tmp_key, pkt.raw_iv)?;
                if slot == 0 {
                    key_id_byte = iv.bytes[3];
                }
                pns[slot] = iv.pn;
                next_pn = iv.pn.checked_add(1);
                Some(iv)
            } else {
                None
            };

            if offset > stage_buf.len() {
                return Err(HwError::InvalidLength {
                    expected: offset,
                    actual: stage_buf.len(),
                });
            }
            let seq_num = (schedule.seq_num.wrapping_add(slot as u16)) & 0x0fff;
            let (fc, length) =
                pkt.format_mpdu(seq_num, protection.as_ref(), &mut stage_buf[offset..])?;
            if slot == 0 {
                first_fc = fc;
            }
            let paddr = schedule
                .frame_paddr
                .checked_add(offset as u32)
                .ok_or(HwError::InvalidTxProtection)?;
            mpdu_addrs[slot] = (paddr, length as u16);
            offset = (offset + length + 3) & !3;
        }

        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(schedule.tlv_paddr),
            frame_paddr: u64::from(mpdu_addrs[0].0),
            frame_len_no_fcs: mpdu_addrs[0].1,
            ppdu_id: schedule.ppdu_id,
            ring_idx: schedule.ring_idx,
            mac_id: schedule.mac_id,
            vdev_id: first.bss.vdev_id,
            is_5ghz,
            is_beacon: false,
            no_ack: false,
            frame_ctl: first_fc,
            seq_num: schedule.seq_num & 0x0fff,
            ra_mac: first.receiver,
            ta_mac: first.bss.bssid,
            tx_chain_mask: schedule.chain_mask,
            tx_power_half_dbm: schedule.power_half_dbm,
        };
        let command =
            build_local_ampdu_tx_with_tx_rate(tlvs, &params, &mpdu_addrs[..count], Some(spec))?;
        if first.protected {
            if let Some(peer_ref) = peer {
                set_local_ampdu_tx_key(tlvs, peer_ref, key_id_byte, &pns[..count]);
            }
        }
        tlvs[0x27e] = tid; // TX_QUEUE_EXTENSION.qos_ctl
        Ok(ApTxAmpduBatch {
            command,
            mpdu_addrs,
            count,
        })
    }

    fn format_mpdu(
        &self,
        seq_num: u16,
        protection: Option<&TxIv>,
        frame: &mut [u8],
    ) -> Result<(u16, usize)> {
        let mut fc = DATA_FROM_AP;
        if self.more_data {
            fc |= FC_MORE_DATA;
        }
        let mut header_len = 24;
        if self.tid.is_some() {
            fc |= FC_QOS;
            header_len += 2;
        }
        let mut llc = header_len;
        let mut trailer = 0;
        if let Some(iv) = protection {
            fc |= FC_PROTECTED;
            llc += iv.len;
            trailer = iv.trailer;
        }
        let payload_offset = llc + 8;
        let end = payload_offset + self.payload.len();
        let length = end + trailer;
        if length > frame.len() {
            return Err(HwError::InvalidLength {
                expected: length,
                actual: frame.len(),
            });
        }
        frame[..length].fill(0);
        frame[..2].copy_from_slice(&fc.to_le_bytes());
        frame[4..10].copy_from_slice(&self.receiver);
        frame[10..16].copy_from_slice(&self.bss.bssid);
        frame[16..22].copy_from_slice(&self.source);
        frame[22..24].copy_from_slice(&(seq_num << 4).to_le_bytes());
        if let Some(tid) = self.tid {
            frame[24] = tid;
        }
        if let Some(iv) = protection {
            frame[header_len..llc].copy_from_slice(&iv.bytes[..iv.len]);
        }
        frame[llc..llc + 6].copy_from_slice(&SNAP);
        if matches!(self.ethertype, 0x80f3 | 0x8137) {
            frame[llc + 5] = 0xf8;
        }
        frame[llc + 6..payload_offset].copy_from_slice(&self.ethertype.to_be_bytes());
        frame[payload_offset..end].copy_from_slice(self.payload);
        if self.checksum_flags != 0 {
            finish_checksums(
                self.ethertype,
                self.checksum_flags,
                &mut frame[payload_offset..end],
            )?;
        }
        Ok((fc, length))
    }

    fn build_internal(
        &self,
        schedule: ApTxSchedule,
        rate_override: Option<TxRateSpec>,
        peer: Option<&mut HwPeerEntry>,
        frame: &mut [u8],
        tlvs: &mut [u8],
    ) -> Result<(HwschSchedulerCmd, usize)> {
        let nss = rate_override.map_or(1, |spec| spec.rate.nss());
        if schedule.mac_id > 1
            || !valid_tx_rf_schedule(
                schedule.mac_id,
                schedule.chain_mask,
                schedule.power_half_dbm,
                nss,
            )
        {
            return Err(HwError::InvalidTxProtection);
        }
        let is_5ghz = schedule.mac_id == 0;
        if let Some(spec) = rate_override {
            if !spec.rate.is_valid_for_band(is_5ghz) {
                return Err(HwError::InvalidTxProtection);
            }
        }
        self.check_port(peer.as_deref())?;
        let protection = if self.protected {
            let key = peer.as_deref().ok_or(HwError::InvalidTxProtection)?;
            Some(TxIv::for_key(key, self.raw_iv)?)
        } else {
            None
        };
        let (fc, length) = self.format_mpdu(schedule.seq_num, protection.as_ref(), frame)?;
        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(schedule.tlv_paddr),
            frame_paddr: u64::from(schedule.frame_paddr),
            frame_len_no_fcs: length as u16,
            ppdu_id: schedule.ppdu_id,
            ring_idx: schedule.ring_idx,
            mac_id: schedule.mac_id,
            vdev_id: self.bss.vdev_id,
            is_5ghz: schedule.mac_id == 0,
            is_beacon: false,
            no_ack: self.is_group(),
            frame_ctl: fc,
            seq_num: schedule.seq_num,
            ra_mac: self.receiver,
            ta_mac: self.bss.bssid,
            tx_chain_mask: schedule.chain_mask,
            tx_power_half_dbm: schedule.power_half_dbm,
        };
        let command = build_local_tx_with_tx_rate(tlvs, &params, rate_override)?;
        if let (Some(iv), Some(peer)) = (protection, peer) {
            set_local_tx_key(tlvs, peer, iv.bytes[3], iv.pn);
        }
        if let Some(tid) = self.tid {
            tlvs[0x27e] = tid; // TX_QUEUE_EXTENSION.qos_ctl
        }
        Ok((command, length))
    }
}

struct TxIv {
    bytes: [u8; 8],
    len: usize,
    trailer: usize,
    pn: u64,
}

impl TxIv {
    fn for_key(peer: &HwPeerEntry, host_iv: Option<[u8; 8]>) -> Result<Self> {
        let next = u64::from_le_bytes(peer.tx_pn);
        let cipher = peer.key_type;
        if next == 0 || peer.key_id > 3 {
            return Err(HwError::InvalidTxProtection);
        }
        let key_id = peer.key_id << 6;
        if cipher == HwCipherType::Wep40 as u8 || cipher == HwCipherType::Wep104 as u8 {
            if next >= 1 << 24 || host_iv.is_some() {
                return Err(HwError::InvalidTxProtection);
            }
            let p = next.to_le_bytes();
            return Ok(Self {
                bytes: [p[2], p[1], p[0], key_id, 0, 0, 0, 0],
                len: 4,
                trailer: 4,
                pn: next,
            });
        }
        let tkip = cipher == HwCipherType::TkipWithMic as u8;
        let trailer = match cipher {
            c if c == HwCipherType::Ccmp128 as u8 => 8,
            c if c == HwCipherType::Ccmp256 as u8
                || c == HwCipherType::Gcmp128 as u8
                || c == HwCipherType::Gcmp256 as u8 =>
            {
                16
            }
            _ if tkip => 12,
            _ => return Err(HwError::InvalidTxProtection),
        };
        let pn = match host_iv {
            Some(iv) if tkip => {
                u64::from_le_bytes([iv[2], iv[0], iv[4], iv[5], iv[6], iv[7], 0, 0])
            }
            Some(iv) => u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0]),
            None => next,
        };
        if pn < next || pn >= 1 << 48 {
            return Err(HwError::InvalidTxProtection);
        }
        let p = pn.to_le_bytes();
        let mut bytes = [p[0], p[1], 0, key_id | 0x20, p[2], p[3], p[4], p[5]];
        if tkip {
            bytes[..3].copy_from_slice(&[p[1], (p[1] | 0x20) & 0x7f, p[0]]);
        }
        if host_iv.is_some_and(|iv| iv != bytes) {
            return Err(HwError::InvalidTxProtection);
        }
        Ok(Self {
            bytes,
            len: 8,
            trailer,
            pn,
        })
    }
}

// Linux supplies CHECKSUM_PARTIAL packets for native Wi-Fi and Ethernet.
// After conversion to raw MPDUs the TXOLE IP parser no longer supplies L4
// offload. Finish the checksum over the transport bytes including Linux's
// pseudo-header seed before CRYPTO authenticates the packet.
fn finish_checksums(mut protocol: u16, flags: u8, mut ip: &mut [u8]) -> Result<()> {
    while matches!(protocol, 0x8100 | 0x88a8) {
        if ip.len() < 4 {
            return Err(HwError::InvalidTxProtection);
        }
        protocol = u16::from_be_bytes([ip[2], ip[3]]);
        ip = &mut ip[4..];
    }
    let (transport, offset, end, udp, tcp) = match protocol {
        0x0800 if ip.len() >= 20 && ip[0] >> 4 == 4 => {
            let ihl = usize::from(ip[0] & 15) * 4;
            let end = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if ihl < 20 || ihl > end || end > ip.len() || ip[6] & 0x3f != 0 || ip[7] != 0 {
                return Err(HwError::InvalidTxProtection);
            }
            if flags & 1 != 0 {
                ip[10..12].fill(0);
                let value = internet_checksum(&ip[..ihl]);
                ip[10..12].copy_from_slice(&value.to_be_bytes());
            }
            (ip[9], ihl, end, 1 << 1, 1 << 3)
        }
        0x86dd if ip.len() >= 40 && ip[0] >> 4 == 6 => {
            let end = 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            if end > ip.len() {
                return Err(HwError::InvalidTxProtection);
            }
            let mut next = ip[6];
            let mut offset = 40;
            while matches!(next, 0 | 43 | 60) {
                if offset + 2 > end {
                    return Err(HwError::InvalidTxProtection);
                }
                next = ip[offset];
                offset += 8 * (usize::from(ip[offset + 1]) + 1);
            }
            (next, offset, end, 1 << 2, 1 << 4)
        }
        _ => return Err(HwError::InvalidTxProtection),
    };
    let segment = ip
        .get_mut(offset..end)
        .ok_or(HwError::InvalidTxProtection)?;
    let checksum_offset = match transport {
        17 if flags & udp != 0 && segment.len() >= 8 => 6,
        6 if flags & tcp != 0 && segment.len() >= 20 => 16,
        _ if flags & (udp | tcp) == 0 => return Ok(()),
        _ => return Err(HwError::InvalidTxProtection),
    };
    let mut value = internet_checksum(segment);
    if transport == 17 && value == 0 {
        value = 0xffff;
    }
    segment[checksum_offset..checksum_offset + 2].copy_from_slice(&value.to_be_bytes());
    Ok(())
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([
            pair[0],
            pair.get(1).copied().unwrap_or(0),
        ]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// DMA scratch between the RX peer table and the AP beacon templates.
pub const TCL_EXIT_BASE: u32 = 0x4b95_4000;
pub const FW_RELEASE_BASE: u32 = 0x4b95_4c00;
const EXIT_SHADOW: u32 = 0x4b95_5000;
const RELEASE_SHADOW: u32 = 0x4b95_5040;
pub const DATA_TLV_BASE: u32 = 0x4b95_6800;
pub const DATA_FRAME_BASE: u32 = 0x4b95_7000;
const EXIT_SIZE: u32 = 16 * TCL_EXIT_DWORDS as u32;
const RELEASE_SIZE: u32 = 32 * WBM_RELEASE_DWORDS as u32;
const _: () = assert!(TCL_EXIT_BASE + EXIT_SIZE * 4 <= FW_RELEASE_BASE);
const _: () = assert!(FW_RELEASE_BASE + RELEASE_SIZE * 4 <= EXIT_SHADOW);
const _: () = assert!(RELEASE_SHADOW + 4 <= crate::ap_rx::RINGS_BASE);
const _: () = assert!(crate::ap_rx::RINGS_END <= DATA_TLV_BASE);
const _: () = assert!(DATA_TLV_BASE + HWSCH_CMD_TYPE2_TLV_BUF_SIZE as u32 <= DATA_FRAME_BASE);

// Each entry holds an outstanding Linux DMA mapping. Only a scheduler
// QCU filter result guarantees that the frame never reached the air.
const PS_SLOTS: usize = 16;
const PS_BEACONS: u8 = 10;
const MAX_AID: u16 = 2007;

#[derive(Clone, Copy)]
struct BufferedTx {
    exit: TclExit,
    peer: u16,
    aid: u16,
    remaining: u8,
    ready: bool,
}

impl BufferedTx {
    const EMPTY: Self = Self {
        exit: TclExit {
            words: [0; TCL_EXIT_DWORDS],
        },
        peer: 0,
        aid: 0,
        remaining: 0,
        ready: false,
    };
}

/// Live TCL entries keep their tail until WBM accepts the completion.
/// A sleeping station transfers that ownership to a bounded slot instead.
pub struct ApTxRings {
    exit_tail: u32,
    release_head: u32,
    front: Option<TclExit>,
    buffered: [BufferedTx; PS_SLOTS],
    used: usize,
    retry: Option<usize>,
}

impl ApTxRings {
    pub const fn new() -> Self {
        Self {
            exit_tail: 0,
            release_head: 0,
            front: None,
            buffered: [BufferedTx::EMPTY; PS_SLOTS],
            used: 0,
            retry: None,
        }
    }

    /// Called at cold initialization while the host is still setting up HTT.
    pub fn init(&mut self, io: &mut impl RegIo) {
        *self = Self::new();
        let source = wbm::FW2WBM_RELEASE;
        let dest = tcl::TCL2FW;
        for ring in [source, dest] {
            io.write32_barrier(ring.r0_misc_phys(), 0);
            io.write32(ring.r2_hp_phys(), 0);
            io.write32(ring.r2_tp_phys(), 0);
        }
        io.write32(RELEASE_SHADOW, 0);
        io.write32(EXIT_SHADOW, 0);

        io.write32(source.r0_base_lsb_phys(), FW_RELEASE_BASE);
        io.write32(source.r0_base_msb_phys(), RELEASE_SIZE << 8);
        io.write32(source.r0_id_phys(), WBM_RELEASE_DWORDS as u32);
        io.write32(
            source.r0_base_lsb_phys() + r0_field::SRC_TP_ADDR_LSB,
            RELEASE_SHADOW,
        );
        io.write32(source.r0_base_lsb_phys() + r0_field::SRC_TP_ADDR_MSB, 0);
        io.write32_barrier(source.r0_misc_phys(), 0x42);
        io.rmw_keep(
            wbm_umcmn_reg::WBM_BASE + wbm_umcmn_reg::WBM_RELEASE_RING_ENABLE,
            u32::MAX,
            1 << 4,
        );

        // Compact entries carry the original address, cookie and classification
        // metadata. No forwarded copy of the MSDU header follows word 43.
        io.rmw_keep(
            tcl::BASE + tcl::CONS_RING_CMN_CTRL,
            !tcl_reg::HEADER_FORWARD,
            0,
        );
        io.write32(dest.r0_base_lsb_phys(), TCL_EXIT_BASE);
        io.write32(dest.r0_base_msb_phys(), EXIT_SIZE << 8);
        io.write32(dest.r0_id_phys(), TCL_EXIT_DWORDS as u32);
        io.write32(
            dest.r0_base_lsb_phys() + r0_field::DST_HP_ADDR_LSB,
            EXIT_SHADOW,
        );
        io.write32(dest.r0_base_lsb_phys() + r0_field::DST_HP_ADDR_MSB, 0);
        io.write32_barrier(dest.r0_misc_phys(), 0x40);
        io.rmw_keep(
            tcl::BASE + tcl::MISC_CTRL,
            u32::MAX,
            tcl_reg::MISC_CTRL_TO_FW,
        );
        io.barrier();
    }

    pub fn front(&mut self, io: &impl RegIo) -> Option<&TclExit> {
        if self.front.is_none() {
            if let Some(slot) = self.buffered[..self.used]
                .iter()
                .position(|item| item.ready)
            {
                self.front = Some(self.buffered[slot].exit);
                self.retry = Some(slot);
            }
        }
        if self.front.is_none() {
            let head = io.read32(tcl::TCL2FW.r2_hp_phys());
            if head >= EXIT_SIZE
                || !head.is_multiple_of(TCL_EXIT_DWORDS as u32)
                || head == self.exit_tail
            {
                return None;
            }
            io.barrier();
            let mut words = [0; TCL_EXIT_DWORDS];
            for (i, word) in words.iter_mut().enumerate() {
                *word = io.read32(TCL_EXIT_BASE + 4 * (self.exit_tail + i as u32));
            }
            self.front = Some(TclExit { words });
        }
        self.front.as_ref()
    }

    fn advance_exit(&mut self, io: &mut impl RegIo) {
        self.exit_tail = (self.exit_tail + TCL_EXIT_DWORDS as u32) % EXIT_SIZE;
        io.write32_barrier(tcl::TCL2FW.r2_tp_phys(), self.exit_tail);
    }

    /// Park a filtered unicast. A retry keeps its original expiry and cookie.
    pub fn defer_filtered(&mut self, io: &mut impl RegIo, peer: u16, aid: u16) -> bool {
        let Some(exit) = self.front else {
            return false;
        };
        if peer == 0 || !(1..=MAX_AID).contains(&aid) || !exit.has_host_owner() {
            return false;
        }
        if let Some(slot) = self.retry {
            let item = &self.buffered[slot];
            if item.peer != peer || item.aid != aid || item.remaining == 0 {
                return false;
            }
            // Keep later frames behind the first filtered frame for this station.
            for pending in &mut self.buffered[slot..self.used] {
                if pending.peer == peer
                    && pending.exit.pdev_id() == exit.pdev_id()
                    && pending.remaining != 0
                {
                    pending.ready = false;
                }
            }
            self.retry = None;
        } else {
            let Some(item) = self.buffered.get_mut(self.used) else {
                return false;
            };
            *item = BufferedTx {
                exit,
                peer,
                aid,
                remaining: PS_BEACONS,
                ready: false,
            };
            self.used += 1;
            self.advance_exit(io);
        }
        self.front = None;
        true
    }

    /// Age host mappings at each TBTT, including missed beacons.
    pub fn beacon_tick(&mut self, pdev: u8) {
        for item in &mut self.buffered[..self.used] {
            if item.exit.pdev_id() == pdev {
                item.remaining = item.remaining.saturating_sub(1);
                item.ready |= item.remaining == 0;
            }
        }
    }

    pub fn has_buffered(&self, pdev: u8) -> bool {
        self.buffered[..self.used]
            .iter()
            .any(|item| item.exit.pdev_id() == pdev && item.remaining != 0)
    }

    /// Give the scheduler another chance after the station sees its TIM bit.
    pub fn after_beacon(&mut self, pdev: u8) {
        self.wake_buffered(pdev, &[]);
    }

    /// A filtered frame keeps its TIM bit and place in the queue while its
    /// peer sleeps. Expired descriptors must still reach the release ring.
    pub fn wake_buffered(&mut self, pdev: u8, sleeping: &[u16]) {
        for item in &mut self.buffered[..self.used] {
            if item.exit.pdev_id() == pdev && !sleeping.contains(&item.peer) {
                item.ready = true;
            }
        }
    }

    pub fn more_data(&self) -> bool {
        let Some(slot) = self.retry else {
            return false;
        };
        let current = &self.buffered[slot];
        self.buffered[slot + 1..self.used].iter().any(|item| {
            item.peer == current.peer
                && item.exit.pdev_id() == current.exit.pdev_id()
                && item.remaining != 0
        })
    }

    /// Drain through the same WBM backpressure path even on peer or AP teardown.
    pub fn discard_buffered(&mut self, pdev: u8, peer: Option<u16>) {
        for item in &mut self.buffered[..self.used] {
            if item.exit.pdev_id() == pdev && peer.is_none_or(|id| item.peer == id) {
                item.remaining = 0;
                item.ready = true;
            }
        }
    }

    pub fn retry_expired(&self) -> bool {
        self.retry
            .is_some_and(|slot| self.buffered[slot].remaining == 0)
    }

    /// Merge firmware-buffered AIDs into the host TIM. Work in the inactive
    /// slot so changing the partial bitmap cannot overwrite a live template.
    pub fn beacon_with_tim(
        &self,
        pdev: u8,
        template: &[u8],
        dst: &mut [u8],
        sent: u32,
    ) -> Option<usize> {
        let mut pos = 36;
        while pos < template.len() {
            let id = template[pos];
            let size = usize::from(*template.get(pos + 1)?);
            let end = pos + 2 + size;
            let ie = template.get(pos + 2..end)?;
            if id != 5 {
                pos = end;
                continue;
            }
            if size < 4 || ie[1] == 0 || ie[0] >= ie[1] {
                return None;
            }
            let mut bitmap = [0u8; MAX_AID as usize / 8 + 1];
            let offset = usize::from(ie[2] & 0xfe);
            bitmap
                .get_mut(offset..offset + size - 3)?
                .copy_from_slice(&ie[3..]);
            for item in &self.buffered[..self.used] {
                if item.exit.pdev_id() == pdev && item.remaining != 0 {
                    bitmap[usize::from(item.aid / 8)] |= 1 << (item.aid & 7);
                }
            }
            let first = bitmap.iter().position(|&b| b != 0).unwrap_or(0) & !1;
            let last = bitmap.iter().rposition(|&b| b != 0).unwrap_or(0);
            let partial = &bitmap[first..=last];
            let tail = pos + 5 + partial.len();
            let len = tail + template.len() - end;
            let output = dst.get_mut(..len)?;
            let period = u32::from(ie[1]);
            let count = (u32::from(ie[0]) + period - sent % period) % period;
            let group = if count == 0 { ie[2] & 1 } else { 0 };
            output[..=pos].copy_from_slice(&template[..=pos]);
            output[pos + 1] = (3 + partial.len()) as u8;
            output[pos + 2] = count as u8;
            output[pos + 3] = ie[1];
            output[pos + 4] = first as u8 | group;
            output[pos + 5..tail].copy_from_slice(partial);
            output[tail..].copy_from_slice(&template[end..]);
            return Some(len);
        }
        None
    }

    /// Peek up to 6 consecutive live `TCL2FW` entries without advancing `exit_tail`.
    /// Returns `0` while a power-save buffered retry owns the front slot.
    pub fn peek_batch(
        &mut self,
        io: &impl RegIo,
        out: &mut [TclExit; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS],
    ) -> usize {
        if self.retry.is_some() || self.buffered[..self.used].iter().any(|item| item.ready) {
            return 0;
        }
        let head = io.read32(tcl::TCL2FW.r2_hp_phys());
        if head >= EXIT_SIZE || !head.is_multiple_of(TCL_EXIT_DWORDS as u32) {
            return 0;
        }
        io.barrier();
        let mut cursor = self.exit_tail;
        let mut count = 0usize;
        while count < HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS && cursor != head {
            let mut words = [0u32; TCL_EXIT_DWORDS];
            for (i, word) in words.iter_mut().enumerate() {
                *word = io.read32(TCL_EXIT_BASE + 4 * (cursor + i as u32));
            }
            out[count] = TclExit { words };
            cursor = (cursor + TCL_EXIT_DWORDS as u32) % EXIT_SIZE;
            count += 1;
        }
        if count > 0 {
            self.front = Some(out[0]);
        }
        count
    }

    /// Release `count` (`1..=6`) live `TCL2FW` entries peeked via [`Self::peek_batch`] into
    /// `FW2WBM_RELEASE` with per-MPDU `delivered` status (`(acked_mask & (1 << idx)) != 0`).
    /// Returns `false` without mutating pointers if `FW2WBM_RELEASE` lacks `count` free slots.
    pub fn finish_batch(
        &mut self,
        io: &mut impl RegIo,
        acked_mask: u8,
        count: usize,
        peer_id: u16,
    ) -> bool {
        if count == 0 || count > HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS || self.retry.is_some() {
            return false;
        }
        let head = io.read32(tcl::TCL2FW.r2_hp_phys());
        if head >= EXIT_SIZE || !head.is_multiple_of(TCL_EXIT_DWORDS as u32) {
            return false;
        }
        let avail_dwords = if head >= self.exit_tail {
            head - self.exit_tail
        } else {
            EXIT_SIZE - self.exit_tail + head
        };
        if avail_dwords < (count as u32) * (TCL_EXIT_DWORDS as u32) {
            return false;
        }
        io.barrier();

        let ring = wbm::FW2WBM_RELEASE;
        let tail = io.read32(ring.r2_tp_phys());
        if tail >= RELEASE_SIZE || !tail.is_multiple_of(WBM_RELEASE_DWORDS as u32) {
            return false;
        }
        let used_dwords = if self.release_head >= tail {
            self.release_head - tail
        } else {
            RELEASE_SIZE - tail + self.release_head
        };
        let free_slots =
            ((RELEASE_SIZE - used_dwords) / WBM_RELEASE_DWORDS as u32).saturating_sub(1);

        let mut host_releases = 0u32;
        let mut cursor = self.exit_tail;
        let mut exits = [TclExit {
            words: [0; TCL_EXIT_DWORDS],
        }; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
        for exit in exits.iter_mut().take(count) {
            for (i, word) in exit.words.iter_mut().enumerate() {
                *word = io.read32(TCL_EXIT_BASE + 4 * (cursor + i as u32));
            }
            if exit.has_host_owner() {
                host_releases += 1;
            }
            cursor = (cursor + TCL_EXIT_DWORDS as u32) % EXIT_SIZE;
        }
        if free_slots < host_releases {
            return false;
        }

        let mut wrote_any = false;
        for (idx, exit) in exits.iter().take(count).enumerate() {
            if exit.has_host_owner() {
                let delivered = (acked_mask & (1u8 << idx)) != 0;
                for (i, word) in exit.release(delivered, peer_id).iter().enumerate() {
                    io.write32(FW_RELEASE_BASE + 4 * (self.release_head + i as u32), *word);
                }
                self.release_head = (self.release_head + WBM_RELEASE_DWORDS as u32) % RELEASE_SIZE;
                wrote_any = true;
            }
        }
        if wrote_any {
            io.barrier();
            io.write32_barrier(ring.r2_hp_phys(), self.release_head);
        }
        self.exit_tail = cursor;
        io.write32_barrier(tcl::TCL2FW.r2_tp_phys(), self.exit_tail);
        self.front = None;
        true
    }

    /// A false result leaves the front descriptor owned by the caller.
    pub fn finish(&mut self, io: &mut impl RegIo, delivered: bool, peer_id: u16) -> bool {
        let Some(exit) = self.front.as_ref() else {
            return false;
        };
        if exit.has_host_owner() {
            let ring = wbm::FW2WBM_RELEASE;
            let tail = io.read32(ring.r2_tp_phys());
            let next = (self.release_head + WBM_RELEASE_DWORDS as u32) % RELEASE_SIZE;
            if tail >= RELEASE_SIZE
                || !tail.is_multiple_of(WBM_RELEASE_DWORDS as u32)
                || next == tail
            {
                return false;
            }
            for (i, word) in exit.release(delivered, peer_id).iter().enumerate() {
                io.write32(FW_RELEASE_BASE + 4 * (self.release_head + i as u32), *word);
            }
            io.barrier();
            io.write32_barrier(ring.r2_hp_phys(), next);
            self.release_head = next;
        }
        if let Some(slot) = self.retry.take() {
            self.buffered.copy_within(slot + 1..self.used, slot);
            self.used -= 1;
            self.buffered[self.used] = BufferedTx::EMPTY;
        } else {
            self.advance_exit(io);
        }
        self.front = None;
        true
    }
}

impl Default for ApTxRings {
    fn default() -> Self {
        Self::new()
    }
}
