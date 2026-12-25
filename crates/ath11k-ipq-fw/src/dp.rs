//! Data Path (DP) packet engine using HAL SRNG rings (TCL -> WBM TX completion + REO RX delivery).
//!
//! Models the Qualcomm ath11k hardware data path (`dp_tx.c`, `dp_rx.c`):
//! - Host submits TX frames by storing packet payloads in DMA memory and pushing 28-byte
//!   `HalTclDataCmd` descriptors into `SW2TCL` SRNG rings.
//! - Firmware drains TCL rings, validates vdev/peer state, updates WMI TX counters, posts
//!   32-byte `HalWbmCompletionRingTx` descriptors into `WBM2SW_TX_COMP` SRNG rings, and
//!   optionally delivers looped-back or injected RX frames via `REO2SW_DST` SRNG rings.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{
    HalRingType, HardwareProfile, DP_REO_DST_RING_COUNT, DP_TCL_DATA_RING_COUNT,
    DP_WBM_TX_COMP_RING_COUNT,
};
use crate::srng::{HalSrngRing, SrngRegistry};
use crate::wmi::WmiEngine;

/// Wire size of `HalTclDataCmd` descriptor (matching `SrngRingSpec` for `TclData`).
pub const TCL_DATA_DESC_LEN: usize = 28;

/// Wire size of `HalWbmCompletionRingTx` descriptor.
pub const WBM_TX_COMP_DESC_LEN: usize = 32;

/// Wire size of `HalReoDestRingDesc` descriptor.
pub const REO_DST_DESC_LEN: usize = 32;

/// WBM TX release status codes (`enum hal_wbm_tqm_rel_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TxReleaseStatus {
    Acked = 0,
    Dropped = 1,
    InvalidVdev = 2,
    InvalidPeer = 3,
}

impl TxReleaseStatus {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(TxReleaseStatus::Acked),
            1 => Some(TxReleaseStatus::Dropped),
            2 => Some(TxReleaseStatus::InvalidVdev),
            3 => Some(TxReleaseStatus::InvalidPeer),
            _ => None,
        }
    }
}

/// 28-byte Host->Target TCL Data Ring descriptor (`hal_tcl_data_cmd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalTclDataCmd {
    pub buf_addr: u64,
    pub desc_id: u32,
    pub vdev_id: u8,
    pub pdev_id: u8,
    pub tid: u8,
    pub encrypt_type: u8,
    pub data_len: u16,
    pub dst_mac: [u8; 6],
    /// When `true`, firmware simulates an air/loopback RX delivery to a REO destination ring.
    pub loopback_rx: bool,
}

impl HalTclDataCmd {
    pub fn encode(&self) -> [u8; TCL_DATA_DESC_LEN] {
        let mut out = [0u8; TCL_DATA_DESC_LEN];
        out[0..8].copy_from_slice(&self.buf_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.desc_id.to_le_bytes());
        out[12] = self.vdev_id;
        out[13] = self.pdev_id;
        out[14] = self.tid;
        out[15] = self.encrypt_type;
        out[16..18].copy_from_slice(&self.data_len.to_le_bytes());
        out[18..24].copy_from_slice(&self.dst_mac);
        out[24] = if self.loopback_rx { 1 } else { 0 };
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < TCL_DATA_DESC_LEN {
            return Err(FwError::BufferTooShort {
                expected: TCL_DATA_DESC_LEN,
                actual: bytes.len(),
            });
        }
        let buf_addr = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let desc_id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let data_len = u16::from_le_bytes([bytes[16], bytes[17]]);
        let mut dst_mac = [0u8; 6];
        dst_mac.copy_from_slice(&bytes[18..24]);
        Ok(Self {
            buf_addr,
            desc_id,
            vdev_id: bytes[12],
            pdev_id: bytes[13],
            tid: bytes[14],
            encrypt_type: bytes[15],
            data_len,
            dst_mac,
            loopback_rx: bytes[24] != 0,
        })
    }
}

/// 32-byte Target->Host WBM TX completion descriptor (`hal_wbm_release_ring`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalWbmCompletionRingTx {
    pub desc_id: u32,
    pub status: TxReleaseStatus,
    pub vdev_id: u8,
    pub tid: u8,
    pub tx_rate_mcs: u8,
    pub tx_nss: u8,
    pub ack_rssi: i8,
    pub data_len: u16,
    pub ppdu_id: u32,
}

impl HalWbmCompletionRingTx {
    pub fn encode(&self) -> [u8; WBM_TX_COMP_DESC_LEN] {
        let mut out = [0u8; WBM_TX_COMP_DESC_LEN];
        out[0..4].copy_from_slice(&self.desc_id.to_le_bytes());
        out[4] = self.status as u8;
        out[5] = self.vdev_id;
        out[6] = self.tid;
        out[7] = self.tx_rate_mcs;
        out[8] = self.tx_nss;
        out[9] = self.ack_rssi as u8;
        out[10..12].copy_from_slice(&self.data_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.ppdu_id.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < WBM_TX_COMP_DESC_LEN {
            return Err(FwError::BufferTooShort {
                expected: WBM_TX_COMP_DESC_LEN,
                actual: bytes.len(),
            });
        }
        let desc_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let status = TxReleaseStatus::from_u8(bytes[4])
            .ok_or(FwError::DataPathError("invalid WBM TX completion status"))?;
        let data_len = u16::from_le_bytes([bytes[10], bytes[11]]);
        let ppdu_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok(Self {
            desc_id,
            status,
            vdev_id: bytes[5],
            tid: bytes[6],
            tx_rate_mcs: bytes[7],
            tx_nss: bytes[8],
            ack_rssi: bytes[9] as i8,
            data_len,
            ppdu_id,
        })
    }
}

/// 32-byte Target->Host REO Destination Ring RX descriptor (`hal_reo_dest_ring`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalReoDestRingDesc {
    pub buf_addr: u64,
    pub desc_id: u32,
    pub vdev_id: u8,
    pub pdev_id: u8,
    pub tid: u8,
    pub rate_mcs: u8,
    pub peer_id: u16,
    pub channel_freq_mhz: u16,
    pub data_len: u16,
    pub nss: u8,
    pub rssi_dbm: i8,
    pub rx_flags: u16,
}

impl HalReoDestRingDesc {
    pub fn encode(&self) -> [u8; REO_DST_DESC_LEN] {
        let mut out = [0u8; REO_DST_DESC_LEN];
        out[0..8].copy_from_slice(&self.buf_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.desc_id.to_le_bytes());
        out[12] = self.vdev_id;
        out[13] = self.pdev_id;
        out[14] = self.tid;
        out[15] = self.rate_mcs;
        out[16..18].copy_from_slice(&self.peer_id.to_le_bytes());
        out[18..20].copy_from_slice(&self.channel_freq_mhz.to_le_bytes());
        out[20..22].copy_from_slice(&self.data_len.to_le_bytes());
        out[22] = self.nss;
        out[23] = self.rssi_dbm as u8;
        out[24..26].copy_from_slice(&self.rx_flags.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < REO_DST_DESC_LEN {
            return Err(FwError::BufferTooShort {
                expected: REO_DST_DESC_LEN,
                actual: bytes.len(),
            });
        }
        let buf_addr = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let desc_id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let peer_id = u16::from_le_bytes([bytes[16], bytes[17]]);
        let channel_freq_mhz = u16::from_le_bytes([bytes[18], bytes[19]]);
        let data_len = u16::from_le_bytes([bytes[20], bytes[21]]);
        let rx_flags = u16::from_le_bytes([bytes[24], bytes[25]]);
        Ok(Self {
            buf_addr,
            desc_id,
            vdev_id: bytes[12],
            pdev_id: bytes[13],
            tid: bytes[14],
            rate_mcs: bytes[15],
            peer_id,
            channel_freq_mhz,
            data_len,
            nss: bytes[22],
            rssi_dbm: bytes[23] as i8,
            rx_flags,
        })
    }
}

/// Summary of packets processed during a single `DpEngine::process_tx_rings` pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DpProcessStats {
    pub tx_processed: usize,
    pub tx_acked: usize,
    pub tx_dropped: usize,
    pub rx_delivered: usize,
}

/// Received packet dequeued by host from a REO destination ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxDeliveredFrame {
    pub desc: HalReoDestRingDesc,
    pub payload: Vec<u8>,
}

/// Firmware Data Path engine managing HAL SRNG rings and simulated DMA buffers.
#[derive(Debug, Clone)]
pub struct DpEngine {
    pub rings: SrngRegistry,
    tcl_ring_ids: Vec<u32>,
    wbm_tx_comp_ring_ids: Vec<u32>,
    reo_dst_ring_ids: Vec<u32>,
    dma_buffers: BTreeMap<u64, Vec<u8>>,
    next_dma_addr: u64,
    next_ppdu_id: u32,
    next_rx_desc_id: u32,
    default_nss: u8,
    pub total_tx_packets: u64,
    pub total_tx_bytes: u64,
    pub total_rx_packets: u64,
    pub total_rx_bytes: u64,
}

impl DpEngine {
    /// Initialize all DP HAL SRNG rings from `profile`.
    pub fn from_profile(profile: &HardwareProfile) -> Result<Self> {
        let mut rings = SrngRegistry::new();
        for (idx, spec) in profile.srng_specs.iter().enumerate() {
            let paddr = 0x5000_0000u64 + (idx as u64) * 0x0001_0000;
            let ring = HalSrngRing::from_spec(spec, paddr)?;
            rings.insert(ring);
        }

        let tcl_ring_ids = rings.ring_ids_by_type(HalRingType::TclData);
        let wbm_tx_comp_ring_ids = rings.ring_ids_by_type(HalRingType::Wbm2SwRelease);
        let reo_dst_ring_ids = rings.ring_ids_by_type(HalRingType::ReoDst);
        let default_nss = profile
            .pdevs
            .first()
            .map(|p| p.he_caps.max_nss)
            .unwrap_or(2);

        Ok(Self {
            rings,
            tcl_ring_ids,
            wbm_tx_comp_ring_ids,
            reo_dst_ring_ids,
            dma_buffers: BTreeMap::new(),
            next_dma_addr: 0x8000_0000,
            next_ppdu_id: 1,
            next_rx_desc_id: 1,
            default_nss,
            total_tx_packets: 0,
            total_tx_bytes: 0,
            total_rx_packets: 0,
            total_rx_bytes: 0,
        })
    }

    /// Host enqueues a TX packet onto TCL data ring `ring_idx` (`0..DP_TCL_DATA_RING_COUNT`).
    pub fn host_enqueue_tx(
        &mut self,
        ring_idx: usize,
        mut cmd: HalTclDataCmd,
        payload: Vec<u8>,
    ) -> Result<u64> {
        if ring_idx >= DP_TCL_DATA_RING_COUNT || ring_idx >= self.tcl_ring_ids.len() {
            return Err(FwError::InvalidArgument("TCL data ring index out of range"));
        }
        let dma_addr = self.alloc_dma_buffer(payload);
        cmd.buf_addr = dma_addr;
        let ring_id = self.tcl_ring_ids[ring_idx];
        let ring = self
            .rings
            .get_mut(ring_id)
            .ok_or(FwError::RingNotFound { ring_id })?;
        ring.push_descriptor(&cmd.encode())?;
        Ok(dma_addr)
    }

    /// Firmware processes all pending TCL TX descriptors across all TCL data rings.
    ///
    /// Updates per-vdev and per-peer counters in `wmi`, emits WBM TX completion descriptors,
    /// and loops back RX frames to REO destination rings when `cmd.loopback_rx` is set.
    pub fn fw_process_tx_rings(&mut self, wmi: &mut WmiEngine) -> Result<DpProcessStats> {
        let mut stats = DpProcessStats::default();

        for ring_idx in 0..self.tcl_ring_ids.len() {
            let tcl_ring_id = self.tcl_ring_ids[ring_idx];
            let wbm_ring_id = self.wbm_tx_comp_ring_ids[ring_idx % self.wbm_tx_comp_ring_ids.len()];

            loop {
                let raw_desc = {
                    let tcl_ring =
                        self.rings
                            .get_mut(tcl_ring_id)
                            .ok_or(FwError::RingNotFound {
                                ring_id: tcl_ring_id,
                            })?;
                    if tcl_ring.is_empty() {
                        break;
                    }
                    tcl_ring.pop_descriptor()?
                };

                let cmd = HalTclDataCmd::decode(&raw_desc)?;
                let payload = self.dma_buffers.remove(&cmd.buf_addr).unwrap_or_default();
                let actual_len = if payload.is_empty() {
                    cmd.data_len as usize
                } else {
                    payload.len()
                };

                stats.tx_processed += 1;

                let tx_outcome =
                    wmi.record_tx_frame(u32::from(cmd.vdev_id), cmd.dst_mac, actual_len);
                let (status, pdev_id, peer_id, freq_mhz) = match tx_outcome {
                    Ok((pdev_id, peer_id, freq_mhz)) => {
                        stats.tx_acked += 1;
                        self.total_tx_packets += 1;
                        self.total_tx_bytes += actual_len as u64;
                        (TxReleaseStatus::Acked, pdev_id, peer_id, freq_mhz)
                    }
                    Err(FwError::VdevNotFound(_)) | Err(FwError::InvalidState { .. }) => {
                        stats.tx_dropped += 1;
                        (
                            TxReleaseStatus::InvalidVdev,
                            u32::from(cmd.pdev_id),
                            0,
                            5180,
                        )
                    }
                    Err(_) => {
                        stats.tx_dropped += 1;
                        (TxReleaseStatus::Dropped, u32::from(cmd.pdev_id), 0, 5180)
                    }
                };

                let ppdu_id = self.next_ppdu_id;
                self.next_ppdu_id = self.next_ppdu_id.wrapping_add(1);

                let comp = HalWbmCompletionRingTx {
                    desc_id: cmd.desc_id,
                    status,
                    vdev_id: cmd.vdev_id,
                    tid: cmd.tid,
                    tx_rate_mcs: 11, // 802.11ax HE 1024-QAM MCS 11
                    tx_nss: self.default_nss,
                    ack_rssi: -38,
                    data_len: actual_len as u16,
                    ppdu_id,
                };

                let wbm_ring = self
                    .rings
                    .get_mut(wbm_ring_id)
                    .ok_or(FwError::RingNotFound {
                        ring_id: wbm_ring_id,
                    })?;
                wbm_ring.push_descriptor(&comp.encode())?;

                if status == TxReleaseStatus::Acked && cmd.loopback_rx {
                    let reo_idx = (cmd.desc_id as usize) % self.reo_dst_ring_ids.len();
                    self.fw_deliver_rx(
                        reo_idx,
                        cmd.vdev_id,
                        pdev_id as u8,
                        cmd.tid,
                        peer_id,
                        freq_mhz as u16,
                        -41,
                        payload,
                        wmi,
                    )?;
                    stats.rx_delivered += 1;
                }
            }
        }

        Ok(stats)
    }

    /// Firmware delivers an RX frame with metadata into REO destination ring `reo_idx`.
    #[allow(clippy::too_many_arguments)]
    pub fn fw_deliver_rx(
        &mut self,
        reo_idx: usize,
        vdev_id: u8,
        pdev_id: u8,
        tid: u8,
        peer_id: u16,
        channel_freq_mhz: u16,
        rssi_dbm: i8,
        payload: Vec<u8>,
        wmi: &mut WmiEngine,
    ) -> Result<()> {
        if reo_idx >= DP_REO_DST_RING_COUNT || reo_idx >= self.reo_dst_ring_ids.len() {
            return Err(FwError::InvalidArgument(
                "REO destination ring index out of range",
            ));
        }
        let payload_len = payload.len();
        let buf_addr = self.alloc_dma_buffer(payload);
        let desc_id = self.next_rx_desc_id;
        self.next_rx_desc_id = self.next_rx_desc_id.wrapping_add(1);

        let desc = HalReoDestRingDesc {
            buf_addr,
            desc_id,
            vdev_id,
            pdev_id,
            tid,
            rate_mcs: 11,
            peer_id,
            channel_freq_mhz,
            data_len: payload_len as u16,
            nss: self.default_nss,
            rssi_dbm,
            rx_flags: 0x0001, // HE / 802.11ax PPDU
        };

        let reo_ring_id = self.reo_dst_ring_ids[reo_idx];
        let reo_ring = self
            .rings
            .get_mut(reo_ring_id)
            .ok_or(FwError::RingNotFound {
                ring_id: reo_ring_id,
            })?;
        reo_ring.push_descriptor(&desc.encode())?;

        self.total_rx_packets += 1;
        self.total_rx_bytes += payload_len as u64;
        wmi.record_rx_frame(u32::from(vdev_id), peer_id, payload_len);
        Ok(())
    }

    /// Host drains all available WBM TX completions from ring `wbm_idx` (`0..DP_WBM_TX_COMP_RING_COUNT`).
    pub fn host_poll_tx_completions(
        &mut self,
        wbm_idx: usize,
    ) -> Result<Vec<HalWbmCompletionRingTx>> {
        if wbm_idx >= DP_WBM_TX_COMP_RING_COUNT || wbm_idx >= self.wbm_tx_comp_ring_ids.len() {
            return Err(FwError::InvalidArgument(
                "WBM TX completion ring index out of range",
            ));
        }
        let ring_id = self.wbm_tx_comp_ring_ids[wbm_idx];
        let ring = self
            .rings
            .get_mut(ring_id)
            .ok_or(FwError::RingNotFound { ring_id })?;

        let mut out = Vec::new();
        while !ring.is_empty() {
            let raw = ring.pop_descriptor()?;
            out.push(HalWbmCompletionRingTx::decode(&raw)?);
        }
        Ok(out)
    }

    /// Host drains all available RX frames from REO destination ring `reo_idx` (`0..DP_REO_DST_RING_COUNT`).
    pub fn host_poll_rx_frames(&mut self, reo_idx: usize) -> Result<Vec<RxDeliveredFrame>> {
        if reo_idx >= DP_REO_DST_RING_COUNT || reo_idx >= self.reo_dst_ring_ids.len() {
            return Err(FwError::InvalidArgument(
                "REO destination ring index out of range",
            ));
        }
        let ring_id = self.reo_dst_ring_ids[reo_idx];
        let mut raw_descs = Vec::new();
        {
            let ring = self
                .rings
                .get_mut(ring_id)
                .ok_or(FwError::RingNotFound { ring_id })?;
            while !ring.is_empty() {
                raw_descs.push(ring.pop_descriptor()?);
            }
        }

        let mut frames = Vec::with_capacity(raw_descs.len());
        for raw in raw_descs {
            let desc = HalReoDestRingDesc::decode(&raw)?;
            let payload = self.dma_buffers.remove(&desc.buf_addr).unwrap_or_default();
            frames.push(RxDeliveredFrame { desc, payload });
        }
        Ok(frames)
    }

    fn alloc_dma_buffer(&mut self, data: Vec<u8>) -> u64 {
        let addr = self.next_dma_addr;
        self.next_dma_addr += 0x1000;
        self.dma_buffers.insert(addr, data);
        addr
    }
}
