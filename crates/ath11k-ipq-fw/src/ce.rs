//! Copy Engine (CE0..CE11) bidirectional host<->firmware transport subsystem.
//!
//! Each active Copy Engine pairs HAL SRNG descriptor rings (`CE_SRC` for Host->Target,
//! `CE_DST` + `CE_DST_STATUS` for Target->Host) with transferred packet payload queues,
//! matching Linux `drivers/net/wireless/ath/ath11k/ce.c`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{
    CeDirection, CePipeConfig, CeServiceId, HalRingType, HardwareProfile, ServiceToCeMapping,
    CE_COUNT,
};
use crate::srng::HalSrngRing;

/// Size in bytes of a Copy Engine SRNG descriptor (`hal_ce_srng_src_desc` / `dest_desc`).
const CE_DESC_SIZE: u32 = 16;

/// Encoded 16-byte Copy Engine descriptor stored inside the CE SRNG ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeDescriptor {
    pub seq_id: u64,
    pub length: u32,
    pub flags: u32,
}

impl CeDescriptor {
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.seq_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            return Err(FwError::BufferTooShort {
                expected: 16,
                actual: bytes.len(),
            });
        }
        let seq_id = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let length = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok(Self {
            seq_id,
            length,
            flags,
        })
    }
}

/// Runtime state of a single Copy Engine pipe (`CE0..CE11`).
#[derive(Debug, Clone)]
pub struct CePipe {
    pub config: CePipeConfig,
    /// Host->Target descriptor ring (present on H2T / Bidirectional pipes).
    pub src_ring: Option<HalSrngRing>,
    /// Target->Host destination descriptor ring (present on T2H / Bidirectional pipes).
    pub dst_ring: Option<HalSrngRing>,
    /// Target->Host completion status ring (present on T2H / Bidirectional pipes).
    pub status_ring: Option<HalSrngRing>,
    /// Payloads enqueued by host awaiting firmware consumption.
    h2t_payloads: VecDeque<Vec<u8>>,
    /// Payloads enqueued by firmware awaiting host consumption.
    t2h_payloads: VecDeque<Vec<u8>>,
    /// Monotonic transfer sequence counter.
    next_seq_id: u64,
    /// Statistics counters.
    pub h2t_packets: u64,
    pub h2t_bytes: u64,
    pub t2h_packets: u64,
    pub t2h_bytes: u64,
}

impl CePipe {
    /// Construct a `CePipe` from a hardware `CePipeConfig`.
    pub fn from_config(config: CePipeConfig) -> Result<Self> {
        let base_ring_id = 0x0500u32 + u32::from(config.ce_id) * 4;
        let base_paddr = 0x4B00_0000u64 + u64::from(config.ce_id) * 0x0001_0000;

        let src_ring = if config.src_nentries > 0
            && (config.direction == CeDirection::HostToTarget
                || config.direction == CeDirection::Bidirectional)
        {
            Some(HalSrngRing::new(
                base_ring_id,
                HalRingType::CeSrc,
                0,
                CE_DESC_SIZE,
                config.src_nentries,
                base_paddr,
            )?)
        } else {
            None
        };

        let (dst_ring, status_ring) = if config.dest_nentries > 0
            && (config.direction == CeDirection::TargetToHost
                || config.direction == CeDirection::Bidirectional)
        {
            let dst = HalSrngRing::new(
                base_ring_id + 1,
                HalRingType::CeDst,
                0,
                CE_DESC_SIZE,
                config.dest_nentries,
                base_paddr + 0x4000,
            )?;
            let status = HalSrngRing::new(
                base_ring_id + 2,
                HalRingType::CeDstStatus,
                0,
                CE_DESC_SIZE,
                config.dest_nentries,
                base_paddr + 0x8000,
            )?;
            (Some(dst), Some(status))
        } else {
            (None, None)
        };

        Ok(Self {
            config,
            src_ring,
            dst_ring,
            status_ring,
            h2t_payloads: VecDeque::new(),
            t2h_payloads: VecDeque::new(),
            next_seq_id: 1,
            h2t_packets: 0,
            h2t_bytes: 0,
            t2h_packets: 0,
            t2h_bytes: 0,
        })
    }

    /// Host pushes a payload buffer into this Host->Target Copy Engine pipe.
    pub fn host_send(&mut self, payload: Vec<u8>) -> Result<()> {
        let ring = self
            .src_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;

        if payload.len() > self.config.max_buf_size as usize {
            return Err(FwError::BufferOverflow {
                capacity: self.config.max_buf_size as usize,
                required: payload.len(),
            });
        }

        let desc = CeDescriptor {
            seq_id: self.next_seq_id,
            length: payload.len() as u32,
            flags: self.config.flags.to_bits(),
        };
        ring.push_descriptor(&desc.encode())?;

        self.next_seq_id += 1;
        self.h2t_packets += 1;
        self.h2t_bytes += payload.len() as u64;
        self.h2t_payloads.push_back(payload);
        Ok(())
    }

    /// Firmware pops the next pending Host->Target payload from this pipe.
    pub fn fw_recv(&mut self) -> Result<Option<Vec<u8>>> {
        let ring = self
            .src_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;

        if ring.is_empty() {
            return Ok(None);
        }
        let raw_desc = ring.pop_descriptor()?;
        let _desc = CeDescriptor::decode(&raw_desc)?;
        Ok(self.h2t_payloads.pop_front())
    }

    /// Firmware pushes a payload buffer into this Target->Host Copy Engine pipe.
    pub fn fw_send(&mut self, payload: Vec<u8>) -> Result<()> {
        let dst = self
            .dst_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;
        let status = self
            .status_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;

        if payload.len() > self.config.max_buf_size as usize {
            return Err(FwError::BufferOverflow {
                capacity: self.config.max_buf_size as usize,
                required: payload.len(),
            });
        }

        let desc = CeDescriptor {
            seq_id: self.next_seq_id,
            length: payload.len() as u32,
            flags: self.config.flags.to_bits(),
        };
        let encoded = desc.encode();
        dst.push_descriptor(&encoded)?;
        status.push_descriptor(&encoded)?;

        self.next_seq_id += 1;
        self.t2h_packets += 1;
        self.t2h_bytes += payload.len() as u64;
        self.t2h_payloads.push_back(payload);
        Ok(())
    }

    /// Host pops the next pending Target->Host payload from this pipe.
    pub fn host_recv(&mut self) -> Result<Option<Vec<u8>>> {
        let dst = self
            .dst_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;
        let status = self
            .status_ring
            .as_mut()
            .ok_or(FwError::InvalidCopyEngine(self.config.ce_id))?;

        if dst.is_empty() {
            return Ok(None);
        }
        let raw_dst = dst.pop_descriptor()?;
        let _dst_desc = CeDescriptor::decode(&raw_dst)?;
        if !status.is_empty() {
            let _ = status.pop_descriptor()?;
        }
        Ok(self.t2h_payloads.pop_front())
    }

    /// Number of queued Host->Target payloads waiting for firmware.
    pub fn pending_h2t(&self) -> usize {
        self.h2t_payloads.len()
    }

    /// Number of queued Target->Host payloads waiting for host.
    pub fn pending_t2h(&self) -> usize {
        self.t2h_payloads.len()
    }
}

/// Complete 12-pipe Copy Engine subsystem (`CE0..CE11`).
#[derive(Debug, Clone)]
pub struct CeSubsystem {
    pipes: Vec<CePipe>,
    service_map: Vec<ServiceToCeMapping>,
}

impl CeSubsystem {
    /// Initialize all 12 Copy Engines from the given `HardwareProfile`.
    pub fn from_profile(profile: &HardwareProfile) -> Result<Self> {
        let mut pipes = Vec::with_capacity(CE_COUNT);
        for config in &profile.ce_configs {
            pipes.push(CePipe::from_config(*config)?);
        }
        Ok(Self {
            pipes,
            service_map: profile.service_to_ce_map.clone(),
        })
    }

    /// Return immutable reference to Copy Engine `ce_id` (`0..11`).
    pub fn pipe(&self, ce_id: u8) -> Result<&CePipe> {
        self.pipes
            .get(ce_id as usize)
            .ok_or(FwError::InvalidCopyEngine(ce_id))
    }

    /// Return mutable reference to Copy Engine `ce_id` (`0..11`).
    pub fn pipe_mut(&mut self, ce_id: u8) -> Result<&mut CePipe> {
        self.pipes
            .get_mut(ce_id as usize)
            .ok_or(FwError::InvalidCopyEngine(ce_id))
    }

    /// All 12 Copy Engine pipes.
    pub fn pipes(&self) -> &[CePipe] {
        &self.pipes
    }

    /// Count of active (non-reserved) Copy Engine pipes.
    pub fn active_pipe_count(&self) -> usize {
        let mut count = 0usize;
        for pipe in &self.pipes {
            if pipe.config.direction != CeDirection::Reserved {
                count += 1;
            }
        }
        count
    }

    /// Look up the Host->Target Copy Engine ID for a given service.
    pub fn h2t_ce_for_service(&self, service: CeServiceId) -> Option<u8> {
        for entry in &self.service_map {
            if entry.service == service && entry.direction == CeDirection::HostToTarget {
                return Some(entry.ce_id);
            }
        }
        None
    }

    /// Look up the Target->Host Copy Engine ID for a given service.
    pub fn t2h_ce_for_service(&self, service: CeServiceId) -> Option<u8> {
        for entry in &self.service_map {
            if entry.service == service && entry.direction == CeDirection::TargetToHost {
                return Some(entry.ce_id);
            }
        }
        None
    }

    /// Host sends a buffer on `ce_id`.
    pub fn host_send(&mut self, ce_id: u8, payload: Vec<u8>) -> Result<()> {
        self.pipe_mut(ce_id)?.host_send(payload)
    }

    /// Firmware receives the next buffer on `ce_id`.
    pub fn fw_recv(&mut self, ce_id: u8) -> Result<Option<Vec<u8>>> {
        self.pipe_mut(ce_id)?.fw_recv()
    }

    /// Firmware sends a buffer on `ce_id`.
    pub fn fw_send(&mut self, ce_id: u8, payload: Vec<u8>) -> Result<()> {
        self.pipe_mut(ce_id)?.fw_send(payload)
    }

    /// Host receives the next buffer on `ce_id`.
    pub fn host_recv(&mut self, ce_id: u8) -> Result<Option<Vec<u8>>> {
        self.pipe_mut(ce_id)?.host_recv()
    }

    /// Return all CE pipe IDs that currently have Host->Target frames waiting for firmware.
    pub fn active_h2t_ce_ids(&self) -> Vec<u8> {
        let mut ids = Vec::new();
        for pipe in &self.pipes {
            if pipe.pending_h2t() > 0 {
                ids.push(pipe.config.ce_id);
            }
        }
        ids
    }
}
