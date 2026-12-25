//! HAL SRNG (Shared Ring) circular descriptor ring buffers.
//!
//! Models the head-pointer (`hp`) / tail-pointer (`tp`) circular descriptor rings used across
//! Qualcomm ath11k Copy Engines, TCL, WBM, REO, and RXDMA engines (`drivers/net/wireless/ath/ath11k/hal.c`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{HalRingType, SrngRingSpec};

/// A single HAL SRNG circular descriptor buffer.
///
/// Just like real Qualcomm ath11k SRNG hardware, one slot is kept unused to distinguish
/// full (`(hp + 1) % num_entries == tp`) from empty (`hp == tp`), so a ring with
/// `num_entries` slots holds up to `num_entries - 1` queued descriptors.
#[derive(Debug, Clone)]
pub struct HalSrngRing {
    pub ring_id: u32,
    pub ring_type: HalRingType,
    pub pdev_id: u32,
    pub entry_size: u32,
    pub num_entries: u32,
    pub base_paddr: u64,
    /// Producer head pointer (descriptor index in `0..num_entries`).
    hp: u32,
    /// Consumer tail pointer (descriptor index in `0..num_entries`).
    tp: u32,
    /// Contiguous backing buffer (`num_entries * entry_size` bytes).
    storage: Vec<u8>,
    /// Total descriptors pushed since creation/reset.
    total_pushed: u64,
    /// Total descriptors popped since creation/reset.
    total_popped: u64,
}

impl HalSrngRing {
    /// Allocate and initialize a new HAL SRNG ring.
    pub fn new(
        ring_id: u32,
        ring_type: HalRingType,
        pdev_id: u32,
        entry_size: u32,
        num_entries: u32,
        base_paddr: u64,
    ) -> Result<Self> {
        if entry_size == 0 || !entry_size.is_multiple_of(4) {
            return Err(FwError::InvalidArgument(
                "SRNG entry_size must be a non-zero multiple of 4 bytes",
            ));
        }
        if num_entries < 2 {
            return Err(FwError::InvalidArgument(
                "SRNG num_entries must be at least 2",
            ));
        }

        let total_bytes = (entry_size as usize)
            .checked_mul(num_entries as usize)
            .ok_or(FwError::InvalidArgument("SRNG buffer size overflow"))?;

        Ok(Self {
            ring_id,
            ring_type,
            pdev_id,
            entry_size,
            num_entries,
            base_paddr,
            hp: 0,
            tp: 0,
            storage: vec![0u8; total_bytes],
            total_pushed: 0,
            total_popped: 0,
        })
    }

    /// Construct a ring from a static `SrngRingSpec` blueprint.
    pub fn from_spec(spec: &SrngRingSpec, base_paddr: u64) -> Result<Self> {
        Self::new(
            spec.ring_id,
            spec.ring_type,
            spec.pdev_id,
            spec.entry_size,
            spec.num_entries,
            base_paddr,
        )
    }

    /// Current producer head pointer index.
    pub fn head(&self) -> u32 {
        self.hp
    }

    /// Current consumer tail pointer index.
    pub fn tail(&self) -> u32 {
        self.tp
    }

    /// Maximum usable descriptor capacity (`num_entries - 1`).
    pub fn usable_capacity(&self) -> u32 {
        self.num_entries - 1
    }

    /// Number of descriptors currently queued in the ring.
    pub fn occupancy(&self) -> u32 {
        if self.hp >= self.tp {
            self.hp - self.tp
        } else {
            self.num_entries - self.tp + self.hp
        }
    }

    /// Number of free descriptor slots available for pushing.
    pub fn free_slots(&self) -> u32 {
        self.usable_capacity() - self.occupancy()
    }

    /// Returns `true` when no descriptors are queued.
    pub fn is_empty(&self) -> bool {
        self.hp == self.tp
    }

    /// Returns `true` when no more descriptors can be pushed.
    pub fn is_full(&self) -> bool {
        self.next_index(self.hp) == self.tp
    }

    /// Total descriptors pushed over the ring's lifetime.
    pub fn total_pushed(&self) -> u64 {
        self.total_pushed
    }

    /// Total descriptors popped over the ring's lifetime.
    pub fn total_popped(&self) -> u64 {
        self.total_popped
    }

    /// Push a descriptor byte slice into the ring and advance `hp`.
    ///
    /// If `descriptor.len() < entry_size`, trailing bytes in the slot are zero-padded.
    pub fn push_descriptor(&mut self, descriptor: &[u8]) -> Result<()> {
        let entry_len = self.entry_size as usize;
        if descriptor.len() > entry_len {
            return Err(FwError::BufferOverflow {
                capacity: entry_len,
                required: descriptor.len(),
            });
        }
        if self.is_full() {
            return Err(FwError::RingFull {
                ring_id: self.ring_id,
            });
        }

        let offset = (self.hp as usize) * entry_len;
        let slot = &mut self.storage[offset..offset + entry_len];
        slot[..descriptor.len()].copy_from_slice(descriptor);
        if descriptor.len() < entry_len {
            slot[descriptor.len()..].fill(0);
        }

        self.hp = self.next_index(self.hp);
        self.total_pushed += 1;
        Ok(())
    }

    /// Peek at the next descriptor at `tp` without advancing `tp`.
    pub fn peek_descriptor(&self) -> Option<&[u8]> {
        if self.is_empty() {
            return None;
        }
        let entry_len = self.entry_size as usize;
        let offset = (self.tp as usize) * entry_len;
        Some(&self.storage[offset..offset + entry_len])
    }

    /// Pop the oldest descriptor from the ring and advance `tp`.
    pub fn pop_descriptor(&mut self) -> Result<Vec<u8>> {
        if self.is_empty() {
            return Err(FwError::RingEmpty {
                ring_id: self.ring_id,
            });
        }
        let entry_len = self.entry_size as usize;
        let offset = (self.tp as usize) * entry_len;
        let out = self.storage[offset..offset + entry_len].to_vec();
        self.tp = self.next_index(self.tp);
        self.total_popped += 1;
        Ok(out)
    }

    /// Reset head and tail pointers to 0 and zero backing memory.
    pub fn reset(&mut self) {
        self.hp = 0;
        self.tp = 0;
        self.storage.fill(0);
    }

    fn next_index(&self, idx: u32) -> u32 {
        let next = idx + 1;
        if next >= self.num_entries {
            0
        } else {
            next
        }
    }
}

/// Collection of HAL SRNG rings indexed by `ring_id`.
#[derive(Debug, Clone, Default)]
pub struct SrngRegistry {
    rings: BTreeMap<u32, HalSrngRing>,
}

impl SrngRegistry {
    /// Create an empty SRNG registry.
    pub fn new() -> Self {
        Self {
            rings: BTreeMap::new(),
        }
    }

    /// Register or replace a ring in the registry.
    pub fn insert(&mut self, ring: HalSrngRing) {
        self.rings.insert(ring.ring_id, ring);
    }

    /// Look up a ring immutably by `ring_id`.
    pub fn get(&self, ring_id: u32) -> Option<&HalSrngRing> {
        self.rings.get(&ring_id)
    }

    /// Look up a ring mutably by `ring_id`.
    pub fn get_mut(&mut self, ring_id: u32) -> Option<&mut HalSrngRing> {
        self.rings.get_mut(&ring_id)
    }

    /// Total number of registered SRNG rings.
    pub fn len(&self) -> usize {
        self.rings.len()
    }

    /// Returns `true` if no rings are registered.
    pub fn is_empty(&self) -> bool {
        self.rings.is_empty()
    }

    /// Return all ring IDs matching a given `HalRingType`.
    pub fn ring_ids_by_type(&self, ring_type: HalRingType) -> Vec<u32> {
        let mut ids = Vec::new();
        for (&id, ring) in &self.rings {
            if ring.ring_type == ring_type {
                ids.push(id);
            }
        }
        ids
    }
}
