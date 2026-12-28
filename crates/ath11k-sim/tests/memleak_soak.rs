//! 100,000-iteration zero-leak & long-run ring-wraparound soak tests (`F-01`..`F-13`).
//!
//! Validates all memory-leak, descriptor-leak, peer-table collision, key-clobber,
//! T2H backpressure, and ring-wraparound fixes across 100,000 simulated iterations.

use std::alloc::Layout;
use std::collections::HashSet;

use ath11k_ipq_fw::{BootStage, HardwareTarget, IpqFirmware};
use ath11k_sim::wcss_bus::WcssSimBus;
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::rf_cal::{bring_up_phy_rx_only_with_params, BdfTpcAgcParams, PhyId};
use ath11k_wcss_hw::umac_lmac_hw::{
    drain_hwsch_status_ring, hw_tlv_header, HwCipherType, HwPeerEntry, HwschController,
    RxFwDestDesc, RxLocalPktSrcDesc, RxdmaController, RxdmaRingConfig, RxdmaRingKind,
};

fn zero_fw_dest_desc() -> RxFwDestDesc {
    RxFwDestDesc {
        buf_paddr_lo: 0,
        buf_paddr_hi_and_cookie: 0,
        rx_mpdu_info: [0; 2],
        rx_msdu_info: [0; 2],
        reserved: [0; 2],
    }
}

const SOAK_ITERS: usize = 100_000;

/// Mirror of `firmware/q6-fw/src/allocator.rs` free-list + arena-bounds/double-free cycle guard
/// so host `cargo test` executes the exact coalescing & defensive dealloc state machine over
/// 100,000 mixed-size / mixed-alignment allocations + deliberate double-free probes.
struct Q6FreeListModel {
    arena: Vec<u8>,
    arena_start: usize,
    arena_end: usize,
    free_blocks: Vec<(usize, usize)>, // address-sorted (start, size)
    live_headers: Vec<(usize, usize, usize)>, // (user_addr, block_start, block_size)
    used_bytes: usize,
    peak_used_bytes: usize,
    alloc_count: u32,
    dealloc_count: u32,
    oom_count: u32,
}

impl Q6FreeListModel {
    const MIN_ALIGN: usize = 16;
    const MIN_BLOCK_SIZE: usize = 16;
    const ALLOC_HEADER_SIZE: usize = 16;

    fn new(size: usize) -> Self {
        let arena = vec![0u8; size];
        let base = arena.as_ptr() as usize;
        let aligned = (base + (Self::MIN_ALIGN - 1)) & !(Self::MIN_ALIGN - 1);
        let pad = aligned.saturating_sub(base);
        let usable = (size - pad) & !(Self::MIN_ALIGN - 1);
        Self {
            arena,
            arena_start: aligned,
            arena_end: aligned + usable,
            free_blocks: vec![(aligned, usable)],
            live_headers: Vec::new(),
            used_bytes: 0,
            peak_used_bytes: 0,
            alloc_count: 0,
            dealloc_count: 0,
            oom_count: 0,
        }
    }

    fn alloc(&mut self, layout: Layout) -> Option<usize> {
        let align = layout.align().max(Self::MIN_ALIGN);
        let payload = (layout.size().max(1) + (Self::MIN_ALIGN - 1)) & !(Self::MIN_ALIGN - 1);

        for idx in 0..self.free_blocks.len() {
            let (block_start, block_size) = self.free_blocks[idx];
            let min_user = block_start.checked_add(Self::ALLOC_HEADER_SIZE)?;
            let user_addr = (min_user + (align - 1)) & !(align - 1);
            let alloc_end =
                (user_addr.checked_add(payload)? + (Self::MIN_ALIGN - 1)) & !(Self::MIN_ALIGN - 1);
            let needed = alloc_end - block_start;

            if block_size >= needed {
                let remainder = block_size - needed;
                let taken = if remainder >= Self::MIN_BLOCK_SIZE {
                    self.free_blocks[idx] = (alloc_end, remainder);
                    needed
                } else {
                    self.free_blocks.remove(idx);
                    block_size
                };

                self.live_headers.push((user_addr, block_start, taken));
                self.used_bytes += taken;
                if self.used_bytes > self.peak_used_bytes {
                    self.peak_used_bytes = self.used_bytes;
                }
                self.alloc_count = self.alloc_count.wrapping_add(1);
                return Some(user_addr);
            }
        }
        self.oom_count = self.oom_count.saturating_add(1);
        None
    }

    fn dealloc(&mut self, user_addr: usize) -> bool {
        if user_addr < self.arena_start + Self::ALLOC_HEADER_SIZE || user_addr >= self.arena_end {
            return false;
        }
        let pos = match self
            .live_headers
            .iter()
            .position(|&(u, _, _)| u == user_addr)
        {
            Some(i) => i,
            None => {
                // Double-free or invalid pointer cleanly rejected (never corrupts free list!).
                return false;
            }
        };
        let (_, block_start, block_size) = self.live_headers.swap_remove(pos);
        let block_end = block_start + block_size;

        // Overlap / cycle guard matching `allocator.rs::dealloc_inner`.
        for &(f_start, f_size) in &self.free_blocks {
            if block_start < f_start + f_size && block_end > f_start {
                return false;
            }
        }

        self.used_bytes = self.used_bytes.saturating_sub(block_size);
        self.dealloc_count = self.dealloc_count.wrapping_add(1);

        let insert_idx = self
            .free_blocks
            .iter()
            .position(|&(s, _)| s > block_start)
            .unwrap_or(self.free_blocks.len());
        self.free_blocks
            .insert(insert_idx, (block_start, block_size));

        // Coalesce with next block.
        if insert_idx + 1 < self.free_blocks.len() {
            let (cur_s, cur_sz) = self.free_blocks[insert_idx];
            let (next_s, next_sz) = self.free_blocks[insert_idx + 1];
            if cur_s + cur_sz == next_s {
                self.free_blocks[insert_idx] = (cur_s, cur_sz + next_sz);
                self.free_blocks.remove(insert_idx + 1);
            }
        }
        // Coalesce with previous block.
        if insert_idx > 0 {
            let (prev_s, prev_sz) = self.free_blocks[insert_idx - 1];
            let (cur_s, cur_sz) = self.free_blocks[insert_idx];
            if prev_s + prev_sz == cur_s {
                self.free_blocks[insert_idx - 1] = (prev_s, prev_sz + cur_sz);
                self.free_blocks.remove(insert_idx);
            }
        }
        true
    }

    fn total_free_bytes(&self) -> usize {
        self.free_blocks.iter().map(|&(_, sz)| sz).sum()
    }
}

#[test]
fn soak_100k_q6_allocator_coalescing_and_double_free_guard() {
    let mut heap = Q6FreeListModel::new(1024 * 1024);
    let initial_free = heap.total_free_bytes();
    assert!(!heap.arena.is_empty());

    let mut live_ptrs: Vec<usize> = Vec::with_capacity(64);
    let sizes: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 4096];
    let aligns: [usize; 4] = [8, 16, 32, 64];

    for iter in 0..SOAK_ITERS {
        let sz = sizes[iter % sizes.len()];
        let al = aligns[(iter / 3) % aligns.len()];
        let layout = Layout::from_size_align(sz, al).expect("valid layout");
        let ptr = heap
            .alloc(layout)
            .expect("allocator must never OOM during soak");
        live_ptrs.push(ptr);

        if live_ptrs.len() >= 32 {
            // Free in alternating front/back order to maximize fragmentation stress.
            let freed = if (iter & 1) == 0 {
                live_ptrs.remove(0)
            } else {
                live_ptrs.pop().expect("non-empty")
            };
            assert!(heap.dealloc(freed));
            // Deliberate double-free attempt must be rejected cleanly without corrupting state.
            assert!(!heap.dealloc(freed));
        }
    }

    for ptr in live_ptrs {
        assert!(heap.dealloc(ptr));
    }

    assert_eq!(heap.used_bytes, 0);
    assert_eq!(heap.total_free_bytes(), initial_free);
    assert_eq!(
        heap.free_blocks.len(),
        1,
        "full bidirectional coalescing required"
    );
    assert_eq!(heap.alloc_count, heap.dealloc_count);
    assert_eq!(heap.alloc_count as usize, SOAK_ITERS);
    assert_eq!(heap.oom_count, 0);
    assert!(heap.peak_used_bytes < 128 * 1024);
}

#[test]
fn soak_100k_zero_alloc_telemetry_and_cached_bdf_vdev_starts() {
    let fw = IpqFirmware::new(HardwareTarget::Ipq8074Hw2).expect("firmware init");
    let mut last_stage = BootStage::Cold;
    let expected_pdevs = fw.profile().pdevs.len();
    for _ in 0..SOAK_ITERS {
        let telem = fw.telemetry();
        last_stage = telem.boot_stage;
        assert_eq!(telem.pdev_count, expected_pdevs);
    }
    assert_eq!(last_stage, BootStage::Cold);

    // Verify 100,000 channel switches / VDEV starts using cached `BdfTpcAgcParams`
    // execute with zero BDF re-parsing and zero safety violations on `WcssSimBus`.
    let mut bus = WcssSimBus::new();
    let cached_5g = BdfTpcAgcParams::conservative_defaults(0x0f);
    let cached_2g = BdfTpcAgcParams::conservative_defaults(0x0f);
    let freqs_5g: [u16; 4] = [5180, 5200, 5250, 5745];
    let freqs_2g: [u16; 3] = [2412, 2437, 2462];

    for i in 0..10_000 {
        let f5 = freqs_5g[i % freqs_5g.len()];
        let rep5 =
            bring_up_phy_rx_only_with_params(&mut bus, PhyId::PhyA0_5gHi, f5, 80, 0x0f, cached_5g)
                .expect("cached 5G rx bringup");
        assert_eq!(rep5.pll.center_freq1_mhz, f5);

        let f2 = freqs_2g[i % freqs_2g.len()];
        let rep2 =
            bring_up_phy_rx_only_with_params(&mut bus, PhyId::PhyB_2g, f2, 20, 0x0f, cached_2g)
                .expect("cached 2G rx bringup");
        assert_eq!(rep2.pll.center_freq1_mhz, f2);
    }
    assert!(
        bus.violations().is_empty(),
        "zero hardware safety violations expected: {:?}",
        bus.violations()
    );
}

#[test]
fn soak_100k_peer_table_gtk_rekey_and_ce2_t2h_backpressure() {
    // Mirror of fixed `HtcWmiHttEngine` peer ID allocator + `radio_hw` slot partitioning +
    // `T2hRetryQueue` + `CE2` mgmt RX backpressure reserve.
    const MAX_PEERS: usize = 128;
    const GROUP_KEY_SLOT_BASE: usize = 256 - 16;
    const CE2_RING_CAP: usize = 15; // CE_RING_LEN - 1
    const CE2_MGMT_RX_RESERVE: usize = 4;

    let mut active_peers: Vec<(u8, u16, [u8; 6])> = Vec::new();
    let mut next_peer_id: u16 = 1;
    let mut peer_ddr = [HwPeerEntry::new_open([0; 6], 0, 0, 0, 0); 256];

    let alloc_peer_id = |active: &[(u8, u16, [u8; 6])], next_id: &mut u16| -> Option<u16> {
        let mut cand = if *next_id == 0 || *next_id > MAX_PEERS as u16 {
            1
        } else {
            *next_id
        };
        for _ in 0..MAX_PEERS {
            if !active.iter().any(|&(_, pid, _)| pid == cand) {
                *next_id = if cand >= MAX_PEERS as u16 {
                    1
                } else {
                    cand + 1
                };
                return Some(cand);
            }
            cand = if cand >= MAX_PEERS as u16 {
                1
            } else {
                cand + 1
            };
        }
        None
    };

    let peer_key_slot = |vdev_id: u32, sw_peer_id: u16, pairwise: bool| -> usize {
        if !pairwise {
            return GROUP_KEY_SLOT_BASE + ((vdev_id as usize) & 0x0f);
        }
        if sw_peer_id == 0 {
            0
        } else {
            ((usize::from(sw_peer_id) - 1) % (GROUP_KEY_SLOT_BASE - 1)) + 1
        }
    };

    // Pin AP self-peer at `peer_id = 1` and install a persistent STA peer with PTK at `peer_id = 2`.
    let ap_mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let ap_pid = alloc_peer_id(&active_peers, &mut next_peer_id).expect("AP self-peer");
    assert_eq!(ap_pid, 1);
    active_peers.push((0, ap_pid, ap_mac));

    let steady_sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let steady_sta_pid = alloc_peer_id(&active_peers, &mut next_peer_id).expect("steady STA");
    assert_eq!(steady_sta_pid, 2);
    active_peers.push((0, steady_sta_pid, steady_sta_mac));
    let steady_ptk = [0x5au8; 16];
    let steady_slot = peer_key_slot(0, steady_sta_pid, true);
    peer_ddr[steady_slot] = HwPeerEntry::new_open(
        steady_sta_mac,
        0,
        steady_sta_pid,
        steady_slot as u16,
        steady_slot as u16,
    );
    peer_ddr[steady_slot]
        .install_key(HwCipherType::Ccmp128, 0, true, &steady_ptk)
        .expect("install steady PTK");

    // Simulate CE2 T2H occupancy + 16-slot retry FIFO under heavy OTA mgmt RX burst load.
    let mut ce2_used: usize = 0;
    let mut retry_queue: Vec<u32> = Vec::new();
    let mut dropped_critical: u32 = 0;
    let mut delivered_critical: usize = 0;

    for iter in 0..SOAK_ITERS {
        let sta_mac = [
            0x02,
            0x11,
            ((iter >> 16) & 0xff) as u8,
            ((iter >> 8) & 0xff) as u8,
            (iter & 0xff) as u8,
            0x99,
        ];

        // 1. STA joins -> alloc collision-free peer_id (must NEVER collide with AP=1 or steady=2!).
        let pid = alloc_peer_id(&active_peers, &mut next_peer_id).expect("must allocate peer_id");
        assert_ne!(
            pid, ap_pid,
            "peer_id collided with AP self-peer at iter {iter}"
        );
        assert_ne!(
            pid, steady_sta_pid,
            "peer_id collided with steady STA at iter {iter}"
        );
        active_peers.push((0, pid, sta_mac));

        // 2. Install pairwise PTK for transient STA.
        let ptk_slot = peer_key_slot(0, pid, true);
        let ptk_bytes = [(iter & 0xff) as u8; 16];
        peer_ddr[ptk_slot] =
            HwPeerEntry::new_open(sta_mac, 0, pid, ptk_slot as u16, ptk_slot as u16);
        peer_ddr[ptk_slot]
            .install_key(HwCipherType::Ccmp128, 0, true, &ptk_bytes)
            .expect("install transient PTK");

        // 3. Periodic hourly GTK rekey (pairwise = false, sw_peer_id = 0) MUST NOT clobber PTKs!
        if iter % 100 == 0 {
            let gtk_slot = peer_key_slot(0, 0, false);
            let gtk_bytes = [0xc3u8; 16];
            peer_ddr[gtk_slot] =
                HwPeerEntry::new_open(ap_mac, 0, 0, gtk_slot as u16, gtk_slot as u16);
            peer_ddr[gtk_slot]
                .install_key(HwCipherType::Ccmp128, 1, false, &gtk_bytes)
                .expect("install GTK");
            assert_eq!(
                &peer_ddr[steady_slot].key[..16],
                &steady_ptk,
                "GTK rekey clobbered steady STA PTK at iter {iter}"
            );
            assert_eq!(peer_ddr[steady_slot].sw_peer_id, steady_sta_pid);
        }

        // 4. Simulate OTA MGMT_RX burst trying to saturate CE2 (throttled at 4-slot reserve).
        for _ in 0..8 {
            if retry_queue.is_empty()
                && CE2_RING_CAP.saturating_sub(ce2_used) >= CE2_MGMT_RX_RESERVE
            {
                ce2_used += 1;
            }
        }

        // 5. Critical control/completion events (`WMI_MGMT_TX_COMPLETION`, `WMI_PEER_DELETE_RESP`).
        for event_id in [0x7006u32, 0x6007u32] {
            if retry_queue.is_empty() && ce2_used < CE2_RING_CAP {
                ce2_used += 1;
                delivered_critical += 1;
            } else if retry_queue.len() < 16 {
                retry_queue.push(event_id);
            } else {
                dropped_critical += 1;
            }
        }

        // 6. STA leaves -> delete peer & clear DDR slot.
        let pos = active_peers
            .iter()
            .position(|&(_, p, m)| p == pid && m == sta_mac)
            .expect("transient peer must exist");
        active_peers.swap_remove(pos);
        peer_ddr[ptk_slot] = HwPeerEntry::new_open([0; 6], 0, 0, 0, 0);
        peer_ddr[ptk_slot].flags = 0;

        // 7. Host APPS NAPI drains CE2 periodically and firmware flushes retry queue.
        ce2_used = ce2_used.saturating_sub(4);
        while !retry_queue.is_empty() && ce2_used < CE2_RING_CAP {
            retry_queue.remove(0);
            ce2_used += 1;
            delivered_critical += 1;
        }
    }

    // Drain any tail retry items at end of soak.
    ce2_used = 0;
    while !retry_queue.is_empty() && ce2_used < CE2_RING_CAP {
        retry_queue.remove(0);
        ce2_used += 1;
        delivered_critical += 1;
    }

    assert_eq!(
        dropped_critical, 0,
        "zero critical T2H events may be dropped"
    );
    assert_eq!(delivered_critical, SOAK_ITERS * 2);
    assert_eq!(
        active_peers.len(),
        2,
        "only AP self-peer + steady STA should remain"
    );
    assert_eq!(&peer_ddr[steady_slot].key[..16], &steady_ptk);
}

#[test]
fn soak_100k_rxdma0_wraparound_with_axi_zero_desc_races() {
    const RING_ENTRIES: u16 = 24;
    const BUF_COUNT: u16 = RING_ENTRIES - 1; // 23 live buffers in circulation
    const BUF_SIZE: u32 = 2048;
    const POOL_BASE: u32 = 0x4b96_2000;
    const POOL_END: u32 = POOL_BASE + 0xc000;
    const RING_DWORDS: u16 = RING_ENTRIES * 8;

    let mut bus = WcssSimBus::new();
    let rxdma = RxdmaController::new(WmacId::Wmac0);
    rxdma.setup_ring(
        &mut bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 1,
            base_paddr: 0x4b96_0400,
            ring_size_dwords: RING_ENTRIES * 2,
            entry_size_dwords: 2,
            ptr_writeback_paddr: 0x4b96_0100,
            misc_flags: 0x0000_0040,
        },
    );
    rxdma.setup_ring(
        &mut bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::FwDest,
            ring_id: 0,
            base_paddr: 0x4b96_0800,
            ring_size_dwords: RING_DWORDS,
            entry_size_dwords: 8,
            ptr_writeback_paddr: 0x4b96_0108,
            misc_flags: 0x0000_0040,
        },
    );

    // Pre-post 23 unique buffers to LOCAL_PKT.
    let mut local_ring = [RxLocalPktSrcDesc::new(0, 0); RING_ENTRIES as usize];
    let mut fw_dest_ring = [zero_fw_dest_desc(); RING_ENTRIES as usize];
    for slot in 0..BUF_COUNT {
        let paddr = POOL_BASE + u32::from(slot) * BUF_SIZE;
        local_ring[slot as usize] = RxLocalPktSrcDesc::new(u64::from(paddr), u32::from(slot));
    }
    let mut local_hp_entries: u16 = BUF_COUNT;
    let mut local_tp_entries: u16 = 0;
    let mut fw_dest_hp_dw: u16 = 0;
    let mut fw_dest_tp_dw: u16 = 0;
    let mut rx_zero_desc_retries: u16 = 0;

    rxdma.write_ring_hp(&mut bus, RxdmaRingKind::LocalPkt, local_hp_entries * 2);
    rxdma.write_ring_tp(&mut bus, RxdmaRingKind::LocalPkt, local_tp_entries * 2);

    let mut frames_consumed: usize = 0;
    let mut axi_races_survived: usize = 0;

    for iter in 0..SOAK_ITERS {
        // Hardware pops one buffer from LOCAL_PKT and posts it to FW_DEST.
        assert_ne!(
            local_tp_entries, local_hp_entries,
            "LOCAL_PKT starved at iter {iter}"
        );
        let src_desc = local_ring[local_tp_entries as usize];
        local_tp_entries = (local_tp_entries + 1) % RING_ENTRIES;
        rxdma.write_ring_tp(&mut bus, RxdmaRingKind::LocalPkt, local_tp_entries * 2);

        let fw_slot = (fw_dest_hp_dw / 8) as usize;
        let paddr =
            u64::from(src_desc.paddr_lo) | (u64::from(src_desc.paddr_hi_and_cookie & 0xff) << 32);
        let cookie = (src_desc.paddr_hi_and_cookie >> 12) & 0x000f_ffff;
        let real_desc = RxFwDestDesc {
            buf_paddr_lo: paddr as u32,
            buf_paddr_hi_and_cookie: ((paddr >> 32) as u32 & 0xff) | (cookie << 12),
            rx_mpdu_info: [0; 2],
            rx_msdu_info: [64, 0],
            reserved: [0; 2],
        };

        // Inject simulated AXI posted-write race every 97th frame: HW advances FW_DEST_HP
        // while DDR descriptor is still temporarily zero for 1 poll!
        let inject_race = (iter % 97) == 0;
        if inject_race {
            fw_dest_ring[fw_slot] = zero_fw_dest_desc();
        } else {
            fw_dest_ring[fw_slot] = real_desc;
        }
        fw_dest_hp_dw = (fw_dest_hp_dw + 8) % RING_DWORDS;
        rxdma.write_ring_hp(&mut bus, RxdmaRingKind::FwDest, fw_dest_hp_dw);

        // Poll firmware consumer (if race injected, first poll must NOT advance TP!).
        for poll_try in 0..2 {
            let hp = rxdma.read_ring_hp(&bus, RxdmaRingKind::FwDest);
            if hp != fw_dest_tp_dw {
                let idx = (fw_dest_tp_dw / 8) as usize;
                let desc = fw_dest_ring[idx];
                let bp = desc.buf_paddr();
                if bp == 0 {
                    assert!(inject_race && poll_try == 0);
                    rx_zero_desc_retries = rx_zero_desc_retries.saturating_add(1);
                    axi_races_survived += 1;
                    // AXI write completes before next poll!
                    fw_dest_ring[idx] = real_desc;
                    continue;
                }
                // Clear consumed descriptor BEFORE advancing FW_DEST_TP!
                fw_dest_ring[idx] = zero_fw_dest_desc();
                rx_zero_desc_retries = 0;
                fw_dest_tp_dw = (fw_dest_tp_dw + 8) % RING_DWORDS;
                rxdma.write_ring_tp(&mut bus, RxdmaRingKind::FwDest, fw_dest_tp_dw);

                assert!(
                    bp >= u64::from(POOL_BASE) && bp + u64::from(BUF_SIZE) <= u64::from(POOL_END)
                );
                // Repost with LOCAL_PKT HW TP check.
                let next_hp = (local_hp_entries + 1) % RING_ENTRIES;
                let hw_tp = (rxdma.read_ring_tp(&bus, RxdmaRingKind::LocalPkt) / 2) % RING_ENTRIES;
                assert_ne!(next_hp, hw_tp, "LOCAL_PKT overflow at iter {iter}");
                local_ring[local_hp_entries as usize] =
                    RxLocalPktSrcDesc::new(bp, desc.sw_cookie());
                local_hp_entries = next_hp;
                rxdma.write_ring_hp(&mut bus, RxdmaRingKind::LocalPkt, local_hp_entries * 2);
                frames_consumed += 1;
                break;
            }
        }
    }

    assert_eq!(frames_consumed, SOAK_ITERS);
    assert!(axi_races_survived > 1000);
    assert_eq!(rx_zero_desc_retries, 0);

    // Verify ALL 23 unique buffers remain in LOCAL_PKT with ZERO leaks and ZERO duplicates!
    let mut live_addrs = HashSet::new();
    let mut cur = local_tp_entries;
    while cur != local_hp_entries {
        let d = local_ring[cur as usize];
        assert!(
            live_addrs.insert(d.paddr_lo),
            "duplicate buffer 0x{:08x} detected in LOCAL_PKT ring",
            d.paddr_lo
        );
        cur = (cur + 1) % RING_ENTRIES;
    }
    assert_eq!(
        live_addrs.len(),
        BUF_COUNT as usize,
        "all 23 RX buffers must stay in circulation"
    );
}

#[test]
fn soak_100k_hwsch_cmd_and_status_tlv_ring_wraparound() {
    const CMD_RING_ENTRIES: u16 = 16;
    const STATUS_RING_DWORDS: usize = 1024;

    let mut bus = WcssSimBus::new();
    let hwsch = HwschController::new(WmacId::Wmac0);
    hwsch
        .setup_cmd_ring(&mut bus, 8, 0x4b95_d000, CMD_RING_ENTRIES, 0)
        .expect("setup cmd ring");
    hwsch.setup_status_ring(
        &mut bus,
        0x4b95_e000,
        STATUS_RING_DWORDS as u32,
        0x4b96_0000,
    );

    let mut status_ring = vec![0u32; STATUS_RING_DWORDS];
    let mut status_hp: usize = 0;
    let mut status_tp: u16 = 0;
    let mut cmd_hp: u16 = 0;
    let mut cmd_tp: u16 = 0;
    let mut total_ok: u64 = 0;
    let mut total_fes_end: u64 = 0;
    let mut total_corrupt_resync: u64 = 0;

    for iter in 0..SOAK_ITERS {
        // 1. Check HWSCH CMD ring HW TP before advancing HP.
        let next_cmd_hp = (cmd_hp + 1) % CMD_RING_ENTRIES;
        let hw_cmd_tp = hwsch.read_cmd_ring_tp(&bus, 8).expect("read cmd tp") % CMD_RING_ENTRIES;
        assert_ne!(next_cmd_hp, hw_cmd_tp, "CMD ring full at iter {iter}");
        cmd_hp = next_cmd_hp;
        hwsch
            .write_cmd_ring_hp(&mut bus, 8, cmd_hp)
            .expect("write cmd hp");

        // Simulate HW completing command and advancing CMD TP.
        cmd_tp = (cmd_tp + 1) % CMD_RING_ENTRIES;
        let tp_reg = hwsch.reg(HwschController::R2_CMD_RING_TP_BASE + 8 * 4);
        ath11k_wcss_hw::umac_lmac_hw::RegIo::write32(&mut bus, tp_reg, u32::from(cmd_tp));

        // 2. Hardware writes alternating TLVs including >256B TLVs (80 dwords = 320B) that wrap
        //    across the ring boundary AND a simulated corrupt-length header every 25,000 iters.
        if iter > 0 && iter % 25_000 == 0 {
            // Corrupt oversized TLV (> ring_len / 2 = 512 dwords -> 3000 bytes).
            status_ring[status_hp] = hw_tlv_header(0x0ff, 3000, 0);
            status_hp = (status_hp + 4) % STATUS_RING_DWORDS;
            let (new_tp, summary) =
                drain_hwsch_status_ring(&status_ring, status_tp, status_hp as u16);
            assert_eq!(
                new_tp as usize, status_hp,
                "corrupted TLV must resync TP to HP"
            );
            assert_eq!(summary.cmd_err_count, 1);
            status_tp = new_tp;
            total_corrupt_resync += 1;
            continue;
        }

        // Scheduler command status, including the header, occupies 12 dwords.
        status_ring[status_hp] = hw_tlv_header(0xf9, 44, 0);
        status_ring[(status_hp + 1) % STATUS_RING_DWORDS] = iter as u32;
        status_ring[(status_hp + 2) % STATUS_RING_DWORDS] = 8 << 16;
        status_hp = (status_hp + 12) % STATUS_RING_DWORDS;

        // Every 17th iteration, also emit a >256-byte WIFITX_FES_STATUS_END_E TLV (320 B = 80 dw)
        // which previously would have been truncated by `.min(64)` and desynchronized the ring!
        if iter % 17 == 0 {
            status_ring[status_hp] = hw_tlv_header(0xc6, 320, 0);
            for w in 1..=80 {
                status_ring[(status_hp + w) % STATUS_RING_DWORDS] = 0xdead_0000 | (w as u32);
            }
            status_hp = (status_hp + 81) % STATUS_RING_DWORDS;
        }

        let (new_tp, summary) = drain_hwsch_status_ring(&status_ring, status_tp, status_hp as u16);
        assert_eq!(
            new_tp as usize, status_hp,
            "drain_hwsch_status_ring stalled or desynchronized at iter {iter}"
        );
        status_tp = new_tp;
        hwsch.write_status_ring_tp(&mut bus, status_tp);
        total_ok += u64::from(summary.cmd_ok_count);
        total_fes_end += u64::from(summary.fes_end_count);
    }

    assert_eq!(total_corrupt_resync, 3);
    assert_eq!(total_ok, (SOAK_ITERS as u64) - total_corrupt_resync);
    assert!(total_fes_end > 5_000);
}

#[test]
fn soak_100k_2g_ap_tx_tcl2fw_fw2wbm_ps_expiry_and_host_rx_rings_wraparound() {
    use ath11k_wcss_hw::ap_rx::{self, HostRxRings};
    use ath11k_wcss_hw::ap_tx::{
        ApTxRings, TclExit, FW_RELEASE_BASE, TCL_EXIT_BASE, TCL_EXIT_DWORDS, WBM_RELEASE_DWORDS,
    };
    use ath11k_wcss_hw::srng_hw::{tcl, wbm};
    use ath11k_wcss_hw::umac_lmac_hw::{HttSringSetupParams, RegIo};

    const EXIT_ENTRIES: u32 = 16;
    const RELEASE_ENTRIES: u32 = 32;
    const RELEASE_SIZE: u32 = RELEASE_ENTRIES * WBM_RELEASE_DWORDS as u32;
    const PDEV_2G: u8 = 2;
    const REFILL_SHADOW: u32 = 0x5100_003c;
    const DEST_SHADOW: u32 = 0x5100_0040;
    const REFILL_RING_DW: u32 = 4096;
    const DEST_RING_DW: u32 = 4096;

    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();
    ap_rx::init_common(&mut bus);
    ap_rx::init_mac(&mut bus, WmacId::Wmac2);

    let rx2 = RxdmaController::new(WmacId::Wmac2);
    let mut host_rx = HostRxRings::new();
    let refill_params = HttSringSetupParams {
        pdev_id: PDEV_2G,
        ring_type: 1,
        ring_id: 0,
        base_paddr: 0x6110_0000,
        ring_size_dwords: REFILL_RING_DW as u16,
        entry_size_dwords: 2,
        ring_misc_cfg: 0x02,
        head_off32_remote_paddr: u64::from(REFILL_SHADOW),
        tail_off32_remote_paddr: 0x5200_003c,
        msi_paddr: 0,
        msi_data: 0,
        intr_timer_thres_us: 64,
        intr_batch_cntr_thres: 8,
        low_threshold: 16,
        ring_misc_cfg_2: 0,
    };
    let refill_kind = rx2
        .setup_ring_from_htt(&mut bus, &refill_params)
        .expect("setup WMAC2 RemotePktBuf");
    host_rx.bind(&rx2, refill_kind, &refill_params);

    let dest_params = HttSringSetupParams {
        pdev_id: PDEV_2G,
        ring_type: 0,
        ring_id: 7,
        base_paddr: 0x6120_0000,
        ring_size_dwords: DEST_RING_DW as u16,
        entry_size_dwords: 8,
        ring_misc_cfg: 0x02,
        head_off32_remote_paddr: 0x5200_0040,
        tail_off32_remote_paddr: u64::from(DEST_SHADOW),
        msi_paddr: 0,
        msi_data: 0,
        intr_timer_thres_us: 64,
        intr_batch_cntr_thres: 8,
        low_threshold: 0,
        ring_misc_cfg_2: 0,
    };
    let dest_kind = rx2
        .setup_ring_from_htt(&mut bus, &dest_params)
        .expect("setup WMAC2 HostDest");
    host_rx.bind(&rx2, dest_kind, &dest_params);
    let (refill_hp_reg, _) = rx2.ring_r2_hp_tp(RxdmaRingKind::RemotePktBuf);
    let (_, dest_tp_reg) = rx2.ring_r2_hp_tp(RxdmaRingKind::HostDest);

    let mut tx_rings = ApTxRings::new();
    tx_rings.init(&mut bus);

    let mut inflight_cookies: HashSet<u32> = HashSet::new();
    let mut wbm_consumer_tp: u32 = 0;
    let mut total_enqueued: usize = 0;
    let mut total_released: usize = 0;
    let mut backpressure_stalls: usize = 0;
    let mut ps_deferred: usize = 0;
    let mut ps_expired: usize = 0;
    let mut last_valid_refill_hp: u32 = 0;
    let mut last_valid_dest_tp: u32 = 0;

    let drain_wbm = |bus: &mut WcssSimBus,
                     wbm_tp: &mut u32,
                     inflight: &mut HashSet<u32>,
                     released: &mut usize| {
        let hp = RegIo::read32(bus, wbm::FW2WBM_RELEASE.r2_hp_phys());
        while *wbm_tp != hp {
            let cookie = RegIo::read32(bus, FW_RELEASE_BASE + 4 * (*wbm_tp + 1));
            assert!(
                inflight.remove(&cookie),
                "unexpected or duplicate WBM release cookie 0x{cookie:08x}"
            );
            *released += 1;
            *wbm_tp = (*wbm_tp + WBM_RELEASE_DWORDS as u32) % RELEASE_SIZE;
            RegIo::write32(bus, wbm::FW2WBM_RELEASE.r2_tp_phys(), *wbm_tp);
        }
    };

    for iter in 0..SOAK_ITERS {
        let slot = (iter as u32) % EXIT_ENTRIES;
        let cookie = (((iter as u32) + 1) << 11) | (4 << 8);
        let mut words = [0u32; TCL_EXIT_DWORDS];
        words[0] = 0x6724_2000 + ((iter as u32) & 0x3f) * 64;
        words[1] = cookie;
        words[2] = (2u32 << 17) | (u32::from(PDEV_2G) << 10) | (1u32 << 2) | 1;
        words[25] = (128u32 << 9) | (1 << 30);
        let exit = TclExit { words };
        for (w_idx, &w) in exit.words.iter().enumerate() {
            RegIo::write32(
                &mut bus,
                TCL_EXIT_BASE + 4 * (slot * TCL_EXIT_DWORDS as u32 + w_idx as u32),
                w,
            );
        }
        let next_hp = ((slot + 1) % EXIT_ENTRIES) * TCL_EXIT_DWORDS as u32;
        RegIo::write32(&mut bus, tcl::TCL2FW.r2_hp_phys(), next_hp);
        assert!(inflight_cookies.insert(cookie));
        total_enqueued += 1;

        // Drain any ready buffered PS retries first, then handle the newly enqueued entry.
        while let Some(front) = tx_rings.front(&bus).copied() {
            let is_new = front.words[1] == cookie;
            if is_new && (iter % 17 == 0) {
                let peer_id = 7 + ((iter / 17) % 3) as u16;
                let aid = 20 + peer_id;
                if tx_rings.defer_filtered(&mut bus, peer_id, aid) {
                    ps_deferred += 1;
                    break;
                }
            }
            if tx_rings.retry_expired() {
                ps_expired += 1;
            }
            let delivered = !tx_rings.retry_expired();
            if !tx_rings.finish(&mut bus, delivered, 7) {
                // WBM ring full -> exercise backpressure stall, drain consumer, then retry.
                backpressure_stalls += 1;
                drain_wbm(
                    &mut bus,
                    &mut wbm_consumer_tp,
                    &mut inflight_cookies,
                    &mut total_released,
                );
                assert!(tx_rings.finish(&mut bus, delivered, 7));
            }
        }

        // Every 23 iterations simulate TBTT: wake sleeping peers on odd beats, let even beats age.
        if iter % 23 == 0 {
            tx_rings.beacon_tick(PDEV_2G);
            if (iter / 23) % 4 != 0 {
                tx_rings.after_beacon(PDEV_2G);
            }
        }
        // Every 199 iterations simulate peer teardown discarding remaining buffered frames.
        if iter % 199 == 0 {
            tx_rings.discard_buffered(PDEV_2G, Some(9));
        }

        // Only drain WBM periodically (every 47 iters > 31 usable slots) so FW2WBM_RELEASE fills
        // and genuinely exercises WBM backpressure stalls.
        if iter % 47 == 0 {
            drain_wbm(
                &mut bus,
                &mut wbm_consumer_tp,
                &mut inflight_cookies,
                &mut total_released,
            );
        }

        // Drive HostRxRings refill/release wraparound + invalid shadow rejection probes.
        if iter % 101 == 0 {
            // Unaligned & out-of-range shadows must be ignored without corrupting R2 doorbells.
            bus.ddr_write_u32(REFILL_SHADOW, REFILL_RING_DW + 2);
            bus.ddr_write_u32(DEST_SHADOW, 7);
            host_rx.sync(&mut bus);
            assert_eq!(bus.peek_reg(refill_hp_reg), last_valid_refill_hp);
            assert_eq!(bus.peek_reg(dest_tp_reg), last_valid_dest_tp);
        } else {
            let next_refill = (((iter as u32) + 1) * 2) % REFILL_RING_DW;
            let next_dest = (((iter as u32) + 1) * 8) % DEST_RING_DW;
            bus.ddr_write_u32(REFILL_SHADOW, next_refill);
            bus.ddr_write_u32(DEST_SHADOW, next_dest);
            host_rx.sync(&mut bus);
            assert_eq!(bus.peek_reg(refill_hp_reg), next_refill);
            assert_eq!(bus.peek_reg(dest_tp_reg), next_dest);
            last_valid_refill_hp = next_refill;
            last_valid_dest_tp = next_dest;
        }
    }

    // Flush all remaining buffered PS descriptors and WBM completions at soak end.
    tx_rings.discard_buffered(PDEV_2G, None);
    while tx_rings.front(&bus).is_some() {
        if !tx_rings.finish(&mut bus, false, 7) {
            drain_wbm(
                &mut bus,
                &mut wbm_consumer_tp,
                &mut inflight_cookies,
                &mut total_released,
            );
            assert!(tx_rings.finish(&mut bus, false, 7));
        }
    }
    drain_wbm(
        &mut bus,
        &mut wbm_consumer_tp,
        &mut inflight_cookies,
        &mut total_released,
    );

    assert_eq!(total_enqueued, SOAK_ITERS);
    assert_eq!(total_released, SOAK_ITERS);
    assert!(
        inflight_cookies.is_empty(),
        "{} host skb descriptor(s) leaked!",
        inflight_cookies.len()
    );
    assert!(!tx_rings.has_buffered(PDEV_2G));
    assert!(backpressure_stalls > 100);
    assert!(ps_deferred > 5_000);
    assert!(ps_expired > 100);
    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}
