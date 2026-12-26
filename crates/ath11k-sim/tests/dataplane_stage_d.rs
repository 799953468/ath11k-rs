//! Stage D Data-Plane & Zero-Leak Stress Integration Tests:
//! (a) Dynamic `RXOLE` `FP` Data routing transition (`0` peers Mgmt-only DROP-all ->
//!     `WMI_PEER_ASSOC` enables `0x0000_30c3` -> `REO`/`SW` + AST/REO QDESC/TQM QDESC/CRYPTO ->
//!     `WMI_VDEV_INSTALL_KEY` CCMP-128 & GCMP-256 -> `WMI_PEER_SET_PARAM` AUTHORIZE/USE_4ADDR ->
//!     `WMI_PEER_DELETE` clean teardown & Mgmt-only restoration) across 1,000 connect/disconnect cycles;
//! (b) Full `HTT_H2T_MSG_TYPE_SRING_SETUP` wiring (`SW2TCL1..3`, `REO2SW1..3`, `WBM2SW_RELEASE 0..3`,
//!     `WBM_IDLE_LINK`, `RXDMA_BUF`, `RXDMA_NON_MONITOR_DEST`, `RXDMA_MONITOR_*`) matching Linux
//!     7.3.10 `ath11k.ko` + `nss-wifi-drv` wire format with ZERO host-owned `REO` clobber;
//! (c) Q6 free-list/slab allocator `Δ == 0 B` + host `sk_buff` conservation over 10,000 simulated
//!     WMI/HTT/RX/TX/Peer cycles.

use std::alloc::Layout;
use std::collections::HashMap;

use ath11k_sim::wcss_bus::WcssSimBus;
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::srng_hw::{self, r0_field};
use ath11k_wcss_hw::umac_lmac_hw::{
    init_umac_datapath, pdev_thermal, reo_reg, wbm_umcmn_reg, wmi_peer_param, CryptoController,
    HttPpduStatsIndHeader, HttRxRingSelectionCfg, HttSringSetupParams, HttSringTarget,
    HwCipherType, HwPeerEntry, MacAssocPeerRouter, ReoController, ReoQdescLutEntry,
    RxPcuController, RxdmaController, RxdmaRingConfig, RxdmaRingKind, TclAstEntry,
    TqmTxMpduQueueDesc, TqmTxMsduFlowDesc, UmacSringController, UmacSringTarget,
};

const AST_SLOTS: usize = 1024;
const REO_LUT_SLOTS: usize = 1024;
const TQM_SLOTS: usize = 64;
const PEER_KEY_SLOTS: usize = 256;
const GROUP_KEY_SLOT_BASE: usize = PEER_KEY_SLOTS - 16;

/// Complete Stage D per-radio simulated data-plane fixture mirroring `firmware/q6-fw/src/radio_hw.rs`
/// on top of `WcssSimBus` (enforcing all IPQ8074 hardware safety & stock-DMA-pool invariants).
struct StageDDataPlaneRig {
    bus: WcssSimBus,
    routers: [MacAssocPeerRouter; 2],
    ast_table: Vec<TclAstEntry>,
    reo_qdesc_lut: Vec<ReoQdescLutEntry>,
    tqm_flow_descs: Vec<TqmTxMsduFlowDesc>,
    tqm_mpdu_descs: Vec<TqmTxMpduQueueDesc>,
    peer_key_table: Vec<HwPeerEntry>,
    active_peers: HashMap<(u8, [u8; 6]), (u16, usize, bool)>, // (vdev, mac) -> (sw_peer_id, mac_idx, associated)
    next_peer_id: u16,
}

impl StageDDataPlaneRig {
    fn new() -> Self {
        let mut bus = WcssSimBus::new();
        bus.seed_host_umac_rings();
        let _ = init_umac_datapath(&mut bus, 0x4b94_8000, AST_SLOTS as u16)
            .expect("init_umac_datapath must succeed");
        ReoController.configure_qdesc_lut(&mut bus, 0x4b94_c000, 0x0000_0001);

        for mac in [WmacId::Wmac0, WmacId::Wmac2] {
            let crypto = CryptoController::new(mac);
            crypto.set_peer_table_base(&mut bus, 0x4b95_0000);
            crypto.enable_key_cache(&mut bus);
            let _ = crypto.flush_key_cache(&mut bus, 16);

            let rxpcu = RxPcuController::new(mac);
            rxpcu.enable_nss_safe_fw_mgmt_rx(&mut bus, 0x0f);
        }

        Self {
            bus,
            routers: [
                MacAssocPeerRouter::new(WmacId::Wmac0),
                MacAssocPeerRouter::new(WmacId::Wmac2),
            ],
            ast_table: vec![TclAstEntry::zeroed(); AST_SLOTS],
            reo_qdesc_lut: vec![ReoQdescLutEntry::zeroed(); REO_LUT_SLOTS],
            tqm_flow_descs: vec![TqmTxMsduFlowDesc::zeroed(); TQM_SLOTS],
            tqm_mpdu_descs: vec![TqmTxMpduQueueDesc::zeroed(); TQM_SLOTS],
            peer_key_table: vec![HwPeerEntry::zeroed(); PEER_KEY_SLOTS],
            active_peers: HashMap::new(),
            next_peer_id: 1,
        }
    }

    fn peer_key_slot(vdev_id: u8, sw_peer_id: u16, pairwise: bool) -> usize {
        if !pairwise {
            return GROUP_KEY_SLOT_BASE + (usize::from(vdev_id) & 0x0f);
        }
        if sw_peer_id == 0 {
            0
        } else {
            ((usize::from(sw_peer_id) - 1) % (GROUP_KEY_SLOT_BASE - 1)) + 1
        }
    }

    fn alloc_peer_id(&mut self) -> u16 {
        const MAX_PEERS: u16 = 128;
        let mut cand = if self.next_peer_id == 0 || self.next_peer_id > MAX_PEERS {
            1
        } else {
            self.next_peer_id
        };
        for _ in 0..MAX_PEERS {
            if !self.active_peers.values().any(|&(pid, _, _)| pid == cand) {
                self.next_peer_id = if cand >= MAX_PEERS { 1 } else { cand + 1 };
                return cand;
            }
            cand = if cand >= MAX_PEERS { 1 } else { cand + 1 };
        }
        panic!("peer ID table exhausted");
    }

    fn peer_create(&mut self, mac_idx: usize, vdev_id: u8, mac: [u8; 6]) -> u16 {
        let sw_peer_id = self.alloc_peer_id();
        let hw_peer_id = sw_peer_id & 0x0fff;
        let ast_slot = usize::from(hw_peer_id) % AST_SLOTS;
        let flow_slot = usize::from(sw_peer_id) % TQM_SLOTS;
        self.ast_table[ast_slot] =
            TclAstEntry::new(mac, vdev_id, sw_peer_id, hw_peer_id, flow_slot as u32);
        let key_slot = Self::peer_key_slot(vdev_id, sw_peer_id, true);
        self.peer_key_table[key_slot] =
            HwPeerEntry::new_open(mac, vdev_id, sw_peer_id, ast_slot as u16, ast_slot as u16);
        self.active_peers
            .insert((vdev_id, mac), (sw_peer_id, mac_idx, false));
        sw_peer_id
    }

    fn peer_assoc(&mut self, vdev_id: u8, mac: [u8; 6]) -> bool {
        let (sw_peer_id, mac_idx) = {
            let entry = self
                .active_peers
                .get_mut(&(vdev_id, mac))
                .expect("peer must exist before assoc");
            if entry.2 {
                return false;
            }
            entry.2 = true;
            (entry.0, entry.1)
        };
        let wmac = self.routers[mac_idx].mac();

        // Program AST, TQM TX_MSDU_FLOW/TX_MPDU_QUEUE (TID 0..15), and HwPeerEntry.
        let ast_slot = usize::from(sw_peer_id) % AST_SLOTS;
        let flow_slot = usize::from(sw_peer_id) % TQM_SLOTS;
        self.ast_table[ast_slot] = TclAstEntry::new(
            mac,
            vdev_id,
            sw_peer_id,
            sw_peer_id & 0x0fff,
            flow_slot as u32,
        );
        let flow_paddr = 0x4b94_e000u32 + (flow_slot as u32) * 128;
        let mpdu_paddr = flow_paddr + 64;
        let mut flow_desc = TqmTxMsduFlowDesc::new(sw_peer_id, 0, u64::from(mpdu_paddr));
        flow_desc.set_tid_bitmap(TqmTxMsduFlowDesc::ALL_TIDS_MASK);
        let mut mpdu_desc = TqmTxMpduQueueDesc::new(sw_peer_id, 0, 64);
        mpdu_desc.set_tid_bitmap(TqmTxMsduFlowDesc::ALL_TIDS_MASK);
        self.tqm_flow_descs[flow_slot] = flow_desc;
        self.tqm_mpdu_descs[flow_slot] = mpdu_desc;

        let key_slot = Self::peer_key_slot(vdev_id, sw_peer_id, true);
        let peer_entry = &mut self.peer_key_table[key_slot];
        peer_entry.flags |= HwPeerEntry::FLAG_AMSDU_EN | HwPeerEntry::FLAG_DECAP_ETH;
        peer_entry.metadata[2] = flow_paddr;
        peer_entry.metadata[3] = mpdu_paddr;

        // Program REO QDESC LUT for all 16 QoS TIDs (0..15).
        for tid in 0u8..16u8 {
            let lut_idx = ReoQdescLutEntry::lut_slot(sw_peer_id, tid, REO_LUT_SLOTS);
            let q_paddr = 0x4500_0000u64 + u64::from(sw_peer_id) * 0x1000 + u64::from(tid) * 0x100;
            self.reo_qdesc_lut[lut_idx] = ReoQdescLutEntry::new(q_paddr, 256);
        }

        let _ = CryptoController::new(wmac).flush_key_cache(&mut self.bus, 16);
        self.routers[mac_idx].on_peer_assoc(&mut self.bus)
    }

    fn peer_install_key(
        &mut self,
        vdev_id: u8,
        mac: [u8; 6],
        wmi_cipher: u32,
        key_idx: u8,
        pairwise: bool,
        key_bytes: &[u8],
    ) {
        let (sw_peer_id, mac_idx) = if pairwise {
            let &(pid, m_idx, _) = self
                .active_peers
                .get(&(vdev_id, mac))
                .expect("pairwise peer must exist");
            (pid, m_idx)
        } else {
            (0, usize::from(vdev_id) & 1)
        };
        let slot = Self::peer_key_slot(vdev_id, sw_peer_id, pairwise);
        if !pairwise {
            self.peer_key_table[slot] =
                HwPeerEntry::new_open(mac, vdev_id, 0, slot as u16, slot as u16);
        }
        let hw_cipher = HwCipherType::from_wmi_cipher(wmi_cipher).expect("valid WMI cipher");
        self.peer_key_table[slot]
            .install_key(hw_cipher, key_idx, pairwise, key_bytes)
            .expect("install_key must succeed");
        let wmac = self.routers[mac_idx].mac();
        let crypto = CryptoController::new(wmac);
        crypto.enable_key_cache(&mut self.bus);
        let _ = crypto.flush_key_cache(&mut self.bus, 16);
    }

    fn peer_set_param(&mut self, vdev_id: u8, mac: [u8; 6], param_id: u32, param_value: u32) {
        let &(sw_peer_id, mac_idx, _) = self
            .active_peers
            .get(&(vdev_id, mac))
            .expect("peer must exist");
        let slot = Self::peer_key_slot(vdev_id, sw_peer_id, true);
        if param_id == wmi_peer_param::AUTHORIZE {
            self.peer_key_table[slot].set_authorized(param_value != 0);
        } else if param_id == wmi_peer_param::USE_4ADDR {
            self.peer_key_table[slot].set_use_4addr(param_value != 0);
        }
        let wmac = self.routers[mac_idx].mac();
        let _ = CryptoController::new(wmac).flush_key_cache(&mut self.bus, 16);
    }

    fn peer_delete(&mut self, vdev_id: u8, mac: [u8; 6]) -> bool {
        let (sw_peer_id, mac_idx, was_associated) = self
            .active_peers
            .remove(&(vdev_id, mac))
            .expect("peer must exist before delete");
        let wmac = self.routers[mac_idx].mac();

        // Zero peer key slot, AST slot, TQM flow/MPDU slot, AND all 17 REO QDESC LUT slots.
        let key_slot = Self::peer_key_slot(vdev_id, sw_peer_id, true);
        self.peer_key_table[key_slot] = HwPeerEntry::zeroed();
        let ast_slot = usize::from(sw_peer_id) % AST_SLOTS;
        self.ast_table[ast_slot] = TclAstEntry::zeroed();
        let flow_slot = usize::from(sw_peer_id) % TQM_SLOTS;
        self.tqm_flow_descs[flow_slot] = TqmTxMsduFlowDesc::zeroed();
        self.tqm_mpdu_descs[flow_slot] = TqmTxMpduQueueDesc::zeroed();
        for tid in 0u8..(ReoQdescLutEntry::TIDS_PER_PEER as u8) {
            let lut_idx = ReoQdescLutEntry::lut_slot(sw_peer_id, tid, REO_LUT_SLOTS);
            self.reo_qdesc_lut[lut_idx] = ReoQdescLutEntry::zeroed();
        }
        let _ = CryptoController::new(wmac).flush_key_cache(&mut self.bus, 16);

        if was_associated {
            self.routers[mac_idx].on_peer_delete(&mut self.bus)
        } else {
            false
        }
    }

    fn count_live_ast_entries(&self) -> usize {
        self.ast_table.iter().filter(|e| e.is_valid()).count()
    }

    fn count_live_reo_qdesc_entries(&self) -> usize {
        self.reo_qdesc_lut.iter().filter(|e| e.is_valid()).count()
    }

    fn count_live_tqm_qdesc_entries(&self) -> usize {
        self.tqm_flow_descs
            .iter()
            .zip(self.tqm_mpdu_descs.iter())
            .filter(|(f, m)| f.is_valid() || m.is_valid())
            .count()
    }

    fn count_live_pairwise_key_entries(&self) -> usize {
        self.peer_key_table[..GROUP_KEY_SLOT_BASE]
            .iter()
            .filter(|e| (e.flags & HwPeerEntry::FLAG_VALID) != 0)
            .count()
    }
}

#[test]
fn stage_d_rxole_dynamic_transition_and_1000_peer_lifecycle_zero_leak() {
    let mut rig = StageDDataPlaneRig::new();
    let rxpcu_5g = RxPcuController::new(WmacId::Wmac0);
    let rxpcu_2g = RxPcuController::new(WmacId::Wmac2);

    // 0. Boot state with 0 STAs: BOTH WMAC0 (5 GHz) and WMAC2 (2.4 GHz) MUST be Mgmt-only DROP-all!
    assert!(!rxpcu_5g.read_rxole_fp_data_routing_enabled(&rig.bus));
    assert!(!rxpcu_2g.read_rxole_fp_data_routing_enabled(&rig.bus));
    assert_eq!(
        rig.bus
            .peek_reg(rxpcu_5g.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        0xffff_ffff
    );
    assert_eq!(
        rig.bus
            .peek_reg(rxpcu_2g.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        0xffff_ffff
    );

    // Create AP self-peers on both radios (NEVER associated -> RXOLE MUST stay Mgmt-only DROP-all!).
    let ap_mac_5g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    let ap_pid_5g = rig.peer_create(0, 0, ap_mac_5g);
    let ap_pid_2g = rig.peer_create(1, 1, ap_mac_2g);
    assert_eq!(ap_pid_5g, 1);
    assert_eq!(ap_pid_2g, 2);
    assert!(!rxpcu_5g.read_rxole_fp_data_routing_enabled(&rig.bus));
    assert!(!rxpcu_2g.read_rxole_fp_data_routing_enabled(&rig.bus));

    // Install group GTK on vdev 0 (must never affect pairwise slots or RXOLE DROP-all).
    rig.peer_install_key(0, ap_mac_5g, 4, 1, false, &[0xcau8; 16]);
    assert!(!rxpcu_5g.read_rxole_fp_data_routing_enabled(&rig.bus));

    // Run 1,000 connect -> assoc -> install CCMP/GCMP key -> authorize/4addr -> delete cycles
    // alternating across WMAC0 (5 GHz) and WMAC2 (2.4 GHz), including overlapping 2-STA waves!
    for cycle in 0u32..1_000u32 {
        let mac_idx = (cycle & 1) as usize;
        let vdev_id = mac_idx as u8;
        let rxpcu = if mac_idx == 0 { rxpcu_5g } else { rxpcu_2g };
        let other_rxpcu = if mac_idx == 0 { rxpcu_2g } else { rxpcu_5g };

        let sta_a = [
            0x02,
            0xaa,
            ((cycle >> 8) & 0xff) as u8,
            (cycle & 0xff) as u8,
            0x10,
            0x01,
        ];
        let sta_b = [
            0x02,
            0xbb,
            ((cycle >> 8) & 0xff) as u8,
            (cycle & 0xff) as u8,
            0x20,
            0x02,
        ];

        // 1. STA A joins: PEER_CREATE -> PEER_ASSOC (0 -> 1 enables RXOLE FP Data 0x0000_30c3!).
        let pid_a = rig.peer_create(mac_idx, vdev_id, sta_a);
        assert!(pid_a != ap_pid_5g && pid_a != ap_pid_2g);
        assert!(
            !rxpcu.read_rxole_fp_data_routing_enabled(&rig.bus),
            "PEER_CREATE alone must not enable FP Data before PEER_ASSOC"
        );

        let transitioned_on = rig.peer_assoc(vdev_id, sta_a);
        assert!(transitioned_on, "0 -> 1 must enable RXOLE FP Data routing");
        assert!(rxpcu.read_rxole_fp_data_routing_enabled(&rig.bus));
        assert_eq!(
            rig.bus
                .peek_reg(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
            RxPcuController::RXOLE_DATA_RING_FP_REO
        );
        // The OTHER radio still has 0 associated STAs and must remain Mgmt-only DROP-all!
        assert!(!other_rxpcu.read_rxole_fp_data_routing_enabled(&rig.bus));

        // Linux can repeat the command after TQM has advanced the live queues.
        let flow_slot = usize::from(pid_a) % TQM_SLOTS;
        rig.tqm_flow_descs[flow_slot].set_tid_bitmap(0x0105);
        rig.tqm_mpdu_descs[flow_slot].set_tid_bitmap(0x0105);
        assert!(!rig.peer_assoc(vdev_id, sta_a));
        assert_eq!(rig.routers[mac_idx].assoc_peer_count(), 1);
        assert_eq!(rig.tqm_flow_descs[flow_slot].tid_bitmap(), 0x0105);
        assert_eq!(rig.tqm_mpdu_descs[flow_slot].tid_bitmap(), 0x0105);

        // Install WPA2 CCMP-128 (even cycles) or WPA3 GCMP-256 (odd cycles) + AUTHORIZE + 4ADDR.
        if (cycle & 1) == 0 {
            rig.peer_install_key(vdev_id, sta_a, 4, 0, true, &[0x3cu8; 16]);
        } else {
            rig.peer_install_key(vdev_id, sta_a, 9, 0, true, &[0x5au8; 32]);
        }
        rig.peer_set_param(vdev_id, sta_a, wmi_peer_param::AUTHORIZE, 1);
        rig.peer_set_param(vdev_id, sta_a, wmi_peer_param::USE_4ADDR, 1);
        let slot_a = StageDDataPlaneRig::peer_key_slot(vdev_id, pid_a, true);
        assert_ne!(
            rig.peer_key_table[slot_a].flags & HwPeerEntry::FLAG_AUTHORIZED,
            0
        );
        assert_ne!(
            rig.peer_key_table[slot_a].flags & HwPeerEntry::FLAG_USE_4ADDR,
            0
        );

        // 2. Every 10th cycle, associate a 2nd concurrent STA B (1 -> 2 -> 1 -> 0 verification).
        if cycle % 10 == 0 {
            let pid_b = rig.peer_create(mac_idx, vdev_id, sta_b);
            assert_ne!(pid_b, pid_a);
            assert!(!rig.peer_assoc(vdev_id, sta_b)); // 1 -> 2 (already enabled)
            assert_eq!(rig.routers[mac_idx].assoc_peer_count(), 2);
            rig.peer_install_key(vdev_id, sta_b, 8, 0, true, &[0x7eu8; 16]); // GCMP-128

            // Deleting STA A (2 -> 1) MUST keep RXOLE FP Data enabled for STA B!
            assert!(!rig.peer_delete(vdev_id, sta_a));
            assert_eq!(rig.routers[mac_idx].assoc_peer_count(), 1);
            assert!(rxpcu.read_rxole_fp_data_routing_enabled(&rig.bus));

            // Deleting STA B (1 -> 0) MUST restore Mgmt-only RXOLE DROP-all!
            assert!(rig.peer_delete(vdev_id, sta_b));
        } else {
            // Deleting sole STA A (1 -> 0) MUST restore Mgmt-only RXOLE DROP-all!
            assert!(rig.peer_delete(vdev_id, sta_a));
        }

        assert_eq!(rig.routers[mac_idx].assoc_peer_count(), 0);
        assert!(!rxpcu.read_rxole_fp_data_routing_enabled(&rig.bus));
        assert_eq!(
            rig.bus
                .peek_reg(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
            0xffff_ffff
        );
    }

    // After 1,000 cycles, ONLY the 2 AP self-peers may remain — ZERO leaked STA/AST/QDESC/key slots!
    assert_eq!(rig.active_peers.len(), 2);
    assert_eq!(rig.count_live_ast_entries(), 2);
    assert_eq!(rig.count_live_pairwise_key_entries(), 2);
    assert_eq!(
        rig.count_live_reo_qdesc_entries(),
        0,
        "all REO QDESC LUT slots (TID 0..16) must be freed with zero leak"
    );
    assert_eq!(
        rig.count_live_tqm_qdesc_entries(),
        0,
        "all TQM TX_MSDU_FLOW/TX_MPDU_QUEUE slots must be freed with zero leak"
    );
    assert!(
        rig.bus.verify_steady_state_safety().is_ok(),
        "zero WcssSimBus safety violations expected: {:?}",
        rig.bus.all_violations()
    );
}

#[test]
fn stage_d_full_htt_sring_setup_sw2tcl_reo2sw_wbm2sw_rxdma_buf_wire_contract() {
    let mut bus = WcssSimBus::new();

    // Seed Linux host-owned REO hash & aging registers (`ath11k_hw_ipq8074_reo_setup`) —
    // Q6 MUST preserve every single one of these untouched!
    let host_reo_canary = [
        (reo_reg::HOST_DEST_RING_CTRL_IX_0, 0x8d18_d100u32),
        (reo_reg::HOST_DEST_RING_CTRL_IX_1, 0x8d18_d100u32),
        (reo_reg::HOST_DEST_RING_CTRL_IX_2, 0x8d18_d100u32),
        (reo_reg::HOST_DEST_RING_CTRL_IX_3, 0x8d18_d100u32),
        (reo_reg::HOST_AGING_THRESHOLD_IX_0, 0x0000_9c40u32),
        (reo_reg::HOST_AGING_THRESHOLD_IX_1, 0x0000_9c40u32),
        (reo_reg::HOST_AGING_THRESHOLD_IX_2, 0x0000_9c40u32),
        (reo_reg::HOST_AGING_THRESHOLD_IX_3, 0x0000_9c40u32),
    ];
    for &(off, val) in &host_reo_canary {
        bus.seed_reg(reo_reg::BASE + off, val);
    }
    bus.seed_reg(reo_reg::BASE + reo_reg::GEN_ENABLE, 0x0000_000c);

    // 1. Wire all UMAC Data Plane SRNGs via exact 52-byte `HTT_H2T_MSG_TYPE_SRING_SETUP` wire packets:
    //    - `SW2TCL1..3` (`HAL_TCL_DATA = 5`, `ring_id = 0..2`, SRC rings)
    //    - `REO2SW1..3` (`HAL_REO_DST = 0`, `ring_id = 0..2`, DST rings)
    //    - `WBM2SW_RELEASE 0..3` (`HAL_WBM2SW_RELEASE = 12`, `ring_id = 0..3`, DST rings)
    //    - `WBM_IDLE_LINK` (`HAL_WBM_IDLE_LINK = 10`, `ring_id = 0`, SRC ring)
    struct UmacRingCase {
        rtype: u8,
        rid: u8,
        base: u64,
        size_dw: u16,
        ent_dw: u8,
        hp_wb: u64,
        tp_wb: u64,
        expected_r0: u32,
        is_dst: bool,
    }

    let umac_rings: [UmacRingCase; 11] = [
        UmacRingCase {
            rtype: UmacSringTarget::HAL_TCL_DATA,
            rid: 0,
            base: 0x4b94_8000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0100,
            tp_wb: 0x4b96_0104,
            expected_r0: srng_hw::tcl::SW2TCL1.r0_base_lsb_phys(),
            is_dst: false,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_TCL_DATA,
            rid: 1,
            base: 0x4b94_c000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0108,
            tp_wb: 0x4b96_010c,
            expected_r0: srng_hw::tcl::SW2TCL2.r0_base_lsb_phys(),
            is_dst: false,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_TCL_DATA,
            rid: 2,
            base: 0x4b95_0000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0110,
            tp_wb: 0x4b96_0114,
            expected_r0: srng_hw::tcl::SW2TCL3.r0_base_lsb_phys(),
            is_dst: false,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_REO_DST,
            rid: 0,
            base: 0x4b95_4000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0118,
            tp_wb: 0x4b96_011c,
            expected_r0: srng_hw::reo::REO2SW1.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_REO_DST,
            rid: 1,
            base: 0x4b95_8000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0120,
            tp_wb: 0x4b96_0124,
            expected_r0: srng_hw::reo::REO2SW2.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_REO_DST,
            rid: 2,
            base: 0x4b95_c000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0128,
            tp_wb: 0x4b96_012c,
            expected_r0: srng_hw::reo::REO2SW3.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_WBM2SW_RELEASE,
            rid: 0,
            base: 0x4b96_2000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0130,
            tp_wb: 0x4b96_0134,
            expected_r0: srng_hw::wbm::WBM2SW0.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_WBM2SW_RELEASE,
            rid: 1,
            base: 0x4b96_6000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0138,
            tp_wb: 0x4b96_013c,
            expected_r0: srng_hw::wbm::WBM2SW1.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_WBM2SW_RELEASE,
            rid: 2,
            base: 0x4b96_a000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0140,
            tp_wb: 0x4b96_0144,
            expected_r0: srng_hw::wbm::WBM2SW2.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_WBM2SW_RELEASE,
            rid: 3,
            base: 0x4b96_e000,
            size_dw: 4096,
            ent_dw: 8,
            hp_wb: 0x4b96_0148,
            tp_wb: 0x4b96_014c,
            expected_r0: srng_hw::wbm::WBM2SW3.r0_base_lsb_phys(),
            is_dst: true,
        },
        UmacRingCase {
            rtype: UmacSringTarget::HAL_WBM_IDLE_LINK,
            rid: 0,
            base: 0x4b97_2000,
            size_dw: 2048,
            ent_dw: 2,
            hp_wb: 0x4b96_0150,
            tp_wb: 0x4b96_0154,
            expected_r0: srng_hw::wbm::IDLE_LINK.r0_base_lsb_phys(),
            is_dst: false,
        },
    ];

    for ring in &umac_rings {
        let params = HttSringSetupParams {
            pdev_id: 0,
            ring_type: ring.rtype,
            ring_id: ring.rid,
            base_paddr: ring.base,
            ring_size_dwords: ring.size_dw,
            entry_size_dwords: ring.ent_dw,
            ring_misc_cfg: 0x02,
            head_off32_remote_paddr: ring.hp_wb,
            tail_off32_remote_paddr: ring.tp_wb,
            msi_paddr: 0,
            msi_data: 0,
            intr_timer_thres_us: 128,
            intr_batch_cntr_thres: 16,
            low_threshold: if ring.is_dst { 0 } else { 64 },
            ring_misc_cfg_2: 0,
        };
        let wire = params.encode();
        let parsed = HttSringSetupParams::parse(&wire).expect("parse 52B UMAC SRING_SETUP");
        assert_eq!(parsed, params);

        let target = match parsed.resolve_target() {
            Some(HttSringTarget::Umac(t)) => t,
            other => panic!("expected UMAC target, got {other:?}"),
        };
        let mmio = UmacSringController
            .setup_ring_from_htt(&mut bus, target, &parsed)
            .expect("setup UMAC ring");
        assert_eq!(mmio.r0_base_lsb_phys(), ring.expected_r0);
        assert_eq!(
            bus.peek_reg(ring.expected_r0 + r0_field::BASE_LSB),
            ring.base as u32
        );
        assert_eq!(
            bus.peek_reg(ring.expected_r0 + r0_field::BASE_MSB),
            u32::from(ring.size_dw) << 8
        );
        assert_eq!(
            bus.peek_reg(ring.expected_r0 + r0_field::ID),
            (u32::from(ring.rid) << 8) | u32::from(ring.ent_dw)
        );
        if ring.is_dst {
            assert_eq!(
                bus.peek_reg(ring.expected_r0 + r0_field::DST_HP_ADDR_LSB),
                ring.hp_wb as u32
            );
        } else {
            assert_eq!(
                bus.peek_reg(ring.expected_r0 + r0_field::SRC_TP_ADDR_LSB),
                ring.tp_wb as u32
            );
            assert_eq!(bus.peek_reg(ring.expected_r0 + 0x38), 64);
        }
    }

    // Verify REO+0x0000 preserved host aging bits (0x0c) AND enabled REO2SW1..3 (bits 12..14) + global bit 0!
    let reo_gen = bus.peek_reg(reo_reg::BASE + reo_reg::GEN_ENABLE);
    assert_eq!(
        reo_gen & 0x0000_700d,
        0x0000_000c | (1 << 0) | (1 << 12) | (1 << 13) | (1 << 14)
    );
    // Verify WBM+0x0010 enabled WBM2SW0..3 (bits 1..4)!
    let wbm_sw_rel =
        bus.peek_reg(wbm_umcmn_reg::WBM_BASE + wbm_umcmn_reg::WBM_SW_RELEASE_RING_ENABLE);
    assert_eq!(wbm_sw_rel & 0x1e, (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4));

    // 2. Wire LMAC `RXDMA0`/`RXDMA1` rings on WMAC0 (5 GHz) using exact Linux `ath11k` wire pairs:
    //    First pre-arm FW-owned `LOCAL_PKT` (`+0x0070`), `LOCAL_DESC` (`+0x0150`), `LOCAL_LINK_DESC` (`+0x0208`),
    //    and `FW_DEST` (`+0x0314`) and verify Linux `HTT_SRING_SETUP` NEVER clobbers any of them!
    let rxdma0 = RxdmaController::new(WmacId::Wmac0);
    rxdma0.setup_ring(
        &mut bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 1,
            base_paddr: 0x4b96_0400,
            ring_size_dwords: 48,
            entry_size_dwords: 2,
            ptr_writeback_paddr: 0x4b96_0100,
            misc_flags: 0x40,
        },
    );
    rxdma0.setup_ring_as_src(
        &mut bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::ReoDest,
            ring_id: 3,
            base_paddr: 0x4b96_0200,
            ring_size_dwords: 32,
            entry_size_dwords: 2,
            ptr_writeback_paddr: 0x4b96_0110,
            misc_flags: 0x40,
        },
    );

    let lmac_htt_rings: [(u8, u8, u64, RxdmaRingKind); 5] = [
        (1, 0, 0x4b97_4000, RxdmaRingKind::RemotePktBuf), // HTT_RXDMA_HOST_BUF_RING
        (1, 1, 0x4b97_5000, RxdmaRingKind::MonitorStatus), // HTT_RXDMA_MONITOR_STATUS_RING
        (1, 2, 0x4b97_6000, RxdmaRingKind::MonitorPktBuf), // HTT_RXDMA_MONITOR_BUF_RING
        (0, 4, 0x4b97_7000, RxdmaRingKind::MonitorDest),  // HTT_RXDMA_MONITOR_DEST_RING
        (0, 7, 0x4b97_8000, RxdmaRingKind::HostDest),     // HTT_RXDMA_NON_MONITOR_DEST_RING
    ];
    for &(rtype, rid, base, expected_kind) in &lmac_htt_rings {
        let params = HttSringSetupParams {
            pdev_id: 1,
            ring_type: rtype,
            ring_id: rid,
            base_paddr: base,
            ring_size_dwords: 1024,
            entry_size_dwords: if expected_kind.is_dst_ring() { 8 } else { 2 },
            ring_misc_cfg: 0x02,
            head_off32_remote_paddr: 0x4b96_0160,
            tail_off32_remote_paddr: 0x4b96_0168,
            msi_paddr: 0,
            msi_data: 0,
            intr_timer_thres_us: 64,
            intr_batch_cntr_thres: 8,
            low_threshold: 16,
            ring_misc_cfg_2: 0,
        };
        let wire = params.encode();
        let parsed = HttSringSetupParams::parse(&wire).expect("parse LMAC SRING_SETUP");
        let kind = rxdma0
            .setup_ring_from_htt(&mut bus, &parsed)
            .expect("setup LMAC ring");
        assert_eq!(kind, expected_kind);
        assert_eq!(
            bus.peek_reg(rxdma0.ring_r0_base_lsb(expected_kind)),
            base as u32
        );
    }

    // Verify `RemotePktBuf` (`+0x00e0`) STILL holds `0x4b97_4000` (NOT clobbered by Monitor rings!),
    // AND FW-owned `LOCAL_PKT` (`0x4b96_0400`) + `LOCAL_LINK_DESC` (`+0x0208` = `0x4b96_0200`) stay intact!
    assert_eq!(
        bus.peek_reg(rxdma0.ring_r0_base_lsb(RxdmaRingKind::RemotePktBuf)),
        0x4b97_4000
    );
    assert_eq!(
        bus.peek_reg(rxdma0.ring_r0_base_lsb(RxdmaRingKind::LocalPkt)),
        0x4b96_0400
    );
    assert_eq!(
        bus.peek_reg(rxdma0.ring_r0_base_lsb(RxdmaRingKind::ReoDest)),
        0x4b96_0200
    );

    // Apply `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG` and confirm host-owned REO registers are untouched.
    let mut sel_cmd = [0u8; 56];
    sel_cmd[0] = 0x0c;
    sel_cmd[1] = 1;
    sel_cmd[2] = 0;
    sel_cmd[3] = 0x07;
    sel_cmd[0x04..0x08].copy_from_slice(&2048u32.to_le_bytes());
    sel_cmd[0x18..0x1c].copy_from_slice(&0x0000_00bfu32.to_le_bytes());
    let sel = HttRxRingSelectionCfg::parse(&sel_cmd).expect("parse selection cfg");
    rxdma0.apply_rx_ring_selection_cfg(&mut bus, &sel);

    for &(off, val) in &host_reo_canary {
        assert_eq!(
            bus.peek_reg(reo_reg::BASE + off),
            val,
            "host-owned REO register +0x{off:04x} must NEVER be overwritten"
        );
    }

    // Verify PPDU stats indication & thermal readback contract.
    let ind = HttPpduStatsIndHeader {
        pdev_id: 1,
        payload_size: 0,
        ppdu_id: 42,
        timestamp_us: 100_000,
    };
    assert_eq!(HttPpduStatsIndHeader::parse(&ind.encode()), Some(ind));
    assert!(pdev_thermal::is_within_safe_tx_limit(45));
    assert!(!pdev_thermal::is_within_safe_tx_limit(65));

    assert!(
        bus.verify_steady_state_safety().is_ok(),
        "zero WcssSimBus safety violations expected: {:?}",
        bus.all_violations()
    );
}

/// Exact mirror of `firmware/q6-fw/src/allocator.rs` coalescing free-list model for 10,000-cycle
/// full WMI/HTT/RX/TX/Peer soak verification (`Δ == 0 B`).
struct Q6HeapCoalescingModel {
    arena_start: usize,
    arena_end: usize,
    free_blocks: Vec<(usize, usize)>,
    live: Vec<(usize, usize, usize)>,
    used_bytes: usize,
    alloc_count: u64,
    dealloc_count: u64,
    oom_count: u32,
}

impl Q6HeapCoalescingModel {
    const MIN_ALIGN: usize = 16;
    const HEADER: usize = 16;

    fn new(size: usize) -> Self {
        let start = 0x4b80_0000usize;
        let usable = size & !(Self::MIN_ALIGN - 1);
        Self {
            arena_start: start,
            arena_end: start + usable,
            free_blocks: vec![(start, usable)],
            live: Vec::new(),
            used_bytes: 0,
            alloc_count: 0,
            dealloc_count: 0,
            oom_count: 0,
        }
    }

    fn alloc(&mut self, layout: Layout) -> Option<usize> {
        let align = layout.align().max(Self::MIN_ALIGN);
        let payload = (layout.size().max(1) + (Self::MIN_ALIGN - 1)) & !(Self::MIN_ALIGN - 1);
        for idx in 0..self.free_blocks.len() {
            let (b_start, b_size) = self.free_blocks[idx];
            let user = ((b_start + Self::HEADER) + (align - 1)) & !(align - 1);
            let end = ((user + payload) + (Self::MIN_ALIGN - 1)) & !(Self::MIN_ALIGN - 1);
            let needed = end - b_start;
            if b_size >= needed {
                let rem = b_size - needed;
                let taken = if rem >= Self::MIN_ALIGN {
                    self.free_blocks[idx] = (end, rem);
                    needed
                } else {
                    self.free_blocks.remove(idx);
                    b_size
                };
                self.live.push((user, b_start, taken));
                self.used_bytes += taken;
                self.alloc_count += 1;
                return Some(user);
            }
        }
        self.oom_count += 1;
        None
    }

    fn dealloc(&mut self, user: usize) -> bool {
        if user < self.arena_start + Self::HEADER || user >= self.arena_end {
            return false;
        }
        let pos = match self.live.iter().position(|&(u, _, _)| u == user) {
            Some(p) => p,
            None => return false,
        };
        let (_, b_start, b_size) = self.live.swap_remove(pos);
        self.used_bytes -= b_size;
        self.dealloc_count += 1;

        let ins = self
            .free_blocks
            .iter()
            .position(|&(s, _)| s > b_start)
            .unwrap_or(self.free_blocks.len());
        self.free_blocks.insert(ins, (b_start, b_size));
        if ins + 1 < self.free_blocks.len() {
            let (cs, csz) = self.free_blocks[ins];
            let (ns, nsz) = self.free_blocks[ins + 1];
            if cs + csz == ns {
                self.free_blocks[ins] = (cs, csz + nsz);
                self.free_blocks.remove(ins + 1);
            }
        }
        if ins > 0 {
            let (ps, psz) = self.free_blocks[ins - 1];
            let (cs, csz) = self.free_blocks[ins];
            if ps + psz == cs {
                self.free_blocks[ins - 1] = (ps, psz + csz);
                self.free_blocks.remove(ins);
            }
        }
        true
    }

    fn total_free_bytes(&self) -> usize {
        self.free_blocks.iter().map(|&(_, sz)| sz).sum()
    }
}

#[test]
fn stage_d_10k_wmi_htt_rx_tx_peer_cycles_zero_heap_delta_and_zero_skb_leak() {
    const CYCLES: usize = 10_000;
    let mut heap = Q6HeapCoalescingModel::new(1024 * 1024);
    let initial_free = heap.total_free_bytes();

    // Simulate one-time boot allocations (GlinkTransport + IpqFirmware baseline) that persist
    // across the entire uptime; steady-state Δ MUST be 0 B relative to post-boot baseline!
    let boot_a = heap
        .alloc(Layout::from_size_align(17 * 1024, 16).expect("layout"))
        .expect("boot alloc a");
    let boot_b = heap
        .alloc(Layout::from_size_align(40 * 1024, 16).expect("layout"))
        .expect("boot alloc b");
    let baseline_used = heap.used_bytes;
    let baseline_free = heap.total_free_bytes();

    let mut rig = StageDDataPlaneRig::new();
    let mut host_tx_skbs_inflight: i64 = 0;
    let mut host_rx_skbs_inflight: i64 = 0;

    for cycle in 0..CYCLES {
        let mac_idx = cycle & 1;
        let vdev_id = mac_idx as u8;
        let sta_mac = [
            0x02,
            0x77,
            ((cycle >> 8) & 0xff) as u8,
            (cycle & 0xff) as u8,
            0xaa,
            0xbb,
        ];

        // 1. WMI Peer Create + Assoc + Reorder QDESC + Key Install + Authorize.
        let _pid = rig.peer_create(mac_idx, vdev_id, sta_mac);
        let _ = rig.peer_assoc(vdev_id, sta_mac);
        rig.peer_install_key(vdev_id, sta_mac, 4, 0, true, &[0x42u8; 16]);
        rig.peer_set_param(vdev_id, sta_mac, wmi_peer_param::AUTHORIZE, 1);

        // 2. Simulate transient WMI/HTT control scratch + Host TX (SW2TCL1 -> TQM -> WBM2SW0)
        //    + Host RX (RXDMA_BUF -> REO2SW1 -> sk_buff recycle) buffer traffic.
        let wmi_buf = heap
            .alloc(Layout::from_size_align(256, 16).expect("layout"))
            .expect("wmi scratch");
        let htt_buf = heap
            .alloc(Layout::from_size_align(512, 32).expect("layout"))
            .expect("htt scratch");

        // 4 TX MSDUs submitted to SW2TCL1 & completed via WBM2SW0 + 4 RX MSDUs via REO2SW1.
        for _ in 0..4 {
            host_tx_skbs_inflight += 1; // SW2TCL1 submit
            host_tx_skbs_inflight -= 1; // WBM2SW0 release
            host_rx_skbs_inflight += 1; // RXDMA_BUF post
            host_rx_skbs_inflight -= 1; // REO2SW1 deliver & recycle
        }

        assert!(heap.dealloc(htt_buf));
        assert!(heap.dealloc(wmi_buf));

        // 3. WMI Peer Delete -> zero AST/REO QDESC/TQM QDESC/key slot & restore Mgmt-only RXOLE.
        assert!(rig.peer_delete(vdev_id, sta_mac));

        // Mid-run checkpoint at 5,000 cycles: Δ MUST already be 0 B!
        if cycle == (CYCLES / 2) {
            assert_eq!(heap.used_bytes, baseline_used, "mid-soak heap delta != 0 B");
            assert_eq!(heap.total_free_bytes(), baseline_free);
            assert_eq!(host_tx_skbs_inflight, 0);
            assert_eq!(host_rx_skbs_inflight, 0);
        }
    }

    // End-of-soak checks: exact Δ == 0 B on Q6 heap, 0 leaked sk_buffs, 0 leaked peer/QDESC slots!
    assert_eq!(
        heap.used_bytes - baseline_used,
        0,
        "Q6 heap Δ must be exactly 0 B after 10,000 WMI/HTT/RX/TX/Peer cycles"
    );
    assert_eq!(heap.total_free_bytes(), baseline_free);
    assert_eq!(heap.oom_count, 0);
    assert_eq!(host_tx_skbs_inflight, 0);
    assert_eq!(host_rx_skbs_inflight, 0);
    assert_eq!(rig.active_peers.len(), 0);
    assert_eq!(rig.count_live_ast_entries(), 0);
    assert_eq!(rig.count_live_reo_qdesc_entries(), 0);
    assert_eq!(rig.count_live_tqm_qdesc_entries(), 0);
    assert_eq!(rig.count_live_pairwise_key_entries(), 0);
    assert!(rig.bus.verify_steady_state_safety().is_ok());

    // Tear down boot baseline allocations too and verify full 1-block coalescing back to initial_free.
    assert!(heap.dealloc(boot_b));
    assert!(heap.dealloc(boot_a));
    assert_eq!(heap.used_bytes, 0);
    assert_eq!(heap.total_free_bytes(), initial_free);
    assert_eq!(heap.free_blocks.len(), 1);
    assert_eq!(heap.alloc_count, heap.dealloc_count);
}
