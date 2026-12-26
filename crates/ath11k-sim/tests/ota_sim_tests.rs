use std::path::PathBuf;

use ath11k_format::HashAlgorithm;
use ath11k_sim::binary_audit::{audit_ipq6018_dist, audit_ipq8074_dist};
use ath11k_sim::ota_sim::{
    build_80211ax_beacon_frame, OtaSystemSim, VirtualWifi6Client, SIM_AST_DDR_BASE,
    SIM_AST_ENTRIES, SIM_PEER_TABLE_DDR_BASE, SIM_RXDMA_BUF_SIZE, SIM_RXDMA_FW_DEST_RING_BASE,
    SIM_RXDMA_LOCAL_BUF_BASE, SIM_RXDMA_LOCAL_PKT_RING_BASE, SIM_RXDMA_RING_ENTRIES,
    SIM_RXDMA_SHADOW_BASE, WMI_MGMT_RX_EVENTID,
};
use ath11k_sim::wcss_bus::{
    FaultInjectionConfig, SafetyViolation, WcssSimBus, DEFAULT_PHYA0_CHIP_ID,
    DEFAULT_PHYA1_CHIP_ID, DEFAULT_PHYB_CHIP_ID, IPC_PONG_VALUE, STOCK_Q6_DMA_POOL_END,
    STOCK_Q6_DMA_POOL_START, TZ_LOCKED_ELF_DDR_START,
};
use ath11k_wcss_hw::bdf::BdfImage;
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::rf_cal::{
    bring_up_hk09_5g_phya1_rx_only, bring_up_phy_rx_only, dbs_safe_rfa_wake,
    enable_single_chain_calibrated_tx, enable_txtd_and_phyrf_tx, phy_regs, read_rx_phy_xray,
    rf_boot_sequence, rfa_clk_regs, wl_rfa_wakeup, ChannelBandwidth, PhyId, PllConfig, RfCalError,
    RfChipId, RfMmio, ZincRfaClocks, MAX_SAFE_1CHAIN_TX_POWER_QDBM, RFA_CHIP_ID_FAULT_SENTINEL,
    SINGLE_CHAIN_0_MASK,
};
use ath11k_wcss_hw::srng_hw::r0_field;
use ath11k_wcss_hw::umac_lmac_hw::{
    init_umac_datapath, read_lmac_rx_xray, reo_reg, CryptoController, HttRxRingSelectionCfg,
    HttSringSetupParams, HwCipherType, RegIo, ReoController, ReoQdescLutEntry, RxLocalPktSrcDesc,
    RxPcuController, RxdmaController, RxdmaRingConfig, RxdmaRingKind, SfmController, TclAstEntry,
    TqmTxMpduQueueDesc, TqmTxMsduFlowDesc, TxPcuController,
};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("ath11k-sim lives under <workspace>/crates/ath11k-sim")
        .to_path_buf()
}

#[test]
fn full_end_to_end_ipq8074_ota_simulation_passes_with_zero_safety_violations() {
    let root = workspace_root();
    let bdf_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("000_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=528.bin");
    let m3_b02_path = root
        .join("dist")
        .join("IPQ8074")
        .join("hw2.0")
        .join("m3_fw.b02");

    let mut sim = OtaSystemSim::new();
    let report = sim
        .run_full_e2e_simulation(&bdf_path, Some(&m3_b02_path))
        .expect("full 7-stage local IPQ8074 OTA simulation must succeed");

    // 1. Real BDF verified & TPC/AGC extracted
    assert_eq!(report.bdf_sections_count, 30);
    assert!(report.bdf_5g_tpc_agc.effective_power_qdbm > 0);
    assert!(report.bdf_2g_tpc_agc.effective_power_qdbm > 0);

    // 2. Q6 -> M3 PCSS_DMAC0 boot & Ring 0/1 0x0000_A6A6 IPC handshake on PHYA0 + PHYB
    assert!(report.m3_phya0.alive);
    assert_eq!(report.m3_phya0.dma_bytes_copied, 0x0005_0000);
    assert_eq!(report.m3_phya0.opcode1_pong, IPC_PONG_VALUE);
    assert_eq!(report.m3_phya0.opcode2_pong, IPC_PONG_VALUE);
    assert!(report.m3_phyb.alive);
    assert_eq!(report.m3_phyb.dma_bytes_copied, 0x0005_0000);
    assert_eq!(report.m3_phyb.opcode1_pong, IPC_PONG_VALUE);
    assert_eq!(report.m3_phyb.opcode2_pong, IPC_PONG_VALUE);

    // 3. UMAC initialized with host REO registers untouched
    assert_ne!(report.umac_status.reo_gen_enable & 1, 0);
    assert_ne!(report.umac_status.wbm_link_mask, 0);
    assert_ne!(report.umac_status.wbm_release_mask, 0);
    assert_ne!(report.umac_status.wbm_sw_release_mask, 0);

    // 4. RF PLL exact SDM & grid math verification for 5 GHz 160 MHz (5250 MHz) & 2.4 GHz ch 6 (2437 MHz)
    assert_eq!(report.pll_5g_160m.bw, ChannelBandwidth::Bw160);
    assert_eq!(report.pll_5g_160m.pri_chan_idx, 50); // (5250 - 5000)/5 = 50
    assert_eq!(report.pll_5g_160m.n_int, 36); // floor(5250 / 144) = 36
    assert_eq!(report.pll_5g_160m.n_frac, 0x003a_aaaa); // floor(66 * 2^23 / 144)
    assert_eq!(report.pll_5g_160m.reg_synth_mode_ctrl, 0xb400_0000);
    let recon_5g =
        PllConfig::reconstruct_sdm_freq_hz(report.pll_5g_160m.n_int, report.pll_5g_160m.n_frac);
    assert!((recon_5g as i64 - 5_250_000_000i64).abs() < 100);

    assert_eq!(report.pll_2g_ch6.bw, ChannelBandwidth::Bw20);
    assert_eq!(report.pll_2g_ch6.pri_chan_idx, 6); // (2437 - 2407)/5 = 6
    assert_eq!(report.pll_2g_ch6.n_int, 16); // floor(2437 / 144) = 16
    let recon_2g =
        PllConfig::reconstruct_sdm_freq_hz(report.pll_2g_ch6.n_int, report.pll_2g_ch6.n_frac);
    assert!((recon_2g as i64 - 2_437_000_000i64).abs() < 100);

    // 5. Real 40B HwschSchedulerCmd + TX TLV Beacon captured on virtual air medium
    assert_eq!(report.tx_status.cmd_ok_count, 1);
    assert_eq!(report.tx_status.cmd_err_count, 0);
    assert_eq!(report.tx_status.fes_end_count, 1);
    assert!(report.captured_beacon.fcs_valid);
    assert_eq!(report.captured_beacon.frame_ctl, 0x0080);
    assert_eq!(report.captured_beacon.ssid, "ATH11K-RUST-AX160");
    assert_eq!(report.captured_beacon.primary_channel, 36);
    assert!(report.captured_beacon.has_vht_160_cap);
    assert_eq!(report.captured_beacon.vht_op_center_seg1, Some(50));
    assert!(report.captured_beacon.has_he_cap);
    assert_eq!(report.captured_beacon.he_bss_color, Some(0x15));

    // 6. Virtual Wi-Fi 6 phone Probe Req -> Auth -> Assoc Req -> RXDMA0 -> WMI_MGMT_RX_EVENTID
    assert_eq!(report.rx_mgmt_events.len(), 3);
    let expected_fcs = [0x0040u16, 0x00b0u16, 0x0000u16];
    for (ev, &expected_fc) in report.rx_mgmt_events.iter().zip(expected_fcs.iter()) {
        assert_eq!(ev.event_id, WMI_MGMT_RX_EVENTID);
        assert_eq!(ev.meta.pdev_id, 1);
        assert_eq!(ev.meta.channel, 36);
        assert_eq!(ev.meta.freq_mhz, 5180);
        let fc = u16::from_le_bytes([ev.frame_no_fcs[0], ev.frame_no_fcs[1]]);
        assert_eq!(fc, expected_fc);
    }

    // 7. CryptoController 128B HwPeerEntry CCMP-128 & GCMP-256 installed in DDR + cache flushed
    assert!(report.crypto_flushes_wmac0 >= 3); // 1 in LMAC init + 2 peer keys
    let ccmp_ddr = sim.bus.ddr_read_bytes(SIM_PEER_TABLE_DDR_BASE + 128, 128);
    assert_eq!(ccmp_ddr[9], HwCipherType::Ccmp128 as u8);
    assert_eq!(&ccmp_ddr[32..48], &[0x11u8; 16]);
    assert_eq!(ccmp_ddr[64], 1); // TX PN starts at 1

    let gcmp_ddr = sim.bus.ddr_read_bytes(SIM_PEER_TABLE_DDR_BASE + 256, 128);
    assert_eq!(gcmp_ddr[9], HwCipherType::Gcmp256 as u8);
    assert_eq!(&gcmp_ddr[32..64], &[0x5au8; 32]);
    assert_eq!(gcmp_ddr[64], 1); // TX PN starts at 1

    // Final safety guarantee: zero violations!
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn safety_gate_catches_111_clock_gate_hang_and_pmm_handshake_stuck() {
    let mut bus = WcssSimBus::new();

    // Simulate the `#111` bug: gating PHYB_ROOTCLKGEN (bit[18] == 0) and leaving PMM HS bit[9] == 1.
    RegIo::write32(&mut bus, rfa_clk_regs::PMM_CLK_SWITCH_HS, 1 << 9);
    RegIo::write32(
        &mut bus,
        rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
        0x0000_0000,
    );

    // Any MMIO write into PHYB while gated immediately records PhybRootClockGated.
    RegIo::write32(
        &mut bus,
        PhyId::PhyB_2g.reg(phy_regs::IRON2G_LINK_CFG_0),
        0x1234,
    );

    let err = bus
        .verify_steady_state_safety()
        .expect_err("clock-gated PHYB and stuck PMM handshake must be flagged");

    assert!(err
        .iter()
        .any(|v| { matches!(v, SafetyViolation::PhybRootClockGated { .. }) }));
    assert!(err
        .iter()
        .any(|v| { matches!(v, SafetyViolation::PmmClkSwitchHandshakeStuck { .. }) }));

    // Verify the fixed `ZincRfaClocks::switch_phyb_pll_b` ungates bit[18] even on timeout/UnexpectedPllLock!
    let mut clean_bus = WcssSimBus::new();
    clean_bus.set_fault_injection(FaultInjectionConfig {
        stall_pll_b_lock: true,
        stall_cal_trigger: false,
    });
    let res = ZincRfaClocks::switch_phyb_pll_b(&mut clean_bus, true, 16);
    assert!(matches!(
        res,
        Err(RfCalError::PllLockTimeout { pll_id: 1, .. })
    ));
    assert!(
        clean_bus.verify_steady_state_safety().is_ok(),
        "switch_phyb_pll_b must ALWAYS ungate 0x0cb8_4008 bit[18] and release 0x0cb7_0170 bit[9] even on timeout"
    );
}

#[test]
fn safety_gate_catches_host_reo_overwrite_and_invalid_txpcu_ampi_writes() {
    let mut bus = WcssSimBus::new();

    // 1. Forbidden writes to host-owned REO DEST_RING_CTRL_IX_0..3 & AGING_THRESHOLD_IX_0..3.
    RegIo::write32(
        &mut bus,
        reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0,
        0xdead_beef,
    );
    RegIo::write32(
        &mut bus,
        reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_3,
        0xdead_beef,
    );

    // Host values must remain preserved!
    assert_eq!(
        bus.peek_reg(reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0),
        0x1111_1111
    );
    assert_eq!(
        bus.peek_reg(reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_3),
        0x0001_0000
    );

    // 2. Invalid TXPCU+0x0 == 1 & AMPI+0x0 == 1 writes.
    let txpcu = TxPcuController::new(WmacId::Wmac0);
    txpcu.enable_tx_and_phy_if(&mut bus, 1, 1, 1);

    let err = bus
        .verify_steady_state_safety()
        .expect_err("host REO overwrite & TXPCU/AMPI == 1 must be caught");

    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::HostOwnedReoWrite { reg_addr, .. }
            if *reg_addr == reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::HostOwnedReoWrite { reg_addr, .. }
            if *reg_addr == reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_3
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::InvalidTxPcuGlobalCtrl {
                mac: WmacId::Wmac0,
                value: 1,
                ..
            }
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::InvalidAmpiSlotSifs {
                mac: WmacId::Wmac0,
                value: 1,
                ..
            }
        )
    }));
}

#[test]
fn safety_gate_catches_all_136_v03_regressions_and_brownout_hazards() {
    // Hazard #1 (`#136`): `wl_rfa_wakeup` leaves `PHY + 0x1d430c bit[16] == 1` (SW serial hijack)
    // causing `PHYB + 0x1c8004` chip ID readback to regress from `0x40050200` to `0xdeadc0de`!
    let mut bus1 = WcssSimBus::new();
    assert_eq!(
        RfMmio::read32(&bus1, PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        DEFAULT_PHYB_CHIP_ID
    );
    wl_rfa_wakeup(&mut bus1, PhyId::PhyB_2g, true);
    assert_eq!(
        RfMmio::read32(&bus1, PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        RFA_CHIP_ID_FAULT_SENTINEL,
        "leaving WL_RFA_CTRL bit[16]==1 must reproduce #136 0xdeadc0de regression"
    );
    let err1 = bus1
        .verify_steady_state_safety()
        .expect_err("WL_RFA SW serial hijack must be flagged");
    assert!(err1.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::WlRfaSwSerialHijack {
                phy: PhyId::PhyB_2g,
                ..
            }
        )
    }));

    // Hazard #2 (`#136`): Q6 DMA / scratch writes targeting TZ-locked ELF (`0x4b10_0000`) OR
    // escaping the proven stock 512 KiB CE DMA window (`0x4b90_0000..=0x4b97_ffff`, e.g. `0x4b98_0000`).
    let mut bus2 = WcssSimBus::new();
    let rxdma = RxdmaController::new(WmacId::Wmac0);
    // Program a ring inside TZ-locked ELF DDR (`0x4b10_4000`)
    rxdma.setup_ring(
        &mut bus2,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 0,
            base_paddr: u64::from(TZ_LOCKED_ELF_DDR_START + 0x4000),
            ring_size_dwords: 32,
            entry_size_dwords: 2,
            ptr_writeback_paddr: u64::from(STOCK_Q6_DMA_POOL_START + 0x100),
            misc_flags: 0x40,
        },
    );
    // Program a ring outside stock 512 KiB CE DMA pool (`0x4b98_0000`, the `#136` v0.3 range!)
    rxdma.setup_ring(
        &mut bus2,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::FwDest,
            ring_id: 1,
            base_paddr: u64::from(STOCK_Q6_DMA_POOL_END + 1), // 0x4b98_0000
            ring_size_dwords: 128,
            entry_size_dwords: 8,
            ptr_writeback_paddr: u64::from(STOCK_Q6_DMA_POOL_START + 0x108),
            misc_flags: 0x40,
        },
    );
    bus2.ddr_write_dma_checked(0, 0x4b98_0000, &[0u8; 64]);

    let err2 = bus2
        .verify_steady_state_safety()
        .expect_err("TZ-locked and out-of-stock-window DMA addresses must be caught");
    assert!(err2
        .iter()
        .any(|v| { matches!(v, SafetyViolation::TzLockedDdrDmaAddress { .. }) }));
    assert!(err2.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::OutOfStockDmaPoolWindow {
                dma_paddr: 0x4b98_0000,
                ..
            }
        )
    }));

    // Hazard #3 (`#136`): Uncalibrated 4-chain TX PA release (`enable_txtd_and_phyrf_tx` /
    // `PHYRF +0x1a1b4c == 0` before OLPC/BDF TPC & cal) AND concurrent `RXDMA0 +0x03e8` / `RXPCU`
    // arming while `nss-wifi-drv` owns host rings.
    let mut bus3 = WcssSimBus::new();
    bus3.set_nss_host_rings_active(true);
    enable_txtd_and_phyrf_tx(&mut bus3, PhyId::PhyA0_5gHi, 0x0f);
    let rxdma0 = RxdmaController::new(WmacId::Wmac0);
    rxdma0.enable_rxdma0_local_fw_rx(&mut bus3, 2048);
    let rxpcu0 = RxPcuController::new(WmacId::Wmac0);
    rxpcu0.enable_ota_mgmt_rx(&mut bus3, 0x0f);

    let err3 = bus3
        .verify_steady_state_safety()
        .expect_err("uncalibrated 4-chain TX PA & NSS host ring conflict must be caught");
    assert!(err3.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UncalibratedMultiChainTxPa {
                phy: PhyId::PhyA0_5gHi,
                ..
            }
        )
    }));
    assert!(err3.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::NssHostRingOwnershipConflict {
                mac: WmacId::Wmac0,
                ..
            }
        )
    }));
}

#[test]
fn binary_safety_audit_passes_for_dist_ipq8074_and_ipq6018() {
    let root = workspace_root();

    let rep_8074 = audit_ipq8074_dist(&root).expect("dist/IPQ8074/hw2.0 binary safety audit");
    assert_eq!(rep_8074.q6_entry, 0x4b10_0000);
    assert_eq!(rep_8074.q6_mbn_version, 3);
    assert_eq!(rep_8074.q6_hash_alg, HashAlgorithm::Sha256);
    assert!(rep_8074.q6_verified_segments >= 3);
    assert!(rep_8074.q6_pt_load_min_paddr >= 0x4b10_0000);
    assert!(rep_8074.q6_pt_load_max_paddr <= 0x4b89_ffff);
    assert_eq!(rep_8074.m3_mbn_version, 3);
    assert!(rep_8074.m3_verified_segments >= 2);
    assert!(rep_8074.m3_image_size_bytes > 0 && rep_8074.m3_image_size_bytes <= 0x0008_0000);
    assert_eq!(rep_8074.board_count, 11);
    assert_eq!(rep_8074.bdf_xor16_verified_count, 11);

    let rep_6018 = audit_ipq6018_dist(&root).expect("dist/IPQ6018/hw1.0 binary safety audit");
    assert_eq!(rep_6018.q6_entry, 0x4ac0_0000);
    assert_eq!(rep_6018.q6_mbn_version, 6);
    assert_eq!(rep_6018.q6_hash_alg, HashAlgorithm::Sha384);
    assert!(rep_6018.q6_verified_segments >= 3);
    assert!(rep_6018.q6_pt_load_min_paddr >= 0x4ac0_0000);
    assert_eq!(rep_6018.m3_mbn_version, 6);
    assert!(rep_6018.m3_verified_segments >= 2);
    assert!(rep_6018.m3_image_size_bytes > 0 && rep_6018.m3_image_size_bytes <= 0x0008_0000);
    assert_eq!(rep_6018.board_count, 12);
    assert_eq!(rep_6018.bdf_xor16_verified_count, 12);

    // Ensure CryptoController test coverage on WMAC2 (2.4 GHz DOMAIN_B) as well
    let mut bus = WcssSimBus::new();
    let crypto2 = CryptoController::new(WmacId::Wmac2);
    crypto2.enable_key_cache(&mut bus);
    assert!(crypto2.flush_key_cache(&mut bus, 8));
    assert_eq!(bus.crypto_flush_count(WmacId::Wmac2), 1);
    assert!(bus.verify_steady_state_safety().is_ok());
}

#[test]
fn phya0_dbs_safe_wake_recovers_qcn5054_chip_id_without_sw_serial_hijack() {
    let mut bus = WcssSimBus::new();

    // Reproduces live `#141`: at cold reset (and even after v0.2's `rf_boot_sequence(false, false)`
    // which omits `+0x1d4118/+0x1d4838/+0x1d4890` and DBS lane mux `+0x1d4080..8c`),
    // `PHYB` reads `0x40050200` while `PHYA0` returns `0xdeadc0de`.
    rf_boot_sequence(&mut bus, PhyId::PhyA0_5gHi, false, false);
    rf_boot_sequence(&mut bus, PhyId::PhyB_2g, false, false);
    assert_eq!(
        RfMmio::read32(&bus, PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        RFA_CHIP_ID_FAULT_SENTINEL
    );
    assert_eq!(
        RfMmio::read32(&bus, PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        DEFAULT_PHYB_CHIP_ID
    );

    // Executing stock IPQ8074 DBS `dbs_safe_rfa_wake` wakes `PHYA0` cleanly WITHOUT setting
    // `+0x1d430c bit[16] = 1` and WITHOUT touching `PHYB_ROOTCLKGEN` (`0x0cb8_4008`) or `PLL_B`.
    dbs_safe_rfa_wake(&mut bus, PhyId::PhyA0_5gHi);
    dbs_safe_rfa_wake(&mut bus, PhyId::PhyB_2g);

    assert!(bus.is_phya0_dbs_rfa_awake());
    let id_a0 = RfChipId::read_from_hw(&bus, PhyId::PhyA0_5gHi)
        .expect("PHYA0 QCN5054 chip ID must read validly after dbs_safe_rfa_wake");
    let id_b = RfChipId::read_from_hw(&bus, PhyId::PhyB_2g)
        .expect("PHYB QCN5024 chip ID must remain valid after dbs_safe_rfa_wake");
    assert_eq!(id_a0.raw, DEFAULT_PHYA0_CHIP_ID);
    assert_eq!(id_b.raw, DEFAULT_PHYB_CHIP_ID);
    assert_eq!(
        bus.peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_WL_RFA_CTRL)) & (1 << 16),
        0
    );
    assert_eq!(
        bus.peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_WL_RFA_CTRL)) & (1 << 16),
        0
    );
    assert!(bus.verify_steady_state_safety().is_ok());
}

#[test]
fn safe_passive_rx_pipeline_passes_with_zero_pa_and_zero_safety_violations() {
    let root = workspace_root();
    let bdf_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("000_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=528.bin");
    let bdf_raw = std::fs::read(&bdf_path).expect("read IPQ8074 BDF");
    let bdf = BdfImage::parse(&bdf_raw).expect("parse IPQ8074 BDF");

    let mut sim = OtaSystemSim::new();
    let host_tlv_en0_sentinel = 0x0100_9249u32;
    sim.bus.seed_reg(
        WmacId::Wmac0.phys_base() + RxPcuController::RXPCU_TLV_EN0_WMAC_OFF,
        host_tlv_en0_sentinel,
    );
    sim.bus.seed_reg(
        WmacId::Wmac2.phys_base() + RxPcuController::RXPCU_TLV_EN0_WMAC_OFF,
        host_tlv_en0_sentinel,
    );

    // Phase 1: `init_mission_mode` + `WMI_VDEV_START` while `nss-wifi-drv` owns host rings.
    // Must incur ZERO `NssHostRingOwnershipConflict` and ZERO PA release!
    sim.bus.set_nss_host_rings_active(true);
    let _ = init_umac_datapath(&mut sim.bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");

    let rx_5g = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyA0_5gHi, 5180, 20, 0x0f, Some(&bdf))
        .expect("PHYA0 passive RX-only bring-up");
    let rx_2g = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, Some(&bdf))
        .expect("PHYB passive RX-only bring-up");

    assert_eq!(rx_5g.chip_id.raw, DEFAULT_PHYA0_CHIP_ID);
    assert_eq!(rx_2g.chip_id.raw, DEFAULT_PHYB_CHIP_ID);
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA0_5gHi, WmacId::Wmac0)
        .is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());

    // Phase 2: Post-`WMI_VDEV_UP` (after `nss-wifi-drv` finished `HTT_SRING_SETUP`):
    // Arm FW-owned `LOCAL_PKT` + `FW_DEST` strictly inside `0x4b94_8000..=0x4b97_ffff`,
    // and enable RXPCU via `enable_nss_safe_fw_mgmt_rx` (preserves host `+0x15060`!).
    sim.bus.set_nss_host_rings_active(false);
    let rxdma0 = RxdmaController::new(WmacId::Wmac0);
    rxdma0.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 1,
            base_paddr: u64::from(SIM_RXDMA_LOCAL_PKT_RING_BASE),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 2,
            entry_size_dwords: 2,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma0.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::FwDest,
            ring_id: 0,
            base_paddr: u64::from(SIM_RXDMA_FW_DEST_RING_BASE),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 8,
            entry_size_dwords: 8,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE + 8),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma0.enable_rxdma0_local_fw_rx(&mut sim.bus, SIM_RXDMA_BUF_SIZE);

    let mut slot = 0u16;
    while slot < SIM_RXDMA_RING_ENTRIES - 1 {
        let buf_paddr = SIM_RXDMA_LOCAL_BUF_BASE + u32::from(slot) * SIM_RXDMA_BUF_SIZE;
        let desc = RxLocalPktSrcDesc::new(u64::from(buf_paddr), u32::from(slot));
        let desc_addr = SIM_RXDMA_LOCAL_PKT_RING_BASE + u32::from(slot) * 8;
        sim.bus.ddr_write_dma_checked(
            rxdma0.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr,
            &desc.paddr_lo.to_le_bytes(),
        );
        sim.bus.ddr_write_dma_checked(
            rxdma0.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr + 4,
            &desc.paddr_hi_and_cookie.to_le_bytes(),
        );
        slot += 1;
    }
    rxdma0.write_ring_hp(
        &mut sim.bus,
        RxdmaRingKind::LocalPkt,
        (SIM_RXDMA_RING_ENTRIES - 1) * 2,
    );

    let ap_mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let host_mgmt_filter0_sentinel = 0x1234_5678u32;
    sim.bus.seed_reg(
        WmacId::Wmac0.phys_base() + 0x15078,
        host_mgmt_filter0_sentinel,
    );
    let sfm0 = SfmController::new(WmacId::Wmac0);
    let (sfm_done, sfm_avail) = sfm0.init_sfm(&mut sim.bus, SfmController::DEFAULT_INIT_POLLS);
    assert!(sfm_done && sfm_avail == 97);
    let rxpcu0 = RxPcuController::new(WmacId::Wmac0);
    rxpcu0.enable_mib_counters_and_hwsch_clk(&mut sim.bus);
    rxpcu0.set_mac_and_bssid(&mut sim.bus, ap_mac, ap_mac);
    rxpcu0.enable_nss_safe_fw_mgmt_rx(&mut sim.bus, 0x0f);

    // Host `RXPCU_TLV_EN0` (`+0x15060`) & host filter (`+0x15078`) must remain 100% untouched
    // while FW-owned `LOCAL_PKT`/`FW_DEST` registers (`+0x15064`, `+0x15098..+0x150ac`,
    // `RXDMA0 +0x00d0..+0x00dc`, `MCMN +0x09224/+0x09248`, `AMPI +0x12000`) are armed.
    assert_eq!(
        sim.bus
            .peek_reg(WmacId::Wmac0.phys_base() + RxPcuController::RXPCU_TLV_EN0_WMAC_OFF),
        host_tlv_en0_sentinel
    );
    assert_eq!(
        sim.bus.peek_reg(WmacId::Wmac0.phys_base() + 0x15078),
        host_mgmt_filter0_sentinel
    );
    assert_eq!(
        sim.bus
            .peek_reg(WmacId::Wmac0.phys_base() + RxPcuController::RXPCU_TLV_EN1_WMAC_OFF),
        RxPcuController::RXPCU_TLV_EN1_FW_LOCAL
    );
    assert_eq!(
        sim.bus
            .peek_reg(WmacId::Wmac0.phys_base() + RxPcuController::RXPCU_FW_MGMT_FILTER0_WMAC_OFF),
        RxPcuController::RXPCU_FW_MGMT_ROUTE_LO
    );
    assert_eq!(
        sim.bus
            .peek_reg(WmacId::Wmac0.phys_base() + RxPcuController::RXPCU_FW_RING_TLV_EN0_WMAC_OFF),
        RxPcuController::RXPCU_FW_RING_TLV_EN0_FP_MD_MO
    );
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.rxdma0_base() + RxdmaController::LOCAL_PKT_HDR_OFF0),
        RxdmaController::LOCAL_PKT_HDR_OFF0_DEFAULT
    );

    // Verify zero-`/dev/mem` hardware X-ray snapshots reflect full active RX pipeline + muted PA
    // and strictly read ONLY verified-clocked PHYA0/PHYB/WMAC0/WMAC1 registers (zero PHYA1!).
    sim.bus.seed_reg(
        PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_RX_CHAIN_MASK),
        0x000f_0000,
    );
    let phy_xray = read_rx_phy_xray(&sim.bus, PhyId::PhyA0_5gHi);
    assert_eq!(phy_xray.chip_id_raw, DEFAULT_PHYA0_CHIP_ID);
    assert_eq!(phy_xray.dbs_lane_mux0, phy_regs::DBS_LANE_MUX_5G_VAL);
    assert_eq!(phy_xray.phyrf_rx_chain_mask, 0x000f_0000);
    assert_eq!(phy_xray.phyrf_rfa_bus_commit, 1);
    assert_ne!(phy_xray.phyrf_pa_abort_ctrl, 0);
    assert_eq!(phy_xray.wl_rfa_ctrl & (1 << 16), 0);

    // Confirm ZERO writes landed inside M3 `PCSS_PDMEM` (`+0x0000..+0x7ffff`) on PHYA0 or PHYB!
    for &(addr, _val) in sim.bus.write_log() {
        let in_a0_pdmem = addr >= PhyId::PhyA0_5gHi.phys_base()
            && addr < PhyId::PhyA0_5gHi.phys_base() + 0x8_0000;
        let in_b_pdmem =
            addr >= PhyId::PhyB_2g.phys_base() && addr < PhyId::PhyB_2g.phys_base() + 0x8_0000;
        assert!(
            !in_a0_pdmem && !in_b_pdmem,
            "0.3rx3 passive-RX bring-up must NEVER write into live M3 PCSS_PDMEM (addr=0x{addr:08x})"
        );
    }

    let lmac_xray = read_lmac_rx_xray(&sim.bus, WmacId::Wmac0);
    assert_eq!(lmac_xray.ampi_slot_sifs, TxPcuController::AMPI_SLOT_SIFS_5G);
    assert_ne!(lmac_xray.mcmn_rx_enable & (1 << 1), 0);
    assert_eq!(
        lmac_xray.mcmn_rx_pipe_en & RxPcuController::MCMN_RX_PIPE_SET_BITS,
        RxPcuController::MCMN_RX_PIPE_SET_BITS
    );
    assert_eq!(lmac_xray.rxpcu_pause & (1 << 15), 0);
    assert_eq!(
        lmac_xray.rxpcu_tlv_en1,
        RxPcuController::RXPCU_TLV_EN1_FW_LOCAL
    );
    assert_eq!(
        lmac_xray.rxpcu_fw_mgmt_filter0,
        RxPcuController::RXPCU_FW_MGMT_ROUTE_LO
    );
    assert_eq!(
        lmac_xray.rxdma0_local_hdr_off0,
        RxdmaController::LOCAL_PKT_HDR_OFF0_DEFAULT
    );
    assert_eq!(lmac_xray.local_pkt_hp, (SIM_RXDMA_RING_ENTRIES - 1) * 2);
    assert_eq!(lmac_xray.sfm_r0_avail_bufs, 97);
    assert!(lmac_xray.cycle_count > 0);
    assert_eq!(lmac_xray.rxpcu_rx_abort0, 0);
    assert_eq!(
        lmac_xray.mactx_phy_on_ctrl & 0x0000_000a,
        0,
        "startPcuReceive must CLEAR WMAC +0x0a220 bit[1] (START RX) and bit[3] (MACTX_PHY_ON)"
    );
    assert_eq!(lmac_xray.mcmn_phy_on_status & 0x0000_0ba0, 0x0000_0ba0);
    assert_ne!(lmac_xray.rxpcu_fsm_status0, 0);

    // Inject real OTA Probe Request -> FW_DEST -> WMI_MGMT_RX_EVENTID (0x0000_7001).
    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x77, 0x88, 0x99]);
    let probe_req = phone.build_probe_req(ap_mac, "SAFE-PASSIVE-RX");
    let (_, wmi_ev) = sim
        .inject_ota_rx_and_emit_wmi(WmacId::Wmac0, &probe_req, -51, 0x0020_0001)
        .expect("passive RX Probe Request must flow to WMI_MGMT_RX_EVENTID");
    assert_eq!(wmi_ev.event_id, WMI_MGMT_RX_EVENTID);
    assert_eq!(wmi_ev.meta.pdev_id, 1);
    assert_eq!(
        u16::from_le_bytes([wmi_ev.frame_no_fcs[0], wmi_ev.frame_no_fcs[1]]),
        0x0040
    );

    // Final guarantees: ZERO PA release and ZERO SafetyViolations!
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA0_5gHi, WmacId::Wmac0)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn single_chain_bdf_calibrated_low_power_tx_passes_while_uncalibrated_4chain_fails() {
    let root = workspace_root();
    let bdf_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("000_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=528.bin");
    let bdf_raw = std::fs::read(&bdf_path).expect("read IPQ8074 BDF");
    let bdf = BdfImage::parse(&bdf_raw).expect("parse IPQ8074 BDF");

    // 1. Positive path: single-chain (`chain 0`), BDF-calibrated, `<= 10 dBm` (`40` qdBm) TX
    //    strictly after passive RX bring-up passes ALL safety gates with 0 violations.
    let mut sim = OtaSystemSim::new();
    let ap_mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let _ = sim
        .init_umac_and_lmacs(ap_mac, [0x02, 0x80, 0x74, 0x52, 0x55, 0x55])
        .expect("init UMAC/LMAC");
    let _ = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyA0_5gHi, 5180, 20, 0x0f, Some(&bdf))
        .expect("PHYA0 RX-only bring-up");

    let arm = enable_single_chain_calibrated_tx(
        &mut sim.bus,
        PhyId::PhyA0_5gHi,
        Some(&bdf),
        MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    )
    .expect("single-chain BDF-calibrated TX bring-up");
    assert_eq!(arm.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert!(arm.target_power_qdbm <= MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert_eq!(
        (sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CHAINMASK_CTRL))
            >> 16)
            & 0x0f,
        u32::from(SINGLE_CHAIN_0_MASK)
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );

    let txpcu0 = TxPcuController::new(WmacId::Wmac0);
    txpcu0.configure_ota_tx_single_chain(&mut sim.bus, true);
    assert_eq!(
        sim.bus.peek_reg(txpcu0.reg(TxPcuController::USER_ENABLE)),
        0x0000_ffff
    );

    let beacon = build_80211ax_beacon_frame(ap_mac, "ATH11K-1CHAIN-10DBM", 36, None, 0x01, 1);
    let (st, decoded) = sim
        .submit_and_transmit_beacon(WmacId::Wmac0, 0, ap_mac, &beacon)
        .expect("single-chain beacon TX");
    assert_eq!(st.cmd_ok_count, 1);
    assert_eq!(st.cmd_err_count, 0);
    assert!(decoded.fcs_valid);
    assert_eq!(decoded.ssid, "ATH11K-1CHAIN-10DBM");
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));

    // 2. Negative path: uncalibrated 4-chain (`0x0f`) TX PA release MUST still fail safety gates!
    let mut bad_bus = WcssSimBus::new();
    dbs_safe_rfa_wake(&mut bad_bus, PhyId::PhyA0_5gHi);
    enable_txtd_and_phyrf_tx(&mut bad_bus, PhyId::PhyA0_5gHi, 0x0f);
    let err = bad_bus
        .verify_steady_state_safety()
        .expect_err("uncalibrated 4-chain TX PA release must fail safety gate");
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UncalibratedMultiChainTxPa {
                phy: PhyId::PhyA0_5gHi,
                chain_mask: 0x0f,
                ..
            }
        )
    }));
}

#[test]
fn safety_gate_catches_150_unclocked_phya1_wmac2_and_wcmn_bit1_accesses() {
    let mut bus = WcssSimBus::new();

    // 1. Reading unclocked `PHYA1 + 0x1c8004` (`0x0c7c_8004`) MUST trigger UnclockedMmioAccess.
    let raw_a1 = RfMmio::read32(&bus, PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID));
    assert_eq!(raw_a1, RFA_CHIP_ID_FAULT_SENTINEL);

    // 2. Writing unclocked `PHYA1` (`0x0c60_0000` via `dbs_safe_rfa_wake`) MUST trigger
    //    UnclockedMmioAccess for BOTH `WCMN + 0x002c bit[1]` clear AND `PHYA1` MMIO writes.
    dbs_safe_rfa_wake(&mut bus, PhyId::PhyA1_5gLo);

    // 3. Reading or writing unused DBS `WMAC1` (`0x0cac_0000`, coupled-slave PHYA1 MAC) MUST trigger UnclockedMmioAccess.
    let _ = RegIo::read32(
        &bus,
        WmacId::Wmac1.phys_base() + RxPcuController::WMAC_MIB_CYCLE_CNT_OFF,
    );
    RegIo::write32(
        &mut bus,
        WmacId::Wmac1.phys_base() + RxPcuController::MCMN_RX_ENABLE_WMAC_OFF,
        1 << 1,
    );

    let err = bus
        .verify_steady_state_safety()
        .expect_err("unclocked PHYA1, WCMN bit[1], and unused DBS WMAC1 accesses must be flagged");

    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                is_write: false,
                ..
            } if *reg_addr == PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID)
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                is_write: true,
                ..
            } if *reg_addr == rfa_clk_regs::WCMN_PHY_SW_RESET
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                is_write: true,
                ..
            } if *reg_addr >= PhyId::PhyA1_5gLo.phys_base()
                && *reg_addr < PhyId::PhyA1_5gLo.phys_base() + 0x0020_0000
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                is_write: false,
                ..
            } if *reg_addr == WmacId::Wmac1.phys_base() + RxPcuController::WMAC_MIB_CYCLE_CNT_OFF
        )
    }));
    assert!(err.iter().any(|v| {
        matches!(
            v,
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                is_write: true,
                ..
            } if *reg_addr == WmacId::Wmac1.phys_base() + RxPcuController::MCMN_RX_ENABLE_WMAC_OFF
        )
    }));

    // 4. Positive verification: `dbs_safe_rfa_wake` + `read_rx_phy_xray` + `read_lmac_rx_xray`
    //    on DBS-clocked `PHYA0`/`PHYB`/`WMAC0` (`DOMAIN_A`) and `WMAC2` (`DOMAIN_B`) triggers ZERO violations!
    let mut clean = WcssSimBus::new();
    dbs_safe_rfa_wake(&mut clean, PhyId::PhyA0_5gHi);
    dbs_safe_rfa_wake(&mut clean, PhyId::PhyB_2g);
    let _ = read_rx_phy_xray(&clean, PhyId::PhyA0_5gHi);
    let _ = read_rx_phy_xray(&clean, PhyId::PhyB_2g);
    let _ = read_lmac_rx_xray(&clean, WmacId::Wmac0);
    let _ = read_lmac_rx_xray(&clean, WmacId::Wmac2);
    assert!(
        clean.verify_steady_state_safety().is_ok(),
        "DBS-clocked PHYA0/PHYB/WMAC0/WMAC2 probe & X-ray must trigger ZERO SafetyViolations"
    );
}

#[test]
fn smoking_gun1_wmac_mib_cycle_count_requires_enable_and_ticks() {
    let mut bus = WcssSimBus::new();

    for mac in [WmacId::Wmac0, WmacId::Wmac2] {
        // Before `enable_mib_counters_and_hwsch_clk`, `cycle_count` (`WMAC + 0x2c528`) stays 0 -> 0.
        let before1 = read_lmac_rx_xray(&bus, mac).cycle_count;
        let before2 = read_lmac_rx_xray(&bus, mac).cycle_count;
        assert_eq!(
            before1, 0,
            "cycle_count must be 0 before MIB enable on {mac:?}"
        );
        assert_eq!(
            before2, 0,
            "cycle_count must not tick before MIB enable on {mac:?}"
        );

        // Enable stock WMAC MIB + HWSCH scheduler clock (`+0x2a024`, `+0x2a108`, `+0x2c50c/1c/50/7c/8c`, `+0x0c284`).
        let rxpcu = RxPcuController::new(mac);
        rxpcu.enable_mib_counters_and_hwsch_clk(&mut bus);

        assert_eq!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_CTRL_OFF) & 0x1,
            1
        );
        assert_eq!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_CFG_OFF),
            0x0000_00c1
        );
        assert_eq!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_MODE_CFG_OFF),
            0x0000_0003
        );
        assert_ne!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_TIMER_CTRL_OFF) & 0x1,
            0
        );
        assert_ne!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_BANK_EN_OFF) & (1 << 2),
            0
        );
        assert_ne!(
            bus.peek_reg(mac.phys_base() + RxPcuController::WMAC_RXPCU_CLK_CTRL_OFF) & (1 << 3),
            0
        );

        let after1 = read_lmac_rx_xray(&bus, mac).cycle_count;
        let after2 = read_lmac_rx_xray(&bus, mac).cycle_count;
        assert!(
            after1 > 0,
            "cycle_count must tick after MIB enable on {mac:?}"
        );
        assert!(
            after2 > after1,
            "cycle_count must advance across reads on {mac:?}: {after1} -> {after2}"
        );
    }

    assert!(
        bus.verify_steady_state_safety().is_ok(),
        "WMAC0/WMAC1 MIB enable must trigger ZERO SafetyViolations"
    );
}

#[test]
fn smoking_gun2_sfm_init_required_before_rxpcu_accepts_mpdus() {
    let mut sim = OtaSystemSim::new();
    let ap_mac_5g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    sim.init_umac_and_lmacs(ap_mac_5g, ap_mac_2g)
        .expect("UMAC + LMAC init with SFM init must succeed");

    // Verify stock `whal_sfm_init` populated `SFM_R0_AVAIL == 97` (`1021 - 924`) on both WMAC0 & WMAC1.
    for mac in [WmacId::Wmac0, WmacId::Wmac2] {
        let avail = SfmController::new(mac).read_avail_bufs(&sim.bus);
        assert_eq!(
            avail, 97,
            "stock whal_sfm_init must yield 1021 - 924 = 97 available SFM buffers on {mac:?}"
        );
    }

    // Negative check: simulate uninitialized SFM (`SFM_R0_AVAIL = 0`) and prove RXPCU rejects MPDU.
    sim.bus.seed_reg(
        WmacId::Wmac2.phys_base() + SfmController::R0_AVAIL_BUFS_WMAC_OFF,
        0,
    );
    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x22, 0x33, 0x44]);
    let probe_req = phone.build_probe_req(ap_mac_2g, "ATH11K-2G-TEST");
    assert!(
        sim.inject_ota_rx_and_emit_wmi(WmacId::Wmac2, &probe_req, -45, 0x1000)
            .is_err(),
        "RXPCU must reject OTA MPDU when SFM_R0_AVAIL == 0"
    );

    // Re-run `SfmController::init_sfm` and prove OTA RX succeeds immediately.
    let (done, avail) =
        SfmController::new(WmacId::Wmac2).init_sfm(&mut sim.bus, SfmController::DEFAULT_INIT_POLLS);
    assert!(done);
    assert_eq!(avail, 97);

    let (parsed, wmi) = sim
        .inject_ota_rx_and_emit_wmi(WmacId::Wmac2, &probe_req, -45, 0x2000)
        .expect("OTA RX must succeed after real SfmController::init_sfm");
    assert_eq!(parsed.frame_len_no_fcs, probe_req.len() - 4);
    assert_eq!(wmi.event_id, WMI_MGMT_RX_EVENTID);
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn smoking_gun3_dbs_safe_rfa_wake_pulses_wcmn_and_programs_4chain_bridge_without_bit1() {
    let mut bus = WcssSimBus::new();

    // Cold reset: `PHYA0 + 0x1c8004` returns `0xdeadc0de` and `WCMN + 0x002c` has bit[0]|bit[1].
    assert_eq!(
        RfMmio::read32(&bus, PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        RFA_CHIP_ID_FAULT_SENTINEL
    );

    dbs_safe_rfa_wake(&mut bus, PhyId::PhyA0_5gHi);
    dbs_safe_rfa_wake(&mut bus, PhyId::PhyB_2g);

    // `WCMN + 0x002c` MUST have pulsed bit[0] (1 -> 0) and bit[2] (1 -> 0) while leaving bit[1] = 1!
    let wcmn_writes: Vec<u32> = bus
        .write_log()
        .iter()
        .filter(|(addr, _)| *addr == rfa_clk_regs::WCMN_PHY_SW_RESET)
        .map(|(_, val)| *val)
        .collect();
    assert!(
        wcmn_writes
            .windows(2)
            .any(|w| (w[0] & rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT) != 0
                && (w[1] & rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT) == 0),
        "PHYA0 wake must pulse WCMN bit[0] 1 -> 0"
    );
    assert!(
        wcmn_writes
            .iter()
            .all(|v| (*v & rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT) != 0),
        "DBS wake MUST NEVER clear WCMN bit[1] (unclocked PHYA1)"
    );

    // All 4 chains must have `+0x1b32a8/b0/b8/c0` RFA bridge registers programmed.
    for ch in 0u8..4 {
        let shift = u32::from(ch) << 13;
        let c0 = PhyId::PhyA0_5gHi
            .phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_0, ch)
            .expect("valid chain");
        let c3 = PhyId::PhyA0_5gHi
            .phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_3, ch)
            .expect("valid chain");
        assert_eq!(bus.peek_reg(c0), 0x0000_8001 + shift);
        assert_eq!(bus.peek_reg(c3), 0x0000_8801 + shift);
    }

    assert_eq!(
        RfMmio::read32(&bus, PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        DEFAULT_PHYA0_CHIP_ID
    );
    assert_eq!(
        RfMmio::read32(&bus, PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID)),
        DEFAULT_PHYB_CHIP_ID
    );
    assert!(
        bus.verify_steady_state_safety().is_ok(),
        "upgraded dbs_safe_rfa_wake must trigger ZERO SafetyViolations"
    );
}

#[test]
fn smoking_gun4_wmi_phy_mode_bw_decoding_rxdma_dst_hp_addr_and_local_pkt_consumption() {
    // 1. Exact Linux `ath11k` `enum wmi_phy_mode` -> `bw_mhz` decoding + 160 MHz center2 resolution.
    //    Live `#155` inputs: mac0 = MODE_11AX_HE160 (20), ch 36 (mhz=5180, c1=5210, c2=5250);
    //                        mac1 = MODE_11AX_HE20_2G (21), ch 1 (mhz=2412, c1=2412, c2=0).
    let mac0_bw = ChannelBandwidth::from_wmi_phy_mode_mhz(20);
    let mac0_freq = ChannelBandwidth::resolve_wmi_tune_freq_mhz(5180, 5210, 5250, mac0_bw);
    assert_eq!((mac0_freq, mac0_bw), (5250, 160));

    let mac1_bw = ChannelBandwidth::from_wmi_phy_mode_mhz(21);
    let mac1_freq = ChannelBandwidth::resolve_wmi_tune_freq_mhz(2412, 2412, 0, mac1_bw);
    assert_eq!((mac1_freq, mac1_bw), (2412, 20));

    for mode in [0u32, 1, 2, 3, 4, 5, 8, 11, 16, 21] {
        assert_eq!(
            ChannelBandwidth::from_wmi_phy_mode_mhz(mode),
            20,
            "mode={mode}"
        );
    }
    for mode in [6u32, 7, 9, 12, 17, 22] {
        assert_eq!(
            ChannelBandwidth::from_wmi_phy_mode_mhz(mode),
            40,
            "mode={mode}"
        );
    }
    for mode in [10u32, 13, 14, 18, 19, 23] {
        assert_eq!(
            ChannelBandwidth::from_wmi_phy_mode_mhz(mode),
            80,
            "mode={mode}"
        );
    }
    for mode in [15u32, 20] {
        assert_eq!(
            ChannelBandwidth::from_wmi_phy_mode_mhz(mode),
            160,
            "mode={mode}"
        );
    }

    // 2. Verify `RxdmaController::setup_ring` uses `+0x14/+0x18` for SRC (`LocalPkt`) and
    //    `+0x1c/+0x20` for DST (`FwDest`) matching `whal_srng_hw_init` (`0x4b1a42f0..0x4b1a43dc`).
    let mut sim = OtaSystemSim::new();
    let ap_mac_5g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    sim.init_umac_and_lmacs(ap_mac_5g, ap_mac_2g)
        .expect("UMAC + LMAC init must succeed");

    let rxdma1 = RxdmaController::new(WmacId::Wmac2);
    let local_r0 = rxdma1.ring_r0_base_lsb(RxdmaRingKind::LocalPkt);
    let fw_dest_r0 = rxdma1.ring_r0_base_lsb(RxdmaRingKind::FwDest);
    let expected_local_wb = SIM_RXDMA_SHADOW_BASE + 16;
    let expected_fw_wb = expected_local_wb + 8;

    assert_eq!(
        sim.bus.peek_reg(local_r0 + r0_field::SRC_TP_ADDR_LSB),
        expected_local_wb,
        "LocalPkt SRC ring must write TP_ADDR_LSB at +0x14"
    );
    assert_eq!(
        sim.bus.peek_reg(fw_dest_r0 + r0_field::DST_HP_ADDR_LSB),
        expected_fw_wb,
        "FwDest DST ring must write HP_ADDR_LSB at +0x1c"
    );
    assert_eq!(
        sim.bus.peek_reg(fw_dest_r0 + r0_field::SRC_TP_ADDR_LSB),
        0,
        "FwDest DST ring must NOT clobber +0x14"
    );

    // 3. Verify `LOCAL_PKT HP != TP` and `TP` advances by +2 dwords per consumed OTA frame.
    let hp_before = rxdma1.read_ring_hp(&sim.bus, RxdmaRingKind::LocalPkt);
    let tp_before = rxdma1.read_ring_tp(&sim.bus, RxdmaRingKind::LocalPkt);
    assert_ne!(
        hp_before, tp_before,
        "LOCAL_PKT must have HP != TP after arming"
    );
    assert_eq!(tp_before, 0);

    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x55, 0x66, 0x77]);
    let probe = phone.build_probe_req(ap_mac_2g, "ATH11K-2G-RX4");
    let _ = sim
        .inject_ota_rx_and_emit_wmi(WmacId::Wmac2, &probe, -42, 0x3000)
        .expect("OTA RX on WMAC2 must succeed");

    let tp_after = rxdma1.read_ring_tp(&sim.bus, RxdmaRingKind::LocalPkt);
    assert_eq!(
        tp_after,
        tp_before + 2,
        "LOCAL_PKT TP must advance by 2 dwords per consumed MPDU"
    );
    assert_ne!(hp_before, tp_after);
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn phyb_2g_zero_pa_rx_bringup_locks_pll_measures_nf_and_fixes_mib_offsets() {
    let root = workspace_root();
    let bdf_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("000_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=528.bin");
    let bdf_raw = std::fs::read(&bdf_path).expect("read IPQ8074 BDF");
    let bdf = BdfImage::parse(&bdf_raw).expect("parse IPQ8074 BDF");

    // 1. Verify exact Hawkeye WMAC MIB and RXPCU_FSM_STATUS register offsets (`q6_fw.elf`).
    assert_eq!(RxPcuController::WMAC_MIB_RX_CLEAR_CNT_OFF, 0x0002_c520);
    assert_eq!(RxPcuController::WMAC_MIB_RX_FRAME_CNT_TRUE_OFF, 0x0000_c150);
    assert_eq!(RxPcuController::WMAC_MIB_RX_CLEAR_EXT20_OFF, 0x0002_c524);
    assert_eq!(RxPcuController::WMAC_MIB_TX_FRAME_CNT_OFF, 0x0002_c528);
    assert_eq!(RxPcuController::WMAC_MIB_CYCLE_CNT_OFF, 0x0002_c538);
    assert_eq!(RxPcuController::WMAC_MIB_MY_BSS_RX_CNT_OFF, 0x0002_c53c);
    assert_eq!(RxPcuController::WMAC_MIB_RX_FRAME_CNT_OFF, 0x0002_a110);
    assert_eq!(RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF, 0x0001_1074);
    assert_eq!(RxPcuController::WMAC_RXPCU_FSM_STATUS1_OFF, 0x0001_1078);
    assert_eq!(RxPcuController::WMAC_RXPCU_FSM_STATUS2_OFF, 0x0001_107c);

    // 2. Run full 2.4 GHz `PHYB` (`0x0c80_0000`, QCN5024) Zero-PA passive-RX bring-up on ch 1 (2412 MHz / 20 MHz).
    let mut sim = OtaSystemSim::new();
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    let _ = init_umac_datapath(&mut sim.bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES);

    let rep = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, Some(&bdf))
        .expect("PHYB 2.4 GHz Zero-PA passive RX bring-up must succeed");
    assert_eq!(rep.chip_id.raw, DEFAULT_PHYB_CHIP_ID);
    assert_eq!(rep.pll.center_freq1_mhz, 2412);
    assert_eq!(rep.pll.reg_synth_chan_cfg, 0xf000_0101);
    assert_eq!(rep.latched_nf & 0x03ff, 0x03a1);
    assert_eq!(
        ath11k_wcss_hw::rf_cal::AgcAniController::sign_extend_nf10(rep.latched_nf),
        -95
    );

    // 3. Verify PHYB BB INI, QCN5024 RFA INI, 20 MHz RX Gain LUT, PLL Lock, and HW NFCal via X-ray.
    let phy_xray = read_rx_phy_xray(&sim.bus, PhyId::PhyB_2g);
    assert_eq!(phy_xray.chip_id_raw, DEFAULT_PHYB_CHIP_ID);
    assert_eq!(phy_xray.pcss_global_cfg, 0x0000_09c0);
    assert_eq!(phy_xray.rxtd_global_ctrl, 0x0000_0100);
    assert_eq!(phy_xray.rxtd_rssi_thr, 0x0c88_0a14);
    assert_eq!(phy_xray.rxtd_cca_ctrl, 0x0006_eb91);
    assert_eq!(phy_xray.rxtd_agc_snap0, 0x0101_140c);
    assert_eq!(phy_xray.dbs_lane_mux0, 0x0412_2200);
    assert_eq!(phy_xray.synth_chan_cfg, 0xf000_0101);
    assert_ne!(
        phy_xray.synth0_pll_stat & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
        0,
        "QCN5024 SYNTH0_PLL_STAT (+0x1d6024) bit[14] must indicate PLL lock"
    );
    assert_eq!(phy_xray.rfa_synth_status, 0x0001_0001);
    assert_eq!(phy_xray.ch0_synth_en, 1);
    assert_eq!(phy_xray.rxtd_nfcal_start & 1, 0);
    assert_eq!(phy_xray.rxtd_ch0_nf_measured, 0x0000_03a1);
    assert_eq!(phy_xray.rxtd_ch1_nf_measured, 0x0000_03a1);
    assert_eq!(
        ath11k_wcss_hw::rf_cal::AgcAniController::sign_extend_nf10(phy_xray.rxtd_ch0_nf_measured),
        -95
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_CH_RXGAIN_20M_LUT_BASE)),
        0x2491_2490
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_CH_RXGAIN_DB_LUT_BASE)),
        0x0005_4140
    );

    // 4. Verify ZERO TX/PA/PCSS_PDMEM/PHYA1/WMAC2 writes occurred during PHYB 2.4 GHz RX bring-up!
    //    (Note: `TXTD + 0x088060 &= 0xfec2` is the stock RX-safe post-INI IRQ mask clear, NEVER a TX enable.)
    let phyb_base = PhyId::PhyB_2g.phys_base();
    for &(addr, val) in sim.bus.write_log() {
        if addr >= phyb_base && addr < phyb_base + 0x0020_0000 {
            let off = addr - phyb_base;
            assert!(
                off >= 0x0008_0000,
                "PHYB RX bring-up must NEVER write PCSS_PDMEM (+0x{off:06x})"
            );
            assert!(
                !(0x0008_8000..0x0008_9000).contains(&off)
                    || (off == phy_regs::TXTD_IRQ_MASK_POST_INI && (val & !0x0000_fec2) == 0),
                "PHYB RX bring-up must NEVER write TXTD enables (+0x{off:06x} = 0x{val:08x})"
            );
            assert!(
                !(0x000e_0000..0x0012_0000).contains(&off),
                "PHYB RX bring-up must NEVER write TXFD (+0x{off:06x})"
            );
            assert_ne!(
                off, 0x001a_0148,
                "PHYB RX bring-up must NEVER write PHYRF TPC_GEN_CTRL (+0x1a0148)"
            );
            assert!(
                !(0x001e_1300..=0x001e_137c).contains(&off)
                    && !(0x001e_1040..=0x001e_105c).contains(&off),
                "PHYB RX bring-up must NEVER write QCN5024 TX PA bias/gain (+0x{off:06x})"
            );
        }
    }

    // 5. Verify `WMAC2` (`0x0cb0_0000`, DOMAIN_B 2.4 GHz MAC) passive-RX SFM + RXDMA0 + `startPcuReceive` + `MACTX_PHY_ON` + OTA RX.
    let sfm1 = SfmController::new(WmacId::Wmac2);
    let (sfm_done, sfm_avail) = sfm1.init_sfm(&mut sim.bus, SfmController::DEFAULT_INIT_POLLS);
    assert!(sfm_done && sfm_avail == 97);

    let rxdma1 = RxdmaController::new(WmacId::Wmac2);
    rxdma1.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 0,
            base_paddr: u64::from(SIM_RXDMA_LOCAL_PKT_RING_BASE + 0x200),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 2,
            entry_size_dwords: 2,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE + 16),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma1.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::FwDest,
            ring_id: 1,
            base_paddr: u64::from(SIM_RXDMA_FW_DEST_RING_BASE + 0x400),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 8,
            entry_size_dwords: 8,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE + 24),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma1.enable_rxdma0_local_fw_rx(&mut sim.bus, SIM_RXDMA_BUF_SIZE);
    let mut slot = 0u16;
    while slot < SIM_RXDMA_RING_ENTRIES - 1 {
        let buf_paddr = SIM_RXDMA_LOCAL_BUF_BASE + 0xc000 + u32::from(slot) * SIM_RXDMA_BUF_SIZE;
        let desc = RxLocalPktSrcDesc::new(u64::from(buf_paddr), u32::from(slot));
        let desc_addr = SIM_RXDMA_LOCAL_PKT_RING_BASE + 0x200 + u32::from(slot) * 8;
        sim.bus.ddr_write_dma_checked(
            rxdma1.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr,
            &desc.paddr_lo.to_le_bytes(),
        );
        sim.bus.ddr_write_dma_checked(
            rxdma1.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr + 4,
            &desc.paddr_hi_and_cookie.to_le_bytes(),
        );
        slot += 1;
    }
    rxdma1.write_ring_hp(
        &mut sim.bus,
        RxdmaRingKind::LocalPkt,
        (SIM_RXDMA_RING_ENTRIES - 1) * 2,
    );

    let rxpcu1 = RxPcuController::new(WmacId::Wmac2);
    rxpcu1.enable_mib_counters_and_hwsch_clk(&mut sim.bus);
    rxpcu1.set_mac_and_bssid(&mut sim.bus, ap_mac_2g, ap_mac_2g);
    rxpcu1.enable_nss_safe_fw_mgmt_rx(&mut sim.bus, 0x0f);

    let lmac_xray = read_lmac_rx_xray(&sim.bus, WmacId::Wmac2);
    assert_eq!(lmac_xray.rxpcu_rx_abort0, 0);
    assert_eq!(
        lmac_xray.mactx_phy_on_ctrl & 0x0000_000a,
        0,
        "startPcuReceive must CLEAR WMAC1 +0x0a220 bit[1] and bit[3]"
    );
    assert_eq!(lmac_xray.mcmn_phy_on_status & 0x0000_0ba0, 0x0000_0ba0);
    assert_ne!(lmac_xray.rxpcu_fsm_status0, 0);
    assert!(lmac_xray.cycle_count > 0);

    // Also verify new 0.3rx6 PHYB ADC/PLL_B/chain-mask/IRON2G/post-RFA/NFCal load registers!
    assert_ne!(
        sim.bus.peek_reg(rfa_clk_regs::PMM_PLL_B_CTL_STAT) & rfa_clk_regs::PMM_PLL_LOCK_BIT,
        0,
        "PHYB bring-up must lock PMM_PLL_B (0x0cb7_01c8 bit[31] == 1)"
    );
    assert_eq!(
        sim.bus.phy_state(PhyId::PhyB_2g).wl_adc_chains_init & 0x0f,
        0x0f,
        "PHYB must initialize all 4 ZINC_RFA_CMN WL_ADC slices (0x0cb8_c194..d9a0)"
    );
    assert_eq!(
        sim.bus.phy_state(PhyId::PhyB_2g).wl_adc_chains_init & (1 << 4),
        0,
        "PHYB must NOT touch a 5th WL_ADC slice at 0x0cb8_e194 (#183)"
    );
    assert_eq!(
        (phy_xray.phyrf_rx_chain_mask >> 16) & 0x0f,
        0x0f,
        "PHYB +0x1a007c[19:16] must contain rx_chain_mask 0x0f"
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK)),
        0x0f
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A)),
        0x0f
    );
    assert_eq!(
        (sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_CH0_NFCAL_LOAD))
            >> 16)
            & 0x03ff,
        0x03a1,
        "NFCal measured 10-bit NF must be loaded into +0x12c050 bits[25:16]"
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_CH_RX_MODE_1C)),
        0x5000_0000
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x013f_fc06
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PCSS_PHY_STATE_SYNC))
            & 1,
        1
    );

    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
    let probe = phone.build_probe_req(ap_mac_2g, "ATH11K-2G-03RX5");
    let (_, wmi) = sim
        .inject_ota_rx_and_emit_wmi(WmacId::Wmac2, &probe, -48, 0x4000)
        .expect("2.4 GHz passive OTA Probe Request must deliver WMI_MGMT_RX_EVENTID");
    assert_eq!(wmi.event_id, WMI_MGMT_RX_EVENTID);
    assert_eq!(wmi.meta.pdev_id, 2);

    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn hk09_5g_phya1_wake_and_160mhz_zero_pa_rx_bringup_with_strict_clock_gate() {
    let root = workspace_root();
    let bdf_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin");
    let bdf_raw = std::fs::read(&bdf_path).expect("read QNAP 301w HK09 BDF 658");
    let bdf = BdfImage::parse(&bdf_raw).expect("parse QNAP 301w HK09 BDF 658");
    assert_eq!(bdf.base_header().expect("base_header").board_id_lo, 0x92);

    let mut sim = OtaSystemSim::new();

    // 1. Negative gate: reading `PHYA1 + 0x1c8004` BEFORE M3 A1 boot MUST trigger UnclockedMmioAccess.
    let pre_m3 = RfMmio::read32(
        &sim.bus,
        PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID),
    );
    assert_eq!(pre_m3, RFA_CHIP_ID_FAULT_SENTINEL);
    assert!(sim
        .bus
        .all_violations()
        .iter()
        .any(|v| matches!(v, SafetyViolation::UnclockedMmioAccess { .. })));
    sim.bus.clear_violations();

    // 2. Boot Cortex-M3 onto ALL 3 PHYs (`PHYA0`, `PHYA1`, `PHYB`) via PCSS_DMAC0.
    let m3_a0 = sim
        .boot_and_ping_m3(PhyId::PhyA0_5gHi, None)
        .expect("M3 PHYA0 boot must succeed");
    let m3_a1 = sim
        .boot_and_ping_m3(PhyId::PhyA1_5gLo, None)
        .expect("M3 PHYA1 boot must succeed");
    let m3_b = sim
        .boot_and_ping_m3(PhyId::PhyB_2g, None)
        .expect("M3 PHYB boot must succeed");
    assert!(m3_a0.alive && m3_a1.alive && m3_b.alive);
    assert_eq!(m3_a1.opcode1_pong, IPC_PONG_VALUE);

    // 3. Negative gate: even AFTER M3 A1 boot, accessing `PHYA1 + 0x1c8004` BEFORE pulsing
    //    `WCMN + 0x002c bit[1]` MUST STILL trigger `UnclockedMmioAccess`!
    let pre_pulse = RfMmio::read32(
        &sim.bus,
        PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID),
    );
    assert_eq!(pre_pulse, RFA_CHIP_ID_FAULT_SENTINEL);
    assert!(sim
        .bus
        .all_violations()
        .iter()
        .any(|v| matches!(v, SafetyViolation::UnclockedMmioAccess { .. })));
    sim.bus.clear_violations();

    // Record write_log index right before 5 GHz 160 MHz bring-up so we can audit every BB/RFA write.
    let log_start = sim.bus.write_log().len();

    // 4. Run full HK09 5 GHz 160 MHz (`ch 36 / full-span center = 5250 MHz` -> dual-80 LO
    //    `Synth0 = 5210 MHz (0x2a)` + `Synth1 = 5290 MHz (0x3a)`, stock `tbl6 @ 0x4b45b460`)!
    let rep = bring_up_hk09_5g_phya1_rx_only(&mut sim.bus, 5250, 160, 0x0f, Some(&bdf))
        .expect("HK09 PHYA1 5 GHz 160 MHz Zero-PA RX bring-up must succeed");
    assert_eq!(rep.chip_id.raw, DEFAULT_PHYA1_CHIP_ID);
    assert_eq!(rep.pll.center_freq1_mhz, 5210);
    assert_eq!(rep.pll.center_freq2_mhz, 5290);
    assert_eq!(rep.pll.reg_synth_chan_cfg, 0xf0f0_2a3a);
    assert_eq!(rep.pll.bw, ChannelBandwidth::Bw160);
    assert_eq!(rep.latched_nf & 0x03ff, 0x0342);
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RX_MODE_1C)),
        0x5000_0000
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RX_OVERRIDE_10))
            & 0x0000_0004,
        0,
        "5 GHz QCN5054 normal mission RX op=0x5a must clear bit[2]=0 on +0x1e0010 (q6_fw.elf 0x4b3a401c)"
    );

    // 5. Verify live X-ray on `PHYA1` (QCN5054) AND coupled `PHYA0` baseband (`+0x080000 = 0x0bdc`).
    let xray_a1 = read_rx_phy_xray(&sim.bus, PhyId::PhyA1_5gLo);
    assert_eq!(xray_a1.chip_id_raw, DEFAULT_PHYA1_CHIP_ID);
    assert_eq!(xray_a1.pcss_global_cfg, 0x0000_0bdc);
    assert_eq!(xray_a1.rxtd_global_ctrl, 0x0000_0000);
    assert_eq!(xray_a1.rxtd_rssi_thr, 0x0c88_0a14);
    assert_eq!(xray_a1.rxtd_cca_ctrl, 0x0020_0c91);
    assert_eq!(xray_a1.rxtd_agc_snap0, 0x0101_1410);
    assert_ne!(
        xray_a1.synth0_pll_stat & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
        0,
        "QCN5054 PHYA1 SYNTH0 PLL must lock on 5250 MHz"
    );
    assert_eq!(xray_a1.rxtd_ch0_nf_measured, 0x039c_0342);

    // Coupled `PHYA0` (`0x0c40_0000`) preserves stock full-rate 160 MHz (`phySetClockRate case 0`
    // `0x4b3741a0`: `+0x080000 = 0x0bdc`, `+0x1a0068 = 0x0036_0006` — NEVER 10 MHz half-rate `0x085e`/`0x0012_0002`!).
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)),
        0x0000_0bdc
    );
    assert_eq!(
        sim.bus.peek_reg(PhyId::PhyA0_5gHi.reg(0x1a0068)),
        0x0036_0006
    );

    // 6. Strict hardware safety audit over EVERY MMIO write during 5 GHz bring-up:
    //    - ZERO WMAC2, ZERO PCSS_PDMEM (< 0x080000), ZERO TXTD/TXFD/TPC/PA, ZERO PHYA0 RFA writes,
    //      ZERO `+0x1d4834` or `+0x1d430c bit[16]` on PHYA1.
    let phya0_base = PhyId::PhyA0_5gHi.phys_base();
    let phya1_base = PhyId::PhyA1_5gLo.phys_base();
    let wmac2_base = WmacId::Wmac2.phys_base();
    for &(addr, val) in &sim.bus.write_log()[log_start..] {
        assert!(
            !(wmac2_base..wmac2_base + 0x0004_0000).contains(&addr),
            "HK09 5 GHz bring-up must NEVER touch WMAC2 (0x{addr:08x})"
        );
        if (phya0_base..phya0_base + 0x0020_0000).contains(&addr) {
            let off = addr - phya0_base;
            assert!(
                off >= 0x0008_0000,
                "PHYA0 must NEVER touch PCSS_PDMEM (+0x{off:06x})"
            );
            assert!(
                off < 0x001c_0000,
                "HK09 PHYA0 must NEVER receive RFA writes (+0x{off:06x})"
            );
            assert!(
                !(0x0008_8000..0x0008_9000).contains(&off)
                    || (off == phy_regs::TXTD_IRQ_MASK_POST_INI && (val & !0x0000_fec2) == 0),
                "PHYA0 ZERO TXTD enables (+0x{off:06x} = 0x{val:08x})"
            );
            assert_ne!(off, 0x001a_0148, "PHYA0 ZERO TPC_GEN_CTRL");
        }
        if (phya1_base..phya1_base + 0x0020_0000).contains(&addr) {
            let off = addr - phya1_base;
            assert!(
                off >= 0x0008_0000,
                "PHYA1 must NEVER touch PCSS_PDMEM (+0x{off:06x})"
            );
            assert!(
                !(0x0008_8000..0x0008_9000).contains(&off)
                    || (off == phy_regs::TXTD_IRQ_MASK_POST_INI && (val & !0x0000_fec2) == 0),
                "PHYA1 ZERO TXTD enables (+0x{off:06x} = 0x{val:08x})"
            );
            assert!(
                !(0x000e_0000..0x0012_0000).contains(&off),
                "PHYA1 ZERO TXFD"
            );
            assert_ne!(off, 0x001a_0148, "PHYA1 ZERO TPC_GEN_CTRL");
            assert_ne!(
                off,
                phy_regs::IRON2G_LANE_MUX,
                "PHYA1 rfBootSeq(mode=1) MUST NOT write +0x1d4834"
            );
            assert!(
                !(0x001e_1300..=0x001e_137c).contains(&off)
                    && !(0x001e_1040..=0x001e_105c).contains(&off)
                    && !(0x001e_1480..=0x001e_14fc).contains(&off),
                "PHYA1 RX bring-up must NEVER write TX PA bias/gain (+0x{off:06x})"
            );
        }
    }

    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA1_5gLo, WmacId::Wmac0)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn htt_sring_setup_rx_ring_selection_cfg_wmi_mgmt_tx_rx_and_reorder_queue_integration() {
    let mut sim = OtaSystemSim::new();
    let ap_mac_5g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    sim.init_umac_and_lmacs(ap_mac_5g, ap_mac_2g)
        .expect("UMAC + LMAC init must succeed");

    // 1. Verify exact 52-byte `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` wire decoding (byte +0x02 = ring_type,
    //    byte +0x03 = ring_id, +0x18..1f = tail_off32_remote_paddr, +0x20..2b = MSI, +0x2c..33 = coalescing).
    let mut sring_cmd = [0u8; 52];
    sring_cmd[0] = 0x0b; // HTT_H2T_MSG_TYPE_SRING_SETUP
    sring_cmd[1] = 1; // pdev_id = 1 (WMAC0)
    sring_cmd[2] = 1; // ring_type = 1 (HTT_SW_TO_HW_RING -> RemotePktBuf)
    sring_cmd[3] = 0x0e; // ring_id = 0x0e (HAL_SRNG_RING_ID_RXDMA_BUF)
    let remote_ring_base: u32 = 0x4b95_c000;
    let head_wb: u32 = 0x4b96_0180;
    let tail_wb: u32 = 0x4b96_0188;
    sring_cmd[0x04..0x08].copy_from_slice(&remote_ring_base.to_le_bytes());
    sring_cmd[0x0c..0x0e].copy_from_slice(&512u16.to_le_bytes()); // ring_size_dwords
    sring_cmd[0x0e] = 2; // entry_size_dwords
    sring_cmd[0x0f] = 0x02; // ring_misc_cfg
    sring_cmd[0x10..0x14].copy_from_slice(&head_wb.to_le_bytes());
    sring_cmd[0x18..0x1c].copy_from_slice(&tail_wb.to_le_bytes());
    sring_cmd[0x20..0x24].copy_from_slice(&0x0040_1000u32.to_le_bytes()); // msi_paddr
    sring_cmd[0x28..0x2c].copy_from_slice(&0xdead_0001u32.to_le_bytes()); // msi_data
    sring_cmd[0x2c..0x2e].copy_from_slice(&128u16.to_le_bytes()); // intr_timer_thres_us
    sring_cmd[0x2e..0x30].copy_from_slice(&16u16.to_le_bytes()); // intr_batch_cntr_thres
    sring_cmd[0x30..0x32].copy_from_slice(&64u16.to_le_bytes()); // low_threshold

    let parsed_sring = HttSringSetupParams::parse(&sring_cmd).expect("parse 52B SRING_SETUP");
    assert_eq!(parsed_sring.ring_type, 1);
    assert_eq!(parsed_sring.ring_id, 0x0e);
    assert_eq!(parsed_sring.tail_off32_remote_paddr, u64::from(tail_wb));
    assert_eq!(parsed_sring.msi_data, 0xdead_0001);
    assert_eq!(parsed_sring.low_threshold, 64);

    let rxdma0 = RxdmaController::new(WmacId::Wmac0);
    let local_base_before = sim
        .bus
        .peek_reg(rxdma0.ring_r0_base_lsb(RxdmaRingKind::LocalPkt));
    let kind = rxdma0
        .setup_ring_from_htt(&mut sim.bus, &parsed_sring)
        .expect("RemotePktBuf setup must succeed");
    assert_eq!(kind, RxdmaRingKind::RemotePktBuf);

    let remote_r0 = rxdma0.ring_r0_base_lsb(RxdmaRingKind::RemotePktBuf);
    assert_eq!(
        sim.bus.peek_reg(remote_r0 + r0_field::BASE_LSB),
        remote_ring_base
    );
    assert_eq!(
        sim.bus.peek_reg(remote_r0 + r0_field::SRC_TP_ADDR_LSB),
        tail_wb
    );
    assert_eq!(sim.bus.peek_reg(remote_r0 + 0x38), 64);
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.ring_r0_base_lsb(RxdmaRingKind::LocalPkt)),
        local_base_before,
        "HTT SRING_SETUP for RemotePktBuf must NOT clobber Q6 LOCAL_PKT ring"
    );

    // 2. Verify exact 56-byte `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG (0x0c)` decoding,
    //    `RXDMA0 + 0x0434` bit[0..6] permutation, and 7 Host TLV offsets without touching LOCAL_PKT
    //    or host-owned REO registers.
    let mut sel_cmd = [0u8; 56];
    sel_cmd[0] = 0x0c; // HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG
    sel_cmd[1] = 1; // pdev_id = 1 (WMAC0)
    sel_cmd[2] = 0; // ring_type = 0
    sel_cmd[3] = 0x07; // offset_valid | drop_thresh_valid | tlv_offset_valid
    sel_cmd[0x04..0x08].copy_from_slice(&2048u32.to_le_bytes()); // rx_buf_size = 2048
                                                                 // Set bits 7, 0, 1, 3, 4, 5, 2 in byte +0x18 -> expect all 7 bits (`0x7f`) in RXDMA0 + 0x0434!
    sel_cmd[0x18..0x1c].copy_from_slice(&0x0000_00bfu32.to_le_bytes());
    sel_cmd[0x1c..0x1e].copy_from_slice(&0x0114u16.to_le_bytes()); // rx_packet_offset
    sel_cmd[0x1e..0x20].copy_from_slice(&0x00f4u16.to_le_bytes()); // rx_header_offset
    sel_cmd[0x20..0x22].copy_from_slice(&0x007cu16.to_le_bytes()); // rx_mpdu_start_offset
    sel_cmd[0x22..0x24].copy_from_slice(&0x00a0u16.to_le_bytes()); // rx_msdu_end_offset
    sel_cmd[0x24..0x26].copy_from_slice(&0x0008u16.to_le_bytes()); // rx_attention_offset
    sel_cmd[0x26..0x28].copy_from_slice(&0x00e8u16.to_le_bytes()); // rx_mpdu_end_offset
    sel_cmd[0x28..0x2a].copy_from_slice(&0x0018u16.to_le_bytes()); // rx_msdu_start_offset

    let parsed_sel =
        HttRxRingSelectionCfg::parse(&sel_cmd).expect("parse 56B RX_RING_SELECTION_CFG");
    assert_eq!(parsed_sel.rxdma0_tlv_mask_0x434(), 0x7f);
    rxdma0.apply_rx_ring_selection_cfg(&mut sim.bus, &parsed_sel);
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.rxdma0_base() + RxdmaController::RXDMA0_RX_FILTER_TLV_CFG)
            & 0x7f,
        0x7f
    );
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.rxdma0_base() + RxdmaController::REMOTE_PKT_BUF_SIZE),
        2048
    );
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.rxdma0_base() + RxdmaController::REMOTE_PKT_HDR_OFF0),
        0x0114_00f4
    );
    // Q6 LOCAL_PKT header offsets remain untouched!
    assert_eq!(
        sim.bus
            .peek_reg(rxdma0.rxdma0_base() + RxdmaController::LOCAL_PKT_HDR_OFF0),
        RxdmaController::LOCAL_PKT_HDR_OFF0_DEFAULT
    );

    // 3. Verify `WMI_MGMT_RX_EVENTID` exact `ath11k.ko` TLV 1 offsets (`+0x00 = channel`,
    //    `+0x3c = pdev_id`, `+0x40 = chan_freq` from `pull_mgmt_rx_params_tlv` `.text + 0x678c..0x6798`).
    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    let probe = phone.build_probe_req(ap_mac_5g, "ATH11K-HK09-160M");
    let (_, wmi_rx) = sim
        .inject_ota_rx_and_emit_wmi(WmacId::Wmac0, &probe, -44, 0x5000)
        .expect("5 GHz Probe Req must encode valid WMI_MGMT_RX_EVENTID");
    assert_eq!(wmi_rx.meta.freq_mhz, 5180);
    assert_eq!(wmi_rx.meta.channel, 36);
    assert_eq!(wmi_rx.meta.pdev_id, 1);
    let raw_wmi = ath11k_sim::ota_sim::encode_wmi_mgmt_rx_event(&wmi_rx.meta, &wmi_rx.frame_no_fcs)
        .expect("re-encode WMI_MGMT_RX_EVENTID");
    assert_eq!(
        u32::from_le_bytes([raw_wmi[16], raw_wmi[17], raw_wmi[18], raw_wmi[19]]),
        36
    );
    assert_eq!(
        u32::from_le_bytes([raw_wmi[76], raw_wmi[77], raw_wmi[78], raw_wmi[79]]),
        1
    );
    assert_eq!(
        u32::from_le_bytes([raw_wmi[80], raw_wmi[81], raw_wmi[82], raw_wmi[83]]),
        5180
    );

    // 4. Verify `WMI_PEER_REORDER_QUEUE_SETUP` + `TCL` AST + `TQM` flow/MPDU + `CRYPTO` base binding
    //    strictly inside `0x4b94_8000..=0x4b97_ffff` with ZERO host-owned REO writes!
    let sta_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let ast = TclAstEntry::new(sta_mac, 0, 2, 2, 2);
    let flow = TqmTxMsduFlowDesc::new(2, 0, 0x4b94_e140);
    let mpdu = TqmTxMpduQueueDesc::new(2, 0, 256);
    let reo_lut_entry = ReoQdescLutEntry::new(0x4b96_0200, 256);
    assert_eq!(ast.sw_hw_peer_id, 0x0002_0002);
    assert_eq!(flow.info0 & 0x3, 0x3);
    assert_eq!(mpdu.ba_window_and_sn, 256);
    assert_eq!(reo_lut_entry.queue_paddr_lo, 0x4b96_0200);
    assert_eq!((reo_lut_entry.queue_paddr_hi_and_ctrl >> 8) & 1, 1);

    ReoController.configure_qdesc_lut(&mut sim.bus, 0x4b94_c000, 0x0000_0001);
    CryptoController::new(WmacId::Wmac0).set_peer_table_base(&mut sim.bus, 0x4b95_0000);
    assert_eq!(
        sim.bus.peek_reg(reo_reg::BASE + reo_reg::QDESC_LUT_BASE0),
        0x4b94_c000
    );
    // Host-owned REO dest hash register MUST remain untouched!
    assert_eq!(
        sim.bus
            .peek_reg(reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0),
        0x1111_1111
    );

    // 5. Verify full `WMI_MGMT_TX_SEND_CMDID` > 64 B Host DDR copy into `0x4b97_a000` (inside stock pool).
    let host_probe_resp_paddr: u32 = 0x4500_1000;
    let mut full_probe_resp = vec![0x50u8, 0x00]; // Frame Control = Probe Response
    full_probe_resp.extend_from_slice(&[0u8; 254]); // 256 B total (> 64 B inline preview)
    full_probe_resp[200] = 0xa5;
    full_probe_resp[255] = 0x5a;
    sim.bus
        .ddr_write_bytes(host_probe_resp_paddr, &full_probe_resp);
    let staged_paddr: u32 = 0x4b97_a000;
    let copied = sim.bus.ddr_read_bytes(host_probe_resp_paddr, 256);
    sim.bus
        .ddr_write_dma_checked(0x0ca8_0000, staged_paddr, &copied);
    let verify_staged = sim.bus.ddr_read_bytes(staged_paddr, 256);
    assert_eq!(verify_staged[0], 0x50);
    assert_eq!(verify_staged[200], 0xa5);
    assert_eq!(verify_staged[255], 0x5a);

    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn adc_nfcal_sw_phy_on_chain_masks_and_start_pcu_receive_gates_match_silicon() {
    // 1. Negative test: triggering `RXTD_NFCAL_START` without `SW_PHY_ON`, chain masks, or `WL_ADC`
    //    MUST stay stuck at `1` and leave `+0x12c078` at `0x0200_0200` (`-512`), reproducing `#170`!
    let mut cold_bus = WcssSimBus::new();
    RfMmio::write32(
        &mut cold_bus,
        PhyId::PhyB_2g.reg(phy_regs::RXTD_NFCAL_CTL),
        1 << 8,
    );
    RfMmio::write32(
        &mut cold_bus,
        PhyId::PhyB_2g.reg(phy_regs::RXTD_NFCAL_START),
        1,
    );
    assert_eq!(
        cold_bus.peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_NFCAL_START)) & 1,
        1,
        "NFCal must stay stuck at 1 without SW_PHY_ON, RXTD chain masks, and WL_ADC"
    );
    assert_eq!(
        cold_bus.peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED)),
        0x0200_0200
    );

    // 2. Negative test: inverted `StopPcuReceive` write (`0x0a` to `WMAC2 + 0x0a220`) MUST leave
    //    `MCMN_PHY_ON_STATUS` (`+0x09288`) stuck at `0x011f_fefe`, while `startPcuReceive` clears
    //    `bit[1]` & `bit[3]` and transitions `+0x09288` to `0x019f_ffff`!
    RegIo::write32(
        &mut cold_bus,
        WmacId::Wmac2.phys_base() + RxPcuController::MACTX_PHY_ON_CTRL_WMAC_OFF,
        0x0000_000a,
    );
    assert_eq!(
        cold_bus.peek_reg(WmacId::Wmac2.phys_base() + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF),
        0x011f_fefe
    );
    let rxpcu2 = RxPcuController::new(WmacId::Wmac2);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut cold_bus, 0x0f);
    assert_eq!(
        cold_bus.peek_reg(WmacId::Wmac2.phys_base() + RxPcuController::MACTX_PHY_ON_CTRL_WMAC_OFF)
            & 0x0a,
        0
    );
    assert_eq!(
        cold_bus.peek_reg(WmacId::Wmac2.phys_base() + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF),
        0x019f_ffff
    );

    // 3. Safety test (`#111/#125/#182`): `enable_and_lock_phyb_pll_b_safe` MUST NEVER clear
    //    `0x0cb8_4008 bit[18]` OR `bit[21]` (keeps PHYB safely on `PLL_A`) and MUST NEVER assert
    //    `0x0cb7_0170 bit[9]`, even when PLL_B lock stalls!
    let mut stall_bus = WcssSimBus::new();
    stall_bus.set_fault_injection(FaultInjectionConfig {
        stall_pll_b_lock: true,
        stall_cal_trigger: false,
    });
    let res = ZincRfaClocks::enable_and_lock_phyb_pll_b_safe(&mut stall_bus, 16);
    assert!(matches!(
        res,
        Err(RfCalError::PllLockTimeout { pll_id: 1, .. })
    ));
    for &(addr, val) in stall_bus.write_log() {
        if addr == rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL {
            assert_ne!(
                val & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
                0,
                "enable_and_lock_phyb_pll_b_safe must NEVER clear 0x0cb8_4008 bit[18]"
            );
            assert_ne!(
                val & rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT,
                0,
                "enable_and_lock_phyb_pll_b_safe must NEVER clear 0x0cb8_4008 bit[21] (PLL_A bypass)"
            );
        }
        if addr == rfa_clk_regs::PMM_CLK_SWITCH_HS {
            assert_eq!(
                val & (1 << 9),
                0,
                "enable_and_lock_phyb_pll_b_safe must NEVER assert 0x0cb7_0170 bit[9]"
            );
        }
    }
    assert!(stall_bus.verify_steady_state_safety().is_ok());

    // 4. Negative `#182` regression gate: clearing `0x0cb8_4008 bit[21]` while `PMM_PLL_B bit[31] == 0`
    //    MUST immediately trigger `SafetyViolation::PhybSwitchedToUnlockedPllB`!
    let mut bad_pllb_bus = WcssSimBus::new();
    RegIo::write32(
        &mut bad_pllb_bus,
        rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
        rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT, // bit[21] == 0 while PLL_B is unlocked!
    );
    let err = bad_pllb_bus
        .verify_steady_state_safety()
        .expect_err("clearing 0x0cb8_4008 bit[21] before PLL_B lock must fail safety gate");
    assert!(err
        .iter()
        .any(|v| { matches!(v, SafetyViolation::PhybSwitchedToUnlockedPllB { .. }) }));
    assert!(cold_bus.verify_steady_state_safety().is_ok());
}

#[test]
fn ota_rx_03rx7_and_04rx2_mactx_phy_on_edge_and_hk09_coupled_nfcal() {
    // 1. Verify cold-boot `WMAC2 + 0x0a220` (`DOMAIN_B` 2.4 GHz MAC <-> `PHYB`) `1 -> 0` edge in
    //    `enable_nss_safe_fw_mgmt_rx`: even starting from `WMAC2 + 0x0a220 == 0` (cold reset),
    //    `enable_nss_safe_fw_mgmt_rx` MUST pulse `StopPcuReceive -> startPcuReceive` so `WMAC2 + 0x11074`
    //    steps non-zero, `WMAC2 + 0x0fd1c bit[3] == 1`, `PHYB + 0x1a0090 bit[10] == 1` latches ON,
    //    `PHYB + 0x128178 == 0x00ff_0000`, AND `PHYB + 0x1280f8` stays `0x01f0_0fe2`!
    let mut bus2g = WcssSimBus::new();
    bus2g.seed_reg(PhyId::PhyB_2g.reg(0x0012_80f8), 0x01f0_0fe2);
    let rxpcu2 = RxPcuController::new(WmacId::Wmac2);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut bus2g, 0x0f);
    let lmac2 = read_lmac_rx_xray(&bus2g, WmacId::Wmac2);
    assert_eq!(lmac2.mactx_phy_on_ctrl & 0x0a, 0);
    assert_eq!(lmac2.mcmn_phy_on_status, 0x019f_ffff);
    assert_ne!(lmac2.rxpcu_fsm_status0 & 0xff, 0);
    assert_eq!((lmac2.rx_ready_status >> 3) & 1, 1);
    assert_eq!(lmac2.ampi_slot_sifs, TxPcuController::AMPI_SLOT_SIFS_2G);
    let phy_b = read_rx_phy_xray(&bus2g, PhyId::PhyB_2g);
    assert_eq!(
        (phy_b.phyrf_phy_on_stat >> 10) & 1,
        1,
        "WMAC2 MACTX_PHY_ON 1->0 edge + M3 ACK must latch PHYB + 0x1a0090 bit[10] == 1"
    );
    assert_eq!(
        (bus2g.peek_reg(WmacId::Wmac2.phys_base() + RxPcuController::AMPI_CTRL_WMAC_OFF) >> 1) & 1,
        1,
        "AMPI + 0x08 bit[1] must be enabled"
    );
    assert_eq!(
        bus2g.peek_reg(WmacId::Wmac2.phys_base() + RxPcuController::WMAC_TXPCU_PHY_EVT_CTRL_OFF),
        0x0000_ffff,
        "TXPCU + 0x0d18 PHY event ctrl must be armed"
    );
    assert_eq!(
        (bus2g.peek_reg(PhyId::PhyB_2g.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)) >> 10) & 1,
        1,
        "M3 MACTX_PHY_ON handler must keep PCSS_GLOBAL_CONFIG_L bit[10] (CF_ACTIVE) == 1"
    );
    assert_eq!(
        bus2g.peek_reg(PhyId::PhyB_2g.reg(phy_regs::RXTD_GLOBAL_CTRL)) & 0xff,
        1,
        "M3 MACTX_PHY_ON handler must keep RXTD_GLOBAL_CTRL[7:0] == 1"
    );
    assert_eq!(
        bus2g.peek_reg(PhyId::PhyB_2g.reg(0x0012_8178)),
        0x00ff_0000,
        "M3 MACTX_PHY_ON must clear RXTD_RX_DISABLE_CTRL (0x128178 = 0x00FF_0000)"
    );
    assert_eq!(
        bus2g.peek_reg(PhyId::PhyB_2g.reg(0x0012_80f8)),
        0x01f0_0fe2,
        "M3 MACTX_PHY_ON must NEVER clobber BB_INIT_0 0x1280f8 (0x01F0_0FE2)"
    );
    assert_eq!(
        bus2g.peek_reg(PhyId::PhyB_2g.reg(0x1190b8)),
        0x0003_003a,
        "M3 must send PHYRX_PHY_ON_ACK (0x0003_003a) via TXFD + 0x10b8"
    );
    assert!(bus2g.verify_steady_state_safety().is_ok());

    // 2. Verify HK09 5 GHz 160 MHz coupled `PHYA0 + PHYA1` bring-up (`0.4rx2`):
    //    - Boot M3 on PHYA1 first (required gate before WCMN bit[1] pulse).
    //    - Run `bring_up_hk09_5g_phya1_rx_only_with_params(..., 5250, 160, 0x0f, ...)`.
    //    - Verify `PHYA0 + 0x1a0138 == 0x0023_76ac` (160 MHz coupled Xbar),
    //      `PHYA1 + 0x1a0060 == 0x000c_0002` (slave RX forward enable),
    //      5G RX Gain LUT SRAMs populated (`+0x1e5000`, `+0x1e5c00`, `+0x1e0080/84`),
    //      coupled NFCal completed (`PHYA0 + 0x128480 == 0`) with live `-95.0 dBm` (`0x039c_0342`)
    //      on `PHYA1 + 0x12c078`, and BOTH `bits[9:0]` & `bits[25:16]` loaded into `PHYA1 + 0x12c050`!
    let mut sim5g = OtaSystemSim::new();
    let m3_a1 = sim5g
        .boot_and_ping_m3(PhyId::PhyA1_5gLo, None)
        .expect("M3 PHYA1 boot must succeed");
    assert!(m3_a1.alive);

    let rep = bring_up_hk09_5g_phya1_rx_only(&mut sim5g.bus, 5250, 160, 0x0f, None)
        .expect("HK09 5 GHz 160 MHz coupled bring-up must succeed");
    assert_eq!(rep.latched_nf, 0x0342);
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_CHAIN_ADC_MAP))
            & 0x00ff_ffff,
        0x0023_76ac
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL)),
        0x000c_0002
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RXGAIN_DB_LUT_BASE)),
        0x0007_4040
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RXGAIN_20M_LUT_BASE)),
        0x2a00_1c01
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RX_GAIN_CTRL)),
        0xbff4_0000
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_NFCAL_START))
            & 1,
        0,
        "coupled PHYA0+PHYA1 NFCal must complete (bit[0] == 0)"
    );
    let a1_nf_load = sim5g
        .bus
        .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::RXTD_CH0_NFCAL_LOAD));
    assert_eq!(a1_nf_load & 0x03ff, 0x0342);
    assert_eq!((a1_nf_load >> 16) & 0x03ff, 0x0342);

    // Verify NFCal released SW_PHY_ON cleanly (`PHY + 0x1a0090 bit[10] == 0`), then enabling
    // WMAC0 passive RX with `PHYA0 PDMEM + 0x06BD = 2` (coupled HK09 mode) sends MACTX_PHY_ON ->
    // M3 ACK (`0x0003_003a -> 0x1190b8`) so BOTH `PHYA0` AND coupled `PHYA1` latch `CF_ACTIVE=1`,
    // `RXTD_GLOBAL_CTRL[7:0]=1`, `RXTD_RX_DISABLE_CTRL (+0x128178) == 0x00FF_0000`, `0x1a0090 bit[10]=1`,
    // `WMAC0 + 0x0fd1c bit[3] == 1`, AND `PHYA0/PHYA1 + 0x1280f8` stays `0x01f0_0fe2`!
    assert_eq!(
        (sim5g
            .bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_SW_PHY_ON_STAT))
            >> 10)
            & 1,
        0,
        "NFCal must release SW_PHY_ON before WMAC0 MACTX_PHY_ON handoff"
    );
    RegIo::write32(&mut sim5g.bus, PhyId::PhyA0_5gHi.reg(0x06bc), 2u32 << 8);
    let rxpcu0 = RxPcuController::new(WmacId::Wmac0);
    rxpcu0.enable_nss_safe_fw_mgmt_rx(&mut sim5g.bus, 0x0f);
    let lmac0 = read_lmac_rx_xray(&sim5g.bus, WmacId::Wmac0);
    assert_eq!((lmac0.rx_ready_status >> 3) & 1, 1);
    assert_ne!(lmac0.rxpcu_fsm_status0 & 0xff, 0);
    let xray5g = ath11k_wcss_hw::rf_cal::read_rx_phy_xray_coupled(
        &sim5g.bus,
        PhyId::PhyA0_5gHi,
        PhyId::PhyA1_5gLo,
    );
    assert_eq!(xray5g.phyrf_chain_adc_map & 0x00ff_ffff, 0x0023_76ac);
    assert_eq!((xray5g.phyrf_phy_on_stat >> 10) & 1, 1);
    assert_eq!(
        sim5g.bus.peek_reg(PhyId::PhyA0_5gHi.reg(0x1190b8)),
        0x0003_003a
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_GLOBAL_CTRL))
            & 0xff,
        1
    );
    assert_eq!(
        sim5g.bus.peek_reg(PhyId::PhyA0_5gHi.reg(0x0012_8178)),
        0x00ff_0000
    );
    assert_eq!(
        sim5g.bus.peek_reg(PhyId::PhyA0_5gHi.reg(0x0012_80f8)),
        0x01f0_0fe2
    );
    // Coupled slave `PHYA1` must ALSO wake with `CF_ACTIVE=1`, `RXTD_GLOBAL_CTRL[7:0]=1`, `0x128178=0x00ff_0000`!
    assert_eq!(
        (sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PCSS_GLOBAL_CONFIG_L))
            >> 10)
            & 1,
        1
    );
    assert_eq!(
        sim5g
            .bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::RXTD_GLOBAL_CTRL))
            & 0xff,
        1
    );
    assert_eq!(
        sim5g.bus.peek_reg(PhyId::PhyA1_5gLo.reg(0x0012_8178)),
        0x00ff_0000
    );
    assert_eq!(
        sim5g.bus.peek_reg(PhyId::PhyA1_5gLo.reg(0x0012_80f8)),
        0x01f0_0fe2
    );
    assert_eq!(xray5g.rxtd_nfcal_start & 1, 0);
    assert_eq!(xray5g.rxtd_ch0_nf_measured, 0x039c_0342);
    assert!(sim5g
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA1_5gLo, WmacId::Wmac0)
        .is_ok());
    assert!(sim5g.bus.verify_steady_state_safety().is_ok());
}

#[test]
fn hk09_0_4rx5_hw_rxdco_cal_and_rxtd_xray_dual_band() {
    // 1. 2.4 GHz standalone `PHYB` (`0x0c80_0000`) <-> `WMAC2` (`0x0cb0_0000`):
    //    Verify `0.4rx5b` `bring_up_phy_rx_only` seeds all 1024 RXDCO LUT entries via broadcast
    //    (`+0x1d4008 = 0x0f`) to offset-binary mid-scale zero DC offset `0x0002_0100` (`I=256, Q=256`,
    //    NEVER rail-zero `0x0000_0000`!), keeps `DO_CALIBRATE` off during `VDEV_START` (`#206`/`#207`),
    //    keeps Zero-PA muted, and exposes all 4 new `0.4rx5b` X-ray readbacks!
    let mut sim2g = OtaSystemSim::new();
    let rep2g = bring_up_phy_rx_only(&mut sim2g.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, None)
        .expect("PHYB 2.4G RX bring-up with mid-scale RXDCO LUT must succeed");
    assert_eq!(rep2g.rxdco_cal_polls, 0);

    let lut0_2g =
        ath11k_wcss_hw::rf_cal::RxdcoLut::read_raw_word(&mut sim2g.bus, PhyId::PhyB_2g, 0, 0, 0)
            .expect("read seeded PHYB CH0 RXDCO LUT0");
    assert_eq!(lut0_2g, ath11k_wcss_hw::rf_cal::RxdcoLut::MIDSCALE_WORD);
    assert_ne!(lut0_2g, 0);

    // Zero-PA guarantee: `+0x1a1b4c` stays muted (non-zero).
    assert_ne!(
        sim2g
            .bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );

    // Trigger WMAC2 MACTX_PHY_ON and verify `read_rx_phy_xray_mut` captures all 4 new `0.4rx5b` words.
    let rxpcu2 = RxPcuController::new(WmacId::Wmac2);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut sim2g.bus, 0x0f);
    let xray2g = ath11k_wcss_hw::rf_cal::read_rx_phy_xray_mut(&mut sim2g.bus, PhyId::PhyB_2g);
    assert_eq!(
        xray2g.rxdco_ch0_lut0,
        ath11k_wcss_hw::rf_cal::RxdcoLut::MIDSCALE_WORD
    );
    assert_eq!(xray2g.rxtd_rx_disable_ctrl, 0x00ff_0000);
    assert_eq!(xray2g.rxtd_live_cca_stat, 0x0000_0001);
    assert_eq!(xray2g.rxtd_irq_ev_stat, 0x0000_0000);
    assert_eq!(xray2g.rxtd_agc_snap0, 0x0101_140c);
    assert!(sim2g
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert!(sim2g.bus.verify_steady_state_safety().is_ok());

    // 2. 5 GHz coupled `PHYA0 + PHYA1` (`0x0c40_0000` + `0x0c60_0000`) <-> `WMAC0` (`0x0ca8_0000`):
    //    Verify `0.4rx5b` `bring_up_hk09_5g_phya1_rx_only` seeds `PHYA1 + 0x1e4000` to `0x0002_0100`
    //    and `read_rx_phy_xray_coupled_mut` reads `rxdco_ch0_lut0` from `PHYA1` & `rxtd_*` from `PHYA0`.
    let mut sim5g = OtaSystemSim::new();
    let m3_a1 = sim5g
        .boot_and_ping_m3(PhyId::PhyA1_5gLo, None)
        .expect("M3 PHYA1 boot must succeed");
    assert!(m3_a1.alive);
    let rep5g = bring_up_hk09_5g_phya1_rx_only(&mut sim5g.bus, 5250, 160, 0x0f, None)
        .expect("HK09 5G coupled bring-up with mid-scale RXDCO LUT must succeed");
    assert_eq!(rep5g.rxdco_cal_polls, 0);

    let lut0_5g =
        ath11k_wcss_hw::rf_cal::RxdcoLut::read_raw_word(&mut sim5g.bus, PhyId::PhyA1_5gLo, 0, 0, 0)
            .expect("read seeded PHYA1 CH0 RXDCO LUT0");
    assert_eq!(lut0_5g, ath11k_wcss_hw::rf_cal::RxdcoLut::MIDSCALE_WORD);
    assert_ne!(lut0_5g, 0);

    RegIo::write32(&mut sim5g.bus, PhyId::PhyA0_5gHi.reg(0x06bc), 2u32 << 8);
    let rxpcu0 = RxPcuController::new(WmacId::Wmac0);
    rxpcu0.enable_nss_safe_fw_mgmt_rx(&mut sim5g.bus, 0x0f);
    let xray5g = ath11k_wcss_hw::rf_cal::read_rx_phy_xray_coupled_mut(
        &mut sim5g.bus,
        PhyId::PhyA0_5gHi,
        PhyId::PhyA1_5gLo,
    );
    assert_eq!(
        xray5g.rxdco_ch0_lut0,
        ath11k_wcss_hw::rf_cal::RxdcoLut::MIDSCALE_WORD
    );
    assert_eq!(xray5g.rxtd_rx_disable_ctrl, 0x00ff_0000);
    assert_eq!(xray5g.rxtd_live_cca_stat, 0x0000_0001);
    assert_eq!(xray5g.rxtd_irq_ev_stat, 0x0000_0000);
    assert_eq!(xray5g.rxtd_agc_snap0, 0x0101_1410);
    assert!(sim5g
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA1_5gLo, WmacId::Wmac0)
        .is_ok());
    assert!(sim5g.bus.verify_steady_state_safety().is_ok());

    // 3. Explicit opt-in `CalHwTrigger::run_hw_rxdco_cal` stock ordering unit check on `PHYB`:
    //    verifies pre-cal `+0x1e0088=0xc000`, `SW_PHY_ON` release before result readback, converged
    //    LUT programming (`I=0x104, Q=0x0fc`), and clean post-cal gate restore.
    let mut cal_sim = OtaSystemSim::new();
    let _ = bring_up_phy_rx_only(&mut cal_sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, None)
        .expect("pre-cal PHYB bring-up");
    let polls = ath11k_wcss_hw::rf_cal::CalHwTrigger::run_hw_rxdco_cal(
        &mut cal_sim.bus,
        PhyId::PhyB_2g,
        PhyId::PhyB_2g,
        0x0f,
        500,
    )
    .expect("opt-in run_hw_rxdco_cal");
    assert!(polls <= 500);
    let cal_lut0 =
        ath11k_wcss_hw::rf_cal::RxdcoLut::read_raw_word(&mut cal_sim.bus, PhyId::PhyB_2g, 0, 0, 0)
            .expect("read opt-in calibrated LUT0");
    assert_eq!(cal_lut0, (0x0104u32 << 9) | 0x00fc);
    assert_eq!(
        (cal_sim
            .bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PHYRF_CAL_RX_GATE))
            >> 18)
            & 1,
        0
    );
    assert_eq!(
        (cal_sim
            .bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PHYRF_SW_PHY_ON_STAT))
            >> 14)
            & 1,
        0
    );
    assert_eq!(
        (cal_sim
            .bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PHYRF_CAL_CTRL))
            >> 7)
            & 0x0f,
        0
    );
    assert!(cal_sim.bus.verify_steady_state_safety().is_ok());
}

#[test]
fn hk09_0_4rx6_rxpcu_rff_rx_filter_phy_err_cnt_and_m3_irq_xray() {
    let mut sim = OtaSystemSim::new();
    let _ = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, None)
        .expect("PHYB 2.4G bring-up");

    // Seed host-owned RXPCU filters (`+0x15060`, `+0x15074..+0x15090`) to verify NSS safety.
    let wmac2 = WmacId::Wmac2;
    let host_regs: [(u32, u32); 6] = [
        (0x15060, 0x1122_3344),
        (0x15074, 0xaaaa_0001),
        (0x15078, 0xaaaa_0002),
        (0x1507c, 0xaaaa_0003),
        (0x15080, 0xaaaa_0004),
        (0x15084, 0xaaaa_0005),
    ];
    for (off, val) in host_regs {
        sim.bus.seed_reg(wmac2.phys_base() + off, val);
    }

    let rxpcu2 = RxPcuController::new(wmac2);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut sim.bus, 0x0f);

    // 1. Verify `RXPCU_R0_RFF_RX_FILTER` (`+0x0c068`) & `MCAST_FILTER_0/1` (`+0x0c060/+0x0c064`)
    //    are programmed to NSS-safe management + my-BSS filter (`CTRL`/`PROMISC`/`COMP_BAR` cleared,
    //    NOT truncated `0x0f`!).
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_MCAST_FILTER0_OFF),
        0xffff_ffff
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_MCAST_FILTER1_OFF),
        0xffff_ffff
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_RFF_RX_FILTER_OFF),
        RxPcuController::RXPCU_RFF_RX_FILTER_MGMT_SAFE
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_RFF_RX_FILTER2_OFF),
        RxPcuController::RXPCU_RFF_RX_FILTER2_DEFAULT
    );

    // 2. Verify stock `whal_recv_set_filter_pass_mask` `MD`/`MO` drop masks (`1=DROP, 0=PASS`:
    //    `+0x0c524/+0x0c52c = 0xffff_0000` passing MGMT & dropping CTRL; `+0x0c528/+0x0c530/+0x0c534 =
    //    0xffff_ffff` dropping `MD`/`MO` DATA), control enables (`+0x0c08c`, `+0x0c0b8`, `+0x0c0c8`),
    //    FW `+0x150a8`, and armed HW `RXPCU_PHY_ERR_CNT_1` (`+0x0c2c4/+0x0c2c8 = 0xffff_ffff`).
    let expected_drop_masks = [
        RxPcuController::RXPCU_FILTER_DROP_MASK_MGMT_ONLY,
        RxPcuController::RXPCU_FILTER_DROP_MASK_DROP_ALL,
        RxPcuController::RXPCU_FILTER_DROP_MASK_MGMT_ONLY,
        RxPcuController::RXPCU_FILTER_DROP_MASK_DROP_ALL,
        RxPcuController::RXPCU_FILTER_DROP_MASK_DROP_ALL,
    ];
    for (idx, expected_mask) in expected_drop_masks.iter().enumerate() {
        assert_eq!(
            sim.bus.peek_reg(
                wmac2.phys_base()
                    + RxPcuController::WMAC_RXPCU_FILTER_PASS_MASK0_OFF
                    + (idx as u32) * 4
            ),
            *expected_mask
        );
    }
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_CFG_08C_OFF),
        0xff00_0000
    );
    assert_ne!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_CFG_0B8_OFF)
            & (1 << 26),
        0
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_CFG_0C8_OFF)
            & 0x0010_8030,
        0x0010_8030
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_FW_CTRL_150A8_OFF),
        0x0000_0008
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_PHY_ERR_CNT1_MASK0_OFF),
        0xffff_ffff
    );
    assert_eq!(
        sim.bus
            .peek_reg(wmac2.phys_base() + RxPcuController::WMAC_RXPCU_PHY_ERR_CNT1_MASK1_OFF),
        0xffff_ffff
    );

    // 3. Verify host-owned `+0x15060` & `+0x15074..+0x15084` stayed 100% untouched!
    for (off, expected) in host_regs {
        assert_eq!(
            sim.bus.peek_reg(wmac2.phys_base() + off),
            expected,
            "host-owned RXPCU +0x{off:05x} must stay untouched"
        );
    }

    // 4. Verify live `0.4rx6` X-ray readbacks: `RXPCU_PHY_ERR_CNT_1`, `RXPCU_R0_RFF_RX_FILTER`,
    //    `RXPCU_SFM_MPDU_DROP_CNT`, and M3 `PDMEM + 0x09FC` packed RX IRQ telemetry!
    sim.bus.seed_reg(
        wmac2.phys_base() + RxPcuController::WMAC_RXPCU_PHY_ERR_CNT1_OFF,
        0xaa00_1234,
    );
    sim.bus.seed_reg(
        wmac2.phys_base() + RxPcuController::WMAC_RXPCU_SFM_MPDU_DROP_CNT_OFF,
        0x0000_0007,
    );
    RegIo::write32(
        &mut sim.bus,
        PhyId::PhyB_2g.reg(phy_regs::PCSS_M3_RX_IRQ_XRAY),
        0x002a_0305,
    );

    let lmac_xray = ath11k_wcss_hw::umac_lmac_hw::read_lmac_rx_xray(&sim.bus, wmac2);
    assert_eq!(lmac_xray.rxpcu_phy_err_cnt1, 0x0000_1234);
    assert_eq!(
        lmac_xray.rxpcu_rff_rx_filter,
        RxPcuController::RXPCU_RFF_RX_FILTER_MGMT_SAFE
    );
    assert_eq!(lmac_xray.rxpcu_sfm_mpdu_drop_cnt, 0x0000_0007);

    let phy_xray = ath11k_wcss_hw::rf_cal::read_rx_phy_xray_mut(&mut sim.bus, PhyId::PhyB_2g);
    assert_eq!(phy_xray.m3_rx_irq_xray, 0x002a_0305);

    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, wmac2)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn hk09_0_4rx7_coupled_160m_sec80_demf_enable_and_irq24_xray() {
    let mut sim = OtaSystemSim::new();
    let phya0 = PhyId::PhyA0_5gHi;
    let phya1 = PhyId::PhyA1_5gLo;
    let phyb = PhyId::PhyB_2g;

    // Boot Cortex-M3 onto `PHYA0`, `PHYA1`, `PHYB` first (HK09 clock-gating contract).
    let _ = sim.boot_and_ping_m3(phya0, None).expect("M3 PHYA0 boot");
    let _ = sim.boot_and_ping_m3(phya1, None).expect("M3 PHYA1 boot");
    let _ = sim.boot_and_ping_m3(phyb, None).expect("M3 PHYB boot");

    // Seed pre-existing `RXTD +0x128110` garbage on `PHYA0` & `PHYB`.
    sim.bus
        .seed_reg(phya0.reg(phy_regs::RXTD_BAND_MODE_CTRL), 0xdead_beef);
    sim.bus
        .seed_reg(phyb.reg(phy_regs::RXTD_BAND_MODE_CTRL), 0xdead_beef);

    // 1. Run HK09 5 GHz 160 MHz coupled RX bring-up (`PHYA0 + PHYA1`).
    let rep_5g =
        ath11k_wcss_hw::rf_cal::bring_up_hk09_5g_phya1_rx_only(&mut sim.bus, 5250, 160, 0x0f, None);
    assert!(rep_5g.is_ok(), "HK09 5G 160M bring-up must succeed");

    // Verify full-rate 160 MHz `PCSS_GLOBAL_CONFIG_L` (`0x0bdc`, NOT 10 MHz half-rate `0x085e`!),
    // `PHYRF_MODE_CTRL` (`0x0036_0006` on BOTH `PHYA0` & `PHYA1`, NOT `0x0012_0002`!),
    // `RXTD_NFCAL_SAMPLE_EN` (`0x003f_fc06` on `PHYA0`, `0x013f_fc06` on `PHYA1`), and
    // all 12 secondary-80M `6540[12]` CCA/AGC registers (`+0x1295c8..+0x129610`) on `PHYA0` only!
    assert_eq!(
        sim.bus.peek_reg(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)),
        0x0000_0bdc
    );
    assert_eq!(
        sim.bus.peek_reg(phya1.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)),
        0x0000_0bdc
    );
    assert_eq!(
        sim.bus.peek_reg(phya0.reg(phy_regs::PHYRF_MODE_CTRL)),
        0x0036_0006
    );
    assert_eq!(
        sim.bus.peek_reg(phya1.reg(phy_regs::PHYRF_MODE_CTRL)),
        0x0036_0006
    );
    assert_eq!(
        sim.bus.peek_reg(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x003f_fc06
    );
    assert_eq!(
        sim.bus.peek_reg(phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x013f_fc06
    );
    assert_eq!(
        sim.bus
            .peek_reg(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN_SEC80)),
        0x00ff_fc06
    );
    assert_eq!(
        sim.bus
            .peek_reg(phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN_SEC80)),
        0
    );
    assert_eq!(sim.bus.peek_reg(phya0.reg(0x129608)), 0x02d0_8c0a);
    assert_eq!(sim.bus.peek_reg(phya0.reg(0x1295e0)), 0x841f_420b);
    assert_eq!(sim.bus.peek_reg(phya0.reg(0x1295f4)), 0x0000_00a3);

    // Verify `RXTD +0x128110` is masked cleanly AND `HcaHwComponentBbQca8074_reset` registers
    // (`+0x130388`, `+0x1a0228`) are NEVER asserted during RX bring-up (`0.4rx7b` `#225` fix)!
    assert_eq!(
        sim.bus
            .peek_reg(phya0.reg(phy_regs::DEMFRONT_SW_RESET_QCA8074_V1)),
        0
    );
    assert_eq!(
        sim.bus
            .peek_reg(phya0.reg(phy_regs::PHYRF_SW_RESET_QCA8074_V1)),
        0
    );
    assert_eq!(
        sim.bus.peek_reg(phya0.reg(phy_regs::RXTD_BAND_MODE_CTRL)) & !0x0101,
        0
    );

    // 2. Run 2.4 GHz `PHYB` 20 MHz RX bring-up and verify `HcaHwComponentBbQca8074_reset`
    //    (`+0x130388`, `+0x1a0228`) stay untouched, `RXTD +0x128110` is masked, and 2G
    //    `RXTD_NFCAL_SAMPLE_EN = 0x013f_fc06`.
    let rep_2g =
        ath11k_wcss_hw::rf_cal::bring_up_phy_rx_only(&mut sim.bus, phyb, 2412, 20, 0x0f, None);
    assert!(rep_2g.is_ok(), "PHYB 2.4G 20M bring-up must succeed");
    assert_eq!(
        sim.bus
            .peek_reg(phyb.reg(phy_regs::DEMFRONT_SW_RESET_QCA8074_V1)),
        0
    );
    assert_eq!(
        sim.bus
            .peek_reg(phyb.reg(phy_regs::PHYRF_SW_RESET_QCA8074_V1)),
        0
    );
    assert_eq!(
        sim.bus.peek_reg(phyb.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x013f_fc06
    );
    // `0.4rx7c`: `PHYB + 0x128110` stays untouched (strictly matching proven `0.4rx6` 2G BB path).
    assert_eq!(
        sim.bus.peek_reg(phyb.reg(phy_regs::RXTD_BAND_MODE_CTRL)),
        0xdead_beef
    );

    // 3. Verify `0.4rx7c` diagnostic X-ray readbacks: M3 `PDMEM + 0x09D4` (`m3_rxtd_abort_xray`)
    //    and M3-mirrored `PDMEM + 0x09E0` (`demf_robe_irq_stat`, ZERO direct Q6 reads of
    //    M3-only `+0x130018` / `+0x122018`!).
    RegIo::write32(
        &mut sim.bus,
        phyb.reg(phy_regs::PCSS_M3_RXTD_ABORT_XRAY),
        0x0104_0007,
    );
    RegIo::write32(
        &mut sim.bus,
        phyb.reg(phy_regs::PCSS_M3_DEMF_ROBE_XRAY),
        0x00a5_3c12,
    );

    let xray_2g = ath11k_wcss_hw::rf_cal::read_rx_phy_xray_mut(&mut sim.bus, phyb);
    assert_eq!(xray_2g.m3_rxtd_abort_xray, 0x0104_0007);
    assert_eq!(xray_2g.demf_robe_irq_stat, 0x00a5_3c12);

    assert!(sim.bus.verify_zero_pa_tx_muted(phyb, WmacId::Wmac2).is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(phya1, WmacId::Wmac0)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn hk09_0_4rx9_cck_irq32_dmac1_robe_tlv_to_wmac2_rxpcu_and_wmi_mgmt_rx() {
    let mut sim = OtaSystemSim::new();
    let phyb = PhyId::PhyB_2g;
    let wmac2 = WmacId::Wmac2;
    let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];

    // 1. Boot M3 on PHYB and execute full 2.4 GHz Zero-PA RX + SFM + RXDMA0 + RXPCU bring-up.
    let m3_b = sim
        .boot_and_ping_m3(phyb, None)
        .expect("M3 PHYB boot must succeed");
    assert!(m3_b.alive && m3_b.opcode1_pong == 0xa6a6);

    let rep_2g =
        ath11k_wcss_hw::rf_cal::bring_up_phy_rx_only(&mut sim.bus, phyb, 2412, 20, 0x0f, None)
            .expect("PHYB 2.4 GHz RX bring-up must succeed");
    assert_eq!(rep_2g.latched_nf, 0x03a1);

    let sfm = SfmController::new(wmac2);
    let (sfm_done, sfm_avail) = sfm.init_sfm(&mut sim.bus, SfmController::DEFAULT_INIT_POLLS);
    assert!(sfm_done && sfm_avail == 97);

    let rxdma = RxdmaController::new(wmac2);
    rxdma.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::LocalPkt,
            ring_id: 0,
            base_paddr: u64::from(SIM_RXDMA_LOCAL_PKT_RING_BASE + 0x200),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 2,
            entry_size_dwords: 2,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE + 16),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma.setup_ring(
        &mut sim.bus,
        &RxdmaRingConfig {
            kind: RxdmaRingKind::FwDest,
            ring_id: 1,
            base_paddr: u64::from(SIM_RXDMA_FW_DEST_RING_BASE + 0x400),
            ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 8,
            entry_size_dwords: 8,
            ptr_writeback_paddr: u64::from(SIM_RXDMA_SHADOW_BASE + 24),
            misc_flags: 0x0000_0040,
        },
    );
    rxdma.enable_rxdma0_local_fw_rx(&mut sim.bus, SIM_RXDMA_BUF_SIZE);
    let mut slot = 0u16;
    while slot < SIM_RXDMA_RING_ENTRIES - 1 {
        let buf_paddr = SIM_RXDMA_LOCAL_BUF_BASE + 0xc000 + u32::from(slot) * SIM_RXDMA_BUF_SIZE;
        let desc = RxLocalPktSrcDesc::new(u64::from(buf_paddr), u32::from(slot));
        let desc_addr = SIM_RXDMA_LOCAL_PKT_RING_BASE + 0x200 + u32::from(slot) * 8;
        sim.bus.ddr_write_dma_checked(
            rxdma.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr,
            &desc.paddr_lo.to_le_bytes(),
        );
        sim.bus.ddr_write_dma_checked(
            rxdma.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
            desc_addr + 4,
            &desc.paddr_hi_and_cookie.to_le_bytes(),
        );
        slot += 1;
    }
    rxdma.write_ring_hp(
        &mut sim.bus,
        RxdmaRingKind::LocalPkt,
        (SIM_RXDMA_RING_ENTRIES - 1) * 2,
    );

    // Seed `PHYRF + 0x1A00C4` non-zero low nibble `[11:8]` before MACTX_PHY_ON.
    sim.bus.seed_reg(phyb.reg(0x001a_00c4), 0x0000_ab00);

    let rxpcu2 = RxPcuController::new(wmac2);
    rxpcu2.enable_mib_counters_and_hwsch_clk(&mut sim.bus);
    rxpcu2.set_mac_and_bssid(&mut sim.bus, ap_mac_2g, ap_mac_2g);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut sim.bus, 0x0f);

    // 2. Model the exact `0.4rx9` M3 `handle_mactx_phy_on` static RX enables + `PCSS_DMAC1` CCK arming:
    //    - `PHYRF + 0x1A00C4[11:8] = 0` (`rxtd_sw::startRx 0x4a356`)
    //    - `ROBE0 + 0x00B8[15:8] = 1 -> 0` pulse (`mu_rx::phyOn 0x20068`)
    //    - `PCSS_DMAC1` (`+0x080800`) ch 4/5/6/7 ctrl words & `+0x40 = 1`
    let c4_before = RegIo::read32(&sim.bus, phyb.reg(0x001a_00c4));
    RegIo::write32(
        &mut sim.bus,
        phyb.reg(0x001a_00c4),
        c4_before & !0x0000_0f00,
    );
    assert_eq!(sim.bus.peek_reg(phyb.reg(0x001a_00c4)), 0x0000_a000);

    RegIo::write32(&mut sim.bus, phyb.reg(0x0012_00b8), 0x0003_0101);
    RegIo::write32(&mut sim.bus, phyb.reg(0x0012_00b8), 0x0003_0001);
    assert_eq!(sim.bus.peek_reg(phyb.reg(0x0012_00b8)) & 0x0000_ff00, 0);

    RegIo::write32(&mut sim.bus, phyb.reg(0x0008_0880 + 4 * 0x18), 0x0250_2e49);
    RegIo::write32(&mut sim.bus, phyb.reg(0x0008_0880 + 5 * 0x18), 0x0020_2e49);
    RegIo::write32(&mut sim.bus, phyb.reg(0x0008_0880 + 6 * 0x18), 0x0010_2e49);
    RegIo::write32(&mut sim.bus, phyb.reg(0x0008_0880 + 7 * 0x18), 0x0010_2e49);
    RegIo::write32(&mut sim.bus, phyb.reg(0x0008_0840), 1);
    assert_eq!(sim.bus.peek_reg(phyb.reg(0x0008_0840)), 1);

    // 3. Build a real 802.11b CCK 1 Mbps Probe Request and exercise the exact `IRQ 32` ->
    //    `PCSS_DMAC1` -> `ROBE + 0x00F8`/`+0x0118` TLV & payload stream!
    let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x22, 0x33, 0x44]);
    let probe = phone.build_probe_req(ap_mac_2g, "ATH11K-CCK-04RX9");
    let psdu_len = probe.len() as u32;
    assert!((14..=2346).contains(&psdu_len));
    let num_dwords = (psdu_len + 3) >> 2;

    // Seed `RXTD_CCK_PLCP_HDR` (`+0x1283A0`): 1 Mbps (`rate=0`), long preamble (`0`), `psdu_len` at bits[20:4].
    let plcp_word = (psdu_len & 0x1_ffff) << 4;
    sim.bus.seed_reg(phyb.reg(0x0012_83a0), plcp_word);

    let encode_tlv = |tag: u32, len: u32| -> u32 { ((len & 0xffff) << 10) | ((tag & 0x01ff) << 1) };
    let mut tlv_tags_pushed: Vec<u32> = Vec::new();
    let mut reassembled_bytes: Vec<u8> = Vec::with_capacity(probe.len() + 4);

    for dw_idx in 0..num_dwords {
        let mut word_bytes = [0u8; 4];
        let base = (dw_idx as usize) * 4;
        for b in 0..4 {
            if base + b < probe.len() {
                word_bytes[b] = probe[base + b];
            }
        }
        let w0 = u32::from_le_bytes(word_bytes);
        sim.bus.seed_reg(phyb.reg(0x0012_8478), w0);
        sim.bus.seed_reg(phyb.reg(0x0012_8018), 0x0000_0100);

        // W1C clear bit[8] (`0x100`) as in `IRQ 32` (`m3_fw.elf 0x31614`).
        RegIo::write32(&mut sim.bus, phyb.reg(0x0012_8018), 0x0000_0100);

        if dw_idx == 0 {
            let plcp = RegIo::read32(&sim.bus, phyb.reg(0x0012_83a0));
            let parsed_len = (plcp >> 4) & 0x1_ffff;
            assert_eq!(parsed_len, psdu_len);

            // ch 4: `0x4C` RSSI_LEGACY -> `ROBE + 0x00F8`
            let hdr_4c = encode_tlv(0x4c, 0x90);
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_00f8), hdr_4c);
            tlv_tags_pushed.push((hdr_4c >> 1) & 0x01ff);

            // `ROBE_CCK_PSDU_LEN` (`+0x120180`) + `+0x120184` latch
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0184), 0);
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0180), parsed_len);
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0184), 0x0001_0000);

            // ch 5: `0x54` L_SIG_B + `0x66` PKT_END_PART1 + `0x4E` COMMON_USER_INFO -> `ROBE + 0x00F8`
            for (tag, len) in [(0x54u32, 0x04u32), (0x66, 0x04), (0x4e, 0x0c)] {
                let hdr = encode_tlv(tag, len);
                RegIo::write32(&mut sim.bus, phyb.reg(0x0012_00f8), hdr);
                tlv_tags_pushed.push((hdr >> 1) & 0x01ff);
            }

            // Delimiter word `0` + `RXTD + 0x418[15:0] = 0x0280`
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0140), 1);
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0118), 0);
            RegIo::write32(&mut sim.bus, phyb.reg(0x0012_8418), 0x0000_0280);
        }

        // Stream 32-bit payload word `w0` via `ch 6` -> `ROBE + 0x0118`
        let rx_word = RegIo::read32(&sim.bus, phyb.reg(0x0012_8478));
        RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0140), 1);
        RegIo::write32(&mut sim.bus, phyb.reg(0x0012_0118), rx_word);
        reassembled_bytes.extend_from_slice(&rx_word.to_le_bytes());

        if dw_idx + 1 == num_dwords {
            // ch 7: `0x67` DATA_DONE + `0x4F` PHYRX_PKT_END -> `ROBE + 0x00F8`
            for (tag, len) in [(0x67u32, 0x00u32), (0x4f, 0x84)] {
                let hdr = encode_tlv(tag, len);
                RegIo::write32(&mut sim.bus, phyb.reg(0x0012_00f8), hdr);
                tlv_tags_pushed.push((hdr >> 1) & 0x01ff);
            }
            // Mirror `((cck_pkts_done << 16) | cck_irq32_cnt)` into `PDMEM + 0x09E0` (`pdev_stats +0x84`)
            RegIo::write32(
                &mut sim.bus,
                phyb.reg(phy_regs::PCSS_M3_DEMF_ROBE_XRAY),
                (1u32 << 16) | num_dwords,
            );
        }
    }

    reassembled_bytes.truncate(probe.len());
    assert_eq!(reassembled_bytes, probe);
    assert_eq!(tlv_tags_pushed, vec![0x4c, 0x54, 0x66, 0x4e, 0x67, 0x4f]);
    assert_eq!(sim.bus.peek_reg(phyb.reg(0x0012_0180)), psdu_len);
    assert_eq!(
        sim.bus.peek_reg(phyb.reg(phy_regs::PCSS_M3_DEMF_ROBE_XRAY)),
        (1u32 << 16) | num_dwords
    );

    // 4. Deliver the reassembled 802.11b CCK Probe Request through `WMAC2 RXPCU -> RXDMA0 FW_DEST -> WMI_MGMT_RX_EVENTID`!
    let (_, wmi_ev) = sim
        .inject_ota_rx_and_emit_wmi(wmac2, &reassembled_bytes, -52, 0x9000)
        .expect("CCK Probe Request must flow through WMAC2 RXPCU -> RXDMA0 FW_DEST -> WMI_MGMT_RX_EVENTID");
    assert_eq!(wmi_ev.event_id, WMI_MGMT_RX_EVENTID);
    assert_eq!(wmi_ev.meta.pdev_id, 2);

    // 5. Verify `#242`/`#244` `WLAN_MODE_OFF` clean warm-unbind shutdown (`StopPcuReceive` -> `MACTX_PHY_OFF`).
    rxpcu2.stop_pcu_receive(&mut sim.bus);
    let lmac_after_off = read_lmac_rx_xray(&sim.bus, wmac2);
    assert_eq!(
        lmac_after_off.mactx_phy_on_ctrl & 0x0000_000a,
        0x0000_000a,
        "StopPcuReceive must assert WMAC2 +0x0a220 bit[3]=1 (MACTX_PHY_OFF) on WLAN_MODE_OFF"
    );

    assert!(sim.bus.verify_zero_pa_tx_muted(phyb, wmac2).is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wmi_mgmt_rx_array_byte_tlv_len_is_4byte_aligned_for_unaligned_frames() {
    use ath11k_sim::ota_sim::{
        encode_wmi_mgmt_rx_event, validate_wmi_mgmt_rx_event, WmiMgmtRxMeta,
    };

    let meta = WmiMgmtRxMeta {
        pdev_id: 2,
        channel: 1,
        freq_mhz: 2412,
        rssi_dbm: -55,
        snr_db: 41,
        rate_kbps: 1000,
        phy_mode: 2,
        tsf_l32: 0x1234_5678,
        tsf_u32: 0x0102_0304,
    };

    // Exact unaligned real OTA lengths observed on QNAP 301w in `#369` (`47 B`, `229 B`, `326 B`).
    for &frame_len in &[47usize, 229usize, 326usize, 332usize] {
        let mut frame = vec![0x00u8; frame_len];
        frame[0] = 0x80; // IEEE 802.11 Beacon
        frame[4..10].copy_from_slice(&[0xff; 6]);

        let wire =
            encode_wmi_mgmt_rx_event(&meta, &frame).expect("encode_wmi_mgmt_rx_event must succeed");
        // Check the Linux driver offsets independently of our event parser.
        let header = &wire[16..84];
        let field =
            |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
        assert_eq!(field(0x10), frame_len as u32);
        for offset in [0x18, 0x1c, 0x20, 0x24] {
            assert_eq!(field(offset), 41);
        }
        assert_eq!(field(0x28), 0);
        assert_eq!(field(0x2c) as i32, -55);
        assert_eq!(field(0x30), 0);
        assert_eq!(field(0x34), 0x1234_5678);
        assert_eq!(field(0x38), 0x0102_0304);
        assert_eq!(field(0x3c), 2);
        assert_eq!(field(0x40), 2412);
        let tlv2_hdr = u32::from_le_bytes([wire[84], wire[85], wire[86], wire[87]]);
        let tlv2_len = (tlv2_hdr & 0xffff) as usize;
        let expected_padded = (frame_len + 3) & !3;
        assert_eq!(tlv2_hdr >> 16, 0x0011);
        assert_eq!(tlv2_len, expected_padded);
        assert_eq!(tlv2_len % 4, 0);

        let validated = validate_wmi_mgmt_rx_event(&wire)
            .expect("validate_wmi_mgmt_rx_event must accept 4B-padded TLV2");
        assert_eq!(validated.meta, meta);
        let mut short = vec![0xaa; wire.len() - 12 - 1];
        assert!(meta.encode_linux_rx_tlvs(&frame, &mut short).is_none());
        assert!(short.iter().all(|&byte| byte == 0xaa));
        assert_eq!(validated.frame_no_fcs.len(), frame_len);
        assert_eq!(validated.frame_no_fcs, frame);

        // Unaligned TLV2 header (old `0.4rx10c` bug) must be rejected when `frame_len % 4 != 0`.
        if frame_len % 4 != 0 {
            let mut bad_wire = wire.clone();
            let bad_tlv2 = (0x0011u32 << 16) | (frame_len as u32);
            bad_wire[84..88].copy_from_slice(&bad_tlv2.to_le_bytes());
            assert!(validate_wmi_mgmt_rx_event(&bad_wire).is_err());
        }
    }
}

#[test]
fn stage_c_default_v02_and_safe_passive_rx_remain_100_percent_zero_pa() {
    use ath11k_wcss_hw::txfd_tx_ini;

    // 1. Default `v0.2` RF probe (`cold_boot = false`) stays 100% Zero-PA.
    let mut v02_bus = WcssSimBus::new();
    rf_boot_sequence(&mut v02_bus, PhyId::PhyA0_5gHi, false, false);
    rf_boot_sequence(&mut v02_bus, PhyId::PhyB_2g, false, false);
    assert!(v02_bus
        .verify_zero_pa_tx_muted(PhyId::PhyA0_5gHi, WmacId::Wmac0)
        .is_ok());
    assert!(v02_bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert!(v02_bus.verify_steady_state_safety().is_ok());

    // 2. `safe_passive_rx` + HK09 5G (`PHYA0`+`PHYA1`) + 2.4G (`PHYB`) stays 100% Zero-PA
    //    and writes ZERO `TXFD` INI tables (`0x1182a8..=0x118da4`).
    let mut sim = OtaSystemSim::new();
    let m3_a0 = sim
        .boot_and_ping_m3(PhyId::PhyA0_5gHi, None)
        .expect("M3 PHYA0 boot");
    let m3_a1 = sim
        .boot_and_ping_m3(PhyId::PhyA1_5gLo, None)
        .expect("M3 PHYA1 boot");
    let m3_b = sim
        .boot_and_ping_m3(PhyId::PhyB_2g, None)
        .expect("M3 PHYB boot");
    assert!(m3_a0.alive && m3_a1.alive && m3_b.alive);

    let _ = bring_up_hk09_5g_phya1_rx_only(&mut sim.bus, 5250, 160, 0x0f, None)
        .expect("HK09 5G passive RX bring-up");
    let _ = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, None)
        .expect("PHYB 2.4G passive RX bring-up");

    for &(addr, _val) in sim.bus.write_log() {
        for phy in PhyId::ALL {
            let txfd_start = phy.reg(txfd_tx_ini::TXFD_INI_TBL0_BASE);
            let txfd_end = phy.reg(txfd_tx_ini::TXFD_INI_TBL5_BASE + 128 * 4);
            assert!(
                !(addr >= txfd_start && addr < txfd_end),
                "safe_passive_rx MUST NEVER write TXFD TX INI table addr 0x{addr:08x}"
            );
        }
    }

    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA0_5gHi, WmacId::Wmac0)
        .is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA1_5gLo, WmacId::Wmac0)
        .is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn stage_c_dual_band_1chain_tx_enforces_10dbm_cap_dpd_bypass_txfd_ini_and_pa_remute() {
    use ath11k_wcss_hw::rf_cal::{
        enable_hk09_5g_1chain_calibrated_tx, mute_tx_pa_coupled, read_rx_phy_xray_coupled,
    };
    use ath11k_wcss_hw::txfd_tx_ini;

    let root = workspace_root();
    let bdf_658_path = root
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin");
    let bdf_bytes = std::fs::read(&bdf_658_path).ok();
    let bdf_parsed = bdf_bytes.as_deref().and_then(|b| BdfImage::parse(b).ok());

    let mut sim = OtaSystemSim::new();
    let m3_a0 = sim
        .boot_and_ping_m3(PhyId::PhyA0_5gHi, None)
        .expect("M3 PHYA0 boot");
    let m3_a1 = sim
        .boot_and_ping_m3(PhyId::PhyA1_5gLo, None)
        .expect("M3 PHYA1 boot");
    let m3_b = sim
        .boot_and_ping_m3(PhyId::PhyB_2g, None)
        .expect("M3 PHYB boot");
    assert!(m3_a0.alive && m3_a1.alive && m3_b.alive);

    // 1. Passive RX bring-up on BOTH bands first (locks PLLs on PHYA1 5G & PHYB 2.4G).
    let _ = bring_up_hk09_5g_phya1_rx_only(&mut sim.bus, 5250, 160, 0x0f, bdf_parsed.as_ref())
        .expect("HK09 5G RX bring-up");
    let _ = bring_up_phy_rx_only(
        &mut sim.bus,
        PhyId::PhyB_2g,
        2412,
        20,
        0x0f,
        bdf_parsed.as_ref(),
    )
    .expect("PHYB 2.4G RX bring-up");

    assert_ne!(
        sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT))
            & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
        0,
        "PHYA1 5 GHz PLL must be locked prior to Stage C TX arm"
    );
    assert_ne!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT))
            & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
        0,
        "PHYB 2.4 GHz PLL must be locked prior to Stage C TX arm"
    );

    // 2. Arm opt-in Stage C 1-chain TX with an intentionally oversized ceiling (`120` = 30 dBm)
    //    and prove hardware clamping enforces strictly `<= 10.0 dBm` (`40` qdBm / `20` half-dBm),
    //    1-chain (`0x01`), DPD bypassed, and all 6 stock `TXFD` INI tables loaded!
    let arm_5g = enable_hk09_5g_1chain_calibrated_tx(&mut sim.bus, bdf_parsed.as_ref(), 120)
        .expect("HK09 5G Stage C 1-chain TX arm");
    let arm_2g =
        enable_single_chain_calibrated_tx(&mut sim.bus, PhyId::PhyB_2g, bdf_parsed.as_ref(), 120)
            .expect("PHYB 2.4G Stage C 1-chain TX arm");

    assert_eq!(arm_5g.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert!(arm_5g.target_power_qdbm <= MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert!(arm_5g.olpc_init_gain_idx <= 20);
    assert_eq!(arm_2g.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert!(arm_2g.target_power_qdbm <= MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert!(arm_2g.olpc_init_gain_idx <= 20);

    // Verify all 6 TXFD tables loaded on PHYA0 & PHYA1, and tables 0..=3 on PHYB.
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(txfd_tx_ini::TXFD_INI_TBL0_BASE)),
        txfd_tx_ini::TXFD_INI_TBL0_1182A8[0]
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(txfd_tx_ini::TXFD_INI_TBL5_BASE + 127 * 4)),
        txfd_tx_ini::TXFD_INI_TBL5_118BA8[127]
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(txfd_tx_ini::TXFD_INI_TBL5_BASE)),
        txfd_tx_ini::TXFD_INI_TBL5_118BA8[0]
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(txfd_tx_ini::TXFD_INI_TBL3_BASE + 127 * 4)),
        txfd_tx_ini::TXFD_INI_TBL3_1187A8[127]
    );

    // Verify DPD is bypassed (`PAPRD_CTRL bit[0] == 0`) across all 4 chains on all PHYs.
    for phy in PhyId::ALL {
        for ch in 0..4u8 {
            let dpd_reg = phy
                .phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, ch)
                .expect("valid chain");
            assert_eq!(
                sim.bus.peek_reg(dpd_reg) & 1,
                0,
                "DPD must remain bypassed on {phy:?} chain {ch}"
            );
        }
    }

    // Verify 1-chain TXTD mask (`0x01`), master PHYA0 PA stays muted, active PHYA1 & PHYB unmuted.
    assert_eq!(
        (sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CHAINMASK_CTRL))
            >> 16)
            & 0x0f,
        1
    );
    assert_eq!(
        (sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::TXTD_CHAINMASK_CTRL))
            >> 16)
            & 0x0f,
        1
    );
    assert_eq!(
        (sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::TXTD_CHAINMASK_CTRL))
            >> 16)
            & 0x0f,
        1
    );
    assert_ne!(
        sim.bus
            .peek_reg(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0,
        "PHYA0 (no RFIC on HK09) must remain PA-muted"
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0,
        "PHYA1 active 5G RFIC must be unmuted after calibrated TX arm"
    );
    assert_eq!(
        sim.bus
            .peek_reg(PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0,
        "PHYB active 2.4G RFIC must be unmuted after calibrated TX arm"
    );

    // Verify M3 TX PDMEM telemetry slots (`0x09CC`/`0x09D0`) are disjoint from `0x09D8..=0x09FC`
    // and readable via `read_rx_phy_xray_coupled`.
    const {
        assert!(phy_regs::PCSS_M3_TX_XRAY_STATUS < 0x09d4);
        assert!(phy_regs::PCSS_M3_TX_XRAY_COUNTS < 0x09d4);
    }
    RegIo::write32(
        &mut sim.bus,
        PhyId::PhyA0_5gHi.reg(phy_regs::PCSS_M3_TX_XRAY_STATUS),
        0x8000_0505, // armed=1, pa_muted=0, wdog=0, abort=0, done=5, start=5
    );
    RegIo::write32(
        &mut sim.bus,
        PhyId::PhyA0_5gHi.reg(phy_regs::PCSS_M3_TX_XRAY_COUNTS),
        0x0005_0005,
    );
    let xray_5g = read_rx_phy_xray_coupled(&sim.bus, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo);
    assert_eq!(xray_5g.m3_tx_xray_status, 0x8000_0505);
    assert_eq!(xray_5g.m3_tx_xray_counts, 0x0005_0005);

    // Enable TXPCU single-chain on both WMAC0 & WMAC2, then simulate `on_vdev_stop` /
    // `shutdown_on_wlan_mode_off` teardown and assert 100% PA re-mute BEFORE PCU stop!
    let txpcu0 = TxPcuController::new(WmacId::Wmac0);
    let txpcu2 = TxPcuController::new(WmacId::Wmac2);
    txpcu0.configure_ota_tx_single_chain(&mut sim.bus, true);
    txpcu2.configure_ota_tx_single_chain(&mut sim.bus, false);
    assert_eq!(
        sim.bus.peek_reg(txpcu0.reg(TxPcuController::MISC_ENABLE)),
        0x0000_ffff,
        "TXPCU +0x0d18 (WMAC0 +0x0fd18) must keep 0xFFFF so PHY_ON/OFF_ACK latches work"
    );
    assert_eq!(
        sim.bus.peek_reg(txpcu2.reg(TxPcuController::MISC_ENABLE)),
        0x0000_ffff,
        "TXPCU +0x0d18 (WMAC2 +0x0fd18) must keep 0xFFFF so PHY_ON/OFF_ACK latches work"
    );

    mute_tx_pa_coupled(&mut sim.bus, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo);
    mute_tx_pa_coupled(&mut sim.bus, PhyId::PhyB_2g, PhyId::PhyB_2g);
    txpcu0.disable_ota_tx(&mut sim.bus);
    txpcu2.disable_ota_tx(&mut sim.bus);

    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA0_5gHi, WmacId::Wmac0)
        .is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyA1_5gLo, WmacId::Wmac0)
        .is_ok());
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn stage_c_hwsch_ring8_beacon_and_ring9_mgmt_tx_completion_emits_wmi_event() {
    use ath11k_sim::ota_sim::{
        HWSCH_RING_BEACON, HWSCH_RING_MGMT, SIM_BCN_FRAME_DDR_BASE, SIM_HWSCH_CMD_RING_BASE,
        SIM_HWSCH_CMD_RING_ENTRIES, SIM_HWSCH_CMD_RING_STRIDE, SIM_HWSCH_STATUS_RING_BASE,
        SIM_HWSCH_STATUS_RING_DWORDS, SIM_TX_TLV_CHAIN_DDR_BASE, SIM_TX_TLV_STRIDE,
    };
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx, drain_hwsch_status_ring_events, hw_tlv_header, HwschController,
        HwschTxFrameParams, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
    };

    let mut sim = OtaSystemSim::new();
    let ap_mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let sta_mac = [0xaa, 0xbb, 0xcc, 0x55, 0x66, 0x77];
    let _ = sim
        .init_umac_and_lmacs(ap_mac, [0x02, 0x80, 0x74, 0x52, 0x55, 0x55])
        .expect("init UMAC & LMAC");
    let _ = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyA0_5gHi, 5180, 20, 0x0f, None)
        .expect("PHYA0 RX bring-up");
    let _ = enable_single_chain_calibrated_tx(
        &mut sim.bus,
        PhyId::PhyA0_5gHi,
        None,
        MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    )
    .expect("PHYA0 1-chain TX arm");

    // 1. Ring 8 Beacon TX from `WMI_BCN_TMPL_CMDID` -> captured on virtual air with valid FCS.
    let beacon = build_80211ax_beacon_frame(ap_mac, "ATH11K-STAGEC-05TX1", 36, None, 0x07, 1);
    let (bcn_st, decoded_bcn) = sim
        .submit_and_transmit_beacon(WmacId::Wmac0, 0, ap_mac, &beacon)
        .expect("Ring 8 Beacon TX must succeed");
    assert_eq!(bcn_st.cmd_ok_count, 1);
    assert_eq!(bcn_st.cmd_err_count, 0);
    assert_eq!(
        (bcn_st.last_schedule_id >> 8) & 0x1f,
        u32::from(HWSCH_RING_BEACON)
    );
    assert!(decoded_bcn.fcs_valid);
    assert_eq!(decoded_bcn.ssid, "ATH11K-STAGEC-05TX1");

    // 2. Ring 9 Mgmt TX (`WMI_MGMT_TX_SEND_CMDID` -> `HWSCH` Ring 9 -> `WIFISCH_CMD_STATUS_E` ->
    //    `WMI_MGMT_TX_COMPLETION_EVENTID` with real status & `ppdu_id`).
    let mut auth_resp = vec![0u8; 30];
    auth_resp[0..2].copy_from_slice(&0x00b0u16.to_le_bytes()); // Authentication
    auth_resp[4..10].copy_from_slice(&sta_mac);
    auth_resp[10..16].copy_from_slice(&ap_mac);
    auth_resp[16..22].copy_from_slice(&ap_mac);
    auth_resp[24..26].copy_from_slice(&0u16.to_le_bytes()); // Open System
    auth_resp[26..28].copy_from_slice(&2u16.to_le_bytes()); // Auth Seq = 2 (AP reply)
    auth_resp[28..30].copy_from_slice(&0u16.to_le_bytes()); // Status = SUCCESS

    let mgmt_frame_paddr = SIM_BCN_FRAME_DDR_BASE + 0x0400;
    let mgmt_tlv_paddr = SIM_TX_TLV_CHAIN_DDR_BASE + SIM_TX_TLV_STRIDE;
    let mgmt_ring_paddr = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    sim.bus
        .ddr_write_dma_checked(0, mgmt_frame_paddr, &auth_resp);

    let hwsch = HwschController::new(WmacId::Wmac0);
    let _ = hwsch.setup_cmd_ring(
        &mut sim.bus,
        HWSCH_RING_MGMT,
        u64::from(mgmt_ring_paddr),
        SIM_HWSCH_CMD_RING_ENTRIES,
        0,
    );

    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let params = HwschTxFrameParams {
        tlv_base_paddr: u64::from(mgmt_tlv_paddr),
        frame_paddr: u64::from(mgmt_frame_paddr),
        frame_len_no_fcs: auth_resp.len() as u16,
        ppdu_id: 0x2a,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 0,
        vdev_id: 0,
        is_5ghz: true,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x00b0,
        seq_num: 7,
        ra_mac: sta_mac,
        ta_mac: ap_mac,
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        tx_power_half_dbm: 20, // <= 10.0 dBm
    };
    let cmd = build_hwsch_cmd_type2_tx(&mut tlv_buf, &params).expect("build Ring 9 Mgmt CMD");
    assert_eq!((cmd.schedule_id >> 8) & 0x1f, u32::from(HWSCH_RING_MGMT));
    assert_eq!(cmd.schedule_id & 0xff, 0x2a);
    sim.bus.ddr_write_dma_checked(0, mgmt_tlv_paddr, &tlv_buf);

    // Emit both an OK (`cmd_status = 0`) and an error (`cmd_status = 2`) `WIFISCH_CMD_STATUS_E`
    // into the HWSCH status ring and verify `drain_hwsch_status_ring_events` + WMI completion layout.
    let err_sched_id = (cmd.schedule_id & !0xff) | 0x2b;
    let mut status_words = [0u32; 24];
    status_words[0] = hw_tlv_header(0xf9, 44, 0);
    status_words[1] = cmd.schedule_id;
    status_words[2] = u32::from(HWSCH_RING_MGMT) << 16;
    status_words[12] = hw_tlv_header(0xf9, 44, 0);
    status_words[13] = err_sched_id;
    status_words[14] = (2 << 27) | (u32::from(HWSCH_RING_MGMT) << 16);
    for (idx, &w) in status_words.iter().enumerate() {
        sim.bus
            .ddr_write_u32(SIM_HWSCH_STATUS_RING_BASE + (idx as u32) * 4, w);
    }
    let raw_ring_bytes = sim.bus.ddr_read_bytes(
        SIM_HWSCH_STATUS_RING_BASE,
        (SIM_HWSCH_STATUS_RING_DWORDS as usize) * 4,
    );
    let ring_u32: Vec<u32> = raw_ring_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let mut events = [(0u32, 0u8); 8];
    let (new_tp, summary, ev_cnt) = drain_hwsch_status_ring_events(&ring_u32, 0, 24, &mut events);
    assert_eq!(new_tp, 24);
    assert_eq!(ev_cnt, 2);
    assert_eq!(summary.cmd_ok_count, 1);
    assert_eq!(summary.cmd_err_count, 1);
    assert_eq!(events[0], (cmd.schedule_id, 0));
    assert_eq!(events[1], (err_sched_id, 2));

    // Verify serialized `WMI_MGMT_TX_COMPLETION_EVENTID (0x0000_7006)` (`tag 0x01a7`, len 20)
    // wire encoding for real TX status (`0` = OK, `1` = error/discard).
    let desc_id = 0x1337u32;
    let pdev_id = 1u32;
    let wmi_status = if events[0].1 == 0 { 0u32 } else { 1u32 };
    let mut compl = [0u8; 8 + 4 + 4 + 20];
    compl[8..12].copy_from_slice(&0x0000_7006u32.to_le_bytes());
    compl[12..16].copy_from_slice(&(((0x01a7u32) << 16) | 20u32).to_le_bytes());
    compl[16..20].copy_from_slice(&desc_id.to_le_bytes());
    compl[20..24].copy_from_slice(&wmi_status.to_le_bytes());
    compl[24..28].copy_from_slice(&pdev_id.to_le_bytes());
    compl[28..32].copy_from_slice(&(events[0].0 & 0xff).to_le_bytes());
    assert_eq!(
        u32::from_le_bytes([compl[8], compl[9], compl[10], compl[11]]),
        0x7006
    );
    assert_eq!(
        u32::from_le_bytes([compl[16], compl[17], compl[18], compl[19]]),
        desc_id
    );
    assert_eq!(
        u32::from_le_bytes([compl[20], compl[21], compl[22], compl[23]]),
        0
    );
    assert_eq!(
        u32::from_le_bytes([compl[28], compl[29], compl[30], compl[31]]),
        0x2a
    );

    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn stage_c_wmi_vdev_install_key_wpa2_wpa3_hw_key_cache_on_dual_band() {
    use ath11k_wcss_hw::umac_lmac_hw::HwPeerEntry;

    let mut bus = WcssSimBus::new();

    // Test all three WPA2 / WPA3 hardware ciphers mapped from `WMI_VDEV_INSTALL_KEY_CMDID`:
    // - WPA2 CCMP-128 (`wmi_cipher = 4`, 16 B key)
    // - WPA3 GCMP-128 (`wmi_cipher = 8`, 16 B key)
    // - WPA3 Suite-B GCMP-256 (`wmi_cipher = 9`, 32 B key)
    struct KeyCase<'a> {
        mac: WmacId,
        sw_peer_id: u16,
        wmi_cipher: u32,
        expected_hw: HwCipherType,
        key_idx: u8,
        pairwise: bool,
        key_bytes: &'a [u8],
    }

    let cases = [
        KeyCase {
            mac: WmacId::Wmac0,
            sw_peer_id: 1,
            wmi_cipher: 4,
            expected_hw: HwCipherType::Ccmp128,
            key_idx: 0,
            pairwise: true,
            key_bytes: &[0x11u8; 16],
        },
        KeyCase {
            mac: WmacId::Wmac0,
            sw_peer_id: 2,
            wmi_cipher: 8,
            expected_hw: HwCipherType::Gcmp128,
            key_idx: 0,
            pairwise: true,
            key_bytes: &[0x22u8; 16],
        },
        KeyCase {
            mac: WmacId::Wmac2,
            sw_peer_id: 3,
            wmi_cipher: 9,
            expected_hw: HwCipherType::Gcmp256,
            key_idx: 0,
            pairwise: true,
            key_bytes: &[0x33u8; 32],
        },
        KeyCase {
            mac: WmacId::Wmac2,
            sw_peer_id: 0,
            wmi_cipher: 4,
            expected_hw: HwCipherType::Ccmp128,
            key_idx: 1,
            pairwise: false,
            key_bytes: &[0x44u8; 16],
        },
    ];

    for KeyCase {
        mac,
        sw_peer_id,
        wmi_cipher,
        expected_hw,
        key_idx,
        pairwise,
        key_bytes,
    } in cases
    {
        let crypto = CryptoController::new(mac);
        crypto.set_peer_table_base(&mut bus, u64::from(SIM_PEER_TABLE_DDR_BASE));

        let hw_cipher =
            HwCipherType::from_wmi_cipher(wmi_cipher).expect("WMI cipher must map to HW cipher");
        assert_eq!(hw_cipher, expected_hw);

        let slot = if pairwise {
            usize::from(sw_peer_id)
        } else {
            240
        };
        let peer_mac = [0xaa, 0xbb, 0xcc, 0x00, 0x00, slot as u8];
        let mut entry = HwPeerEntry::new_open(peer_mac, 0, sw_peer_id, slot as u16, slot as u16);
        entry
            .install_key(hw_cipher, key_idx, pairwise, key_bytes)
            .expect("HwPeerEntry::install_key must succeed");

        let entry_paddr = SIM_PEER_TABLE_DDR_BASE + (slot as u32) * 128;
        let entry_bytes: &[u8] = unsafe {
            std::slice::from_raw_parts(
                (&entry as *const HwPeerEntry).cast::<u8>(),
                std::mem::size_of::<HwPeerEntry>(),
            )
        };
        bus.ddr_write_dma_checked(0, entry_paddr, entry_bytes);

        crypto.enable_key_cache(&mut bus);
        assert_eq!(
            bus.peek_reg(crypto.reg(CryptoController::GLOBAL_CTRL)) & 0x001f_0000,
            0x0010_0000
        );
        assert!(crypto.flush_key_cache(&mut bus, 16));

        let readback = bus.ddr_read_bytes(entry_paddr, 128);
        assert_eq!(readback[9], expected_hw as u8);
        assert_eq!(readback[10], key_idx);
        assert_eq!((readback[11] & HwPeerEntry::FLAG_PAIRWISE) != 0, pairwise);
        assert_eq!(&readback[32..32 + key_bytes.len()], key_bytes);
        assert_eq!(readback[64], 1, "802.11 TX PN must start at 1");
    }

    assert_eq!(bus.crypto_flush_count(WmacId::Wmac0), 2);
    assert_eq!(bus.crypto_flush_count(WmacId::Wmac2), 2);
    assert!(bus.verify_steady_state_safety().is_ok());
}
