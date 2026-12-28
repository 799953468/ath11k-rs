//! Phase 1 2.4 GHz Simulator Gates (`WMAC2` / `PHYB`):
//! 1. Full 2.4 GHz E2E Beacon + Management TX/RX (`Wmac2` + `PhyB_2g`), 6-retry SU ACK
//!    `PendingHwschTx` completion & underrun handling, and channel-switch re-arm / PA re-mute.
//! 2. 2.4 GHz Data-Plane E2E on `WcssSimBus`: `TCL2FW -> ApTxRings/ApTxPacket -> HWSCH Ring 9 ->
//!    FW2WBM_RELEASE`, covering EAPOL 4-way handshake -> PTK/GTK install -> authorized CCMP-128 &
//!    GCMP-256 data TX (with L3/L4 partial checksum completion) + `QCU_FILTERED` power-save
//!    buffering, Beacon TIM bitmap merge, and wake drain.
//! 3. 2.4 GHz `ap_rx` internal links + `HostRxRings` (`RemotePktBuf`/`HostDest` Linux host DDR
//!    shadows) -> `REO2SW` dynamic `RXOLE` FP routing + protected unicast management TX/RX & data
//!    TX PN synchronization.

use std::path::PathBuf;

use ath11k_sim::ota_sim::{
    build_80211ax_beacon_frame, OtaSystemSim, VirtualWifi6Client, HWSCH_RING_BEACON,
    HWSCH_RING_MGMT, SIM_AST_DDR_BASE, SIM_AST_ENTRIES, SIM_BCN_FRAME_DDR_BASE,
    SIM_HWSCH_CMD_RING_BASE, SIM_HWSCH_CMD_RING_ENTRIES, SIM_HWSCH_CMD_RING_STRIDE,
    SIM_HWSCH_STATUS_RING_BASE, SIM_HWSCH_STATUS_RING_DWORDS, SIM_HWSCH_STATUS_RING_STRIDE,
    SIM_TX_TLV_CHAIN_DDR_BASE, SIM_TX_TLV_STRIDE, WMI_MGMT_RX_EVENTID,
};
use ath11k_sim::wcss_bus::{WcssSimBus, DEFAULT_PHYB_CHIP_ID};
use ath11k_wcss_hw::ap_rx::{self, HostRxRings};
use ath11k_wcss_hw::ap_tx::{
    ApBss, ApTxPacket, ApTxRings, ApTxSchedule, TclExit, DATA_FRAME_BASE, DATA_TLV_BASE,
    FRAME_CAPACITY, FW_RELEASE_BASE, TCL_EXIT_BASE, TCL_EXIT_DWORDS,
};
use ath11k_wcss_hw::bdf::BdfImage;
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::peer::{configure_address_search, AddressSearchEntry, RxPeerEntry};
use ath11k_wcss_hw::rf_cal::{
    bring_up_phy_rx_only, enable_single_chain_calibrated_tx, mute_tx_pa_coupled, phy_regs,
    set_synth_channel, ChannelBandwidth, PhyId, MAX_SAFE_1CHAIN_TX_POWER_QDBM, SINGLE_CHAIN_0_MASK,
};
use ath11k_wcss_hw::srng_hw::{reo, tcl, wbm};
use ath11k_wcss_hw::umac_lmac_hw::{
    build_hwsch_cmd_type2_tx, build_hwsch_offloaded_mgmt_tx, drain_hwsch_tx_events, hw_tlv_header,
    init_umac_datapath, parse_rxdma_local_pkt_buffer, reo_reg, CryptoController,
    HttSringSetupParams, HwPeerEntry, HwschAuxStatusEntry, HwschController, HwschSchedulerCmd,
    HwschTxFrameParams, MacAssocPeerRouter, PendingHwschTx, RegIo, RxPcuController,
    RxdmaController, RxdmaRingKind, TxPcuController, HWSCH_CMD_TYPE2_TLV_BUF_SIZE, HWSCH_TX_NO_ACK,
    HWSCH_TX_UNDERRUN,
};

const AP_MAC_5G: [u8; 6] = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
const AP_MAC_2G: [u8; 6] = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
const STA_MAC_2G: [u8; 6] = [0xaa, 0xbb, 0xcc, 0x24, 0x00, 0x01];
const VDEV_2G: u8 = 1;
const PDEV_2G: u8 = 2;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("ath11k-sim lives under <workspace>/crates/ath11k-sim")
        .to_path_buf()
}

fn load_hk09_bdf() -> BdfImage<'static> {
    let path = workspace_root()
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board")
        .join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin");
    let raw: &'static [u8] = Box::leak(
        std::fs::read(&path)
            .expect("read IPQ8074 HK09 BDF 658")
            .into_boxed_slice(),
    );
    BdfImage::parse(raw).expect("parse IPQ8074 HK09 BDF 658")
}

fn write_hwsch_cmd(
    bus: &mut WcssSimBus,
    mac: WmacId,
    ring_base: u32,
    slot: u16,
    cmd: &HwschSchedulerCmd,
) {
    let words: [u32; 10] = [
        cmd.schedule_id,
        cmd.flags0,
        cmd.flags1,
        cmd.start_time_lo,
        cmd.start_time_hi,
        cmd.window_us,
        cmd.tlv_chain_paddr_lo,
        cmd.tlv_chain_paddr_hi_and_len,
        cmd.reserved0,
        cmd.reserved1,
    ];
    let mut bytes = [0u8; 40];
    for (idx, w) in words.iter().enumerate() {
        bytes[idx * 4..idx * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    bus.ddr_write_dma_checked(mac.phys_base(), ring_base + u32::from(slot) * 40, &bytes);
}

fn make_tcl_exit(
    host_buf_paddr: u32,
    cookie_id: u32,
    msdu_len: usize,
    tid: u8,
    encap: u32,
    csum_flags: u32,
) -> TclExit {
    let mut words = [0u32; TCL_EXIT_DWORDS];
    words[0] = host_buf_paddr;
    words[1] = (cookie_id << 11) | (4 << 8); // host RBM=4
    words[2] = (u32::from(tid) << 27)
        | (encap << 17)
        | (u32::from(PDEV_2G) << 10)
        | (u32::from(VDEV_2G) << 2)
        | 1;
    words[25] = ((msdu_len as u32) << 9) | (csum_flags << 25) | (1 << 30);
    TclExit { words }
}

fn enqueue_tcl_exit(bus: &mut WcssSimBus, slot: u32, exit: &TclExit) -> u32 {
    let offset = (slot % 16) * TCL_EXIT_DWORDS as u32;
    for (i, &w) in exit.words.iter().enumerate() {
        RegIo::write32(bus, TCL_EXIT_BASE + 4 * (offset + i as u32), w);
    }
    let next_hp = ((slot + 1) % 16) * TCL_EXIT_DWORDS as u32;
    RegIo::write32(bus, tcl::TCL2FW.r2_hp_phys(), next_hp);
    next_hp
}

fn make_ethernet_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_mgmt_frame(
    fc: u16,
    ra: [u8; 6],
    ta: [u8; 6],
    bssid: [u8; 6],
    seq: u16,
    body: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0u8; 24 + body.len()];
    frame[0..2].copy_from_slice(&fc.to_le_bytes());
    frame[4..10].copy_from_slice(&ra);
    frame[10..16].copy_from_slice(&ta);
    frame[16..22].copy_from_slice(&bssid);
    frame[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    frame[24..].copy_from_slice(body);
    frame
}

fn tagged_protected_mgmt_rx_buffer(
    sender: [u8; 6],
    sw_peer_id: u16,
    hal_cipher: u8,
    iv: [u8; 8],
) -> [u8; 512] {
    let mut buf = [0u8; 512];
    for (offset, word) in [
        (0x08, 0x31a6u32),
        (0x0c, 0x8001_0010),
        (0x10, 0x0230_0141),
        (0x14, 0x8000_0002),
        (0x18, 0x1819e),
        (0x1c, 0x8001_2010),
        (0x20, u32::from(sw_peer_id) << 16),
        (0x24, 0x0004_025f),
        (0x2c, u32::from_le_bytes([iv[0], iv[1], iv[4], iv[5]])),
        (0x30, u32::from_le_bytes([iv[6], iv[7], 0, 0])),
        (0x4c, 0x200 | u32::from(iv[3])),
        (0x54, 0x40c0),
        (0x7c, 0x81a2),
        (0x84, 112),
        (0x94, (3u32 << 15) | (1u32 << 8) | 40), // 1 Mbps CCK legacy rate, SNR=40
        (0x98, 0x1234_5678),
        (0xa0, 0x111a4),
        (0xe8, 0x21a0),
        (0xf0, 0x0024_0000),
    ] {
        buf[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    buf[0x28] = hal_cipher << 2;
    let payload = 0x114;
    buf[payload..payload + 2].copy_from_slice(&0x40c0u16.to_le_bytes()); // Protected Deauth
    buf[payload + 4..payload + 10].copy_from_slice(&AP_MAC_2G);
    buf[payload + 10..payload + 16].copy_from_slice(&sender);
    buf[payload + 16..payload + 22].copy_from_slice(&AP_MAC_2G);
    buf[payload + 24..payload + 32].copy_from_slice(&iv);
    buf
}

#[test]
fn wifi_2g_e2e_beacon_mgmt_tx_rx_and_su_ack_retry_gate() {
    let bdf = load_hk09_bdf();
    let mut sim = OtaSystemSim::new();

    // 1. Boot Cortex-M3 on PHYB (2.4 GHz), init UMAC + LMACs, bring up PHYB ch 1 (2412 MHz / 20 MHz)
    //    and arm safe 1-chain <= 10 dBm calibrated TX.
    let m3_b = sim
        .boot_and_ping_m3(PhyId::PhyB_2g, None)
        .expect("M3 PHYB boot must succeed");
    assert!(m3_b.alive);

    let _ = sim
        .init_umac_and_lmacs(AP_MAC_5G, AP_MAC_2G)
        .expect("UMAC + LMAC init must succeed");

    let rx_rep = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2412, 20, 0x0f, Some(&bdf))
        .expect("PHYB 2.4 GHz ch 1 RX bring-up");
    assert_eq!(rx_rep.chip_id.raw, DEFAULT_PHYB_CHIP_ID);
    assert_eq!(rx_rep.pll.center_freq1_mhz, 2412);
    assert_eq!(rx_rep.pll.bw, ChannelBandwidth::Bw20);
    sim.set_active_channel(WmacId::Wmac2, 2412, 20);

    let tx_arm = enable_single_chain_calibrated_tx(
        &mut sim.bus,
        PhyId::PhyB_2g,
        Some(&bdf),
        MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    )
    .expect("PHYB 2.4 GHz 1-chain calibrated TX arm");
    assert_eq!(tx_arm.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert!(tx_arm.target_power_qdbm <= MAX_SAFE_1CHAIN_TX_POWER_QDBM);

    let txpcu2 = TxPcuController::new(WmacId::Wmac2);
    txpcu2.configure_ota_tx_single_chain(&mut sim.bus, false);
    txpcu2.configure_2g_responses(&mut sim.bus, 20);

    // 2. Transmit and capture a 2.4 GHz Beacon on WMAC2 Ring 8.
    let beacon = build_80211ax_beacon_frame(AP_MAC_2G, "ATH11K-2G-GATE", 1, None, 0x0a, 1);
    let (bcn_st, decoded_bcn) = sim
        .submit_and_transmit_beacon(WmacId::Wmac2, VDEV_2G, AP_MAC_2G, &beacon)
        .expect("WMAC2 Ring 8 2.4 GHz Beacon TX must succeed");
    assert_eq!(bcn_st.cmd_ok_count, 1);
    assert_eq!(bcn_st.cmd_err_count, 0);
    assert_eq!(
        (bcn_st.last_schedule_id >> 8) & 0x1f,
        u32::from(HWSCH_RING_BEACON)
    );
    assert!(decoded_bcn.fcs_valid);
    assert_eq!(decoded_bcn.ssid, "ATH11K-2G-GATE");
    assert_eq!(decoded_bcn.primary_channel, 1);

    // 3. Receive STA Probe Req -> Auth Req -> Assoc Req on WMAC2 RXDMA0 -> WMI_MGMT_RX_EVENTID.
    let mut client = VirtualWifi6Client::new(STA_MAC_2G);
    let rx_frames = [
        (
            0x0040u16,
            client.build_probe_req(AP_MAC_2G, "ATH11K-2G-GATE"),
        ),
        (0x00b0u16, client.build_auth_req(AP_MAC_2G)),
        (
            0x0000u16,
            client.build_assoc_req(AP_MAC_2G, "ATH11K-2G-GATE"),
        ),
    ];
    for (idx, (expected_fc, frame)) in rx_frames.iter().enumerate() {
        let (_, wmi_ev) = sim
            .inject_ota_rx_and_emit_wmi(WmacId::Wmac2, frame, -46, 0x0020_0000 + (idx as u32) * 512)
            .expect("2.4 GHz STA mgmt RX must emit valid WMI_MGMT_RX_EVENTID");
        assert_eq!(wmi_ev.event_id, WMI_MGMT_RX_EVENTID);
        assert_eq!(wmi_ev.meta.pdev_id, u32::from(PDEV_2G));
        assert_eq!(wmi_ev.meta.channel, 1);
        assert_eq!(wmi_ev.meta.freq_mhz, 2412);
        let fc = u16::from_le_bytes([wmi_ev.frame_no_fcs[0], wmi_ev.frame_no_fcs[1]]);
        assert_eq!(fc, *expected_fc);
    }

    // 4. Submit 2.4 GHz AP mgmt responses (Probe Resp, Auth Seq 2, Assoc Resp) on WMAC2 Ring 9
    //    and verify 6 HW retries + PendingHwschTx SU ACK / timeout / underrun state transitions.
    let hwsch2 = HwschController::new(WmacId::Wmac2);
    let mgmt_ring_paddr = SIM_HWSCH_CMD_RING_BASE + 2 * SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut sim.bus,
            HWSCH_RING_MGMT,
            u64::from(mgmt_ring_paddr),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup WMAC2 Ring 9");

    let mgmt_replies = [
        (
            0x0050u16,
            0x31u8,
            build_mgmt_frame(0x0050, STA_MAC_2G, AP_MAC_2G, AP_MAC_2G, 10, &[0u8; 36]),
        ),
        (
            0x00b0u16,
            0x32u8,
            build_mgmt_frame(
                0x00b0,
                STA_MAC_2G,
                AP_MAC_2G,
                AP_MAC_2G,
                11,
                &[0, 0, 2, 0, 0, 0],
            ),
        ),
        (
            0x0010u16,
            0x33u8,
            build_mgmt_frame(
                0x0010,
                STA_MAC_2G,
                AP_MAC_2G,
                AP_MAC_2G,
                12,
                &[0x11, 0x04, 0, 0, 1, 0xc0],
            ),
        ),
    ];

    let mut sched_ids = [0u32; 3];
    for (slot, (fc, ppdu_id, frame)) in mgmt_replies.iter().enumerate() {
        let frame_paddr = SIM_BCN_FRAME_DDR_BASE + 0x0c00 + (slot as u32) * 0x100;
        let tlv_paddr = SIM_TX_TLV_CHAIN_DDR_BASE + 2 * SIM_TX_TLV_STRIDE;
        sim.bus
            .ddr_write_dma_checked(WmacId::Wmac2.phys_base(), frame_paddr, frame);
        let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(tlv_paddr),
            frame_paddr: u64::from(frame_paddr),
            frame_len_no_fcs: frame.len() as u16,
            ppdu_id: *ppdu_id,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            vdev_id: VDEV_2G,
            is_5ghz: false,
            is_beacon: false,
            no_ack: false,
            frame_ctl: *fc,
            seq_num: 10 + slot as u16,
            ra_mac: STA_MAC_2G,
            ta_mac: AP_MAC_2G,
            tx_chain_mask: SINGLE_CHAIN_0_MASK,
            tx_power_half_dbm: 20,
        };
        let cmd = build_hwsch_cmd_type2_tx(&mut tlv_buf, &params).expect("build 2.4G mgmt cmd");
        // 2.4 GHz unicast management responses must arm 6 HW retries in flags0[28:25].
        assert_eq!((cmd.flags0 >> 25) & 0xf, 6);
        assert_eq!((cmd.schedule_id >> 8) & 0x1f, u32::from(HWSCH_RING_MGMT));
        assert_eq!(cmd.schedule_id & 0xff, u32::from(*ppdu_id));
        sched_ids[slot] = cmd.schedule_id;

        sim.bus
            .ddr_write_dma_checked(WmacId::Wmac2.phys_base(), tlv_paddr, &tlv_buf);
        write_hwsch_cmd(
            &mut sim.bus,
            WmacId::Wmac2,
            mgmt_ring_paddr,
            slot as u16,
            &cmd,
        );
        hwsch2
            .write_cmd_ring_hp(&mut sim.bus, HWSCH_RING_MGMT, (slot as u16) + 1)
            .expect("kick WMAC2 Ring 9 HP");
    }
    let kicks = sim.bus.drain_hwsch_kicks();
    assert_eq!(kicks.len(), 3);
    assert!(kicks
        .iter()
        .all(|k| k.mac == WmacId::Wmac2 && k.ring_idx == HWSCH_RING_MGMT));

    // Exercise real HWSCH status-ring TLV stream on WMAC2 DDR:
    // (a) Probe Resp: 2 missed retries + SU basic ACK (0x0090_0000) + CMD_STATUS ok -> 0
    // (b) Auth Resp: response timeout (0x0090_4000) + CMD_STATUS ok -> HWSCH_TX_NO_ACK
    // (c) Assoc Resp: CMD_STATUS ok with underrun warning bit[31] (0x8029_0000) -> HWSCH_TX_UNDERRUN
    let status_base = SIM_HWSCH_STATUS_RING_BASE + SIM_HWSCH_STATUS_RING_STRIDE;
    let mut ring = vec![0u32; SIM_HWSCH_STATUS_RING_DWORDS as usize];
    let mut hp = 0usize;
    let push_fes_exchange = |ring: &mut [u32], hp: &mut usize, sid: u32, fes_word: u32| {
        // WIFITX_FES_STATUS_START_E (0x0c3, 12B payload = 3 dwords + 1 hdr)
        ring[*hp] = hw_tlv_header(0x0c3, 12, 0);
        ring[*hp + 1] = sid;
        ring[*hp + 2] = 0x0029_00ff;
        ring[*hp + 3] = 0x10;
        *hp += 4;
        // WIFITX_FES_STATUS_END_E (0x0c6, 40B payload = 10 dwords + 1 hdr)
        ring[*hp] = hw_tlv_header(0x0c6, 40, 0);
        ring[*hp + 1] = fes_word;
        *hp += 11;
    };
    let push_cmd_status = |ring: &mut [u32], hp: &mut usize, sid: u32, w2: u32| {
        ring[*hp] = hw_tlv_header(HwschAuxStatusEntry::TAG_SCH_CMD_STATUS, 44, 0);
        ring[*hp + 1] = sid;
        ring[*hp + 2] = w2;
        *hp += 12;
    };

    // Case (a): 2 missed attempts followed by SU basic ACK, then command retirement.
    push_fes_exchange(&mut ring, &mut hp, sched_ids[0], 0x0080_0000);
    push_fes_exchange(&mut ring, &mut hp, sched_ids[0], 0x0090_4000);
    push_fes_exchange(&mut ring, &mut hp, sched_ids[0], 0x0090_0000);
    push_cmd_status(
        &mut ring,
        &mut hp,
        sched_ids[0],
        u32::from(HWSCH_RING_MGMT) << 16,
    );

    // Case (b): timeout without ACK.
    push_fes_exchange(&mut ring, &mut hp, sched_ids[1], 0x0090_4000);
    push_cmd_status(
        &mut ring,
        &mut hp,
        sched_ids[1],
        u32::from(HWSCH_RING_MGMT) << 16,
    );

    // Case (c): data underrun warning bit[31] even with exec_status=0.
    push_cmd_status(
        &mut ring,
        &mut hp,
        sched_ids[2],
        0x8000_0000 | (u32::from(HWSCH_RING_MGMT) << 16),
    );

    for (i, &w) in ring[..hp].iter().enumerate() {
        sim.bus.ddr_write_u32(status_base + (i as u32) * 4, w);
    }
    let ddr_words: Vec<u32> = sim
        .bus
        .ddr_read_bytes(status_base, (SIM_HWSCH_STATUS_RING_DWORDS as usize) * 4)
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
        .collect();

    let mut events = Vec::new();
    let mut current_sid = None;
    let (new_tp, summary) =
        drain_hwsch_tx_events(&ddr_words, 0, hp as u16, &mut current_sid, |ev| {
            events.push(ev);
            true
        });
    assert_eq!(new_tp, hp as u16);
    assert_eq!(current_sid, None);
    assert_eq!(summary.fes_end_count, 4);
    assert_eq!(summary.cmd_ok_count, 2);
    assert_eq!(summary.cmd_err_count, 1);

    let mut pending_a = PendingHwschTx::new(sched_ids[0], true);
    let mut pending_b = PendingHwschTx::new(sched_ids[1], true);
    let mut pending_c = PendingHwschTx::new(sched_ids[2], true);
    let mut res = [None; 3];
    for ev in events {
        if res[0].is_none() {
            res[0] = pending_a.observe(ev);
        }
        if res[1].is_none() {
            res[1] = pending_b.observe(ev);
        }
        if res[2].is_none() {
            res[2] = pending_c.observe(ev);
        }
    }
    assert_eq!(
        res[0],
        Some(0),
        "retried 2.4G mgmt frame with SU ACK must deliver"
    );
    assert_eq!(
        res[1],
        Some(HWSCH_TX_NO_ACK),
        "timed-out 2.4G mgmt frame must report NO_ACK"
    );
    assert_eq!(
        res[2],
        Some(HWSCH_TX_UNDERRUN),
        "data underrun must never retire as delivered"
    );

    // 5. Channel switch (ch 1 -> ch 6 -> ch 11) + clean PA re-mute on VDEV stop.
    for freq in [2437u16, 2462u16] {
        let pll = set_synth_channel(&mut sim.bus, PhyId::PhyB_2g, freq, 20, 0x0f)
            .expect("2.4 GHz channel switch must lock PLL");
        assert_eq!(pll.center_freq1_mhz, freq);
        assert_ne!(
            sim.bus
                .peek_reg(PhyId::PhyB_2g.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT))
                & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
            0
        );
    }

    mute_tx_pa_coupled(&mut sim.bus, PhyId::PhyB_2g, PhyId::PhyB_2g);
    txpcu2.disable_ota_tx(&mut sim.bus);
    assert!(sim
        .bus
        .verify_zero_pa_tx_muted(PhyId::PhyB_2g, WmacId::Wmac2)
        .is_ok());
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_data_plane_e2e_tcl2fw_ap_tx_hwsch_fw2wbm_eapol_ccmp_gcmp_and_ps() {
    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();

    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");
    configure_address_search(&mut bus, WmacId::Wmac2, SIM_AST_DDR_BASE);
    let crypto2 = CryptoController::new(WmacId::Wmac2);
    crypto2.enable_key_cache(&mut bus);

    let hwsch2 = HwschController::new(WmacId::Wmac2);
    hwsch2.init_fes_scheduler(&mut bus, 0x030f);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut bus,
            HWSCH_RING_MGMT,
            u64::from(ring9_base),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup WMAC2 Ring 9");

    let mut ap_rings = ApTxRings::new();
    ap_rings.init(&mut bus);

    let bss = ApBss {
        vdev_id: VDEV_2G,
        bssid: AP_MAC_2G,
        privacy: true,
    };
    let mut sta_peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, 7, 7, 0);
    sta_peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
    let mut rx_peer = RxPeerEntry::new(sta_peer.sw_peer_id, VDEV_2G);
    let mut gtk_peer = HwPeerEntry::new_open(AP_MAC_2G, VDEV_2G, 1, 1, 0);

    let mut frame_buf = [0u8; FRAME_CAPACITY];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut tcl_slot = 0u32;
    let mut ring9_slot = 0u16;
    let mut seq_num = 1u16;

    // 1. EAPOL-Key M1 (unencrypted, precedes PTK & port authorization) through TCL2FW -> Ring 9 -> FW2WBM.
    let eapol_msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x888e, &[2, 3, 0, 2, 0x00, 0x8a]);
    let host_eapol_addr = 0x6724_2000u32;
    bus.ddr_write_bytes(host_eapol_addr, &eapol_msdu);
    let eapol_exit = make_tcl_exit(host_eapol_addr, 0x101, eapol_msdu.len(), 0, 2, 0);
    enqueue_tcl_exit(&mut bus, tcl_slot, &eapol_exit);
    tcl_slot += 1;

    let front = *ap_rings
        .front(&bus)
        .expect("EAPOL descriptor at TCL2FW front");
    let (dma_addr, dma_len) = front.host_buffer().expect("valid Linux host DMA mapping");
    let host_bytes = bus.ddr_read_bytes(dma_addr, dma_len);
    let pkt = ApTxPacket::parse(bss, &front, &host_bytes).expect("parse EAPOL MSDU");
    let sched = ApTxSchedule {
        tlv_paddr: DATA_TLV_BASE,
        frame_paddr: DATA_FRAME_BASE,
        ppdu_id: 1,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 1,
        seq_num,
        chain_mask: SINGLE_CHAIN_0_MASK,
        power_half_dbm: 20,
    };
    seq_num += 1;
    let (cmd, mpdu_len) = pkt
        .build(sched, Some(&mut sta_peer), &mut frame_buf, &mut tlv_buf)
        .expect("EAPOL must build before port authorization");
    bus.ddr_write_dma_checked(
        WmacId::Wmac2.phys_base(),
        DATA_FRAME_BASE,
        &frame_buf[..mpdu_len],
    );
    bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
    write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
    ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
    hwsch2
        .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
        .expect("kick Ring 9 for EAPOL");
    assert_eq!(bus.drain_hwsch_kicks().len(), 1);
    assert!(ap_rings.finish(&mut bus, true, sta_peer.sw_peer_id));
    assert_eq!(bus.ddr_read_u32(FW_RELEASE_BASE + 4), eapol_exit.words[1]);
    assert_eq!(bus.ddr_read_u32(FW_RELEASE_BASE + 8), 0); // TQM rel_src=0, FRAME_ACKED=0
    assert_eq!(bus.ddr_read_u32(FW_RELEASE_BASE + 16), (1 << 9) | (1 << 10)); // FIRST|LAST_MSDU
    assert_eq!(
        bus.ddr_read_u32(FW_RELEASE_BASE + 28),
        u32::from(sta_peer.sw_peer_id)
    ); // info3: peer_id | (tid=0 << 16)

    // 2. Ordinary IPv4/UDP traffic MUST fail before PTK + AUTHORIZE, then succeed under both
    //    WPA2 CCMP-128 and WPA3 GCMP-256 (with partial IP/UDP checksum completion before crypto).
    let ipv4_udp = [
        0x45, 0, 0, 31, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 168, 31, 1, 192, 168, 31, 134, 4, 210,
        22, 46, 0, 11, 0x83, 0x70, b'a', b'b', b'c',
    ];
    let ip_msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x0800, &ipv4_udp);
    let host_ip_addr = 0x6724_3000u32;
    bus.ddr_write_bytes(host_ip_addr, &ip_msdu);

    let pre_auth_exit = make_tcl_exit(host_ip_addr, 0x102, ip_msdu.len(), 4, 2, 0x1f);
    let pre_auth_pkt = ApTxPacket::parse(bss, &pre_auth_exit, &ip_msdu).expect("parse IPv4 MSDU");
    assert!(
        pre_auth_pkt
            .build(sched, Some(&mut sta_peer), &mut frame_buf, &mut tlv_buf)
            .is_err(),
        "data frame must be rejected before PTK install and port authorization"
    );

    for (round, (wmi_cipher, key_bytes, expected_trailer)) in [
        (4u32, &[0x5au8; 16][..], 8usize),  // WPA2 CCMP-128
        (9u32, &[0xa5u8; 32][..], 16usize), // WPA3 GCMP-256
    ]
    .iter()
    .enumerate()
    {
        assert!(sta_peer.apply_linux_key(*wmi_cipher, 0, true, key_bytes, [0; 8]));
        sta_peer.set_authorized(true);
        assert!(rx_peer.update_key(&sta_peer, 0, true));
        let ast = AddressSearchEntry::new(WmacId::Wmac2, &sta_peer, 0x4b94_7c00, 25, false);
        assert_eq!(ast.words[9], u32::from(sta_peer.sw_peer_id));
        assert!(gtk_peer.apply_linux_key(*wmi_cipher, 1, false, key_bytes, [0; 8]));
        crypto2.enable_key_cache(&mut bus);

        // Unicast IPv4/UDP TX through TCL2FW -> HWSCH Ring 9 -> FW2WBM.
        let data_exit = make_tcl_exit(
            host_ip_addr,
            0x200 + round as u32,
            ip_msdu.len(),
            4,
            2,
            0x1f,
        );
        enqueue_tcl_exit(&mut bus, tcl_slot, &data_exit);
        tcl_slot += 1;

        let front = *ap_rings
            .front(&bus)
            .expect("data descriptor at TCL2FW front");
        let (addr, len) = front.host_buffer().expect("valid host DMA");
        let raw_msdu = bus.ddr_read_bytes(addr, len);
        let pkt = ApTxPacket::parse(bss, &front, &raw_msdu).expect("parse data MSDU");
        let sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 10 + round as u8,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: 20,
        };
        seq_num += 1;
        let (cmd, mpdu_len) = pkt
            .build(sched, Some(&mut sta_peer), &mut frame_buf, &mut tlv_buf)
            .expect("authorized encrypted unicast data must build");
        assert_eq!(mpdu_len, 26 + 8 + 8 + ipv4_udp.len() + expected_trailer);
        // Verify Protected + QoS + FromDS bits and monotonic PTK PN.
        assert_eq!(&frame_buf[0..2], &[0x88, 0x42]);
        assert_eq!(u64::from_le_bytes(sta_peer.tx_pn), 2);
        bus.ddr_write_dma_checked(
            WmacId::Wmac2.phys_base(),
            DATA_FRAME_BASE,
            &frame_buf[..mpdu_len],
        );
        bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
        write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
        ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
        hwsch2
            .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
            .expect("kick Ring 9 for unicast data");
        assert_eq!(bus.drain_hwsch_kicks().len(), 1);
        assert!(ap_rings.finish(&mut bus, true, sta_peer.sw_peer_id));

        // Broadcast ARP TX encrypted under BSS GTK (independent PN).
        let arp_msdu = make_ethernet_frame([0xff; 6], AP_MAC_2G, 0x0806, &[0x55; 28]);
        let host_arp_addr = 0x6724_4000u32;
        bus.ddr_write_bytes(host_arp_addr, &arp_msdu);
        let arp_exit = make_tcl_exit(host_arp_addr, 0x300 + round as u32, arp_msdu.len(), 0, 2, 0);
        enqueue_tcl_exit(&mut bus, tcl_slot, &arp_exit);
        tcl_slot += 1;

        let front = *ap_rings.front(&bus).expect("broadcast ARP at TCL2FW front");
        let (addr, len) = front.host_buffer().expect("valid host DMA");
        let raw_msdu = bus.ddr_read_bytes(addr, len);
        let pkt = ApTxPacket::parse(bss, &front, &raw_msdu).expect("parse broadcast ARP");
        assert!(pkt.is_group());
        let sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 20 + round as u8,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: 20,
        };
        seq_num += 1;
        let (cmd, mpdu_len) = pkt
            .build(sched, Some(&mut gtk_peer), &mut frame_buf, &mut tlv_buf)
            .expect("GTK-protected broadcast ARP must build");
        assert_eq!(mpdu_len, 24 + 8 + 8 + 28 + expected_trailer);
        assert_eq!(u64::from_le_bytes(gtk_peer.tx_pn), 2);
        assert_eq!(u64::from_le_bytes(sta_peer.tx_pn), 2); // PTK PN untouched by GTK TX
        bus.ddr_write_dma_checked(
            WmacId::Wmac2.phys_base(),
            DATA_FRAME_BASE,
            &frame_buf[..mpdu_len],
        );
        bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
        write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
        ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
        hwsch2
            .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
            .expect("kick Ring 9 for broadcast ARP");
        assert_eq!(bus.drain_hwsch_kicks().len(), 1);
        assert!(ap_rings.finish(&mut bus, true, gtk_peer.sw_peer_id));
    }

    // 3. Power-save QCU_FILTERED buffering -> Beacon TIM bit set -> STA wakes -> drain & release.
    let ps_exit = make_tcl_exit(host_ip_addr, 0x401, ip_msdu.len(), 0, 2, 0x1f);
    enqueue_tcl_exit(&mut bus, tcl_slot, &ps_exit);
    let rel_hp_before_ps = RegIo::read32(&bus, wbm::FW2WBM_RELEASE.r2_hp_phys());
    assert_eq!(ap_rings.front(&bus).unwrap().words[1], ps_exit.words[1]);
    assert!(ap_rings.defer_filtered(&mut bus, sta_peer.sw_peer_id, 25));
    assert_eq!(
        RegIo::read32(&bus, wbm::FW2WBM_RELEASE.r2_hp_phys()),
        rel_hp_before_ps,
        "defer_filtered must NOT prematurely release the sleeping STA's host skb"
    );
    assert!(ap_rings.has_buffered(PDEV_2G));

    let mut bcn_tmpl = vec![0u8; 36];
    bcn_tmpl.extend_from_slice(&[0, 3, b'2', b'g', b'!', 5, 4, 0, 2, 0, 0]);
    let mut bcn_out = [0u8; 256];
    let bcn_len = ap_rings
        .beacon_with_tim(PDEV_2G, &bcn_tmpl, &mut bcn_out, 1)
        .expect("beacon_with_tim");
    // AID 25 = byte 3 bit 1 -> partial bitmap offset 2, bytes [0x00, 0x02]
    assert_eq!(&bcn_out[41..bcn_len], &[5, 5, 1, 2, 2, 0x00, 0x02]);

    // While WMAC2 HWSCH reports peer 7 sleeping, wake_buffered keeps the frame parked.
    RegIo::write32(&mut bus, hwsch2.reg(0x2460), 0x0185_0007);
    ap_rings.wake_buffered(PDEV_2G, &hwsch2.sleeping_peers(&bus));
    assert!(ap_rings.front(&bus).is_none());

    // Peer 7 wakes up -> wake_buffered releases it for transmission & single FW2WBM completion.
    RegIo::write32(&mut bus, hwsch2.reg(0x2460), 0);
    ap_rings.wake_buffered(PDEV_2G, &hwsch2.sleeping_peers(&bus));
    let woken = *ap_rings.front(&bus).expect("buffered frame must wake");
    assert_eq!(woken.words[1], ps_exit.words[1]);
    let (addr, len) = woken.host_buffer().expect("valid host DMA");
    let raw_msdu = bus.ddr_read_bytes(addr, len);
    let pkt = ApTxPacket::parse(bss, &woken, &raw_msdu).expect("parse woken MSDU");
    let sched = ApTxSchedule {
        tlv_paddr: DATA_TLV_BASE,
        frame_paddr: DATA_FRAME_BASE,
        ppdu_id: 30,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 1,
        seq_num,
        chain_mask: SINGLE_CHAIN_0_MASK,
        power_half_dbm: 20,
    };
    let (cmd, mpdu_len) = pkt
        .build(sched, Some(&mut sta_peer), &mut frame_buf, &mut tlv_buf)
        .expect("woken frame must build");
    bus.ddr_write_dma_checked(
        WmacId::Wmac2.phys_base(),
        DATA_FRAME_BASE,
        &frame_buf[..mpdu_len],
    );
    bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
    write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
    hwsch2
        .write_cmd_ring_hp(
            &mut bus,
            HWSCH_RING_MGMT,
            (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES,
        )
        .expect("kick Ring 9 for woken PS frame");
    assert_eq!(bus.drain_hwsch_kicks().len(), 1);
    assert!(ap_rings.finish(&mut bus, true, sta_peer.sw_peer_id));
    assert!(!ap_rings.has_buffered(PDEV_2G));
    assert_eq!(
        RegIo::read32(&bus, wbm::FW2WBM_RELEASE.r2_hp_phys()),
        rel_hp_before_ps + 8
    );

    // Host-owned REO registers untouched & zero hardware safety violations.
    assert_eq!(
        bus.peek_reg(reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0),
        0x1111_1111
    );
    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_ap_rx_reo2sw_links_host_rx_rings_and_protected_mgmt_pn_sync() {
    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();

    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");

    // 1. Wire internal WBM <-> REO <-> RXDMA0 links on WMAC2 via `ap_rx` on `WcssSimBus`.
    ap_rx::init_common(&mut bus);
    ap_rx::init_mac(&mut bus, WmacId::Wmac2);
    assert_ne!(bus.peek_reg(reo::BASE) & 0x0000_0f00, 0);

    // Bind real Linux host DDR shadow indices (`0x5100_xxxx` / `0x5200_xxxx`) for WMAC2
    // `RemotePktBuf` (refill) and `HostDest` (release) via HTT SRING_SETUP + `HostRxRings`.
    let rx2 = RxdmaController::new(WmacId::Wmac2);
    let mut host_rx = HostRxRings::new();

    let refill_params = HttSringSetupParams {
        pdev_id: PDEV_2G,
        ring_type: 1, // HTT_SW_TO_HW_RING
        ring_id: 0,   // HTT_RXDMA_HOST_BUF_RING -> RemotePktBuf
        base_paddr: 0x6110_0000,
        ring_size_dwords: 4096,
        entry_size_dwords: 2,
        ring_misc_cfg: 0x02,
        head_off32_remote_paddr: 0x5100_003c,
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
        .expect("RemotePktBuf HTT setup on WMAC2");
    assert_eq!(refill_kind, RxdmaRingKind::RemotePktBuf);
    host_rx.bind(&rx2, refill_kind, &refill_params);

    let dest_params = HttSringSetupParams {
        pdev_id: PDEV_2G,
        ring_type: 0, // HTT_HW_TO_SW_RING
        ring_id: 7,   // HTT_RXDMA_NON_MONITOR_DEST_RING -> HostDest
        base_paddr: 0x6120_0000,
        ring_size_dwords: 4096,
        entry_size_dwords: 8,
        ring_misc_cfg: 0x02,
        head_off32_remote_paddr: 0x5200_0040,
        tail_off32_remote_paddr: 0x5100_0040,
        msi_paddr: 0,
        msi_data: 0,
        intr_timer_thres_us: 64,
        intr_batch_cntr_thres: 8,
        low_threshold: 0,
        ring_misc_cfg_2: 0,
    };
    let dest_kind = rx2
        .setup_ring_from_htt(&mut bus, &dest_params)
        .expect("HostDest HTT setup on WMAC2");
    assert_eq!(dest_kind, RxdmaRingKind::HostDest);
    host_rx.bind(&rx2, dest_kind, &dest_params);

    // Sync Linux host shadow indices into WMAC2 RXDMA0 R2 doorbells (preserving HW-owned sides).
    let (refill_hp, refill_tp) = rx2.ring_r2_hp_tp(RxdmaRingKind::RemotePktBuf);
    let (dest_hp, dest_tp) = rx2.ring_r2_hp_tp(RxdmaRingKind::HostDest);
    bus.seed_reg(refill_tp, 12);
    bus.seed_reg(dest_hp, 64);
    bus.ddr_write_u32(0x5100_003c, 512);
    bus.ddr_write_u32(0x5100_0040, 32);
    host_rx.sync(&mut bus);
    assert_eq!(bus.peek_reg(refill_hp), 512);
    assert_eq!(bus.peek_reg(refill_tp), 12);
    assert_eq!(bus.peek_reg(dest_hp), 64);
    assert_eq!(bus.peek_reg(dest_tp), 32);

    // Dynamic RXOLE FP Data routing to REO2SW on WMAC2: 0 -> 1 enables FP Data, 1 -> 0 restores DROP-all.
    let rxpcu2 = RxPcuController::new(WmacId::Wmac2);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut bus, 0x0f);
    let mut router = MacAssocPeerRouter::new(WmacId::Wmac2);
    assert!(!rxpcu2.read_rxole_fp_data_routing_enabled(&bus));
    assert!(router.on_peer_assoc(&mut bus));
    assert!(rxpcu2.read_rxole_fp_data_routing_enabled(&bus));
    assert_eq!(
        bus.peek_reg(rxpcu2.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        RxPcuController::RXOLE_DATA_RING_FP_REO
    );

    // 2. Protected Management TX/RX & Data TX PN Sync on WMAC2 for CCMP-128 and GCMP-256.
    let bss = ApBss {
        vdev_id: VDEV_2G,
        bssid: AP_MAC_2G,
        privacy: true,
    };
    let mut frame_buf = [0u8; FRAME_CAPACITY];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];

    for (wmi_cipher, key_bytes, hal_cipher, mic_len) in [
        (4u32, &[0x33u8; 16][..], 6u8, 8u16),   // CCMP-128
        (9u32, &[0x77u8; 32][..], 10u8, 16u16), // GCMP-256
    ] {
        let mut peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, 17, 17, 0);
        peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
        assert!(peer.apply_linux_key(wmi_cipher, 0, true, key_bytes, [0; 8]));
        peer.set_authorized(true);

        // (a) Send 3 firmware-encapsulated data frames -> advances peer.tx_pn from 1 to 4.
        let ip_msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x0800, &[0xaa; 40]);
        let exit = make_tcl_exit(0x6724_5000, 0x501, ip_msdu.len(), 0, 2, 0);
        let pkt = ApTxPacket::parse(bss, &exit, &ip_msdu).expect("parse data MSDU");
        for i in 0..3u16 {
            let sched = ApTxSchedule {
                tlv_paddr: DATA_TLV_BASE,
                frame_paddr: DATA_FRAME_BASE,
                ppdu_id: 40 + i as u8,
                ring_idx: HWSCH_RING_MGMT,
                mac_id: 1,
                seq_num: 100 + i,
                chain_mask: SINGLE_CHAIN_0_MASK,
                power_half_dbm: 20,
            };
            let _ = pkt
                .build(sched, Some(&mut peer), &mut frame_buf, &mut tlv_buf)
                .expect("data TX must advance peer.tx_pn");
        }
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 4);

        // (b) Send mac80211 protected unicast management frame (host PN = 1) -> must rewrite IV
        //     to synchronized peer.tx_pn = 4 and advance peer.tx_pn to 5!
        let mgmt_params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(DATA_TLV_BASE),
            frame_paddr: u64::from(DATA_FRAME_BASE),
            frame_len_no_fcs: 24 + 8 + 2 + mic_len,
            ppdu_id: 50,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            vdev_id: VDEV_2G,
            is_5ghz: false,
            is_beacon: false,
            no_ack: false,
            frame_ctl: 0x40c0, // Protected Deauth
            seq_num: 103,
            ra_mac: STA_MAC_2G,
            ta_mac: AP_MAC_2G,
            tx_chain_mask: SINGLE_CHAIN_0_MASK,
            tx_power_half_dbm: 20,
        };
        let host_iv_1 = [1, 0, 0, 0x20, 0, 0, 0, 0];
        let (_, staged_iv) =
            build_hwsch_offloaded_mgmt_tx(&mut tlv_buf, &mgmt_params, &mut peer, host_iv_1)
                .expect("protected mgmt TX must sync with data tx_pn");
        assert_eq!(staged_iv, [4, 0, 0, 0x20, 0, 0, 0, 0]);
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 5);

        // Replaying host PN = 1 must be rejected.
        assert!(
            build_hwsch_offloaded_mgmt_tx(&mut tlv_buf, &mgmt_params, &mut peer, host_iv_1)
                .is_err()
        );

        // Next data frame must continue cleanly at PN = 5 -> 6.
        let sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 51,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num: 104,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: 20,
        };
        let _ = pkt
            .build(sched, Some(&mut peer), &mut frame_buf, &mut tlv_buf)
            .expect("data TX after protected mgmt must continue monotonic PN");
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 6);

        // (c) Protected management RX via WMAC2 RXDMA0 tagged buffer: fresh PN accepted,
        //     replay rejected, and retired PTK after reassociation rejected.
        let rx_iv = [1, 0, 0, 0x20, 0, 0, 0, 0];
        let rx_buf = tagged_protected_mgmt_rx_buffer(STA_MAC_2G, 17, hal_cipher, rx_iv);
        let parsed = parse_rxdma_local_pkt_buffer(&rx_buf, 112)
            .expect("hardware-authenticated 2.4G protected mgmt RX must parse");
        assert_eq!(parsed.legacy_rate_kbps, Some(1_000));
        let prot = parsed.protection.expect("protection metadata present");
        assert!(prot.accept(&mut peer, VDEV_2G, STA_MAC_2G));
        assert_eq!(u64::from_le_bytes(peer.rx_pn), 1);
        assert!(
            !prot.accept(&mut peer, VDEV_2G, STA_MAC_2G),
            "replayed protected mgmt RX PN must be rejected"
        );

        let rx_iv_2 = [2, 0, 0, 0x20, 0, 0, 0, 0];
        let rx_buf_2 = tagged_protected_mgmt_rx_buffer(STA_MAC_2G, 17, hal_cipher, rx_iv_2);
        let prot_2 = parse_rxdma_local_pkt_buffer(&rx_buf_2, 112)
            .unwrap()
            .protection
            .unwrap();
        peer.retire_pairwise_key();
        assert!(
            !prot_2.accept(&mut peer, VDEV_2G, STA_MAC_2G),
            "retired PTK after reassociation must reject protected mgmt RX"
        );
    }

    assert!(router.on_peer_delete(&mut bus));
    assert!(!rxpcu2.read_rxole_fp_data_routing_enabled(&bus));
    assert_eq!(
        bus.peek_reg(reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0),
        0x1111_1111
    );
    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_wave1_ofdm_rate_series_and_pmf_igtk_gate() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_rate, HwCipherType, HwIgtkEntry, LegacyRateSeries,
        LegacyTxRate, TxRateAttempt,
    };

    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();
    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");

    let hwsch2 = HwschController::new(WmacId::Wmac2);
    hwsch2.init_fes_scheduler(&mut bus, 0x030f);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut bus,
            HWSCH_RING_MGMT,
            u64::from(ring9_base),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup WMAC2 Ring 9");

    // 1. 2.4 GHz 802.11g OFDM -> 11b CCK fallback rate series on WMAC2 data + mgmt TX.
    let series = LegacyRateSeries::for_2g_ofdm(LegacyTxRate::Ofdm54M);
    assert_eq!(
        series.stage(0),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm54M, 2))
    );
    assert_eq!(
        series.stage(1),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm24M, 2))
    );
    assert_eq!(
        series.stage(2),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm6M, 2))
    );
    assert_eq!(
        series.stage(3),
        Some(TxRateAttempt::new(LegacyTxRate::Cck2M, 2))
    );

    let bss = ApBss {
        vdev_id: VDEV_2G,
        bssid: AP_MAC_2G,
        privacy: true,
    };
    let mut peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, 9, 9, 0);
    peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
    assert!(peer.apply_linux_key(4, 0, true, &[0x44; 16], [0; 8]));
    peer.set_authorized(true);

    let msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x0800, &[0xbb; 1200]);
    let exit = make_tcl_exit(0x6724_6000, 0x601, msdu.len(), 0, 2, 0);
    let pkt = ApTxPacket::parse(bss, &exit, &msdu).expect("parse 1200B IPv4 MSDU");
    let mut frame_buf = [0u8; FRAME_CAPACITY];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];

    for idx in 0..series.len() {
        let attempt = series.stage(idx).expect("valid rate series stage");
        let sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 60 + idx as u8,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num: 200 + idx as u16,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: 20,
        };
        let (cmd, mpdu_len) = pkt
            .build_with_rate(
                sched,
                attempt,
                Some(&mut peer),
                &mut frame_buf,
                &mut tlv_buf,
            )
            .expect("2.4G OFDM/CCK rate stage must build");
        assert_eq!((cmd.flags0 >> 25) & 0xf, u32::from(attempt.retries));
        assert!(attempt.rate.estimated_ppdu_us((mpdu_len + 4) as u16) <= 12_000);
        // Stock q6_fw.elf `0x4b4307c0` ERP-OFDM mandatory response rate LUT (6/12/24 Mbps)
        // and CCK 1 Mbps (`0x31`) response encoding in WIFIPDG_FES_SETUP_E (+0x124) &
        // WIFIPCU_PPDU_SETUP_INIT_E (+0x18c / +0x198).
        const STOCK_OFDM_RESP_LUT: [u32; 8] = [1, 1, 2, 3, 1, 1, 2, 3];
        let tlv_word = |off: usize| u32::from_le_bytes(tlv_buf[off..off + 4].try_into().unwrap());
        if attempt.rate.pkt_type() == ath11k_wcss_hw::umac_lmac_hw::PpduPktType::Dot11a {
            let expected_resp_code = STOCK_OFDM_RESP_LUT[usize::from(attempt.rate.hw_rate_code())];
            assert_eq!(tlv_word(0x124), expected_resp_code << 4);
            assert_eq!(tlv_word(0x18c), u32::from(SINGLE_CHAIN_0_MASK) << 1);
            assert_eq!((tlv_word(0x198) >> 10) & 0x0f, expected_resp_code);
        } else {
            assert_eq!(tlv_word(0x124), 0x31);
            assert_eq!(
                tlv_word(0x18c),
                (1 << 25) | (u32::from(SINGLE_CHAIN_0_MASK) << 1)
            );
            assert_eq!(
                (tlv_word(0x198) >> 10) & 0x0f,
                u32::from(attempt.rate.hw_rate_code())
            );
        }
        bus.ddr_write_dma_checked(
            WmacId::Wmac2.phys_base(),
            DATA_FRAME_BASE,
            &frame_buf[..mpdu_len],
        );
        bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
        write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, idx as u16, &cmd);
        hwsch2
            .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, (idx as u16) + 1)
            .expect("kick WMAC2 Ring 9");
    }
    assert_eq!(bus.drain_hwsch_kicks().len(), series.len());

    // Negative check: 11b CCK rate MUST be rejected on 5 GHz (is_5ghz = true).
    let bad_5g_params = HwschTxFrameParams {
        tlv_base_paddr: u64::from(DATA_TLV_BASE),
        frame_paddr: u64::from(DATA_FRAME_BASE),
        frame_len_no_fcs: 40,
        ppdu_id: 70,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 0,
        vdev_id: 0,
        is_5ghz: true,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x0050,
        seq_num: 1,
        ra_mac: STA_MAC_2G,
        ta_mac: AP_MAC_5G,
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        tx_power_half_dbm: 20,
    };
    assert!(build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &bad_5g_params,
        TxRateAttempt::new(LegacyTxRate::Cck11M, 2),
    )
    .is_err());

    // Verify 2.4 GHz 11g OFDM RX legacy rate decoding (6 Mbps & 54 Mbps) via RXDMA0 tagged buffer.
    let mut ofdm_rx_buf =
        tagged_protected_mgmt_rx_buffer(STA_MAC_2G, 9, 6, [1, 0, 0, 0x20, 0, 0, 0, 0]);
    for (hw_code, expected_kbps) in [(3u32, 6_000u32), (4u32, 54_000u32)] {
        let info3 = (hw_code << 15) | 40; // packet_type = 0 (11a/g OFDM), SNR = 40
        ofdm_rx_buf[0x94..0x98].copy_from_slice(&info3.to_le_bytes());
        let parsed = parse_rxdma_local_pkt_buffer(&ofdm_rx_buf, 112)
            .expect("2.4G 11g OFDM tagged RX must parse");
        assert_eq!(parsed.legacy_rate_kbps, Some(expected_kbps));
    }

    // 2. PMF / IGTK (`key_id` 4 & 5) handling: must preserve GTK slots 0..=3 on `HwPeerEntry`
    //    and `RxPeerEntry` while storing BIP-CMAC-128 / BIP-GMAC-256 in `HwIgtkEntry`.
    let mut gtk_peer = HwPeerEntry::new_open(AP_MAC_2G, VDEV_2G, 1, 1, 0);
    let mut rx_gtk = RxPeerEntry::new(gtk_peer.sw_peer_id, VDEV_2G);
    let gtk_bytes = [0x99u8; 16];
    assert!(gtk_peer.apply_linux_key(4, 1, false, &gtk_bytes, [0; 8]));
    assert!(rx_gtk.update_key(&gtk_peer, 1, false));
    let rx_gtk_before = rx_gtk;

    assert!(HwCipherType::is_bip_linux_wmi(7, 16)); // BIP-CMAC-128
    assert!(HwCipherType::is_bip_linux_wmi(10, 32)); // BIP-GMAC-256
    assert!(!HwCipherType::is_bip_linux_wmi(4, 16));

    // Group IGTK key_id 4/5 is a safe no-op on HwPeerEntry and does not clobber GTK slot 1.
    assert!(gtk_peer.apply_linux_key(7, 4, false, &[0x12; 16], [1, 0, 0, 0, 0, 0, 0, 0]));
    assert!(gtk_peer.apply_linux_key(10, 5, false, &[0x34; 32], [2, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!gtk_peer.apply_linux_key(7, 4, true, &[0x12; 16], [0; 8])); // pairwise IGTK rejected
    assert_eq!(gtk_peer.key_id, 1);
    assert_eq!(&gtk_peer.key[..16], &gtk_bytes);
    assert_eq!(rx_gtk.control, rx_gtk_before.control);
    assert_eq!(rx_gtk.keys, rx_gtk_before.keys);

    let mut igtk4 = HwIgtkEntry::zeroed();
    assert!(igtk4.apply_linux_igtk(VDEV_2G, 7, 4, false, &[0x12; 16], [1, 2, 3, 4, 5, 6, 0, 0]));
    assert!(igtk4.valid && igtk4.key_id == 4 && igtk4.key_len == 16);
    assert_eq!(igtk4.ipn, [1, 2, 3, 4, 5, 6]);
    assert!(!igtk4.apply_linux_igtk(VDEV_2G, 7, 4, true, &[0x12; 16], [0; 8]));
    assert!(igtk4.apply_linux_igtk(VDEV_2G, 0, 4, false, &[], [0; 8]));
    assert!(!igtk4.valid);

    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_wave2_ht20_mcs0_7_encrypted_sgi_ldpc_and_safety_gate() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_tx_rate, HtRateSeries, HtTxRate, LegacyTxRate, TxRate,
        TxRateSpec,
    };

    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();
    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");
    configure_address_search(&mut bus, WmacId::Wmac2, SIM_AST_DDR_BASE);
    let crypto2 = CryptoController::new(WmacId::Wmac2);
    crypto2.enable_key_cache(&mut bus);

    let hwsch2 = HwschController::new(WmacId::Wmac2);
    hwsch2.init_fes_scheduler(&mut bus, 0x030f);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut bus,
            HWSCH_RING_MGMT,
            u64::from(ring9_base),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup WMAC2 Ring 9");

    let mut ap_rings = ApTxRings::new();
    ap_rings.init(&mut bus);

    let bss = ApBss {
        vdev_id: VDEV_2G,
        bssid: AP_MAC_2G,
        privacy: true,
    };
    let host_ip_addr = 0x6724_7000u32;
    let msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x0800, &[0xcd; 1400]);
    bus.ddr_write_bytes(host_ip_addr, &msdu);

    let mut frame_buf = [0u8; FRAME_CAPACITY];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let word = |buf: &[u8], off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());

    // 1. Verify all 8 HT20 1SS MCS (0..=7) across LGI/SGI & BCC/LDPC on encrypted CCMP-128 & GCMP-256
    //    data TX on WMAC2, proving `set_local_tx_key` preserves `out[0x264]` bit[12] (BW20 Short GI)!
    let mut tcl_slot = 0u32;
    let mut ring9_slot = 0u16;
    let mut seq_num = 300u16;

    for (cipher_idx, (wmi_cipher, key_bytes, expected_trailer)) in [
        (4u32, &[0x5au8; 16][..], 8usize),  // WPA2 CCMP-128
        (9u32, &[0xa5u8; 32][..], 16usize), // WPA3 GCMP-256
    ]
    .iter()
    .enumerate()
    {
        let sw_peer_id = 11u16 + cipher_idx as u16;
        let mut peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, sw_peer_id, sw_peer_id, 0);
        peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
        assert!(peer.apply_linux_key(*wmi_cipher, 0, true, key_bytes, [0; 8]));
        peer.set_authorized(true);

        let mut expected_pn = 1u64;
        for mcs in 0u8..=7u8 {
            let short_gi = (mcs & 1) == 1;
            let ldpc = mcs >= 4;
            let ht_rate = HtTxRate::new(mcs, short_gi, ldpc).expect("valid HT20 1SS MCS 0..=7");
            assert_eq!(ht_rate.mcs(), mcs);
            assert_eq!(ht_rate.short_gi(), short_gi);
            assert_eq!(ht_rate.ldpc(), ldpc);
            assert!(ht_rate.kbps() >= 6_500 && ht_rate.kbps() <= 72_200);
            assert!(ht_rate.ndbps() >= 26 && ht_rate.ndbps() <= 260);
            assert!(ht_rate.estimated_ppdu_us(1500) <= 2_500);

            let exit = make_tcl_exit(
                host_ip_addr,
                0x700 + (cipher_idx as u32) * 16 + u32::from(mcs),
                msdu.len(),
                0,
                2,
                0,
            );
            enqueue_tcl_exit(&mut bus, tcl_slot, &exit);
            tcl_slot += 1;

            let front = *ap_rings.front(&bus).expect("HT20 MSDU at TCL2FW front");
            let (dma_addr, dma_len) = front.host_buffer().expect("valid host DMA");
            let host_bytes = bus.ddr_read_bytes(dma_addr, dma_len);
            let pkt = ApTxPacket::parse(bss, &front, &host_bytes).expect("parse HT20 MSDU");

            let sched = ApTxSchedule {
                tlv_paddr: DATA_TLV_BASE,
                frame_paddr: DATA_FRAME_BASE,
                ppdu_id: 80 + mcs,
                ring_idx: HWSCH_RING_MGMT,
                mac_id: 1,
                seq_num,
                chain_mask: SINGLE_CHAIN_0_MASK,
                power_half_dbm: 20,
            };
            seq_num += 1;
            let retries = 4u8;
            let (cmd, mpdu_len) = pkt
                .build_with_tx_rate(
                    sched,
                    TxRateSpec::ht20(ht_rate, retries),
                    Some(&mut peer),
                    &mut frame_buf,
                    &mut tlv_buf,
                )
                .expect("encrypted 2.4G HT20 data TX must build");

            assert_eq!(mpdu_len, 26 + 8 + 8 + 1400 + expected_trailer);
            assert_eq!((cmd.flags0 >> 25) & 0xf, u32::from(retries));
            assert_eq!(
                word(&tlv_buf, 0x0e4),
                (u32::from(ldpc) << 30) | (1 << 29) | (2 << 25) | (1 << 1)
            );
            assert_eq!(
                word(&tlv_buf, 0x0e8),
                1 | (u32::from(short_gi) << 1) | (20 << 3) | (1 << 19)
            );
            // Stock q6_fw.elf `0x4b430ab0`: HT20 MCS 0..=7 expects mandatory ERP-OFDM ACK
            // (`pkt_type = 0`, 6/12/24 Mbps: rate codes `[3, 2, 2, 1, 1, 1, 1, 1]`), never HT ACK.
            const STOCK_HT_RESP_LUT: [u32; 8] = [3, 2, 2, 1, 1, 1, 1, 1];
            let expected_resp_code = STOCK_HT_RESP_LUT[usize::from(mcs)];
            assert_eq!(word(&tlv_buf, 0x124), expected_resp_code << 4);
            assert_eq!(word(&tlv_buf, 0x18c), u32::from(SINGLE_CHAIN_0_MASK) << 1);
            assert_eq!((word(&tlv_buf, 0x198) >> 10) & 0x0f, expected_resp_code);
            // Critical regression gate (#28): `set_local_tx_key` MUST preserve BW20 Short GI bit[12]!
            assert_eq!(
                word(&tlv_buf, 0x264),
                (u32::from(sw_peer_id) << 16) | (u32::from(short_gi) << 12)
            );
            assert_eq!(word(&tlv_buf, 0x268), u32::from(ldpc) << 2);

            expected_pn += 1;
            assert_eq!(u64::from_le_bytes(peer.tx_pn), expected_pn);

            bus.ddr_write_dma_checked(
                WmacId::Wmac2.phys_base(),
                DATA_FRAME_BASE,
                &frame_buf[..mpdu_len],
            );
            bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
            write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
            ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
            hwsch2
                .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
                .expect("kick WMAC2 Ring 9 for HT20");
            assert_eq!(bus.drain_hwsch_kicks().len(), 1);
            assert!(ap_rings.finish(&mut bus, true, sw_peer_id));
            // Advance WBM consumer TP so FW2WBM never fills during the loop.
            let wbm_hp = RegIo::read32(&bus, wbm::FW2WBM_RELEASE.r2_hp_phys());
            RegIo::write32(&mut bus, wbm::FW2WBM_RELEASE.r2_tp_phys(), wbm_hp);
        }

        // 2. Verify RF safety caps on HT20 TX:
        //    - 1-chain (`0x01`) is capped at `<= 20` half-dBm (10 dBm) and 1SS only.
        //    - Wave 3B-1 2-chain (`0x03`) is capped at `<= 28` half-dBm (14 dBm) and `<= 2SS`.
        //    - Any unsupported chain mask (`0x00`, `0x02`, `0x0f`) or over-power or `nss > chains`
        //      MUST be rejected without advancing `peer.tx_pn`!
        let exit = make_tcl_exit(host_ip_addr, 0x7f0 + cipher_idx as u32, msdu.len(), 0, 2, 0);
        let pkt = ApTxPacket::parse(bss, &exit, &msdu).expect("parse MSDU");
        for (bad_chain, bad_pwr, rate) in [
            (0x00u8, 20u8, HtTxRate::mcs7().with_short_gi(true)),
            (0x02, 20, HtTxRate::mcs7().with_short_gi(true)),
            (0x0f, 20, HtTxRate::mcs7().with_short_gi(true)),
            (0x01, 22, HtTxRate::mcs7().with_short_gi(true)),
            (0x01, 40, HtTxRate::mcs7().with_short_gi(true)),
            (0x03, 30, HtTxRate::mcs7().with_short_gi(true)),
            (0x03, 40, HtTxRate::mcs15().with_short_gi(true)),
            (0x01, 20, HtTxRate::mcs8()),
        ] {
            let bad_sched = ApTxSchedule {
                tlv_paddr: DATA_TLV_BASE,
                frame_paddr: DATA_FRAME_BASE,
                ppdu_id: 95,
                ring_idx: HWSCH_RING_MGMT,
                mac_id: 1,
                seq_num,
                chain_mask: bad_chain,
                power_half_dbm: bad_pwr,
            };
            assert!(
                pkt.build_with_tx_rate(
                    bad_sched,
                    TxRateSpec::ht20(rate, 2),
                    Some(&mut peer),
                    &mut frame_buf,
                    &mut tlv_buf,
                )
                .is_err(),
                "HT20 TX must reject chain_mask=0x{bad_chain:x}, power_half_dbm={bad_pwr}, mcs={}",
                rate.mcs()
            );
        }
        assert_eq!(
            u64::from_le_bytes(peer.tx_pn),
            expected_pn,
            "rejected HT20 RF safety checks must not advance peer.tx_pn"
        );

        // Verify Wave 3B-1 2-chain (`0x03`, 14 dBm = `28` half-dBm, 2SS `MCS 15 SGI`) builds cleanly.
        let good_2x2_sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 96,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num,
            chain_mask: 0x03,
            power_half_dbm: 28,
        };
        let (cmd_2x2, _) = pkt
            .build_with_tx_rate(
                good_2x2_sched,
                TxRateSpec::ht20(HtTxRate::mcs15().with_short_gi(true), 2),
                Some(&mut peer),
                &mut frame_buf,
                &mut tlv_buf,
            )
            .expect("Wave 3B-1 2x2 14 dBm MCS15 SGI must build cleanly");
        assert_eq!(cmd_2x2.schedule_id & 0xff, 96);
        assert_eq!(word(&tlv_buf, 0x18c), 0x03 << 1);
        assert_eq!(
            (word(&tlv_buf, 0x248) >> 11) & 0x7,
            1,
            "2SS MCS15 must set WIFIPDG_USER_SETUP_E+0x08 (+0x248) nss_minus1=1"
        );
        expected_pn += 1;
        assert_eq!(u64::from_le_bytes(peer.tx_pn), expected_pn);
    }

    // 3. Verify `HtRateSeries::for_2g_ht20` fallback ladders (MCS 7 SGI LDPC -> MCS 4 -> MCS 1 -> 6M OFDM;
    //    MCS 0 -> 6M OFDM -> 2M CCK -> 1M CCK) execute cleanly on WMAC2.
    let series_hi = HtRateSeries::for_2g_ht20(HtTxRate::mcs7().with_short_gi(true).with_ldpc(true));
    assert_eq!(series_hi.len(), 4);
    assert_eq!(
        series_hi.stage(0),
        Some(TxRateSpec::ht20(
            HtTxRate::mcs7().with_short_gi(true).with_ldpc(true),
            2
        ))
    );
    assert_eq!(
        series_hi.stage(1),
        Some(TxRateSpec::ht20(HtTxRate::mcs4().with_ldpc(true), 2))
    );
    assert_eq!(
        series_hi.stage(2),
        Some(TxRateSpec::ht20(HtTxRate::mcs1().with_ldpc(true), 2))
    );
    assert_eq!(
        series_hi.stage(3),
        Some(TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2))
    );

    let series_lo = HtRateSeries::for_2g_ht20(HtTxRate::mcs0());
    assert_eq!(series_lo.len(), 4);
    assert_eq!(
        series_lo.stage(0),
        Some(TxRateSpec::ht20(HtTxRate::mcs0(), 2))
    );
    assert_eq!(
        series_lo.stage(1),
        Some(TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2))
    );
    assert_eq!(
        series_lo.stage(2),
        Some(TxRateSpec::legacy(LegacyTxRate::Cck2M, 2))
    );
    assert_eq!(
        series_lo.stage(3),
        Some(TxRateSpec::legacy(LegacyTxRate::Cck1M, 2))
    );

    // Execute every stage of `series_hi` through `ApTxPacket::build_with_tx_rate`.
    let mut peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, 15, 15, 0);
    peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
    assert!(peer.apply_linux_key(4, 0, true, &[0x22; 16], [0; 8]));
    peer.set_authorized(true);
    let exit = make_tcl_exit(host_ip_addr, 0x810, msdu.len(), 0, 2, 0);
    let pkt = ApTxPacket::parse(bss, &exit, &msdu).expect("parse MSDU");
    for stage_idx in 0..series_hi.len() {
        let spec = series_hi.stage(stage_idx).expect("valid stage");
        let sched = ApTxSchedule {
            tlv_paddr: DATA_TLV_BASE,
            frame_paddr: DATA_FRAME_BASE,
            ppdu_id: 100 + stage_idx as u8,
            ring_idx: HWSCH_RING_MGMT,
            mac_id: 1,
            seq_num: seq_num + stage_idx as u16,
            chain_mask: SINGLE_CHAIN_0_MASK,
            power_half_dbm: 20,
        };
        let (cmd, mpdu_len) = pkt
            .build_with_tx_rate(sched, spec, Some(&mut peer), &mut frame_buf, &mut tlv_buf)
            .expect("HtRateSeries stage must build");
        assert!(matches!(spec.rate, TxRate::Ht20(_) | TxRate::Legacy(_)));
        bus.ddr_write_dma_checked(
            WmacId::Wmac2.phys_base(),
            DATA_FRAME_BASE,
            &frame_buf[..mpdu_len],
        );
        bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
        write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
        ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
        hwsch2
            .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
            .expect("kick WMAC2 Ring 9 for HtRateSeries stage");
    }
    assert_eq!(bus.drain_hwsch_kicks().len(), series_hi.len());

    // 4. Negative gate: HT20 MUST be rejected on beacons (`is_beacon: true`).
    let beacon_ht_params = HwschTxFrameParams {
        tlv_base_paddr: u64::from(DATA_TLV_BASE),
        frame_paddr: u64::from(DATA_FRAME_BASE),
        frame_len_no_fcs: 120,
        ppdu_id: 110,
        ring_idx: HWSCH_RING_BEACON,
        mac_id: 1,
        vdev_id: VDEV_2G,
        is_5ghz: false,
        is_beacon: true,
        no_ack: true,
        frame_ctl: 0x0080,
        seq_num: 1,
        ra_mac: [0xff; 6],
        ta_mac: AP_MAC_2G,
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        tx_power_half_dbm: 20,
    };
    assert!(build_hwsch_cmd_type2_tx_with_tx_rate(
        &mut tlv_buf,
        &beacon_ht_params,
        TxRateSpec::ht20(HtTxRate::mcs0(), 0),
    )
    .is_err());

    // 5. Verify tagged RXDMA0 buffer with `packet_type == 2` (11n HT) does not misdecode as legacy OFDM.
    let mut ht_rx_buf =
        tagged_protected_mgmt_rx_buffer(STA_MAC_2G, 15, 6, [1, 0, 0, 0x20, 0, 0, 0, 0]);
    let info3_ht = (3u32 << 15) | (2u32 << 8) | 40;
    ht_rx_buf[0x94..0x98].copy_from_slice(&info3_ht.to_le_bytes());
    let parsed_ht =
        parse_rxdma_local_pkt_buffer(&ht_rx_buf, 112).expect("tagged HT mgmt RX must parse");
    assert_eq!(parsed_ht.legacy_rate_kbps, None);

    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}

fn tagged_open_mgmt_rx_buffer(frame_no_fcs: &[u8], info3: u32, sw_peer_id: u16) -> [u8; 512] {
    let mut buf = [0u8; 512];
    let raw_len = (frame_no_fcs.len() + 4) as u32;
    let fc = u16::from_le_bytes([frame_no_fcs[0], frame_no_fcs[1]]);
    for (offset, word) in [
        (0x08, 0x31a6u32),
        (0x0c, 0x8001_0010),
        (0x10, 0x0230_0141),
        (0x14, 0x8000_0002),
        (0x18, 0x1819e),
        (0x1c, 0x8001_2010),
        (0x20, u32::from(sw_peer_id) << 16),
        (0x24, 0x0004_025f),
        (0x54, u32::from(fc)),
        (0x7c, 0x81a2),
        (0x84, raw_len),
        (0x94, info3),
        (0x98, 0x2234_5678),
        (0xa0, 0x111a4),
        (0xe8, 0x21a0),
        (0xf0, 0x0024_0000),
    ] {
        buf[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    let payload = 0x114;
    buf[payload..payload + frame_no_fcs.len()].copy_from_slice(frame_no_fcs);
    buf
}

#[test]
fn wifi_2g_wave3a_block_ack_addba_delba_and_hwsch_integration_gate() {
    use ath11k_ipq_fw::ba::{
        build_addba_req, build_addba_resp, build_delba, classify_block_ack_action_frame,
        parse_addba_req, parse_addba_resp, parse_delba, AddbaResponse, BaTransition, DelbaFrame,
        TxBaSessionState, TxBaSessionTable, ACTION_ADDBA_REQ, ACTION_ADDBA_RESP, ACTION_DELBA,
        ADDBA_REQ_FRAME_LEN, ADDBA_RESP_FRAME_LEN, BA_DEFAULT_WIN_SIZE, BA_STATUS_REQUEST_DECLINED,
        BA_STATUS_SUCCESS, DELBA_FRAME_LEN, DELBA_REASON_END_BA, DELBA_REASON_TIMEOUT,
        FC_MGMT_ACTION,
    };
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_rate, LegacyTxRate, TxRateAttempt,
    };

    assert!(
        core::mem::size_of::<TxBaSessionTable>() <= 16_384,
        "TxBaSessionTable must fit within 16 KiB static Q6 .bss budget"
    );

    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();
    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");
    let hwsch2 = HwschController::new(WmacId::Wmac2);
    hwsch2.init_fes_scheduler(&mut bus, 0x030f);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut bus,
            HWSCH_RING_MGMT,
            u64::from(ring9_base),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup WMAC2 Ring 9");

    let mut ba = TxBaSessionTable::new();
    let peer_id = 7u16;
    let tid = 0u8; // BE
    assert!(ba.can_initiate(peer_id, tid));

    // 1. AP initiates TX BA on (peer_id=7, tid=0), builds 33B ADDBA Request, and schedules it on
    //    WMAC2 HWSCH Ring 9 at 6 Mbps 11g OFDM.
    let addba_params = ba
        .begin_addba(peer_id, tid, 0x0ffe, BA_DEFAULT_WIN_SIZE, 5)
        .expect("begin_addba must transition Idle -> Pending");
    assert!(!ba.can_initiate(peer_id, tid));
    let mut addba_req_frame = [0u8; 64];
    let req_len = build_addba_req(
        STA_MAC_2G,
        AP_MAC_2G,
        AP_MAC_2G,
        101,
        &addba_params,
        &mut addba_req_frame,
    )
    .expect("build 33B ADDBA Request");
    assert_eq!(req_len, ADDBA_REQ_FRAME_LEN);
    assert_eq!(
        classify_block_ack_action_frame(&addba_req_frame[..req_len]),
        Some(ACTION_ADDBA_REQ)
    );
    assert_eq!(
        parse_addba_req(&addba_req_frame[..req_len]),
        Some(addba_params)
    );

    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let req_tx = HwschTxFrameParams {
        tlv_base_paddr: u64::from(DATA_TLV_BASE),
        frame_paddr: u64::from(DATA_FRAME_BASE),
        frame_len_no_fcs: req_len as u16,
        ppdu_id: 120,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 1,
        vdev_id: VDEV_2G,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: FC_MGMT_ACTION,
        seq_num: 101,
        ra_mac: STA_MAC_2G,
        ta_mac: AP_MAC_2G,
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        tx_power_half_dbm: 20,
    };
    let cmd_req = build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &req_tx,
        TxRateAttempt::new(LegacyTxRate::Ofdm6M, 4),
    )
    .expect("schedule ADDBA Request on WMAC2 Ring 9");
    bus.ddr_write_dma_checked(
        WmacId::Wmac2.phys_base(),
        DATA_FRAME_BASE,
        &addba_req_frame[..req_len],
    );
    bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
    write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, 0, &cmd_req);
    hwsch2
        .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, 1)
        .expect("kick WMAC2 Ring 9 for ADDBA Request");
    assert_eq!(bus.drain_hwsch_kicks().len(), 1);

    // 2. Client replies with ADDBA Response (buffer_size=32, amsdu_supported=true) delivered via
    //    WMAC2 RXDMA0 tagged 6 Mbps OFDM local RX buffer -> parse -> activate TX BA!
    let client_resp = AddbaResponse {
        dialog_token: addba_params.dialog_token,
        status_code: BA_STATUS_SUCCESS,
        tid,
        buffer_size: 32,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: true,
    };
    let mut resp_frame = [0u8; 64];
    let resp_len = build_addba_resp(
        AP_MAC_2G,
        STA_MAC_2G,
        AP_MAC_2G,
        202,
        &client_resp,
        &mut resp_frame,
    )
    .expect("build 33B ADDBA Response");
    assert_eq!(resp_len, ADDBA_RESP_FRAME_LEN);

    let info3_6m_ofdm = (3u32 << 15) | 42; // pkt_type=0 (OFDM), rate_code=3 (6M), SNR=42
    let rx_buf = tagged_open_mgmt_rx_buffer(&resp_frame[..resp_len], info3_6m_ofdm, peer_id);
    let parsed_rx = parse_rxdma_local_pkt_buffer(&rx_buf, (resp_len + 4) as u16)
        .expect("WMAC2 RXDMA0 tagged ADDBA Response must parse");
    assert_eq!(parsed_rx.legacy_rate_kbps, Some(6_000));
    let rx_frame =
        &rx_buf[parsed_rx.payload_offset..parsed_rx.payload_offset + parsed_rx.frame_len_no_fcs];
    assert_eq!(
        classify_block_ack_action_frame(rx_frame),
        Some(ACTION_ADDBA_RESP)
    );
    let parsed_resp = parse_addba_resp(rx_frame).expect("parse ADDBA Response");
    assert_eq!(parsed_resp, client_resp);

    // Protected (still-encrypted) Action frames must be rejected by BA parser.
    let mut encrypted_resp = resp_frame;
    encrypted_resp[1] |= 0x40; // FC_PROTECTED
    assert_eq!(parse_addba_resp(&encrypted_resp[..resp_len]), None);

    // Feed parsed ADDBA Response into TxBaSessionTable -> Pending -> Active (win_size=32).
    assert_eq!(
        ba.on_addba_resp(peer_id, &parsed_resp, 10),
        BaTransition::Activated {
            tid,
            win_size: 32,
            ssn: 0x0ffe,
            amsdu_supported: true,
        }
    );
    assert!(ba.is_active(peer_id, tid));
    assert_eq!(ba.active_win_size(peer_id, tid), Some(32));

    // Verify 12-bit SSN wraparound on Active session.
    ba.update_active_ssn(peer_id, tid, 0x1002);
    assert_eq!(
        ba.state(peer_id, tid),
        TxBaSessionState::Active {
            win_size: 32,
            dialog_token: addba_params.dialog_token,
            ssn: 2,
            amsdu_supported: true,
        }
    );

    // 3. Peer Originator DELBA (`initiator=true`) targets peer's own TX BA -> ignored by our TX BA.
    let peer_orig_delba = DelbaFrame::from_originator(tid, DELBA_REASON_END_BA);
    assert_eq!(
        ba.on_delba(peer_id, &peer_orig_delba, 10),
        BaTransition::Ignored
    );
    assert!(ba.is_active(peer_id, tid));

    // 4. Peer Recipient DELBA (`initiator=false`) received via RXDMA0 tears down Active -> Idle.
    let peer_recip_delba = DelbaFrame::from_recipient(tid, DELBA_REASON_END_BA);
    let mut delba_rx_frame = [0u8; 64];
    let delba_len = build_delba(
        AP_MAC_2G,
        STA_MAC_2G,
        AP_MAC_2G,
        203,
        &peer_recip_delba,
        &mut delba_rx_frame,
    )
    .expect("build 30B Recipient DELBA");
    assert_eq!(delba_len, DELBA_FRAME_LEN);
    let delba_rx_buf =
        tagged_open_mgmt_rx_buffer(&delba_rx_frame[..delba_len], info3_6m_ofdm, peer_id);
    let parsed_delba_rx = parse_rxdma_local_pkt_buffer(&delba_rx_buf, (delba_len + 4) as u16)
        .expect("RXDMA0 tagged DELBA must parse");
    let delba_slice = &delba_rx_buf[parsed_delba_rx.payload_offset
        ..parsed_delba_rx.payload_offset + parsed_delba_rx.frame_len_no_fcs];
    assert_eq!(
        classify_block_ack_action_frame(delba_slice),
        Some(ACTION_DELBA)
    );
    let decoded_delba = parse_delba(delba_slice).expect("parse DELBA");
    assert_eq!(
        ba.on_delba(peer_id, &decoded_delba, 4),
        BaTransition::TornDown {
            tid,
            reason_code: DELBA_REASON_END_BA,
            cooldown: 4,
        }
    );
    assert!(!ba.is_active(peer_id, tid));
    for _ in 0..4 {
        assert_eq!(ba.tick_all(4), 0);
    }
    assert!(ba.can_initiate(peer_id, tid));

    // 5. Declined ADDBA triggers bounded exponential backoff; local teardown emits Originator DELBA
    //    scheduled on WMAC2 Ring 9; peer deletion (`retire_peer`) resets all 8 TIDs cleanly.
    let retry1 = ba.begin_addba(peer_id, tid, 10, 64, 3).expect("retry 1");
    let declined = AddbaResponse {
        dialog_token: retry1.dialog_token,
        status_code: BA_STATUS_REQUEST_DECLINED,
        tid,
        buffer_size: 0,
        timeout_tu: 0,
        immediate_ba: true,
        amsdu_supported: false,
    };
    assert_eq!(
        ba.on_addba_resp(peer_id, &declined, 3),
        BaTransition::Rejected {
            tid,
            status_code: BA_STATUS_REQUEST_DECLINED,
            cooldown: 3,
        }
    );
    for _ in 0..3 {
        let _ = ba.tick_peer(peer_id, 3);
    }
    let retry2 = ba.begin_addba(peer_id, tid, 11, 64, 2).expect("retry 2");
    assert_ne!(retry2.dialog_token, retry1.dialog_token);
    // Let pending timeout expire -> doubles backoff (3 * 2 = 6).
    assert_eq!(ba.tick_peer(peer_id, 3), 0);
    assert_eq!(ba.tick_peer(peer_id, 3), 1);
    assert_eq!(
        ba.state(peer_id, tid),
        TxBaSessionState::Idle { cooldown: 6 }
    );

    // Local teardown on a second TID (tid=6, VO) builds Originator DELBA and transmits on Ring 9.
    let _vo = ba.begin_addba(peer_id, 6, 55, 64, 10).expect("VO pending");
    let local_delba = ba
        .teardown_local(peer_id, 6, DELBA_REASON_TIMEOUT, 8)
        .expect("local teardown produces Originator DELBA");
    assert!(local_delba.initiator);
    let mut delba_tx_frame = [0u8; 64];
    let delba_tx_len = build_delba(
        STA_MAC_2G,
        AP_MAC_2G,
        AP_MAC_2G,
        102,
        &local_delba,
        &mut delba_tx_frame,
    )
    .expect("build Originator DELBA");
    let delba_tx_params = HwschTxFrameParams {
        frame_len_no_fcs: delba_tx_len as u16,
        ppdu_id: 121,
        seq_num: 102,
        ..req_tx
    };
    let cmd_delba = build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &delba_tx_params,
        TxRateAttempt::new(LegacyTxRate::Ofdm6M, 4),
    )
    .expect("schedule Originator DELBA");
    bus.ddr_write_dma_checked(
        WmacId::Wmac2.phys_base(),
        DATA_FRAME_BASE,
        &delba_tx_frame[..delba_tx_len],
    );
    bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
    write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, 1, &cmd_delba);
    hwsch2
        .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, 2)
        .expect("kick WMAC2 Ring 9 for DELBA");
    assert_eq!(bus.drain_hwsch_kicks().len(), 1);

    ba.retire_peer(peer_id);
    for t in 0..8u8 {
        assert!(ba.can_initiate(peer_id, t));
    }
    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_regdomain_and_active_passive_scan_scheduler_ota_gate() {
    use ath11k_ipq_fw::regdomain::{
        parse_linux_init_country, parse_linux_pdev_set_regdomain, parse_linux_set_current_country,
        Regdomain2g, RegdomainRegion, WmiRegRule2g, CTL_FCC, REGDMN_FCC_2G,
        WMI_COUNTRY_INFO_TYPE_ALPHA, WMI_DFS_FCC_REGION, WMI_REG_RULE_FLAG_NO_OFDM,
        WMI_REG_RULE_FLAG_PASSIVE, WMI_TAG_PDEV_SET_REGDOMAIN_CMD, WMI_TAG_SET_CURRENT_COUNTRY_CMD,
        WMI_TAG_SET_INIT_COUNTRY_CMD,
    };
    use ath11k_ipq_fw::scan::{
        build_probe_req_2g, parse_linux_start_scan_cmd, parse_linux_stop_scan_cmd, ScanAction,
        ScanScheduler2g, FC_MGMT_PROBE_REQ, WMI_SCAN_ADD_BCAST_PROBE_REQ, WMI_SCAN_EV_BSS_CHANNEL,
        WMI_SCAN_EV_COMPLETED, WMI_SCAN_EV_FOREIGN_CHAN, WMI_SCAN_EV_FOREIGN_CHAN_EXIT,
        WMI_SCAN_EV_STARTED, WMI_SCAN_REASON_CANCELLED, WMI_SCAN_REASON_COMPLETED,
        WMI_SCAN_REASON_TIMEDOUT, WMI_TAG_START_SCAN_CMD, WMI_TAG_STOP_SCAN_CMD,
    };
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_rate, LegacyTxRate, TxRateAttempt,
    };

    assert!(core::mem::size_of::<ScanScheduler2g>() <= 1024);

    let tlv_hdr = |tag: u16, len: usize| (((tag as u32) << 16) | (len as u32)).to_le_bytes();
    let push_u32 = |v: &mut Vec<u8>, val: u32| v.extend_from_slice(&val.to_le_bytes());

    // 1. Parse Linux WMI dynamic regdomain / country commands across US, CN, JP, EU, World.
    let mut rd_tlv = Vec::new();
    rd_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_PDEV_SET_REGDOMAIN_CMD, 28));
    for w in [
        2u32,
        REGDMN_FCC_2G,
        REGDMN_FCC_2G,
        0,
        CTL_FCC,
        CTL_FCC,
        WMI_DFS_FCC_REGION,
    ] {
        push_u32(&mut rd_tlv, w);
    }
    let us = Regdomain2g::from_wmi_regdomain(
        &parse_linux_pdev_set_regdomain(&rd_tlv).expect("parse US regdomain"),
    );
    assert_eq!(us.region, RegdomainRegion::UsFcc);
    assert_eq!(us.max_channel(), 11);
    assert!(!us.is_freq_allowed(2467));

    let mut cn_tlv = Vec::new();
    cn_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_SET_CURRENT_COUNTRY_CMD, 8));
    push_u32(&mut cn_tlv, 2);
    push_u32(&mut cn_tlv, u32::from(b'c') | (u32::from(b'n') << 8));
    let cn = Regdomain2g::from_alpha2(
        parse_linux_set_current_country(&cn_tlv)
            .expect("parse CN country")
            .alpha2,
    );
    assert_eq!(cn.region, RegdomainRegion::Cn);
    assert_eq!(cn.max_channel(), 13);
    assert!(cn.is_active_scan_allowed(2472));

    let mut jp_tlv = Vec::new();
    jp_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_SET_INIT_COUNTRY_CMD, 12));
    push_u32(&mut jp_tlv, 2);
    push_u32(&mut jp_tlv, WMI_COUNTRY_INFO_TYPE_ALPHA);
    push_u32(&mut jp_tlv, u32::from(b'J') | (u32::from(b'P') << 8));
    let jp = Regdomain2g::from_init_country(
        &parse_linux_init_country(&jp_tlv).expect("parse JP init country"),
    );
    assert_eq!(jp.region, RegdomainRegion::JpMkk);
    assert!(jp.channel_info(2484).expect("JP ch14").no_ofdm);
    let mut rules = [WmiRegRule2g {
        start_freq_mhz: 0,
        end_freq_mhz: 0,
        max_bw_mhz: 0,
        max_eirp_dbm: 0,
        flags: 0,
    }; 2];
    assert_eq!(jp.wmi_reg_rules_2g(&mut rules), 2);
    assert_eq!(rules[1].flags, WMI_REG_RULE_FLAG_NO_OFDM);

    let world = Regdomain2g::from_alpha2(*b"00");
    assert_eq!(world.wmi_reg_rules_2g(&mut rules), 2);
    assert_eq!(rules[1].flags, WMI_REG_RULE_FLAG_PASSIVE);
    assert!(world.is_active_scan_allowed(2412));
    assert!(!world.is_active_scan_allowed(2467));
    assert!(!world.is_freq_allowed(2484));

    // 2. Bring up OtaSystemSim on PHYB 2.4 GHz (home channel 6 = 2437 MHz) + WMAC2 Ring 9.
    let bdf = load_hk09_bdf();
    let mut sim = OtaSystemSim::new();
    let _ = sim.boot_and_ping_m3(PhyId::PhyB_2g, None).expect("M3 boot");
    let _ = sim
        .init_umac_and_lmacs(AP_MAC_5G, AP_MAC_2G)
        .expect("init UMAC+LMAC");
    let _ = bring_up_phy_rx_only(&mut sim.bus, PhyId::PhyB_2g, 2437, 20, 0x0f, Some(&bdf))
        .expect("PHYB ch 6 bringup");
    sim.set_active_channel(WmacId::Wmac2, 2437, 20);
    let _ = enable_single_chain_calibrated_tx(
        &mut sim.bus,
        PhyId::PhyB_2g,
        Some(&bdf),
        MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    )
    .expect("PHYB 1-chain TX arm");
    let hwsch2 = HwschController::new(WmacId::Wmac2);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;

    // 3. Parse Linux WMI_START_SCAN_CMD (ch 1 active, ch 12 passive in World, ch 14 skipped,
    //    5180 MHz 5G filtered out) and execute full scan lifecycle against OtaSystemSim!
    let mut start_tlv = Vec::new();
    let mut fixed = [0u8; 144];
    fixed[0x00..0x04].copy_from_slice(&0x501u32.to_le_bytes()); // scan_id
    fixed[0x04..0x08].copy_from_slice(&0x602u32.to_le_bytes()); // scan_req_id
    fixed[0x08..0x0c].copy_from_slice(&u32::from(VDEV_2G).to_le_bytes());
    fixed[0x14..0x18].copy_from_slice(&60u32.to_le_bytes());
    fixed[0x18..0x1c].copy_from_slice(&90u32.to_le_bytes()); // dwell_passive
    fixed[0x24..0x28].copy_from_slice(&20u32.to_le_bytes()); // repeat_probe
    fixed[0x38..0x3c].copy_from_slice(&WMI_SCAN_ADD_BCAST_PROBE_REQ.to_le_bytes());
    fixed[0x40..0x44].copy_from_slice(&4u32.to_le_bytes()); // 4 freqs
    fixed[0x48..0x4c].copy_from_slice(&1u32.to_le_bytes()); // 1 directed SSID
    fixed[0x50..0x54].copy_from_slice(&2u32.to_le_bytes()); // 2 probes
    fixed[0x8c..0x90].copy_from_slice(&40u32.to_le_bytes()); // dwell_active_2g = 40ms
    start_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_START_SCAN_CMD, fixed.len()));
    start_tlv.extend_from_slice(&fixed);
    start_tlv.extend_from_slice(&tlv_hdr(0x0010, 16));
    for f in [2412u32, 2467, 2484, 5180] {
        push_u32(&mut start_tlv, f);
    }
    start_tlv.extend_from_slice(&tlv_hdr(0x0013, 36));
    push_u32(&mut start_tlv, 7);
    let mut ssid_buf = [0u8; 32];
    ssid_buf[..7].copy_from_slice(b"SIM2G-A");
    start_tlv.extend_from_slice(&ssid_buf);

    let scan_cmd = parse_linux_start_scan_cmd(&start_tlv).expect("parse WMI_START_SCAN_CMD");
    assert_eq!(scan_cmd.num_chans, 3); // 5180 MHz filtered out

    let mut sched = ScanScheduler2g::new();
    sched
        .start(&scan_cmd, 2437, &world)
        .expect("start World scan");
    assert_eq!(sched.planned_channel_count(), 2); // ch 14 dropped under World

    let mut events = Vec::new();
    let mut probe_freqs = Vec::new();
    let mut tuned_freqs = Vec::new();
    let mut ring9_slot = 0u16;
    let mut probe_seq = 1u16;
    let mut frame_buf = [0u8; 128];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];

    for _tick in 0..30 {
        let mut step_ms = 10u32;
        loop {
            match sched.advance(step_ms) {
                ScanAction::None => break,
                ScanAction::EmitEvent(ev) => {
                    events.push((ev.event_type, ev.channel_freq, ev.reason));
                }
                ScanAction::TuneChannel { freq_mhz, passive } => {
                    sim.set_active_channel(WmacId::Wmac2, freq_mhz, 20);
                    tuned_freqs.push((freq_mhz, passive));
                }
                ScanAction::SendProbeReq { freq_mhz, ssid } => {
                    assert!(
                        world.is_active_scan_allowed(freq_mhz),
                        "Probe Request must NEVER be sent on passive channel {freq_mhz} MHz"
                    );
                    let flen = build_probe_req_2g(
                        AP_MAC_2G,
                        probe_seq,
                        freq_mhz,
                        ssid.as_slice(),
                        true,
                        &mut frame_buf,
                    )
                    .expect("build 2.4G Probe Request");
                    let params = HwschTxFrameParams {
                        tlv_base_paddr: u64::from(DATA_TLV_BASE),
                        frame_paddr: u64::from(DATA_FRAME_BASE),
                        frame_len_no_fcs: flen as u16,
                        ppdu_id: 140 + probe_seq as u8,
                        ring_idx: HWSCH_RING_MGMT,
                        mac_id: 1,
                        vdev_id: VDEV_2G,
                        is_5ghz: false,
                        is_beacon: false,
                        no_ack: true,
                        frame_ctl: FC_MGMT_PROBE_REQ,
                        seq_num: probe_seq,
                        ra_mac: [0xff; 6],
                        ta_mac: AP_MAC_2G,
                        tx_chain_mask: SINGLE_CHAIN_0_MASK,
                        tx_power_half_dbm: 20,
                    };
                    let cmd = build_hwsch_cmd_type2_tx_with_rate(
                        &mut tlv_buf,
                        &params,
                        TxRateAttempt::new(LegacyTxRate::Ofdm6M, 0),
                    )
                    .expect("schedule 6 Mbps Probe Request");
                    sim.bus.ddr_write_dma_checked(
                        WmacId::Wmac2.phys_base(),
                        DATA_FRAME_BASE,
                        &frame_buf[..flen],
                    );
                    sim.bus.ddr_write_dma_checked(
                        WmacId::Wmac2.phys_base(),
                        DATA_TLV_BASE,
                        &tlv_buf,
                    );
                    write_hwsch_cmd(&mut sim.bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
                    ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
                    hwsch2
                        .write_cmd_ring_hp(&mut sim.bus, HWSCH_RING_MGMT, ring9_slot)
                        .expect("kick Probe Request TX");
                    probe_seq += 1;
                    probe_freqs.push(freq_mhz);
                }
                ScanAction::ReturnHomeChannel { home_freq_mhz } => {
                    sim.set_active_channel(WmacId::Wmac2, home_freq_mhz, 20);
                    tuned_freqs.push((home_freq_mhz, false));
                }
            }
            step_ms = 0;
        }
        if !sched.is_active() {
            break;
        }
    }

    assert!(!sched.is_active());
    assert_eq!(
        tuned_freqs,
        vec![(2412, false), (2467, true), (2437, false)]
    );
    // 2 probe bursts * (1 directed + 1 broadcast) = 4 Probe Requests, ALL on ch 1 (0 on ch 12!).
    assert_eq!(probe_freqs, vec![2412, 2412, 2412, 2412]);
    assert_eq!(sim.bus.drain_hwsch_kicks().len(), 4);
    assert_eq!(
        events,
        vec![
            (WMI_SCAN_EV_STARTED, 2437, WMI_SCAN_REASON_COMPLETED),
            (WMI_SCAN_EV_FOREIGN_CHAN, 2412, WMI_SCAN_REASON_COMPLETED),
            (
                WMI_SCAN_EV_FOREIGN_CHAN_EXIT,
                2412,
                WMI_SCAN_REASON_COMPLETED
            ),
            (WMI_SCAN_EV_FOREIGN_CHAN, 2467, WMI_SCAN_REASON_COMPLETED),
            (
                WMI_SCAN_EV_FOREIGN_CHAN_EXIT,
                2467,
                WMI_SCAN_REASON_COMPLETED
            ),
            (WMI_SCAN_EV_BSS_CHANNEL, 2437, WMI_SCAN_REASON_COMPLETED),
            (WMI_SCAN_EV_COMPLETED, 2437, WMI_SCAN_REASON_COMPLETED),
        ]
    );

    // 4. Verify JP ch 14 (`no_ofdm`) forces CCK Probe Request + mid-dwell WMI_STOP_SCAN cancel
    //    and `max_scan_time_ms` timeout both cleanly return to home channel 2437 MHz.
    let mut jp_cmd = scan_cmd;
    jp_cmd.scan_id = 0x502;
    jp_cmd.num_chans = 1;
    jp_cmd.chan_freqs[0] = 2484;
    sched.start(&jp_cmd, 2437, &jp).expect("start JP ch14 scan");
    assert!(matches!(sched.advance(0), ScanAction::EmitEvent(_)));
    assert_eq!(
        sched.advance(0),
        ScanAction::TuneChannel {
            freq_mhz: 2484,
            passive: false,
        }
    );
    assert!(matches!(sched.advance(0), ScanAction::EmitEvent(_)));
    let jp_probe = sched.advance(0);
    assert!(matches!(
        jp_probe,
        ScanAction::SendProbeReq { freq_mhz: 2484, .. }
    ));
    assert!(jp.channel_info(2484).unwrap().no_ofdm);
    let flen_ch14 =
        build_probe_req_2g(AP_MAC_2G, 9, 2484, b"", false, &mut frame_buf).expect("JP ch14 probe");
    let ch14_params = HwschTxFrameParams {
        tlv_base_paddr: u64::from(DATA_TLV_BASE),
        frame_paddr: u64::from(DATA_FRAME_BASE),
        frame_len_no_fcs: flen_ch14 as u16,
        ppdu_id: 150,
        ring_idx: HWSCH_RING_MGMT,
        mac_id: 1,
        vdev_id: VDEV_2G,
        is_5ghz: false,
        is_beacon: false,
        no_ack: true,
        frame_ctl: FC_MGMT_PROBE_REQ,
        seq_num: 9,
        ra_mac: [0xff; 6],
        ta_mac: AP_MAC_2G,
        tx_chain_mask: SINGLE_CHAIN_0_MASK,
        tx_power_half_dbm: 20,
    };
    let _cmd_cck = build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &ch14_params,
        TxRateAttempt::new(LegacyTxRate::Cck1M, 0),
    )
    .expect("JP ch 14 CCK Probe Request");

    let mut stop_tlv = Vec::new();
    stop_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_STOP_SCAN_CMD, 20));
    for w in [0x602u32, 0x502, 1, u32::from(VDEV_2G), 2] {
        push_u32(&mut stop_tlv, w);
    }
    let stop = parse_linux_stop_scan_cmd(&stop_tlv).expect("parse WMI_STOP_SCAN_CMD");
    assert!(sched.cancel(Some(stop.scan_id)));
    let mut saw_home = false;
    let mut saw_cancelled = false;
    while sched.is_active() {
        match sched.advance(0) {
            ScanAction::ReturnHomeChannel {
                home_freq_mhz: 2437,
            } => saw_home = true,
            ScanAction::EmitEvent(ev)
                if ev.event_type == WMI_SCAN_EV_COMPLETED
                    && ev.reason == WMI_SCAN_REASON_CANCELLED =>
            {
                saw_cancelled = true;
            }
            _ => {}
        }
    }
    assert!(saw_home && saw_cancelled);

    // Verify `max_scan_time_ms` timeout path returns home cleanly.
    let mut to_cmd = scan_cmd;
    to_cmd.scan_id = 0x503;
    to_cmd.max_scan_time_ms = 25;
    sched.start(&to_cmd, 2437, &cn).expect("start timeout scan");
    let mut saw_timeout = false;
    let mut saw_home_to = false;
    for _ in 0..10 {
        let mut step = 15u32;
        loop {
            match sched.advance(step) {
                ScanAction::None => break,
                ScanAction::ReturnHomeChannel {
                    home_freq_mhz: 2437,
                } => saw_home_to = true,
                ScanAction::EmitEvent(ev)
                    if ev.event_type == WMI_SCAN_EV_COMPLETED
                        && ev.reason == WMI_SCAN_REASON_TIMEDOUT =>
                {
                    saw_timeout = true;
                }
                _ => {}
            }
            step = 0;
        }
        if !sched.is_active() {
            break;
        }
    }
    assert!(saw_home_to && saw_timeout);
    assert_eq!(sim.bus.verify_steady_state_safety(), Ok(()));
}

#[test]
fn wifi_2g_he20_su_rate_control_and_stepdown_integration_gate() {
    use ath11k_ipq_fw::htt::{
        encode_ppdu_stats_ind, HttPpduStatsSample, HTT_PPDU_STATS_BW_20MHZ,
        HTT_PPDU_STATS_IND_TOTAL_LEN, HTT_PPDU_STATS_PREAMBLE_HE, HTT_PPDU_STATS_TAG_USR_RATE,
        HTT_PPDU_STATS_USER_STATUS_OK,
    };
    use ath11k_ipq_fw::wmi::{
        decode_he_mcs_map_ss, linux_peer_flags, Adaptive2gRateControl, He20Rate, HeGi, HeLtf,
        LinuxPeerCapabilities, Rate2gChoice, Rate2gHeChoice, LEGACY_2G_RATE_CCK_MASK,
        LEGACY_2G_RATE_OFDM_MASK,
    };
    use ath11k_wcss_hw::umac_lmac_hw::{HtTxRate, LegacyTxRate, TxRateSpec};

    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = linux_peer_flags::HT | linux_peer_flags::HE | linux_peer_flags::LDPC;
    caps.ht_caps = 0x0021; // LDPC + SGI20
    caps.ht_mcs_mask = 0xff;
    caps.nss = 2;
    caps.legacy_rates_mask = LEGACY_2G_RATE_CCK_MASK | LEGACY_2G_RATE_OFDM_MASK;
    caps.he_rx_mcs_80 = 0xffea; // 1SS MCS 0..=11, 2SS MCS 0..=11
    assert_eq!(decode_he_mcs_map_ss(caps.he_rx_mcs_80, 0), Some(11));
    assert_eq!(decode_he_mcs_map_ss(caps.he_rx_mcs_80, 1), Some(11));

    // 1. Strict backward compatibility: default `from_capabilities` keeps HE disabled -> HT20.
    let compat = Adaptive2gRateControl::from_capabilities(&caps);
    assert!(!compat.he_enabled);
    assert_eq!(
        compat.select_rate(false, false, false),
        Rate2gChoice::Ht20 {
            mcs: 4,
            short_gi: false,
            ldpc: true,
        }
    );

    // 2. Opt-in 2SS HE20 SU ramps cleanly 1SS MCS 5 -> 1SS MCS 11 (143.4 Mbps) -> 2SS MCS 11
    //    (286.8 Mbps) with LDPC mandatory on 1024-QAM, and serializes exact HTT_PPDU_STATS_IND!
    let mut rc = Adaptive2gRateControl::from_capabilities_with_he(&caps, 2);
    assert!(rc.he_enabled && rc.in_he);
    assert_eq!(
        rc.select_rate_he(false, false, false),
        Rate2gHeChoice::He20(He20Rate::new(5, 1, HeGi::Gi1_6Us, HeLtf::Ltf2x, true))
    );
    // EAPOL and broadcast/group traffic MUST remain on legacy rates, never HE.
    assert!(matches!(
        rc.select_rate_he(true, false, false),
        Rate2gHeChoice::Legacy(_)
    ));
    assert!(matches!(
        rc.select_rate_he(false, true, true),
        Rate2gHeChoice::Legacy(_)
    ));

    for _ in 0..160 {
        rc.on_tx_result(true);
    }
    let peak = rc.select_rate_he(false, false, false);
    assert_eq!(
        peak,
        Rate2gHeChoice::He20(He20Rate::new(11, 2, HeGi::Gi0_8Us, HeLtf::Ltf1x, true))
    );
    assert_eq!(peak.preamble(), HTT_PPDU_STATS_PREAMBLE_HE);
    assert_eq!(peak.nss(), 2);
    assert_eq!(peak.mcs_or_rate_code(), 11);
    assert_eq!(peak.htt_gi(), 0);
    assert_eq!(peak.rate_kbps(), 286_800);

    // Verify `HTT_PPDU_STATS_IND` wire encoding carries HE preamble=4, NSS=2, MCS=11, BW=20MHz.
    let sample = HttPpduStatsSample {
        pdev_id: 2,
        mac_id: 1,
        ppdu_id: 77,
        sched_cmdid: 0x0901,
        ring_id: 9,
        tsf_l32: 2_500_000,
        sw_peer_id: 5,
        tid: 0,
        preamble: peak.preamble(),
        mcs_or_rate_code: peak.mcs_or_rate_code(),
        nss: peak.nss(),
        bw_mhz: 20,
        gi: peak.htt_gi(),
        status: HTT_PPDU_STATS_USER_STATUS_OK,
        ack_rssi_db: 44,
        mpdu_tried: 1,
        mpdu_success: 1,
        long_retries: 0,
        short_retries: 0,
        msdu_success: 1,
        success_bytes: 1500,
        fes_duration_us: 120,
        seq_num: 400,
        is_ampdu: true,
    };
    let mut ppdu_buf = [0u8; HTT_PPDU_STATS_IND_TOTAL_LEN];
    let ppdu_len = encode_ppdu_stats_ind(&sample, &mut ppdu_buf).expect("encode HE PPDU stats");
    let mut off = 16usize;
    let mut checked_usr_rate = false;
    while off < ppdu_len {
        let hdr = u32::from_le_bytes(ppdu_buf[off..off + 4].try_into().unwrap());
        let tag = (hdr & 0x0fff) as u16;
        let tlv_len = ((hdr >> 12) & 0x0fff) as usize;
        off += 4;
        if tag == HTT_PPDU_STATS_TAG_USR_RATE {
            let rate_flags = u32::from_le_bytes(ppdu_buf[off + 20..off + 24].try_into().unwrap());
            assert_eq!((rate_flags >> 8) & 0xf, u32::from(HTT_PPDU_STATS_BW_20MHZ));
            assert_eq!(((rate_flags >> 12) & 0xf) + 1, 2); // 2SS
            assert_eq!((rate_flags >> 16) & 0xf, 11); // MCS 11
            assert_eq!(
                (rate_flags >> 20) & 0xf,
                u32::from(HTT_PPDU_STATS_PREAMBLE_HE)
            );
            assert_eq!((rate_flags >> 24) & 0xf, 0); // 0.8 us GI
            checked_usr_rate = true;
        }
        off += tlv_len;
    }
    assert!(checked_usr_rate);

    // 3. Drive full step-down chain (2SS HE -> 1SS HE -> HT20 -> 11g OFDM -> 11b CCK) and build
    //    every fallback tier + EAPOL through WMAC2 `ApTxPacket::build_with_tx_rate` on `WcssSimBus`.
    let mut bus = WcssSimBus::new();
    bus.seed_host_umac_rings();
    let _ = init_umac_datapath(&mut bus, u64::from(SIM_AST_DDR_BASE), SIM_AST_ENTRIES)
        .expect("init_umac_datapath");
    let hwsch2 = HwschController::new(WmacId::Wmac2);
    hwsch2.init_fes_scheduler(&mut bus, 0x030f);
    let ring9_base = SIM_HWSCH_CMD_RING_BASE + SIM_HWSCH_CMD_RING_STRIDE;
    hwsch2
        .setup_cmd_ring(
            &mut bus,
            HWSCH_RING_MGMT,
            u64::from(ring9_base),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )
        .expect("setup Ring 9");

    let bss = ApBss {
        vdev_id: VDEV_2G,
        bssid: AP_MAC_2G,
        privacy: true,
    };
    let mut peer = HwPeerEntry::new_open(STA_MAC_2G, VDEV_2G, 5, 5, 0);
    peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
    assert!(peer.apply_linux_key(4, 0, true, &[0x66; 16], [0; 8]));
    peer.set_authorized(true);

    let msdu = make_ethernet_frame(STA_MAC_2G, AP_MAC_2G, 0x0800, &[0xee; 1200]);
    let exit = make_tcl_exit(0x6724_8000, 0x901, msdu.len(), 0, 2, 0);
    let pkt = ApTxPacket::parse(bss, &exit, &msdu).expect("parse MSDU");
    let mut frame_buf = [0u8; FRAME_CAPACITY];
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];

    let mut saw_he_1ss = false;
    let mut built_ht20 = false;
    let mut built_ofdm = false;
    let mut built_cck = false;
    let mut ring9_slot = 0u16;
    let mut seq = 300u16;

    for _ in 0..90 {
        rc.on_tx_result(false);
        let choice = rc.select_rate_he(false, false, false);
        let maybe_spec = match choice {
            Rate2gHeChoice::He20(r) => {
                if r.nss == 1 {
                    saw_he_1ss = true;
                }
                None
            }
            Rate2gHeChoice::Ht20 {
                mcs,
                short_gi,
                ldpc,
            } => {
                let ht = HtTxRate::new(mcs, short_gi, ldpc).expect("valid HT20 fallback");
                if !built_ht20 {
                    built_ht20 = true;
                    Some(TxRateSpec::ht20(ht, 4))
                } else {
                    None
                }
            }
            Rate2gHeChoice::Legacy(l) => {
                let legacy = LegacyTxRate::from_kbps(l.rate_kbps).expect("valid legacy fallback");
                if l.pkt_type == 0 && !built_ofdm {
                    built_ofdm = true;
                    Some(TxRateSpec::legacy(legacy, 4))
                } else if l.pkt_type == 1 && !built_cck {
                    built_cck = true;
                    Some(TxRateSpec::legacy(legacy, 4))
                } else {
                    None
                }
            }
        };
        if let Some(spec) = maybe_spec {
            let sched = ApTxSchedule {
                tlv_paddr: DATA_TLV_BASE,
                frame_paddr: DATA_FRAME_BASE,
                ppdu_id: 160 + ring9_slot as u8,
                ring_idx: HWSCH_RING_MGMT,
                mac_id: 1,
                seq_num: seq,
                chain_mask: SINGLE_CHAIN_0_MASK,
                power_half_dbm: 20,
            };
            seq += 1;
            let (cmd, mpdu_len) = pkt
                .build_with_tx_rate(sched, spec, Some(&mut peer), &mut frame_buf, &mut tlv_buf)
                .expect("fallback TX tier must build safely");
            bus.ddr_write_dma_checked(
                WmacId::Wmac2.phys_base(),
                DATA_FRAME_BASE,
                &frame_buf[..mpdu_len],
            );
            bus.ddr_write_dma_checked(WmacId::Wmac2.phys_base(), DATA_TLV_BASE, &tlv_buf);
            write_hwsch_cmd(&mut bus, WmacId::Wmac2, ring9_base, ring9_slot, &cmd);
            ring9_slot = (ring9_slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
            hwsch2
                .write_cmd_ring_hp(&mut bus, HWSCH_RING_MGMT, ring9_slot)
                .expect("kick fallback TX");
        }
    }
    assert!(saw_he_1ss, "must step down 2SS HE -> 1SS HE");
    assert!(
        built_ht20 && built_ofdm && built_cck,
        "must build HT20, OFDM, and CCK fallbacks"
    );
    assert_eq!(bus.drain_hwsch_kicks().len(), 3);

    // 4. Clean ACKs recover CCK -> OFDM -> HT20 -> HE20, and toggling `set_he_enabled(false)`
    //    drops cleanly back to HT20.
    for _ in 0..220 {
        rc.on_tx_result(true);
    }
    assert!(matches!(
        rc.select_rate_he(false, false, false),
        Rate2gHeChoice::He20(_)
    ));
    rc.set_fixed_he_rate(Some(He20Rate::new(9, 1, HeGi::Gi0_8Us, HeLtf::Ltf2x, true)));
    assert_eq!(
        rc.select_rate_he(false, false, false),
        Rate2gHeChoice::He20(He20Rate::new(9, 1, HeGi::Gi0_8Us, HeLtf::Ltf2x, true))
    );
    rc.set_fixed_he_rate(None);
    rc.set_he_enabled(false, 1);
    assert!(matches!(
        rc.select_rate_he(false, false, false),
        Rate2gHeChoice::Ht20 { .. }
    ));
    assert_eq!(bus.verify_steady_state_safety(), Ok(()));
}
