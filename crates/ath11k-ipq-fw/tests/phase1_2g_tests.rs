//! Thorough unit tests for Phase 1 2.4 GHz pure-library modules:
//! 1. 802.11ax HE20 SU (MCS 0..=11, 1SS/2SS) rate control tier (`Adaptive2gRateControl`)
//! 2. Dynamic regdomain (`WMI_PDEV_SET_REGDOMAIN` / country code) & 2.4 GHz channel tables
//! 3. 2.4 GHz active/passive scan scheduler state machine & Probe Request frame builder

use ath11k_ipq_fw::regdomain::{
    channel_to_freq_2g, freq_2g_to_channel, parse_linux_init_country,
    parse_linux_pdev_set_regdomain, parse_linux_set_current_country, Regdomain2g, RegdomainRegion,
    WmiRegRule2g, CTL_ETSI, CTL_FCC, CTL_MKK, REGDMN_CN_2G, REGDMN_ETSI_2G, REGDMN_FCC_2G,
    REGDMN_MKK_2G, WMI_COUNTRY_INFO_TYPE_ALPHA, WMI_COUNTRY_INFO_TYPE_COUNTRY_CODE,
    WMI_COUNTRY_INFO_TYPE_REGDOMAIN, WMI_DFS_ETSI_REGION, WMI_DFS_FCC_REGION, WMI_DFS_MKK_REGION,
    WMI_REG_RULE_FLAG_NO_OFDM, WMI_REG_RULE_FLAG_PASSIVE, WMI_TAG_PDEV_SET_REGDOMAIN_CMD,
    WMI_TAG_SET_CURRENT_COUNTRY_CMD, WMI_TAG_SET_INIT_COUNTRY_CMD,
};
use ath11k_ipq_fw::scan::{
    build_probe_req_2g, parse_linux_start_scan_cmd, parse_linux_stop_scan_cmd, LinuxStartScan2gCmd,
    ScanAction, ScanScheduler2g, ScanSsid, FC_MGMT_PROBE_REQ, WMI_SCAN_ADD_BCAST_PROBE_REQ,
    WMI_SCAN_EV_BSS_CHANNEL, WMI_SCAN_EV_COMPLETED, WMI_SCAN_EV_FOREIGN_CHAN,
    WMI_SCAN_EV_FOREIGN_CHAN_EXIT, WMI_SCAN_EV_STARTED, WMI_SCAN_EV_START_FAILED,
    WMI_SCAN_FLAG_PASSIVE, WMI_SCAN_REASON_CANCELLED, WMI_SCAN_REASON_COMPLETED,
    WMI_SCAN_REASON_TIMEDOUT, WMI_TAG_START_SCAN_CMD, WMI_TAG_STOP_SCAN_CMD,
};
use ath11k_ipq_fw::wmi::{
    decode_he_mcs_map_ss, linux_peer_flags, Adaptive2gRateControl, He20Rate, HeGi, HeLtf,
    LinuxPeerCapabilities, Rate2gChoice, Rate2gHeChoice, LEGACY_2G_RATE_CCK_MASK,
    LEGACY_2G_RATE_OFDM_MASK,
};

fn tlv_hdr(tag: u16, len: usize) -> [u8; 4] {
    (((tag as u32) << 16) | (len as u32)).to_le_bytes()
}

fn push_u32(v: &mut Vec<u8>, val: u32) {
    v.extend_from_slice(&val.to_le_bytes());
}

// ---------------------------------------------------------------------------
// 1. 802.11ax HE20 SU (MCS 0..=11, 1SS/2SS) Rate Control Tier
// ---------------------------------------------------------------------------

#[test]
fn he_mcs_map_decoder_matches_ieee_80211ax_2bit_encoding() {
    // 0xfffe: 1SS = 0b10 (MCS 0..=11), 2SS..8SS = 0b11 (unsupported)
    assert_eq!(decode_he_mcs_map_ss(0xfffe, 0), Some(11));
    assert_eq!(decode_he_mcs_map_ss(0xfffe, 1), None);

    // 0xfff2: 1SS = 0b10 (MCS 0..=11), 2SS = 0b00 (MCS 0..=7), 3SS = 0b11 (none)
    assert_eq!(decode_he_mcs_map_ss(0xfff2, 0), Some(11));
    assert_eq!(decode_he_mcs_map_ss(0xfff2, 1), Some(7));
    assert_eq!(decode_he_mcs_map_ss(0xfff2, 2), None);

    // 0xfffa: 1SS = 0b10 (11), 2SS = 0b10 (11), 3SS = 0b11 (none)
    assert_eq!(decode_he_mcs_map_ss(0xfffa, 0), Some(11));
    assert_eq!(decode_he_mcs_map_ss(0xfffa, 1), Some(11));
    assert_eq!(decode_he_mcs_map_ss(0xfffa, 2), None);

    // 0xfffd: 1SS = 0b01 (MCS 0..=9), 2SS = 0b11 (none)
    assert_eq!(decode_he_mcs_map_ss(0xfffd, 0), Some(9));
    assert_eq!(decode_he_mcs_map_ss(0xfffd, 1), None);
    assert_eq!(decode_he_mcs_map_ss(0xffff, 0), None);
    assert_eq!(decode_he_mcs_map_ss(0x0000, 8), None);
}

#[test]
fn he20_rate_control_backward_compatible_when_disabled_and_ramps_1ss_to_2ss() {
    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = linux_peer_flags::HT | linux_peer_flags::HE | linux_peer_flags::LDPC;
    caps.ht_caps = 0x0021; // LDPC + SGI20
    caps.ht_mcs_mask = 0xff;
    caps.nss = 2;
    caps.legacy_rates_mask = LEGACY_2G_RATE_CCK_MASK | LEGACY_2G_RATE_OFDM_MASK;
    caps.he_rx_mcs_80 = 0xffea; // 1SS MCS 0..=11, 2SS MCS 0..=11

    // Default `from_capabilities` leaves HE disabled -> identical HT20 behavior.
    let compat = Adaptive2gRateControl::from_capabilities(&caps);
    assert!(!compat.he_enabled);
    assert!(compat.he_supported);
    assert!(!compat.in_he);
    assert!(compat.in_ht);
    assert_eq!(
        compat.select_rate(false, false, false),
        Rate2gChoice::Ht20 {
            mcs: 4,
            short_gi: false,
            ldpc: true,
        }
    );
    assert_eq!(
        compat.select_rate_he(false, false, false),
        Rate2gHeChoice::Ht20 {
            mcs: 4,
            short_gi: false,
            ldpc: true,
        }
    );

    // Opt-in 1SS HE20 SU: ramps from MCS 5 (1.6us/2x) -> MCS 11 (0.8us/1x = 143.4 Mbps).
    let mut rc_1ss = Adaptive2gRateControl::from_capabilities_with_he(&caps, 1);
    assert!(rc_1ss.he_enabled && rc_1ss.in_he);
    assert_eq!(rc_1ss.he_nss, 1);
    assert_eq!(
        rc_1ss.select_rate_he(false, false, false),
        Rate2gHeChoice::He20(He20Rate::new(5, 1, HeGi::Gi1_6Us, HeLtf::Ltf2x, true))
    );
    // EAPOL and broadcast/group frames MUST still stay on legacy rates, never HE.
    assert!(matches!(
        rc_1ss.select_rate_he(true, false, false),
        Rate2gHeChoice::Legacy(_)
    ));
    assert!(matches!(
        rc_1ss.select_rate_he(false, true, true),
        Rate2gHeChoice::Legacy(_)
    ));

    for _ in 0..80 {
        rc_1ss.on_tx_result(true);
    }
    let top_1ss = rc_1ss.select_rate_he(false, false, false);
    assert_eq!(
        top_1ss,
        Rate2gHeChoice::He20(He20Rate::new(11, 1, HeGi::Gi0_8Us, HeLtf::Ltf1x, true))
    );
    assert_eq!(top_1ss.preamble(), 4);
    assert_eq!(top_1ss.nss(), 1);
    assert_eq!(top_1ss.mcs_or_rate_code(), 11);
    assert_eq!(top_1ss.htt_gi(), 0);
    assert_eq!(top_1ss.rate_kbps(), 143_400);

    // Opt-in 2SS HE20 SU: promotes 1SS -> 2SS MCS 11 @ 0.8us GI = 286.8 Mbps!
    let mut rc_2ss = Adaptive2gRateControl::from_capabilities_with_he(&caps, 2);
    assert_eq!(rc_2ss.he_nss, 2);
    for _ in 0..160 {
        rc_2ss.on_tx_result(true);
    }
    let top_2ss = rc_2ss.select_rate_he(false, false, false);
    assert_eq!(
        top_2ss,
        Rate2gHeChoice::He20(He20Rate::new(11, 2, HeGi::Gi0_8Us, HeLtf::Ltf1x, true))
    );
    assert_eq!(top_2ss.nss(), 2);
    assert_eq!(top_2ss.rate_kbps(), 286_800);
}

#[test]
fn he20_steps_down_cleanly_he_to_ht20_to_ofdm_to_cck_and_recovers() {
    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = linux_peer_flags::HT | linux_peer_flags::HE | linux_peer_flags::LDPC;
    caps.ht_caps = 0x0021;
    caps.ht_mcs_mask = 0xff;
    caps.nss = 2;
    caps.legacy_rates_mask = LEGACY_2G_RATE_CCK_MASK | LEGACY_2G_RATE_OFDM_MASK;
    caps.he_rx_mcs_80 = 0xfff2; // 1SS MCS 0..=11, 2SS MCS 0..=7

    let mut rc = Adaptive2gRateControl::from_capabilities_with_he(&caps, 2);
    // Climb into 2SS first
    for _ in 0..96 {
        rc.on_tx_result(true);
    }
    assert_eq!(rc.current_he_nss, 2);

    // Drive failures until 2SS -> 1SS -> HT20 -> 11g OFDM -> 11b CCK
    let mut saw_he_1ss = false;
    let mut saw_ht20 = false;
    let mut saw_ofdm = false;
    let mut saw_cck = false;
    for _ in 0..80 {
        rc.on_tx_result(false);
        match rc.select_rate_he(false, false, false) {
            Rate2gHeChoice::He20(r) if r.nss == 1 => saw_he_1ss = true,
            Rate2gHeChoice::Ht20 { .. } => saw_ht20 = true,
            Rate2gHeChoice::Legacy(l) if l.pkt_type == 0 => saw_ofdm = true,
            Rate2gHeChoice::Legacy(l) if l.pkt_type == 1 => saw_cck = true,
            _ => {}
        }
    }
    assert!(saw_he_1ss, "must step down from 2SS HE to 1SS HE");
    assert!(saw_ht20, "must fall back from HE20 to HT20");
    assert!(saw_ofdm, "must fall back from HT20 to 11g OFDM");
    assert!(saw_cck, "must fall back from 11g OFDM to 11b CCK");

    // Clean ACKs recover CCK -> OFDM -> HT20 -> HE20!
    for _ in 0..200 {
        rc.on_tx_result(true);
    }
    assert!(
        matches!(
            rc.select_rate_he(false, false, false),
            Rate2gHeChoice::He20(_)
        ),
        "clean ACKs must recover all the way back to HE20"
    );
}

// ---------------------------------------------------------------------------
// 2. Dynamic Regdomain (`WMI_PDEV_SET_REGDOMAIN` / Country Code) & 2.4 GHz Channels
// ---------------------------------------------------------------------------

#[test]
fn dynamic_regdomain_parsers_and_2g_channel_tables_for_us_cn_eu_jp_world() {
    // Frequency <-> channel conversions
    assert_eq!(freq_2g_to_channel(2412), Some(1));
    assert_eq!(freq_2g_to_channel(2462), Some(11));
    assert_eq!(freq_2g_to_channel(2472), Some(13));
    assert_eq!(freq_2g_to_channel(2484), Some(14));
    assert_eq!(freq_2g_to_channel(2480), None);
    assert_eq!(freq_2g_to_channel(5180), None);
    assert_eq!(channel_to_freq_2g(1), Some(2412));
    assert_eq!(channel_to_freq_2g(14), Some(2484));
    assert_eq!(channel_to_freq_2g(15), None);

    // Parse WMI_PDEV_SET_REGDOMAIN_CMD (US FCC)
    let mut rd_tlv = Vec::new();
    rd_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_PDEV_SET_REGDOMAIN_CMD, 28));
    push_u32(&mut rd_tlv, 2); // pdev_id
    push_u32(&mut rd_tlv, REGDMN_FCC_2G);
    push_u32(&mut rd_tlv, REGDMN_FCC_2G);
    push_u32(&mut rd_tlv, 0);
    push_u32(&mut rd_tlv, CTL_FCC);
    push_u32(&mut rd_tlv, CTL_FCC);
    push_u32(&mut rd_tlv, WMI_DFS_FCC_REGION);
    let parsed_rd = parse_linux_pdev_set_regdomain(&rd_tlv).expect("parse regdomain");
    assert_eq!(parsed_rd.pdev_id, 2);
    let us = Regdomain2g::from_wmi_regdomain(&parsed_rd);
    assert_eq!(us.region, RegdomainRegion::UsFcc);
    assert_eq!(us.max_channel(), 11);
    assert!(us.is_freq_allowed(2462));
    assert!(!us.is_freq_allowed(2467)); // ch 12 disallowed in US
    assert!(!us.is_freq_allowed(2484));

    // Parse WMI_SET_CURRENT_COUNTRY_CMD ("cn" lowercase -> normalized "CN")
    let mut cc_tlv = Vec::new();
    cc_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_SET_CURRENT_COUNTRY_CMD, 8));
    push_u32(&mut cc_tlv, 2);
    push_u32(&mut cc_tlv, u32::from(b'c') | (u32::from(b'n') << 8));
    let parsed_cc = parse_linux_set_current_country(&cc_tlv).expect("parse current country");
    assert_eq!(parsed_cc.alpha2, *b"CN");
    let cn = Regdomain2g::from_alpha2(parsed_cc.alpha2);
    assert_eq!(cn.region, RegdomainRegion::Cn);
    assert_eq!(cn.max_channel(), 13);
    assert!(cn.is_active_scan_allowed(2472));
    assert!(!cn.is_freq_allowed(2484));

    // Parse WMI_SET_INIT_COUNTRY_CMD (JP via alpha2, numeric 392, and regdomain 0x0040)
    for (cc_type, cc_info) in [
        (
            WMI_COUNTRY_INFO_TYPE_ALPHA,
            u32::from(b'J') | (u32::from(b'P') << 8),
        ),
        (WMI_COUNTRY_INFO_TYPE_COUNTRY_CODE, 392),
        (WMI_COUNTRY_INFO_TYPE_REGDOMAIN, REGDMN_MKK_2G),
    ] {
        let mut init_tlv = Vec::new();
        init_tlv.extend_from_slice(&tlv_hdr(WMI_TAG_SET_INIT_COUNTRY_CMD, 12));
        push_u32(&mut init_tlv, 2);
        push_u32(&mut init_tlv, cc_type);
        push_u32(&mut init_tlv, cc_info);
        let parsed_init = parse_linux_init_country(&init_tlv).expect("parse init country");
        let jp = Regdomain2g::from_init_country(&parsed_init);
        assert_eq!(jp.region, RegdomainRegion::JpMkk);
        assert_eq!(jp.max_channel(), 14);
        let ch14 = jp.channel_info(2484).expect("JP ch 14 allowed");
        assert!(ch14.no_ofdm);
        assert!(!ch14.passive_only);
        assert_eq!(ch14.max_eirp_dbm, 20);
        let mut rules = [WmiRegRule2g {
            start_freq_mhz: 0,
            end_freq_mhz: 0,
            max_bw_mhz: 0,
            max_eirp_dbm: 0,
            flags: 0,
        }; 2];
        assert_eq!(jp.wmi_reg_rules_2g(&mut rules), 2);
        assert_eq!(rules[1].flags, WMI_REG_RULE_FLAG_NO_OFDM);
    }

    // EU / DE (ETSI) -> ch 1..=13 active
    let de = Regdomain2g::from_alpha2(*b"DE");
    assert_eq!(de.region, RegdomainRegion::EuEtsi);
    assert_eq!(de.dfs_region, WMI_DFS_ETSI_REGION);
    assert_eq!(de.max_channel(), 13);
    assert!(de.is_active_scan_allowed(2472));
    assert!(!de.is_freq_allowed(2484));
    let mut etsi_rd = parsed_rd;
    etsi_rd.reg_domain = REGDMN_ETSI_2G;
    etsi_rd.reg_domain_2g = REGDMN_ETSI_2G;
    etsi_rd.ctl_2g = CTL_ETSI;
    etsi_rd.dfs_domain = WMI_DFS_ETSI_REGION;
    assert_eq!(
        Regdomain2g::from_wmi_regdomain(&etsi_rd).region,
        RegdomainRegion::EuEtsi
    );
    let mut mkk_rd = parsed_rd;
    mkk_rd.reg_domain = REGDMN_MKK_2G;
    mkk_rd.reg_domain_2g = REGDMN_MKK_2G;
    mkk_rd.ctl_2g = CTL_MKK;
    mkk_rd.dfs_domain = WMI_DFS_MKK_REGION;
    assert_eq!(
        Regdomain2g::from_wmi_regdomain(&mkk_rd).region,
        RegdomainRegion::JpMkk
    );
    let mut cn_rd = parsed_rd;
    cn_rd.reg_domain = REGDMN_CN_2G;
    cn_rd.reg_domain_2g = REGDMN_CN_2G;
    assert_eq!(
        Regdomain2g::from_wmi_regdomain(&cn_rd).region,
        RegdomainRegion::Cn
    );

    // World ("00"): ch 1..=11 active, ch 12..=13 passive-only
    let world = Regdomain2g::from_alpha2(*b"00");
    assert_eq!(world.region, RegdomainRegion::World);
    assert!(world.is_active_scan_allowed(2462));
    assert!(world.is_freq_allowed(2467));
    assert!(!world.is_active_scan_allowed(2467));
    let mut w_rules = [WmiRegRule2g {
        start_freq_mhz: 0,
        end_freq_mhz: 0,
        max_bw_mhz: 0,
        max_eirp_dbm: 0,
        flags: 0,
    }; 2];
    assert_eq!(world.wmi_reg_rules_2g(&mut w_rules), 2);
    assert_eq!(w_rules[1].flags, WMI_REG_RULE_FLAG_PASSIVE);
}

// ---------------------------------------------------------------------------
// 3. 2.4 GHz Active/Passive Scan Scheduler & Probe Request Builder
// ---------------------------------------------------------------------------

#[test]
fn linux_start_and_stop_scan_parsers_and_probe_req_builder() {
    // Build a realistic Linux WMI_START_SCAN_CMD (144-byte fixed body + 3 freqs + 1 SSID)
    let mut buf = Vec::new();
    let mut fixed = [0u8; 144];
    fixed[0x00..0x04].copy_from_slice(&0x1001u32.to_le_bytes()); // scan_id
    fixed[0x04..0x08].copy_from_slice(&0x2002u32.to_le_bytes()); // scan_req_id
    fixed[0x08..0x0c].copy_from_slice(&1u32.to_le_bytes()); // vdev_id
    fixed[0x14..0x18].copy_from_slice(&50u32.to_le_bytes()); // dwell_active
    fixed[0x18..0x1c].copy_from_slice(&120u32.to_le_bytes()); // dwell_passive
    fixed[0x24..0x28].copy_from_slice(&20u32.to_le_bytes()); // repeat_probe
    fixed[0x30..0x34].copy_from_slice(&5000u32.to_le_bytes()); // max_scan_time
    fixed[0x38..0x3c].copy_from_slice(&WMI_SCAN_ADD_BCAST_PROBE_REQ.to_le_bytes());
    fixed[0x40..0x44].copy_from_slice(&4u32.to_le_bytes()); // num_chan (3x 2G + 1x 5G ignored)
    fixed[0x48..0x4c].copy_from_slice(&1u32.to_le_bytes()); // num_ssids
    fixed[0x50..0x54].copy_from_slice(&2u32.to_le_bytes()); // n_probes
    fixed[0x8c..0x90].copy_from_slice(&35u32.to_le_bytes()); // dwell_active_2g overrides 50 -> 35

    buf.extend_from_slice(&tlv_hdr(WMI_TAG_START_SCAN_CMD, fixed.len()));
    buf.extend_from_slice(&fixed);

    // Channel list: 2412, 2437, 2467 (ch 12), 5180 (5G filtered out)
    buf.extend_from_slice(&tlv_hdr(0x0010, 16));
    push_u32(&mut buf, 2412);
    push_u32(&mut buf, 2437);
    push_u32(&mut buf, 2467);
    push_u32(&mut buf, 5180);

    // SSID list: 1x `struct wmi_ssid` (36 B): "TestAP"
    buf.extend_from_slice(&tlv_hdr(0x0013, 36));
    push_u32(&mut buf, 6);
    let mut ssid_bytes = [0u8; 32];
    ssid_bytes[..6].copy_from_slice(b"TestAP");
    buf.extend_from_slice(&ssid_bytes);

    let parsed = parse_linux_start_scan_cmd(&buf).expect("parse start scan");
    assert_eq!(parsed.scan_id, 0x1001);
    assert_eq!(parsed.scan_req_id, 0x2002);
    assert_eq!(parsed.vdev_id, 1);
    assert_eq!(parsed.dwell_active_ms, 35);
    assert_eq!(parsed.dwell_passive_ms, 120);
    assert_eq!(parsed.n_probes, 2);
    assert!(!parsed.passive_scan);
    assert!(parsed.add_bcast_probe_req);
    assert_eq!(parsed.num_chans, 3);
    assert_eq!(&parsed.chan_freqs[..3], &[2412, 2437, 2467]);
    assert_eq!(parsed.num_ssids, 1);
    assert_eq!(parsed.ssids[0].as_slice(), b"TestAP");

    // Parse WMI_STOP_SCAN_CMD
    let mut stop_buf = Vec::new();
    stop_buf.extend_from_slice(&tlv_hdr(WMI_TAG_STOP_SCAN_CMD, 20));
    for w in [0x2002u32, 0x1001, 1, 1, 2] {
        push_u32(&mut stop_buf, w);
    }
    let stop = parse_linux_stop_scan_cmd(&stop_buf).expect("parse stop scan");
    assert_eq!(stop.scan_id, 0x1001);
    assert_eq!(stop.vdev_id, 1);
    assert_eq!(stop.pdev_id, 2);

    // Verify wire-exact Probe Request frame builder (mixed & OFDM-only)
    let src = [0x88, 0xc3, 0x97, 0x3b, 0x77, 0x52];
    let mut frame = [0u8; 128];
    let flen = build_probe_req_2g(src, 0x0042, 2437, b"TestAP", false, &mut frame)
        .expect("build mixed probe req");
    assert_eq!(u16::from_le_bytes([frame[0], frame[1]]), FC_MGMT_PROBE_REQ);
    assert_eq!(&frame[4..10], &[0xff; 6]);
    assert_eq!(&frame[10..16], &src);
    assert_eq!(&frame[16..22], &[0xff; 6]);
    assert_eq!(u16::from_le_bytes([frame[22], frame[23]]), 0x0042 << 4);
    assert_eq!(&frame[24..32], &[0, 6, b'T', b'e', b's', b't', b'A', b'P']);
    // Last 3 bytes are DS Parameter Set IE: [3, 1, ch=6]
    assert_eq!(&frame[flen - 3..flen], &[3, 1, 6]);

    let ofdm_len =
        build_probe_req_2g(src, 1, 2412, b"", true, &mut frame).expect("build ofdm-only probe req");
    assert_eq!(&frame[24..26], &[0, 0]); // wildcard SSID
    assert_eq!(&frame[26..28], &[1, 8]); // Supported Rates IE (8 OFDM rates)
    assert_eq!(&frame[ofdm_len - 3..ofdm_len], &[3, 1, 1]);
}

#[test]
fn scan_scheduler_drives_active_passive_regdomain_dwell_home_return_and_cancel() {
    let mut sched = ScanScheduler2g::new();
    assert!(core::mem::size_of::<ScanScheduler2g>() <= 1024);

    // World regdomain: ch 1 (2412) active, ch 12 (2467) passive-only, ch 14 (2484) disallowed!
    let mut cmd = LinuxStartScan2gCmd::empty();
    cmd.scan_id = 42;
    cmd.scan_req_id = 7;
    cmd.vdev_id = 1;
    cmd.dwell_active_ms = 40;
    cmd.dwell_passive_ms = 100;
    cmd.repeat_probe_ms = 20;
    cmd.n_probes = 2;
    cmd.add_bcast_probe_req = true;
    cmd.num_chans = 3;
    cmd.chan_freqs[0] = 2412;
    cmd.chan_freqs[1] = 2467;
    cmd.chan_freqs[2] = 2484; // disallowed in World -> skipped
    cmd.num_ssids = 1;
    cmd.ssids[0] = ScanSsid::from_slice(b"Home");

    sched
        .start(&cmd, 2437, &Regdomain2g::world())
        .expect("start scan");
    assert!(sched.is_active());
    assert_eq!(sched.planned_channel_count(), 2);

    // Reject concurrent scan cleanly with WMI_SCAN_EV_START_FAILED.
    let err = sched
        .start(&cmd, 2437, &Regdomain2g::world())
        .expect_err("concurrent scan rejected");
    assert_eq!(err.event_type, WMI_SCAN_EV_START_FAILED);

    // 1. STARTED
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_STARTED && ev.scan_id == 42
    ));
    // 2. Tune ch 1 (active) + FOREIGN_CHAN
    assert_eq!(
        sched.advance(0),
        ScanAction::TuneChannel {
            freq_mhz: 2412,
            passive: false,
        }
    );
    assert_eq!(sched.current_freq_mhz(), 2412);
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN && ev.channel_freq == 2412
    ));
    // 3. Initial probe burst: directed "Home" + broadcast wildcard
    assert_eq!(
        sched.advance(0),
        ScanAction::SendProbeReq {
            freq_mhz: 2412,
            ssid: ScanSsid::from_slice(b"Home"),
        }
    );
    assert_eq!(
        sched.advance(0),
        ScanAction::SendProbeReq {
            freq_mhz: 2412,
            ssid: ScanSsid::wildcard(),
        }
    );
    assert_eq!(sched.advance(10), ScanAction::None);
    // At t=20ms: repeat probe burst (2nd probe)
    assert!(matches!(
        sched.advance(10),
        ScanAction::SendProbeReq { freq_mhz: 2412, .. }
    ));
    assert!(matches!(
        sched.advance(0),
        ScanAction::SendProbeReq { freq_mhz: 2412, .. }
    ));
    // At t=40ms: exit ch 1
    assert!(matches!(
        sched.advance(20),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN_EXIT && ev.channel_freq == 2412
    ));

    // 4. Tune ch 12 (FORCED passive under World regdomain -> zero Probe Requests!)
    assert_eq!(
        sched.advance(0),
        ScanAction::TuneChannel {
            freq_mhz: 2467,
            passive: true,
        }
    );
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN && ev.channel_freq == 2467
    ));
    assert_eq!(sched.advance(50), ScanAction::None);
    assert!(matches!(
        sched.advance(50),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN_EXIT && ev.channel_freq == 2467
    ));

    // 5. Return to home channel (2437) -> BSS_CHANNEL -> COMPLETED
    assert_eq!(
        sched.advance(0),
        ScanAction::ReturnHomeChannel {
            home_freq_mhz: 2437,
        }
    );
    assert_eq!(sched.current_freq_mhz(), 2437);
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_BSS_CHANNEL
    ));
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_COMPLETED && ev.reason == WMI_SCAN_REASON_COMPLETED
    ));
    assert!(!sched.is_active());

    // 6. Verify cancel mid-dwell restores home channel and reports REASON_CANCELLED.
    let mut full_cmd = LinuxStartScan2gCmd::empty();
    full_cmd.scan_id = 99;
    full_cmd.passive_scan = true;
    // num_chans == 0 -> auto-populates all 11 US channels
    sched
        .start(&full_cmd, 2412, &Regdomain2g::us())
        .expect("start default US scan");
    assert_eq!(sched.planned_channel_count(), 11);
    let _ = sched.advance(0); // STARTED
    let _ = sched.advance(0); // Tune 2412
    let _ = sched.advance(0); // FOREIGN_CHAN
    assert!(sched.cancel(Some(99)));
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN_EXIT && ev.reason == WMI_SCAN_REASON_CANCELLED
    ));
    assert_eq!(
        sched.advance(0),
        ScanAction::ReturnHomeChannel {
            home_freq_mhz: 2412,
        }
    );
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_BSS_CHANNEL
    ));
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_COMPLETED && ev.reason == WMI_SCAN_REASON_CANCELLED
    ));
    assert!(!sched.is_active());

    // 7. Verify max_scan_time_ms deadline triggers REASON_TIMEDOUT cleanly.
    let mut to_cmd = LinuxStartScan2gCmd::empty();
    to_cmd.scan_id = 100;
    to_cmd.max_scan_time_ms = 50;
    to_cmd.dwell_passive_ms = 110;
    to_cmd.passive_scan = (WMI_SCAN_FLAG_PASSIVE & 1) != 0;
    sched
        .start(&to_cmd, 2437, &Regdomain2g::us())
        .expect("start timeout scan");
    let _ = sched.advance(0); // STARTED
    let _ = sched.advance(0); // Tune
    let _ = sched.advance(0); // FOREIGN_CHAN
    assert!(matches!(
        sched.advance(60),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_FOREIGN_CHAN_EXIT && ev.reason == WMI_SCAN_REASON_TIMEDOUT
    ));
    assert_eq!(
        sched.advance(0),
        ScanAction::ReturnHomeChannel {
            home_freq_mhz: 2437,
        }
    );
    let _ = sched.advance(0); // BSS_CHANNEL
    assert!(matches!(
        sched.advance(0),
        ScanAction::EmitEvent(ev) if ev.event_type == WMI_SCAN_EV_COMPLETED && ev.reason == WMI_SCAN_REASON_TIMEDOUT
    ));
    assert!(!sched.is_active());
}
