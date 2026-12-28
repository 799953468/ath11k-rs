//! Comprehensive unit and end-to-end protocol tests for `ath11k-ipq-fw`.

use ath11k_ipq_fw::boot::{
    crc32, BootStage, BootStateMachine, FirmwareImageMeta, ELF_MACHINE_386, ELF_MACHINE_ARM,
    ELF_MACHINE_HEXAGON,
};
use ath11k_ipq_fw::ce::CeSubsystem;
use ath11k_ipq_fw::dp::{
    DpEngine, HalReoDestRingDesc, HalTclDataCmd, HalWbmCompletionRingTx, TxReleaseStatus,
};
use ath11k_ipq_fw::error::FwError;
use ath11k_ipq_fw::htc::{
    HtcControlMsg, HtcCreditReport, HtcFrame, HtcTrailerRecord, HTC_ENDPOINT_CTRL,
};
use ath11k_ipq_fw::htt::{
    HttEngine, HttH2tMessage, HttPpduStatsCfg, HttRxRingSelectionCfg, HttSringSetupCmd,
    HttT2hMessage,
};
use ath11k_ipq_fw::hw::{
    BusType, CeDirection, CeServiceId, HalRingType, HardwareProfile, HardwareTarget, CE_COUNT,
};
use ath11k_ipq_fw::qmi::{
    build_bdf_download_req, QmiBdfFileType, QmiHeader, QmiPacket, QmiTlv,
    QMI_WLANFW_BDF_DOWNLOAD_REQ_V01, QMI_WLANFW_MAX_DATA_SIZE_V01,
};
use ath11k_ipq_fw::runtime::IpqFirmware;
use ath11k_ipq_fw::sim::{HostDriverSim, SimFirmwareInput};
use ath11k_ipq_fw::srng::HalSrngRing;
use ath11k_ipq_fw::wmi::{
    build_wmi_init_cmd, build_wmi_mgmt_tx_send_cmd, build_wmi_pdev_set_param_cmd,
    build_wmi_pdev_set_regdomain_cmd, build_wmi_peer_assoc_cmd, build_wmi_peer_create_cmd,
    build_wmi_peer_delete_cmd, build_wmi_start_scan_cmd, build_wmi_vdev_create_cmd,
    build_wmi_vdev_delete_cmd, build_wmi_vdev_down_cmd, build_wmi_vdev_start_cmd,
    build_wmi_vdev_up_cmd, VdevLifecycle, WmiEngine, WmiPacket, WmiTlv, WmiVdevType,
    WMI_MGMT_RX_EVENTID, WMI_MGMT_TX_COMPLETION_EVENTID, WMI_PEER_DELETE_RESP_EVENTID,
    WMI_READY_EVENTID, WMI_SCAN_EVENTID, WMI_SERVICE_READY_EVENTID, WMI_SERVICE_READY_EXT_EVENTID,
    WMI_VDEV_START_RESP_EVENTID,
};

#[test]
fn hardware_profiles_match_ipq8074_and_ipq6018_specs() {
    let ipq8074 = HardwareProfile::ipq8074_hw2();
    assert_eq!(ipq8074.bus, BusType::Ahb);
    assert_eq!(ipq8074.pdevs.len(), 3);
    assert_eq!(ipq8074.ce_configs.len(), CE_COUNT);
    assert_eq!(ipq8074.pdevs[0].he_caps.max_nss, 4);
    assert_eq!(ipq8074.pdevs[0].he_caps.max_bandwidth_mhz, 160);
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::HtcCtrl, CeDirection::HostToTarget),
        Some(0)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::HtcCtrl, CeDirection::TargetToHost),
        Some(1)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::WmiControl, CeDirection::HostToTarget),
        Some(3)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::WmiControl, CeDirection::TargetToHost),
        Some(2)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::WmiControlMac2, CeDirection::HostToTarget),
        Some(9)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::HttDataMsg, CeDirection::HostToTarget),
        Some(4)
    );
    assert_eq!(
        ipq8074.find_ce_for_service(CeServiceId::Pktlog, CeDirection::TargetToHost),
        Some(5)
    );

    let ipq6018 = HardwareProfile::ipq6018_hw1();
    assert_eq!(ipq6018.bus, BusType::Ahb);
    assert_eq!(ipq6018.pdevs.len(), 2);
    assert_eq!(ipq6018.ce_configs.len(), CE_COUNT);
    assert_eq!(ipq6018.pdevs[0].he_caps.max_nss, 2);
    assert_eq!(ipq6018.pdevs[0].he_caps.max_bandwidth_mhz, 80);
    assert_eq!(
        ipq6018.find_ce_for_service(CeServiceId::WmiControlMac2, CeDirection::HostToTarget),
        None
    );
}

#[test]
fn boot_state_machine_enforces_order_and_hash_verification() {
    let mut sm = BootStateMachine::new(true);
    assert_eq!(sm.stage(), BootStage::Cold);
    assert!(matches!(sm.boot_m3(), Err(FwError::InvalidState { .. })));

    let unverified_q6 = FirmwareImageMeta {
        name: String::from("q6_fw.mdt"),
        elf_machine: ELF_MACHINE_HEXAGON,
        entry_point: 0x4B00_0000,
        segment_count: 9,
        total_size: 4_000_000,
        hash_verified: false,
        build_version: Some(String::from("WLAN.HK.2.9.0.1")),
    };
    let valid_m3_arm = FirmwareImageMeta {
        name: String::from("m3_fw.mdt"),
        elf_machine: ELF_MACHINE_ARM,
        entry_point: 0,
        segment_count: 3,
        total_size: 300_000,
        hash_verified: true,
        build_version: None,
    };

    assert_eq!(
        sm.load_mdt(unverified_q6, valid_m3_arm.clone(), None),
        Err(FwError::HashVerificationFailed)
    );

    let verified_q6 = FirmwareImageMeta {
        name: String::from("q6_fw.mdt"),
        elf_machine: ELF_MACHINE_HEXAGON,
        entry_point: 0x4B00_0000,
        segment_count: 9,
        total_size: 5_082_412,
        hash_verified: true,
        build_version: Some(String::from("WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1")),
    };
    let valid_m3_386 = FirmwareImageMeta {
        name: String::from("m3_fw.mdt"),
        elf_machine: ELF_MACHINE_386,
        entry_point: 0,
        segment_count: 3,
        total_size: 327_964,
        hash_verified: true,
        build_version: None,
    };

    sm.load_mdt(verified_q6, valid_m3_386, None)
        .expect("verified images should load");
    assert_eq!(sm.stage(), BootStage::MdtLoaded);
    sm.boot_m3().expect("M3 boot");
    assert_eq!(sm.stage(), BootStage::M3Booted);
    sm.boot_q6().expect("Q6 boot");
    assert_eq!(sm.stage(), BootStage::Q6Booted);
    sm.mark_qmi_ready().expect("QMI ready");
    assert_eq!(sm.stage(), BootStage::QmiReady);
    sm.enter_ftm_mode().expect("enter FTM");
    assert_eq!(sm.stage(), BootStage::FtmMode);
    sm.exit_wlan_mode().expect("exit FTM");
    assert_eq!(sm.stage(), BootStage::QmiReady);
    sm.enter_mission_mode().expect("enter Mission");
    assert_eq!(sm.stage(), BootStage::MissionMode);
    assert_eq!(
        sm.build_version(),
        Some("WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1")
    );
}

#[test]
fn qmi_wire_codec_round_trip_and_bdf_chunk_validation() {
    let pkt = QmiPacket::request(
        42,
        QMI_WLANFW_BDF_DOWNLOAD_REQ_V01,
        vec![
            QmiTlv::from_u8(0x10, QmiBdfFileType::BoardData as u8),
            QmiTlv::from_u32(0x11, 1024),
            QmiTlv::from_u32(0x12, 0),
            QmiTlv::from_u8(0x13, 1),
            QmiTlv::new(0x14, vec![0xAB; 64]),
        ],
    );
    let encoded = pkt.encode().expect("encode QMI");
    let decoded = QmiPacket::decode(&encoded).expect("decode QMI");
    assert_eq!(decoded.header, QmiHeader::decode(&encoded).expect("header"));
    assert_eq!(decoded, pkt);

    // Oversized BDF chunk must be rejected cleanly without panicking.
    let mut fw = IpqFirmware::new(HardwareTarget::Ipq8074Hw2).expect("fw");
    let input = SimFirmwareInput::synthetic(HardwareTarget::Ipq8074Hw2);
    fw.load_firmware_images(input.q6_meta, input.m3_meta, None)
        .expect("load");
    fw.boot_m3().expect("m3");
    fw.boot_q6().expect("q6");
    fw.start_qmi_service().expect("qmi");

    let oversized = vec![0x55u8; QMI_WLANFW_MAX_DATA_SIZE_V01 + 1];
    let bad_req = build_bdf_download_req(1, QmiBdfFileType::BoardData, 8000, 0, false, &oversized)
        .expect("build");
    assert!(matches!(
        fw.process_qmi_request(&bad_req),
        Err(FwError::BufferOverflow { .. })
    ));

    // Verify CRC-32 standard test vector "123456789" == 0xCBF43926
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn srng_ring_wraparound_full_and_empty_behavior() {
    let mut ring = HalSrngRing::new(1, HalRingType::TclData, 0, 16, 4, 0x5000_0000).expect("ring");
    assert!(ring.is_empty());
    assert_eq!(ring.usable_capacity(), 3);
    assert_eq!(ring.free_slots(), 3);

    for i in 0..3u8 {
        ring.push_descriptor(&[i; 16]).expect("push");
    }
    assert!(ring.is_full());
    assert_eq!(ring.occupancy(), 3);
    assert_eq!(
        ring.push_descriptor(&[9; 16]),
        Err(FwError::RingFull { ring_id: 1 })
    );

    // Pop 2, push 2 more to exercise circular wrap-around
    assert_eq!(ring.pop_descriptor().expect("pop 0"), vec![0u8; 16]);
    assert_eq!(ring.pop_descriptor().expect("pop 1"), vec![1u8; 16]);
    ring.push_descriptor(&[10; 16]).expect("wrap push 1");
    ring.push_descriptor(&[11; 16]).expect("wrap push 2");
    assert!(ring.is_full());
    assert_eq!(ring.pop_descriptor().expect("pop 2"), vec![2u8; 16]);
    assert_eq!(ring.pop_descriptor().expect("pop 10"), vec![10u8; 16]);
    assert_eq!(ring.pop_descriptor().expect("pop 11"), vec![11u8; 16]);
    assert!(ring.is_empty());
    assert_eq!(
        ring.pop_descriptor(),
        Err(FwError::RingEmpty { ring_id: 1 })
    );
    assert_eq!(ring.total_pushed(), 5);
    assert_eq!(ring.total_popped(), 5);
}

#[test]
fn ce_subsystem_bidirectional_queues_and_direction_checks() {
    let profile = HardwareProfile::ipq8074_hw2();
    let mut ce = CeSubsystem::from_profile(&profile).expect("ce");
    assert_eq!(ce.pipes().len(), 12);
    assert_eq!(ce.active_pipe_count(), 8);

    // CE0 is H2T
    ce.host_send(0, vec![1, 2, 3, 4]).expect("ce0 h2t");
    assert_eq!(ce.fw_recv(0).expect("ce0 fw recv"), Some(vec![1, 2, 3, 4]));
    assert!(matches!(
        ce.fw_send(0, vec![1]),
        Err(FwError::InvalidCopyEngine(0))
    ));

    // CE2 is T2H
    ce.fw_send(2, vec![9, 8, 7]).expect("ce2 t2h");
    assert_eq!(ce.host_recv(2).expect("ce2 host recv"), Some(vec![9, 8, 7]));
    assert!(matches!(
        ce.host_send(2, vec![1]),
        Err(FwError::InvalidCopyEngine(2))
    ));

    // CE6 is Reserved
    assert!(matches!(
        ce.host_send(6, vec![1]),
        Err(FwError::InvalidCopyEngine(6))
    ));
}

#[test]
fn htc_frame_with_credit_and_lookahead_trailers_round_trips() {
    let frame = HtcFrame::new(
        2,
        0,
        b"WMI-PAYLOAD-BYTES".to_vec(),
        vec![
            HtcTrailerRecord::CreditReport(vec![HtcCreditReport {
                endpoint_id: 2,
                credits: 4,
            }]),
            HtcTrailerRecord::Lookahead([0x11, 0x22, 0x33, 0x44]),
        ],
    );
    let encoded = frame.encode().expect("encode htc");
    let decoded = HtcFrame::decode(&encoded).expect("decode htc");
    assert_eq!(decoded.header.endpoint_id, 2);
    assert_eq!(decoded.payload, b"WMI-PAYLOAD-BYTES");
    assert_eq!(decoded.trailers.len(), 2);

    // EP0 control message round-trip
    let ctrl = HtcControlMsg::ConnectService {
        service_id: CeServiceId::WmiControl.as_u16(),
        conn_flags: 0x0001,
        metadata: vec![0xAA, 0xBB],
    };
    let ctrl_frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, ctrl.encode(), Vec::new());
    let ctrl_bytes = ctrl_frame.encode().expect("encode ep0");
    let decoded_ctrl_frame = HtcFrame::decode(&ctrl_bytes).expect("decode ep0");
    assert_eq!(
        HtcControlMsg::decode(&decoded_ctrl_frame.payload).expect("decode msg"),
        ctrl
    );
}

#[test]
fn linux_beacon_template_excludes_padding_and_rejects_truncation() {
    use ath11k_ipq_fw::wmi::parse_linux_beacon_template;

    for fixed_len in [12, 52, 56] {
        let mut fixed = vec![0; fixed_len];
        fixed[..4].copy_from_slice(&3u32.to_le_bytes());
        fixed[8..12].copy_from_slice(&269u32.to_le_bytes());
        if fixed_len >= 52 {
            fixed[48..52].copy_from_slice(&1u32.to_le_bytes()); // ema_params
        }
        let mut frame = vec![0; 269];
        frame[0] = 0x80;
        frame[268] = 0xab;
        let mut array = frame.clone();
        array.extend_from_slice(&[0xaa; 3]);
        let packet = WmiPacket::new(
            0x7003,
            vec![
                WmiTlv::new(0x67, fixed),
                WmiTlv::new(0x69, vec![0; 8]),
                WmiTlv::new(0x11, array),
            ],
        );
        let mut bytes = packet.encode().unwrap();
        let tlvs = &mut bytes[4..];
        assert_eq!(
            parse_linux_beacon_template(tlvs),
            Some((3, frame.as_slice()))
        );
        for end in 0..tlvs.len() {
            assert_eq!(parse_linux_beacon_template(&tlvs[..end]), None);
        }
        for invalid_len in [0u32, 35, 273, u32::MAX] {
            tlvs[12..16].copy_from_slice(&invalid_len.to_le_bytes());
            assert_eq!(parse_linux_beacon_template(tlvs), None);
        }
    }
}

#[test]
fn wmi_tlv_codec_and_full_vdev_peer_lifecycle() {
    let raw_pkt = WmiPacket::new(
        0x3000,
        vec![
            WmiTlv::new(0x0001, vec![1, 2, 3]), // 3 bytes -> padded to 4 on wire
            WmiTlv::new(0x0003, vec![9, 8, 7, 6, 5]),
        ],
    );
    let bytes = raw_pkt.encode().expect("encode wmi");
    let decoded = WmiPacket::decode(&bytes).expect("decode wmi");
    assert_eq!(decoded, raw_pkt);

    let profile = HardwareProfile::ipq8074_hw2();
    let mut wmi = WmiEngine::new(&profile, profile.default_base_mac);

    let sr_evts = wmi.generate_service_ready_events().expect("service ready");
    assert_eq!(sr_evts.len(), 2);
    assert_eq!(
        WmiPacket::decode(&sr_evts[0]).expect("sr").header.cmd_id,
        WMI_SERVICE_READY_EVENTID
    );
    assert_eq!(
        WmiPacket::decode(&sr_evts[1]).expect("sre").header.cmd_id,
        WMI_SERVICE_READY_EXT_EVENTID
    );

    let ready = wmi
        .handle_command(&build_wmi_init_cmd(16, 128).expect("init"))
        .expect("handle init");
    assert_eq!(
        WmiPacket::decode(&ready[0]).expect("ready").header.cmd_id,
        WMI_READY_EVENTID
    );
    assert!(wmi.initialized);

    wmi.handle_command(&build_wmi_pdev_set_regdomain_cmd(0, 0x3A, 0x3A, *b"US").expect("rd"))
        .expect("regdomain");
    wmi.handle_command(&build_wmi_pdev_set_param_cmd(0, 7, 23).expect("param"))
        .expect("param");
    assert_eq!(wmi.pdevs[0].country_alpha2, *b"US");
    assert_eq!(wmi.pdevs[0].params.get(&7), Some(&23));

    let mac = [0x00, 0x03, 0x7f, 0xaa, 0xbb, 0x01];
    let peer_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];

    wmi.handle_command(&build_wmi_vdev_create_cmd(0, WmiVdevType::Ap, 0, mac).expect("create"))
        .expect("vdev create");
    let start_evts = wmi
        .handle_command(&build_wmi_vdev_start_cmd(0, 5745, 160).expect("start"))
        .expect("vdev start");
    assert_eq!(
        WmiPacket::decode(&start_evts[0])
            .expect("start resp")
            .header
            .cmd_id,
        WMI_VDEV_START_RESP_EVENTID
    );
    wmi.handle_command(&build_wmi_vdev_up_cmd(0, 0, mac).expect("up"))
        .expect("vdev up");
    assert_eq!(
        wmi.vdevs.get(&0).expect("vdev").lifecycle,
        VdevLifecycle::Up
    );

    wmi.handle_command(&build_wmi_peer_create_cmd(0, peer_mac).expect("pc"))
        .expect("peer create");
    wmi.handle_command(&build_wmi_peer_assoc_cmd(0, peer_mac, 5, true, 4).expect("pa"))
        .expect("peer assoc");
    let peer = wmi.find_peer(0, peer_mac).expect("peer exists");
    assert!(peer.associated);
    assert!(peer.he_enabled);
    assert_eq!(peer.max_nss, 4);

    let scan_evts = wmi
        .handle_command(&build_wmi_start_scan_cmd(1, 0, 5745).expect("scan"))
        .expect("start scan");
    assert_eq!(scan_evts.len(), 3);
    assert_eq!(
        WmiPacket::decode(&scan_evts[0]).expect("s0").header.cmd_id,
        WMI_SCAN_EVENTID
    );
    assert_eq!(
        WmiPacket::decode(&scan_evts[1]).expect("s1").header.cmd_id,
        WMI_MGMT_RX_EVENTID
    );
    assert_eq!(
        WmiPacket::decode(&scan_evts[2]).expect("s2").header.cmd_id,
        WMI_SCAN_EVENTID
    );

    let mgmt_evts = wmi
        .handle_command(&build_wmi_mgmt_tx_send_cmd(0, 99, &[0x80; 32]).expect("mgmt"))
        .expect("mgmt tx");
    assert_eq!(
        WmiPacket::decode(&mgmt_evts[0]).expect("mc").header.cmd_id,
        WMI_MGMT_TX_COMPLETION_EVENTID
    );

    let del_peer_evts = wmi
        .handle_command(&build_wmi_peer_delete_cmd(0, peer_mac).expect("pd"))
        .expect("peer delete");
    assert_eq!(
        WmiPacket::decode(&del_peer_evts[0])
            .expect("pdr")
            .header
            .cmd_id,
        WMI_PEER_DELETE_RESP_EVENTID
    );
    assert!(wmi.find_peer(0, peer_mac).is_none());

    wmi.handle_command(&build_wmi_vdev_down_cmd(0).expect("down"))
        .expect("vdev down");
    assert_eq!(
        wmi.vdevs.get(&0).expect("vdev").lifecycle,
        VdevLifecycle::Down
    );
    wmi.handle_command(&build_wmi_vdev_delete_cmd(0).expect("del"))
        .expect("vdev delete");
    assert!(wmi.vdevs.is_empty());
}

#[test]
fn linux_key_install_distinguishes_pairwise_group_and_disable() {
    use ath11k_ipq_fw::wmi::parse_linux_key_install;

    let mut cmd = [0u8; 124];
    cmd[..4].copy_from_slice(&0x0060_0064u32.to_le_bytes());
    cmd[4] = 1;
    cmd[8..14].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    cmd[16] = 2;
    cmd[24] = 4;
    cmd[28] = 19;
    cmd[84] = 16;
    cmd[104..108].copy_from_slice(&0x0011_0010u32.to_le_bytes());
    cmd[108..].fill(0xab);
    let ptk = parse_linux_key_install(&cmd).unwrap();
    assert!(ptk.pairwise);
    assert_eq!(ptk.vdev_id, 1);
    assert_eq!(ptk.mac, [2, 1, 2, 3, 4, 5]);
    assert_eq!(ptk.key_idx, 2);
    assert_eq!(ptk.cipher, 4);
    assert_eq!(ptk.rx_pn[0], 19);
    assert_eq!(ptk.key, &[0xab; 16]);
    cmd[20] = 1;
    assert!(!parse_linux_key_install(&cmd).unwrap().pairwise);
    for end in 0..cmd.len() {
        assert!(parse_linux_key_install(&cmd[..end]).is_none());
    }
    cmd[84] = 32;
    assert!(parse_linux_key_install(&cmd).is_none());
    cmd[84] = 16;
    cmd[106] = 0x12;
    assert!(parse_linux_key_install(&cmd).is_none());
    cmd[24] = 0;
    assert!(parse_linux_key_install(&cmd).unwrap().key.is_empty());
    cmd[20] = 2;
    assert!(parse_linux_key_install(&cmd).is_none());
}

#[test]
fn linux_key_command_checks_tkip_mics_key_slot_and_tlv_boundaries() {
    use ath11k_ipq_fw::wmi::parse_linux_key_install;

    let mut cmd = [0u8; 140];
    cmd[..4].copy_from_slice(&0x0060_0064u32.to_le_bytes());
    cmd[24] = 2;
    cmd[84] = 32;
    cmd[88] = 8;
    cmd[92] = 8;
    cmd[104..108].copy_from_slice(&0x0011_0020u32.to_le_bytes());
    cmd[108..124].fill(1);
    cmd[124..132].fill(2);
    cmd[132..140].fill(3);
    let tkip = parse_linux_key_install(&cmd).unwrap();
    assert_eq!(tkip.key, &cmd[108..]);
    for (offset, invalid) in [(2, 0x61), (5, 1), (16, 4), (88, 0), (92, 7), (104, 31)] {
        let mut bad = cmd;
        bad[offset] = invalid;
        assert!(parse_linux_key_install(&bad).is_none());
    }
}

#[test]
fn linux_ap_port_requires_the_current_pairwise_handshake() {
    use ath11k_ipq_fw::wmi::{parse_linux_peer_assoc_command, LinuxKeyInstall, LinuxPeerPort};

    let mut cmd = [0u8; 28];
    cmd[..4].copy_from_slice(&0x0065_0018u32.to_le_bytes());
    cmd[4..10].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
    cmd[12] = 1;
    cmd[16] = 1;
    cmd[20] = 27;
    cmd[24..].copy_from_slice(&0x0800_0004u32.to_le_bytes());
    let assoc = parse_linux_peer_assoc_command(&cmd).unwrap();
    assert!(assoc.new_assoc && assoc.pmf && assoc.needs_ptk && !assoc.authorized);
    assert_eq!(assoc.aid, 27);

    let mut port = LinuxPeerPort::closed();
    port.associate(&assoc, true);
    assert!(port.associated() && !port.authorized() && !port.pmf_active());
    let mut key = LinuxKeyInstall {
        vdev_id: assoc.vdev_id,
        mac: assoc.mac,
        key_idx: 1,
        pairwise: false,
        cipher: 4,
        key: &[0x12; 16],
        rx_pn: [0; 8],
    };
    port.update_key(&key, false);
    assert!(!port.authorized());
    port.set_authorized(true);
    assert!(!port.authorized());
    key.pairwise = true;
    key.key_idx = 0;
    let mut uncommitted = port;
    uncommitted.update_key(&key, false);
    assert!(!port.authorized());
    port = uncommitted;
    assert!(port.authorized() && port.pmf_active());

    cmd[16] = 0;
    cmd[24] |= 1;
    let refresh = parse_linux_peer_assoc_command(&cmd).unwrap();
    port.associate(&refresh, true);
    assert!(port.authorized());
    port.set_authorized(false);
    port.associate(&refresh, true);
    port.update_key(&key, true);
    assert!(!port.authorized());
    port.set_authorized(true);
    assert!(port.authorized());

    port.associate(&assoc, true);
    assert!(!port.authorized());
    port.update_key(&key, true);
    assert!(!port.authorized());
    key.key = &[0x34; 16];
    port.update_key(&key, false);
    assert!(port.authorized());
    key.cipher = 0;
    key.key = &[];
    key.key_idx = 1;
    port.update_key(&key, false);
    assert!(port.authorized());
    key.key_idx = 0;
    port.update_key(&key, false);
    assert!(!port.authorized() && !port.pmf_active());
}

#[test]
fn linux_ap_supports_ptk_before_association_and_open_networks() {
    use ath11k_ipq_fw::wmi::{LinuxKeyInstall, LinuxPeerAssoc, LinuxPeerPort};

    let mut assoc = LinuxPeerAssoc {
        vdev_id: 1,
        mac: [2; 6],
        new_assoc: true,
        aid: 1,
        authorized: false,
        needs_ptk: true,
        pmf: false,
    };
    let key = LinuxKeyInstall {
        vdev_id: 1,
        mac: assoc.mac,
        key_idx: 0,
        pairwise: true,
        cipher: 9,
        key: &[0x54; 32],
        rx_pn: [0; 8],
    };
    let mut port = LinuxPeerPort::closed();
    port.update_key(&key, false);
    assert!(!port.authorized());
    let mut sta = port;
    port.associate(&assoc, true);
    assert!(port.authorized());
    sta.associate(&assoc, false);
    assert!(!sta.authorized());
    sta.set_authorized(true);
    assert!(sta.authorized());

    assoc.needs_ptk = false;
    assoc.authorized = true;
    let mut open = LinuxPeerPort::closed();
    open.associate(&assoc, true);
    assert!(open.authorized());
    open.set_authorized(false);
    assoc.new_assoc = false;
    open.associate(&assoc, true);
    assert!(!open.authorized());
}

#[test]
fn linux_assoc_keeps_the_2g_peer_identity_inside_the_fixed_tlv() {
    use ath11k_ipq_fw::wmi::parse_linux_peer_assoc;

    let mac = [2, 3, 4, 5, 6, 7];
    let mut cmd = [0u8; 36];
    cmd[..4].copy_from_slice(&0x0065_0018u32.to_le_bytes());
    cmd[4..10].copy_from_slice(&mac);
    cmd[10..12].fill(0xff);
    cmd[12..16].copy_from_slice(&1u32.to_le_bytes());
    cmd[16] = 1;
    cmd[28..32].copy_from_slice(&0x0011_0004u32.to_le_bytes());
    assert_eq!(parse_linux_peer_assoc(&cmd), Some((1, mac)));
    cmd[16] = 0;
    assert_eq!(parse_linux_peer_assoc(&cmd), Some((1, mac)));
    assert_eq!(parse_linux_peer_assoc(&cmd[..27]), None);
    cmd[13] = 1;
    assert_eq!(parse_linux_peer_assoc(&cmd), None);
    cmd[13] = 0;
    cmd[4] = 1;
    assert_eq!(parse_linux_peer_assoc(&cmd), None);
    cmd[4] = 2;
    cmd[0] = 8;
    assert_eq!(parse_linux_peer_assoc(&cmd), None);
    cmd[0] = 24;
    cmd[2] = 0x64;
    assert_eq!(parse_linux_peer_assoc(&cmd), None);
}

#[test]
fn linux_reorder_setup_keeps_queue_number_separate_from_ba_window() {
    use ath11k_ipq_fw::wmi::parse_linux_reorder_queue;

    let mut cmd = [0u8; 40];
    cmd[..4].copy_from_slice(&0x0225_0024u32.to_le_bytes());
    cmd[4] = 1;
    cmd[8..14].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
    cmd[16] = 16;
    cmd[20..28].copy_from_slice(&0x12_3456_7800u64.to_le_bytes());
    cmd[28] = 16;
    cmd[36..40].copy_from_slice(&256u32.to_le_bytes());
    assert_eq!(parse_linux_reorder_queue(&cmd).unwrap().ba_window, 64);
    cmd[32] = 1;
    let setup = parse_linux_reorder_queue(&cmd).unwrap();
    assert_eq!(setup.vdev_id, 1);
    assert_eq!(setup.mac, [2, 3, 4, 5, 6, 7]);
    assert_eq!(setup.tid, 16);
    assert_eq!(setup.queue_paddr, 0x12_3456_7800);
    assert_eq!(setup.ba_window, 256);
    assert_eq!(setup.queue_number, 16);
    assert_eq!(parse_linux_reorder_queue(&cmd[..39]), None);
    cmd[2] = 0x26;
    assert_eq!(parse_linux_reorder_queue(&cmd), None);
    cmd[2] = 0x25;
    cmd[16] = 17;
    assert_eq!(parse_linux_reorder_queue(&cmd), None);
    cmd[16] = 0;
    cmd[25] = 1;
    assert_eq!(parse_linux_reorder_queue(&cmd), None);
}

#[test]
fn linux_peer_map_keeps_the_hardware_index_separate_from_the_search_hash() {
    let map = ath11k_ipq_fw::htt::encode_peer_map2(1, 20, [2, 1, 3, 5, 7, 9], 19, 0x345);
    assert_eq!(
        &map[..14],
        &[0x1e, 1, 20, 0, 2, 1, 3, 5, 7, 9, 19, 0, 0x45, 3]
    );
    assert_eq!(&map[14..], &[0; 6]);
}

#[test]
fn linux_reorder_remove_accepts_only_the_peer_tid_bitmap() {
    use ath11k_ipq_fw::wmi::parse_linux_reorder_remove;
    let mut cmd = [0u8; 20];
    cmd[..4].copy_from_slice(&0x0226_0010u32.to_le_bytes());
    cmd[4] = 1;
    cmd[8..14].copy_from_slice(&[2; 6]);
    cmd[16..20].copy_from_slice(&0x10004u32.to_le_bytes());
    assert_eq!(parse_linux_reorder_remove(&cmd), Some((1, [2; 6], 0x10004)));
    assert_eq!(parse_linux_reorder_remove(&cmd[..19]), None);
    cmd[18] = 2;
    assert_eq!(parse_linux_reorder_remove(&cmd), None);
}

#[test]
fn peer_unmap2_carries_the_complete_vdev_and_peer_identity() {
    let mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    for vdev in [0, 1] {
        assert_eq!(
            ath11k_ipq_fw::htt::encode_peer_unmap2(vdev, 0x1234, mac),
            [0x1f, vdev, 0x34, 0x12, 2, 0x80, 0x74, 0x52, 0x55, 0x54, 0, 0]
        );
    }
}

#[test]
fn htt_and_dp_descriptors_and_packet_loopback() {
    let profile = HardwareProfile::ipq6018_hw1();
    let mut htt = HttEngine::new(&profile);

    let ver_reply = htt
        .handle_h2t_message(&HttH2tMessage::VersionReq.encode())
        .expect("ver")
        .expect("reply");
    assert_eq!(
        HttT2hMessage::decode(&ver_reply).expect("decode ver"),
        HttT2hMessage::VersionConf {
            major: 3,
            minor: 54
        }
    );

    let sring_cmd = HttH2tMessage::SringSetup(HttSringSetupCmd {
        pdev_id: 0,
        ring_type: HalRingType::TclData,
        ring_id: 0x0100,
        base_paddr: 0x5000_0000,
        ring_size: 128,
        entry_size: 28,
        intr_batch_counter_th: 8,
        intr_timer_th_us: 250,
    });
    assert!(htt
        .handle_h2t_message(&sring_cmd.encode())
        .expect("sring")
        .is_none());
    assert!(htt.configured_srings.contains_key(&0x0100));

    let rx_sel = HttH2tMessage::RxRingSelectionCfg(HttRxRingSelectionCfg {
        pdev_id: 0,
        ring_id: 0x0300,
        tlv_filter_flags: 0xFFFF,
        pkt_offset: 64,
        header_offset: 16,
        mpdu_start_offset: 24,
        msdu_end_offset: 40,
        rx_pkt_tlv_size: 128,
    });
    assert!(htt
        .handle_h2t_message(&rx_sel.encode())
        .expect("rx sel")
        .is_none());

    let ppdu = HttH2tMessage::PpduStatsCfg(HttPpduStatsCfg {
        pdev_mask: 0x03,
        stats_type_mask: 0x3FF,
    });
    assert!(htt
        .handle_h2t_message(&ppdu.encode())
        .expect("ppdu")
        .is_none());

    // Descriptor round-trip checks
    let tcl = HalTclDataCmd {
        buf_addr: 0x8000_1000,
        desc_id: 7,
        vdev_id: 0,
        pdev_id: 0,
        tid: 2,
        encrypt_type: 1,
        data_len: 100,
        dst_mac: [1, 2, 3, 4, 5, 6],
        loopback_rx: true,
    };
    assert_eq!(HalTclDataCmd::decode(&tcl.encode()).expect("tcl"), tcl);

    let wbm = HalWbmCompletionRingTx {
        desc_id: 7,
        status: TxReleaseStatus::Acked,
        vdev_id: 0,
        tid: 2,
        tx_rate_mcs: 11,
        tx_nss: 2,
        ack_rssi: -39,
        data_len: 100,
        ppdu_id: 55,
    };
    assert_eq!(
        HalWbmCompletionRingTx::decode(&wbm.encode()).expect("wbm"),
        wbm
    );

    let reo = HalReoDestRingDesc {
        buf_addr: 0x8000_2000,
        desc_id: 1,
        vdev_id: 0,
        pdev_id: 0,
        tid: 2,
        rate_mcs: 11,
        peer_id: 1,
        channel_freq_mhz: 5180,
        data_len: 100,
        nss: 2,
        rssi_dbm: -42,
        rx_flags: 1,
    };
    assert_eq!(HalReoDestRingDesc::decode(&reo.encode()).expect("reo"), reo);

    // Invalid vdev TX must produce InvalidVdev WBM completion rather than crashing
    let mut dp = DpEngine::from_profile(&profile).expect("dp");
    let mut wmi = WmiEngine::new(&profile, profile.default_base_mac);
    dp.host_enqueue_tx(0, tcl, vec![0xAA; 100])
        .expect("enqueue");
    let stats = dp.fw_process_tx_rings(&mut wmi).expect("process");
    assert_eq!(stats.tx_processed, 1);
    assert_eq!(stats.tx_dropped, 1);
    let comps = dp.host_poll_tx_completions(0).expect("poll");
    assert_eq!(comps.len(), 1);
    assert_eq!(comps[0].status, TxReleaseStatus::InvalidVdev);
}

#[test]
fn full_end_to_end_bringup_ipq8074_hw2() {
    let input = SimFirmwareInput::synthetic(HardwareTarget::Ipq8074Hw2);
    let expected_bdf_len = input.bdf_bytes.len();
    let expected_regdb_len = input.regdb_bytes.as_ref().map(|b| b.len()).unwrap_or(0);
    let expected_frames = input.test_data_frames;

    let (fw, report) =
        HostDriverSim::run_full_bringup(HardwareTarget::Ipq8074Hw2, input).expect("IPQ8074 sim");

    assert_eq!(report.target_name, "IPQ8074 hw2.0");
    assert_eq!(report.final_boot_stage, BootStage::MissionMode);
    assert_eq!(report.qmi_mem_segments_allocated, 4);
    assert_eq!(report.bdf_total_bytes, expected_bdf_len);
    assert!(report.bdf_chunks_transferred >= 20);
    assert_eq!(report.regdb_total_bytes, expected_regdb_len);
    assert!(report.cold_boot_cal_completed);
    assert_eq!(report.ce_pipes_configured, 8);
    assert_eq!(report.htc_endpoints_connected.len(), 4);
    assert!(report.wmi_service_ready_received);
    assert!(report.wmi_service_ready_ext_received);
    assert!(report.wmi_ready_received);
    assert_eq!(report.pdevs_discovered, 3);
    assert_eq!(report.vdevs_created, 1);
    assert_eq!(report.peers_associated, 1);
    assert_eq!(report.scan_events_received, 2);
    assert_eq!(report.bss_beacons_received, 1);
    assert_eq!(report.mgmt_tx_completions, 1);
    assert_eq!(report.htt_version, (3, 58));
    assert!(report.htt_srings_configured >= 20);
    assert_eq!(report.dp_tx_submitted, expected_frames);
    assert_eq!(report.dp_tx_completed, expected_frames);
    assert_eq!(report.dp_rx_received, expected_frames);

    let snap = fw.snapshot();
    assert_eq!(snap.boot_stage, BootStage::MissionMode);
    assert_eq!(snap.total_tx_packets, expected_frames as u64);
    assert_eq!(snap.total_rx_packets, expected_frames as u64);
}

#[test]
fn full_end_to_end_bringup_ipq6018_hw1() {
    let input = SimFirmwareInput::synthetic(HardwareTarget::Ipq6018Hw1);
    let expected_frames = input.test_data_frames;

    let (fw, report) =
        HostDriverSim::run_full_bringup(HardwareTarget::Ipq6018Hw1, input).expect("IPQ6018 sim");

    assert_eq!(report.target_name, "IPQ6018 hw1.0");
    assert_eq!(report.final_boot_stage, BootStage::MissionMode);
    assert_eq!(report.qmi_mem_segments_allocated, 4);
    assert!(report.bdf_chunks_transferred >= 10);
    assert!(report.cold_boot_cal_completed);
    assert_eq!(report.ce_pipes_configured, 7);
    assert_eq!(report.htc_endpoints_connected.len(), 3);
    assert!(report.wmi_service_ready_received);
    assert!(report.wmi_service_ready_ext_received);
    assert!(report.wmi_ready_received);
    assert_eq!(report.pdevs_discovered, 2);
    assert_eq!(report.vdevs_created, 1);
    assert_eq!(report.peers_associated, 1);
    assert_eq!(report.htt_version, (3, 54));
    assert_eq!(report.dp_tx_completed, expected_frames);
    assert_eq!(report.dp_rx_received, expected_frames);

    let peer = fw
        .wmi()
        .find_peer(0, [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x01])
        .expect("peer counters");
    assert_eq!(peer.tx_frames, expected_frames as u64);
    assert_eq!(peer.rx_frames, expected_frames as u64);
}

#[test]
fn malformed_wire_buffers_return_clean_errors_without_panicking() {
    assert!(matches!(
        QmiPacket::decode(&[0x00, 0x01]),
        Err(FwError::BufferTooShort { .. })
    ));
    assert!(matches!(
        HtcFrame::decode(&[0x00, 0x02, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00, 1, 2, 3, 4]),
        Err(FwError::HtcProtocolError(_))
    ));
    assert!(matches!(
        WmiPacket::decode(&[0x01, 0x00]),
        Err(FwError::BufferTooShort { .. })
    ));
    assert!(matches!(
        HttH2tMessage::decode(&[0xFF, 0x00, 0x00, 0x00]),
        Err(FwError::HttProtocolError(_))
    ));
    assert!(matches!(
        HalTclDataCmd::decode(&[0u8; 8]),
        Err(FwError::BufferTooShort { .. })
    ));
}

#[test]
fn qmi_ftm_mode_and_out_of_order_bdf_rejection() {
    use ath11k_ipq_fw::qmi::{build_indication_register_req, build_wlan_mode_req, QmiWlanMode};

    let mut fw = IpqFirmware::new(HardwareTarget::Ipq6018Hw1).expect("fw");
    let input = SimFirmwareInput::synthetic(HardwareTarget::Ipq6018Hw1);
    fw.load_firmware_images(input.q6_meta, input.m3_meta, None)
        .expect("load");
    fw.boot_m3().expect("m3");
    fw.boot_q6().expect("q6");
    fw.start_qmi_service().expect("qmi");

    let reg = build_indication_register_req(1).expect("reg");
    fw.process_qmi_request(&reg).expect("register ind");

    // Out-of-order BDF segment (seg_id=2 before seg_id=0) must fail cleanly
    let bad_seg =
        build_bdf_download_req(2, QmiBdfFileType::BoardData, 100, 2, false, &[1, 2, 3, 4])
            .expect("bad seg");
    assert!(matches!(
        fw.process_qmi_request(&bad_seg),
        Err(FwError::QmiProtocolError { .. })
    ));

    // Enter FTM mode -> Exit back to QmiReady
    let ftm_req = build_wlan_mode_req(3, QmiWlanMode::Ftm).expect("ftm");
    let reply = fw.process_qmi_request(&ftm_req).expect("enter ftm");
    assert_eq!(reply.indications.len(), 1);
    assert_eq!(fw.boot_stage(), BootStage::FtmMode);

    let off_req = build_wlan_mode_req(4, QmiWlanMode::Off).expect("off");
    fw.process_qmi_request(&off_req).expect("exit ftm");
    assert_eq!(fw.boot_stage(), BootStage::QmiReady);
}

#[test]
fn linux_key_install_accepts_pmf_igtk_slots_4_and_5_only_for_bip_group() {
    use ath11k_ipq_fw::wmi::parse_linux_key_install;

    let mut cmd = [0u8; 124];
    cmd[..4].copy_from_slice(&0x0060_0064u32.to_le_bytes());
    cmd[4] = 1; // vdev_id
    cmd[8..14].copy_from_slice(&[2, 0x80, 0x74, 0x52, 0x55, 0x55]);
    cmd[16] = 4; // key_idx = 4 (IGTK)
    cmd[20] = 1; // group
    cmd[24] = 7; // WMI_CIPHER_AES_CMAC
    cmd[84] = 16; // key_len
    cmd[104..108].copy_from_slice(&0x0011_0010u32.to_le_bytes());
    cmd[108..].fill(0x5a);

    let igtk4 = parse_linux_key_install(&cmd).expect("IGTK slot 4 BIP-CMAC");
    assert!(!igtk4.pairwise);
    assert_eq!(igtk4.key_idx, 4);
    assert_eq!(igtk4.cipher, 7);
    assert_eq!(igtk4.key, &[0x5a; 16]);

    // Slot 5 with BIP-GMAC (10)
    cmd[16] = 5;
    cmd[24] = 10;
    assert_eq!(parse_linux_key_install(&cmd).unwrap().key_idx, 5);

    // Slot 4/5 delete (cipher=0) is allowed for group
    cmd[24] = 0;
    assert!(parse_linux_key_install(&cmd).unwrap().key.is_empty());

    // Pairwise on slot 4/5 must be rejected
    cmd[20] = 0;
    cmd[24] = 7;
    assert!(parse_linux_key_install(&cmd).is_none());

    // Non-BIP cipher (CCMP=4) on slot 4/5 must be rejected
    cmd[20] = 1;
    cmd[24] = 4;
    assert!(parse_linux_key_install(&cmd).is_none());

    // Slot 6 must always be rejected
    cmd[16] = 6;
    cmd[24] = 7;
    assert!(parse_linux_key_install(&cmd).is_none());
}

#[test]
fn linux_peer_assoc_full_parses_rates_ht_vht_he_and_capabilities() {
    use ath11k_ipq_fw::wmi::{
        linux_peer_flags, parse_linux_peer_assoc_full, LEGACY_2G_RATE_ALL_MASK,
        LEGACY_2G_RATE_OFDM_MASK,
    };

    // Build a full 160-byte fixed struct + legacy rates + HT MCS + VHT rate set + HE rate set.
    let mut tlvs = Vec::new();
    tlvs.extend_from_slice(&((0x0065u32 << 16) | 160).to_le_bytes());
    let mut fixed = [0u8; 160];
    fixed[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    fixed[8..12].copy_from_slice(&1u32.to_le_bytes()); // vdev_id = 1
    fixed[12..16].copy_from_slice(&1u32.to_le_bytes()); // new_assoc = 1
    fixed[16..20].copy_from_slice(&7u32.to_le_bytes()); // aid = 7
    let flags = linux_peer_flags::QOS
        | linux_peer_flags::NEED_PTK_4_WAY
        | linux_peer_flags::HT
        | linux_peer_flags::BW_40MHZ
        | linux_peer_flags::HE
        | linux_peer_flags::PMF;
    fixed[20..24].copy_from_slice(&flags.to_le_bytes());
    fixed[24..28].copy_from_slice(&0x0421u32.to_le_bytes()); // peer_caps (short preamble + short slot)
    fixed[28..32].copy_from_slice(&10u32.to_le_bytes()); // listen_intval
    fixed[32..36].copy_from_slice(&0x01efu32.to_le_bytes()); // ht_caps
    fixed[36..40].copy_from_slice(&65535u32.to_le_bytes()); // max_mpdu
    fixed[40..44].copy_from_slice(&5u32.to_le_bytes()); // mpdu_density
    fixed[48..52].copy_from_slice(&2u32.to_le_bytes()); // nss = 2
    fixed[56..60].copy_from_slice(&17u32.to_le_bytes()); // phymode = 11AX_HE40
    fixed[68..72].copy_from_slice(&12u32.to_le_bytes()); // num_legacy_rates
    fixed[72..76].copy_from_slice(&8u32.to_le_bytes()); // num_ht_rates
    fixed[120..124].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // he_cap_info
    fixed[124..128].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // he_ops
    fixed[128..132].copy_from_slice(&0x0000_2002u32.to_le_bytes()); // he_cap_phy[0]
    fixed[144..148].copy_from_slice(&0xabcd_0001u32.to_le_bytes()); // he_cap_info_ext
    fixed[152..156].copy_from_slice(&6000u32.to_le_bytes()); // min_data_rate
    tlvs.extend_from_slice(&fixed);

    // TLV 2: legacy rates (all 12 11b/11g rates in 500 kbps units, with basic-rate bit 0x80 on 1/6/12/24M)
    let legacy = [
        2u8 | 0x80,
        4,
        11,
        22,
        12 | 0x80,
        18,
        24 | 0x80,
        36,
        48 | 0x80,
        72,
        96,
        108,
    ];
    tlvs.extend_from_slice(&((0x0011u32 << 16) | 12).to_le_bytes());
    tlvs.extend_from_slice(&legacy);

    // TLV 3: HT MCS 0..7
    tlvs.extend_from_slice(&((0x0011u32 << 16) | 8).to_le_bytes());
    tlvs.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7]);

    // TLV 4: VHT_RATE_SET (0x0066, len=20)
    tlvs.extend_from_slice(&((0x0066u32 << 16) | 20).to_le_bytes());
    tlvs.extend_from_slice(&0u32.to_le_bytes());
    tlvs.extend_from_slice(&0xfffau32.to_le_bytes()); // rx_mcs_set
    tlvs.extend_from_slice(&0u32.to_le_bytes());
    tlvs.extend_from_slice(&0xfffau32.to_le_bytes()); // tx_mcs_set
    tlvs.extend_from_slice(&0u32.to_le_bytes());

    // TLV 5: ARRAY_STRUCT (0x0012) containing 1x HE_RATE_SET (0x0285, len=8)
    tlvs.extend_from_slice(&((0x0012u32 << 16) | 12).to_le_bytes());
    tlvs.extend_from_slice(&((0x0285u32 << 16) | 8).to_le_bytes());
    tlvs.extend_from_slice(&0xffaau32.to_le_bytes()); // rx_mcs_80
    tlvs.extend_from_slice(&0xffaau32.to_le_bytes()); // tx_mcs_80

    let full = parse_linux_peer_assoc_full(&tlvs).expect("full peer assoc");
    assert_eq!(full.assoc.vdev_id, 1);
    assert_eq!(full.assoc.aid, 7);
    assert!(full.assoc.pmf && full.assoc.needs_ptk);
    assert_eq!(full.caps.nss, 2);
    assert_eq!(full.caps.bw_mhz, 40);
    assert_eq!(full.caps.listen_intval, 10);
    assert_eq!(full.caps.ht_caps, 0x01ef);
    assert_eq!(full.caps.max_mpdu, 65535);
    assert_eq!(full.caps.mpdu_density, 5);
    assert_eq!(full.caps.legacy_rates_mask, LEGACY_2G_RATE_ALL_MASK);
    assert_eq!(full.caps.ht_mcs_mask, 0x00ff);
    assert_eq!(full.caps.vht_rx_mcs_set, 0xfffa);
    assert_eq!(full.caps.he_cap_info, 0x1234_5678);
    assert_eq!(full.caps.he_cap_phy[0], 0x0000_2002);
    assert_eq!(full.caps.he_rx_mcs_80, 0xffaa);
    assert_eq!(full.caps.he_tx_mcs_80, 0xffaa);
    assert!(full.caps.supports_ofdm_2g() && full.caps.supports_ht() && full.caps.supports_he());

    // Verify OFDM-only peer (OpenWrt default `legacy_rates=0` -> 6..54 Mbps only)
    let mut ofdm_tlvs = Vec::new();
    ofdm_tlvs.extend_from_slice(&((0x0065u32 << 16) | 76).to_le_bytes());
    fixed[68..72].copy_from_slice(&8u32.to_le_bytes());
    fixed[72..76].copy_from_slice(&0u32.to_le_bytes());
    ofdm_tlvs.extend_from_slice(&fixed[..76]);
    ofdm_tlvs.extend_from_slice(&((0x0011u32 << 16) | 8).to_le_bytes());
    ofdm_tlvs.extend_from_slice(&[12 | 0x80, 18, 24 | 0x80, 36, 48 | 0x80, 72, 96, 108]);
    let ofdm_peer = parse_linux_peer_assoc_full(&ofdm_tlvs).expect("ofdm peer");
    assert_eq!(ofdm_peer.caps.legacy_rates_mask, LEGACY_2G_RATE_OFDM_MASK);
}

#[test]
fn linux_vdev_pdev_peer_param_and_wmm_parsers_match_wire_layouts() {
    use ath11k_ipq_fw::wmi::{
        linux_pdev_param, linux_peer_param, linux_vdev_param, parse_linux_pdev_set_param,
        parse_linux_pdev_wmm_params, parse_linux_peer_set_param, parse_linux_vdev_down,
        parse_linux_vdev_set_param, parse_linux_vdev_wmm_params,
    };

    // WMI_VDEV_DOWN_CMDID (tag 0x005e)
    let mut down = [0u8; 8];
    down[..4].copy_from_slice(&((0x005eu32 << 16) | 4).to_le_bytes());
    down[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(parse_linux_vdev_down(&down), Some(2));
    assert_eq!(parse_linux_vdev_down(&down[..7]), None);

    // WMI_VDEV_SET_PARAM_CMDID (tag 0x005f)
    let mut vp = [0u8; 16];
    vp[..4].copy_from_slice(&((0x005fu32 << 16) | 12).to_le_bytes());
    vp[4..8].copy_from_slice(&1u32.to_le_bytes());
    vp[8..12].copy_from_slice(&linux_vdev_param::DTIM_PERIOD.to_le_bytes());
    vp[12..16].copy_from_slice(&2u32.to_le_bytes());
    let parsed_vp = parse_linux_vdev_set_param(&vp).unwrap();
    assert_eq!(parsed_vp.vdev_id, 1);
    assert_eq!(parsed_vp.param_id, linux_vdev_param::DTIM_PERIOD);
    assert_eq!(parsed_vp.param_value, 2);

    // WMI_PDEV_SET_PARAM_CMDID (tag 0x0052)
    let mut pp = [0u8; 16];
    pp[..4].copy_from_slice(&((0x0052u32 << 16) | 12).to_le_bytes());
    pp[4..8].copy_from_slice(&2u32.to_le_bytes());
    pp[8..12].copy_from_slice(&linux_pdev_param::TXPOWER_LIMIT2G.to_le_bytes());
    pp[12..16].copy_from_slice(&20u32.to_le_bytes());
    let parsed_pp = parse_linux_pdev_set_param(&pp).unwrap();
    assert_eq!(parsed_pp.pdev_id, 2);
    assert_eq!(parsed_pp.param_id, linux_pdev_param::TXPOWER_LIMIT2G);
    assert_eq!(parsed_pp.param_value, 20);

    // WMI_PEER_SET_PARAM_CMDID (tag 0x0064)
    let mut prp = [0u8; 24];
    prp[..4].copy_from_slice(&((0x0064u32 << 16) | 20).to_le_bytes());
    prp[4..8].copy_from_slice(&1u32.to_le_bytes());
    prp[8..14].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    prp[16..20].copy_from_slice(&linux_peer_param::CHWIDTH.to_le_bytes());
    prp[20..24].copy_from_slice(&linux_peer_param::CHWIDTH_40MHZ.to_le_bytes());
    let parsed_prp = parse_linux_peer_set_param(&prp).unwrap();
    assert_eq!(parsed_prp.vdev_id, 1);
    assert_eq!(parsed_prp.mac, [0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    assert_eq!(parsed_prp.param_id, linux_peer_param::CHWIDTH);
    assert_eq!(parsed_prp.param_value, 1);

    // WMI_VDEV_SET_WMM_PARAMS_CMDID (tag 0x00c7, 120B body)
    let mut vwmm = Vec::new();
    vwmm.extend_from_slice(&((0x00c7u32 << 16) | 120).to_le_bytes());
    vwmm.extend_from_slice(&1u32.to_le_bytes()); // vdev_id = 1
    for ac in 0..4u32 {
        vwmm.extend_from_slice(&((0x00c7u32 << 16) | 24).to_le_bytes());
        vwmm.extend_from_slice(&(15 + ac).to_le_bytes()); // cwmin
        vwmm.extend_from_slice(&(63 + ac).to_le_bytes()); // cwmax
        vwmm.extend_from_slice(&(2 + ac).to_le_bytes()); // aifs
        vwmm.extend_from_slice(&(ac * 32).to_le_bytes()); // txop
        vwmm.extend_from_slice(&0u32.to_le_bytes()); // acm
        vwmm.extend_from_slice(&0u32.to_le_bytes()); // no_ack
    }
    vwmm.extend_from_slice(&0u32.to_le_bytes()); // wmm_param_type = LEGACY
    let parsed_vwmm = parse_linux_vdev_wmm_params(&vwmm).unwrap();
    assert_eq!(parsed_vwmm.vdev_id, 1);
    assert_eq!(parsed_vwmm.ac[0].cwmin, 15);
    assert_eq!(parsed_vwmm.ac[3].aifs, 5);
    assert_eq!(parsed_vwmm.ac[3].txoplimit, 96);

    // WMI_PDEV_SET_WMM_PARAMS_CMDID (tag 0x0053 + 4x 0x0054)
    let mut pwmm = Vec::new();
    pwmm.extend_from_slice(&((0x0053u32 << 16) | 4).to_le_bytes());
    pwmm.extend_from_slice(&2u32.to_le_bytes()); // pdev_id = 2
    for ac in 0..4u32 {
        pwmm.extend_from_slice(&((0x0054u32 << 16) | 24).to_le_bytes());
        pwmm.extend_from_slice(&(7 + ac).to_le_bytes());
        pwmm.extend_from_slice(&(31 + ac).to_le_bytes());
        pwmm.extend_from_slice(&(1 + ac).to_le_bytes());
        pwmm.extend_from_slice(&(ac * 47).to_le_bytes());
        pwmm.extend_from_slice(&0u32.to_le_bytes());
        pwmm.extend_from_slice(&0u32.to_le_bytes());
    }
    let parsed_pwmm = parse_linux_pdev_wmm_params(&pwmm).unwrap();
    assert_eq!(parsed_pwmm.pdev_id, 2);
    assert_eq!(parsed_pwmm.ac[2].txoplimit, 94);
}

#[test]
fn legacy_2g_adaptive_rate_control_and_beacon_helpers() {
    use ath11k_ipq_fw::wmi::{
        beacon_legacy_rates_mask, beacon_tim_dtim_info, mark_beacon_tim_group_buffered,
        Legacy2gRateControl, LinuxPeerCapabilities, LEGACY_2G_RATE_CCK_MASK,
        LEGACY_2G_RATE_OFDM_MASK,
    };

    // OFDM-only peer (OpenWrt legacy_rates=0): never drops to CCK!
    let mut caps = LinuxPeerCapabilities::empty();
    caps.legacy_rates_mask = LEGACY_2G_RATE_OFDM_MASK;
    let mut rc = Legacy2gRateControl::from_capabilities(&caps);
    assert_eq!(rc.select_rate(false, false).rate_kbps, 24_000);
    assert_eq!(rc.select_rate(true, false).rate_kbps, 6_000); // EAPOL -> 6M OFDM
    assert_eq!(rc.select_rate(false, true).rate_kbps, 6_000); // group -> 6M OFDM

    // Clean ACKs ramp up 24 -> 36 -> 48 -> 54 Mbps
    for _ in 0..24 {
        rc.on_tx_result(true);
    }
    assert_eq!(rc.select_rate(false, false).rate_kbps, 54_000);
    let series = rc.select_series(false, false);
    assert_eq!(series[0].rate_kbps, 54_000);
    assert!(series[1].rate_kbps < series[0].rate_kbps);
    assert!(series[3].pkt_type == 0); // strictly OFDM

    // Consecutive failures step down to 6 Mbps OFDM floor (never CCK!)
    for _ in 0..30 {
        rc.on_tx_result(false);
    }
    assert_eq!(rc.select_rate(false, false).rate_kbps, 6_000);
    assert_eq!(rc.select_rate(false, false).pkt_type, 0);

    // Pure 11b CCK peer with short preamble
    let mut b_caps = LinuxPeerCapabilities::empty();
    b_caps.legacy_rates_mask = LEGACY_2G_RATE_CCK_MASK;
    b_caps.caps = 0x0020; // short preamble
    let b_rc = Legacy2gRateControl::from_capabilities(&b_caps);
    let b_rate = b_rc.select_rate(false, false);
    assert_eq!(b_rate.rate_kbps, 11_000);
    assert_eq!(b_rate.pkt_type, 1);
    assert_eq!(b_rate.hw_rate_code, 4); // 11M short preamble

    // Beacon IE helpers: OFDM-only supported rates + DTIM group bit marking
    let mut bcn = vec![0u8; 36];
    bcn[0] = 0x80;
    // Supported Rates IE (ID=1): 6, 9, 12, 18, 24, 36, 48, 54 Mbps (OFDM only)
    bcn.extend_from_slice(&[1, 8, 12 | 0x80, 18, 24 | 0x80, 36, 48 | 0x80, 72, 96, 108]);
    // TIM IE (ID=5): dtim_count=0, dtim_period=2, bitmap_ctrl=0, partial=0
    bcn.extend_from_slice(&[5, 4, 0, 2, 0, 0]);
    assert_eq!(beacon_legacy_rates_mask(&bcn), LEGACY_2G_RATE_OFDM_MASK);
    assert_eq!(beacon_tim_dtim_info(&bcn), Some((0, 2)));
    assert!(mark_beacon_tim_group_buffered(&mut bcn));
    assert_eq!(bcn[36 + 10 + 4] & 1, 1);
    // Non-DTIM beacon (dtim_count=1) must NOT set bitmap_ctrl bit 0
    bcn[36 + 10 + 2] = 1;
    bcn[36 + 10 + 4] = 0;
    assert!(!mark_beacon_tim_group_buffered(&mut bcn));
    assert_eq!(bcn[36 + 10 + 4] & 1, 0);
}

#[test]
fn htt_ppdu_stats_ind_matches_linux_dp_rx_wire_layout() {
    use ath11k_ipq_fw::htt::{
        encode_ppdu_stats_heartbeat, encode_ppdu_stats_ind, HttPpduStatsSample,
        HTT_PPDU_STATS_BW_20MHZ, HTT_PPDU_STATS_IND_PAYLOAD_LEN, HTT_PPDU_STATS_IND_TOTAL_LEN,
        HTT_PPDU_STATS_PREAMBLE_HT, HTT_PPDU_STATS_TAG_COMMON,
        HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS, HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON,
        HTT_PPDU_STATS_TAG_USR_RATE, HTT_PPDU_STATS_USER_STATUS_OK,
    };

    // Heartbeat must place pdev_id in bits [11:10], mac_id in [9:8], payload_size = 0 in [31:16].
    let hb = encode_ppdu_stats_heartbeat(2, 1, 0x1234_5678, 0xabcd_ef01);
    let hb_info = u32::from_le_bytes(hb[0..4].try_into().unwrap());
    assert_eq!(hb_info & 0xff, 0x1d);
    assert_eq!((hb_info >> 8) & 0x3, 1);
    assert_eq!((hb_info >> 10) & 0x3, 2);
    assert_eq!(hb_info >> 16, 0);
    assert_eq!(
        u32::from_le_bytes(hb[4..8].try_into().unwrap()),
        0x1234_5678
    );
    assert_eq!(
        u32::from_le_bytes(hb[8..12].try_into().unwrap()),
        0xabcd_ef01
    );
    assert_eq!(u32::from_le_bytes(hb[12..16].try_into().unwrap()), 0);

    // Full 4-TLV HT20 MCS 7 SGI completion sample.
    let sample = HttPpduStatsSample {
        pdev_id: 2,
        mac_id: 1,
        ppdu_id: 42,
        sched_cmdid: 0x0555,
        ring_id: 9,
        tsf_l32: 1_000_500,
        sw_peer_id: 3,
        tid: 0,
        preamble: HTT_PPDU_STATS_PREAMBLE_HT,
        mcs_or_rate_code: 7,
        nss: 1,
        bw_mhz: 20,
        gi: 1, // SGI 0.4 us
        status: HTT_PPDU_STATS_USER_STATUS_OK,
        ack_rssi_db: 38,
        mpdu_tried: 1,
        mpdu_success: 1,
        long_retries: 2,
        short_retries: 1,
        msdu_success: 1,
        success_bytes: 1460,
        fes_duration_us: 320,
        seq_num: 123,
        is_ampdu: false,
    };

    let mut small = [0u8; 64];
    assert!(encode_ppdu_stats_ind(&sample, &mut small).is_none());

    let mut buf = [0xffu8; HTT_PPDU_STATS_IND_TOTAL_LEN];
    let len = encode_ppdu_stats_ind(&sample, &mut buf).expect("encode");
    assert_eq!(len, 136);

    // Header checks matching `ath11k_htt_pull_ppdu_stats`.
    let info = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    assert_eq!(info & 0xff, 0x1d);
    assert_eq!((info >> 8) & 0x3, 1); // mac_id = 1 (2.4 GHz)
    assert_eq!((info >> 10) & 0x3, 2); // pdev_id = 2 (2.4 GHz)
    assert_eq!((info >> 16) as usize, HTT_PPDU_STATS_IND_PAYLOAD_LEN);
    assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), 42);
    assert_eq!(
        u32::from_le_bytes(buf[8..12].try_into().unwrap()),
        1_000_500
    );

    // Walk all 4 TLVs exactly like `ath11k_dp_htt_tlv_iter`.
    let mut off = 16usize;
    let mut tags = Vec::new();
    while off < len {
        let hdr = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let tag = (hdr & 0x0fff) as u16;
        let tlv_len = ((hdr >> 12) & 0x0fff) as usize;
        off += 4;
        let body = &buf[off..off + tlv_len];
        tags.push((tag, tlv_len));
        match tag {
            HTT_PPDU_STATS_TAG_COMMON => {
                assert_eq!(u32::from_le_bytes(body[0..4].try_into().unwrap()), 42);
                assert_eq!(u16::from_le_bytes(body[4..6].try_into().unwrap()), 0x0555);
                assert_eq!(body[6], 9);
                assert_eq!(body[7], 1); // num_users
                assert_eq!(u32::from_le_bytes(body[16..20].try_into().unwrap()), 320); // fes_duration_us
                assert_eq!(u16::from_le_bytes(body[34..36].try_into().unwrap()), 20);
                // bw_mhz
            }
            HTT_PPDU_STATS_TAG_USR_RATE => {
                assert_eq!(body[0], 0); // tid
                assert_eq!(u16::from_le_bytes(body[2..4].try_into().unwrap()), 3); // sw_peer_id
                let rate_flags = u32::from_le_bytes(body[20..24].try_into().unwrap());
                assert_eq!((rate_flags >> 8) & 0xf, u32::from(HTT_PPDU_STATS_BW_20MHZ));
                assert_eq!(((rate_flags >> 12) & 0xf) + 1, 1); // nss = 1
                assert_eq!((rate_flags >> 16) & 0xf, 7); // MCS 7
                assert_eq!((rate_flags >> 20) & 0xf, 2); // HT preamble
                assert_eq!((rate_flags >> 24) & 0xf, 1); // SGI
            }
            HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON => {
                assert_eq!(body[0], HTT_PPDU_STATS_USER_STATUS_OK);
                assert_eq!(u16::from_le_bytes(body[2..4].try_into().unwrap()), 3);
                assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 38); // ack_rssi
                assert_eq!(u16::from_le_bytes(body[8..10].try_into().unwrap()), 1); // tried
                assert_eq!(u16::from_le_bytes(body[10..12].try_into().unwrap()), 1); // success
                let flags = u32::from_le_bytes(body[12..16].try_into().unwrap());
                assert_eq!(flags & 0xf, 2); // long_retry
                assert_eq!((flags >> 4) & 0xf, 1); // short_retry
                assert_eq!((flags >> 8) & 1, 0); // is_ampdu
            }
            HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS => {
                assert_eq!(u32::from_le_bytes(body[0..4].try_into().unwrap()), 42);
                assert_eq!(u16::from_le_bytes(body[4..6].try_into().unwrap()), 3);
                let ack_info = u32::from_le_bytes(body[8..12].try_into().unwrap());
                assert_eq!(ack_info & 0x1ff, 1); // num_mpdu
                assert_eq!((ack_info >> 9) & 0xffff, 1); // num_msdu
                assert_eq!(ack_info >> 25, 0); // tid
                assert_eq!(u16::from_le_bytes(body[12..14].try_into().unwrap()), 123);
                assert_eq!(u32::from_le_bytes(body[16..20].try_into().unwrap()), 1460);
            }
            other => panic!("unexpected TLV tag {other}"),
        }
        off += tlv_len;
    }
    assert_eq!(off, len);
    assert_eq!(
        tags,
        vec![
            (HTT_PPDU_STATS_TAG_COMMON, 40),
            (HTT_PPDU_STATS_TAG_USR_RATE, 28),
            (HTT_PPDU_STATS_TAG_USR_COMPLTN_COMMON, 16),
            (HTT_PPDU_STATS_TAG_USR_COMPLTN_ACK_BA_STATUS, 20),
        ]
    );
}

#[test]
fn linux_wmi_stats_encoders_match_ath11k_struct_layouts() {
    use ath11k_ipq_fw::wmi::{
        linux_stats_id, LinuxWmiBcnStats, LinuxWmiPeerStats, LinuxWmiVdevStats,
        LINUX_WMI_BCN_STATS_SIZE, LINUX_WMI_PEER_STATS_SIZE, LINUX_WMI_VDEV_STATS_SIZE,
    };

    assert_eq!(linux_stats_id::PEER_STAT, 0x0001);
    assert_eq!(linux_stats_id::PDEV_STAT, 0x0004);
    assert_eq!(linux_stats_id::VDEV_STAT, 0x0008);
    assert_eq!(linux_stats_id::BCN_STAT, 0x0800);

    let mut vdev = LinuxWmiVdevStats::empty(2);
    vdev.beacon_snr = 35;
    vdev.data_snr = 41;
    vdev.num_tx_frames = [10, 20, 30, 40];
    vdev.num_rx_frames = 99;
    vdev.num_tx_frames_retries = [1, 2, 3, 4];
    vdev.num_tx_frames_failures = [0, 1, 0, 2];
    vdev.num_tx_not_acked = 3;
    vdev.tx_rate_history[0] = 72_200;
    vdev.beacon_rssi_history[0] = 35;

    let mut vbuf = [0u8; LINUX_WMI_VDEV_STATS_SIZE];
    assert_eq!(vdev.encode(&mut vbuf), Some(164));
    assert_eq!(u32::from_le_bytes(vbuf[0x00..0x04].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(vbuf[0x04..0x08].try_into().unwrap()), 35);
    assert_eq!(u32::from_le_bytes(vbuf[0x08..0x0c].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(vbuf[0x18..0x1c].try_into().unwrap()), 40);
    assert_eq!(u32::from_le_bytes(vbuf[0x1c..0x20].try_into().unwrap()), 99);
    assert_eq!(u32::from_le_bytes(vbuf[0x50..0x54].try_into().unwrap()), 3);
    assert_eq!(
        u32::from_le_bytes(vbuf[0x54..0x58].try_into().unwrap()),
        72_200
    );
    assert_eq!(u32::from_le_bytes(vbuf[0x7c..0x80].try_into().unwrap()), 35);

    let bcn = LinuxWmiBcnStats {
        vdev_id: 1,
        tx_bcn_succ_cnt: 500,
        tx_bcn_outage_cnt: 2,
    };
    let mut bbuf = [0u8; LINUX_WMI_BCN_STATS_SIZE];
    assert_eq!(bcn.encode(&mut bbuf), Some(12));
    assert_eq!(u32::from_le_bytes(bbuf[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(bbuf[4..8].try_into().unwrap()), 500);
    assert_eq!(u32::from_le_bytes(bbuf[8..12].try_into().unwrap()), 2);

    let peer = LinuxWmiPeerStats {
        peer_macaddr: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        peer_rssi: 42,
        peer_tx_rate_kbps: 65_000,
        peer_rx_rate_kbps: 54_000,
    };
    let mut pbuf = [0u8; LINUX_WMI_PEER_STATS_SIZE];
    assert_eq!(peer.encode(&mut pbuf), Some(20));
    assert_eq!(&pbuf[0..6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    assert_eq!(u32::from_le_bytes(pbuf[8..12].try_into().unwrap()), 42);
    assert_eq!(u32::from_le_bytes(pbuf[12..16].try_into().unwrap()), 65_000);
    assert_eq!(u32::from_le_bytes(pbuf[16..20].try_into().unwrap()), 54_000);
}

#[test]
fn adaptive_2g_ht20_rate_control_ramps_to_72mbps_and_falls_back_to_legacy() {
    use ath11k_ipq_fw::wmi::{
        linux_peer_flags, Adaptive2gRateControl, LinuxPeerCapabilities, Rate2gChoice,
        LEGACY_2G_RATE_OFDM_MASK,
    };

    // HT20 1SS peer with SGI20 + LDPC enabled.
    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = linux_peer_flags::HT | linux_peer_flags::LDPC | linux_peer_flags::QOS;
    caps.ht_caps = (1 << 0) | (1 << 5); // LDPC + SGI20
    caps.ht_mcs_mask = 0xff;
    caps.legacy_rates_mask = LEGACY_2G_RATE_OFDM_MASK;

    let mut rc = Adaptive2gRateControl::from_capabilities(&caps);
    // Starts at HT20 MCS 4 LGI (39 Mbps) with LDPC.
    assert_eq!(
        rc.select_rate(false, false, true),
        Rate2gChoice::Ht20 {
            mcs: 4,
            short_gi: false,
            ldpc: true,
        }
    );
    assert_eq!(rc.select_rate(false, false, true).rate_kbps(), 39_000);
    // EAPOL and group frames ALWAYS stay on legacy 6 Mbps OFDM!
    assert_eq!(rc.select_rate(true, false, true).preamble(), 0);
    assert_eq!(rc.select_rate(true, false, true).rate_kbps(), 6_000);
    assert_eq!(rc.select_rate(false, true, true).preamble(), 0);
    assert_eq!(rc.select_rate(false, true, true).rate_kbps(), 6_000);

    // Clean ACKs ramp MCS 4 -> 5 -> 6 -> 7 (65 Mbps) -> MCS 7 SGI (72.2 Mbps).
    for _ in 0..32 {
        rc.on_tx_result(true);
    }
    assert_eq!(
        rc.select_rate(false, false, true),
        Rate2gChoice::Ht20 {
            mcs: 7,
            short_gi: true,
            ldpc: true,
        }
    );
    assert_eq!(rc.select_rate(false, false, true).rate_kbps(), 72_200);

    // First 2 failures drop SGI -> LGI (keeping MCS 7).
    rc.on_tx_result(false);
    rc.on_tx_result(false);
    assert_eq!(
        rc.select_rate(false, false, true),
        Rate2gChoice::Ht20 {
            mcs: 7,
            short_gi: false,
            ldpc: true,
        }
    );

    // Sustained failures walk MCS 7 -> 0 -> BCC -> legacy 6 Mbps OFDM.
    for _ in 0..30 {
        rc.on_tx_result(false);
    }
    assert!(!rc.in_ht);
    assert_eq!(rc.select_rate(false, false, true).preamble(), 0);
    assert_eq!(rc.select_rate(false, false, true).rate_kbps(), 6_000);

    // Clean legacy ACKs recover back into HT20.
    for _ in 0..64 {
        rc.on_tx_result(true);
    }
    assert!(rc.in_ht);
    assert_eq!(rc.select_rate(false, false, true).preamble(), 2);

    // Fixed HT rate override works and FIXED_RATE_NONE restores adaptive mode.
    rc.set_fixed_wmi_rate((2 << 6) | 5); // HT MCS 5
    assert_eq!(rc.select_rate(false, false, true).mcs_or_rate_code(), 5);
    assert_eq!(rc.select_rate(false, false, true).preamble(), 2);
    rc.set_fixed_wmi_rate(0xffff);
    assert!(rc.fixed_ht.is_none());

    // Mixed 11b/11g/11n peer (`ofdm_only = false`): EAPOL starts at 2M CCK and falls back to 1M
    // after 2 failures (without touching data HT20 state), while `ofdm_only = true` stays 6M OFDM.
    let mut mixed_caps = caps;
    mixed_caps.legacy_rates_mask = ath11k_ipq_fw::wmi::LEGACY_2G_RATE_ALL_MASK;
    let mut mixed_rc = Adaptive2gRateControl::from_capabilities(&mixed_caps);
    assert_eq!(mixed_rc.select_rate(true, false, false).rate_kbps(), 2_000);
    mixed_rc.on_eapol_tx_result(false);
    mixed_rc.on_eapol_tx_result(false);
    assert_eq!(mixed_rc.select_rate(true, false, false).preamble(), 1); // CCK fallback
    assert_eq!(mixed_rc.select_rate(true, false, false).rate_kbps(), 1_000);
    assert_eq!(mixed_rc.select_rate(true, false, true).preamble(), 0); // ofdm_only strictly OFDM
    assert_eq!(mixed_rc.select_rate(true, false, true).rate_kbps(), 6_000);
    assert!(mixed_rc.in_ht); // data HT20 state untouched by EAPOL failures
    mixed_rc.on_eapol_tx_result(true);
    assert_eq!(mixed_rc.select_rate(true, false, false).rate_kbps(), 2_000);

    // Linux `ath11k` clears `IEEE80211_HT_CAP_SGI_20` from `peer_ht_caps` under default GI and
    // passes `WMI_HOST_RC_SGI_FLAG (0x04)` in `peer_rate_caps` (`mac.c:2026-2033`).
    let mut default_gi_caps = LinuxPeerCapabilities::empty();
    default_gi_caps.flags = linux_peer_flags::HT | linux_peer_flags::QOS;
    default_gi_caps.ht_caps = 0x014e; // SGI20 cleared by ath11k
    default_gi_caps.rate_caps = 0x0c; // WMI_HOST_RC_HT_FLAG | WMI_HOST_RC_SGI_FLAG
    default_gi_caps.ht_mcs_mask = 0xff;
    let default_gi_rc = Adaptive2gRateControl::from_capabilities(&default_gi_caps);
    assert!(default_gi_rc.ht_supported);
    assert!(default_gi_rc.ht_sgi_20);
}

#[test]
fn linux_htt_ppdu_stats_cfg_4byte_wire_parser() {
    use ath11k_ipq_fw::htt::parse_linux_ppdu_stats_cfg;

    // Exact 4-byte Linux `ath11k_dp_tx_htt_h2t_ppdu_stats_req` for 2.4 GHz (pdev_idx=1 -> pdev_mask=0x02)
    // with `HTT_PPDU_STATS_TAG_DEFAULT = 0x0e4d`.
    let msg: u32 = 0x11 | (0x02u32 << 9) | (0x0e4du32 << 16);
    let parsed = parse_linux_ppdu_stats_cfg(&msg.to_le_bytes()).expect("4-byte cfg");
    assert!(!parsed.soc_stats);
    assert_eq!(parsed.pdev_mask, 0x02);
    assert_eq!(parsed.tlv_type_mask, 0x0e4d);

    // 5 GHz (pdev_idx=0 -> pdev_mask=0x01) disable (mask = 0)
    let disable: u32 = 0x11 | (0x01u32 << 9);
    let parsed_dis = parse_linux_ppdu_stats_cfg(&disable.to_le_bytes()).expect("disable cfg");
    assert_eq!(parsed_dis.pdev_mask, 0x01);
    assert_eq!(parsed_dis.tlv_type_mask, 0);

    // Reject wrong type or truncated buffer
    assert!(parse_linux_ppdu_stats_cfg(&[0x11, 0x02, 0x4d]).is_none());
    assert!(parse_linux_ppdu_stats_cfg(&[0x0b, 0x02, 0x4d, 0x0e]).is_none());
}

#[test]
fn linux_htt_ext_stats_cfg_and_conf_match_dp_h_wire_layout() {
    use ath11k_ipq_fw::htt::{
        encode_ext_stats_conf, parse_linux_ext_stats_cfg, HTT_T2H_EXT_STATS_INFO1_DONE,
    };

    // Exact 32-byte Linux `struct htt_ext_stats_cfg_cmd`:
    // +0=hdr (0x10, pdev_mask=0x02, stats_type=1), +4..+20=cfg_param0..3,
    // +20=reserved, +24=cookie_lsb (pdev_id=2), +28=cookie_msb (HTT_STATS_MAGIC_VALUE=0x9a11).
    let mut req = [0u8; 32];
    req[0] = 0x10;
    req[1] = 0x02;
    req[2] = 0x01;
    req[24..28].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    req[28..32].copy_from_slice(&0x0000_9a11u32.to_le_bytes());

    let parsed = parse_linux_ext_stats_cfg(&req).expect("32-byte ext_stats_cfg");
    assert_eq!(parsed.pdev_mask, 0x02);
    assert_eq!(parsed.stats_type, 0x01);
    assert_eq!(parsed.cookie_lsb, 2);
    assert_eq!(parsed.cookie_msb, 0x9a11);

    // Reject truncated (< 32 B) or wrong msg_type (e.g. old 0x0d).
    assert!(parse_linux_ext_stats_cfg(&req[..28]).is_none());
    let mut bad_type = req;
    bad_type[0] = 0x0d;
    assert!(parse_linux_ext_stats_cfg(&bad_type).is_none());

    // Exact 16-byte Linux `struct ath11k_htt_extd_stats_msg`:
    // +0=0x1c, +4=cookie_lsb, +8=cookie_msb, +12=BIT(11) (DONE) | (0 << 16) (LENGTH=0).
    let conf = encode_ext_stats_conf(parsed.cookie_lsb, parsed.cookie_msb);
    assert_eq!(u32::from_le_bytes(conf[0..4].try_into().unwrap()), 0x1c);
    assert_eq!(u32::from_le_bytes(conf[4..8].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(conf[8..12].try_into().unwrap()), 0x9a11);
    let info1 = u32::from_le_bytes(conf[12..16].try_into().unwrap());
    assert_eq!(info1, HTT_T2H_EXT_STATS_INFO1_DONE);
    assert_eq!(info1 & (1 << 11), 1 << 11);
    assert_eq!(info1 >> 16, 0); // length = 0
}

#[test]
fn adaptive_2g_rate_control_probe_backoff_damps_sawtooth() {
    use ath11k_ipq_fw::wmi::{
        linux_peer_flags, Adaptive2gRateControl, LinuxPeerCapabilities, LEGACY_2G_RATE_OFDM_MASK,
    };

    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = linux_peer_flags::HT | linux_peer_flags::QOS;
    caps.ht_mcs_mask = 0xff;
    caps.legacy_rates_mask = LEGACY_2G_RATE_OFDM_MASK;

    let mut rc = Adaptive2gRateControl::from_capabilities(&caps);
    assert_eq!(rc.current_mcs, 4);

    // 2 failures step down MCS 4 -> 3 and raise probe_backoff 0 -> 1 (16 ACKs required to re-probe).
    rc.on_tx_result(false);
    rc.on_tx_result(false);
    assert_eq!(rc.current_mcs, 3);
    for _ in 0..15 {
        rc.on_tx_result(true);
    }
    assert_eq!(
        rc.current_mcs, 3,
        "must hold MCS 3 across 15 ACKs after step-down"
    );
    rc.on_tx_result(true);
    assert_eq!(
        rc.current_mcs, 4,
        "16th ACK re-probes MCS 4 and resets backoff"
    );
}

#[test]
fn adaptive_2g_ht20_2ss_ramps_to_144mbps_and_falls_back_cleanly() {
    use ath11k_ipq_fw::wmi::{
        linux_peer_flags, Adaptive2gRateControl, LinuxPeerCapabilities, Rate2gChoice,
    };

    let caps = LinuxPeerCapabilities {
        flags: linux_peer_flags::HT | linux_peer_flags::LDPC,
        ht_caps: (1 << 5) | (1 << 0), // SGI20 + LDPC
        ht_mcs_mask: 0xffff,          // 1SS MCS 0..=7 + 2SS MCS 8..=15
        nss: 2,
        ..LinuxPeerCapabilities::empty()
    };

    // Default 1SS path stays strictly <= MCS 7 SGI (72.2 Mbps).
    let mut rc_1ss = Adaptive2gRateControl::from_capabilities(&caps);
    for _ in 0..80 {
        rc_1ss.on_tx_result(true);
    }
    assert_eq!(
        rc_1ss.select_rate(false, false, false),
        Rate2gChoice::Ht20 {
            mcs: 7,
            short_gi: true,
            ldpc: true,
        }
    );

    // Wave 3B-1 2SS path ramps cleanly 1SS MCS 4 -> 7 SGI -> 2SS MCS 12 -> 15 SGI (144.4 Mbps).
    let mut rc_2ss = Adaptive2gRateControl::from_capabilities_with_nss(&caps, 2);
    for _ in 0..80 {
        rc_2ss.on_tx_result(true);
    }
    let top = rc_2ss.select_rate(false, false, false);
    assert_eq!(
        top,
        Rate2gChoice::Ht20 {
            mcs: 15,
            short_gi: true,
            ldpc: true,
        }
    );
    assert_eq!(top.nss(), 2);
    assert_eq!(top.rate_kbps(), 144_400);

    // Sustained failures drop SGI -> 2SS MCS 15..8 -> 1SS MCS 5..0 -> legacy OFDM cleanly.
    for _ in 0..40 {
        rc_2ss.on_tx_result(false);
    }
    assert!(matches!(
        rc_2ss.select_rate(false, false, false),
        Rate2gChoice::Legacy(_)
    ));
}

#[test]
fn adaptive_5g_rate_control_never_selects_cck_and_ramps_ofdm_and_ht20() {
    use ath11k_ipq_fw::wmi::{
        linux_peer_flags, Adaptive2gRateControl, LinuxPeerCapabilities, Rate2gChoice,
    };

    // Even if a peer struct carries CCK bits, 5 GHz strictly strips 11b CCK and uses 11a OFDM.
    let caps_5g = LinuxPeerCapabilities {
        flags: linux_peer_flags::HT | linux_peer_flags::LDPC,
        ht_caps: (1 << 5) | (1 << 0),
        ht_mcs_mask: 0x00ff,
        nss: 1,
        legacy_rates_mask: 0x0fff,
        ..LinuxPeerCapabilities::empty()
    };

    let mut rc = Adaptive2gRateControl::from_capabilities_5g(&caps_5g, 1);
    assert_eq!(
        rc.select_rate(true, false, true).preamble(),
        0,
        "5 GHz EAPOL must use 11a OFDM (preamble=0)"
    );
    assert_eq!(
        rc.select_rate(false, true, true).preamble(),
        0,
        "5 GHz group frames must use 11a OFDM (preamble=0)"
    );

    // Ramp HT20 to MCS 7 SGI (72.2 Mbps).
    for _ in 0..64 {
        rc.on_tx_result(true);
    }
    assert_eq!(
        rc.select_rate(false, false, true),
        Rate2gChoice::Ht20 {
            mcs: 7,
            short_gi: true,
            ldpc: true,
        }
    );

    // Sustained failures fall back to 6 Mbps 11a OFDM — NEVER 11b CCK!
    for _ in 0..40 {
        rc.on_tx_result(false);
    }
    match rc.select_rate(false, false, true) {
        Rate2gChoice::Legacy(r) => {
            assert_eq!(r.pkt_type, 0, "5 GHz fallback must stay on 11a OFDM");
            assert_eq!(r.rate_kbps, 6_000);
        }
        other => panic!("expected 6 Mbps 11a OFDM fallback, got {other:?}"),
    }
}
