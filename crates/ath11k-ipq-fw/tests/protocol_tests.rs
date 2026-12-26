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
