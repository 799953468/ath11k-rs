//! Linux ath11k-style AHB host driver simulator driving full end-to-end bring-up
//! against `IpqFirmware` and returning a structured `BootSimReport`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::boot::{crc32, BootStage, FirmwareImageMeta, ELF_MACHINE_386, ELF_MACHINE_HEXAGON};
use crate::dp::{HalTclDataCmd, TxReleaseStatus};
use crate::error::{FwError, Result};
use crate::htc::{HtcControlMsg, HtcFrame, HTC_ENDPOINT_CTRL, HTC_SVC_SUCCESS};
use crate::htt::{
    HttH2tMessage, HttPpduStatsCfg, HttRxRingSelectionCfg, HttSringSetupCmd, HttT2hMessage,
};
use crate::hw::{
    CeServiceId, HalRingType, HardwareTarget, DP_REO_DST_RING_COUNT, DP_TCL_DATA_RING_COUNT,
    DP_WBM_TX_COMP_RING_COUNT,
};
use crate::qmi::{
    build_bdf_download_req, build_host_cap_req, build_indication_register_req, build_m3_info_req,
    build_respond_mem_req, build_target_cap_req, build_wlan_cfg_req, build_wlan_mode_req,
    parse_request_mem_indication, parse_target_cap_resp, QmiBdfFileType, QmiMemSegment, QmiPacket,
    QmiWlanMode, QMI_RESULT_SUCCESS_V01, QMI_WLANFW_COLD_BOOT_CAL_DONE_IND_V01,
    QMI_WLANFW_FW_READY_IND_V01, QMI_WLANFW_MAX_DATA_SIZE_V01, QMI_WLANFW_MEM_READY_IND_V01,
    QMI_WLANFW_REQUEST_MEM_IND_V01, QMI_WLANFW_SERVER_ARRIVE_IND_V01,
};
use crate::runtime::{IpqFirmware, IpqFirmwareConfig};
use crate::wmi::{
    build_wmi_init_cmd, build_wmi_mgmt_tx_send_cmd, build_wmi_pdev_set_param_cmd,
    build_wmi_pdev_set_regdomain_cmd, build_wmi_peer_assoc_cmd, build_wmi_peer_create_cmd,
    build_wmi_start_scan_cmd, build_wmi_vdev_create_cmd, build_wmi_vdev_start_cmd,
    build_wmi_vdev_up_cmd, WmiPacket, WmiVdevType, WMI_MGMT_RX_EVENTID,
    WMI_MGMT_TX_COMPLETION_EVENTID, WMI_READY_EVENTID, WMI_SCAN_EVENTID, WMI_SERVICE_READY_EVENTID,
    WMI_SERVICE_READY_EXT_EVENTID, WMI_VDEV_START_RESP_EVENTID,
};

/// Plain input bundle supplied to `HostDriverSim::run_full_bringup`.
///
/// Designed so `ath11k-cli` can pass real unpacked IPQ8074 / IPQ6018 ELF metadata and
/// `board-2.bin` BDF / regdb byte slices without any crate coupling.
#[derive(Debug, Clone)]
pub struct SimFirmwareInput {
    pub q6_meta: FirmwareImageMeta,
    pub m3_meta: FirmwareImageMeta,
    pub iu_meta: Option<FirmwareImageMeta>,
    pub bdf_name: String,
    pub bdf_bytes: Vec<u8>,
    pub regdb_bytes: Option<Vec<u8>>,
    pub qmi_chip_id: Option<u32>,
    pub qmi_board_id: Option<u32>,
    pub country_code: [u8; 2],
    pub run_cold_boot_cal: bool,
    pub test_peer_mac: [u8; 6],
    pub test_data_frames: usize,
}

impl SimFirmwareInput {
    /// Build a realistic self-contained synthetic input bundle for `target` (useful for unit tests).
    pub fn synthetic(target: HardwareTarget) -> Self {
        let profile = target.profile();
        let (q6_size, m3_size, bdf_size) = match target {
            HardwareTarget::Ipq8074Hw2 => (5_082_412u64, 327_964u64, 131_072usize),
            HardwareTarget::Ipq6018Hw1 => (3_679_212u64, 301_772u64, 65_536usize),
        };

        let mut bdf_bytes = Vec::with_capacity(bdf_size);
        for i in 0..bdf_size {
            bdf_bytes.push(((i * 31 + 7) & 0xFF) as u8);
        }

        let mut regdb_bytes = Vec::with_capacity(8192);
        for i in 0..8192usize {
            regdb_bytes.push(((i * 17 + 3) & 0xFF) as u8);
        }

        Self {
            q6_meta: FirmwareImageMeta {
                name: String::from("q6_fw.mdt"),
                elf_machine: ELF_MACHINE_HEXAGON,
                entry_point: 0x4B00_0000,
                segment_count: 9,
                total_size: q6_size,
                hash_verified: true,
                build_version: Some(String::from(profile.default_fw_build_id)),
            },
            m3_meta: FirmwareImageMeta {
                name: String::from("m3_fw.mdt"),
                elf_machine: ELF_MACHINE_386,
                entry_point: 0x0000_0000,
                segment_count: 3,
                total_size: m3_size,
                hash_verified: true,
                build_version: None,
            },
            iu_meta: None,
            bdf_name: format!(
                "bus=ahb,qmi-chip-id={},qmi-board-id=0x{:x}",
                profile.default_qmi_chip_id, profile.default_qmi_board_id
            ),
            bdf_bytes,
            regdb_bytes: Some(regdb_bytes),
            qmi_chip_id: Some(profile.default_qmi_chip_id),
            qmi_board_id: Some(profile.default_qmi_board_id),
            country_code: *b"US",
            run_cold_boot_cal: true,
            test_peer_mac: [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x01],
            test_data_frames: 8,
        }
    }
}

/// Structured end-to-end simulation report produced by `HostDriverSim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootSimReport {
    pub target_name: &'static str,
    pub final_boot_stage: BootStage,
    pub fw_build_version: String,
    pub qmi_chip_id: u32,
    pub qmi_board_id: u32,
    pub qmi_mem_segments_allocated: usize,
    pub qmi_mem_total_bytes: u64,
    pub bdf_chunks_transferred: usize,
    pub bdf_total_bytes: usize,
    pub bdf_crc32: u32,
    pub regdb_chunks_transferred: usize,
    pub regdb_total_bytes: usize,
    pub cold_boot_cal_completed: bool,
    pub ce_pipes_configured: usize,
    pub htc_endpoints_connected: Vec<(CeServiceId, u8)>,
    pub wmi_service_ready_received: bool,
    pub wmi_service_ready_ext_received: bool,
    pub wmi_ready_received: bool,
    pub pdevs_discovered: usize,
    pub vdevs_created: usize,
    pub peers_associated: usize,
    pub scan_events_received: usize,
    pub bss_beacons_received: usize,
    pub mgmt_tx_completions: usize,
    pub htt_version: (u8, u8),
    pub htt_srings_configured: usize,
    pub dp_tx_submitted: usize,
    pub dp_tx_completed: usize,
    pub dp_rx_received: usize,
    pub stage_log: Vec<String>,
}

/// Linux ath11k AHB host driver simulator.
pub struct HostDriverSim;

impl HostDriverSim {
    /// Execute a complete Linux ath11k AHB bring-up sequence against a fresh `IpqFirmware`.
    pub fn run_full_bringup(
        target: HardwareTarget,
        input: SimFirmwareInput,
    ) -> Result<(IpqFirmware, BootSimReport)> {
        let mut config = IpqFirmwareConfig::for_target(target);
        config.qmi_chip_id = input.qmi_chip_id;
        config.qmi_board_id = input.qmi_board_id;

        let mut fw = IpqFirmware::with_config(config)?;
        let mut stage_log = Vec::new();
        let mut qmi_txn_id: u16 = 1;

        // -------------------------------------------------------------------
        // Phase 1: Remoteproc / PIL Boot (MDT -> M3 -> Q6 -> QMI SERVER_ARRIVE)
        // -------------------------------------------------------------------
        let m3_total_size = input.m3_meta.total_size as u32;
        fw.load_firmware_images(input.q6_meta, input.m3_meta, input.iu_meta)?;
        fw.boot_m3()?;
        fw.boot_q6()?;
        let server_arrive_bytes = fw.start_qmi_service()?;
        let arrive_pkt = QmiPacket::decode(&server_arrive_bytes)?;
        if arrive_pkt.header.msg_id != QMI_WLANFW_SERVER_ARRIVE_IND_V01 {
            return Err(FwError::QmiProtocolError {
                msg_id: arrive_pkt.header.msg_id,
                reason: "expected SERVER_ARRIVE indication",
            });
        }
        stage_log.push(format!(
            "[BOOT] {} booted M3+Q6 -> QmiReady (SERVER_ARRIVE received)",
            fw.profile().name
        ));

        // -------------------------------------------------------------------
        // Phase 2: QMI WLANFW v01 Handshake
        // -------------------------------------------------------------------
        // 2a. INDICATION_REGISTER
        let req = build_indication_register_req(next_txn(&mut qmi_txn_id))?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;

        // 2b. HOST_CAP -> receives REQUEST_MEM_IND
        let req = build_host_cap_req(next_txn(&mut qmi_txn_id), 1, 512 * 1024 * 1024)?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        let req_mem_ind = find_indication(&reply.indications, QMI_WLANFW_REQUEST_MEM_IND_V01)?;
        let requested_regions = parse_request_mem_indication(&req_mem_ind)?;

        // 2c. RESPOND_MEM -> receives MEM_READY_IND
        let mut next_phys_addr = 0x4C00_0000u64;
        let mut allocated_segments = Vec::with_capacity(requested_regions.len());
        let mut total_mem_bytes = 0u64;
        for (size, mem_type) in requested_regions {
            allocated_segments.push(QmiMemSegment {
                addr: next_phys_addr,
                size,
                mem_type,
            });
            next_phys_addr += ((u64::from(size) + 0xFFFF) & !0xFFFF).max(0x10000);
            total_mem_bytes += u64::from(size);
        }
        let req = build_respond_mem_req(next_txn(&mut qmi_txn_id), &allocated_segments)?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        let _mem_ready_ind = find_indication(&reply.indications, QMI_WLANFW_MEM_READY_IND_V01)?;
        stage_log.push(format!(
            "[QMI] Allocated {} DMA memory segments ({} bytes) -> MEM_READY",
            allocated_segments.len(),
            total_mem_bytes
        ));

        // 2d. TARGET_CAP
        let req = build_target_cap_req(next_txn(&mut qmi_txn_id))?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        let cap_pkt = QmiPacket::decode(&reply.response_bytes)?;
        let target_cap = parse_target_cap_resp(&cap_pkt)?;
        stage_log.push(format!(
            "[QMI] TARGET_CAP: chip_id={}, board_id=0x{:x}, build='{}', macs={}",
            target_cap.chip_id,
            target_cap.board_id,
            target_cap.fw_build_id,
            target_cap.mac_addresses.len()
        ));

        // 2e. Chunked BDF_DOWNLOAD (board data)
        let expected_bdf_crc = crc32(&input.bdf_bytes);
        let bdf_chunks = send_chunked_bdf(
            &mut fw,
            &mut qmi_txn_id,
            QmiBdfFileType::BoardData,
            &input.bdf_bytes,
        )?;

        // Verify firmware reassembled BDF integrity matches host CRC-32
        let fw_bdf = fw.boot().bdf_blob().ok_or(FwError::QmiProtocolError {
            msg_id: 0x0025,
            reason: "firmware did not store completed BDF blob",
        })?;
        if fw_bdf.crc32 != expected_bdf_crc {
            return Err(FwError::QmiProtocolError {
                msg_id: 0x0025,
                reason: "BDF CRC-32 mismatch after chunked download",
            });
        }

        // 2f. Optional chunked BDF_DOWNLOAD (regdb)
        let (regdb_chunks, regdb_total_bytes) = if let Some(ref regdb) = input.regdb_bytes {
            let chunks = send_chunked_bdf(&mut fw, &mut qmi_txn_id, QmiBdfFileType::Regdb, regdb)?;
            (chunks, regdb.len())
        } else {
            (0, 0)
        };
        stage_log.push(format!(
            "[QMI] BDF downloaded ({} bytes in {} chunks, crc32=0x{:08x}), regdb ({} bytes in {} chunks)",
            input.bdf_bytes.len(),
            bdf_chunks,
            expected_bdf_crc,
            regdb_total_bytes,
            regdb_chunks
        ));

        // 2g. M3_INFO
        let req = build_m3_info_req(next_txn(&mut qmi_txn_id), 0x4A80_0000, m3_total_size)?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;

        // 2h. Optional Cold Boot Calibration
        let mut cold_boot_cal_completed = false;
        if input.run_cold_boot_cal {
            let req =
                build_wlan_mode_req(next_txn(&mut qmi_txn_id), QmiWlanMode::ColdBootCalibration)?;
            let reply = fw.process_qmi_request(&req)?;
            assert_qmi_ok(&reply.response_bytes)?;
            let _cal_ind =
                find_indication(&reply.indications, QMI_WLANFW_COLD_BOOT_CAL_DONE_IND_V01)?;
            cold_boot_cal_completed = true;
            stage_log.push(String::from("[QMI] Cold-boot calibration completed"));
        }

        // 2i. WLAN_CFG (CE pipe config + service map + shadow registers)
        let profile_clone = fw.profile().clone();
        let shadow_regs = [0x00A0_0000u32, 0x00A0_1000, 0x00A0_2000, 0x00A0_3000];
        let req = build_wlan_cfg_req(next_txn(&mut qmi_txn_id), &profile_clone, &shadow_regs)?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        let ce_pipes_configured = fw.qmi().configured_pipes.len();

        // 2j. WLAN_MODE(Mission) -> FW_READY_IND + firmware sends HTC READY on CE1
        let req = build_wlan_mode_req(next_txn(&mut qmi_txn_id), QmiWlanMode::Mission)?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        let _fw_ready_ind = find_indication(&reply.indications, QMI_WLANFW_FW_READY_IND_V01)?;
        stage_log.push(format!(
            "[QMI] WLAN_CFG applied ({} active CE pipes) -> MissionMode (FW_READY)",
            ce_pipes_configured
        ));

        // -------------------------------------------------------------------
        // Phase 3: HTC EP0 Bring-Up over CE0 (H2T) / CE1 (T2H)
        // -------------------------------------------------------------------
        let raw_ready = fw
            .ce_mut()
            .host_recv(1)?
            .ok_or(FwError::HtcProtocolError("missing HTC READY frame on CE1"))?;
        let ready_frame = HtcFrame::decode(&raw_ready)?;
        match HtcControlMsg::decode(&ready_frame.payload)? {
            HtcControlMsg::Ready { .. } => {}
            _ => {
                return Err(FwError::HtcProtocolError(
                    "expected HTC READY message on EP0",
                ));
            }
        }

        let mut services_to_connect = vec![
            CeServiceId::WmiControl,
            CeServiceId::WmiControlMac1,
            CeServiceId::HttDataMsg,
        ];
        if target == HardwareTarget::Ipq8074Hw2 {
            services_to_connect.push(CeServiceId::WmiControlMac2);
        }

        let mut wmi_eid: u8 = 0;
        let mut htt_eid: u8 = 0;
        for svc in services_to_connect {
            let conn = HtcControlMsg::ConnectService {
                service_id: svc.as_u16(),
                conn_flags: 0,
                metadata: Vec::new(),
            };
            let frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, conn.encode(), Vec::new());
            fw.ce_mut().host_send(0, frame.encode()?)?;
            fw.process_ce_queues()?;

            let raw_resp = fw.ce_mut().host_recv(1)?.ok_or(FwError::HtcProtocolError(
                "missing CONNECT_SERVICE_RESP on CE1",
            ))?;
            let resp_frame = HtcFrame::decode(&raw_resp)?;
            match HtcControlMsg::decode(&resp_frame.payload)? {
                HtcControlMsg::ConnectServiceResp {
                    status,
                    endpoint_id,
                    ..
                } => {
                    if status != HTC_SVC_SUCCESS {
                        return Err(FwError::HtcProtocolError("CONNECT_SERVICE rejected"));
                    }
                    if svc == CeServiceId::WmiControl {
                        wmi_eid = endpoint_id;
                    } else if svc == CeServiceId::HttDataMsg {
                        htt_eid = endpoint_id;
                    }
                }
                _ => {
                    return Err(FwError::HtcProtocolError(
                        "expected CONNECT_SERVICE_RESP on EP0",
                    ));
                }
            }
        }

        // Send CONFIG_PIPE for WMI H2T (CE3) and HTT H2T (CE4)
        for (pipe_id, credits) in [(3u8, 16u8), (4u8, 32u8)] {
            let cfg_msg = HtcControlMsg::ConfigPipe { pipe_id, credits };
            let frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, cfg_msg.encode(), Vec::new());
            fw.ce_mut().host_send(0, frame.encode()?)?;
            fw.process_ce_queues()?;
            let raw_resp = fw
                .ce_mut()
                .host_recv(1)?
                .ok_or(FwError::HtcProtocolError("missing CONFIG_PIPE_RESP on CE1"))?;
            let resp_frame = HtcFrame::decode(&raw_resp)?;
            match HtcControlMsg::decode(&resp_frame.payload)? {
                HtcControlMsg::ConfigPipeResp { status, .. } if status == HTC_SVC_SUCCESS => {}
                _ => {
                    return Err(FwError::HtcProtocolError("CONFIG_PIPE rejected"));
                }
            }
        }

        // Send SETUP_COMPLETE_EX -> triggers WMI_SERVICE_READY + WMI_SERVICE_READY_EXT on CE2
        let setup_done = HtcControlMsg::SetupCompleteEx {
            flags: 0x0001,
            max_msgs_per_bundled_recv: 8,
        };
        let frame = HtcFrame::new(HTC_ENDPOINT_CTRL, 0, setup_done.encode(), Vec::new());
        fw.ce_mut().host_send(0, frame.encode()?)?;
        fw.process_ce_queues()?;
        let htc_endpoints_connected = fw.htc().connected_service_endpoints();
        stage_log.push(format!(
            "[HTC] Connected {} service endpoints and completed SETUP_COMPLETE_EX",
            htc_endpoints_connected.len()
        ));

        // -------------------------------------------------------------------
        // Phase 4: WMI Startup Handshake over CE3 (H2T) / CE2 (T2H)
        // -------------------------------------------------------------------
        let mut wmi_service_ready_received = false;
        let mut wmi_service_ready_ext_received = false;
        while let Some(raw_evt) = fw.ce_mut().host_recv(2)? {
            let htc_frame = HtcFrame::decode(&raw_evt)?;
            let wmi_pkt = WmiPacket::decode(&htc_frame.payload)?;
            if wmi_pkt.header.cmd_id == WMI_SERVICE_READY_EVENTID {
                wmi_service_ready_received = true;
            } else if wmi_pkt.header.cmd_id == WMI_SERVICE_READY_EXT_EVENTID {
                wmi_service_ready_ext_received = true;
            }
        }

        let init_cmd = build_wmi_init_cmd(
            (profile_clone.max_vdevs_per_pdev * profile_clone.pdevs.len()) as u32,
            profile_clone.max_peers_total as u32,
        )?;
        send_wmi_cmd(&mut fw, wmi_eid, init_cmd)?;

        let mut wmi_ready_received = false;
        while let Some(raw_evt) = fw.ce_mut().host_recv(2)? {
            let htc_frame = HtcFrame::decode(&raw_evt)?;
            let wmi_pkt = WmiPacket::decode(&htc_frame.payload)?;
            if wmi_pkt.header.cmd_id == WMI_READY_EVENTID {
                wmi_ready_received = true;
            }
        }
        stage_log.push(format!(
            "[WMI] Handshake complete (pdevs={}, WMI_READY={})",
            fw.wmi().pdevs.len(),
            wmi_ready_received
        ));

        // -------------------------------------------------------------------
        // Phase 5: HTT Control Setup over CE4 (H2T) / CE1 (T2H)
        // -------------------------------------------------------------------
        send_htt_msg(&mut fw, htt_eid, HttH2tMessage::VersionReq.encode())?;
        let raw_ver = fw
            .ce_mut()
            .host_recv(1)?
            .ok_or(FwError::HttProtocolError("missing HTT VERSION_CONF on CE1"))?;
        let ver_frame = HtcFrame::decode(&raw_ver)?;
        let htt_version = match HttT2hMessage::decode(&ver_frame.payload)? {
            HttT2hMessage::VersionConf { major, minor } => (major, minor),
        };

        // Configure every HAL SRNG ring via HTT SRING_SETUP
        for (idx, spec) in profile_clone.srng_specs.iter().enumerate() {
            let setup_cmd = HttH2tMessage::SringSetup(HttSringSetupCmd {
                pdev_id: spec.pdev_id as u8,
                ring_type: spec.ring_type,
                ring_id: spec.ring_id,
                base_paddr: 0x5000_0000 + (idx as u64) * 0x10000,
                ring_size: spec.num_entries,
                entry_size: spec.entry_size,
                intr_batch_counter_th: 8,
                intr_timer_th_us: 250,
            });
            send_htt_msg(&mut fw, htt_eid, setup_cmd.encode())?;
        }

        // Configure RX ring selection filter for REO destination rings
        for spec in &profile_clone.srng_specs {
            if spec.ring_type == HalRingType::ReoDst {
                let rx_cfg = HttH2tMessage::RxRingSelectionCfg(HttRxRingSelectionCfg {
                    pdev_id: spec.pdev_id as u8,
                    ring_id: spec.ring_id,
                    tlv_filter_flags: 0x0000_FFFF,
                    pkt_offset: 64,
                    header_offset: 16,
                    mpdu_start_offset: 24,
                    msdu_end_offset: 40,
                    rx_pkt_tlv_size: 128,
                });
                send_htt_msg(&mut fw, htt_eid, rx_cfg.encode())?;
            }
        }

        // Enable PPDU telemetry stats across all active pdevs
        let pdev_mask = (1u8 << profile_clone.pdevs.len()) - 1;
        let ppdu_cfg = HttH2tMessage::PpduStatsCfg(HttPpduStatsCfg {
            pdev_mask,
            stats_type_mask: 0x0000_03FF,
        });
        send_htt_msg(&mut fw, htt_eid, ppdu_cfg.encode())?;
        stage_log.push(format!(
            "[HTT] Negotiated v{}.{}, configured {} SRNGs",
            htt_version.0,
            htt_version.1,
            fw.htt().configured_srings.len()
        ));

        // -------------------------------------------------------------------
        // Phase 6: WMI Radio, VDEV, Peer, Scan & Mgmt TX Bring-Up
        // -------------------------------------------------------------------
        for pdev in &profile_clone.pdevs {
            let rd_cmd =
                build_wmi_pdev_set_regdomain_cmd(pdev.pdev_id, 0x3A, 0x3A, input.country_code)?;
            send_wmi_cmd(&mut fw, wmi_eid, rd_cmd)?;

            let param_cmd = build_wmi_pdev_set_param_cmd(pdev.pdev_id, 0x01, 20)?;
            send_wmi_cmd(&mut fw, wmi_eid, param_cmd)?;
        }

        let primary_pdev = &profile_clone.pdevs[0];
        let vdev_mac = target_cap
            .mac_addresses
            .first()
            .copied()
            .unwrap_or(profile_clone.default_base_mac);

        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_vdev_create_cmd(0, WmiVdevType::Ap, primary_pdev.pdev_id, vdev_mac)?,
        )?;
        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_vdev_start_cmd(
                0,
                primary_pdev.default_freq_mhz,
                primary_pdev.he_caps.max_bandwidth_mhz,
            )?,
        )?;

        let mut vdev_started = false;
        while let Some(raw_evt) = fw.ce_mut().host_recv(2)? {
            let htc_frame = HtcFrame::decode(&raw_evt)?;
            let wmi_pkt = WmiPacket::decode(&htc_frame.payload)?;
            if wmi_pkt.header.cmd_id == WMI_VDEV_START_RESP_EVENTID {
                vdev_started = true;
            }
        }
        if !vdev_started {
            return Err(FwError::WmiProtocolError {
                cmd_id: WMI_VDEV_START_RESP_EVENTID,
                reason: "did not receive VDEV_START_RESP event",
            });
        }

        send_wmi_cmd(&mut fw, wmi_eid, build_wmi_vdev_up_cmd(0, 0, vdev_mac)?)?;
        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_peer_create_cmd(0, input.test_peer_mac)?,
        )?;
        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_peer_assoc_cmd(
                0,
                input.test_peer_mac,
                1,
                true,
                primary_pdev.he_caps.max_nss,
            )?,
        )?;

        // Trigger scan and inspect scan events + synthetic beacon RX
        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_start_scan_cmd(1001, 0, primary_pdev.default_freq_mhz)?,
        )?;
        let mut scan_events_received = 0usize;
        let mut bss_beacons_received = 0usize;
        while let Some(raw_evt) = fw.ce_mut().host_recv(2)? {
            let htc_frame = HtcFrame::decode(&raw_evt)?;
            let wmi_pkt = WmiPacket::decode(&htc_frame.payload)?;
            if wmi_pkt.header.cmd_id == WMI_SCAN_EVENTID {
                scan_events_received += 1;
            } else if wmi_pkt.header.cmd_id == WMI_MGMT_RX_EVENTID {
                bss_beacons_received += 1;
            }
        }

        // Transmit a management probe response frame and verify completion
        let mgmt_payload = [0x50u8; 48];
        send_wmi_cmd(
            &mut fw,
            wmi_eid,
            build_wmi_mgmt_tx_send_cmd(0, 77, &mgmt_payload)?,
        )?;
        let mut mgmt_tx_completions = 0usize;
        while let Some(raw_evt) = fw.ce_mut().host_recv(2)? {
            let htc_frame = HtcFrame::decode(&raw_evt)?;
            let wmi_pkt = WmiPacket::decode(&htc_frame.payload)?;
            if wmi_pkt.header.cmd_id == WMI_MGMT_TX_COMPLETION_EVENTID {
                mgmt_tx_completions += 1;
            }
        }
        stage_log.push(format!(
            "[WMI] VDEV 0 UP on {} MHz, peer associated, scan events={}, beacons={}, mgmt_tx_comp={}",
            primary_pdev.default_freq_mhz,
            scan_events_received,
            bss_beacons_received,
            mgmt_tx_completions
        ));

        // -------------------------------------------------------------------
        // Phase 7: Data Path Exercise (TCL -> WBM TX Completion + REO RX)
        // -------------------------------------------------------------------
        let mut expected_payloads = Vec::with_capacity(input.test_data_frames);
        for idx in 0..input.test_data_frames {
            let mut frame_data = Vec::with_capacity(128);
            frame_data.extend_from_slice(&input.test_peer_mac);
            frame_data.extend_from_slice(&vdev_mac);
            frame_data.extend_from_slice(&0x0800u16.to_be_bytes());
            for b in 0..114u8 {
                frame_data.push(b.wrapping_add(idx as u8));
            }
            let tcl_cmd = HalTclDataCmd {
                buf_addr: 0,
                desc_id: 100 + idx as u32,
                vdev_id: 0,
                pdev_id: primary_pdev.pdev_id as u8,
                tid: (idx % 4) as u8,
                encrypt_type: 1,
                data_len: frame_data.len() as u16,
                dst_mac: input.test_peer_mac,
                loopback_rx: true,
            };
            let tcl_ring = idx % DP_TCL_DATA_RING_COUNT;
            fw.dp_mut()
                .host_enqueue_tx(tcl_ring, tcl_cmd, frame_data.clone())?;
            expected_payloads.push(frame_data);
        }

        let _dp_stats = fw.process_data_path()?;

        let mut dp_tx_completed = 0usize;
        for wbm_idx in 0..DP_WBM_TX_COMP_RING_COUNT {
            let comps = fw.dp_mut().host_poll_tx_completions(wbm_idx)?;
            for comp in comps {
                if comp.status != TxReleaseStatus::Acked {
                    return Err(FwError::DataPathError(
                        "unexpected non-Acked WBM TX completion status",
                    ));
                }
                dp_tx_completed += 1;
            }
        }

        let mut dp_rx_received = 0usize;
        for reo_idx in 0..DP_REO_DST_RING_COUNT {
            let rx_frames = fw.dp_mut().host_poll_rx_frames(reo_idx)?;
            for rx in rx_frames {
                if !expected_payloads.contains(&rx.payload) {
                    return Err(FwError::DataPathError(
                        "REO RX payload did not match transmitted frame",
                    ));
                }
                dp_rx_received += 1;
            }
        }
        stage_log.push(format!(
            "[DP] TX submitted={}, WBM completions={}, REO RX verified={}",
            input.test_data_frames, dp_tx_completed, dp_rx_received
        ));

        let peers_associated = fw.wmi().peers.iter().filter(|p| p.associated).count();

        let report = BootSimReport {
            target_name: fw.profile().name,
            final_boot_stage: fw.boot_stage(),
            fw_build_version: target_cap.fw_build_id,
            qmi_chip_id: target_cap.chip_id,
            qmi_board_id: target_cap.board_id,
            qmi_mem_segments_allocated: allocated_segments.len(),
            qmi_mem_total_bytes: total_mem_bytes,
            bdf_chunks_transferred: bdf_chunks,
            bdf_total_bytes: input.bdf_bytes.len(),
            bdf_crc32: expected_bdf_crc,
            regdb_chunks_transferred: regdb_chunks,
            regdb_total_bytes,
            cold_boot_cal_completed,
            ce_pipes_configured,
            htc_endpoints_connected,
            wmi_service_ready_received,
            wmi_service_ready_ext_received,
            wmi_ready_received,
            pdevs_discovered: fw.wmi().pdevs.len(),
            vdevs_created: fw.wmi().vdevs.len(),
            peers_associated,
            scan_events_received,
            bss_beacons_received,
            mgmt_tx_completions,
            htt_version,
            htt_srings_configured: fw.htt().configured_srings.len(),
            dp_tx_submitted: input.test_data_frames,
            dp_tx_completed,
            dp_rx_received,
            stage_log,
        };

        Ok((fw, report))
    }
}

// ---------------------------------------------------------------------------
// Simulator helpers
// ---------------------------------------------------------------------------

fn next_txn(counter: &mut u16) -> u16 {
    let val = *counter;
    *counter = counter.wrapping_add(1);
    if *counter == 0 {
        *counter = 1;
    }
    val
}

fn assert_qmi_ok(raw_resp: &[u8]) -> Result<()> {
    let pkt = QmiPacket::decode(raw_resp)?;
    let (res, _err) = pkt.result_status()?;
    if res != QMI_RESULT_SUCCESS_V01 {
        return Err(FwError::QmiProtocolError {
            msg_id: pkt.header.msg_id,
            reason: "QMI response returned failure status",
        });
    }
    Ok(())
}

fn find_indication(indications: &[Vec<u8>], expected_msg_id: u16) -> Result<QmiPacket> {
    for raw in indications {
        let pkt = QmiPacket::decode(raw)?;
        if pkt.header.msg_id == expected_msg_id {
            return Ok(pkt);
        }
    }
    Err(FwError::QmiProtocolError {
        msg_id: expected_msg_id,
        reason: "expected QMI indication was not emitted",
    })
}

fn send_chunked_bdf(
    fw: &mut IpqFirmware,
    txn_counter: &mut u16,
    file_type: QmiBdfFileType,
    data: &[u8],
) -> Result<usize> {
    if data.is_empty() {
        let req = build_bdf_download_req(next_txn(txn_counter), file_type, 0, 0, true, &[])?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;
        return Ok(1);
    }

    let total_size = data.len() as u32;
    let mut offset = 0usize;
    let mut seg_id = 0u32;
    let mut chunks = 0usize;

    while offset < data.len() {
        let end_idx = (offset + QMI_WLANFW_MAX_DATA_SIZE_V01).min(data.len());
        let is_end = end_idx == data.len();
        let req = build_bdf_download_req(
            next_txn(txn_counter),
            file_type,
            total_size,
            seg_id,
            is_end,
            &data[offset..end_idx],
        )?;
        let reply = fw.process_qmi_request(&req)?;
        assert_qmi_ok(&reply.response_bytes)?;

        offset = end_idx;
        seg_id += 1;
        chunks += 1;
    }

    Ok(chunks)
}

fn send_wmi_cmd(fw: &mut IpqFirmware, wmi_eid: u8, payload: Vec<u8>) -> Result<()> {
    let frame = HtcFrame::new(wmi_eid, 0, payload, Vec::new());
    fw.ce_mut().host_send(3, frame.encode()?)?;
    fw.process_ce_queues()?;
    Ok(())
}

fn send_htt_msg(fw: &mut IpqFirmware, htt_eid: u8, payload: Vec<u8>) -> Result<()> {
    let frame = HtcFrame::new(htt_eid, 0, payload, Vec::new());
    fw.ce_mut().host_send(4, frame.encode()?)?;
    fw.process_ce_queues()?;
    Ok(())
}
