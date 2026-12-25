//! Unified Qualcomm IPQ8074 / IPQ6018 firmware runtime orchestrating
//! Boot -> QMI -> CE/SRNG -> HTC -> WMI -> HTT -> Data Path.

use alloc::string::String;
use alloc::vec::Vec;

use crate::boot::{BootStage, BootStateMachine, FirmwareImageMeta};
use crate::ce::CeSubsystem;
use crate::dp::{DpEngine, DpProcessStats};
use crate::error::{FwError, Result};
use crate::htc::{HtcFrame, HtcLayer, HTC_ENDPOINT_CTRL};
use crate::htt::HttEngine;
use crate::hw::{CeServiceId, HardwareProfile, HardwareTarget};
use crate::qmi::{QmiRuntimeEvent, QmiServer, QmiServerReply};
use crate::wmi::WmiEngine;

/// Configuration options for instantiating an `IpqFirmware` instance.
#[derive(Debug, Clone)]
pub struct IpqFirmwareConfig {
    pub target: HardwareTarget,
    pub qmi_chip_id: Option<u32>,
    pub qmi_board_id: Option<u32>,
    pub base_mac: Option<[u8; 6]>,
    /// When `true` (default), `load_firmware_images` rejects images whose MBN hash was not verified.
    pub strict_hash_check: bool,
}

impl IpqFirmwareConfig {
    /// Create a default configuration for the given hardware target.
    pub fn for_target(target: HardwareTarget) -> Self {
        Self {
            target,
            qmi_chip_id: None,
            qmi_board_id: None,
            base_mac: None,
            strict_hash_check: true,
        }
    }
}

/// High-level point-in-time telemetry snapshot of a running `IpqFirmware` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareSnapshot {
    pub target_name: &'static str,
    pub boot_stage: BootStage,
    pub fw_build_version: String,
    pub qmi_mem_ready: bool,
    pub wlan_cfg_applied: bool,
    pub htc_setup_complete: bool,
    pub wmi_initialized: bool,
    pub pdev_count: usize,
    pub vdev_count: usize,
    pub peer_count: usize,
    pub htt_version: (u8, u8),
    pub htt_srings_configured: usize,
    pub total_tx_packets: u64,
    pub total_rx_packets: u64,
}

/// Zero-allocation `Copy` runtime telemetry snapshot for bare-metal Q6 steady-state polling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareTelemetry {
    pub boot_stage: BootStage,
    pub htc_setup_complete: bool,
    pub wmi_initialized: bool,
    pub pdev_count: usize,
    pub vdev_count: usize,
    pub peer_count: usize,
    pub htt_srings_configured: usize,
    pub total_tx_packets: u64,
    pub total_rx_packets: u64,
}

/// Unified IPQ8074 (hw2.0) / IPQ6018 (hw1.0) AHB firmware runtime simulator.
#[derive(Debug, Clone)]
pub struct IpqFirmware {
    profile: HardwareProfile,
    boot: BootStateMachine,
    qmi: QmiServer,
    ce: CeSubsystem,
    htc: HtcLayer,
    wmi: WmiEngine,
    htt: HttEngine,
    dp: DpEngine,
}

impl IpqFirmware {
    /// Create a new firmware instance with default profile settings for `target`.
    pub fn new(target: HardwareTarget) -> Result<Self> {
        Self::with_config(IpqFirmwareConfig::for_target(target))
    }

    /// Create a new firmware instance with custom configuration overrides.
    pub fn with_config(config: IpqFirmwareConfig) -> Result<Self> {
        let profile = config.target.profile();
        let chip_id = config.qmi_chip_id.unwrap_or(profile.default_qmi_chip_id);
        let board_id = config.qmi_board_id.unwrap_or(profile.default_qmi_board_id);
        let base_mac = config.base_mac.unwrap_or(profile.default_base_mac);

        let boot = BootStateMachine::new(config.strict_hash_check);
        let qmi = QmiServer::new(
            &profile,
            chip_id,
            board_id,
            base_mac,
            String::from(profile.default_fw_build_id),
        );
        let ce = CeSubsystem::from_profile(&profile)?;
        let htc = HtcLayer::new(&profile);
        let wmi = WmiEngine::new(&profile, base_mac);
        let htt = HttEngine::new(&profile);
        let dp = DpEngine::from_profile(&profile)?;

        Ok(Self {
            profile,
            boot,
            qmi,
            ce,
            htc,
            wmi,
            htt,
            dp,
        })
    }

    // -----------------------------------------------------------------------
    // Boot lifecycle
    // -----------------------------------------------------------------------

    /// Load and validate split ELF/MBN firmware image metadata (`Cold` -> `MdtLoaded`).
    pub fn load_firmware_images(
        &mut self,
        q6_meta: FirmwareImageMeta,
        m3_meta: FirmwareImageMeta,
        iu_meta: Option<FirmwareImageMeta>,
    ) -> Result<()> {
        let maybe_build = q6_meta.build_version.clone();
        self.boot.load_mdt(q6_meta, m3_meta, iu_meta)?;
        if let Some(build_id) = maybe_build {
            if !build_id.is_empty() {
                self.qmi.set_fw_build_id(build_id);
            }
        }
        Ok(())
    }

    /// Release M3 auxiliary core from reset (`MdtLoaded` -> `M3Booted`).
    pub fn boot_m3(&mut self) -> Result<()> {
        self.boot.boot_m3()
    }

    /// Release Hexagon Q6 WLAN processor from reset (`M3Booted` -> `Q6Booted`).
    pub fn boot_q6(&mut self) -> Result<()> {
        self.boot.boot_q6()
    }

    /// Bring up the QMI WLANFW v01 server (`Q6Booted` -> `QmiReady`) and emit `SERVER_ARRIVE`.
    pub fn start_qmi_service(&mut self) -> Result<Vec<u8>> {
        self.boot.mark_qmi_ready()?;
        self.qmi.build_server_arrive_indication()
    }

    // -----------------------------------------------------------------------
    // QMI WLANFW v01 wire interface
    // -----------------------------------------------------------------------

    /// Process a serialized Host->Target QMI request packet.
    ///
    /// Automatically applies boot state transitions, attaches completed BDF/regdb blobs,
    /// and posts the initial HTC EP0 `READY` message on CE1 when entering Mission Mode.
    pub fn process_qmi_request(&mut self, raw_req: &[u8]) -> Result<QmiServerReply> {
        let stage = self.boot.stage();
        if stage != BootStage::QmiReady
            && stage != BootStage::MissionMode
            && stage != BootStage::FtmMode
        {
            return Err(FwError::InvalidState {
                current: stage.as_str(),
                expected: "QmiReady, MissionMode, or FtmMode",
            });
        }

        let reply = self.qmi.handle_packet(raw_req)?;

        match reply.runtime_event {
            QmiRuntimeEvent::BdfDownloadCompleted { .. } => {
                if let Some(bdf) = self.qmi.completed_bdf_blob() {
                    self.boot.set_bdf_blob(bdf);
                }
            }
            QmiRuntimeEvent::RegdbDownloadCompleted { .. } => {
                if let Some(regdb) = self.qmi.completed_regdb_blob() {
                    self.boot.set_regdb_blob(regdb);
                }
            }
            QmiRuntimeEvent::EnteredMissionMode => {
                if self.boot.stage() == BootStage::QmiReady {
                    self.boot.enter_mission_mode()?;
                }
                if !self.htc.ready_sent {
                    let ready_frame = self.htc.generate_ready_frame()?;
                    let t2h_ce = self
                        .ce
                        .t2h_ce_for_service(CeServiceId::HtcCtrl)
                        .unwrap_or(1);
                    self.ce.fw_send(t2h_ce, ready_frame)?;
                }
            }
            QmiRuntimeEvent::EnteredFtmMode => {
                if self.boot.stage() == BootStage::QmiReady {
                    self.boot.enter_ftm_mode()?;
                }
            }
            QmiRuntimeEvent::ExitedWlanMode => {
                if self.boot.stage() == BootStage::MissionMode
                    || self.boot.stage() == BootStage::FtmMode
                {
                    self.boot.exit_wlan_mode()?;
                }
            }
            QmiRuntimeEvent::ColdBootCalCompleted | QmiRuntimeEvent::None => {}
        }

        Ok(reply)
    }

    // -----------------------------------------------------------------------
    // CE / HTC / WMI / HTT / DP runtime pumps
    // -----------------------------------------------------------------------

    /// Drain all pending Host->Target Copy Engine queues and dispatch HTC/WMI/HTT messages.
    ///
    /// Returns the total number of Host->Target frames processed.
    pub fn process_ce_queues(&mut self) -> Result<usize> {
        if self.boot.stage() != BootStage::MissionMode {
            return Err(FwError::InvalidState {
                current: self.boot.stage().as_str(),
                expected: BootStage::MissionMode.as_str(),
            });
        }

        let mut processed = 0usize;
        let active_ces = self.ce.active_h2t_ce_ids();

        for ce_id in active_ces {
            while let Some(raw_buf) = self.ce.fw_recv(ce_id)? {
                processed += 1;
                let frame = HtcFrame::decode(&raw_buf)?;

                if frame.header.endpoint_id == HTC_ENDPOINT_CTRL {
                    let ep0_res = self.htc.handle_ep0_frame(&frame, &self.profile)?;
                    if let Some(resp_bytes) = ep0_res.response_frame {
                        let t2h_ce = self
                            .ce
                            .t2h_ce_for_service(CeServiceId::HtcCtrl)
                            .unwrap_or(1);
                        self.ce.fw_send(t2h_ce, resp_bytes)?;
                    }
                    if ep0_res.setup_just_completed && !self.wmi.service_ready_sent {
                        let events = self.wmi.generate_service_ready_events()?;
                        for evt_bytes in events {
                            let (t2h_ce, htc_bytes) = self.htc.build_t2h_service_frame(
                                CeServiceId::WmiControl,
                                evt_bytes,
                                0,
                            )?;
                            self.ce.fw_send(t2h_ce, htc_bytes)?;
                        }
                    }
                } else {
                    let (service, _t2h_ce) = self.htc.accept_h2t_service_frame(&frame)?;
                    match service {
                        CeServiceId::WmiControl
                        | CeServiceId::WmiControlMac1
                        | CeServiceId::WmiControlMac2 => {
                            let events = self.wmi.handle_command(&frame.payload)?;
                            for (idx, evt_bytes) in events.into_iter().enumerate() {
                                let credit_replenish = if idx == 0 { 1 } else { 0 };
                                let (t2h_ce, htc_bytes) = self.htc.build_t2h_service_frame(
                                    service,
                                    evt_bytes,
                                    credit_replenish,
                                )?;
                                self.ce.fw_send(t2h_ce, htc_bytes)?;
                            }
                        }
                        CeServiceId::HttDataMsg => {
                            if let Some(reply_bytes) =
                                self.htt.handle_h2t_message(&frame.payload)?
                            {
                                let (t2h_ce, htc_bytes) = self.htc.build_t2h_service_frame(
                                    CeServiceId::HttDataMsg,
                                    reply_bytes,
                                    1,
                                )?;
                                self.ce.fw_send(t2h_ce, htc_bytes)?;
                            }
                        }
                        CeServiceId::HtcCtrl | CeServiceId::Pktlog => {}
                    }
                }
            }
        }

        Ok(processed)
    }

    /// Process all pending TCL TX rings, posting WBM completions and any looped-back REO RX frames.
    pub fn process_data_path(&mut self) -> Result<DpProcessStats> {
        if self.boot.stage() != BootStage::MissionMode {
            return Err(FwError::InvalidState {
                current: self.boot.stage().as_str(),
                expected: BootStage::MissionMode.as_str(),
            });
        }
        self.dp.fw_process_tx_rings(&mut self.wmi)
    }

    /// Run one full firmware tick: process control plane (CE/HTC/WMI/HTT) and data plane (TCL/WBM/REO).
    pub fn tick(&mut self) -> Result<(usize, DpProcessStats)> {
        let ctrl_count = self.process_ce_queues()?;
        let dp_stats = self.process_data_path()?;
        Ok((ctrl_count, dp_stats))
    }

    // -----------------------------------------------------------------------
    // Inspection & subsystem accessors
    // -----------------------------------------------------------------------

    pub fn profile(&self) -> &HardwareProfile {
        &self.profile
    }

    pub fn boot(&self) -> &BootStateMachine {
        &self.boot
    }

    pub fn boot_stage(&self) -> BootStage {
        self.boot.stage()
    }

    pub fn qmi(&self) -> &QmiServer {
        &self.qmi
    }

    pub fn ce(&self) -> &CeSubsystem {
        &self.ce
    }

    pub fn ce_mut(&mut self) -> &mut CeSubsystem {
        &mut self.ce
    }

    pub fn htc(&self) -> &HtcLayer {
        &self.htc
    }

    pub fn wmi(&self) -> &WmiEngine {
        &self.wmi
    }

    pub fn htt(&self) -> &HttEngine {
        &self.htt
    }

    pub fn dp(&self) -> &DpEngine {
        &self.dp
    }

    pub fn dp_mut(&mut self) -> &mut DpEngine {
        &mut self.dp
    }

    /// Produce a structured summary snapshot of firmware state.
    pub fn snapshot(&self) -> FirmwareSnapshot {
        FirmwareSnapshot {
            target_name: self.profile.name,
            boot_stage: self.boot.stage(),
            fw_build_version: self.qmi.fw_build_id.clone(),
            qmi_mem_ready: self.qmi.mem_ready,
            wlan_cfg_applied: self.qmi.wlan_cfg_applied,
            htc_setup_complete: self.htc.setup_complete,
            wmi_initialized: self.wmi.initialized,
            pdev_count: self.wmi.pdevs.len(),
            vdev_count: self.wmi.vdevs.len(),
            peer_count: self.wmi.peers.len(),
            htt_version: (self.htt.version_major, self.htt.version_minor),
            htt_srings_configured: self.htt.configured_srings.len(),
            total_tx_packets: self.dp.total_tx_packets,
            total_rx_packets: self.dp.total_rx_packets,
        }
    }

    /// Produce a zero-allocation `Copy` telemetry snapshot for steady-state polling loops.
    pub fn telemetry(&self) -> FirmwareTelemetry {
        FirmwareTelemetry {
            boot_stage: self.boot.stage(),
            htc_setup_complete: self.htc.setup_complete,
            wmi_initialized: self.wmi.initialized,
            pdev_count: self.wmi.pdevs.len(),
            vdev_count: self.wmi.vdevs.len(),
            peer_count: self.wmi.peers.len(),
            htt_srings_configured: self.htt.configured_srings.len(),
            total_tx_packets: self.dp.total_tx_packets,
            total_rx_packets: self.dp.total_rx_packets,
        }
    }
}
