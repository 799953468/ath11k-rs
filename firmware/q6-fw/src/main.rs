//! Bare-metal `#![no_std]` `#![no_main]` Qualcomm Hexagon QDSP6v55 Rust WLAN firmware
//! for IPQ8074 (hw2.0) and IPQ6018 (hw1.0).
//!
//! Links the real `#![no_std]` `ath11k-ipq-fw` protocol stack (`IpqFirmware`: Boot -> QMI
//! WLANFW v01 -> Copy Engine -> HTC -> WMI-TLV -> HTT -> Data Path) directly into a
//! Hexagon v55 ELF linked at the exact SoC Q6 DDR physical base (`0x4b10_0000` on IPQ8074,
//! `0x4ac0_0000` on IPQ6018).

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

extern crate alloc;

mod allocator;
mod boot_asm;
mod ce_dma;
mod glink;
mod htc_wmi_htt;
#[cfg(feature = "ipq8074")]
mod m3_loader;
mod mailbox;
mod qmi_live;
mod qrtr;
mod radio_hw;
mod smem;
mod smp2p;
mod version;
mod wcss_pwr;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use ath11k_ipq_fw::{
    BootStage, FirmwareImageMeta, HardwareTarget, IpqFirmware, ELF_MACHINE_386,
    ELF_MACHINE_HEXAGON,
};

use crate::allocator::Q6HeapAllocator;
use crate::mailbox::{
    DOORBELL_CE_H2T, DOORBELL_DP_TICK, DOORBELL_QMI_REQ, FAULT_BOOT_STAGE_FAILED,
    FAULT_FW_INIT_FAILED, FAULT_PANIC, Q2H_CE_T2H_FRAME, Q2H_ERR_FLAG, Q2H_QMI_INDICATION,
    Q2H_QMI_RESPONSE, Q6_MAILBOX_BUF_SIZE,
};

#[global_allocator]
static Q6_ALLOC: Q6HeapAllocator = Q6HeapAllocator::new();

/// Export detailed Q6 DDR heap telemetry for WMI `pdev_stats` observability without allocating.
#[allow(dead_code)]
pub fn heap_detailed_stats() -> crate::allocator::Q6HeapStats {
    Q6_ALLOC.detailed_stats()
}

#[cfg(feature = "ipq8074")]
fn active_target() -> HardwareTarget {
    HardwareTarget::Ipq8074Hw2
}

#[cfg(feature = "ipq6018")]
fn active_target() -> HardwareTarget {
    HardwareTarget::Ipq6018Hw1
}

/// Build self-describing `FirmwareImageMeta` descriptors for Q6 and M3 so the in-firmware
/// `BootStateMachine` advances cleanly through `MdtLoaded` -> `M3Booted` -> `Q6Booted`.
fn self_boot_metadata() -> (FirmwareImageMeta, FirmwareImageMeta) {
    let q6_meta = FirmwareImageMeta {
        name: String::from("q6_fw.mdt"),
        elf_machine: ELF_MACHINE_HEXAGON,
        entry_point: u64::from(version::TARGET_DDR_BASE),
        segment_count: 6,
        total_size: 0x0010_0000,
        hash_verified: true,
        build_version: Some(String::from(version::SHORT_FW_VERSION)),
    };

    let m3_meta = FirmwareImageMeta {
        name: String::from("m3_fw.mdt"),
        elf_machine: ELF_MACHINE_386,
        entry_point: 0x0000_0401,
        segment_count: 3,
        total_size: 0x0004_8000,
        hash_verified: true,
        build_version: Some(String::from("WLAN.HK.RUST.M3-0.1.0")),
    };

    (q6_meta, m3_meta)
}

/// Drive `IpqFirmware` from `Cold` to `QmiReady` and publish the initial `SERVER_ARRIVE`
/// QMI indication into the Q6->Host shared-memory channel.
fn bring_up_firmware(fw: &mut IpqFirmware) -> Result<(), u32> {
    let (q6_meta, m3_meta) = self_boot_metadata();

    if fw.load_firmware_images(q6_meta, m3_meta, None).is_err() {
        return Err(FAULT_BOOT_STAGE_FAILED);
    }
    mailbox::set_boot_phase(mailbox::BOOT_PHASE_MDT_LOADED);

    if fw.boot_m3().is_err() {
        return Err(FAULT_BOOT_STAGE_FAILED);
    }
    mailbox::set_boot_phase(mailbox::BOOT_PHASE_M3_BOOTED);

    if fw.boot_q6().is_err() {
        return Err(FAULT_BOOT_STAGE_FAILED);
    }
    mailbox::set_boot_phase(mailbox::BOOT_PHASE_Q6_BOOTED);

    let server_arrive = match fw.start_qmi_service() {
        Ok(ind) => ind,
        Err(_) => {
            return Err(FAULT_BOOT_STAGE_FAILED);
        }
    };

    mailbox::set_boot_phase(mailbox::BOOT_PHASE_QMI_READY);
    mailbox::inc_qmi_counters(0, 0, 1);
    mailbox::write_q2h_message(Q2H_QMI_INDICATION, 0, &server_arrive);
    Ok(())
}

/// Drain the first pending Target->Host Copy Engine frame across all 12 CE pipes and
/// publish it into the Q6->Host shared-memory channel.
fn flush_t2h_ce_frames(fw: &mut IpqFirmware) {
    let mut ce_id: u8 = 0;
    while (ce_id as usize) < ath11k_ipq_fw::CE_COUNT {
        let has_pending = match fw.ce().pipe(ce_id) {
            Ok(pipe) => pipe.pending_t2h() > 0,
            Err(_) => false,
        };
        if has_pending {
            if let Ok(Some(frame)) = fw.ce_mut().host_recv(ce_id) {
                mailbox::inc_ce_counters(0, 1);
                mailbox::write_q2h_message(Q2H_CE_T2H_FRAME, ce_id, &frame);
                return;
            }
        }
        ce_id += 1;
    }
}

/// Service one host mailbox request (QMI WLANFW packet, CE H2T frame, or DP tick).
fn service_host_request(fw: &mut IpqFirmware, doorbell: u32, ce_id: u8, payload: &[u8]) {
    if doorbell == DOORBELL_QMI_REQ {
        mailbox::inc_qmi_counters(1, 0, 0);
        match fw.process_qmi_request(payload) {
            Ok(reply) => {
                mailbox::inc_qmi_counters(0, 1, reply.indications.len() as u64);
                mailbox::write_q2h_message(Q2H_QMI_RESPONSE, 0, &reply.response_bytes);
                for ind in &reply.indications {
                    mailbox::write_q2h_message(Q2H_QMI_INDICATION, 0, ind);
                }
            }
            Err(_) => {
                mailbox::write_q2h_message(Q2H_ERR_FLAG | 1, 0, &[]);
            }
        }
        return;
    }

    if doorbell == DOORBELL_CE_H2T {
        let mut frame = Vec::with_capacity(payload.len());
        frame.extend_from_slice(payload);
        if fw.ce_mut().host_send(ce_id, frame).is_err() {
            mailbox::write_q2h_message(Q2H_ERR_FLAG | 2, ce_id, &[]);
            return;
        }
        mailbox::inc_ce_counters(1, 0);

        if fw.boot_stage() == BootStage::MissionMode {
            if fw.process_ce_queues().is_err() {
                mailbox::write_q2h_message(Q2H_ERR_FLAG | 3, ce_id, &[]);
                return;
            }
            flush_t2h_ce_frames(fw);
        }
        return;
    }

    if doorbell == DOORBELL_DP_TICK {
        if fw.boot_stage() == BootStage::MissionMode {
            if fw.tick().is_err() {
                mailbox::write_q2h_message(Q2H_ERR_FLAG | 4, 0, &[]);
                return;
            }
            flush_t2h_ce_frames(fw);
        }
    }
}

/// Bare-metal Hexagon Q6 Rust entry point invoked by `_q6_reset` in `src/boot_asm.rs`.
#[no_mangle]
pub extern "C" fn rust_q6_main() -> ! {
    // Keep rodata version strings and data boot marker strongly referenced.
    let _qc_ver_len = version::QC_IMAGE_VERSION_STRING.len();
    let _oem_ver_len = version::OEM_IMAGE_VERSION_STRING.len();
    let _var_ver_len = version::IMAGE_VARIANT_STRING.len();

    mailbox::init_shm(
        version::TARGET_ID,
        version::TARGET_HW_REV,
        version::SHORT_FW_VERSION.as_bytes(),
    );
    mailbox::set_boot_phase(mailbox::BOOT_PHASE_Q6_BOOTED);

    let mut fw = match IpqFirmware::new(active_target()) {
        Ok(instance) => instance,
        Err(_) => {
            mailbox::record_fault(FAULT_FW_INIT_FAILED);
            smp2p::Smp2pSession::signal_fatal_best_effort();
            loop {
                boot_asm::cpu_pause();
            }
        }
    };

    let active_ce_pipes = fw.ce().active_pipe_count();
    mailbox::record_hardware_profile(fw.profile(), active_ce_pipes);

    if let Err(code) = bring_up_firmware(&mut fw) {
        mailbox::record_fault(code);
        smp2p::Smp2pSession::signal_fatal_best_effort();
        loop {
            boot_asm::cpu_pause();
        }
    }

    // CRITICAL WARM-RESTART ORDERING: Prepare GLINK-SMEM items 478 (desc) and 480 (Q6->APPS FIFO)
    // and zero ONLY Q6's pointers (descs[0], descs[3]) BEFORE SMP2P asserts `ready` to APPS!
    let mut glink = Box::new(glink::GlinkTransport::new());
    let _glink_prepared = glink.prepare_before_smp2p_ready();

    // Perform SMEM/SMP2P cold-boot or warm-restart SSR handshake and assert `ready`
    // to APPS `remoteproc0` (`qcom-wcss-secure-pil`) right after `Boot -> QmiReady`.
    let mut smp2p = smp2p::Smp2pSession::bring_up();
    let mut qrtr = qrtr::QrtrRouter::new();
    let mut qmi_live = qmi_live::QmiLiveService::new();
    let mut ce_dma = ce_dma::CeDmaEngine::new();
    let mut htc_wmi_htt = htc_wmi_htt::HtcWmiHttEngine::new();
    let mut last_ce_cfg_count = 0usize;
    let mut last_qmi_stopped = false;

    mailbox::set_diag_status(
        smp2p.diag_flags(),
        glink.diag_flags(),
        qrtr.diag_flags(),
        qmi_live.diag_flags(),
        wcss_pwr::diag_flags(),
        ce_dma.diag_flags(),
    );

    let (heap_used, heap_total) = Q6_ALLOC.stats();
    let initial_telemetry = fw.telemetry();
    mailbox::update_runtime_telemetry_zero_alloc(&initial_telemetry, heap_used, heap_total);

    let mut scratch = [0u8; Q6_MAILBOX_BUF_SIZE];
    let mut ce_rx_buf = [0u8; ce_dma::CE_BUF_SIZE];

    // Live Q6 firmware service loop: polls SMP2P stop requests, GLINK-SMEM -> QRTR -> QMI
    // WLANFW v01 live channel, hardware Copy Engine DMA + HTC/WMI/HTT, and the host mailbox.
    loop {
        if smp2p.poll_stop_request() {
            ce_dma.disarm();
            htc_wmi_htt.reset();
            mailbox::set_diag_status(
                smp2p.diag_flags(),
                glink.diag_flags(),
                qrtr.diag_flags(),
                qmi_live.diag_flags(),
                wcss_pwr::diag_flags(),
                ce_dma.diag_flags(),
            );
            mailbox::set_boot_phase(mailbox::BOOT_PHASE_STOP_ACKED);
        }

        let prev_glink = glink.diag_flags();
        let prev_qrtr = qrtr.diag_flags();
        let prev_qmi = qmi_live.diag_flags();
        let prev_pwr = wcss_pwr::diag_flags();
        let prev_ce = ce_dma.diag_flags();
        glink.poll(&mut qrtr, &mut qmi_live, &mut ce_dma);

        let cur_stopped = qmi_live.is_stopped();
        if cur_stopped && !last_qmi_stopped {
            if ce_dma.is_armed() && htc_wmi_htt.is_stalled_before_setup() {
                htc_wmi_htt.emit_smem_crash_diag_once(&mut ce_dma);
            }
            htc_wmi_htt.reset();
        }
        last_qmi_stopped = cur_stopped;

        if glink.diag_flags() != prev_glink
            || qrtr.diag_flags() != prev_qrtr
            || qmi_live.diag_flags() != prev_qmi
            || wcss_pwr::diag_flags() != prev_pwr
            || ce_dma.diag_flags() != prev_ce
        {
            mailbox::set_diag_status(
                smp2p.diag_flags(),
                glink.diag_flags(),
                qrtr.diag_flags(),
                qmi_live.diag_flags(),
                wcss_pwr::diag_flags(),
                ce_dma.diag_flags(),
            );
        }

        let cur_ce_cfgs = qmi_live.ce_cfg_count();
        if cur_ce_cfgs != last_ce_cfg_count && cur_ce_cfgs > 0 {
            last_ce_cfg_count = cur_ce_cfgs;
            mailbox::set_active_ce_pipe_count(cur_ce_cfgs as u32);
        }

        if ce_dma.is_armed() && !cur_stopped {
            htc_wmi_htt.tick(&mut ce_dma, &mut ce_rx_buf);
        }

        let tick = mailbox::bump_heartbeat();

        if let Some(req) = mailbox::poll_host_request(&mut scratch) {
            service_host_request(&mut fw, req.doorbell, req.ce_id, &scratch[..req.len]);
            let (used, total) = Q6_ALLOC.stats();
            let telem = fw.telemetry();
            mailbox::update_runtime_telemetry_zero_alloc(&telem, used, total);
        } else if (tick & 0xFF) == 0 {
            if fw.boot_stage() == BootStage::MissionMode || qmi_live.is_mission_mode() {
                if fw.boot_stage() == BootStage::MissionMode {
                    let _ = fw.tick();
                    flush_t2h_ce_frames(&mut fw);
                }
            }
            let (used, total) = Q6_ALLOC.stats();
            let telem = fw.telemetry();
            mailbox::update_runtime_telemetry_zero_alloc(&telem, used, total);
        }

        boot_asm::cpu_pause();
    }
}

#[panic_handler]
fn q6_panic_handler(_info: &PanicInfo) -> ! {
    mailbox::record_fault(FAULT_PANIC);
    smp2p::Smp2pSession::signal_fatal_best_effort();
    loop {
        boot_asm::cpu_pause();
    }
}
