use std::path::Path;

use ath11k_format::fs::{load_board_container, load_split_firmware};
use ath11k_format::{BoardLookupQuery, HashVerificationReport, SplitFirmware};
use ath11k_ipq_fw::{
    crc32, BootSimReport, FirmwareImageMeta, FirmwareSnapshot, HardwareTarget, HostDriverSim,
    SimFirmwareInput,
};

use crate::error::{CliError, CliResult};

/// Execute `ath11k-fw boot-sim --target <ipq8074|ipq6018> --fw-dir <dir> [--board-id <u32>] [--variant <name>]`.
pub fn run_boot_sim(
    target: HardwareTarget,
    fw_dir: &Path,
    board_id_override: Option<u32>,
    variant_override: Option<&str>,
) -> CliResult<()> {
    if !fw_dir.is_dir() {
        return Err(CliError::Other(format!(
            "firmware directory does not exist: '{}'",
            fw_dir.display()
        )));
    }

    let profile = target.profile();
    let q6_path = fw_dir.join("q6_fw.mdt");
    let m3_path = fw_dir.join("m3_fw.mdt");
    let iu_path = fw_dir.join("iu_fw.mdt");
    let board_path = fw_dir.join("board-2.bin");

    // 1. Load & verify real Q6 split firmware
    let (q6_fw, q6_report, q6_meta) = load_verified_image(&q6_path, "q6_fw.mdt")?;

    // 2. Load & verify real M3 split firmware
    let (_m3_fw, m3_report, m3_meta) = load_verified_image(&m3_path, "m3_fw.mdt")?;

    // 3. Load & verify optional IU split firmware if present
    let iu_meta = if iu_path.is_file() {
        let (_iu_fw, _iu_report, meta) = load_verified_image(&iu_path, "iu_fw.mdt")?;
        Some(meta)
    } else {
        None
    };

    // 4. Load real board-2.bin and resolve selected BDF (+ optional regdb)
    let board_container = load_board_container(&board_path)
        .map_err(|err| CliError::format(format!("loading '{}'", board_path.display()), err))?;

    let selected_chip_id = profile.default_qmi_chip_id;
    let selected_board_id = board_id_override.unwrap_or(profile.default_qmi_board_id);

    let mut query =
        BoardLookupQuery::new(profile.bus.as_str(), selected_chip_id, selected_board_id);
    if let Some(variant) = variant_override {
        query = query.with_variant(variant);
    }

    let bdf_entry = match board_container.find_board(&query) {
        Some(entry) => entry,
        None => {
            let mut available = Vec::new();
            for entry in board_container.boards() {
                available.push(entry.name.raw.clone());
            }
            return Err(CliError::Other(format!(
                "no BDF matching bus={}, qmi-chip-id={}, qmi-board-id={} (variant={:?}) in '{}'. Available boards:\n  - {}",
                profile.bus.as_str(),
                selected_chip_id,
                selected_board_id,
                variant_override,
                board_path.display(),
                available.join("\n  - ")
            )));
        }
    };

    let regdb_bytes = board_container
        .find_regdb(&query)
        .map(|entry| entry.data.clone());

    let bdf_name = bdf_entry.name.raw.clone();
    let bdf_bytes = bdf_entry.data.clone();
    let bdf_crc = crc32(&bdf_bytes);
    let q6_versions = q6_fw.extract_versions();

    // 5. Build SimFirmwareInput from real verified artifacts
    let sim_input = SimFirmwareInput {
        q6_meta: q6_meta.clone(),
        m3_meta: m3_meta.clone(),
        iu_meta: iu_meta.clone(),
        bdf_name: bdf_name.clone(),
        bdf_bytes,
        regdb_bytes,
        qmi_chip_id: Some(selected_chip_id),
        qmi_board_id: Some(selected_board_id),
        country_code: *b"US",
        run_cold_boot_cal: true,
        test_peer_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        test_data_frames: 8,
    };

    // 6. Execute full Linux ath11k-style AHB bring-up simulation
    let (fw_runtime, report) = HostDriverSim::run_full_bringup(target, sim_input)?;
    let snapshot = fw_runtime.snapshot();

    // 7. Print structured telemetry report
    print_telemetry_report(
        target,
        fw_dir,
        &q6_meta,
        &q6_report,
        &m3_meta,
        &m3_report,
        &q6_versions.image_variant,
        &bdf_name,
        bdf_crc,
        &report,
        &snapshot,
    );

    Ok(())
}

fn load_verified_image(
    mdt_path: &Path,
    display_name: &str,
) -> CliResult<(SplitFirmware, HashVerificationReport, FirmwareImageMeta)> {
    let fw = load_split_firmware(mdt_path)
        .map_err(|err| CliError::format(format!("loading '{}'", mdt_path.display()), err))?;

    let report = fw.verify_hashes().map_err(|err| {
        CliError::VerificationFailed(format!(
            "MBN hash verification failed for '{}': {}",
            mdt_path.display(),
            err
        ))
    })?;

    let elf_bytes = fw
        .reassemble_elf()
        .map_err(|err| CliError::format(format!("reassembling '{}'", mdt_path.display()), err))?;

    let versions = fw.extract_versions();
    let build_version = versions
        .qc_image_version
        .or_else(|| versions.wlan_versions.into_iter().next());

    let hdr = &fw.mdt.elf.header;
    let meta = FirmwareImageMeta {
        name: display_name.to_string(),
        elf_machine: hdr.machine.to_raw(),
        entry_point: hdr.entry,
        segment_count: hdr.phnum,
        total_size: elf_bytes.len() as u64,
        hash_verified: true,
        build_version,
    };

    Ok((fw, report, meta))
}

#[allow(clippy::too_many_arguments)]
fn print_telemetry_report(
    target: HardwareTarget,
    fw_dir: &Path,
    q6_meta: &FirmwareImageMeta,
    q6_report: &HashVerificationReport,
    m3_meta: &FirmwareImageMeta,
    m3_report: &HashVerificationReport,
    image_variant: &Option<String>,
    bdf_name: &str,
    bdf_crc: u32,
    report: &BootSimReport,
    snapshot: &FirmwareSnapshot,
) {
    println!("========================================================================");
    println!(
        "ath11k Full Bring-Up Simulation Report — {}",
        report.target_name
    );
    println!("========================================================================");
    println!("Target Profile      : {}", target.as_str());
    println!("Firmware Directory  : {}", fw_dir.display());
    println!("Final Boot Stage    : {}", report.final_boot_stage.as_str());
    println!("Firmware Build      : {}", report.fw_build_version);
    if let Some(ref variant) = image_variant {
        println!("Image Variant       : {}", variant);
    }

    println!();
    println!("[1] Real Firmware & BDF Artifacts Verified");
    println!(
        "  Q6 Image          : {} | machine={} | entry=0x{:08x} | segs={} | elf={} B | MBN v{} {} ({}/{} verified)",
        q6_meta.name,
        q6_meta.elf_machine,
        q6_meta.entry_point,
        q6_meta.segment_count,
        q6_meta.total_size,
        q6_report.mbn_version,
        q6_report.algorithm,
        q6_report.verified_segments,
        q6_report.total_segments
    );
    println!(
        "  M3 Image          : {} | machine={} | entry=0x{:08x} | segs={} | elf={} B | MBN v{} {} ({}/{} verified)",
        m3_meta.name,
        m3_meta.elf_machine,
        m3_meta.entry_point,
        m3_meta.segment_count,
        m3_meta.total_size,
        m3_report.mbn_version,
        m3_report.algorithm,
        m3_report.verified_segments,
        m3_report.total_segments
    );
    println!(
        "  Selected BDF      : {} ({} bytes, crc32=0x{:08x})",
        bdf_name, report.bdf_total_bytes, bdf_crc
    );

    println!();
    println!("[2] QMI WLANFW v01 Handshake & BDF Download");
    println!(
        "  Chip / Board ID   : chip_id={}, board_id={} (0x{:x})",
        report.qmi_chip_id, report.qmi_board_id, report.qmi_board_id
    );
    println!(
        "  DMA Memory        : {} segment(s) allocated ({} bytes total)",
        report.qmi_mem_segments_allocated, report.qmi_mem_total_bytes
    );
    println!(
        "  BDF Transfer      : {} bytes in {} chunk(s) (verified crc32=0x{:08x})",
        report.bdf_total_bytes, report.bdf_chunks_transferred, report.bdf_crc32
    );
    println!(
        "  RegDB Transfer    : {} bytes in {} chunk(s)",
        report.regdb_total_bytes, report.regdb_chunks_transferred
    );
    println!(
        "  Cold-Boot Cal     : {}",
        if report.cold_boot_cal_completed {
            "COMPLETED"
        } else {
            "SKIPPED"
        }
    );
    println!("  CE Pipes Active   : {}", report.ce_pipes_configured);

    println!();
    println!("[3] HTC EP0 Service Connections");
    for (svc, eid) in &report.htc_endpoints_connected {
        println!(
            "  Endpoint {:<2}       : {} (0x{:04x})",
            eid,
            svc.as_str(),
            svc.as_u16()
        );
    }

    println!();
    println!("[4] WMI Control Plane & Radio/VDEV/Peer/Scan Lifecycle");
    println!(
        "  Startup Events    : SERVICE_READY={}, SERVICE_READY_EXT={}, WMI_READY={}",
        report.wmi_service_ready_received,
        report.wmi_service_ready_ext_received,
        report.wmi_ready_received
    );
    println!("  Pdevs Discovered  : {}", report.pdevs_discovered);
    println!("  VDEVs Active      : {}", report.vdevs_created);
    println!("  Peers Associated  : {}", report.peers_associated);
    println!(
        "  Scan & Mgmt       : scan_events={}, beacons_rx={}, mgmt_tx_comp={}",
        report.scan_events_received, report.bss_beacons_received, report.mgmt_tx_completions
    );

    println!();
    println!("[5] HTT Control & Data Path (TCL -> WBM / REO)");
    println!(
        "  HTT Version       : {}.{}",
        report.htt_version.0, report.htt_version.1
    );
    println!("  HAL SRNGs Setup   : {}", report.htt_srings_configured);
    println!(
        "  Data Path TX/RX   : submitted={}, wbm_tx_comp={}, reo_rx_verified={}",
        report.dp_tx_submitted, report.dp_tx_completed, report.dp_rx_received
    );

    println!();
    println!("[6] Stage Execution Log");
    for line in &report.stage_log {
        println!("  {}", line);
    }

    println!();
    println!("[7] Final Firmware Snapshot");
    println!(
        "  stage={} | qmi_mem_ready={} | wlan_cfg={} | htc_setup={} | wmi_init={} | tx_pkts={} | rx_pkts={}",
        snapshot.boot_stage.as_str(),
        snapshot.qmi_mem_ready,
        snapshot.wlan_cfg_applied,
        snapshot.htc_setup_complete,
        snapshot.wmi_initialized,
        snapshot.total_tx_packets,
        snapshot.total_rx_packets
    );
    println!("========================================================================");
}
