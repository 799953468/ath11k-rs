use std::path::Path;

use ath11k_format::fs::{load_board_container, load_fw_container, load_split_firmware};
use ath11k_format::{BoardContainer, FwContainer, MdtImage, SplitFirmware, PT_LOAD, PT_NULL};
use ath11k_ipq_fw::crc32;

use crate::error::{CliError, CliResult};
use crate::util::{detect_file_kind, hex_encode, list_dir_sorted, DetectedFileKind};

/// Execute `ath11k-fw inspect <path>`.
pub fn run_inspect(path: &Path) -> CliResult<()> {
    if !path.exists() {
        return Err(CliError::Other(format!(
            "path does not exist: '{}'",
            path.display()
        )));
    }

    if path.is_dir() {
        inspect_directory(path)
    } else {
        inspect_single_file(path)
    }
}

fn inspect_directory(dir: &Path) -> CliResult<()> {
    println!("========================================================================");
    println!("Directory Inspection: {}", dir.display());
    println!("========================================================================");

    let entries = list_dir_sorted(dir)?;
    let mut inspected_any = false;

    let board_path = dir.join("board-2.bin");
    if board_path.is_file() {
        println!();
        inspect_board_file(&board_path)?;
        inspected_any = true;
    }

    let fw_container_path = dir.join("firmware-2.bin");
    if fw_container_path.is_file() {
        println!();
        inspect_fw_container_file(&fw_container_path)?;
        inspected_any = true;
    }

    for entry in &entries {
        if entry.is_file() {
            let is_mdt = entry
                .extension()
                .and_then(|e| e.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("mdt"))
                .unwrap_or(false);
            if is_mdt {
                println!();
                inspect_mdt_file(entry)?;
                inspected_any = true;
            }
        }
    }

    if !inspected_any {
        return Err(CliError::Other(format!(
            "no recognized ath11k firmware files (board-2.bin, firmware-2.bin, *.mdt) found in '{}'",
            dir.display()
        )));
    }

    Ok(())
}

fn inspect_single_file(path: &Path) -> CliResult<()> {
    match detect_file_kind(path)? {
        DetectedFileKind::BoardContainer => inspect_board_file(path),
        DetectedFileKind::FwContainer => inspect_fw_container_file(path),
        DetectedFileKind::ElfOrMdt => inspect_mdt_file(path),
        DetectedFileKind::Unknown => Err(CliError::Other(format!(
            "unrecognized firmware file format for '{}'",
            path.display()
        ))),
    }
}

fn inspect_board_file(path: &Path) -> CliResult<()> {
    let raw = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    let container = load_board_container(path)
        .map_err(|err| CliError::format(format!("parsing '{}'", path.display()), err))?;

    print_board_summary(path, raw.len(), &container);
    Ok(())
}

fn print_board_summary(path: &Path, file_size: usize, container: &BoardContainer) {
    let boards = container.boards();
    let regdbs = container.regdbs();
    let board_exts = container.board_exts();

    println!("--- Board Container: {} ---", path.display());
    println!("  File size     : {} bytes", file_size);
    println!("  Header tail   : 0x{}", hex_encode(&container.header_tail));
    println!("  Outer IEs     : {}", container.outer_ies.len());
    println!(
        "  Entries       : {} board(s), {} regdb(s), {} board_ext(s)",
        boards.len(),
        regdbs.len(),
        board_exts.len()
    );
    println!();
    println!(
        "  {:<4} {:<10} {:<10} {:<10} Board Name",
        "Idx", "IE Type", "Size (B)", "CRC-32"
    );
    println!("  {}", "-".repeat(76));

    for (idx, entry) in container.all_entries().into_iter().enumerate() {
        let checksum = crc32(&entry.data);
        println!(
            "  {:<4} {:<10} {:<10} 0x{:08x} {}",
            idx,
            entry.ie_type,
            entry.data.len(),
            checksum,
            entry.name.raw
        );
    }
}

fn inspect_fw_container_file(path: &Path) -> CliResult<()> {
    let raw = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    let container = load_fw_container(path)
        .map_err(|err| CliError::format(format!("parsing '{}'", path.display()), err))?;

    print_fw_container_summary(path, raw.len(), &container);
    Ok(())
}

fn print_fw_container_summary(path: &Path, file_size: usize, container: &FwContainer) {
    println!("--- Firmware Container: {} ---", path.display());
    println!("  File size     : {} bytes", file_size);
    println!("  Magic         : {}", container.magic);
    println!("  IE count      : {}", container.entries.len());

    if let Some(ts) = container.timestamp() {
        println!("  Timestamp     : {}", ts);
    }
    let feature_bits = container.set_feature_bits();
    if !feature_bits.is_empty() {
        println!("  Feature bits  : {:?}", feature_bits);
    }
    if let Some(api) = container.api_version() {
        println!("  API version   : {}", api);
    }
    if let Some(wmi) = container.wmi_op_version() {
        println!("  WMI op ver    : {}", wmi);
    }
    if let Some(htt) = container.htt_op_version() {
        println!("  HTT op ver    : {}", htt);
    }

    println!();
    println!("  {:<4} {:<18} {:<12}", "Idx", "IE Type", "Length (B)");
    println!("  {}", "-".repeat(40));
    for (idx, entry) in container.entries.iter().enumerate() {
        println!(
            "  {:<4} {:<18} {:<12}",
            idx,
            entry.ie_type,
            entry.data.len()
        );
    }
}

fn inspect_mdt_file(path: &Path) -> CliResult<()> {
    let raw_mdt = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;

    let split_fw = match load_split_firmware(path) {
        Ok(fw) => fw,
        Err(_) => {
            let mdt = MdtImage::parse(&raw_mdt)
                .map_err(|err| CliError::format(format!("parsing '{}'", path.display()), err))?;
            let phnum = mdt.elf.program_headers.len();
            SplitFirmware {
                mdt,
                segments: vec![None; phnum],
            }
        }
    };

    print_mdt_summary(path, raw_mdt.len(), &split_fw);
    Ok(())
}

fn print_mdt_summary(path: &Path, mdt_size: usize, fw: &SplitFirmware) {
    let hdr = &fw.mdt.elf.header;
    let phdrs = &fw.mdt.elf.program_headers;

    println!("--- Split ELF / MDT Image: {} ---", path.display());
    println!("  MDT file size : {} bytes", mdt_size);
    println!(
        "  ELF header    : {} {:?}-Endian, e_type={}, machine={}, entry=0x{:08x}, phnum={}",
        hdr.class, hdr.endian, hdr.elf_type, hdr.machine, hdr.entry, hdr.phnum
    );

    if let Some(ref mbn) = fw.mdt.mbn {
        let algo_str = match mbn.segment_hashes(phdrs.len()) {
            Ok((algo, _)) => algo.to_string(),
            Err(_) => "unknown".to_string(),
        };
        let signed_label = if mbn.header.sig_size > 0
            || mbn.header.cert_chain_size > 0
            || mbn.header.qti_sig_size > 0
            || mbn.header.qti_cert_chain_size > 0
        {
            "signed"
        } else {
            "unsigned"
        };

        println!(
            "  MBN header    : v{} ({} B hdr), image_id={}, hash={}, {} (code_size={} B)",
            mbn.header.header_vsn,
            mbn.header.header_len,
            mbn.header.image_id,
            algo_str,
            signed_label,
            mbn.header.code_size
        );
        println!(
            "  MBN security  : oem_sig={} B, oem_cert={} B, qti_sig={} B, qti_cert={} B, metadata={} B (qti={}, oem={})",
            mbn.header.sig_size,
            mbn.header.cert_chain_size,
            mbn.header.qti_sig_size,
            mbn.header.qti_cert_chain_size,
            mbn.header.metadata_size(),
            mbn.header.qti_metadata_size,
            mbn.header.oem_metadata_size
        );
    } else {
        println!("  MBN header    : none / not embedded");
    }

    let versions = fw.extract_versions();
    if let Some(ref qc) = versions.qc_image_version {
        println!("  QC version    : {}", qc);
    }
    if let Some(ref variant) = versions.image_variant {
        println!("  Image variant : {}", variant);
    }
    if let Some(ref oem) = versions.oem_image_version {
        println!("  OEM version   : {}", oem);
    }
    if !versions.wlan_versions.is_empty() {
        println!("  WLAN builds   : {}", versions.wlan_versions.join(", "));
    }

    println!();
    println!(
        "  {:<4} {:<8} {:<10} {:<10} {:<10} {:<10} {:<10} {:<5} {:<11} Blob",
        "Idx", "Type", "Offset", "VAddr", "PAddr", "FileSz", "MemSz", "RWX", "QcomType"
    );
    println!("  {}", "-".repeat(98));

    let mut total_filesz = 0u64;
    let mut total_memsz = 0u64;
    for (idx, phdr) in phdrs.iter().enumerate() {
        let p_type_str = match phdr.p_type {
            PT_NULL => "PT_NULL",
            PT_LOAD => "PT_LOAD",
            _ => "OTHER",
        };
        let blob_status = if fw.segments.get(idx).and_then(|s| s.as_ref()).is_some() {
            format!(".b{:02}", idx)
        } else if phdr.p_filesz == 0 {
            "(BSS/none)".to_string()
        } else {
            "(embedded)".to_string()
        };
        total_filesz = total_filesz.saturating_add(phdr.p_filesz);
        total_memsz = total_memsz.saturating_add(phdr.p_memsz);

        println!(
            "  {:<4} {:<8} 0x{:08x} 0x{:08x} 0x{:08x} {:<10} {:<10} {:<5} {:<11} {}",
            phdr.index,
            p_type_str,
            phdr.p_offset,
            phdr.p_vaddr,
            phdr.p_paddr,
            phdr.p_filesz,
            phdr.p_memsz,
            phdr.rwx_string(),
            phdr.qcom_segment_type(),
            blob_status
        );
    }
    println!(
        "  Totals        : p_filesz={} bytes, p_memsz={} bytes",
        total_filesz, total_memsz
    );
}
