use std::path::Path;

use ath11k_format::fs::load_split_firmware;
use ath11k_format::{BoardContainer, ElfImage, FwContainer, SegmentHashOutcome};

use crate::error::{CliError, CliResult};
use crate::util::{detect_file_kind, list_dir_sorted, DetectedFileKind};

/// Execute `ath11k-fw verify <path>`.
pub fn run_verify(path: &Path) -> CliResult<()> {
    if !path.exists() {
        return Err(CliError::Other(format!(
            "path does not exist: '{}'",
            path.display()
        )));
    }

    if path.is_dir() {
        verify_directory(path)
    } else {
        verify_single_file(path)
    }
}

fn verify_directory(dir: &Path) -> CliResult<()> {
    println!("Verifying firmware directory: {}", dir.display());

    let entries = list_dir_sorted(dir)?;
    let mut verified_items = 0usize;

    let board_path = dir.join("board-2.bin");
    if board_path.is_file() {
        verify_board_file(&board_path)?;
        verified_items += 1;
    }

    let fw_path = dir.join("firmware-2.bin");
    if fw_path.is_file() {
        verify_fw_container_file(&fw_path)?;
        verified_items += 1;
    }

    for entry in &entries {
        if entry.is_file() {
            let is_mdt = entry
                .extension()
                .and_then(|e| e.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("mdt"))
                .unwrap_or(false);
            if is_mdt {
                verify_mdt_file(entry)?;
                verified_items += 1;
            }
        }
    }

    if verified_items == 0 {
        return Err(CliError::VerificationFailed(format!(
            "no verifiable ath11k artifacts (board-2.bin, firmware-2.bin, *.mdt) found in '{}'",
            dir.display()
        )));
    }

    println!(
        "[OK] All {} firmware artifact(s) in '{}' passed verification.",
        verified_items,
        dir.display()
    );
    Ok(())
}

fn verify_single_file(path: &Path) -> CliResult<()> {
    match detect_file_kind(path)? {
        DetectedFileKind::BoardContainer => verify_board_file(path),
        DetectedFileKind::FwContainer => verify_fw_container_file(path),
        DetectedFileKind::ElfOrMdt => verify_mdt_file(path),
        DetectedFileKind::Unknown => Err(CliError::VerificationFailed(format!(
            "unrecognized firmware file format for '{}'",
            path.display()
        ))),
    }
}

/// Verify `board-2.bin` parsing and byte-exact round-trip packing.
pub fn verify_board_file(path: &Path) -> CliResult<()> {
    let raw = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    let container = BoardContainer::parse(&raw)
        .map_err(|err| CliError::format(format!("parsing '{}'", path.display()), err))?;

    let repacked = container.pack();
    if repacked != raw {
        let diff_offset = find_first_diff(&raw, &repacked);
        return Err(CliError::VerificationFailed(format!(
            "board-2.bin round-trip mismatch for '{}': original={} B, repacked={} B, first diff at offset {:?}",
            path.display(),
            raw.len(),
            repacked.len(),
            diff_offset
        )));
    }

    println!(
        "[PASS] {} — parsed {} board(s), {} regdb(s), {} board_ext(s); byte-exact round-trip ({} bytes)",
        path.display(),
        container.boards().len(),
        container.regdbs().len(),
        container.board_exts().len(),
        raw.len()
    );
    Ok(())
}

/// Verify `firmware-2.bin` parsing and byte-exact round-trip packing.
pub fn verify_fw_container_file(path: &Path) -> CliResult<()> {
    let raw = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    let container = FwContainer::parse(&raw)
        .map_err(|err| CliError::format(format!("parsing '{}'", path.display()), err))?;

    let repacked = container.pack();
    if repacked != raw {
        let diff_offset = find_first_diff(&raw, &repacked);
        return Err(CliError::VerificationFailed(format!(
            "firmware-2.bin round-trip mismatch for '{}': original={} B, repacked={} B, first diff at offset {:?}",
            path.display(),
            raw.len(),
            repacked.len(),
            diff_offset
        )));
    }

    println!(
        "[PASS] {} — magic {}, {} IE(s); byte-exact round-trip ({} bytes)",
        path.display(),
        container.magic,
        container.entries.len(),
        raw.len()
    );
    Ok(())
}

/// Verify split ELF `.mdt` + `.bXX` MBN segment hashes and ELF reassembly integrity.
pub fn verify_mdt_file(path: &Path) -> CliResult<()> {
    let fw = load_split_firmware(path)
        .map_err(|err| CliError::format(format!("loading '{}'", path.display()), err))?;

    let report = fw.verify_hashes().map_err(|err| {
        CliError::VerificationFailed(format!(
            "MBN hash check failed for '{}': {}",
            path.display(),
            err
        ))
    })?;

    let elf_bytes = fw.reassemble_elf().map_err(|err| {
        CliError::VerificationFailed(format!(
            "ELF reassembly failed for '{}': {}",
            path.display(),
            err
        ))
    })?;

    let parsed_elf = ElfImage::parse(&elf_bytes).map_err(|err| {
        CliError::VerificationFailed(format!(
            "reassembled ELF validation failed for '{}': {}",
            path.display(),
            err
        ))
    })?;

    println!(
        "[PASS] {} — MBN v{} {}, verified {}/{} segment(s) ({} zero-hash skipped), reassembled {} ({} bytes)",
        path.display(),
        report.mbn_version,
        report.algorithm,
        report.verified_segments,
        report.total_segments,
        report.skipped_segments,
        parsed_elf.header.machine,
        elf_bytes.len()
    );

    for seg in &report.per_segment {
        let tag = match seg.outcome {
            SegmentHashOutcome::Verified => "VERIFIED",
            SegmentHashOutcome::SkippedZeroHash => "SKIPPED (zero hash)",
        };
        println!(
            "       seg[{:02}] p_filesz={:<10} {}",
            seg.segment_index, seg.p_filesz, tag
        );
    }

    Ok(())
}

fn find_first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    let min_len = a.len().min(b.len());
    for idx in 0..min_len {
        if a[idx] != b[idx] {
            return Some(idx);
        }
    }
    if a.len() != b.len() {
        Some(min_len)
    } else {
        None
    }
}
