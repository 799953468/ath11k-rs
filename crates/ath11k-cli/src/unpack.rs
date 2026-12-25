use std::path::Path;

use ath11k_format::fs::{load_board_container, load_fw_container, load_split_firmware};

use crate::error::{CliError, CliResult};
use crate::json::JsonValue;
use crate::manifest::{build_mdt_metadata_json, load_board_from_manifest, write_board_unpack};
use crate::util::{detect_file_kind, hex_encode, list_dir_sorted, DetectedFileKind};

/// Execute `ath11k-fw unpack <input> --out <dir>`.
pub fn run_unpack(input: &Path, out_dir: &Path) -> CliResult<()> {
    if !input.exists() {
        return Err(CliError::Other(format!(
            "input path does not exist: '{}'",
            input.display()
        )));
    }

    if input.is_dir() {
        unpack_directory(input, out_dir)
    } else {
        unpack_single_file(input, out_dir)
    }
}

/// Execute `ath11k-fw pack-board --in <dir> --out <path>`.
pub fn run_pack_board(in_dir: &Path, out_path: &Path) -> CliResult<()> {
    if !in_dir.is_dir() {
        return Err(CliError::Other(format!(
            "input directory does not exist: '{}'",
            in_dir.display()
        )));
    }

    let (container, expected_size) = load_board_from_manifest(in_dir)?;
    let packed = container.pack();

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| CliError::io(format!("creating '{}'", parent.display()), err))?;
        }
    }

    std::fs::write(out_path, &packed)
        .map_err(|err| CliError::io(format!("writing '{}'", out_path.display()), err))?;

    println!("Packed board-2.bin -> {}", out_path.display());
    println!(
        "  Entries      : {} board(s), {} regdb(s), {} board_ext(s), {} outer IE(s)",
        container.boards().len(),
        container.regdbs().len(),
        container.board_exts().len(),
        container.outer_ies.len()
    );
    println!("  Output size  : {} bytes", packed.len());
    if let Some(orig_size) = expected_size {
        if packed.len() == orig_size {
            println!(
                "  Size check   : matches manifest source_size ({} bytes)",
                orig_size
            );
        } else {
            println!(
                "  Size check   : differs from manifest source_size (packed={}, manifest={})",
                packed.len(),
                orig_size
            );
        }
    }

    Ok(())
}

fn unpack_directory(input_dir: &Path, out_dir: &Path) -> CliResult<()> {
    std::fs::create_dir_all(out_dir)
        .map_err(|err| CliError::io(format!("creating '{}'", out_dir.display()), err))?;

    let entries = list_dir_sorted(input_dir)?;
    let mut unpacked_sections: Vec<(String, JsonValue)> = Vec::new();
    let mut unpacked_any = false;

    println!("Unpacking chip firmware directory: {}", input_dir.display());
    println!("Output directory                 : {}", out_dir.display());

    let board_path = input_dir.join("board-2.bin");
    if board_path.is_file() {
        let board_out = out_dir.join("board");
        let summary_val = unpack_board_file(&board_path, &board_out)?;
        unpacked_sections.push(("board".to_string(), summary_val));
        unpacked_any = true;
    }

    let fw_container_path = input_dir.join("firmware-2.bin");
    if fw_container_path.is_file() {
        let fw_out = out_dir.join("firmware");
        let summary_val = unpack_fw_container_file(&fw_container_path, &fw_out)?;
        unpacked_sections.push(("firmware".to_string(), summary_val));
        unpacked_any = true;
    }

    let mut mdt_summaries = Vec::new();
    for entry in &entries {
        if entry.is_file() {
            let is_mdt = entry
                .extension()
                .and_then(|e| e.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("mdt"))
                .unwrap_or(false);
            if is_mdt {
                let stem = entry
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("firmware");
                let mdt_out = out_dir.join(stem);
                let meta_val = unpack_mdt_file(entry, &mdt_out)?;
                mdt_summaries.push(meta_val);
                unpacked_any = true;
            }
        }
    }

    if !mdt_summaries.is_empty() {
        unpacked_sections.push(("split_images".to_string(), JsonValue::Array(mdt_summaries)));
    }

    if !unpacked_any {
        return Err(CliError::Other(format!(
            "no unpackable ath11k artifacts (board-2.bin, firmware-2.bin, *.mdt) found in '{}'",
            input_dir.display()
        )));
    }

    let mut summary_fields = vec![(
        "source_dir".to_string(),
        JsonValue::String(input_dir.display().to_string()),
    )];
    summary_fields.extend(unpacked_sections);

    let summary_path = out_dir.join("summary.json");
    let summary_json = JsonValue::Object(summary_fields);
    std::fs::write(&summary_path, summary_json.to_pretty_string())
        .map_err(|err| CliError::io(format!("writing '{}'", summary_path.display()), err))?;

    println!(
        "[OK] Wrote directory unpack summary -> {}",
        summary_path.display()
    );
    Ok(())
}

fn unpack_single_file(input: &Path, out_dir: &Path) -> CliResult<()> {
    match detect_file_kind(input)? {
        DetectedFileKind::BoardContainer => {
            let _ = unpack_board_file(input, out_dir)?;
            Ok(())
        }
        DetectedFileKind::FwContainer => {
            let _ = unpack_fw_container_file(input, out_dir)?;
            Ok(())
        }
        DetectedFileKind::ElfOrMdt => {
            let _ = unpack_mdt_file(input, out_dir)?;
            Ok(())
        }
        DetectedFileKind::Unknown => Err(CliError::Other(format!(
            "unrecognized firmware file format for '{}'",
            input.display()
        ))),
    }
}

fn unpack_board_file(board_path: &Path, out_dir: &Path) -> CliResult<JsonValue> {
    let raw = std::fs::read(board_path)
        .map_err(|err| CliError::io(format!("reading '{}'", board_path.display()), err))?;
    let container = load_board_container(board_path)
        .map_err(|err| CliError::format(format!("parsing '{}'", board_path.display()), err))?;

    let source_name = board_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("board-2.bin");

    let summary = write_board_unpack(&container, source_name, raw.len(), out_dir)?;

    println!(
        "[UNPACK] {} -> {} ({} board(s), {} regdb(s), {} board_ext(s), manifest: {})",
        board_path.display(),
        out_dir.display(),
        summary.board_count,
        summary.regdb_count,
        summary.board_ext_count,
        summary.manifest_path.display()
    );

    Ok(JsonValue::Object(vec![
        (
            "source_size".to_string(),
            JsonValue::Number(summary.source_size as u64),
        ),
        (
            "total_entries".to_string(),
            JsonValue::Number(summary.total_entries as u64),
        ),
        (
            "board_count".to_string(),
            JsonValue::Number(summary.board_count as u64),
        ),
        (
            "regdb_count".to_string(),
            JsonValue::Number(summary.regdb_count as u64),
        ),
        (
            "board_ext_count".to_string(),
            JsonValue::Number(summary.board_ext_count as u64),
        ),
        (
            "raw_ie_count".to_string(),
            JsonValue::Number(summary.raw_ie_count as u64),
        ),
        (
            "manifest".to_string(),
            JsonValue::String("board/board-manifest.json".to_string()),
        ),
    ]))
}

fn unpack_mdt_file(mdt_path: &Path, out_dir: &Path) -> CliResult<JsonValue> {
    std::fs::create_dir_all(out_dir)
        .map_err(|err| CliError::io(format!("creating '{}'", out_dir.display()), err))?;

    let stem = mdt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("firmware");

    let fw = load_split_firmware(mdt_path)
        .map_err(|err| CliError::format(format!("loading '{}'", mdt_path.display()), err))?;

    let report = fw.verify_hashes().map_err(|err| {
        CliError::VerificationFailed(format!(
            "MBN hash verification failed while unpacking '{}': {}",
            mdt_path.display(),
            err
        ))
    })?;

    let elf_bytes = fw
        .reassemble_elf()
        .map_err(|err| CliError::format(format!("reassembling '{}'", mdt_path.display()), err))?;

    let elf_filename = format!("{}.elf", stem);
    let elf_path = out_dir.join(&elf_filename);
    std::fs::write(&elf_path, &elf_bytes)
        .map_err(|err| CliError::io(format!("writing '{}'", elf_path.display()), err))?;

    let mut extracted_files = vec![elf_filename];

    if let Some(ref mbn) = fw.mdt.mbn {
        if !mbn.hash_table_raw.is_empty() {
            let fname = format!("{}.hash_table.bin", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.hash_table_raw)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.qti_metadata.is_empty() {
            let fname = format!("{}.qti_metadata.bin", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.qti_metadata)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.oem_metadata.is_empty() {
            let fname = format!("{}.oem_metadata.bin", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.oem_metadata)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.oem_signature.is_empty() {
            let fname = format!("{}.oem_sig.bin", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.oem_signature)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.oem_cert_chain.is_empty() {
            let fname = format!("{}.oem_cert_chain.der", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.oem_cert_chain)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.qti_signature.is_empty() {
            let fname = format!("{}.qti_sig.bin", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.qti_signature)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
        if !mbn.qti_cert_chain.is_empty() {
            let fname = format!("{}.qti_cert_chain.der", stem);
            let fpath = out_dir.join(&fname);
            std::fs::write(&fpath, &mbn.qti_cert_chain)
                .map_err(|err| CliError::io(format!("writing '{}'", fpath.display()), err))?;
            extracted_files.push(fname);
        }
    }

    let meta_filename = format!("{}.mbn.json", stem);
    extracted_files.push(meta_filename.clone());

    let metadata_json =
        build_mdt_metadata_json(stem, &fw, &report, elf_bytes.len(), &extracted_files);
    let meta_path = out_dir.join(&meta_filename);
    std::fs::write(&meta_path, metadata_json.to_pretty_string())
        .map_err(|err| CliError::io(format!("writing '{}'", meta_path.display()), err))?;

    println!(
        "[UNPACK] {} -> {} (ELF {} bytes, MBN v{} {}, {}/{} segs verified, {} artifact files)",
        mdt_path.display(),
        out_dir.display(),
        elf_bytes.len(),
        report.mbn_version,
        report.algorithm,
        report.verified_segments,
        report.total_segments,
        extracted_files.len()
    );

    Ok(metadata_json)
}

fn unpack_fw_container_file(fw_path: &Path, out_dir: &Path) -> CliResult<JsonValue> {
    std::fs::create_dir_all(out_dir)
        .map_err(|err| CliError::io(format!("creating '{}'", out_dir.display()), err))?;

    let raw = std::fs::read(fw_path)
        .map_err(|err| CliError::io(format!("reading '{}'", fw_path.display()), err))?;
    let container = load_fw_container(fw_path)
        .map_err(|err| CliError::format(format!("parsing '{}'", fw_path.display()), err))?;

    let mut ie_items = Vec::new();
    for (idx, entry) in container.entries.iter().enumerate() {
        let fname = format!("ie_{:03}_id{}.bin", idx, entry.ie_type.to_raw());
        let dest = out_dir.join(&fname);
        std::fs::write(&dest, &entry.data)
            .map_err(|err| CliError::io(format!("writing '{}'", dest.display()), err))?;

        ie_items.push(JsonValue::Object(vec![
            ("index".to_string(), JsonValue::Number(idx as u64)),
            (
                "ie_type_id".to_string(),
                JsonValue::Number(u64::from(entry.ie_type.to_raw())),
            ),
            (
                "ie_type_label".to_string(),
                JsonValue::String(entry.ie_type.to_string()),
            ),
            ("file".to_string(), JsonValue::String(fname)),
            (
                "size".to_string(),
                JsonValue::Number(entry.data.len() as u64),
            ),
            (
                "padding_hex".to_string(),
                JsonValue::String(hex_encode(&entry.padding)),
            ),
        ]));
    }

    let manifest = JsonValue::Object(vec![
        (
            "magic".to_string(),
            JsonValue::String(container.magic.to_string()),
        ),
        (
            "header_hex".to_string(),
            JsonValue::String(hex_encode(&container.header_bytes)),
        ),
        (
            "source_size".to_string(),
            JsonValue::Number(raw.len() as u64),
        ),
        ("entries".to_string(), JsonValue::Array(ie_items)),
    ]);

    let manifest_path = out_dir.join("firmware-manifest.json");
    std::fs::write(&manifest_path, manifest.to_pretty_string())
        .map_err(|err| CliError::io(format!("writing '{}'", manifest_path.display()), err))?;

    println!(
        "[UNPACK] {} -> {} ({} IE(s), manifest: {})",
        fw_path.display(),
        out_dir.display(),
        container.entries.len(),
        manifest_path.display()
    );

    Ok(manifest)
}
