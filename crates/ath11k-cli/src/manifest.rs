use std::path::Path;

use ath11k_format::{
    BoardContainer, BoardEntry, BoardIeType, BoardName, HashVerificationReport, OuterBoardIe,
    RawSubIe, SegmentHashOutcome, SplitFirmware,
};
use ath11k_ipq_fw::crc32;

use crate::error::{CliError, CliResult};
use crate::json::{parse_json, JsonValue};
use crate::util::{hex_decode, hex_encode, sanitize_filename};

pub const BOARD_MANIFEST_FILENAME: &str = "board-manifest.json";

/// Summary of an unpacked `board-2.bin` container.
#[derive(Debug, Clone)]
pub struct BoardUnpackSummary {
    pub total_entries: usize,
    pub board_count: usize,
    pub regdb_count: usize,
    pub board_ext_count: usize,
    pub raw_ie_count: usize,
    pub source_size: usize,
    pub manifest_path: std::path::PathBuf,
}

/// Unpack a [`BoardContainer`] into `out_dir`, writing each BDF/regdb/raw payload
/// and a lossless `board-manifest.json` capturing header trailer and padding bytes.
pub fn write_board_unpack(
    container: &BoardContainer,
    source_name: &str,
    source_size: usize,
    out_dir: &Path,
) -> CliResult<BoardUnpackSummary> {
    std::fs::create_dir_all(out_dir)
        .map_err(|err| CliError::io(format!("creating '{}'", out_dir.display()), err))?;

    let mut outer_json_items = Vec::new();
    let mut entry_counter = 0usize;
    let mut board_count = 0usize;
    let mut regdb_count = 0usize;
    let mut board_ext_count = 0usize;
    let mut raw_ie_count = 0usize;

    for (outer_idx, outer) in container.outer_ies.iter().enumerate() {
        match outer {
            OuterBoardIe::Structured {
                ie_type,
                entries,
                extra_sub_ies,
                padding,
            } => {
                let mut entries_json = Vec::new();
                for entry in entries {
                    let prefix = match entry.ie_type {
                        BoardIeType::Board => {
                            board_count += 1;
                            "bdf"
                        }
                        BoardIeType::RegDb => {
                            regdb_count += 1;
                            "regdb"
                        }
                        BoardIeType::BoardExt => {
                            board_ext_count += 1;
                            "bdf_ext"
                        }
                        BoardIeType::Unknown(_) => "unknown",
                    };
                    let safe_name = sanitize_filename(&entry.name.raw);
                    let rel_filename = format!("{:03}_{}_{}.bin", entry_counter, prefix, safe_name);
                    entry_counter += 1;

                    let dest_path = out_dir.join(&rel_filename);
                    std::fs::write(&dest_path, &entry.data).map_err(|err| {
                        CliError::io(format!("writing '{}'", dest_path.display()), err)
                    })?;

                    let checksum = crc32(&entry.data);
                    entries_json.push(JsonValue::Object(vec![
                        (
                            "name".to_string(),
                            JsonValue::String(entry.name.raw.clone()),
                        ),
                        (
                            "trailing_nuls".to_string(),
                            JsonValue::Number(entry.name.trailing_nuls as u64),
                        ),
                        (
                            "name_padding_hex".to_string(),
                            JsonValue::String(hex_encode(&entry.name_padding)),
                        ),
                        (
                            "data_padding_hex".to_string(),
                            JsonValue::String(hex_encode(&entry.data_padding)),
                        ),
                        ("file".to_string(), JsonValue::String(rel_filename)),
                        (
                            "size".to_string(),
                            JsonValue::Number(entry.data.len() as u64),
                        ),
                        (
                            "crc32".to_string(),
                            JsonValue::String(format!("0x{:08x}", checksum)),
                        ),
                    ]));
                }

                let mut extra_json = Vec::new();
                for (sub_idx, raw_sub) in extra_sub_ies.iter().enumerate() {
                    let rel_filename = format!(
                        "extra_outer{:03}_sub{:03}_id{}.bin",
                        outer_idx, sub_idx, raw_sub.id
                    );
                    let dest_path = out_dir.join(&rel_filename);
                    std::fs::write(&dest_path, &raw_sub.data).map_err(|err| {
                        CliError::io(format!("writing '{}'", dest_path.display()), err)
                    })?;
                    extra_json.push(JsonValue::Object(vec![
                        ("id".to_string(), JsonValue::Number(u64::from(raw_sub.id))),
                        ("file".to_string(), JsonValue::String(rel_filename)),
                        (
                            "padding_hex".to_string(),
                            JsonValue::String(hex_encode(&raw_sub.padding)),
                        ),
                    ]));
                }

                outer_json_items.push(JsonValue::Object(vec![
                    (
                        "kind".to_string(),
                        JsonValue::String("structured".to_string()),
                    ),
                    (
                        "ie_type_id".to_string(),
                        JsonValue::Number(u64::from(ie_type.to_raw())),
                    ),
                    (
                        "ie_type_label".to_string(),
                        JsonValue::String(ie_type.to_string()),
                    ),
                    (
                        "padding_hex".to_string(),
                        JsonValue::String(hex_encode(padding)),
                    ),
                    ("entries".to_string(), JsonValue::Array(entries_json)),
                    ("extra_sub_ies".to_string(), JsonValue::Array(extra_json)),
                ]));
            }
            OuterBoardIe::Raw {
                ie_type,
                data,
                padding,
            } => {
                raw_ie_count += 1;
                let rel_filename = format!("raw_outer{:03}_id{}.bin", outer_idx, ie_type.to_raw());
                let dest_path = out_dir.join(&rel_filename);
                std::fs::write(&dest_path, data).map_err(|err| {
                    CliError::io(format!("writing '{}'", dest_path.display()), err)
                })?;

                outer_json_items.push(JsonValue::Object(vec![
                    ("kind".to_string(), JsonValue::String("raw".to_string())),
                    (
                        "ie_type_id".to_string(),
                        JsonValue::Number(u64::from(ie_type.to_raw())),
                    ),
                    ("file".to_string(), JsonValue::String(rel_filename)),
                    ("size".to_string(), JsonValue::Number(data.len() as u64)),
                    (
                        "padding_hex".to_string(),
                        JsonValue::String(hex_encode(padding)),
                    ),
                ]));
            }
        }
    }

    let manifest = JsonValue::Object(vec![
        ("format_version".to_string(), JsonValue::Number(1)),
        (
            "source_file".to_string(),
            JsonValue::String(source_name.to_string()),
        ),
        (
            "source_size".to_string(),
            JsonValue::Number(source_size as u64),
        ),
        (
            "header_tail_hex".to_string(),
            JsonValue::String(hex_encode(&container.header_tail)),
        ),
        ("outer_ies".to_string(), JsonValue::Array(outer_json_items)),
    ]);

    let manifest_path = out_dir.join(BOARD_MANIFEST_FILENAME);
    std::fs::write(&manifest_path, manifest.to_pretty_string())
        .map_err(|err| CliError::io(format!("writing '{}'", manifest_path.display()), err))?;

    Ok(BoardUnpackSummary {
        total_entries: entry_counter,
        board_count,
        regdb_count,
        board_ext_count,
        raw_ie_count,
        source_size,
        manifest_path,
    })
}

/// Read `board-manifest.json` from `in_dir` (or `in_dir/board/` if present) and reconstruct
/// the exact [`BoardContainer`] for lossless repacking.
pub fn load_board_from_manifest(in_dir: &Path) -> CliResult<(BoardContainer, Option<usize>)> {
    let direct_manifest = in_dir.join(BOARD_MANIFEST_FILENAME);
    let nested_dir = in_dir.join("board");
    let nested_manifest = nested_dir.join(BOARD_MANIFEST_FILENAME);

    let (base_dir, manifest_path) = if direct_manifest.is_file() {
        (in_dir.to_path_buf(), direct_manifest)
    } else if nested_manifest.is_file() {
        (nested_dir, nested_manifest)
    } else {
        return Err(CliError::Manifest(format!(
            "could not find '{}' in '{}' (or '{}/board')",
            BOARD_MANIFEST_FILENAME,
            in_dir.display(),
            in_dir.display()
        )));
    };

    let manifest_text = std::fs::read_to_string(&manifest_path)
        .map_err(|err| CliError::io(format!("reading '{}'", manifest_path.display()), err))?;
    let root = parse_json(&manifest_text)?;

    let version = required_u64(&root, "format_version")?;
    if version != 1 {
        return Err(CliError::Manifest(format!(
            "unsupported board manifest format_version {} (expected 1)",
            version
        )));
    }

    let source_size = root
        .get("source_size")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let header_tail_hex = required_str(&root, "header_tail_hex")?;
    let header_tail_vec = hex_decode(header_tail_hex)?;
    if header_tail_vec.len() != 4 {
        return Err(CliError::Manifest(format!(
            "header_tail_hex must decode to exactly 4 bytes (got {})",
            header_tail_vec.len()
        )));
    }
    let header_tail = [
        header_tail_vec[0],
        header_tail_vec[1],
        header_tail_vec[2],
        header_tail_vec[3],
    ];

    let outer_ies_json = required_array(&root, "outer_ies")?;
    let mut outer_ies = Vec::with_capacity(outer_ies_json.len());

    for (outer_idx, item) in outer_ies_json.iter().enumerate() {
        let kind = required_str(item, "kind")?;
        let ie_type_id = required_u64(item, "ie_type_id")? as u32;
        let ie_type = BoardIeType::from_raw(ie_type_id);
        let padding_hex = required_str(item, "padding_hex")?;
        let padding = hex_decode(padding_hex)?;

        match kind {
            "structured" => {
                let entries_arr = required_array(item, "entries")?;
                let mut entries = Vec::with_capacity(entries_arr.len());

                for entry_val in entries_arr {
                    let raw_name = required_str(entry_val, "name")?;
                    let trailing_nuls = required_u64(entry_val, "trailing_nuls")? as usize;
                    let name_padding = hex_decode(required_str(entry_val, "name_padding_hex")?)?;
                    let data_padding = hex_decode(required_str(entry_val, "data_padding_hex")?)?;
                    let rel_file = required_str(entry_val, "file")?;

                    let payload_path = base_dir.join(rel_file);
                    let data = std::fs::read(&payload_path).map_err(|err| {
                        CliError::io(format!("reading '{}'", payload_path.display()), err)
                    })?;

                    let mut name = BoardName::parse(raw_name);
                    name.trailing_nuls = trailing_nuls;

                    entries.push(BoardEntry {
                        ie_type,
                        name,
                        data,
                        name_padding,
                        data_padding,
                    });
                }

                let mut extra_sub_ies = Vec::new();
                if let Some(extra_val) = item.get("extra_sub_ies") {
                    let extra_arr = extra_val.as_array().ok_or_else(|| {
                        CliError::Manifest(format!(
                            "outer_ies[{}].extra_sub_ies must be a JSON array",
                            outer_idx
                        ))
                    })?;
                    for sub_val in extra_arr {
                        let sub_id = required_u64(sub_val, "id")? as u32;
                        let rel_file = required_str(sub_val, "file")?;
                        let sub_padding = hex_decode(required_str(sub_val, "padding_hex")?)?;
                        let sub_path = base_dir.join(rel_file);
                        let sub_data = std::fs::read(&sub_path).map_err(|err| {
                            CliError::io(format!("reading '{}'", sub_path.display()), err)
                        })?;
                        extra_sub_ies.push(RawSubIe {
                            id: sub_id,
                            data: sub_data,
                            padding: sub_padding,
                        });
                    }
                }

                outer_ies.push(OuterBoardIe::Structured {
                    ie_type,
                    entries,
                    extra_sub_ies,
                    padding,
                });
            }
            "raw" => {
                let rel_file = required_str(item, "file")?;
                let payload_path = base_dir.join(rel_file);
                let data = std::fs::read(&payload_path).map_err(|err| {
                    CliError::io(format!("reading '{}'", payload_path.display()), err)
                })?;
                outer_ies.push(OuterBoardIe::Raw {
                    ie_type,
                    data,
                    padding,
                });
            }
            other => {
                return Err(CliError::Manifest(format!(
                    "unknown outer IE kind '{}' at outer_ies[{}]",
                    other, outer_idx
                )));
            }
        }
    }

    Ok((
        BoardContainer {
            header_tail,
            outer_ies,
        },
        source_size,
    ))
}

/// Build a JSON metadata document describing an unpacked split-ELF `.mdt` image,
/// its ELF segments, its MBN hash/signature/certificate header, and extracted versions.
pub fn build_mdt_metadata_json(
    stem: &str,
    fw: &SplitFirmware,
    report: &HashVerificationReport,
    reassembled_elf_size: usize,
    extracted_files: &[String],
) -> JsonValue {
    let hdr = &fw.mdt.elf.header;
    let versions = fw.extract_versions();

    let mut segments_json = Vec::new();
    let hash_table_entries = fw
        .mdt
        .mbn
        .as_ref()
        .and_then(|mbn| mbn.segment_hashes(fw.mdt.elf.program_headers.len()).ok());

    for (idx, phdr) in fw.mdt.elf.program_headers.iter().enumerate() {
        let status_label = report
            .per_segment
            .get(idx)
            .map(|st| match st.outcome {
                SegmentHashOutcome::Verified => "verified",
                SegmentHashOutcome::SkippedZeroHash => "skipped_zero_hash",
            })
            .unwrap_or("unknown");

        let expected_hash_hex = hash_table_entries
            .as_ref()
            .and_then(|(_, hashes)| hashes.get(idx))
            .map(|h| hex_encode(h))
            .unwrap_or_default();

        segments_json.push(JsonValue::Object(vec![
            ("index".to_string(), JsonValue::Number(idx as u64)),
            (
                "p_type".to_string(),
                JsonValue::Number(u64::from(phdr.p_type)),
            ),
            (
                "p_offset".to_string(),
                JsonValue::String(format!("0x{:08x}", phdr.p_offset)),
            ),
            (
                "p_vaddr".to_string(),
                JsonValue::String(format!("0x{:08x}", phdr.p_vaddr)),
            ),
            (
                "p_paddr".to_string(),
                JsonValue::String(format!("0x{:08x}", phdr.p_paddr)),
            ),
            ("p_filesz".to_string(), JsonValue::Number(phdr.p_filesz)),
            ("p_memsz".to_string(), JsonValue::Number(phdr.p_memsz)),
            (
                "p_flags".to_string(),
                JsonValue::String(format!("0x{:08x}", phdr.p_flags)),
            ),
            ("rwx".to_string(), JsonValue::String(phdr.rwx_string())),
            (
                "qcom_type".to_string(),
                JsonValue::String(phdr.qcom_segment_type().to_string()),
            ),
            (
                "hash_status".to_string(),
                JsonValue::String(status_label.to_string()),
            ),
            (
                "expected_hash_hex".to_string(),
                JsonValue::String(expected_hash_hex),
            ),
        ]));
    }

    let mbn_json = if let Some(ref mbn) = fw.mdt.mbn {
        JsonValue::Object(vec![
            (
                "header_version".to_string(),
                JsonValue::Number(u64::from(mbn.header.header_vsn)),
            ),
            (
                "header_len".to_string(),
                JsonValue::Number(mbn.header.header_len as u64),
            ),
            (
                "image_id".to_string(),
                JsonValue::Number(u64::from(mbn.header.image_id)),
            ),
            (
                "image_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.image_size)),
            ),
            (
                "code_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.code_size)),
            ),
            (
                "hash_algorithm".to_string(),
                JsonValue::String(report.algorithm.to_string()),
            ),
            (
                "qti_metadata_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.qti_metadata_size)),
            ),
            (
                "oem_metadata_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.oem_metadata_size)),
            ),
            (
                "oem_sig_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.sig_size)),
            ),
            (
                "oem_cert_chain_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.cert_chain_size)),
            ),
            (
                "qti_sig_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.qti_sig_size)),
            ),
            (
                "qti_cert_chain_size".to_string(),
                JsonValue::Number(u64::from(mbn.header.qti_cert_chain_size)),
            ),
            (
                "signed".to_string(),
                JsonValue::Bool(
                    mbn.header.sig_size > 0
                        || mbn.header.cert_chain_size > 0
                        || mbn.header.qti_sig_size > 0
                        || mbn.header.qti_cert_chain_size > 0,
                ),
            ),
            (
                "verified_segments".to_string(),
                JsonValue::Number(report.verified_segments as u64),
            ),
            (
                "skipped_segments".to_string(),
                JsonValue::Number(report.skipped_segments as u64),
            ),
        ])
    } else {
        JsonValue::Null
    };

    let versions_json = JsonValue::Object(vec![
        (
            "qc_image_version".to_string(),
            versions
                .qc_image_version
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        ),
        (
            "image_variant".to_string(),
            versions
                .image_variant
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        ),
        (
            "oem_image_version".to_string(),
            versions
                .oem_image_version
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        ),
        (
            "wlan_versions".to_string(),
            JsonValue::Array(
                versions
                    .wlan_versions
                    .into_iter()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
    ]);

    JsonValue::Object(vec![
        ("image".to_string(), JsonValue::String(stem.to_string())),
        (
            "reassembled_elf".to_string(),
            JsonValue::String(format!("{}.elf", stem)),
        ),
        (
            "reassembled_elf_size".to_string(),
            JsonValue::Number(reassembled_elf_size as u64),
        ),
        (
            "elf".to_string(),
            JsonValue::Object(vec![
                (
                    "class".to_string(),
                    JsonValue::String(hdr.class.to_string()),
                ),
                (
                    "machine".to_string(),
                    JsonValue::String(hdr.machine.to_string()),
                ),
                (
                    "entry_point".to_string(),
                    JsonValue::String(format!("0x{:08x}", hdr.entry)),
                ),
                (
                    "program_header_count".to_string(),
                    JsonValue::Number(u64::from(hdr.phnum)),
                ),
                ("segments".to_string(), JsonValue::Array(segments_json)),
            ]),
        ),
        ("mbn".to_string(), mbn_json),
        ("versions".to_string(), versions_json),
        (
            "extracted_files".to_string(),
            JsonValue::Array(
                extracted_files
                    .iter()
                    .map(|f| JsonValue::String(f.clone()))
                    .collect(),
            ),
        ),
    ])
}

fn required_str<'a>(obj: &'a JsonValue, key: &str) -> CliResult<&'a str> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::Manifest(format!("missing or non-string JSON field '{}'", key)))
}

fn required_u64(obj: &JsonValue, key: &str) -> CliResult<u64> {
    obj.get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| CliError::Manifest(format!("missing or non-number JSON field '{}'", key)))
}

fn required_array<'a>(obj: &'a JsonValue, key: &str) -> CliResult<&'a [JsonValue]> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| CliError::Manifest(format!("missing or non-array JSON field '{}'", key)))
}
