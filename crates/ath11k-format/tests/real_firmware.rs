use std::path::PathBuf;

use ath11k_format::fs::{
    extract_flat_binary_from_elf, load_board_container, load_split_firmware,
    reassemble_and_verify_mdt, save_board_container, unpack_board_container, write_split_firmware,
};
use ath11k_format::{
    pack_elf_to_mdt, pack_m3_flat_to_mdt, BoardContainer, BoardLookupQuery, ElfClass, ElfImage,
    ElfMachine, HashAlgorithm, MbnVersionSpec, MdtPackConfig, QcomSegmentType, SegmentHashOutcome,
    ELF_MAGIC, PF_R, PF_W, PF_X, PT_LOAD,
};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn fw_path(relative: &str) -> PathBuf {
    workspace_root().join("firmware_blobs").join(relative)
}

#[test]
fn real_ipq8074_board2_parse_lookup_and_byte_exact_roundtrip() {
    let path = fw_path("IPQ8074/hw2.0/board-2.bin");
    let raw = std::fs::read(&path).expect("read IPQ8074 board-2.bin");
    let container = BoardContainer::parse(&raw).expect("parse IPQ8074 board-2.bin");

    let boards = container.boards();
    assert_eq!(boards.len(), 11, "IPQ8074 hw2.0 board-2.bin has 11 boards");
    for entry in &boards {
        assert_eq!(entry.data.len(), 131_072);
        assert_eq!(entry.name.bus.as_deref(), Some("ahb"));
        assert_eq!(entry.name.qmi_chip_id, Some(0));
    }

    // Lookup specific board ID 528
    let b528 = container
        .find_board(&BoardLookupQuery::new("ahb", 0, 528))
        .expect("find board 528");
    assert_eq!(b528.name.qmi_board_id, Some(528));
    assert_eq!(b528.data.len(), 131_072);

    // Lookup exact variant Yuncore-AX880 on board ID 255
    let yuncore = container
        .find_board(&BoardLookupQuery::new("ahb", 0, 255).with_variant("Yuncore-AX880"))
        .expect("find Yuncore-AX880 variant");
    assert_eq!(yuncore.name.variant.as_deref(), Some("Yuncore-AX880"));

    // Lookup unknown variant on board ID 255 -> falls back to variant-less board 255
    let fallback = container
        .find_board(&BoardLookupQuery::new("ahb", 0, 255).with_variant("Unknown-Board"))
        .expect("fallback to base board 255");
    assert_eq!(fallback.name.qmi_board_id, Some(255));
    assert_eq!(fallback.name.variant, None);

    // Byte-exact round-trip verification!
    let repacked = container.pack();
    assert_eq!(
        repacked.len(),
        raw.len(),
        "repacked IPQ8074 board-2.bin length must match original"
    );
    assert_eq!(
        repacked, raw,
        "repacked IPQ8074 board-2.bin must be byte-for-byte identical to original"
    );
}

#[test]
fn real_ipq6018_board2_parse_lookup_and_byte_exact_roundtrip() {
    let path = fw_path("IPQ6018/hw1.0/board-2.bin");
    let raw = std::fs::read(&path).expect("read IPQ6018 board-2.bin");
    let container = load_board_container(&path).expect("load IPQ6018 board-2.bin");

    let boards = container.boards();
    assert_eq!(boards.len(), 12, "IPQ6018 hw1.0 board-2.bin has 12 boards");
    for entry in &boards {
        assert_eq!(entry.data.len(), 65_536);
        assert_eq!(entry.name.bus.as_deref(), Some("ahb"));
        assert_eq!(entry.name.qmi_chip_id, Some(0));
    }

    let b0 = container
        .find_board(&BoardLookupQuery::new("ahb", 0, 0))
        .expect("find IPQ6018 board 0");
    assert_eq!(b0.name.qmi_board_id, Some(0));

    let b255 = container
        .find_board(&BoardLookupQuery::new("ahb", 0, 255))
        .expect("find IPQ6018 board 255");
    assert_eq!(b255.name.qmi_board_id, Some(255));

    // Byte-exact round-trip verification!
    let repacked = container.pack();
    assert_eq!(
        repacked.len(),
        raw.len(),
        "repacked IPQ6018 board-2.bin length must match original"
    );
    assert_eq!(
        repacked, raw,
        "repacked IPQ6018 board-2.bin must be byte-for-byte identical to original"
    );
}

#[test]
fn real_ipq8074_q6_fw_parse_verify_reassemble_and_version_strings() {
    let fw =
        load_split_firmware(fw_path("IPQ8074/hw2.0/q6_fw.mdt")).expect("load IPQ8074 q6_fw.mdt");

    assert_eq!(fw.mdt.elf.header.class, ElfClass::Elf32);
    assert_eq!(fw.mdt.elf.header.machine, ElfMachine::Hexagon);
    assert_eq!(fw.mdt.elf.header.entry, 0x4b10_0000);
    assert_eq!(fw.mdt.elf.program_headers.len(), 9);
    assert_eq!(
        fw.mdt.elf.program_headers[1].qcom_segment_type(),
        QcomSegmentType::Hash
    );
    // Segment 6 is a BSS segment with p_filesz == 0 (.b06 intentionally absent)
    assert_eq!(fw.mdt.elf.program_headers[6].p_filesz, 0);
    assert!(fw.segments[6].is_none());

    let report = fw
        .verify_hashes()
        .expect("IPQ8074 q6_fw MBN v3 SHA-256 verification");
    assert_eq!(report.mbn_version, 3);
    assert_eq!(report.algorithm, HashAlgorithm::Sha256);
    assert_eq!(report.total_segments, 9);
    assert_eq!(report.verified_segments, 7);
    assert_eq!(report.skipped_segments, 2);
    assert_eq!(
        report.per_segment[1].outcome,
        SegmentHashOutcome::SkippedZeroHash
    );
    assert_eq!(
        report.per_segment[6].outcome,
        SegmentHashOutcome::SkippedZeroHash
    );

    let elf_bytes = fw.reassemble_elf().expect("reassemble IPQ8074 q6_fw ELF");
    let reparsed = ElfImage::parse(&elf_bytes).expect("parse reassembled IPQ8074 q6_fw ELF");
    assert_eq!(reparsed.header.machine, ElfMachine::Hexagon);
    assert_eq!(reparsed.program_headers.len(), 9);
    // Verify segment 8 is placed at exact p_offset
    let seg8_phdr = &reparsed.program_headers[8];
    let seg8_raw = std::fs::read(fw_path("IPQ8074/hw2.0/q6_fw.b08")).expect("read q6_fw.b08");
    let seg8_off = seg8_phdr.p_offset as usize;
    let seg8_len = seg8_phdr.p_filesz as usize;
    assert_eq!(
        &elf_bytes[seg8_off..seg8_off + seg8_len],
        seg8_raw.as_slice()
    );

    let versions = fw.extract_versions();
    assert_eq!(
        versions.qc_image_version.as_deref(),
        Some("WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1")
    );
    assert_eq!(
        versions.image_variant.as_deref(),
        Some("8074.wlanfw.eval_v2Q")
    );
    assert!(versions.oem_image_version.is_some());
    assert!(versions
        .wlan_versions
        .iter()
        .any(|s| s == "WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1"));
}

#[test]
fn real_ipq8074_m3_fw_parse_verify_and_reassemble() {
    let fw =
        load_split_firmware(fw_path("IPQ8074/hw2.0/m3_fw.mdt")).expect("load IPQ8074 m3_fw.mdt");

    assert_eq!(fw.mdt.elf.header.class, ElfClass::Elf32);
    assert_eq!(fw.mdt.elf.header.machine, ElfMachine::I386);
    assert_eq!(fw.mdt.elf.header.entry, 0x0000_0401);
    assert_eq!(fw.mdt.elf.program_headers.len(), 3);

    let report = fw
        .verify_hashes()
        .expect("IPQ8074 m3_fw MBN v3 SHA-256 verification");
    assert_eq!(report.mbn_version, 3);
    assert_eq!(report.algorithm, HashAlgorithm::Sha256);
    assert_eq!(report.total_segments, 3);
    assert_eq!(report.verified_segments, 2);
    assert_eq!(report.skipped_segments, 1);

    let elf_bytes = fw.reassemble_elf().expect("reassemble IPQ8074 m3_fw ELF");
    let reparsed = ElfImage::parse(&elf_bytes).expect("parse reassembled IPQ8074 m3_fw ELF");
    assert_eq!(reparsed.program_headers.len(), 3);
    assert_eq!(elf_bytes.len(), 0x2000 + 327_680);
}

#[test]
fn real_ipq6018_q6_fw_parse_verify_mbn_v6_sha384_and_reassemble() {
    let fw =
        load_split_firmware(fw_path("IPQ6018/hw1.0/q6_fw.mdt")).expect("load IPQ6018 q6_fw.mdt");

    assert_eq!(fw.mdt.elf.header.class, ElfClass::Elf32);
    assert_eq!(fw.mdt.elf.header.machine, ElfMachine::Hexagon);
    assert_eq!(fw.mdt.elf.header.entry, 0x4ac0_0000);
    assert_eq!(fw.mdt.elf.program_headers.len(), 9);

    let mbn = fw.mdt.mbn.as_ref().expect("parsed MBN v6 header");
    assert_eq!(mbn.header.header_vsn, 6);
    assert_eq!(mbn.header.oem_metadata_size, 120);
    assert_eq!(mbn.header.sig_size, 256);
    assert_eq!(mbn.header.cert_chain_size, 6_144);
    assert_eq!(mbn.oem_signature.len(), 256);
    assert_eq!(mbn.oem_cert_chain.len(), 6_144);

    let report = fw
        .verify_hashes()
        .expect("IPQ6018 q6_fw MBN v6 SHA-384 verification");
    assert_eq!(report.mbn_version, 6);
    assert_eq!(report.algorithm, HashAlgorithm::Sha384);
    assert_eq!(report.total_segments, 9);
    assert_eq!(report.verified_segments, 7);
    assert_eq!(report.skipped_segments, 2);

    let elf_bytes = fw.reassemble_elf().expect("reassemble IPQ6018 q6_fw ELF");
    let reparsed = ElfImage::parse(&elf_bytes).expect("parse reassembled IPQ6018 q6_fw ELF");
    assert_eq!(reparsed.header.machine, ElfMachine::Hexagon);
    assert_eq!(reparsed.program_headers.len(), 9);

    let versions = fw.extract_versions();
    assert_eq!(
        versions.qc_image_version.as_deref(),
        Some("WLAN.HK.2.7.0.1-02409-QCAHKSWPL_SILICONZ-1")
    );
    assert_eq!(versions.image_variant.as_deref(), Some("6018.wlanfw.evalQ"));
    assert!(versions.oem_image_version.is_some());
    assert!(versions
        .wlan_versions
        .iter()
        .any(|s| s == "WLAN.HK.2.7.0.1-02409-QCAHKSWPL_SILICONZ-1"));
}

#[test]
fn real_ipq6018_m3_fw_parse_verify_mbn_v6_sha384_and_reassemble() {
    let fw =
        load_split_firmware(fw_path("IPQ6018/hw1.0/m3_fw.mdt")).expect("load IPQ6018 m3_fw.mdt");

    assert_eq!(fw.mdt.elf.header.class, ElfClass::Elf32);
    assert_eq!(fw.mdt.elf.header.machine, ElfMachine::I386);
    assert_eq!(fw.mdt.elf.header.entry, 0x0000_0401);
    assert_eq!(fw.mdt.elf.program_headers.len(), 3);

    let report = fw
        .verify_hashes()
        .expect("IPQ6018 m3_fw MBN v6 SHA-384 verification");
    assert_eq!(report.mbn_version, 6);
    assert_eq!(report.algorithm, HashAlgorithm::Sha384);
    assert_eq!(report.total_segments, 3);
    assert_eq!(report.verified_segments, 2);
    assert_eq!(report.skipped_segments, 1);

    let elf_bytes = fw.reassemble_elf().expect("reassemble IPQ6018 m3_fw ELF");
    let reparsed = ElfImage::parse(&elf_bytes).expect("parse reassembled IPQ6018 m3_fw ELF");
    assert_eq!(reparsed.program_headers.len(), 3);
    assert_eq!(elf_bytes.len(), 0x3000 + 294_912);
}

#[test]
fn fs_helpers_unpack_repack_and_reassemble_real_firmware() {
    let tmp_dir = std::env::temp_dir().join("ath11k_format_test_fs");
    if tmp_dir.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    std::fs::create_dir_all(&tmp_dir).expect("create temp test dir");

    let board_path = fw_path("IPQ8074/hw2.0/board-2.bin");
    let container = load_board_container(&board_path).expect("load IPQ8074 board-2.bin");

    let unpack_dir = tmp_dir.join("unpacked_ipq8074");
    let written = unpack_board_container(&container, &unpack_dir).expect("unpack board-2.bin");
    assert_eq!(written.len(), 11);

    let repacked_path = tmp_dir.join("board-2.repacked.bin");
    save_board_container(&repacked_path, &container).expect("save repacked board-2.bin");
    let orig = std::fs::read(&board_path).expect("read original board-2.bin");
    let repacked = std::fs::read(&repacked_path).expect("read repacked board-2.bin");
    assert_eq!(repacked, orig);

    let out_elf = tmp_dir.join("ipq6018_m3.elf");
    let report = reassemble_and_verify_mdt(fw_path("IPQ6018/hw1.0/m3_fw.mdt"), &out_elf)
        .expect("reassemble and verify IPQ6018 m3_fw.mdt");
    assert_eq!(report.mbn_version, 6);
    assert_eq!(report.algorithm, HashAlgorithm::Sha384);
    assert!(out_elf.exists());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn repack_real_ipq8074_q6_fw_elf_matches_original_and_verifies() {
    let unpacked_elf_path = workspace_root().join("unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf");
    let elf_bytes = std::fs::read(&unpacked_elf_path).expect("read unpacked IPQ8074 q6_fw.elf");

    let packed =
        pack_elf_to_mdt(&elf_bytes, &MdtPackConfig::ipq8074("q6_fw")).expect("pack IPQ8074 q6_fw");

    assert_eq!(packed.mbn_version, 3);
    assert_eq!(packed.algorithm, HashAlgorithm::Sha256);
    assert_eq!(packed.phnum, 9);
    assert_eq!(packed.hash_seg_vaddr, 0x4b89_1000);
    assert!(
        packed.segments[6].is_none(),
        "BSS segment 6 must be omitted"
    );

    let split = packed.to_split_firmware().expect("to_split_firmware");
    let report = split.verify_hashes().expect("verify packed IPQ8074 q6_fw");
    assert_eq!(report.mbn_version, 3);
    assert_eq!(report.algorithm, HashAlgorithm::Sha256);
    assert_eq!(report.verified_segments, 7);
    assert_eq!(report.skipped_segments, 2);

    let reassembled = split.reassemble_elf().expect("reassemble repacked q6_fw");
    let reparsed = ElfImage::parse(&reassembled).expect("parse reassembled q6_fw");
    assert_eq!(reparsed.header.machine, ElfMachine::Hexagon);
    assert_eq!(reparsed.header.flags, 0x5);
    assert_eq!(reparsed.header.entry, 0x4b10_0000);
    assert_eq!(reparsed.program_headers.len(), 9);

    // Byte-for-byte match against real Qualcomm IPQ8074 q6_fw artifacts!
    let orig_b00 = std::fs::read(fw_path("IPQ8074/hw2.0/q6_fw.b00")).expect("read orig q6_fw.b00");
    let orig_b01 = std::fs::read(fw_path("IPQ8074/hw2.0/q6_fw.b01")).expect("read orig q6_fw.b01");
    let orig_mdt = std::fs::read(fw_path("IPQ8074/hw2.0/q6_fw.mdt")).expect("read orig q6_fw.mdt");
    let orig_flist =
        std::fs::read_to_string(fw_path("IPQ8074/hw2.0/q6_fw.flist")).expect("read orig flist");

    assert_eq!(packed.segments[0].as_deref(), Some(orig_b00.as_slice()));
    assert_eq!(packed.segments[1].as_deref(), Some(orig_b01.as_slice()));
    assert_eq!(packed.mdt, orig_mdt);
    assert_eq!(packed.flist, orig_flist);
}

#[test]
fn repack_real_ipq8074_m3_fw_flat_matches_original_and_verifies() {
    let b02 = std::fs::read(fw_path("IPQ8074/hw2.0/m3_fw.b02")).expect("read IPQ8074 m3_fw.b02");
    let packed = pack_m3_flat_to_mdt(
        &b02,
        0x0000_0401,
        0x4b00_0000,
        &MdtPackConfig::ipq8074("m3_fw"),
    )
    .expect("pack IPQ8074 m3_fw");

    assert_eq!(packed.mbn_version, 3);
    assert_eq!(packed.algorithm, HashAlgorithm::Sha256);
    assert_eq!(packed.phnum, 3);
    assert_eq!(packed.hash_seg_vaddr, 0x4b05_0000);

    let split = packed.to_split_firmware().expect("to_split_firmware");
    let report = split.verify_hashes().expect("verify packed IPQ8074 m3_fw");
    assert_eq!(report.verified_segments, 2);
    assert_eq!(report.skipped_segments, 1);

    let orig_b00 = std::fs::read(fw_path("IPQ8074/hw2.0/m3_fw.b00")).expect("read orig m3_fw.b00");
    let orig_b01 = std::fs::read(fw_path("IPQ8074/hw2.0/m3_fw.b01")).expect("read orig m3_fw.b01");
    let orig_mdt = std::fs::read(fw_path("IPQ8074/hw2.0/m3_fw.mdt")).expect("read orig m3_fw.mdt");
    let orig_flist =
        std::fs::read_to_string(fw_path("IPQ8074/hw2.0/m3_fw.flist")).expect("read orig flist");

    assert_eq!(packed.segments[0].as_deref(), Some(orig_b00.as_slice()));
    assert_eq!(packed.segments[1].as_deref(), Some(orig_b01.as_slice()));
    assert_eq!(packed.mdt, orig_mdt);
    assert_eq!(packed.flist, orig_flist);
}

#[test]
fn repack_real_ipq6018_q6_fw_and_m3_fw_mbn_v6_unsigned_and_signed() {
    // 1. Unsigned/dev MBN v6 for Q6
    let q6_elf = std::fs::read(workspace_root().join("unpacked/IPQ6018/hw1.0/q6_fw/q6_fw.elf"))
        .expect("read unpacked IPQ6018 q6_fw.elf");
    let q6_unsigned = pack_elf_to_mdt(&q6_elf, &MdtPackConfig::ipq6018("q6_fw"))
        .expect("pack IPQ6018 q6_fw unsigned");
    let q6_unsigned_report = q6_unsigned
        .to_split_firmware()
        .expect("to_split_firmware")
        .verify_hashes()
        .expect("verify unsigned MBN v6 q6_fw");
    assert_eq!(q6_unsigned_report.mbn_version, 6);
    assert_eq!(q6_unsigned_report.algorithm, HashAlgorithm::Sha384);
    assert_eq!(q6_unsigned_report.verified_segments, 7);
    assert_eq!(q6_unsigned_report.skipped_segments, 2);

    // 2. Signed MBN v6 with real IPQ6018 OEM metadata/sig/cert reproduces exact Qualcomm MDT!
    let orig_q6 = load_split_firmware(fw_path("IPQ6018/hw1.0/q6_fw.mdt")).expect("load orig q6");
    let orig_q6_mbn = orig_q6.mdt.mbn.as_ref().expect("orig q6 mbn");
    let mut signed_q6_cfg = MdtPackConfig::ipq6018("q6_fw");
    signed_q6_cfg.mbn = MbnVersionSpec::V6 {
        oem_metadata: orig_q6_mbn.oem_metadata.clone(),
        oem_sig: orig_q6_mbn.oem_signature.clone(),
        oem_cert_chain: orig_q6_mbn.oem_cert_chain.clone(),
    };
    let q6_signed = pack_elf_to_mdt(&q6_elf, &signed_q6_cfg).expect("pack IPQ6018 q6_fw signed");
    let orig_q6_mdt =
        std::fs::read(fw_path("IPQ6018/hw1.0/q6_fw.mdt")).expect("read orig ipq6018 q6_fw.mdt");
    let orig_q6_flist = std::fs::read_to_string(fw_path("IPQ6018/hw1.0/q6_fw.flist"))
        .expect("read orig ipq6018 q6_fw.flist");
    assert_eq!(q6_signed.mdt, orig_q6_mdt);
    assert_eq!(q6_signed.flist, orig_q6_flist);

    // 3. Signed MBN v6 for M3 reproduces exact Qualcomm IPQ6018 m3_fw.mdt!
    let orig_m3 = load_split_firmware(fw_path("IPQ6018/hw1.0/m3_fw.mdt")).expect("load orig m3");
    let orig_m3_mbn = orig_m3.mdt.mbn.as_ref().expect("orig m3 mbn");
    let m3_b02 =
        std::fs::read(fw_path("IPQ6018/hw1.0/m3_fw.b02")).expect("read orig ipq6018 m3_fw.b02");
    let mut signed_m3_cfg = MdtPackConfig::ipq6018("m3_fw");
    signed_m3_cfg.mbn = MbnVersionSpec::V6 {
        oem_metadata: orig_m3_mbn.oem_metadata.clone(),
        oem_sig: orig_m3_mbn.oem_signature.clone(),
        oem_cert_chain: orig_m3_mbn.oem_cert_chain.clone(),
    };
    let m3_signed = pack_m3_flat_to_mdt(&m3_b02, 0x0000_0401, 0x4ab0_0000, &signed_m3_cfg)
        .expect("pack IPQ6018 m3_fw signed");
    let orig_m3_mdt =
        std::fs::read(fw_path("IPQ6018/hw1.0/m3_fw.mdt")).expect("read orig ipq6018 m3_fw.mdt");
    let orig_m3_flist = std::fs::read_to_string(fw_path("IPQ6018/hw1.0/m3_fw.flist"))
        .expect("read orig ipq6018 m3_fw.flist");
    assert_eq!(m3_signed.mdt, orig_m3_mdt);
    assert_eq!(m3_signed.flist, orig_m3_flist);
}

#[test]
fn extract_flat_binary_from_elf_and_write_split_firmware_roundtrip() {
    // Build a minimal synthetic ARM Cortex-M3 ELF32 with two PT_LOAD segments at 0x0 and 0x400.
    let vec_table: [u8; 8] = [
        0xf0, 0xff, 0x04, 0x00, // Initial SP = 0x0004fff0
        0x01, 0x04, 0x00, 0x00, // Reset vector = 0x00000401
    ];
    let text_code: [u8; 8] = [0x4e, 0xf2, 0x10, 0x00, 0xce, 0xf2, 0x00, 0x00];

    let mut elf = Vec::new();
    elf.extend_from_slice(&ELF_MAGIC);
    elf.push(1); // ELF32
    elf.push(1); // LE
    elf.push(1); // EV_CURRENT
    elf.extend_from_slice(&[0u8; 9]);
    elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf.extend_from_slice(&40u16.to_le_bytes()); // EM_ARM
    elf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    elf.extend_from_slice(&0x0000_0401u32.to_le_bytes()); // e_entry
    elf.extend_from_slice(&52u32.to_le_bytes()); // e_phoff
    elf.extend_from_slice(&0u32.to_le_bytes()); // e_shoff
    elf.extend_from_slice(&0x0500_0200u32.to_le_bytes()); // e_flags
    elf.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
    elf.extend_from_slice(&32u16.to_le_bytes()); // e_phentsize
    elf.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    elf.extend_from_slice(&0u16.to_le_bytes());
    elf.extend_from_slice(&0u16.to_le_bytes());
    elf.extend_from_slice(&0u16.to_le_bytes());

    let seg0_off: u32 = 0x100;
    let seg1_off: u32 = 0x200;
    // PHDR 0: vector table at vaddr=0x0
    for word in [
        PT_LOAD,
        seg0_off,
        0x0000_0000,
        0x0000_0000,
        vec_table.len() as u32,
        vec_table.len() as u32,
        PF_R,
        0x100,
    ] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    // PHDR 1: code at vaddr=0x400
    for word in [
        PT_LOAD,
        seg1_off,
        0x0000_0400,
        0x0000_0400,
        text_code.len() as u32,
        text_code.len() as u32,
        PF_R | PF_X | PF_W,
        0x100,
    ] {
        elf.extend_from_slice(&word.to_le_bytes());
    }
    elf.resize(seg0_off as usize, 0);
    elf.extend_from_slice(&vec_table);
    elf.resize(seg1_off as usize, 0);
    elf.extend_from_slice(&text_code);

    let flat = extract_flat_binary_from_elf(&elf, 0, Some(0x1000)).expect("extract flat binary");
    assert_eq!(flat.len(), 0x1000);
    assert_eq!(&flat[0..8], &vec_table);
    assert_eq!(&flat[0x400..0x408], &text_code);
    assert!(flat[0x408..].iter().all(|b| *b == 0));

    let packed = pack_m3_flat_to_mdt(
        &flat,
        0x0000_0401,
        0x4b00_0000,
        &MdtPackConfig::ipq8074("m3_fw"),
    )
    .expect("pack synthetic m3_fw");

    let tmp_dir = std::env::temp_dir().join("ath11k_format_test_write_split");
    if tmp_dir.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    let written = write_split_firmware(&tmp_dir, "m3_fw", &packed).expect("write split firmware");
    assert_eq!(written.len(), 5); // mdt, b00, b01, b02, flist

    let loaded = load_split_firmware(tmp_dir.join("m3_fw.mdt")).expect("load written split fw");
    let report = loaded.verify_hashes().expect("verify written split fw");
    assert_eq!(report.verified_segments, 2);
    assert_eq!(report.skipped_segments, 1);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
