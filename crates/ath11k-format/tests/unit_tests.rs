use ath11k_format::{
    extract_version_strings, BoardContainer, BoardIeType, BoardLookupQuery, BoardName, ElfClass,
    ElfImage, ElfMachine, FormatError, FwContainer, FwContainerMagic, FwIeType, HashAlgorithm,
    MbnHashSegment, QcomSegmentType, SegmentHashOutcome, SplitFirmware, ELF_MAGIC, PF_R, PF_X,
    PT_LOAD, PT_NULL, QCOM_MDT_TYPE_HASH, QCOM_MDT_TYPE_PAGED,
};

#[test]
fn board_name_parsing_and_lookup_with_fallback() {
    let mut container = BoardContainer::new();
    container.add_board("bus=ahb,qmi-chip-id=0,qmi-board-id=255", vec![0xaa; 16]);
    container.add_board(
        "bus=ahb,qmi-chip-id=0,qmi-board-id=255,variant=Yuncore-AX880",
        vec![0xbb; 16],
    );
    container.add_regdb("bus=ahb,qmi-chip-id=0,qmi-board-id=255", vec![0xcc; 12]);
    container.add_board_ext("bus=ahb,qmi-chip-id=0,qmi-board-id=42", vec![0xdd; 8]);

    let packed = container.pack();
    let reparsed = BoardContainer::parse(&packed).expect("reparse packed board-2.bin");
    assert_eq!(reparsed.pack(), packed);
    assert_eq!(reparsed.boards().len(), 2);
    assert_eq!(reparsed.regdbs().len(), 1);
    assert_eq!(reparsed.board_exts().len(), 1);

    // Exact variant match
    let q_var = BoardLookupQuery::new("ahb", 0, 255).with_variant("Yuncore-AX880");
    let found_var = reparsed.find_board(&q_var).expect("find exact variant");
    assert_eq!(found_var.data, vec![0xbb; 16]);
    assert_eq!(found_var.name.variant.as_deref(), Some("Yuncore-AX880"));

    // Fallback when requested variant does not exist
    let q_missing_var = BoardLookupQuery::new("ahb", 0, 255).with_variant("NonExistent");
    let found_fallback = reparsed
        .find_board(&q_missing_var)
        .expect("fallback to variant-less board");
    assert_eq!(found_fallback.data, vec![0xaa; 16]);
    assert_eq!(found_fallback.name.variant, None);

    // RegDB lookup
    let q_regdb = BoardLookupQuery::new("ahb", 0, 255);
    let found_regdb = reparsed.find_regdb(&q_regdb).expect("find regdb");
    assert_eq!(found_regdb.ie_type, BoardIeType::RegDb);
    assert_eq!(found_regdb.data, vec![0xcc; 12]);

    // Hex chip/board IDs in BoardName
    let hex_name =
        BoardName::parse("bus=pci,vendor=17cb,device=1103,qmi-chip-id=0x02,qmi-board-id=0x10");
    assert_eq!(hex_name.bus.as_deref(), Some("pci"));
    assert_eq!(hex_name.qmi_chip_id, Some(2));
    assert_eq!(hex_name.qmi_board_id, Some(16));
    assert_eq!(hex_name.vendor.as_deref(), Some("17cb"));
    assert_eq!(hex_name.device.as_deref(), Some("1103"));
}

#[test]
fn fw_ie_container_roundtrip_both_magics() {
    for magic in [
        FwContainerMagic::QcomAth11kFw,
        FwContainerMagic::QcaAth11kFw,
    ] {
        let mut fw = FwContainer::new(magic);
        fw.push_u32_ie(FwIeType::Timestamp, 1_700_000_000);
        // Feature bits 0, 3, and 9 set: byte 0 = 0b0000_1001 (0x09), byte 1 = 0b0000_0010 (0x02)
        fw.push_ie(FwIeType::Features, vec![0x09, 0x02]);
        fw.push_ie(FwIeType::AmssImage, vec![1, 2, 3, 4, 5]);
        fw.push_ie(FwIeType::M3Image, vec![9, 8, 7]);
        fw.push_u32_ie(FwIeType::ApiVersion, 2);
        fw.push_u32_ie(FwIeType::WmiOpVersion, 5);
        fw.push_u32_ie(FwIeType::HttOpVersion, 3);

        let bytes = fw.pack();
        let parsed = FwContainer::parse(&bytes).expect("parse firmware-2.bin");
        assert_eq!(parsed.magic, magic);
        assert_eq!(parsed.timestamp(), Some(1_700_000_000));
        assert!(parsed.has_feature(0));
        assert!(!parsed.has_feature(1));
        assert!(parsed.has_feature(3));
        assert!(parsed.has_feature(9));
        assert_eq!(parsed.set_feature_bits(), vec![0, 3, 9]);
        assert_eq!(parsed.amss_image(), Some(&[1, 2, 3, 4, 5][..]));
        assert_eq!(parsed.m3_image(), Some(&[9, 8, 7][..]));
        assert_eq!(parsed.api_version(), Some(2));
        assert_eq!(parsed.wmi_op_version(), Some(5));
        assert_eq!(parsed.htt_op_version(), Some(3));
        assert_eq!(parsed.pack(), bytes);
    }
}

#[test]
fn synthetic_elf64_mbn_v5_split_verify_and_reassemble() {
    // Build a synthetic ELF64 LE (ARM64) with 3 program headers:
    //   seg 0: PT_NULL (ehdr + phdrs)
    //   seg 1: PT_NULL (QCOM_MDT_TYPE_HASH, MBN v5 SHA-256)
    //   seg 2: PT_LOAD (code + embedded version string)
    let phnum: u16 = 3;
    let ehsize: u16 = 64;
    let phentsize: u16 = 56;
    let b00_len = (ehsize as usize) + (phnum as usize) * (phentsize as usize);

    let seg2_payload =
        b"hello\0QC_IMAGE_VERSION_STRING=WLAN.HK.9.9.9-TEST\0OEM_IMAGE_VERSION_STRING=unit-test\0";
    let hash_seg_len = 40 + (phnum as usize) * 32; // MBN v5 header (40) + 3 * SHA-256

    let mut b00 = vec![0u8; b00_len];
    b00[0..4].copy_from_slice(&ELF_MAGIC);
    b00[4] = 2; // ELF64
    b00[5] = 1; // Little endian
    b00[6] = 1; // EV_CURRENT
    b00[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b00[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b00[20..24].copy_from_slice(&1u32.to_le_bytes());
    b00[24..32].copy_from_slice(&0x8000_0000u64.to_le_bytes()); // e_entry
    b00[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b00[52..54].copy_from_slice(&ehsize.to_le_bytes());
    b00[54..56].copy_from_slice(&phentsize.to_le_bytes());
    b00[56..58].copy_from_slice(&phnum.to_le_bytes());

    let write_phdr64 = |buf: &mut [u8],
                        idx: usize,
                        p_type: u32,
                        p_flags: u32,
                        p_offset: u64,
                        p_addr: u64,
                        p_filesz: u64,
                        p_memsz: u64| {
        let off = 64 + idx * 56;
        buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&p_addr.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&p_addr.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };

    write_phdr64(
        &mut b00,
        0,
        PT_NULL,
        QCOM_MDT_TYPE_PAGED,
        0,
        0,
        b00_len as u64,
        0,
    );
    write_phdr64(
        &mut b00,
        1,
        PT_NULL,
        QCOM_MDT_TYPE_HASH,
        0x1000,
        0x8001_0000,
        hash_seg_len as u64,
        0x1000,
    );
    write_phdr64(
        &mut b00,
        2,
        PT_LOAD,
        PF_R | PF_X,
        0x2000,
        0x8000_0000,
        seg2_payload.len() as u64,
        seg2_payload.len() as u64,
    );

    // Build MBN v5 hash segment
    let mut b01 = Vec::with_capacity(hash_seg_len);
    b01.extend_from_slice(&12u32.to_le_bytes()); // image_id
    b01.extend_from_slice(&5u32.to_le_bytes()); // header_vsn = 5
    b01.extend_from_slice(&0u32.to_le_bytes()); // qti_sig_size
    b01.extend_from_slice(&0u32.to_le_bytes()); // qti_cert_chain_size
    b01.extend_from_slice(&((phnum as u32) * 32).to_le_bytes()); // image_size
    b01.extend_from_slice(&((phnum as u32) * 32).to_le_bytes()); // code_size
    b01.extend_from_slice(&0u32.to_le_bytes()); // sig_ptr
    b01.extend_from_slice(&0u32.to_le_bytes()); // sig_size
    b01.extend_from_slice(&0u32.to_le_bytes()); // cert_chain_ptr
    b01.extend_from_slice(&0u32.to_le_bytes()); // cert_chain_size
    b01.extend_from_slice(&HashAlgorithm::Sha256.digest(&b00));
    b01.extend_from_slice(&[0u8; 32]); // hash segment slot is zero
    b01.extend_from_slice(&HashAlgorithm::Sha256.digest(seg2_payload));

    let mut mdt = Vec::new();
    mdt.extend_from_slice(&b00);
    mdt.extend_from_slice(&b01);

    let split = SplitFirmware::from_parts(&mdt, &[Some(&b00), Some(&b01), Some(seg2_payload)])
        .expect("parse synthetic ELF64 MBN v5");
    assert_eq!(split.mdt.elf.header.class, ElfClass::Elf64);
    assert_eq!(split.mdt.elf.header.machine, ElfMachine::Aarch64);
    assert_eq!(
        split.mdt.elf.program_headers[1].qcom_segment_type(),
        QcomSegmentType::Hash
    );

    let report = split.verify_hashes().expect("verify synthetic hashes");
    assert_eq!(report.mbn_version, 5);
    assert_eq!(report.image_id, 12);
    assert_eq!(report.algorithm, HashAlgorithm::Sha256);
    assert_eq!(report.verified_segments, 2);
    assert_eq!(report.skipped_segments, 1);
    assert_eq!(
        report.per_segment[1].outcome,
        SegmentHashOutcome::SkippedZeroHash
    );

    let elf = split.reassemble_elf().expect("reassemble ELF64");
    assert_eq!(elf.len(), 0x2000 + seg2_payload.len());
    assert_eq!(&elf[0..b00.len()], b00.as_slice());
    assert_eq!(&elf[0x1000..0x1000 + b01.len()], b01.as_slice());
    assert_eq!(&elf[0x2000..], seg2_payload);

    let versions = extract_version_strings(&elf);
    assert_eq!(
        versions.qc_image_version.as_deref(),
        Some("WLAN.HK.9.9.9-TEST")
    );
    assert_eq!(versions.oem_image_version.as_deref(), Some("unit-test"));
    assert_eq!(versions.wlan_versions, vec!["WLAN.HK.9.9.9-TEST"]);

    // Tampering with segment 2 must trigger HashMismatch (never panic)
    let mut bad_seg2 = seg2_payload.to_vec();
    bad_seg2[0] ^= 0xff;
    let bad_split = SplitFirmware::from_parts(&mdt, &[Some(&b00), Some(&b01), Some(&bad_seg2)])
        .expect("parse tampered split");
    let err = bad_split
        .verify_hashes()
        .expect_err("tampered segment must fail hash verification");
    assert!(matches!(
        err,
        FormatError::HashMismatch {
            segment_index: 2,
            ..
        }
    ));
}

#[test]
fn malformed_and_truncated_inputs_return_errors_without_panicking() {
    // Empty and truncated inputs across all parsers
    assert!(matches!(
        BoardContainer::parse(&[]),
        Err(FormatError::UnexpectedEof { .. })
    ));
    assert!(matches!(
        BoardContainer::parse(b"NOT-A-BOARD-MAGIC-00"),
        Err(FormatError::InvalidMagic { .. })
    ));
    assert!(matches!(
        FwContainer::parse(&[]),
        Err(FormatError::UnexpectedEof { .. })
    ));
    assert!(matches!(
        FwContainer::parse(b"INVALID-FW-MAGIC"),
        Err(FormatError::InvalidMagic { .. })
    ));
    assert!(matches!(
        ElfImage::parse(&[0x7f, b'E', b'L']),
        Err(FormatError::UnexpectedEof { .. })
    ));
    assert!(matches!(
        ElfImage::parse(&[0u8; 64]),
        Err(FormatError::InvalidMagic { .. })
    ));
    assert!(matches!(
        MbnHashSegment::parse(&[0u8; 10]),
        Err(FormatError::UnexpectedEof { .. })
    ));
    // Unsupported MBN version 99
    let mut bad_mbn = [0u8; 40];
    bad_mbn[4..8].copy_from_slice(&99u32.to_le_bytes());
    assert!(matches!(
        MbnHashSegment::parse(&bad_mbn),
        Err(FormatError::UnsupportedVersion { version: 99, .. })
    ));
}
