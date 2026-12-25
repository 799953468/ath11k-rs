use std::path::{Path, PathBuf};
use std::process::Command;

use ath11k_format::{ElfImage, FwContainer, FwContainerMagic, FwIeType};

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ath11k-fw"))
}

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn fw_dir_ipq8074() -> PathBuf {
    workspace_root().join("firmware_blobs/IPQ8074/hw2.0")
}

fn fw_dir_ipq6018() -> PathBuf {
    workspace_root().join("firmware_blobs/IPQ6018/hw1.0")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    let pid = std::process::id();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.push(format!("ath11k_cli_test_{}_{}_{}", label, pid, unique));
    if dir.exists() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(cli_bin())
        .args(args)
        .output()
        .expect("failed to execute ath11k-fw binary")
}

fn assert_success(output: &std::process::Output, context: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "{} failed (exit={:?})\n--- stdout ---\n{}\n--- stderr ---\n{}",
        context,
        output.status.code(),
        stdout,
        stderr
    );
    stdout
}

#[test]
fn inspect_ipq8074_and_ipq6018_directories_and_files() {
    let dir8074 = fw_dir_ipq8074();
    let out8074 = assert_success(
        &run_cli(&["inspect", dir8074.to_str().expect("utf8 path")]),
        "inspect IPQ8074 dir",
    );
    assert!(out8074.contains("11 board(s)"));
    assert!(out8074.contains("Hexagon(164)"));
    assert!(out8074.contains("I386(3)"));
    assert!(out8074.contains("MBN header    : v3"));
    assert!(out8074.contains("SHA-256"));
    assert!(out8074.contains("WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1"));
    assert!(out8074.contains("variant=Yuncore-AX880"));

    let dir6018 = fw_dir_ipq6018();
    let out6018 = assert_success(
        &run_cli(&["inspect", dir6018.to_str().expect("utf8 path")]),
        "inspect IPQ6018 dir",
    );
    assert!(out6018.contains("12 board(s)"));
    assert!(out6018.contains("Hexagon(164)"));
    assert!(out6018.contains("MBN header    : v6"));
    assert!(out6018.contains("SHA-384"));
    assert!(out6018.contains("oem_sig=256 B"));
    assert!(out6018.contains("oem_cert=6144 B"));
    assert!(out6018.contains("WLAN.HK.2.7.0.1-02409-QCAHKSWPL_SILICONZ-1"));
}

#[test]
fn verify_ipq8074_and_ipq6018_directories_pass() {
    let dir8074 = fw_dir_ipq8074();
    let out8074 = assert_success(
        &run_cli(&["verify", dir8074.to_str().expect("utf8 path")]),
        "verify IPQ8074 dir",
    );
    assert!(out8074.contains("byte-exact round-trip (1442536 bytes)"));
    assert!(out8074.contains("MBN v3 SHA-256, verified 7/9 segment(s)"));
    assert!(out8074.contains("MBN v3 SHA-256, verified 2/3 segment(s)"));

    let dir6018 = fw_dir_ipq6018();
    let out6018 = assert_success(
        &run_cli(&["verify", dir6018.to_str().expect("utf8 path")]),
        "verify IPQ6018 dir",
    );
    assert!(out6018.contains("byte-exact round-trip (787208 bytes)"));
    assert!(out6018.contains("MBN v6 SHA-384, verified 7/9 segment(s)"));
    assert!(out6018.contains("MBN v6 SHA-384, verified 2/3 segment(s)"));
}

#[test]
fn verify_detects_tampered_segment_and_exits_nonzero() {
    let temp = make_temp_dir("tamper");
    let src_dir = fw_dir_ipq8074();

    for name in ["m3_fw.mdt", "m3_fw.b00", "m3_fw.b01", "m3_fw.b02"] {
        std::fs::copy(src_dir.join(name), temp.join(name)).expect("copy m3 files");
    }

    // Flip one byte in m3_fw.b02
    let b02_path = temp.join("m3_fw.b02");
    let mut bytes = std::fs::read(&b02_path).expect("read b02");
    bytes[128] ^= 0x55;
    std::fs::write(&b02_path, bytes).expect("write tampered b02");

    let mdt_path = temp.join("m3_fw.mdt");
    let output = run_cli(&["verify", mdt_path.to_str().expect("utf8 path")]);
    assert!(
        !output.status.success(),
        "verify should fail on tampered segment"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("verification failed") || stderr.contains("hash"),
        "expected hash failure message, got: {}",
        stderr
    );

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn unpack_and_pack_board_byte_exact_ipq8074_and_ipq6018() {
    for (label, fw_dir) in [("ipq8074", fw_dir_ipq8074()), ("ipq6018", fw_dir_ipq6018())] {
        let temp = make_temp_dir(&format!("roundtrip_{}", label));
        let unpack_dir = temp.join("unpacked");
        let repacked_board = temp.join("repacked-board-2.bin");

        let _ = assert_success(
            &run_cli(&[
                "unpack",
                fw_dir.to_str().expect("utf8"),
                "--out",
                unpack_dir.to_str().expect("utf8"),
            ]),
            &format!("unpack {}", label),
        );

        // Verify unpacked artifacts exist
        assert!(unpack_dir.join("summary.json").is_file());
        assert!(unpack_dir.join("board/board-manifest.json").is_file());
        assert!(unpack_dir.join("q6_fw/q6_fw.elf").is_file());
        assert!(unpack_dir.join("q6_fw/q6_fw.mbn.json").is_file());
        assert!(unpack_dir.join("m3_fw/m3_fw.elf").is_file());
        assert!(unpack_dir.join("m3_fw/m3_fw.mbn.json").is_file());

        // Verify reassembled ELFs parse cleanly
        let q6_elf_bytes = std::fs::read(unpack_dir.join("q6_fw/q6_fw.elf")).expect("read q6 elf");
        let q6_elf = ElfImage::parse(&q6_elf_bytes).expect("parse reassembled q6 elf");
        assert_eq!(q6_elf.header.phnum, 9);

        let m3_elf_bytes = std::fs::read(unpack_dir.join("m3_fw/m3_fw.elf")).expect("read m3 elf");
        let m3_elf = ElfImage::parse(&m3_elf_bytes).expect("parse reassembled m3 elf");
        assert_eq!(m3_elf.header.phnum, 3);

        // For IPQ6018 MBN v6 signed images, check extracted signature and cert chain files
        if label == "ipq6018" {
            assert!(unpack_dir.join("q6_fw/q6_fw.oem_sig.bin").is_file());
            assert!(unpack_dir.join("q6_fw/q6_fw.oem_cert_chain.der").is_file());
            assert!(unpack_dir.join("q6_fw/q6_fw.oem_metadata.bin").is_file());
            assert!(unpack_dir.join("m3_fw/m3_fw.oem_sig.bin").is_file());
            assert!(unpack_dir.join("m3_fw/m3_fw.oem_cert_chain.der").is_file());
        }

        // Pack board back from manifest and assert byte-exact equality with original board-2.bin
        let board_dir = unpack_dir.join("board");
        let _ = assert_success(
            &run_cli(&[
                "pack-board",
                "--in",
                board_dir.to_str().expect("utf8"),
                "--out",
                repacked_board.to_str().expect("utf8"),
            ]),
            &format!("pack-board {}", label),
        );

        let original_bytes =
            std::fs::read(fw_dir.join("board-2.bin")).expect("read original board");
        let repacked_bytes = std::fs::read(&repacked_board).expect("read repacked board");
        assert_eq!(
            original_bytes.len(),
            repacked_bytes.len(),
            "repacked board-2.bin size mismatch for {}",
            label
        );
        assert_eq!(
            original_bytes, repacked_bytes,
            "repacked board-2.bin is not byte-identical for {}",
            label
        );

        let _ = std::fs::remove_dir_all(&temp);
    }
}

#[test]
fn inspect_verify_unpack_synthetic_firmware_2_bin() {
    let temp = make_temp_dir("fw2bin");
    let fw2_path = temp.join("firmware-2.bin");
    let unpack_dir = temp.join("fw2_unpacked");

    let mut container = FwContainer::new(FwContainerMagic::QcomAth11kFw);
    container.push_u32_ie(FwIeType::Timestamp, 1_700_000_000);
    container.push_ie(FwIeType::Features, vec![0x05, 0x00, 0x00, 0x00]);
    container.push_u32_ie(FwIeType::ApiVersion, 2);
    container.push_ie(FwIeType::AmssImage, vec![0xAA; 64]);
    container.push_ie(FwIeType::M3Image, vec![0xBB; 32]);
    std::fs::write(&fw2_path, container.pack()).expect("write synthetic firmware-2.bin");

    let inspect_out = assert_success(
        &run_cli(&["inspect", fw2_path.to_str().expect("utf8")]),
        "inspect firmware-2.bin",
    );
    assert!(inspect_out.contains("QCOM-ATH11K-FW"));
    assert!(inspect_out.contains("TIMESTAMP(0)"));
    assert!(inspect_out.contains("AMSS_IMAGE(2)"));

    let verify_out = assert_success(
        &run_cli(&["verify", fw2_path.to_str().expect("utf8")]),
        "verify firmware-2.bin",
    );
    assert!(verify_out.contains("byte-exact round-trip"));

    let _ = assert_success(
        &run_cli(&[
            "unpack",
            fw2_path.to_str().expect("utf8"),
            "--out",
            unpack_dir.to_str().expect("utf8"),
        ]),
        "unpack firmware-2.bin",
    );
    assert!(unpack_dir.join("firmware-manifest.json").is_file());
    assert!(unpack_dir.join("ie_003_id2.bin").is_file());

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn boot_sim_ipq8074_default_and_variant_board() {
    let dir8074 = fw_dir_ipq8074();

    // Default board ID (0x292 = 658)
    let out_default = assert_success(
        &run_cli(&[
            "boot-sim",
            "--target",
            "ipq8074",
            "--fw-dir",
            dir8074.to_str().expect("utf8"),
        ]),
        "boot-sim ipq8074 default",
    );
    assert!(out_default.contains("Final Boot Stage    : MissionMode"));
    assert!(out_default.contains("WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1"));
    assert!(out_default.contains("qmi-board-id=658"));
    assert!(out_default.contains("131072 bytes in 22 chunk(s)"));
    assert!(out_default.contains("Pdevs Discovered  : 3"));
    assert!(out_default.contains("submitted=8, wbm_tx_comp=8, reo_rx_verified=8"));

    // Specific variant board ID (255, variant=Yuncore-AX880)
    let out_variant = assert_success(
        &run_cli(&[
            "boot-sim",
            "--target",
            "ipq8074",
            "--fw-dir",
            dir8074.to_str().expect("utf8"),
            "--board-id",
            "255",
            "--variant",
            "Yuncore-AX880",
        ]),
        "boot-sim ipq8074 variant",
    );
    assert!(out_variant.contains("bus=ahb,qmi-chip-id=0,qmi-board-id=255,variant=Yuncore-AX880"));
    assert!(out_variant.contains("Final Boot Stage    : MissionMode"));
}

#[test]
fn boot_sim_ipq6018_default_and_explicit_board() {
    let dir6018 = fw_dir_ipq6018();

    let out_default = assert_success(
        &run_cli(&[
            "boot-sim",
            "--target",
            "ipq6018",
            "--fw-dir",
            dir6018.to_str().expect("utf8"),
        ]),
        "boot-sim ipq6018 default",
    );
    assert!(out_default.contains("Final Boot Stage    : MissionMode"));
    assert!(out_default.contains("WLAN.HK.2.7.0.1-02409-QCAHKSWPL_SILICONZ-1"));
    assert!(out_default.contains("MBN v6 SHA-384"));
    assert!(out_default.contains("qmi-board-id=32"));
    assert!(out_default.contains("65536 bytes in 11 chunk(s)"));
    assert!(out_default.contains("Pdevs Discovered  : 2"));
    assert!(out_default.contains("submitted=8, wbm_tx_comp=8, reo_rx_verified=8"));

    // Hex board-id argument (0x31 = 49)
    let out_hex = assert_success(
        &run_cli(&[
            "boot-sim",
            "--target",
            "ipq6018",
            "--fw-dir",
            dir6018.to_str().expect("utf8"),
            "--board-id",
            "0x31",
        ]),
        "boot-sim ipq6018 hex board-id",
    );
    assert!(out_hex.contains("qmi-board-id=49"));
    assert!(Path::new(dir6018.as_os_str()).is_dir());
}

#[test]
fn pack_mdt_cli_roundtrips_real_ipq8074_and_ipq6018_and_passes_verify() {
    let temp = make_temp_dir("pack_mdt_cli");

    // 1. Pack real unpacked IPQ8074 q6_fw.elf and real m3_fw.b02 into temp/ipq8074
    let out8074 = temp.join("ipq8074");
    let q6_elf_8074 = workspace_root().join("unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf");
    let m3_b02_8074 = fw_dir_ipq8074().join("m3_fw.b02");

    let q6_out = assert_success(
        &run_cli(&[
            "pack-mdt",
            "--mode",
            "elf",
            "--input",
            q6_elf_8074.to_str().expect("utf8"),
            "--out",
            out8074.to_str().expect("utf8"),
            "--stem",
            "q6_fw",
            "--target",
            "ipq8074",
        ]),
        "pack-mdt ipq8074 q6_fw",
    );
    assert!(q6_out.contains("MBN Format    : v3 (SHA-256)"));
    assert!(q6_out.contains("Self-Verify   : PASS (7/9 segment(s) verified, 2 skipped)"));
    assert!(!out8074.join("q6_fw.b06").exists());

    let m3_out = assert_success(
        &run_cli(&[
            "pack-mdt",
            "--mode",
            "m3-flat",
            "--input",
            m3_b02_8074.to_str().expect("utf8"),
            "--out",
            out8074.to_str().expect("utf8"),
            "--stem",
            "m3_fw",
            "--target",
            "ipq8074",
        ]),
        "pack-mdt ipq8074 m3_fw",
    );
    assert!(m3_out.contains("Self-Verify   : PASS (2/3 segment(s) verified, 1 skipped)"));

    // Confirm `ath11k-fw verify` passes on the freshly packed directory
    let verify8074 = assert_success(
        &run_cli(&["verify", out8074.to_str().expect("utf8")]),
        "verify packed ipq8074 dir",
    );
    assert!(verify8074.contains("MBN v3 SHA-256, verified 7/9 segment(s)"));
    assert!(verify8074.contains("MBN v3 SHA-256, verified 2/3 segment(s)"));

    // Confirm byte-exact match against original IPQ8074 .mdt and .flist
    assert_eq!(
        std::fs::read(out8074.join("q6_fw.mdt")).expect("read packed q6_fw.mdt"),
        std::fs::read(fw_dir_ipq8074().join("q6_fw.mdt")).expect("read orig q6_fw.mdt")
    );
    assert_eq!(
        std::fs::read(out8074.join("m3_fw.mdt")).expect("read packed m3_fw.mdt"),
        std::fs::read(fw_dir_ipq8074().join("m3_fw.mdt")).expect("read orig m3_fw.mdt")
    );
    assert_eq!(
        std::fs::read_to_string(out8074.join("q6_fw.flist")).expect("read packed flist"),
        std::fs::read_to_string(fw_dir_ipq8074().join("q6_fw.flist")).expect("read orig flist")
    );

    // 2. Pack IPQ6018 q6_fw.elf in MBN v6 signed mode (using extracted sig/cert/metadata)
    //    and unsigned MBN v6 mode with an ELF input auto-extracted in --mode m3-flat!
    let out6018 = temp.join("ipq6018");
    let q6_elf_6018 = workspace_root().join("unpacked/IPQ6018/hw1.0/q6_fw/q6_fw.elf");
    let q6_sig_6018 = workspace_root().join("unpacked/IPQ6018/hw1.0/q6_fw/q6_fw.oem_sig.bin");
    let q6_cert_6018 =
        workspace_root().join("unpacked/IPQ6018/hw1.0/q6_fw/q6_fw.oem_cert_chain.der");
    let q6_meta_6018 = workspace_root().join("unpacked/IPQ6018/hw1.0/q6_fw/q6_fw.oem_metadata.bin");

    let q6_6018_out = assert_success(
        &run_cli(&[
            "pack-mdt",
            "--mode",
            "elf",
            "--input",
            q6_elf_6018.to_str().expect("utf8"),
            "--out",
            out6018.to_str().expect("utf8"),
            "--stem",
            "q6_fw",
            "--target",
            "ipq6018",
            "--mbn",
            "v6",
            "--sig",
            q6_sig_6018.to_str().expect("utf8"),
            "--cert",
            q6_cert_6018.to_str().expect("utf8"),
            "--metadata",
            q6_meta_6018.to_str().expect("utf8"),
        ]),
        "pack-mdt ipq6018 q6_fw signed",
    );
    assert!(q6_6018_out.contains("MBN Format    : v6 (SHA-384)"));
    assert_eq!(
        std::fs::read(out6018.join("q6_fw.mdt")).expect("read packed ipq6018 q6_fw.mdt"),
        std::fs::read(fw_dir_ipq6018().join("q6_fw.mdt")).expect("read orig ipq6018 q6_fw.mdt")
    );

    // Create a minimal synthetic ARM ELF32 at vaddr 0x0 and test auto-extract in --mode m3-flat
    let synth_elf_path = temp.join("synth_m3.elf");
    let mut synth_elf = Vec::new();
    synth_elf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    synth_elf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    synth_elf.extend_from_slice(&40u16.to_le_bytes()); // EM_ARM
    synth_elf.extend_from_slice(&1u32.to_le_bytes());
    synth_elf.extend_from_slice(&0x0000_0401u32.to_le_bytes());
    synth_elf.extend_from_slice(&52u32.to_le_bytes());
    synth_elf.extend_from_slice(&0u32.to_le_bytes());
    synth_elf.extend_from_slice(&0x0500_0200u32.to_le_bytes());
    synth_elf.extend_from_slice(&52u16.to_le_bytes());
    synth_elf.extend_from_slice(&32u16.to_le_bytes());
    synth_elf.extend_from_slice(&1u16.to_le_bytes());
    synth_elf.extend_from_slice(&[0u8; 6]);
    for word in [1u32, 0x100, 0x0, 0x0, 16, 16, 5, 0x100] {
        synth_elf.extend_from_slice(&word.to_le_bytes());
    }
    synth_elf.resize(0x100, 0);
    synth_elf.extend_from_slice(&[0xAAu8; 16]);
    std::fs::write(&synth_elf_path, &synth_elf).expect("write synth ARM ELF");

    let m3_6018_out = assert_success(
        &run_cli(&[
            "pack-mdt",
            "--mode",
            "m3-flat",
            "--input",
            synth_elf_path.to_str().expect("utf8"),
            "--out",
            out6018.to_str().expect("utf8"),
            "--stem",
            "m3_fw",
            "--target",
            "ipq6018",
            "--entry",
            "0x401",
            "--ddr-addr",
            "0x4ab00000",
            "--pad-size",
            "0x48000",
        ]),
        "pack-mdt ipq6018 m3_fw auto-extract ELF",
    );
    assert!(m3_6018_out.contains("m3-flat (auto-extracted from ELF32)"));
    assert_eq!(
        std::fs::read(out6018.join("m3_fw.b02"))
            .expect("read m3_fw.b02")
            .len(),
        0x48000
    );

    let verify6018 = assert_success(
        &run_cli(&["verify", out6018.to_str().expect("utf8")]),
        "verify packed ipq6018 dir",
    );
    assert!(verify6018.contains("MBN v6 SHA-384, verified 7/9 segment(s)"));
    assert!(verify6018.contains("MBN v6 SHA-384, verified 2/3 segment(s)"));

    let _ = std::fs::remove_dir_all(&temp);
}
