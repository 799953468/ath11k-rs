//! Binary Safety Audit for packed `dist/IPQ8074/hw2.0/` and `dist/IPQ6018/hw1.0/`
//! firmware packages (`q6_fw.mdt`, `m3_fw.mdt`, and `board-2.bin`).
//!
//! Verifies:
//! 1. MBN v3 SHA-256 (IPQ8074) and MBN v6 SHA-384 (IPQ6018) segment hash integrity.
//! 2. ELF `PT_LOAD` physical/virtual address bounds and zero overlap with Q6 DMA pools
//!    (`0x4b90_0000..=0x4b9f_ffff`) or CALDB (`0x4ba0_0000..=0x4bdf_ffff`).
//! 3. All `board-2.bin` embedded BDFs parse cleanly and satisfy `XOR16 == 0xFFFF`.

use std::path::Path;

use ath11k_format::fs::{load_board_container, load_split_firmware};
use ath11k_format::{ElfMachine, HashAlgorithm, PT_LOAD};
use ath11k_wcss_hw::bdf::BdfImage;

use crate::wcss_bus::{PDMEM_SIZE, TZ_LOCKED_ELF_DDR_END, TZ_LOCKED_ELF_DDR_START};
use crate::{SimError, SimResult};

/// Q6 runtime DMA / CE / HWSCH / RXDMA scratch DDR range on IPQ8074 (`0x4b90_0000..=0x4b9f_ffff`).
pub const IPQ8074_DMA_SCRATCH_START: u32 = 0x4b90_0000;
pub const IPQ8074_DMA_SCRATCH_END: u32 = 0x4b9f_ffff;

/// Q6 CALDB DDR range on IPQ8074 (`0x4ba0_0000..=0x4bdf_ffff`).
pub const IPQ8074_CALDB_START: u32 = 0x4ba0_0000;
pub const IPQ8074_CALDB_END: u32 = 0x4bdf_ffff;

/// IPQ6018 Q6 ELF base and allowed upper bound (`0x4ac0_0000..=0x4b4f_ffff`).
pub const IPQ6018_ELF_DDR_START: u32 = 0x4ac0_0000;
pub const IPQ6018_ELF_DDR_END: u32 = 0x4b4f_ffff;

/// Summary report produced by auditing a single target `dist/<soc>/<hw>/` directory.
#[derive(Debug, Clone)]
pub struct DistAuditReport {
    pub target_name: &'static str,
    pub q6_entry: u32,
    pub q6_mbn_version: u32,
    pub q6_hash_alg: HashAlgorithm,
    pub q6_verified_segments: usize,
    pub q6_pt_load_min_paddr: u32,
    pub q6_pt_load_max_paddr: u32,
    pub m3_entry: u32,
    pub m3_mbn_version: u32,
    pub m3_verified_segments: usize,
    pub m3_image_size_bytes: u32,
    pub board_count: usize,
    pub bdf_xor16_verified_count: usize,
}

fn ranges_overlap(a_start: u32, a_end_incl: u32, b_start: u32, b_end_incl: u32) -> bool {
    a_start <= b_end_incl && b_start <= a_end_incl
}

struct TargetAuditSpec {
    target_name: &'static str,
    expected_q6_entry: u32,
    expected_mbn_ver: u32,
    expected_alg: HashAlgorithm,
    allowed_q6_start: u32,
    allowed_q6_end: u32,
    check_ipq8074_dma_collision: bool,
}

fn audit_target_dist(dist_dir: &Path, spec: &TargetAuditSpec) -> SimResult<DistAuditReport> {
    let target_name = spec.target_name;
    let expected_q6_entry = spec.expected_q6_entry;
    let expected_mbn_ver = spec.expected_mbn_ver;
    let expected_alg = spec.expected_alg;
    let allowed_q6_start = spec.allowed_q6_start;
    let allowed_q6_end = spec.allowed_q6_end;
    let check_ipq8074_dma_collision = spec.check_ipq8074_dma_collision;
    // 1. Audit `q6_fw.mdt` + `.b00..`
    let q6_path = dist_dir.join("q6_fw.mdt");
    let q6_fw = load_split_firmware(&q6_path)?;
    if q6_fw.mdt.elf.header.machine != ElfMachine::Hexagon {
        return Err(SimError::Protocol {
            context: "q6_fw ELF machine",
            detail: format!(
                "{target_name}: expected Hexagon ELF, got {:?}",
                q6_fw.mdt.elf.header.machine
            ),
        });
    }
    let q6_entry = q6_fw.mdt.elf.header.entry as u32;
    if q6_entry != expected_q6_entry {
        return Err(SimError::Protocol {
            context: "q6_fw ELF entry",
            detail: format!(
                "{target_name}: expected entry 0x{expected_q6_entry:08x}, got 0x{q6_entry:08x}"
            ),
        });
    }

    let q6_hash_report = q6_fw.verify_hashes()?;
    if q6_hash_report.mbn_version != expected_mbn_ver || q6_hash_report.algorithm != expected_alg {
        return Err(SimError::Protocol {
            context: "q6_fw MBN version/algorithm",
            detail: format!(
                "{target_name}: expected MBN v{expected_mbn_ver} ({expected_alg:?}), got v{} ({:?})",
                q6_hash_report.mbn_version, q6_hash_report.algorithm
            ),
        });
    }

    let mut min_paddr = u32::MAX;
    let mut max_paddr = 0u32;
    let mut pt_load_count = 0usize;

    for phdr in &q6_fw.mdt.elf.program_headers {
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }
        pt_load_count += 1;
        let seg_start = phdr.p_paddr as u32;
        let seg_end_incl = seg_start
            .saturating_add(phdr.p_memsz as u32)
            .saturating_sub(1);

        if seg_start < min_paddr {
            min_paddr = seg_start;
        }
        if seg_end_incl > max_paddr {
            max_paddr = seg_end_incl;
        }

        if seg_start < allowed_q6_start || seg_end_incl > allowed_q6_end {
            return Err(SimError::Protocol {
                context: "q6_fw PT_LOAD bounds",
                detail: format!(
                    "{target_name}: PT_LOAD 0x{seg_start:08x}..=0x{seg_end_incl:08x} outside allowed 0x{allowed_q6_start:08x}..=0x{allowed_q6_end:08x}"
                ),
            });
        }

        if check_ipq8074_dma_collision {
            if ranges_overlap(
                seg_start,
                seg_end_incl,
                IPQ8074_DMA_SCRATCH_START,
                IPQ8074_DMA_SCRATCH_END,
            ) {
                return Err(SimError::Protocol {
                    context: "q6_fw TZ-XPU / DMA collision",
                    detail: format!(
                        "{target_name}: PT_LOAD 0x{seg_start:08x}..=0x{seg_end_incl:08x} overlaps Q6 DMA scratch 0x{IPQ8074_DMA_SCRATCH_START:08x}..=0x{IPQ8074_DMA_SCRATCH_END:08x}"
                    ),
                });
            }
            if ranges_overlap(
                seg_start,
                seg_end_incl,
                IPQ8074_CALDB_START,
                IPQ8074_CALDB_END,
            ) {
                return Err(SimError::Protocol {
                    context: "q6_fw TZ-XPU / CALDB collision",
                    detail: format!(
                        "{target_name}: PT_LOAD 0x{seg_start:08x}..=0x{seg_end_incl:08x} overlaps CALDB 0x{IPQ8074_CALDB_START:08x}..=0x{IPQ8074_CALDB_END:08x}"
                    ),
                });
            }
        }
    }

    if pt_load_count == 0 {
        return Err(SimError::Protocol {
            context: "q6_fw PT_LOAD",
            detail: format!("{target_name}: no PT_LOAD segments found"),
        });
    }

    // 2. Audit `m3_fw.mdt` + `.b00..`
    let m3_path = dist_dir.join("m3_fw.mdt");
    let m3_fw = load_split_firmware(&m3_path)?;
    let m3_entry = m3_fw.mdt.elf.header.entry as u32;
    let m3_hash_report = m3_fw.verify_hashes()?;
    if m3_hash_report.mbn_version != expected_mbn_ver || m3_hash_report.algorithm != expected_alg {
        return Err(SimError::Protocol {
            context: "m3_fw MBN version/algorithm",
            detail: format!(
                "{target_name}: expected MBN v{expected_mbn_ver} ({expected_alg:?}), got v{} ({:?})",
                m3_hash_report.mbn_version, m3_hash_report.algorithm
            ),
        });
    }

    let mut m3_image_size_bytes = 0u32;
    for phdr in &m3_fw.mdt.elf.program_headers {
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }
        let seg_size = phdr.p_memsz as u32;
        if seg_size > m3_image_size_bytes {
            m3_image_size_bytes = seg_size;
        }
        if seg_size > (PDMEM_SIZE as u32) {
            return Err(SimError::Protocol {
                context: "m3_fw PDMEM bounds",
                detail: format!(
                    "{target_name}: m3 PT_LOAD size 0x{seg_size:08x} exceeds 512 KiB PDMEM (0x{PDMEM_SIZE:08x})"
                ),
            });
        }
        if check_ipq8074_dma_collision {
            let seg_start = phdr.p_paddr as u32;
            let seg_end_incl = seg_start.saturating_add(seg_size).saturating_sub(1);
            if ranges_overlap(
                seg_start,
                seg_end_incl,
                TZ_LOCKED_ELF_DDR_START,
                TZ_LOCKED_ELF_DDR_END,
            ) {
                return Err(SimError::Protocol {
                    context: "m3_fw TZ-XPU collision",
                    detail: format!(
                        "{target_name}: m3 PT_LOAD 0x{seg_start:08x}..=0x{seg_end_incl:08x} overlaps Q6 ELF DDR"
                    ),
                });
            }
            if ranges_overlap(
                seg_start,
                seg_end_incl,
                IPQ8074_DMA_SCRATCH_START,
                IPQ8074_DMA_SCRATCH_END,
            ) {
                return Err(SimError::Protocol {
                    context: "m3_fw DMA collision",
                    detail: format!(
                        "{target_name}: m3 PT_LOAD 0x{seg_start:08x}..=0x{seg_end_incl:08x} overlaps Q6 DMA scratch"
                    ),
                });
            }
        }
    }

    // 3. Audit `board-2.bin` container & every embedded BDF `XOR16 == 0xFFFF`.
    let board_path = dist_dir.join("board-2.bin");
    let container = load_board_container(&board_path)?;
    let boards = container.boards();
    if boards.is_empty() {
        return Err(SimError::Protocol {
            context: "board-2.bin",
            detail: format!("{target_name}: board-2.bin contains zero board entries"),
        });
    }

    let mut bdf_ok = 0usize;
    for entry in &boards {
        let _parsed = BdfImage::parse(&entry.data)?;
        bdf_ok += 1;
    }

    Ok(DistAuditReport {
        target_name,
        q6_entry,
        q6_mbn_version: q6_hash_report.mbn_version,
        q6_hash_alg: q6_hash_report.algorithm,
        q6_verified_segments: q6_hash_report.verified_segments,
        q6_pt_load_min_paddr: min_paddr,
        q6_pt_load_max_paddr: max_paddr,
        m3_entry,
        m3_mbn_version: m3_hash_report.mbn_version,
        m3_verified_segments: m3_hash_report.verified_segments,
        m3_image_size_bytes,
        board_count: boards.len(),
        bdf_xor16_verified_count: bdf_ok,
    })
}

/// Audit `dist/IPQ8074/hw2.0/` for MBN v3 SHA-256 validity, ELF `PT_LOAD` bounds inside
/// `0x4b10_0000..=0x4b89_ffff`, zero TZ-XPU / DMA collisions, and BDF `XOR16 == 0xFFFF`.
pub fn audit_ipq8074_dist(workspace_root: &Path) -> SimResult<DistAuditReport> {
    let dir = workspace_root.join("dist").join("IPQ8074").join("hw2.0");
    audit_target_dist(
        &dir,
        &TargetAuditSpec {
            target_name: "IPQ8074/hw2.0",
            expected_q6_entry: 0x4b10_0000,
            expected_mbn_ver: 3,
            expected_alg: HashAlgorithm::Sha256,
            allowed_q6_start: TZ_LOCKED_ELF_DDR_START,
            allowed_q6_end: TZ_LOCKED_ELF_DDR_END,
            check_ipq8074_dma_collision: true,
        },
    )
}

/// Audit `dist/IPQ6018/hw1.0/` for MBN v6 SHA-384 validity, ELF `PT_LOAD` bounds,
/// M3 PDMEM bounds, and BDF `XOR16 == 0xFFFF`.
pub fn audit_ipq6018_dist(workspace_root: &Path) -> SimResult<DistAuditReport> {
    let dir = workspace_root.join("dist").join("IPQ6018").join("hw1.0");
    audit_target_dist(
        &dir,
        &TargetAuditSpec {
            target_name: "IPQ6018/hw1.0",
            expected_q6_entry: 0x4ac0_0000,
            expected_mbn_ver: 6,
            expected_alg: HashAlgorithm::Sha384,
            allowed_q6_start: IPQ6018_ELF_DDR_START,
            allowed_q6_end: IPQ6018_ELF_DDR_END,
            check_ipq8074_dma_collision: false,
        },
    )
}
