use std::path::{Path, PathBuf};

use ath11k_format::fs::{extract_flat_binary_from_elf, write_split_firmware};
use ath11k_format::{
    pack_elf_to_mdt, pack_m3_flat_to_mdt, MbnVersionSpec, MdtPackConfig,
    DEFAULT_MBN_V6_OEM_METADATA_LEN, ELF_MAGIC, IPQ6018_FLIST_PREFIX, IPQ8074_FLIST_PREFIX,
};
use ath11k_ipq_fw::HardwareTarget;

use crate::error::{CliError, CliResult};

/// Packing mode for `ath11k-fw pack-mdt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackMdtMode {
    /// Pack a standard ELF32 firmware image (e.g. `q6_fw.elf`) directly into split MDT/MBN segments.
    Elf,
    /// Pack a flat Cortex-M3 SRAM image (or auto-extract from an ARM ELF32) into Qualcomm's `m3_fw` layout.
    M3Flat,
}

/// Requested MBN format version for `ath11k-fw pack-mdt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackMbnVersion {
    V3,
    V6,
}

/// All parsed options for `ath11k-fw pack-mdt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackMdtArgs {
    pub mode: PackMdtMode,
    pub input: PathBuf,
    pub out_dir: PathBuf,
    pub stem: String,
    pub target: HardwareTarget,
    pub mbn: Option<PackMbnVersion>,
    pub entry: Option<u32>,
    pub ddr_addr: Option<u32>,
    pub pad_size: Option<usize>,
    pub hash_vaddr: Option<u32>,
    pub flist_prefix: Option<String>,
    pub sig_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub metadata_path: Option<PathBuf>,
}

const DEFAULT_M3_ENTRY_ADDR: u32 = 0x0000_0401;
const IPQ8074_M3_DDR_ADDR: u32 = 0x4b00_0000;
const IPQ8074_M3_PAD_SIZE: usize = 0x50000;
const IPQ6018_M3_DDR_ADDR: u32 = 0x4ab0_0000;
const IPQ6018_M3_PAD_SIZE: usize = 0x48000;

/// Execute `ath11k-fw pack-mdt ...`.
pub fn run_pack_mdt(args: &PackMdtArgs) -> CliResult<()> {
    if !args.input.is_file() {
        return Err(CliError::Other(format!(
            "input file does not exist: '{}'",
            args.input.display()
        )));
    }

    let input_bytes = std::fs::read(&args.input)
        .map_err(|err| CliError::io(format!("reading '{}'", args.input.display()), err))?;

    let mbn_version = match args.mbn {
        Some(v) => v,
        None => match args.target {
            HardwareTarget::Ipq8074Hw2 => PackMbnVersion::V3,
            HardwareTarget::Ipq6018Hw1 => PackMbnVersion::V6,
        },
    };

    let mbn_spec = build_mbn_spec(mbn_version, args)?;

    let flist_prefix = match &args.flist_prefix {
        Some(prefix) => prefix.clone(),
        None => match args.target {
            HardwareTarget::Ipq8074Hw2 => IPQ8074_FLIST_PREFIX.to_string(),
            HardwareTarget::Ipq6018Hw1 => IPQ6018_FLIST_PREFIX.to_string(),
        },
    };

    let config = MdtPackConfig {
        mbn: mbn_spec,
        image_id: 0,
        hash_seg_vaddr: args.hash_vaddr,
        flist_prefix,
        image_stem: args.stem.clone(),
    };

    let (packed, extracted_from_elf) = match args.mode {
        PackMdtMode::Elf => {
            let result = pack_elf_to_mdt(&input_bytes, &config).map_err(|err| {
                CliError::format(format!("packing ELF '{}'", args.input.display()), err)
            })?;
            (result, false)
        }
        PackMdtMode::M3Flat => {
            let entry_addr = args.entry.unwrap_or(DEFAULT_M3_ENTRY_ADDR);
            let ddr_addr = args.ddr_addr.unwrap_or(match args.target {
                HardwareTarget::Ipq8074Hw2 => IPQ8074_M3_DDR_ADDR,
                HardwareTarget::Ipq6018Hw1 => IPQ6018_M3_DDR_ADDR,
            });
            let default_pad = match args.target {
                HardwareTarget::Ipq8074Hw2 => IPQ8074_M3_PAD_SIZE,
                HardwareTarget::Ipq6018Hw1 => IPQ6018_M3_PAD_SIZE,
            };
            let pad_to_size = match args.pad_size {
                Some(0) => None,
                Some(explicit) => Some(explicit),
                None => Some(default_pad),
            };

            let is_elf =
                input_bytes.len() >= ELF_MAGIC.len() && input_bytes[..ELF_MAGIC.len()] == ELF_MAGIC;

            let flat_bytes = if is_elf {
                extract_flat_binary_from_elf(&input_bytes, 0, pad_to_size).map_err(|err| {
                    CliError::format(
                        format!(
                            "extracting flat M3 SRAM image from ELF '{}'",
                            args.input.display()
                        ),
                        err,
                    )
                })?
            } else {
                prepare_raw_flat_bytes(&input_bytes, pad_to_size)?
            };

            let result =
                pack_m3_flat_to_mdt(&flat_bytes, entry_addr, ddr_addr, &config).map_err(|err| {
                    CliError::format(
                        format!("packing M3 flat image '{}'", args.input.display()),
                        err,
                    )
                })?;
            (result, is_elf)
        }
    };

    // Self-verify freshly packed split firmware before writing output files.
    let split_fw = packed
        .to_split_firmware()
        .map_err(|err| CliError::format("constructing SplitFirmware for self-check", err))?;
    let report = split_fw.verify_hashes().map_err(|err| {
        CliError::VerificationFailed(format!("packed firmware failed MBN self-check: {}", err))
    })?;

    let written = write_split_firmware(&args.out_dir, &args.stem, &packed).map_err(|err| {
        CliError::format(
            format!(
                "writing split firmware '{}' into '{}'",
                args.stem,
                args.out_dir.display()
            ),
            err,
        )
    })?;

    let seg_count = packed.segments.iter().filter(|s| s.is_some()).count();
    let mode_label = match args.mode {
        PackMdtMode::Elf => "elf",
        PackMdtMode::M3Flat => {
            if extracted_from_elf {
                "m3-flat (auto-extracted from ELF32)"
            } else {
                "m3-flat (raw binary)"
            }
        }
    };

    let target_label = match args.target {
        HardwareTarget::Ipq8074Hw2 => "IPQ8074/hw2.0",
        HardwareTarget::Ipq6018Hw1 => "IPQ6018/hw1.0",
    };

    println!(
        "Packed split firmware '{}' -> {}",
        args.stem,
        args.out_dir.display()
    );
    println!("  Mode          : {}", mode_label);
    println!("  Target        : {}", target_label);
    println!(
        "  MBN Format    : v{} ({})",
        packed.mbn_version, packed.algorithm
    );
    println!(
        "  PHDRs         : {} total ({} .bNN file(s), {} BSS skipped)",
        packed.phnum,
        seg_count,
        packed.phnum.saturating_sub(seg_count)
    );
    println!("  Hash Seg Addr : 0x{:08x}", packed.hash_seg_vaddr);
    println!("  MDT Size      : {} bytes", packed.mdt.len());
    println!(
        "  Self-Verify   : PASS ({}/{} segment(s) verified, {} skipped)",
        report.verified_segments, report.total_segments, report.skipped_segments
    );
    println!("  Files Written : {}", written.len());

    Ok(())
}

fn build_mbn_spec(version: PackMbnVersion, args: &PackMdtArgs) -> CliResult<MbnVersionSpec> {
    match version {
        PackMbnVersion::V3 => {
            if args.sig_path.is_some() || args.cert_path.is_some() || args.metadata_path.is_some() {
                return Err(CliError::Usage(
                    "--sig, --cert, and --metadata are only supported with --mbn v6".to_string(),
                ));
            }
            Ok(MbnVersionSpec::V3Unsigned)
        }
        PackMbnVersion::V6 => {
            let oem_metadata = match &args.metadata_path {
                Some(path) => read_optional_blob(path, "OEM metadata")?,
                None => vec![0u8; DEFAULT_MBN_V6_OEM_METADATA_LEN],
            };
            let oem_sig = match &args.sig_path {
                Some(path) => read_optional_blob(path, "OEM signature")?,
                None => Vec::new(),
            };
            let oem_cert_chain = match &args.cert_path {
                Some(path) => read_optional_blob(path, "OEM certificate chain")?,
                None => Vec::new(),
            };
            Ok(MbnVersionSpec::V6 {
                oem_metadata,
                oem_sig,
                oem_cert_chain,
            })
        }
    }
}

fn read_optional_blob(path: &Path, label: &str) -> CliResult<Vec<u8>> {
    std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading {} '{}'", label, path.display()), err))
}

fn prepare_raw_flat_bytes(raw: &[u8], pad_to_size: Option<usize>) -> CliResult<Vec<u8>> {
    match pad_to_size {
        Some(target_size) => {
            if raw.len() > target_size {
                return Err(CliError::Other(format!(
                    "raw flat binary size ({} bytes) exceeds --pad-size ({} bytes)",
                    raw.len(),
                    target_size
                )));
            }
            let mut out = vec![0u8; target_size];
            out[..raw.len()].copy_from_slice(raw);
            Ok(out)
        }
        None => Ok(raw.to_vec()),
    }
}
