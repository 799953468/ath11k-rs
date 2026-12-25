use std::path::PathBuf;

use ath11k_ipq_fw::HardwareTarget;

use crate::error::{CliError, CliResult};
use crate::pack_mdt::{PackMbnVersion, PackMdtArgs, PackMdtMode};
use crate::util::parse_u32_arg;

/// Parsed top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Inspect {
        path: PathBuf,
    },
    Verify {
        path: PathBuf,
    },
    Unpack {
        input: PathBuf,
        out_dir: PathBuf,
    },
    PackBoard {
        in_dir: PathBuf,
        out_path: PathBuf,
    },
    PackMdt(PackMdtArgs),
    BootSim {
        target: HardwareTarget,
        fw_dir: PathBuf,
        board_id: Option<u32>,
        variant: Option<String>,
    },
}

/// Format top-level CLI usage documentation.
pub fn usage_text() -> &'static str {
    "ath11k-fw - Qualcomm ath11k IPQ8074/IPQ6018 firmware inspector, verifier, packer & simulator

USAGE:
    ath11k-fw <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    inspect <path>
        Inspect a board-2.bin, *.mdt split image, firmware-2.bin, or chip firmware directory.

    verify <path>
        Verify MBN SHA-256/SHA-384 segment hashes for *.mdt + *.bXX and byte-exact
        round-trip packing for board-2.bin / firmware-2.bin. Exits non-zero on failure.

    unpack <input> --out <dir>
        Unpack board-2.bin (BDFs + regdb + board-manifest.json), reassemble *.mdt + *.bXX
        into a standard .elf + MBN metadata/certs, or unpack an entire chip firmware directory.

    pack-board --in <dir> --out <path>
        Repack an unpacked board directory (via board-manifest.json) into a byte-identical
        board-2.bin container.

    pack-mdt --mode <elf|m3-flat> --input <path> --out <dir> --stem <q6_fw|m3_fw>
             --target <ipq8074|ipq6018> [--mbn <v3|v6>] [--entry <hex>] [--ddr-addr <hex>]
             [--pad-size <bytes>] [--hash-vaddr <hex>] [--flist-prefix <prefix>]
             [--sig <path>] [--cert <path>] [--metadata <path>]
        Pack an ELF32 image or Cortex-M3 flat SRAM image (or ELF) into Qualcomm split
        .mdt + .b00..bNN + .flist firmware with MBN v3 (SHA-256) or MBN v6 (SHA-384).

    boot-sim --target <ipq8074|ipq6018> --fw-dir <dir> [--board-id <u32>] [--variant <name>]
        Load real q6_fw.mdt, m3_fw.mdt, and board-2.bin, verify MBN hashes, select BDF,
        and run full Boot -> QMI -> BDF -> HTC -> WMI -> Scan/VDEV/Peer -> HTT/DP simulation.

GLOBAL OPTIONS:
    -h, --help       Print help information
    -V, --version    Print version information"
}

/// Parse CLI arguments (excluding argv[0]).
pub fn parse_args(args: &[String]) -> CliResult<Command> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    let sub = args[0].as_str();
    let rest = &args[1..];

    match sub {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "inspect" => parse_inspect(rest),
        "verify" => parse_verify(rest),
        "unpack" => parse_unpack(rest),
        "pack-board" => parse_pack_board(rest),
        "pack-mdt" => parse_pack_mdt(rest),
        "boot-sim" => parse_boot_sim(rest),
        other => Err(CliError::Usage(format!(
            "unknown subcommand '{}'. Run 'ath11k-fw --help' for usage.",
            other
        ))),
    }
}

fn parse_inspect(args: &[String]) -> CliResult<Command> {
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        return Ok(Command::Help);
    }
    if args.len() != 1 {
        return Err(CliError::Usage(
            "inspect expects exactly one <path> argument: ath11k-fw inspect <path>".to_string(),
        ));
    }
    Ok(Command::Inspect {
        path: PathBuf::from(&args[0]),
    })
}

fn parse_verify(args: &[String]) -> CliResult<Command> {
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        return Ok(Command::Help);
    }
    if args.len() != 1 {
        return Err(CliError::Usage(
            "verify expects exactly one <path> argument: ath11k-fw verify <path>".to_string(),
        ));
    }
    Ok(Command::Verify {
        path: PathBuf::from(&args[0]),
    })
}

fn parse_unpack(args: &[String]) -> CliResult<Command> {
    let mut input: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if arg == "--out" || arg == "-o" {
            let val = next_arg_value(args, &mut idx, "--out")?;
            out_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_dir = Some(PathBuf::from(val));
        } else if arg == "--in" || arg == "-i" {
            let val = next_arg_value(args, &mut idx, "--in")?;
            input = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--in=") {
            input = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            return Err(CliError::Usage(format!(
                "unknown option '{}' for unpack",
                arg
            )));
        } else if input.is_none() {
            input = Some(PathBuf::from(arg));
        } else {
            return Err(CliError::Usage(format!(
                "unexpected positional argument '{}' for unpack",
                arg
            )));
        }
        idx += 1;
    }

    let input_path = input.ok_or_else(|| {
        CliError::Usage(
            "unpack requires an <input> path: ath11k-fw unpack <input> --out <dir>".to_string(),
        )
    })?;
    let output_path = out_dir.ok_or_else(|| {
        CliError::Usage(
            "unpack requires --out <dir>: ath11k-fw unpack <input> --out <dir>".to_string(),
        )
    })?;

    Ok(Command::Unpack {
        input: input_path,
        out_dir: output_path,
    })
}

fn parse_pack_board(args: &[String]) -> CliResult<Command> {
    let mut in_dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if arg == "--in" || arg == "-i" {
            let val = next_arg_value(args, &mut idx, "--in")?;
            in_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--in=") {
            in_dir = Some(PathBuf::from(val));
        } else if arg == "--out" || arg == "-o" {
            let val = next_arg_value(args, &mut idx, "--out")?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
        } else {
            return Err(CliError::Usage(format!(
                "unexpected argument '{}' for pack-board",
                arg
            )));
        }
        idx += 1;
    }

    let input_dir = in_dir.ok_or_else(|| {
        CliError::Usage(
            "pack-board requires --in <dir>: ath11k-fw pack-board --in <dir> --out <path>"
                .to_string(),
        )
    })?;
    let output_file = out_path.ok_or_else(|| {
        CliError::Usage(
            "pack-board requires --out <path>: ath11k-fw pack-board --in <dir> --out <path>"
                .to_string(),
        )
    })?;

    Ok(Command::PackBoard {
        in_dir: input_dir,
        out_path: output_file,
    })
}

fn parse_pack_mdt(args: &[String]) -> CliResult<Command> {
    let mut mode: Option<PackMdtMode> = None;
    let mut input: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut stem: Option<String> = None;
    let mut target: Option<HardwareTarget> = None;
    let mut mbn: Option<PackMbnVersion> = None;
    let mut entry: Option<u32> = None;
    let mut ddr_addr: Option<u32> = None;
    let mut pad_size: Option<usize> = None;
    let mut hash_vaddr: Option<u32> = None;
    let mut flist_prefix: Option<String> = None;
    let mut sig_path: Option<PathBuf> = None;
    let mut cert_path: Option<PathBuf> = None;
    let mut metadata_path: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if arg == "--mode" || arg == "-m" {
            let val = next_arg_value(args, &mut idx, "--mode")?;
            mode = Some(parse_pack_mode(val)?);
        } else if let Some(val) = arg.strip_prefix("--mode=") {
            mode = Some(parse_pack_mode(val)?);
        } else if arg == "--input" || arg == "--in" || arg == "-i" {
            let val = next_arg_value(args, &mut idx, "--input")?;
            input = Some(PathBuf::from(val));
        } else if let Some(val) = arg
            .strip_prefix("--input=")
            .or_else(|| arg.strip_prefix("--in="))
        {
            input = Some(PathBuf::from(val));
        } else if arg == "--out" || arg == "-o" {
            let val = next_arg_value(args, &mut idx, "--out")?;
            out_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_dir = Some(PathBuf::from(val));
        } else if arg == "--stem" {
            let val = next_arg_value(args, &mut idx, "--stem")?;
            stem = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--stem=") {
            stem = Some(val.to_string());
        } else if arg == "--target" || arg == "-t" {
            let val = next_arg_value(args, &mut idx, "--target")?;
            target = Some(parse_target(val)?);
        } else if let Some(val) = arg.strip_prefix("--target=") {
            target = Some(parse_target(val)?);
        } else if arg == "--mbn" {
            let val = next_arg_value(args, &mut idx, "--mbn")?;
            mbn = Some(parse_mbn_version(val)?);
        } else if let Some(val) = arg.strip_prefix("--mbn=") {
            mbn = Some(parse_mbn_version(val)?);
        } else if arg == "--entry" {
            let val = next_arg_value(args, &mut idx, "--entry")?;
            entry = Some(parse_u32_arg(val, "--entry")?);
        } else if let Some(val) = arg.strip_prefix("--entry=") {
            entry = Some(parse_u32_arg(val, "--entry")?);
        } else if arg == "--ddr-addr" {
            let val = next_arg_value(args, &mut idx, "--ddr-addr")?;
            ddr_addr = Some(parse_u32_arg(val, "--ddr-addr")?);
        } else if let Some(val) = arg.strip_prefix("--ddr-addr=") {
            ddr_addr = Some(parse_u32_arg(val, "--ddr-addr")?);
        } else if arg == "--pad-size" {
            let val = next_arg_value(args, &mut idx, "--pad-size")?;
            pad_size = Some(parse_usize_arg(val, "--pad-size")?);
        } else if let Some(val) = arg.strip_prefix("--pad-size=") {
            pad_size = Some(parse_usize_arg(val, "--pad-size")?);
        } else if arg == "--hash-vaddr" {
            let val = next_arg_value(args, &mut idx, "--hash-vaddr")?;
            hash_vaddr = Some(parse_u32_arg(val, "--hash-vaddr")?);
        } else if let Some(val) = arg.strip_prefix("--hash-vaddr=") {
            hash_vaddr = Some(parse_u32_arg(val, "--hash-vaddr")?);
        } else if arg == "--flist-prefix" {
            let val = next_arg_value(args, &mut idx, "--flist-prefix")?;
            flist_prefix = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--flist-prefix=") {
            flist_prefix = Some(val.to_string());
        } else if arg == "--sig" {
            let val = next_arg_value(args, &mut idx, "--sig")?;
            sig_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--sig=") {
            sig_path = Some(PathBuf::from(val));
        } else if arg == "--cert" {
            let val = next_arg_value(args, &mut idx, "--cert")?;
            cert_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--cert=") {
            cert_path = Some(PathBuf::from(val));
        } else if arg == "--metadata" {
            let val = next_arg_value(args, &mut idx, "--metadata")?;
            metadata_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--metadata=") {
            metadata_path = Some(PathBuf::from(val));
        } else {
            return Err(CliError::Usage(format!(
                "unexpected argument '{}' for pack-mdt",
                arg
            )));
        }
        idx += 1;
    }

    let selected_mode =
        mode.ok_or_else(|| CliError::Usage("pack-mdt requires --mode <elf|m3-flat>".to_string()))?;
    let selected_input =
        input.ok_or_else(|| CliError::Usage("pack-mdt requires --input <path>".to_string()))?;
    let selected_out =
        out_dir.ok_or_else(|| CliError::Usage("pack-mdt requires --out <dir>".to_string()))?;
    let selected_stem =
        stem.ok_or_else(|| CliError::Usage("pack-mdt requires --stem <q6_fw|m3_fw>".to_string()))?;
    let selected_target = target.ok_or_else(|| {
        CliError::Usage("pack-mdt requires --target <ipq8074|ipq6018>".to_string())
    })?;

    Ok(Command::PackMdt(PackMdtArgs {
        mode: selected_mode,
        input: selected_input,
        out_dir: selected_out,
        stem: selected_stem,
        target: selected_target,
        mbn,
        entry,
        ddr_addr,
        pad_size,
        hash_vaddr,
        flist_prefix,
        sig_path,
        cert_path,
        metadata_path,
    }))
}

fn parse_pack_mode(value: &str) -> CliResult<PackMdtMode> {
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "elf" => Ok(PackMdtMode::Elf),
        "m3-flat" | "m3_flat" => Ok(PackMdtMode::M3Flat),
        _ => Err(CliError::Usage(format!(
            "unsupported --mode '{}'; expected 'elf' or 'm3-flat'",
            value
        ))),
    }
}

fn parse_mbn_version(value: &str) -> CliResult<PackMbnVersion> {
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "v3" | "3" => Ok(PackMbnVersion::V3),
        "v6" | "6" => Ok(PackMbnVersion::V6),
        _ => Err(CliError::Usage(format!(
            "unsupported --mbn '{}'; expected 'v3' or 'v6'",
            value
        ))),
    }
}

fn parse_usize_arg(value: &str, flag_name: &str) -> CliResult<usize> {
    let parsed = parse_u32_arg(value, flag_name)?;
    Ok(parsed as usize)
}

fn parse_boot_sim(args: &[String]) -> CliResult<Command> {
    let mut target: Option<HardwareTarget> = None;
    let mut fw_dir: Option<PathBuf> = None;
    let mut board_id: Option<u32> = None;
    let mut variant: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if arg == "--target" || arg == "-t" {
            let val = next_arg_value(args, &mut idx, "--target")?;
            target = Some(parse_target(val)?);
        } else if let Some(val) = arg.strip_prefix("--target=") {
            target = Some(parse_target(val)?);
        } else if arg == "--fw-dir" || arg == "-d" {
            let val = next_arg_value(args, &mut idx, "--fw-dir")?;
            fw_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--fw-dir=") {
            fw_dir = Some(PathBuf::from(val));
        } else if arg == "--board-id" || arg == "-b" {
            let val = next_arg_value(args, &mut idx, "--board-id")?;
            board_id = Some(parse_u32_arg(val, "--board-id")?);
        } else if let Some(val) = arg.strip_prefix("--board-id=") {
            board_id = Some(parse_u32_arg(val, "--board-id")?);
        } else if arg == "--variant" || arg == "-v" {
            let val = next_arg_value(args, &mut idx, "--variant")?;
            variant = Some(val.to_string());
        } else if let Some(val) = arg.strip_prefix("--variant=") {
            variant = Some(val.to_string());
        } else {
            return Err(CliError::Usage(format!(
                "unexpected argument '{}' for boot-sim",
                arg
            )));
        }
        idx += 1;
    }

    let selected_target = target.ok_or_else(|| {
        CliError::Usage("boot-sim requires --target <ipq8074|ipq6018>".to_string())
    })?;
    let selected_fw_dir =
        fw_dir.ok_or_else(|| CliError::Usage("boot-sim requires --fw-dir <dir>".to_string()))?;

    Ok(Command::BootSim {
        target: selected_target,
        fw_dir: selected_fw_dir,
        board_id,
        variant,
    })
}

fn next_arg_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> CliResult<&'a str> {
    if *idx + 1 >= args.len() {
        return Err(CliError::Usage(format!(
            "missing value for option '{}'",
            flag
        )));
    }
    *idx += 1;
    Ok(args[*idx].as_str())
}

fn parse_target(value: &str) -> CliResult<HardwareTarget> {
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "ipq8074" | "ipq8074-hw2" | "ipq8074/hw2.0" | "hawkeye" => Ok(HardwareTarget::Ipq8074Hw2),
        "ipq6018" | "ipq6018-hw1" | "ipq6018/hw1.0" | "cypress" => Ok(HardwareTarget::Ipq6018Hw1),
        _ => Err(CliError::Usage(format!(
            "unsupported --target '{}'; expected 'ipq8074' or 'ipq6018'",
            value
        ))),
    }
}
