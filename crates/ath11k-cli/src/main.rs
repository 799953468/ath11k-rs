mod boot_sim;
mod cli;
mod error;
mod inspect;
mod json;
mod manifest;
mod pack_mdt;
mod unpack;
mod util;
mod verify;

use std::process::ExitCode;

use crate::boot_sim::run_boot_sim;
use crate::cli::{parse_args, usage_text, Command};
use crate::error::CliResult;
use crate::inspect::run_inspect;
use crate::pack_mdt::run_pack_mdt;
use crate::unpack::{run_pack_board, run_unpack};
use crate::verify::run_verify;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {}", err);
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> CliResult<()> {
    let command = parse_args(args)?;
    match command {
        Command::Help => {
            println!("{}", usage_text());
            Ok(())
        }
        Command::Version => {
            println!("ath11k-fw {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Inspect { path } => run_inspect(&path),
        Command::Verify { path } => run_verify(&path),
        Command::Unpack { input, out_dir } => run_unpack(&input, &out_dir),
        Command::PackBoard { in_dir, out_path } => run_pack_board(&in_dir, &out_path),
        Command::PackMdt(ref args) => run_pack_mdt(args),
        Command::BootSim {
            target,
            fw_dir,
            board_id,
            variant,
        } => run_boot_sim(target, &fw_dir, board_id, variant.as_deref()),
    }
}
