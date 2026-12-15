//! Command line entry point of flagsight.

mod cli;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::Parser;
use flagsight_application::inspect_capture;
use flagsight_infrastructure::FsCaptures;

use crate::cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Info { files } => info(&files),
    }
}

fn info(files: &[PathBuf]) -> ExitCode {
    let mut failed = false;
    for path in files {
        match inspect_one(path) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("error: {err:#}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn inspect_one(path: &Path) -> anyhow::Result<String> {
    let info = inspect_capture(&FsCaptures, path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    Ok(format!(
        "{}: {}, {} bytes",
        path.display(),
        info.format,
        info.size
    ))
}
