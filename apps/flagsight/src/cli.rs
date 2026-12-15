use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(version, about = "Traffic analyzer for Attack-Defense CTF games")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the format and size of capture files
    Info {
        /// Capture files to inspect
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}
