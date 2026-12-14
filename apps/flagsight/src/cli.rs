use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "flagsight",
    version,
    about = "Traffic analyzer for Attack-Defense CTF"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Flows(FlowsArgs),
    Show(ShowArgs),
    Packets(PacketsArgs),
    Live(LiveArgs),
    Interfaces,
}

#[derive(Debug, Args)]
pub struct TableArgs {
    #[arg(
        long,
        default_value_t = 60,
        help = "Seconds of silence before a flow is closed"
    )]
    pub idle_timeout: u64,
    #[arg(
        long,
        default_value_t = 16,
        help = "Max reassembled bytes per direction, MiB"
    )]
    pub max_stream_mb: usize,
}

#[derive(Debug, Args)]
pub struct FlowsArgs {
    pub pcap: PathBuf,
    #[arg(long, help = "Only flows with this server port")]
    pub port: Option<u16>,
    #[arg(long, help = "Print JSON lines instead of a table")]
    pub json: bool,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    pub pcap: PathBuf,
    pub flow_id: u64,
    #[arg(long, help = "Print raw segments even for HTTP")]
    pub raw: bool,
    #[arg(long, default_value_t = 4096, help = "Max body bytes to print")]
    pub max_body: usize,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Args)]
pub struct PacketsArgs {
    pub pcap: PathBuf,
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct LiveArgs {
    #[arg(long, short = 'i')]
    pub interface: String,
    #[arg(long, short = 'f', help = "BPF filter, e.g. \"tcp port 80\"")]
    pub filter: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub table: TableArgs,
}
