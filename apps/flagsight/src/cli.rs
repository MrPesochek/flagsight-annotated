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
    Analyze(AnalyzeArgs),
    Learn(LearnArgs),
    Chain(ChainArgs),
    Ban(BanArgs),
    Inspect(InspectArgs),
    Live(LiveArgs),
    Interfaces,
}

#[derive(Debug, Clone, Args)]
pub struct RulesArgs {
    #[arg(
        long,
        short = 'r',
        default_value = "rules.yaml",
        help = "Rules file, reloaded on change in live mode"
    )]
    pub rules: PathBuf,
    #[arg(long, help = "Override flag_regex from the rules file")]
    pub flag_regex: Option<String>,
    #[arg(long, short = 'b', help = "Checker baseline made by `flagsight learn`")]
    pub baseline: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    pub pcap: PathBuf,
    #[arg(long, help = "Write a JSON report to this file")]
    pub report: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
    pub min_severity: MinSeverity,
    #[arg(long, help = "Analysis threads (default: number of CPUs, max 8)")]
    pub workers: Option<usize>,
    #[arg(long, help = "Rebuild attack chains for flag leaks")]
    pub chains: bool,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    pub pcap: PathBuf,
    pub flow_id: u64,
    #[arg(long, help = "Only this HTTP exchange of the flow")]
    pub exchange: Option<usize>,
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<MinSeverity> for flagsight_detect::Severity {
    fn from(value: MinSeverity) -> Self {
        match value {
            MinSeverity::Info => Self::Info,
            MinSeverity::Low => Self::Low,
            MinSeverity::Medium => Self::Medium,
            MinSeverity::High => Self::High,
            MinSeverity::Critical => Self::Critical,
        }
    }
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
    #[arg(long, help = "Print alerts as JSON lines")]
    pub json: bool,
    #[arg(long, help = "Write a JSON report on exit")]
    pub report: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
    pub min_severity: MinSeverity,
    #[arg(long)]
    pub workers: Option<usize>,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Args)]
pub struct LearnArgs {
    pub pcap: PathBuf,
    #[arg(long, help = "Learn only from the first N seconds of the capture")]
    pub until: Option<u64>,
    #[arg(long = "checker-ip", help = "Known checker address (repeatable)")]
    pub checker_ips: Vec<std::net::IpAddr>,
    #[arg(long, default_value_t = flagsight_profile::baseline::DEFAULT_THRESHOLD)]
    pub threshold: f64,
    #[arg(long, short = 'o', default_value = "checker.json")]
    pub output: PathBuf,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Args)]
pub struct ChainArgs {
    pub pcap: PathBuf,
    #[arg(
        long,
        default_value_t = 30,
        help = "Idle gap in seconds that splits sessions"
    )]
    pub idle_gap: u64,
    #[arg(long, help = "Print full requests and responses")]
    pub full: bool,
    #[arg(long, default_value_t = 2048)]
    pub max_body: usize,
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BanFormat {
    Nftables,
    Iptables,
}

#[derive(Debug, Args)]
pub struct BanArgs {
    pub pcap: PathBuf,
    #[arg(long, value_enum, default_value_t = BanFormat::Nftables)]
    pub format: BanFormat,
    #[arg(long, help = "Also ban on any critical flag leak")]
    pub leaks: bool,
    #[arg(
        long,
        short = 'o',
        help = "Write the script to a file instead of stdout"
    )]
    pub output: Option<PathBuf>,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}
