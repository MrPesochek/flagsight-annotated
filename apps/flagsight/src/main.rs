mod cli;
mod output;
mod pipeline;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail};
use clap::Parser;
use flagsight_capture::open_file;
use flagsight_proto::{Transport, decode};

use crate::cli::{Cli, Command, FlowsArgs, LiveArgs, PacketsArgs, ShowArgs};
use crate::output::FlowSummary;
use crate::pipeline::Clock;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Flows(args) => flows(args),
        Command::Show(args) => show(args),
        Command::Packets(args) => packets(args),
        Command::Live(args) => live(args),
        Command::Interfaces => interfaces(),
    }
}

fn flows(args: FlowsArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let mut summaries = Vec::new();
    let stats = pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            if args.port.is_none_or(|p| flow.server.port == p) {
                summaries.push(FlowSummary::from_flow(&flow));
            }
        },
    )?;
    summaries.sort_by_key(|s| s.id);

    if args.json {
        for s in &summaries {
            println!("{}", serde_json::to_string(s)?);
        }
    } else {
        output::print_header();
        summaries.iter().for_each(FlowSummary::print_line);
    }
    output::print_stats(&stats, summaries.len());
    Ok(())
}

fn show(args: ShowArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let mut found = None;
    pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            if flow.id == args.flow_id {
                found = Some(flow);
            }
        },
    )?;
    let Some(flow) = found else {
        bail!("flow {} not found", args.flow_id);
    };
    output::print_flow(&flow, args.raw, args.max_body);
    Ok(())
}

fn packets(args: PacketsArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    for item in source.take(args.limit.unwrap_or(usize::MAX)) {
        let raw = item?;
        match decode(raw.link, &raw.data) {
            Ok(pkt) => {
                let (proto, info) = match &pkt.transport {
                    Transport::Tcp(t) => (
                        "tcp",
                        format!(
                            "{}->{} [{}] seq={} len={}",
                            t.src_port,
                            t.dst_port,
                            t.flags,
                            t.seq,
                            t.payload.len()
                        ),
                    ),
                    Transport::Udp(u) => (
                        "udp",
                        format!("{}->{} len={}", u.src_port, u.dst_port, u.payload.len()),
                    ),
                    Transport::Icmp(i) => ("icmp", i.describe(pkt.ip.src.is_ipv6()).to_string()),
                    Transport::Other => ("ip", format!("proto={}", pkt.ip.proto)),
                };
                println!(
                    "{}  {:<4} {} > {}  ttl={}  {}",
                    raw.ts, proto, pkt.ip.src, pkt.ip.dst, pkt.ip.ttl, info
                );
            }
            Err(e) => println!("{}  ?    {e}", raw.ts),
        }
    }
    Ok(())
}

#[cfg(feature = "live")]
fn live(args: LiveArgs) -> anyhow::Result<()> {
    use flagsight_capture::live::LiveCapture;

    let stop = Arc::new(AtomicBool::new(false));
    let handler_stop = Arc::clone(&stop);
    ctrlc::set_handler(move || handler_stop.store(true, Ordering::Relaxed))?;

    let capture = LiveCapture::open(&args.interface, args.filter.as_deref(), Arc::clone(&stop))
        .with_context(|| format!("cannot capture on {}", args.interface))?;
    eprintln!("capturing on {}, press Ctrl-C to stop", args.interface);
    if !args.json {
        output::print_header();
    }
    let mut count = 0usize;
    let stats = pipeline::run(
        Box::new(capture),
        pipeline::flow_config(&args.table),
        Clock::Wall,
        |flow| {
            if args.port.is_some_and(|p| flow.server.port != p) {
                return;
            }
            count += 1;
            let summary = FlowSummary::from_flow(&flow);
            if args.json {
                match serde_json::to_string(&summary) {
                    Ok(line) => println!("{line}"),
                    Err(e) => eprintln!("warning: {e}"),
                }
            } else {
                summary.print_line();
            }
        },
    )?;
    output::print_stats(&stats, count);
    Ok(())
}

#[cfg(not(feature = "live"))]
fn live(_args: LiveArgs) -> anyhow::Result<()> {
    bail!("flagsight was built without the `live` feature")
}

#[cfg(feature = "live")]
fn interfaces() -> anyhow::Result<()> {
    for name in flagsight_capture::live::LiveCapture::interfaces()? {
        println!("{name}");
    }
    Ok(())
}

#[cfg(not(feature = "live"))]
fn interfaces() -> anyhow::Result<()> {
    bail!("flagsight was built without the `live` feature")
}
