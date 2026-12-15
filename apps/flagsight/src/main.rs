mod analysis;
mod ban;
mod chains;
mod cli;
mod learn;
mod output;
mod pipeline;
mod report;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use anyhow::{Context, bail};
use clap::Parser;
use flagsight_capture::open_file;
use flagsight_proto::{Transport, decode};

use flagsight_chain::{ChainConfig, attack_chains};
use flagsight_detect::{Alert, ClientTracker, Severity, SubjectKind};

use crate::analysis::SharedEngine;
use crate::cli::{
    AnalyzeArgs, Cli, Command, FlowsArgs, InspectArgs, LiveArgs, PacketsArgs, ShowArgs,
};
use crate::output::FlowSummary;
use crate::pipeline::Clock;
use crate::report::Collector;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Flows(args) => flows(args),
        Command::Show(args) => show(args),
        Command::Packets(args) => packets(args),
        Command::Analyze(args) => analyze(args),
        Command::Learn(args) => learn::run(args),
        Command::Chain(args) => chains::run(args),
        Command::Ban(args) => ban::run(args),
        Command::Inspect(args) => inspect(args),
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

fn analyze(args: AnalyzeArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let engine: SharedEngine = Arc::new(RwLock::new(Arc::new(analysis::load_engine(&args.rules)?)));
    let min = Severity::from(args.min_severity);
    let mut collector = if args.chains {
        Collector::keeping_flows()
    } else {
        Collector::default()
    };
    let stats = analysis::analyze(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        &engine,
        analysis::worker_count(args.workers),
        |result| {
            emit_alerts(&result.alerts, min, false);
            collector.add(result);
        },
    )?;
    collector.sort();
    output::print_alert_summary(&collector);
    output::print_stats(&stats, collector.flows.len());
    let chains = if args.chains {
        let flag = regex::bytes::Regex::new(&engine_flag(&engine))?;
        let baseline = analysis::load_baseline(&args.rules)?;
        let chains = attack_chains(
            &collector.raw_flows,
            &flag,
            baseline.as_ref(),
            &ChainConfig::default(),
            2048,
        );
        println!();
        for (n, chain) in chains.iter().enumerate() {
            chains::print_chain(n + 1, chain, false);
        }
        chains
    } else {
        Vec::new()
    };
    if let Some(path) = &args.report {
        report::write(path, &stats, &collector, &chains)?;
        eprintln!("report written to {}", path.display());
    }
    Ok(())
}

fn engine_flag(engine: &SharedEngine) -> String {
    engine
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .rules()
        .flag_regex
        .clone()
}

fn emit_alerts(alerts: &[Alert], min: Severity, json: bool) {
    for alert in alerts.iter().filter(|a| a.severity >= min) {
        if json {
            match serde_json::to_string(alert) {
                Ok(line) => println!("{line}"),
                Err(e) => eprintln!("warning: {e}"),
            }
        } else {
            output::print_alert(alert);
        }
    }
}

fn inspect(args: InspectArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let engine = analysis::load_engine(&args.rules)?;
    let mut flows = Vec::new();
    pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            if flow.id <= args.flow_id {
                flows.push(flow);
            }
        },
    )?;
    flows.sort_by_key(|f| f.id);
    let clients = Mutex::new(ClientTracker::default());
    let Some(target) = flows.iter().position(|f| f.id == args.flow_id) else {
        bail!("flow {} not found", args.flow_id);
    };
    for flow in &flows[..target] {
        engine.extract(flow, &clients);
    }
    let flow = &flows[target];
    let analysis = engine.analyze(flow, &clients);
    let wanted = |kind: &SubjectKind| match (args.exchange, kind) {
        (None, _) => true,
        (Some(n), SubjectKind::Http { index }) => n == *index,
        (Some(_), _) => false,
    };

    if args.json {
        let subjects: Vec<_> = analysis
            .subjects
            .iter()
            .filter(|s| wanted(&s.kind))
            .map(|s| serde_json::json!({ "kind": s.kind, "ts": s.ts.secs_f64(), "features": s.features }))
            .collect();
        let alerts: Vec<_> = analysis
            .alerts
            .iter()
            .filter(|a| wanted(&a.subject))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({ "flow": flow.id, "subjects": subjects, "alerts": alerts })
            )?
        );
        return Ok(());
    }

    println!("flow {}  {} -> {}", flow.id, flow.client, flow.server);
    for subject in analysis.subjects.iter().filter(|s| wanted(&s.kind)) {
        output::print_subject(subject);
        let alerts: Vec<_> = analysis
            .alerts
            .iter()
            .filter(|a| a.subject == subject.kind)
            .collect();
        if alerts.is_empty() {
            println!("  no alerts");
        }
        for alert in alerts {
            println!("  ! {} [{}] {}", alert.rule, alert.severity, alert.message);
        }
        println!();
    }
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

    let engine: SharedEngine = Arc::new(RwLock::new(Arc::new(analysis::load_engine(&args.rules)?)));
    let reloader =
        analysis::spawn_reloader(args.rules.clone(), Arc::clone(&engine), Arc::clone(&stop));
    let capture = LiveCapture::open(&args.interface, args.filter.as_deref(), Arc::clone(&stop))
        .with_context(|| format!("cannot capture on {}", args.interface))?;
    eprintln!("capturing on {}, press Ctrl-C to stop", args.interface);

    let min = Severity::from(args.min_severity);
    let mut collector = Collector::default();
    let stats = analysis::analyze(
        Box::new(capture),
        pipeline::flow_config(&args.table),
        Clock::Wall,
        &engine,
        analysis::worker_count(args.workers),
        |result| {
            if args.port.is_some_and(|p| result.flow.server.port != p) {
                return;
            }
            emit_alerts(&result.alerts, min, args.json);
            collector.add(result);
        },
    )?;
    stop.store(true, Ordering::Relaxed);
    if reloader.join().is_err() {
        eprintln!("warning: rules reloader panicked");
    }
    collector.sort();
    output::print_alert_summary(&collector);
    output::print_stats(&stats, collector.flows.len());
    if let Some(path) = &args.report {
        report::write(path, &stats, &collector, &[])?;
        eprintln!("report written to {}", path.display());
    }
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
