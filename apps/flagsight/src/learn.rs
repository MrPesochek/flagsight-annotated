use anyhow::bail;
use flagsight_profile::Learner;
use flagsight_proto::Timestamp;
use regex::bytes::Regex;

use crate::analysis;
use crate::cli::LearnArgs;
use crate::pipeline;

pub fn run(args: LearnArgs) -> anyhow::Result<()> {
    let engine = analysis::load_engine(&args.rules)?;
    let flag = Regex::new(&engine.rules().flag_regex)?;
    let (flows, _) = pipeline::collect_flows(&args.pcap, &args.table)?;
    let Some(start) = flows.iter().map(|f| f.first_seen).min() else {
        bail!("{} has no flows", args.pcap.display());
    };
    let until = args
        .until
        .map(|secs| Timestamp(start.0.saturating_add(secs.saturating_mul(1_000_000))));

    let learner = Learner::new(flag, until, args.checker_ips.iter().copied());
    let mut baseline = learner.learn(&flows);
    baseline.threshold = args.threshold;
    if baseline.is_empty() {
        bail!(
            "no checker traffic found: no client sent a flag in the learning window; pass --checker-ip"
        );
    }

    eprintln!("checker addresses: {:?}", baseline.checker_ips());
    for profile in &baseline.profiles {
        println!(
            "profile {}  flows={}  ports={:?}\n    {}",
            profile.id, profile.flows, profile.ports, profile.fingerprint
        );
    }
    baseline.save(&args.output)?;
    eprintln!(
        "baseline with {} profiles written to {}",
        baseline.profiles.len(),
        args.output.display()
    );
    Ok(())
}
