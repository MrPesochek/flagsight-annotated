use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;

use flagsight_detect::{ClientTracker, Engine, Severity};
use flagsight_flow::Flow;
use flagsight_profile::Fingerprint;

use crate::analysis;
use crate::cli::{BanArgs, BanFormat};
use crate::pipeline;

#[derive(Debug, Default)]
pub struct BanPlan {
    pub checkers: BTreeSet<IpAddr>,
    pub attackers: BTreeMap<IpAddr, BTreeSet<String>>,
    pub ports: BTreeSet<u16>,
    pub signatures: BTreeMap<String, String>,
}

pub fn run(args: BanArgs) -> anyhow::Result<()> {
    let engine = analysis::load_engine(&args.rules)?;
    if args.rules.baseline.is_none() {
        eprintln!("warning: no --baseline, the checker is not protected from bans");
    }
    let (flows, _) = pipeline::collect_flows(&args.pcap, &args.table)?;
    let plan = plan(
        &engine,
        &flows,
        analysis::load_baseline(&args.rules)?.as_ref(),
        args.leaks,
    );
    let script = match args.format {
        BanFormat::Nftables => nftables(&plan),
        BanFormat::Iptables => iptables(&plan),
    };
    match &args.output {
        Some(path) => {
            std::fs::write(path, script)?;
            eprintln!("ban script written to {}", path.display());
        }
        None => print!("{script}"),
    }
    eprintln!(
        "{} attacker(s) banned, {} checker address(es) allowed",
        plan.attackers.len(),
        plan.checkers.len()
    );
    Ok(())
}

pub fn plan(
    engine: &Engine,
    flows: &[Flow],
    baseline: Option<&flagsight_profile::Baseline>,
    leaks: bool,
) -> BanPlan {
    let mut plan = BanPlan::default();
    if let Some(baseline) = baseline {
        plan.checkers.extend(baseline.checker_ips());
        plan.checkers.extend(
            flows
                .iter()
                .filter(|f| baseline.classify(&Fingerprint::from_flow(f)).is_checker())
                .map(|f| f.client.ip),
        );
    }
    let clients = Mutex::new(ClientTracker::default());
    for flow in flows {
        for alert in engine.analyze(flow, &clients).alerts {
            let banned = alert.ban || (leaks && alert.severity == Severity::Critical);
            if !banned || plan.checkers.contains(&flow.client.ip) {
                continue;
            }
            plan.attackers
                .entry(flow.client.ip)
                .or_default()
                .insert(alert.rule.clone());
            plan.ports.insert(flow.server.port);
            if let Some(signature) = engine
                .rules()
                .find(&alert.rule)
                .and_then(|r| r.signature.clone())
            {
                plan.signatures.insert(alert.rule.clone(), signature);
            }
        }
    }
    plan
}

fn port_list(ports: &BTreeSet<u16>) -> String {
    ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn nft_set<'a>(out: &mut String, name: &str, kind: &str, items: impl Iterator<Item = &'a IpAddr>) {
    let items: Vec<String> = items.map(|ip| ip.to_string()).collect();
    let _ = writeln!(out, "    set {name} {{");
    let _ = writeln!(out, "        type {kind}");
    if !items.is_empty() {
        let _ = writeln!(out, "        elements = {{ {} }}", items.join(", "));
    }
    let _ = writeln!(out, "    }}");
}

pub fn nftables(plan: &BanPlan) -> String {
    let mut out = String::from("#!/usr/sbin/nft -f\n");
    let _ = writeln!(
        out,
        "# flagsight: {} attacker(s), {} checker address(es)",
        plan.attackers.len(),
        plan.checkers.len()
    );
    for (ip, rules) in &plan.attackers {
        let _ = writeln!(
            out,
            "#   {ip}: {}",
            rules.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    if !plan.signatures.is_empty() {
        out.push_str("# payload signatures need --format iptables (nft has no string match)\n");
    }
    out.push_str("table inet flagsight\ndelete table inet flagsight\ntable inet flagsight {\n");
    nft_set(
        &mut out,
        "checker4",
        "ipv4_addr",
        plan.checkers.iter().filter(|ip| ip.is_ipv4()),
    );
    nft_set(
        &mut out,
        "checker6",
        "ipv6_addr",
        plan.checkers.iter().filter(|ip| ip.is_ipv6()),
    );
    nft_set(
        &mut out,
        "attackers4",
        "ipv4_addr",
        plan.attackers.keys().filter(|ip| ip.is_ipv4()),
    );
    nft_set(
        &mut out,
        "attackers6",
        "ipv6_addr",
        plan.attackers.keys().filter(|ip| ip.is_ipv6()),
    );
    out.push_str(
        "    chain input {\n        type filter hook input priority -10; policy accept;\n",
    );
    out.push_str("        ip saddr @checker4 accept\n        ip6 saddr @checker6 accept\n");
    if !plan.ports.is_empty() {
        let ports = port_list(&plan.ports);
        let _ = writeln!(
            out,
            "        ip saddr @attackers4 tcp dport {{ {ports} }} drop"
        );
        let _ = writeln!(
            out,
            "        ip6 saddr @attackers6 tcp dport {{ {ports} }} drop"
        );
    }
    out.push_str("    }\n}\n");
    out
}

pub fn iptables(plan: &BanPlan) -> String {
    let mut out = String::from("#!/bin/sh\nset -e\n");
    let _ = writeln!(
        out,
        "# flagsight: {} attacker(s), {} checker address(es)",
        plan.attackers.len(),
        plan.checkers.len()
    );
    for tool in ["iptables", "ip6tables"] {
        let _ = writeln!(
            out,
            "{tool} -N FLAGSIGHT 2>/dev/null || {tool} -F FLAGSIGHT"
        );
        let _ = writeln!(
            out,
            "{tool} -C INPUT -j FLAGSIGHT 2>/dev/null || {tool} -I INPUT -j FLAGSIGHT"
        );
    }
    let tool = |ip: &IpAddr| {
        if ip.is_ipv4() {
            "iptables"
        } else {
            "ip6tables"
        }
    };
    for ip in &plan.checkers {
        let _ = writeln!(out, "{} -A FLAGSIGHT -s {ip} -j RETURN", tool(ip));
    }
    let ports = plan
        .ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if ports.is_empty() {
        return out;
    }
    for (ip, rules) in &plan.attackers {
        let _ = writeln!(
            out,
            "{} -A FLAGSIGHT -s {ip} -p tcp -m multiport --dports {ports} -j DROP  # {}",
            tool(ip),
            rules.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    for (rule, signature) in &plan.signatures {
        for tool in ["iptables", "ip6tables"] {
            let _ = writeln!(
                out,
                "{tool} -A FLAGSIGHT -p tcp -m multiport --dports {ports} -m string --algo bm --icase --string {} -j DROP  # {rule}",
                shell_quote(signature)
            );
        }
    }
    out
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BanPlan {
        let mut plan = BanPlan::default();
        plan.checkers.insert("10.10.10.1".parse().unwrap());
        plan.attackers
            .entry("10.60.5.2".parse().unwrap())
            .or_default()
            .insert("sqli".to_string());
        plan.ports.insert(8080);
        plan.signatures
            .insert("sqli".to_string(), "union select".to_string());
        plan
    }

    #[test]
    fn nft_allows_checker_before_dropping() {
        let script = nftables(&sample());
        let accept = script.find("@checker4 accept").unwrap();
        let drop = script.find("@attackers4 tcp dport { 8080 } drop").unwrap();
        assert!(accept < drop);
        assert!(script.contains("elements = { 10.60.5.2 }"));
        assert!(!script.contains("elements = {  }"));
    }

    #[test]
    fn iptables_quotes_signatures() {
        let script = iptables(&sample());
        assert!(script.contains("-s 10.10.10.1 -j RETURN"));
        assert!(script.contains("--string 'union select' -j DROP"));
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}
