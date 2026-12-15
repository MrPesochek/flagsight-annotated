use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use flagsight_chain::ChainReport;
use flagsight_detect::{Alert, Severity};
use flagsight_flow::Flow;
use serde::Serialize;

use crate::analysis::FlowResult;
use crate::output::FlowSummary;
use crate::pipeline::Stats;

#[derive(Debug, Default)]
pub struct Collector {
    pub flows: Vec<FlowSummary>,
    pub alerts: Vec<Alert>,
    pub keep_flows: bool,
    pub raw_flows: Vec<Flow>,
}

impl Collector {
    pub fn keeping_flows() -> Self {
        Self {
            keep_flows: true,
            ..Self::default()
        }
    }

    pub fn add(&mut self, result: FlowResult) {
        self.flows.push(result.summary);
        self.alerts.extend(result.alerts);
        if self.keep_flows {
            self.raw_flows.push(result.flow);
        }
    }

    pub fn sort(&mut self) {
        self.flows.sort_by_key(|f| f.id);
        self.raw_flows.sort_by_key(|f| f.id);
        self.alerts
            .sort_by(|a, b| a.ts.total_cmp(&b.ts).then(a.flow_id.cmp(&b.flow_id)));
    }

    pub fn by_rule(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for alert in &self.alerts {
            *counts.entry(alert.rule.as_str()).or_insert(0) += 1;
        }
        counts
    }

    pub fn leaks(&self) -> impl Iterator<Item = &Alert> {
        self.alerts
            .iter()
            .filter(|a| a.severity == Severity::Critical)
    }
}

#[derive(Serialize)]
struct Report<'a> {
    tool: &'static str,
    version: &'static str,
    stats: &'a Stats,
    alerts_by_rule: BTreeMap<&'a str, usize>,
    alerts: &'a [Alert],
    chains: &'a [ChainReport],
    flows: &'a [FlowSummary],
}

pub fn write(
    path: &Path,
    stats: &Stats,
    collector: &Collector,
    chains: &[ChainReport],
) -> anyhow::Result<()> {
    let report = Report {
        tool: "flagsight",
        version: env!("CARGO_PKG_VERSION"),
        stats,
        alerts_by_rule: collector.by_rule(),
        alerts: &collector.alerts,
        chains,
        flows: &collector.flows,
    };
    let file = BufWriter::new(File::create(path)?);
    serde_json::to_writer_pretty(file, &report)?;
    Ok(())
}
