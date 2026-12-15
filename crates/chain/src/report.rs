use std::fmt::Write;

use flagsight_flow::Flow;
use flagsight_profile::Baseline;
use regex::bytes::Regex;
use serde::Serialize;

use crate::actors::{ChainConfig, group_actors};
use crate::deps::{Dependency, find_dependencies};
use crate::event::{Event, EventBody, collect_events};

#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub step: usize,
    pub ts: f64,
    pub time: String,
    pub flow_id: u64,
    pub exchange: Option<usize>,
    pub client: String,
    pub server: String,
    pub title: String,
    pub request: String,
    pub response: String,
    pub flags: Vec<String>,
    pub uses: Vec<Dependency>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    pub actor: usize,
    pub ips: Vec<String>,
    pub fingerprints: Vec<String>,
    pub leaked_flags: Vec<String>,
    pub steps: Vec<StepReport>,
}

pub fn attack_chains(
    flows: &[Flow],
    flag: &Regex,
    baseline: Option<&Baseline>,
    config: &ChainConfig,
    max_body: usize,
) -> Vec<ChainReport> {
    let events = collect_events(flows, baseline);
    let mut reports = Vec::new();
    for actor in group_actors(events, config) {
        if actor.is_checker {
            continue;
        }
        for session in &actor.sessions {
            let Some(last_leak) = session
                .events
                .iter()
                .rposition(|e| !e.flags(flag).is_empty())
            else {
                continue;
            };
            let steps = &session.events[..=last_leak];
            let deps = find_dependencies(steps);
            let mut leaked: Vec<String> = steps.iter().flat_map(|e| e.flags(flag)).collect();
            leaked.sort();
            leaked.dedup();
            reports.push(ChainReport {
                actor: actor.id,
                ips: actor.ips.iter().map(ToString::to_string).collect(),
                fingerprints: actor.fingerprints.iter().cloned().collect(),
                leaked_flags: leaked,
                steps: steps
                    .iter()
                    .enumerate()
                    .map(|(i, e)| step_report(i, e, flag, &deps, max_body))
                    .collect(),
            });
        }
    }
    reports
}

fn step_report(
    step: usize,
    event: &Event<'_>,
    flag: &Regex,
    deps: &[Dependency],
    max_body: usize,
) -> StepReport {
    let (request, response) = render(event, max_body);
    StepReport {
        step,
        ts: event.ts.secs_f64(),
        time: event.ts.to_string(),
        flow_id: event.flow.id,
        exchange: event.index(),
        client: event.flow.client.to_string(),
        server: event.flow.server.to_string(),
        title: event.title(),
        request,
        response,
        flags: event.flags(flag),
        uses: deps.iter().filter(|d| d.to_step == step).cloned().collect(),
    }
}

fn render(event: &Event<'_>, max_body: usize) -> (String, String) {
    match &event.body {
        EventBody::Http(ex) => {
            let req = &ex.request;
            let mut request = format!("{} {} {}\n", req.method, req.target, req.version);
            for h in &req.headers {
                let _ = writeln!(request, "{}: {}", h.name, h.value);
            }
            if !req.body.is_empty() {
                request.push('\n');
                request.push_str(&clip(&req.body, max_body));
            }
            let response = match &ex.response {
                Some(resp) => {
                    let mut text = format!("{} {} {}\n", resp.version, resp.status, resp.reason);
                    for h in &resp.headers {
                        let _ = writeln!(text, "{}: {}", h.name, h.value);
                    }
                    let body = resp.decoded_body();
                    if !body.is_empty() {
                        text.push('\n');
                        text.push_str(&clip(&body, max_body));
                    }
                    text
                }
                None => String::new(),
            };
            (request, response)
        }
        EventBody::Raw { up, down } => (clip(up, max_body), clip(down, max_body)),
    }
}

fn clip(bytes: &[u8], max: usize) -> String {
    let shown = &bytes[..bytes.len().min(max)];
    let mut text: String = shown
        .iter()
        .map(|&b| match b {
            b'\n' | b'\t' | 0x20..=0x7e => char::from(b).to_string(),
            b'\r' => String::new(),
            _ => format!("\\x{b:02x}"),
        })
        .collect();
    if bytes.len() > max {
        let _ = write!(text, "... ({} more bytes)", bytes.len() - max);
    }
    text
}
