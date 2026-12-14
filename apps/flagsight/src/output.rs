use std::borrow::Cow;

use flagsight_detect::{Alert, Severity, Subject, SubjectKind};
use flagsight_flow::{AppProto, Direction, Flow, FlowState, http_exchanges};
use flagsight_proto::Timestamp;
use flagsight_proto::http::Header;
use flagsight_proto::tls::ClientHello;
use serde::Serialize;

use crate::pipeline::Stats;
use crate::report::Collector;

#[derive(Debug, Serialize)]
pub struct FlowSummary {
    pub id: u64,
    pub proto: String,
    pub app: String,
    pub client: String,
    pub server: String,
    pub start: f64,
    pub duration_ms: u128,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub client_ttl: Option<u8>,
    pub state: &'static str,
    pub http_requests: usize,
    pub first_request: Option<String>,
    pub sni: Option<String>,
    pub ja3: Option<String>,
    pub truncated: bool,
}

impl FlowSummary {
    pub fn from_flow(flow: &Flow) -> Self {
        let app = flow.app_proto();
        let exchanges = if app == AppProto::Http {
            http_exchanges(flow)
        } else {
            Vec::new()
        };
        let hello = if app == AppProto::Tls {
            ClientHello::parse(flow.stream(Direction::ToServer)).ok()
        } else {
            None
        };
        Self {
            id: flow.id,
            proto: flow.l4.to_string(),
            app: app.to_string(),
            client: flow.client.to_string(),
            server: flow.server.to_string(),
            start: flow.first_seen.secs_f64(),
            duration_ms: flow.duration().as_millis(),
            packets: flow.packets,
            bytes: flow.bytes,
            client_ttl: flow.ttl[Direction::ToServer.index()],
            state: state_name(flow.state),
            http_requests: exchanges.len(),
            first_request: exchanges
                .first()
                .map(|e| format!("{} {}", e.request.method, e.request.target)),
            sni: hello.as_ref().and_then(|h| h.sni.clone()),
            ja3: hello.as_ref().map(ClientHello::ja3),
            truncated: flow.is_truncated(),
        }
    }

    pub fn print_line(&self) {
        let detail = self
            .first_request
            .as_deref()
            .or(self.sni.as_deref())
            .unwrap_or("");
        println!(
            "{:>6}  {:<4} {:<5} {:>21} -> {:<21} {:>7}ms {:>5}/{:<5} {:>9}/{:<9} {:<7} {}",
            self.id,
            self.proto,
            self.app,
            self.client,
            self.server,
            self.duration_ms,
            self.packets[0],
            self.packets[1],
            self.bytes[0],
            self.bytes[1],
            self.state,
            truncate(detail, 60),
        );
    }
}

pub fn print_header() {
    println!(
        "{:>6}  {:<4} {:<5} {:>21}    {:<21} {:>9} {:>11} {:>19} {:<7} detail",
        "id", "l4", "app", "client", "server", "duration", "pkts up/dn", "bytes up/dn", "state"
    );
}

pub fn print_stats(stats: &Stats, flows: usize) {
    eprintln!(
        "packets: {}  decoded: {}  skipped: {}  malformed: {}  bytes: {}  flows: {}",
        stats.packets, stats.decoded, stats.skipped, stats.malformed, stats.bytes, flows
    );
}

fn state_name(state: FlowState) -> &'static str {
    match state {
        FlowState::Open => "open",
        FlowState::Closed => "closed",
        FlowState::Reset => "reset",
        FlowState::Expired => "idle",
    }
}

fn truncate(s: &str, max: usize) -> Cow<'_, str> {
    if s.chars().count() <= max {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.chars().take(max).chain(std::iter::once('…')).collect())
    }
}

pub fn printable(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s)
            if !s
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
        {
            Cow::Borrowed(s)
        }
        _ => Cow::Owned(
            bytes
                .iter()
                .map(|&b| match b {
                    b'\n' | b'\r' | b'\t' | 0x20..=0x7e => char::from(b).to_string(),
                    _ => format!("\\x{b:02x}"),
                })
                .collect(),
        ),
    }
}

pub fn print_flow(flow: &Flow, raw: bool, max_body: usize) {
    let summary = FlowSummary::from_flow(flow);
    println!(
        "flow {}  {} {} -> {}  app={}  packets={}/{}  bytes={}/{}  state={}",
        flow.id,
        flow.l4,
        flow.client,
        flow.server,
        summary.app,
        flow.packets[0],
        flow.packets[1],
        flow.bytes[0],
        flow.bytes[1],
        summary.state,
    );
    if let Some(syn) = &flow.client_syn {
        println!(
            "client syn: ttl={} win={} df={} mss={:?} wscale={:?} opts={}",
            syn.ttl,
            syn.window,
            syn.dont_fragment,
            syn.options.mss,
            syn.options.window_scale,
            syn.options.layout
        );
    }
    if let Some(ja3) = &summary.ja3 {
        println!(
            "tls: sni={} ja3={ja3}",
            summary.sni.as_deref().unwrap_or("-")
        );
    }
    println!();

    let exchanges = if raw {
        Vec::new()
    } else {
        http_exchanges(flow)
    };
    if exchanges.is_empty() {
        print_segments(flow, max_body);
        return;
    }
    for ex in &exchanges {
        let req = &ex.request;
        println!(
            "[{}] #{} -> {} {} {}",
            ex.request_ts, ex.index, req.method, req.target, req.version
        );
        print_headers(&req.headers);
        print_body(&req.body, max_body);
        match (&ex.response, ex.response_ts) {
            (Some(resp), Some(ts)) => {
                println!(
                    "[{ts}] #{} <- {} {} {}",
                    ex.index, resp.version, resp.status, resp.reason
                );
                print_headers(&resp.headers);
                print_body(&resp.decoded_body(), max_body);
            }
            _ => println!("    (no response)"),
        }
        println!();
    }
}

fn print_headers(headers: &[Header<'_>]) {
    for h in headers {
        println!("    {}: {}", h.name, h.value);
    }
}

fn print_body(body: &[u8], max: usize) {
    if body.is_empty() {
        return;
    }
    let shown = &body[..body.len().min(max)];
    println!();
    for line in printable(shown).lines() {
        println!("    {line}");
    }
    if body.len() > max {
        println!("    ... {} more bytes", body.len() - max);
    }
}

fn print_segments(flow: &Flow, max: usize) {
    for (chunk, data) in flow.segments() {
        println!("[{}] {} {} bytes", chunk.ts, chunk.dir.arrow(), data.len());
        print_body(data, max);
        println!();
    }
    for d in &flow.datagrams {
        println!("[{}] {} {} bytes", d.ts, d.dir.arrow(), d.data.len());
        print_body(&d.data, max);
        println!();
    }
}

pub fn print_alert(alert: &Alert) {
    let tag = match alert.severity {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
        Severity::Info => "INFO",
    };
    let at = match alert.subject {
        SubjectKind::Http { index } => format!("#{index}"),
        SubjectKind::Stream | SubjectKind::Datagrams => String::new(),
    };
    println!(
        "[{tag}] {}  flow {}{at}  {} -> {}  {}: {}",
        Timestamp((alert.ts * 1e6) as u64),
        alert.flow_id,
        alert.client,
        alert.server,
        alert.rule,
        alert.message,
    );
}

pub fn print_alert_summary(collector: &Collector) {
    eprintln!();
    eprintln!("alerts by rule:");
    for (rule, count) in collector.by_rule() {
        eprintln!("  {count:>6}  {rule}");
    }
    let leaks: Vec<_> = collector.leaks().collect();
    if !leaks.is_empty() {
        eprintln!("flag leaks: {}", leaks.len());
        for alert in leaks {
            eprintln!(
                "  flow {:>6}  {}  {}",
                alert.flow_id, alert.client, alert.message
            );
        }
    }
}

pub fn print_subject(subject: &Subject<'_>) {
    let title = match (&subject.kind, &subject.exchange) {
        (SubjectKind::Http { index }, Some(ex)) => format!(
            "http exchange #{index}: {} {} -> {}",
            ex.request.method,
            ex.request.target,
            ex.response.as_ref().map_or(0, |r| r.status)
        ),
        (SubjectKind::Stream, _) => "tcp stream".to_string(),
        (SubjectKind::Datagrams, _) => "udp datagrams".to_string(),
        _ => "subject".to_string(),
    };
    println!("== {title}  at {}", subject.ts);
    let mut group = "";
    for (name, value) in subject.features.iter() {
        let prefix = name.split('.').next().unwrap_or(name);
        if prefix != group {
            group = prefix;
            println!("  [{group}]");
        }
        println!("    {name:<28} {value}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_borrows_clean_text() {
        assert!(matches!(printable(b"GET / HTTP/1.1\r\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn printable_escapes_binary() {
        assert_eq!(printable(b"a\x00b"), "a\\x00b");
    }
}
