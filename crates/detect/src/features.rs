use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard, PoisonError};

use flagsight_flow::{AppProto, Direction, Flow, HttpExchange, L4, http_exchanges};
use flagsight_proto::Timestamp;
use flagsight_proto::dns::DnsMessage;
use flagsight_proto::http::{Header, HttpRequest};
use regex::bytes::Regex;
use serde::Serialize;

use crate::clients::{ClientSnapshot, ClientTracker};
use crate::content::{
    SHELL_KEYWORDS, SQL_KEYWORDS, TEMPLATE_KEYWORDS, TRAVERSAL_KEYWORDS, count_keywords,
    count_special, entropy, has_base64, has_hex, is_double_url_encoded, is_url_encoded, url_decode,
};
use crate::value::FeatureSet;

pub const KNOWN_FEATURES: &[&str] = &[
    "net.proto",
    "net.app",
    "net.server_port",
    "net.client_ttl",
    "net.client_window",
    "net.client_mss",
    "net.client_wscale",
    "net.client_options",
    "net.client_df",
    "net.duration_ms",
    "net.packets_up",
    "net.packets_down",
    "net.bytes_up",
    "net.bytes_down",
    "http.method",
    "http.path",
    "http.path_depth",
    "http.params",
    "http.max_value_len",
    "http.max_value_entropy",
    "http.headers",
    "http.header_order",
    "http.header_case",
    "http.nonstandard_headers",
    "http.user_agent",
    "http.content_type",
    "http.body_len",
    "http.content_type_mismatch",
    "http.has_cookie",
    "http.has_auth",
    "http.status",
    "http.status_class",
    "http.response_len",
    "content.len",
    "content.entropy",
    "content.special_chars",
    "content.url_encoded",
    "content.double_url_encoded",
    "content.base64",
    "content.hex",
    "content.sql_keywords",
    "content.shell_keywords",
    "content.template_keywords",
    "content.traversal",
    "content.nonprintable",
    "flag.in_request",
    "flag.in_response",
    "dns.qname",
    "dns.qname_len",
    "dns.label_entropy",
    "client.flows",
    "client.requests",
    "client.distinct_paths",
    "client.error_ratio",
    "client.rate_per_min",
];

const STANDARD_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-charset",
    "connection",
    "keep-alive",
    "content-type",
    "content-length",
    "transfer-encoding",
    "cookie",
    "authorization",
    "referer",
    "origin",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "if-modified-since",
    "if-none-match",
    "range",
    "te",
    "dnt",
    "expect",
    "x-requested-with",
    "x-csrf-token",
    "x-forwarded-for",
    "priority",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubjectKind {
    Http { index: usize },
    Stream,
    Datagrams,
}

#[derive(Debug, Clone)]
pub struct Subject<'a> {
    pub kind: SubjectKind,
    pub ts: Timestamp,
    pub features: FeatureSet<'a>,
    pub exchange: Option<HttpExchange<'a>>,
}

pub struct Extractor {
    flag: Regex,
}

impl Extractor {
    pub fn new(flag: Regex) -> Self {
        Self { flag }
    }

    pub fn flag_regex(&self) -> &Regex {
        &self.flag
    }

    pub fn count_flags(&self, bytes: &[u8]) -> usize {
        self.flag.find_iter(bytes).count()
    }

    pub fn extract<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Vec<Subject<'a>> {
        let client = flow.client.ip.to_string();
        lock(clients).record_flow(&client, flow.first_seen);
        let mut base = FeatureSet::default();
        net_features(flow, &mut base);

        let exchanges = if flow.l4 == L4::Tcp && flow.app_proto() == AppProto::Http {
            http_exchanges(flow)
        } else {
            Vec::new()
        };
        if !exchanges.is_empty() {
            return exchanges
                .into_iter()
                .map(|ex| {
                    let mut fs = base.clone();
                    self.http_features(&ex, &mut fs);
                    let status = ex.response.as_ref().map(|r| r.status);
                    let snap = lock(clients).record_request(
                        &client,
                        ex.request_ts,
                        ex.request.path(),
                        status,
                    );
                    client_features(snap, &mut fs);
                    Subject {
                        kind: SubjectKind::Http { index: ex.index },
                        ts: ex.request_ts,
                        features: fs,
                        exchange: Some(ex),
                    }
                })
                .collect();
        }

        let mut fs = base;
        let kind = match flow.l4 {
            L4::Tcp => {
                let up = flow.stream(Direction::ToServer);
                let down = flow.stream(Direction::ToClient);
                self.content_features(&String::from_utf8_lossy(up), up, &mut fs);
                fs.set("flag.in_request", self.count_flags(up));
                fs.set("flag.in_response", self.count_flags(down));
                SubjectKind::Stream
            }
            L4::Udp => {
                let (up, down) = datagram_bytes(flow);
                self.content_features(&String::from_utf8_lossy(&up), &up, &mut fs);
                fs.set("flag.in_request", self.count_flags(&up));
                fs.set("flag.in_response", self.count_flags(&down));
                if flow.app_proto() == AppProto::Dns {
                    dns_features(flow, &mut fs);
                }
                SubjectKind::Datagrams
            }
        };
        client_features(lock(clients).snapshot(&client), &mut fs);
        vec![Subject {
            kind,
            ts: flow.first_seen,
            features: fs,
            exchange: None,
        }]
    }

    fn http_features<'a>(&self, ex: &HttpExchange<'a>, fs: &mut FeatureSet<'a>) {
        let req = &ex.request;
        let path = req.path();
        fs.set("http.method", req.method);
        fs.set("http.path", path);
        fs.set(
            "http.path_depth",
            path.split('/').filter(|s| !s.is_empty()).count(),
        );
        fs.set("http.headers", req.headers.len());
        fs.set("http.header_order", header_order(&req.headers));
        fs.set("http.header_case", header_case(&req.headers));
        fs.set(
            "http.nonstandard_headers",
            req.headers
                .iter()
                .filter(|h| {
                    !STANDARD_HEADERS.contains(&h.name.to_ascii_lowercase().as_str())
                        && !h.name.to_ascii_lowercase().starts_with("sec-")
                })
                .count(),
        );
        fs.set(
            "http.user_agent",
            req.header("user-agent").unwrap_or_default(),
        );
        let content_type = req.header("content-type").unwrap_or_default();
        fs.set("http.content_type", content_type);
        fs.set("http.body_len", req.body.len());
        fs.set(
            "http.content_type_mismatch",
            content_type_mismatch(content_type, &req.body),
        );
        fs.set("http.has_cookie", req.header("cookie").is_some());
        fs.set("http.has_auth", req.header("authorization").is_some());

        let params = params(req, content_type);
        fs.set("http.params", params.len());
        fs.set(
            "http.max_value_len",
            params.iter().map(|v| v.len()).max().unwrap_or(0),
        );
        fs.set(
            "http.max_value_entropy",
            params
                .iter()
                .map(|v| entropy(v.as_bytes()))
                .fold(0.0, f64::max),
        );

        let body_text = String::from_utf8_lossy(&req.body);
        let input = format!("{} {}", req.target, body_text);
        self.content_features(&input, input.as_bytes(), fs);
        fs.set("flag.in_request", self.count_flags(input.as_bytes()));

        match &ex.response {
            Some(resp) => {
                let body = resp.decoded_body();
                fs.set("http.status", resp.status);
                fs.set("http.status_class", resp.status / 100);
                fs.set("http.response_len", body.len());
                let in_headers: usize = resp
                    .headers
                    .iter()
                    .map(|h| self.count_flags(h.value.as_bytes()))
                    .sum();
                fs.set("flag.in_response", self.count_flags(&body) + in_headers);
            }
            None => {
                fs.set("http.status", 0u16);
                fs.set("http.status_class", 0u16);
                fs.set("http.response_len", 0usize);
                fs.set("flag.in_response", 0usize);
            }
        }
    }

    fn content_features(&self, raw_text: &str, raw: &[u8], fs: &mut FeatureSet<'_>) {
        let decoded = url_decode(raw_text);
        let lower = url_decode(&decoded).to_lowercase();
        fs.set("content.len", raw.len());
        fs.set("content.entropy", entropy(raw));
        fs.set("content.special_chars", count_special(decoded.as_bytes()));
        fs.set("content.url_encoded", is_url_encoded(raw_text));
        fs.set(
            "content.double_url_encoded",
            is_double_url_encoded(raw_text),
        );
        fs.set("content.base64", has_base64(&decoded));
        fs.set("content.hex", has_hex(&decoded));
        fs.set(
            "content.sql_keywords",
            count_keywords(&lower, &SQL_KEYWORDS),
        );
        fs.set(
            "content.shell_keywords",
            count_keywords(&lower, &SHELL_KEYWORDS),
        );
        fs.set(
            "content.template_keywords",
            count_keywords(&lower, &TEMPLATE_KEYWORDS),
        );
        fs.set(
            "content.traversal",
            count_keywords(&lower, &TRAVERSAL_KEYWORDS),
        );
        fs.set(
            "content.nonprintable",
            raw.iter()
                .filter(|&&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t') || b == 0x7f)
                .count(),
        );
    }
}

fn lock(clients: &Mutex<ClientTracker>) -> MutexGuard<'_, ClientTracker> {
    clients.lock().unwrap_or_else(PoisonError::into_inner)
}

fn net_features(flow: &Flow, fs: &mut FeatureSet<'_>) {
    fs.set("net.proto", flow.l4.to_string());
    fs.set("net.app", flow.app_proto().to_string());
    fs.set("net.server_port", flow.server.port);
    fs.set("net.client_ttl", flow.ttl[0].unwrap_or(0));
    fs.set("net.duration_ms", flow.duration().as_millis() as u64);
    fs.set("net.packets_up", flow.packets[0]);
    fs.set("net.packets_down", flow.packets[1]);
    fs.set("net.bytes_up", flow.bytes[0]);
    fs.set("net.bytes_down", flow.bytes[1]);
    if let Some(syn) = &flow.client_syn {
        fs.set("net.client_window", syn.window);
        fs.set("net.client_mss", syn.options.mss.unwrap_or(0));
        fs.set("net.client_wscale", syn.options.window_scale.unwrap_or(0));
        fs.set("net.client_options", syn.options.layout.clone());
        fs.set("net.client_df", syn.dont_fragment);
    }
}

fn client_features(snap: ClientSnapshot, fs: &mut FeatureSet<'_>) {
    fs.set("client.flows", snap.flows);
    fs.set("client.requests", snap.requests);
    fs.set("client.distinct_paths", snap.distinct_paths);
    fs.set("client.error_ratio", snap.error_ratio);
    fs.set("client.rate_per_min", snap.rate_per_min);
}

fn dns_features(flow: &Flow, fs: &mut FeatureSet<'_>) {
    let Some(msg) = flow
        .datagrams
        .iter()
        .filter(|d| d.dir == Direction::ToServer)
        .find_map(|d| DnsMessage::parse(&d.data).ok())
    else {
        return;
    };
    if let Some(q) = msg.questions.first() {
        let longest = q
            .name
            .split('.')
            .max_by_key(|l| l.len())
            .unwrap_or_default();
        fs.set("dns.qname_len", q.name.len());
        fs.set("dns.label_entropy", entropy(longest.as_bytes()));
        fs.set("dns.qname", q.name.clone());
    }
}

fn datagram_bytes(flow: &Flow) -> (Vec<u8>, Vec<u8>) {
    let mut up = Vec::new();
    let mut down = Vec::new();
    for d in &flow.datagrams {
        match d.dir {
            Direction::ToServer => up.extend_from_slice(&d.data),
            Direction::ToClient => down.extend_from_slice(&d.data),
        }
    }
    (up, down)
}

pub fn header_order(headers: &[Header<'_>]) -> String {
    headers
        .iter()
        .map(|h| h.name.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn header_case(headers: &[Header<'_>]) -> &'static str {
    let is_lower = |name: &str| !name.chars().any(|c| c.is_ascii_uppercase());
    let is_canonical = |name: &str| {
        name.split('-').all(|part| {
            let mut chars = part.chars();
            chars.next().is_none_or(|c| c.is_ascii_uppercase())
                && chars.all(|c| !c.is_ascii_uppercase())
        })
    };
    if headers.iter().all(|h| is_lower(h.name)) {
        "lower"
    } else if headers.iter().all(|h| is_canonical(h.name)) {
        "canonical"
    } else {
        "mixed"
    }
}

fn params<'a>(req: &HttpRequest<'a>, content_type: &str) -> Vec<Cow<'a, str>> {
    let mut values: Vec<Cow<'a, str>> = req
        .query()
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
        .map(|p| url_decode(p.split_once('=').map_or("", |(_, v)| v)))
        .collect();

    let ct = content_type.to_ascii_lowercase();
    if ct.contains("x-www-form-urlencoded") {
        let body = String::from_utf8_lossy(&req.body);
        values.extend(body.split('&').filter(|p| !p.is_empty()).map(|p| {
            Cow::Owned(url_decode(p.split_once('=').map_or("", |(_, v)| v)).into_owned())
        }));
    } else if ct.contains("json")
        && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&req.body)
    {
        collect_json_leaves(&json, &mut values);
    }
    values
}

fn collect_json_leaves(value: &serde_json::Value, out: &mut Vec<Cow<'_, str>>) {
    match value {
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_json_leaves(v, out)),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_json_leaves(v, out)),
        serde_json::Value::String(s) => out.push(Cow::Owned(s.clone())),
        other => out.push(Cow::Owned(other.to_string())),
    }
}

fn content_type_mismatch(content_type: &str, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.is_empty() {
        true
    } else if ct.contains("json") {
        serde_json::from_slice::<serde_json::Value>(body).is_err()
    } else if ct.contains("x-www-form-urlencoded") {
        !body.contains(&b'=') || body.iter().any(|&b| b < 0x20)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(names: &[&'static str]) -> Vec<Header<'static>> {
        names
            .iter()
            .map(|n| Header { name: n, value: "" })
            .collect()
    }

    #[test]
    fn header_case_classification() {
        assert_eq!(header_case(&headers(&["host", "user-agent"])), "lower");
        assert_eq!(header_case(&headers(&["Host", "User-Agent"])), "canonical");
        assert_eq!(header_case(&headers(&["Host", "user-agent"])), "mixed");
        assert_eq!(header_order(&headers(&["Host", "Accept"])), "host,accept");
    }

    #[test]
    fn mismatch_detection() {
        assert!(content_type_mismatch("application/json", b"a=1"));
        assert!(!content_type_mismatch("application/json", b"{\"a\":1}"));
        assert!(content_type_mismatch("", b"x"));
        assert!(!content_type_mismatch("", b""));
    }
}
