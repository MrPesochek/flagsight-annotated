use std::borrow::Cow;

use flagsight_flow::{Direction, Flow, HttpExchange, http_exchanges};
use flagsight_profile::{Baseline, Fingerprint};
use flagsight_proto::Timestamp;
use regex::bytes::Regex;

#[derive(Debug, Clone)]
pub enum EventBody<'a> {
    Http(Box<HttpExchange<'a>>),
    Raw { up: &'a [u8], down: &'a [u8] },
}

#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    pub ts: Timestamp,
    pub body: EventBody<'a>,
    pub fingerprint: String,
    pub rich_fingerprint: bool,
    pub is_checker: bool,
    pub tokens: Vec<String>,
}

impl<'a> Event<'a> {
    pub fn exchange(&self) -> Option<&HttpExchange<'a>> {
        match &self.body {
            EventBody::Http(ex) => Some(ex),
            EventBody::Raw { .. } => None,
        }
    }

    pub fn index(&self) -> Option<usize> {
        self.exchange().map(|ex| ex.index)
    }

    pub fn request_bytes(&self) -> Cow<'a, [u8]> {
        match &self.body {
            EventBody::Http(ex) => {
                let req = &ex.request;
                let mut out = Vec::new();
                out.extend_from_slice(req.target.as_bytes());
                for h in &req.headers {
                    out.push(b'\n');
                    out.extend_from_slice(h.value.as_bytes());
                }
                out.push(b'\n');
                out.extend_from_slice(&req.body);
                Cow::Owned(out)
            }
            EventBody::Raw { up, .. } => Cow::Borrowed(up),
        }
    }

    pub fn response_bytes(&self) -> Cow<'_, [u8]> {
        match &self.body {
            EventBody::Http(ex) => match &ex.response {
                Some(resp) => resp.decoded_body(),
                None => Cow::Borrowed(&[]),
            },
            EventBody::Raw { down, .. } => Cow::Borrowed(down),
        }
    }

    pub fn flags(&self, flag: &Regex) -> Vec<String> {
        let mut out: Vec<String> = flag
            .find_iter(&self.response_bytes())
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .collect();
        if let Some(resp) = self.exchange().and_then(|ex| ex.response.as_ref()) {
            out.extend(
                resp.headers
                    .iter()
                    .flat_map(|h| flag.find_iter(h.value.as_bytes()))
                    .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()),
            );
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn is_register(&self) -> bool {
        self.path_has(&["register", "signup", "sign-up", "sign_up"])
    }

    pub fn is_login(&self) -> bool {
        self.path_has(&["login", "signin", "sign-in", "auth"])
    }

    fn path_has(&self, words: &[&str]) -> bool {
        self.exchange().is_some_and(|ex| {
            let path = ex.request.path().to_ascii_lowercase();
            words.iter().any(|w| path.contains(w))
        })
    }

    pub fn title(&self) -> String {
        match &self.body {
            EventBody::Http(ex) => {
                let status = ex
                    .response
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |r| r.status.to_string());
                format!("{} {} -> {status}", ex.request.method, ex.request.target)
            }
            EventBody::Raw { up, down } => {
                format!("raw tcp {} bytes up, {} bytes down", up.len(), down.len())
            }
        }
    }
}

pub fn collect_events<'a>(flows: &'a [Flow], baseline: Option<&Baseline>) -> Vec<Event<'a>> {
    let mut events = Vec::new();
    for flow in flows {
        let fp = Fingerprint::from_flow(flow);
        let id = fp.id();
        let rich = fp.header_order.is_some() || fp.ja3.is_some();
        let is_checker = baseline.is_some_and(|b| b.classify(&fp).is_checker());
        let exchanges = http_exchanges(flow);
        if exchanges.is_empty() {
            let up = flow.stream(Direction::ToServer);
            let down = flow.stream(Direction::ToClient);
            if up.is_empty() && down.is_empty() {
                continue;
            }
            events.push(Event {
                flow,
                ts: flow.first_seen,
                body: EventBody::Raw { up, down },
                fingerprint: id.clone(),
                rich_fingerprint: rich,
                is_checker,
                tokens: Vec::new(),
            });
            continue;
        }
        for ex in exchanges {
            let tokens = session_tokens(&ex);
            events.push(Event {
                flow,
                ts: ex.request_ts,
                body: EventBody::Http(Box::new(ex)),
                fingerprint: id.clone(),
                rich_fingerprint: rich,
                is_checker,
                tokens,
            });
        }
    }
    events.sort_by_key(|e| (e.ts, e.flow.id, e.index()));
    events
}

fn session_tokens(ex: &HttpExchange<'_>) -> Vec<String> {
    let mut tokens = Vec::new();
    for h in &ex.request.headers {
        if h.name.eq_ignore_ascii_case("cookie") {
            tokens.extend(
                h.value
                    .split(';')
                    .map(|c| c.trim().to_string())
                    .filter(|c| c.contains('=')),
            );
        } else if h.name.eq_ignore_ascii_case("authorization") {
            tokens.push(h.value.trim().to_string());
        }
    }
    if let Some(resp) = &ex.response {
        tokens.extend(
            resp.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
                .filter_map(|h| h.value.split(';').next())
                .map(|c| c.trim().to_string())
                .filter(|c| c.contains('=')),
        );
    }
    tokens.sort();
    tokens.dedup();
    tokens
}
