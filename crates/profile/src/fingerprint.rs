use std::fmt;

use flagsight_flow::{AppProto, Direction, Flow, http_exchanges};
use flagsight_proto::http::Header;
use flagsight_proto::tls::ClientHello;
use serde::{Deserialize, Serialize};

use crate::hash::fnv1a;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    pub ttl: Option<u8>,
    pub window: Option<u16>,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub tcp_options: Option<String>,
    pub dont_fragment: Option<bool>,
    pub user_agent: Option<String>,
    pub header_order: Option<String>,
    pub header_case: Option<String>,
    pub ja3: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct Weight {
    matched: f64,
    total: f64,
}

impl Weight {
    fn compare<T: PartialEq>(&mut self, a: &Option<T>, b: &Option<T>, weight: f64) {
        if let (Some(a), Some(b)) = (a, b) {
            self.total += weight;
            if a == b {
                self.matched += weight;
            }
        }
    }
}

impl Fingerprint {
    pub fn from_flow(flow: &Flow) -> Self {
        let mut fp = Self {
            ttl: flow.ttl[Direction::ToServer.index()],
            ..Self::default()
        };
        if let Some(syn) = &flow.client_syn {
            fp.window = Some(syn.window);
            fp.mss = syn.options.mss;
            fp.wscale = syn.options.window_scale;
            fp.tcp_options = Some(syn.options.layout.clone());
            fp.dont_fragment = Some(syn.dont_fragment);
        }
        match flow.app_proto() {
            AppProto::Http => {
                if let Some(ex) = http_exchanges(flow).first() {
                    let headers = &ex.request.headers;
                    fp.user_agent = Some(ex.request.header("user-agent").unwrap_or("").to_string());
                    fp.header_order = Some(header_order(headers));
                    fp.header_case = Some(header_case(headers).to_string());
                }
            }
            AppProto::Tls => {
                if let Ok(hello) = ClientHello::parse(flow.stream(Direction::ToServer)) {
                    fp.ja3 = Some(hello.ja3());
                }
            }
            AppProto::Dns | AppProto::Unknown => {}
        }
        fp
    }

    pub fn id(&self) -> String {
        let ttl = self.ttl.map(|t| t.to_string()).unwrap_or_default();
        let window = self.window.map(|w| w.to_string()).unwrap_or_default();
        let parts: [&[u8]; 6] = [
            ttl.as_bytes(),
            window.as_bytes(),
            self.tcp_options.as_deref().unwrap_or("").as_bytes(),
            self.user_agent.as_deref().unwrap_or("").as_bytes(),
            self.header_order.as_deref().unwrap_or("").as_bytes(),
            self.ja3.as_deref().unwrap_or("").as_bytes(),
        ];
        format!("{:016x}", fnv1a(&parts))
    }

    pub fn similarity(&self, other: &Fingerprint) -> f64 {
        let mut w = Weight {
            matched: 0.0,
            total: 0.0,
        };
        w.compare(&self.ttl, &other.ttl, 2.0);
        w.compare(&self.window, &other.window, 1.0);
        w.compare(&self.mss, &other.mss, 1.0);
        w.compare(&self.wscale, &other.wscale, 1.0);
        w.compare(&self.tcp_options, &other.tcp_options, 2.0);
        w.compare(&self.dont_fragment, &other.dont_fragment, 0.5);
        w.compare(&self.user_agent, &other.user_agent, 2.0);
        w.compare(&self.header_order, &other.header_order, 3.0);
        w.compare(&self.header_case, &other.header_case, 1.0);
        w.compare(&self.ja3, &other.ja3, 3.0);
        if w.total == 0.0 {
            0.0
        } else {
            w.matched / w.total
        }
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn show<T: fmt::Display>(v: &Option<T>) -> String {
            v.as_ref()
                .map_or_else(|| "-".to_string(), ToString::to_string)
        }
        write!(
            f,
            "ttl={} win={} mss={} ws={} opts={} ua={:?} headers={} case={}",
            show(&self.ttl),
            show(&self.window),
            show(&self.mss),
            show(&self.wscale),
            show(&self.tcp_options),
            self.user_agent.as_deref().unwrap_or("-"),
            show(&self.header_order),
            show(&self.header_case),
        )?;
        if let Some(ja3) = &self.ja3 {
            write!(f, " ja3={ja3}")?;
        }
        Ok(())
    }
}

const VOLATILE_HEADERS: [&str; 6] = [
    "content-length",
    "content-type",
    "transfer-encoding",
    "cookie",
    "authorization",
    "origin",
];

pub fn header_order(headers: &[Header<'_>]) -> String {
    headers
        .iter()
        .map(|h| h.name.to_ascii_lowercase())
        .filter(|name| !VOLATILE_HEADERS.contains(&name.as_str()))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn checker() -> Fingerprint {
        Fingerprint {
            ttl: Some(62),
            window: Some(64240),
            mss: Some(1460),
            wscale: Some(7),
            tcp_options: Some("M,S,T,N,W".into()),
            dont_fragment: Some(true),
            user_agent: Some("python-requests/2.31.0".into()),
            header_order: Some("host,user-agent,accept-encoding,accept,connection".into()),
            header_case: Some("canonical".into()),
            ja3: None,
        }
    }

    #[test]
    fn identical_fingerprints_score_one() {
        assert_eq!(checker().similarity(&checker()), 1.0);
        assert_eq!(checker().id(), checker().id());
    }

    #[test]
    fn spoofed_user_agent_is_not_enough() {
        let mut attacker = checker();
        attacker.ttl = Some(61);
        attacker.window = Some(29200);
        attacker.tcp_options = Some("M,N,W,S,T".into());
        attacker.header_order = Some("host,user-agent,accept".into());
        let score = checker().similarity(&attacker);
        assert!(score < 0.6, "score {score}");
        assert_ne!(checker().id(), attacker.id());
    }

    #[test]
    fn header_helpers() {
        let headers = |names: &[&'static str]| -> Vec<Header<'static>> {
            names
                .iter()
                .map(|n| Header { name: n, value: "" })
                .collect()
        };
        assert_eq!(header_case(&headers(&["host", "user-agent"])), "lower");
        assert_eq!(header_case(&headers(&["Host", "User-Agent"])), "canonical");
        assert_eq!(header_case(&headers(&["Host", "user-agent"])), "mixed");
        assert_eq!(
            header_order(&headers(&["Host", "Content-Length", "Accept"])),
            "host,accept"
        );
    }

    #[test]
    fn missing_fields_are_not_compared() {
        let partial = Fingerprint {
            user_agent: Some("python-requests/2.31.0".into()),
            ..Fingerprint::default()
        };
        assert_eq!(checker().similarity(&partial), 1.0);
        assert_eq!(Fingerprint::default().similarity(&partial), 0.0);
    }
}
