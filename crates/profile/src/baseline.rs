use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use flagsight_flow::{Direction, Flow};
use flagsight_proto::Timestamp;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::fingerprint::Fingerprint;

pub const DEFAULT_THRESHOLD: f64 = 0.85;

#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("cannot access {path}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is not a valid baseline file")]
    Format {
        path: PathBuf,
        source: serde_json::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub fingerprint: Fingerprint,
    pub flows: u64,
    pub ips: BTreeSet<IpAddr>,
    pub ports: BTreeSet<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub threshold: f64,
    pub profiles: Vec<Profile>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Checker { profile: String, score: f64 },
    Unknown { best: f64 },
}

impl Verdict {
    pub fn is_checker(&self) -> bool {
        matches!(self, Self::Checker { .. })
    }

    pub fn score(&self) -> f64 {
        match self {
            Self::Checker { score, .. } => *score,
            Self::Unknown { best } => *best,
        }
    }
}

impl Default for Baseline {
    fn default() -> Self {
        Self {
            threshold: DEFAULT_THRESHOLD,
            profiles: Vec::new(),
        }
    }
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let text = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| BaselineError::Format {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        let text = serde_json::to_string_pretty(self).map_err(|source| BaselineError::Format {
            path: path.to_path_buf(),
            source,
        })?;
        fs::write(path, text).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn add(&mut self, flow: &Flow) {
        let fingerprint = Fingerprint::from_flow(flow);
        let id = fingerprint.id();
        let index = match self.profiles.iter().position(|p| p.id == id) {
            Some(i) => i,
            None => {
                self.profiles.push(Profile {
                    id,
                    fingerprint,
                    flows: 0,
                    ips: BTreeSet::new(),
                    ports: BTreeSet::new(),
                });
                self.profiles.len() - 1
            }
        };
        let profile = &mut self.profiles[index];
        profile.flows += 1;
        profile.ips.insert(flow.client.ip);
        profile.ports.insert(flow.server.port);
    }

    pub fn classify(&self, fingerprint: &Fingerprint) -> Verdict {
        let best = self
            .profiles
            .iter()
            .map(|p| (p, p.fingerprint.similarity(fingerprint)))
            .max_by(|a, b| a.1.total_cmp(&b.1));
        match best {
            Some((profile, score)) if score >= self.threshold => Verdict::Checker {
                profile: profile.id.clone(),
                score,
            },
            Some((_, score)) => Verdict::Unknown { best: score },
            None => Verdict::Unknown { best: 0.0 },
        }
    }

    pub fn checker_ips(&self) -> BTreeSet<IpAddr> {
        self.profiles
            .iter()
            .flat_map(|p| p.ips.iter().copied())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Learner {
    flag: Regex,
    until: Option<Timestamp>,
    known_ips: BTreeSet<IpAddr>,
}

impl Learner {
    pub fn new(
        flag: Regex,
        until: Option<Timestamp>,
        known_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self {
            flag,
            until,
            known_ips: known_ips.into_iter().collect(),
        }
    }

    pub fn puts_flags(&self, flow: &Flow) -> bool {
        self.flag.is_match(flow.stream(Direction::ToServer))
            || flow
                .datagrams
                .iter()
                .any(|d| d.dir == Direction::ToServer && self.flag.is_match(&d.data))
    }

    pub fn checker_ips(&self, flows: &[Flow]) -> BTreeSet<IpAddr> {
        let mut ips = self.known_ips.clone();
        ips.extend(
            flows
                .iter()
                .filter(|f| self.in_window(f) && self.puts_flags(f))
                .map(|f| f.client.ip),
        );
        ips
    }

    pub fn learn(&self, flows: &[Flow]) -> Baseline {
        let ips = self.checker_ips(flows);
        let mut baseline = Baseline::default();
        for flow in flows
            .iter()
            .filter(|f| self.in_window(f) && ips.contains(&f.client.ip))
        {
            baseline.add(flow);
        }
        baseline
    }

    fn in_window(&self, flow: &Flow) -> bool {
        self.until.is_none_or(|until| flow.first_seen <= until)
    }
}

#[cfg(test)]
mod tests {
    use flagsight_flow::{Endpoint, L4};

    use super::*;

    fn flow(ip: &str, ttl: u8, request: &[u8]) -> Flow {
        let client = Endpoint::new(ip.parse().unwrap(), 40000);
        let server = Endpoint::new("10.60.1.2".parse().unwrap(), 8080);
        let mut flow = Flow::new(1, L4::Tcp, client, server, Timestamp(0), 1 << 20);
        flow.ttl[0] = Some(ttl);
        flow.streams[0].push(1, request);
        flow
    }

    #[test]
    fn learns_flag_putters_and_classifies_them() {
        let learner = Learner::new(Regex::new("[A-Z0-9]{31}=").unwrap(), None, []);
        let put = b"POST /n HTTP/1.1\r\nHost: x\r\nUser-Agent: checker\r\nContent-Length: 37\r\n\r\ntext=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let get = b"GET /n HTTP/1.1\r\nHost: x\r\nUser-Agent: checker\r\n\r\n";
        let evil = b"GET /n HTTP/1.1\r\nuser-agent: checker\r\nhost: x\r\n\r\n";
        let flows = vec![
            flow("10.10.10.1", 62, put),
            flow("10.10.10.1", 62, get),
            flow("10.60.5.2", 61, evil),
        ];

        let baseline = learner.learn(&flows);
        assert_eq!(baseline.checker_ips().len(), 1);
        assert_eq!(baseline.profiles.len(), 1);
        assert_eq!(baseline.profiles[0].flows, 2);

        let moved = flow("10.10.10.9", 62, get);
        assert!(
            baseline
                .classify(&Fingerprint::from_flow(&moved))
                .is_checker()
        );
        assert!(
            !baseline
                .classify(&Fingerprint::from_flow(&flows[2]))
                .is_checker()
        );
    }

    #[test]
    fn empty_baseline_knows_nobody() {
        let verdict = Baseline::default().classify(&Fingerprint::default());
        assert_eq!(verdict, Verdict::Unknown { best: 0.0 });
    }
}
