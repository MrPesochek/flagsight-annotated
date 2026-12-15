use std::collections::{HashMap, HashSet};

use flagsight_proto::Timestamp;

const MAX_PATHS: usize = 4096;

#[derive(Debug, Clone, Default)]
struct ClientStats {
    flows: u64,
    requests: u64,
    errors: u64,
    paths: HashSet<String>,
    first: Option<Timestamp>,
    last: Timestamp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ClientSnapshot {
    pub flows: u64,
    pub requests: u64,
    pub distinct_paths: usize,
    pub error_ratio: f64,
    pub rate_per_min: f64,
}

#[derive(Debug, Default)]
pub struct ClientTracker {
    clients: HashMap<String, ClientStats>,
}

impl ClientTracker {
    pub fn record_flow(&mut self, client: &str, ts: Timestamp) {
        let stats = self.clients.entry(client.to_string()).or_default();
        stats.flows += 1;
        stats.first.get_or_insert(ts);
        stats.last = stats.last.max(ts);
    }

    pub fn record_request(
        &mut self,
        client: &str,
        ts: Timestamp,
        path: &str,
        status: Option<u16>,
    ) -> ClientSnapshot {
        let stats = self.clients.entry(client.to_string()).or_default();
        stats.requests += 1;
        if status.is_some_and(|s| s >= 400) {
            stats.errors += 1;
        }
        if stats.paths.len() < MAX_PATHS && !stats.paths.contains(path) {
            stats.paths.insert(path.to_string());
        }
        stats.first.get_or_insert(ts);
        stats.last = stats.last.max(ts);
        snapshot(stats)
    }

    pub fn snapshot(&self, client: &str) -> ClientSnapshot {
        self.clients.get(client).map(snapshot).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

fn snapshot(stats: &ClientStats) -> ClientSnapshot {
    let span_min = stats
        .first
        .map_or(0.0, |first| stats.last.since(first).as_secs_f64() / 60.0)
        .max(1.0);
    ClientSnapshot {
        flows: stats.flows,
        requests: stats.requests,
        distinct_paths: stats.paths.len(),
        error_ratio: if stats.requests == 0 {
            0.0
        } else {
            stats.errors as f64 / stats.requests as f64
        },
        rate_per_min: stats.requests as f64 / span_min,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_paths_errors_and_rate() {
        let mut t = ClientTracker::default();
        t.record_request("a", Timestamp(0), "/x", Some(200));
        t.record_request("a", Timestamp(30_000_000), "/x", Some(404));
        let s = t.record_request("a", Timestamp(120_000_000), "/y", Some(500));
        assert_eq!(s.requests, 3);
        assert_eq!(s.distinct_paths, 2);
        assert!((s.error_ratio - 2.0 / 3.0).abs() < 1e-9);
        assert!((s.rate_per_min - 1.5).abs() < 1e-9);
        assert_eq!(t.snapshot("b"), ClientSnapshot::default());
    }
}
