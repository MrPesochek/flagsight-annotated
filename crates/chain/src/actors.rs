use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use crate::event::Event;

#[derive(Debug, Clone, Copy)]
pub struct ChainConfig {
    pub idle_gap: Duration,
    pub link_by_fingerprint: bool,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            idle_gap: Duration::from_secs(30),
            link_by_fingerprint: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session<'a> {
    pub events: Vec<Event<'a>>,
}

#[derive(Debug, Clone)]
pub struct Actor<'a> {
    pub id: usize,
    pub ips: BTreeSet<IpAddr>,
    pub fingerprints: BTreeSet<String>,
    pub is_checker: bool,
    pub sessions: Vec<Session<'a>>,
}

struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    fn find(&mut self, x: usize) -> usize {
        let mut root = x;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        let mut node = x;
        while self.parent[node] != root {
            let next = self.parent[node];
            self.parent[node] = root;
            node = next;
        }
        root
    }

    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb.max(ra)] = rb.min(ra);
        }
    }
}

pub fn group_actors<'a>(events: Vec<Event<'a>>, config: &ChainConfig) -> Vec<Actor<'a>> {
    let mut set = DisjointSet::new(events.len());
    let mut first_by_key: HashMap<String, usize> = HashMap::new();
    for (i, event) in events.iter().enumerate() {
        let mut keys = vec![format!("ip:{}", event.flow.client.ip)];
        keys.extend(event.tokens.iter().map(|t| format!("token:{t}")));
        if config.link_by_fingerprint && event.rich_fingerprint && !event.is_checker {
            keys.push(format!("fp:{}", event.fingerprint));
        }
        if event.is_checker {
            keys.push("checker".to_string());
        }
        for key in keys {
            match first_by_key.get(&key) {
                Some(&j) => set.union(i, j),
                None => {
                    first_by_key.insert(key, i);
                }
            }
        }
    }

    let mut groups: Vec<Vec<Event<'a>>> = Vec::new();
    let mut slot_of_root: HashMap<usize, usize> = HashMap::new();
    for (i, event) in events.into_iter().enumerate() {
        let root = set.find(i);
        let slot = *slot_of_root.entry(root).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[slot].push(event);
    }

    groups
        .into_iter()
        .enumerate()
        .map(|(id, events)| Actor {
            id,
            ips: events.iter().map(|e| e.flow.client.ip).collect(),
            fingerprints: events.iter().map(|e| e.fingerprint.clone()).collect(),
            is_checker: events.iter().any(|e| e.is_checker),
            sessions: split_sessions(events, config),
        })
        .collect()
}

fn split_sessions<'a>(events: Vec<Event<'a>>, config: &ChainConfig) -> Vec<Session<'a>> {
    let mut sessions: Vec<Session<'a>> = Vec::new();
    for event in events {
        let starts_new = match sessions.last().and_then(|s| s.events.last()) {
            None => true,
            Some(prev) => {
                event.ts.since(prev.ts) > config.idle_gap
                    || event.is_register()
                    || (event.is_login() && !prev.is_register())
            }
        };
        if starts_new {
            sessions.push(Session { events: Vec::new() });
        }
        if let Some(session) = sessions.last_mut() {
            session.events.push(event);
        }
    }
    sessions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disjoint_set_merges_transitively() {
        let mut set = DisjointSet::new(5);
        set.union(0, 1);
        set.union(3, 4);
        set.union(1, 4);
        assert_eq!(set.find(3), set.find(0));
        assert_ne!(set.find(2), set.find(0));
    }
}
