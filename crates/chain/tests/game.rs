#![allow(clippy::unwrap_used)]

use std::path::Path;

use flagsight_capture::open_file;
use flagsight_chain::{ChainConfig, attack_chains};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_profile::Learner;
use flagsight_proto::{Timestamp, decode};
use regex::bytes::Regex;

fn flows() -> Vec<Flow> {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/data/game.pcap"
    ));
    let mut table = FlowTable::new(FlowConfig::default());
    let mut flows = Vec::new();
    for raw in open_file(path).unwrap() {
        let raw = raw.unwrap();
        flows.extend(table.process(raw.ts, &decode(raw.link, &raw.data).unwrap()));
    }
    flows.extend(table.drain());
    flows.sort_by_key(|f| f.id);
    flows
}

#[test]
fn idor_chain_is_reconstructed_with_dependencies() {
    let flows = flows();
    let flag = Regex::new("[A-Z0-9]{31}=").unwrap();
    let learn_until = Timestamp::from_parts(1_765_000_000 + 120, 0);
    let baseline = Learner::new(flag.clone(), Some(learn_until), []).learn(&flows);
    assert!(!baseline.is_empty());

    let chains = attack_chains(
        &flows,
        &flag,
        Some(&baseline),
        &ChainConfig::default(),
        4096,
    );
    assert!(
        chains
            .iter()
            .all(|c| !c.ips.iter().any(|ip| ip.starts_with("10.10.10.")))
    );

    let idor = chains.iter().find(|c| c.steps.len() == 5).unwrap();
    assert_eq!(idor.ips, ["10.60.5.2"]);
    assert_eq!(idor.leaked_flags.len(), 2);
    assert!(idor.steps[0].title.starts_with("POST /register"));
    let uses_cookie = idor.steps[2]
        .uses
        .iter()
        .any(|d| d.from_step == 1 && d.used_in == "cookie");
    assert!(uses_cookie, "{:?}", idor.steps[2].uses);
    let uses_id = idor.steps[3]
        .uses
        .iter()
        .any(|d| d.from_step == 2 && d.value == "101");
    assert!(uses_id, "{:?}", idor.steps[3].uses);

    assert!(
        chains
            .iter()
            .any(|c| c.ips == ["10.60.6.2"] && c.steps.len() == 1)
    );
}
