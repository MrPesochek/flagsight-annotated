#![allow(clippy::unwrap_used)]

use std::path::Path;

use flagsight_capture::open_file;
use flagsight_flow::{AppProto, Direction, FlowConfig, FlowState, FlowTable, L4, http_exchanges};
use flagsight_proto::decode;

fn load(name: &str) -> Vec<flagsight_flow::Flow> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/data")
        .join(name);
    let mut table = FlowTable::new(FlowConfig::default());
    let mut flows = Vec::new();
    for raw in open_file(&path).unwrap() {
        let raw = raw.unwrap();
        let packet = decode(raw.link, &raw.data).unwrap();
        flows.extend(table.process(raw.ts, &packet));
    }
    flows.extend(table.drain());
    flows.sort_by_key(|f| f.id);
    flows
}

#[test]
fn reassembles_http_with_reordered_and_retransmitted_segments() {
    let flows = load("stage1.pcap");
    assert_eq!(flows.len(), 3);

    let http = &flows[0];
    assert_eq!(http.app_proto(), AppProto::Http);
    assert_eq!(http.state, FlowState::Closed);
    assert_eq!(http.server.port, 8080);
    assert!(!http.is_truncated());

    let exchanges = http_exchanges(http);
    assert_eq!(exchanges.len(), 3);
    let gz = exchanges[1].response.as_ref().unwrap();
    assert!(gz.decoded_body().ends_with(b" saved"));
    let chunked = exchanges[2].response.as_ref().unwrap();
    assert_eq!(&chunked.body[..], b"secret: TEAM001_AAAAAAAAAAAAAAAAAAAAA=");
}

#[test]
fn raw_tcp_and_dns_flows() {
    let flows = load("stage1.pcap");
    let vault = &flows[1];
    assert_eq!(vault.client.port, 52000);
    assert!(vault.stream(Direction::ToClient).starts_with(b"Welcome"));
    assert_eq!(vault.stream(Direction::ToServer), b"get 1\n");
    assert_eq!(vault.client_syn.as_ref().unwrap().ttl, 61);

    let dns = &flows[2];
    assert_eq!(dns.l4, L4::Udp);
    assert_eq!(dns.app_proto(), AppProto::Dns);
    assert_eq!(dns.datagrams.len(), 2);
}
