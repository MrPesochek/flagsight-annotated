use std::collections::HashMap;
use std::time::Duration;

use flagsight_proto::tcp::{TcpFlags, TcpSegment};
use flagsight_proto::{Packet, Timestamp, Transport};

use crate::flow::{Datagram, Flow, FlowState, SynInfo};
use crate::key::{Direction, Endpoint, FlowKey, L4};

#[derive(Debug, Clone, Copy)]
pub struct FlowConfig {
    pub idle_timeout: Duration,
    pub max_stream_bytes: usize,
    pub max_datagrams: usize,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(60),
            max_stream_bytes: 16 * 1024 * 1024,
            max_datagrams: 1024,
        }
    }
}

#[derive(Debug, Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    closed: HashMap<FlowKey, Timestamp>,
    next_id: u64,
    config: FlowConfig,
}

impl FlowTable {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            flows: HashMap::new(),
            closed: HashMap::new(),
            next_id: 1,
            config,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn process(&mut self, ts: Timestamp, packet: &Packet<'_>) -> Vec<Flow> {
        match &packet.transport {
            Transport::Tcp(seg) => self.process_tcp(ts, packet, seg),
            Transport::Udp(udp) => {
                let src = Endpoint::new(packet.ip.src, udp.src_port);
                let dst = Endpoint::new(packet.ip.dst, udp.dst_port);
                self.process_udp(ts, packet.ip.ttl, src, dst, udp.payload);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    pub fn expire(&mut self, now: Timestamp) -> Vec<Flow> {
        let timeout = self.config.idle_timeout;
        self.closed.retain(|_, t| now.since(*t) <= timeout);
        let stale: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| now.since(f.last_seen) > timeout)
            .map(|(k, _)| *k)
            .collect();
        stale
            .into_iter()
            .filter_map(|k| self.finish(&k, FlowState::Expired))
            .collect()
    }

    pub fn drain(&mut self) -> Vec<Flow> {
        let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
        let mut flows: Vec<Flow> = keys
            .into_iter()
            .filter_map(|k| self.finish(&k, FlowState::Expired))
            .collect();
        flows.sort_by_key(|f| f.id);
        flows
    }

    fn finish(&mut self, key: &FlowKey, state: FlowState) -> Option<Flow> {
        let mut flow = self.flows.remove(key)?;
        if flow.state == FlowState::Open {
            flow.state = state;
        }
        if matches!(flow.state, FlowState::Closed | FlowState::Reset) {
            self.closed.insert(*key, flow.last_seen);
        }
        for dir in [Direction::ToServer, Direction::ToClient] {
            let offset = flow.streams[dir.index()].len();
            let added = flow.streams[dir.index()].flush();
            flow.record_chunk(dir, offset, added, flow.last_seen);
        }
        Some(flow)
    }

    fn recently_closed(&self, key: &FlowKey, now: Timestamp) -> bool {
        self.closed
            .get(key)
            .is_some_and(|t| now.since(*t) <= self.config.idle_timeout)
    }

    fn allocate_id(&mut self) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    fn process_tcp(
        &mut self,
        ts: Timestamp,
        packet: &Packet<'_>,
        seg: &TcpSegment<'_>,
    ) -> Vec<Flow> {
        let src = Endpoint::new(packet.ip.src, seg.src_port);
        let dst = Endpoint::new(packet.ip.dst, seg.dst_port);
        let key = FlowKey::new(L4::Tcp, src, dst);
        let mut finished = Vec::new();

        let reused = seg.flags.is_syn()
            && self
                .flows
                .get(&key)
                .is_some_and(|f| f.streams[Direction::ToServer.index()].isn() != Some(seg.seq));
        if reused {
            finished.extend(self.finish(&key, FlowState::Closed));
        }

        if !self.flows.contains_key(&key) {
            if seg.flags.has(TcpFlags::SYN) {
                self.closed.remove(&key);
            } else if seg.payload.is_empty() || self.recently_closed(&key, ts) {
                return finished;
            }
            let (client, server) = if seg.flags.is_syn() {
                (src, dst)
            } else if seg.flags.is_syn_ack() || seg.src_port < seg.dst_port {
                (dst, src)
            } else {
                (src, dst)
            };
            let id = self.allocate_id();
            let flow = Flow::new(
                id,
                L4::Tcp,
                client,
                server,
                ts,
                self.config.max_stream_bytes,
            );
            self.flows.insert(key, flow);
        }

        let Some(flow) = self.flows.get_mut(&key) else {
            return finished;
        };
        let dir = flow.direction_of(src);
        let i = dir.index();
        flow.last_seen = ts;
        flow.packets[i] += 1;
        flow.bytes[i] += seg.payload.len() as u64;
        flow.ttl[i].get_or_insert(packet.ip.ttl);

        if seg.flags.has(TcpFlags::SYN) {
            let info = SynInfo {
                ttl: packet.ip.ttl,
                window: seg.window,
                dont_fragment: packet.ip.dont_fragment,
                options: seg.options(),
            };
            match dir {
                Direction::ToServer => flow.client_syn.get_or_insert(info),
                Direction::ToClient => flow.server_syn.get_or_insert(info),
            };
            flow.streams[i].set_isn(seg.seq);
        }

        let data_seq = if seg.flags.has(TcpFlags::SYN) {
            seg.seq.wrapping_add(1)
        } else {
            seg.seq
        };
        let offset = flow.streams[i].len();
        let added = flow.streams[i].push(data_seq, seg.payload);
        flow.record_chunk(dir, offset, added, ts);

        if seg.flags.has(TcpFlags::RST) {
            finished.extend(self.finish(&key, FlowState::Reset));
        } else if seg.flags.has(TcpFlags::FIN) {
            flow.fin[i] = true;
            if flow.fin.iter().all(|&f| f) {
                finished.extend(self.finish(&key, FlowState::Closed));
            }
        }
        finished
    }

    fn process_udp(
        &mut self,
        ts: Timestamp,
        ttl: u8,
        src: Endpoint,
        dst: Endpoint,
        payload: &[u8],
    ) {
        let key = FlowKey::new(L4::Udp, src, dst);
        if !self.flows.contains_key(&key) {
            let (client, server) = if src.port < dst.port {
                (dst, src)
            } else {
                (src, dst)
            };
            let id = self.allocate_id();
            let flow = Flow::new(
                id,
                L4::Udp,
                client,
                server,
                ts,
                self.config.max_stream_bytes,
            );
            self.flows.insert(key, flow);
        }
        let max_datagrams = self.config.max_datagrams;
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        let dir = flow.direction_of(src);
        let i = dir.index();
        flow.last_seen = ts;
        flow.packets[i] += 1;
        flow.bytes[i] += payload.len() as u64;
        flow.ttl[i].get_or_insert(ttl);
        if flow.datagrams.len() < max_datagrams {
            flow.datagrams.push(Datagram {
                dir,
                ts,
                data: payload.to_vec(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use flagsight_proto::ip::{IpPacket, IpProto};

    use super::*;

    fn tcp(from_client: bool, flags: u8, seq: u32, payload: &'static [u8]) -> Packet<'static> {
        let (c, s) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let (src, dst, sp, dp) = if from_client {
            (c, s, 40000, 80)
        } else {
            (s, c, 80, 40000)
        };
        Packet {
            ip: IpPacket {
                src,
                dst,
                proto: IpProto::Tcp,
                ttl: 64,
                id: 0,
                dont_fragment: true,
                fragment: false,
                total_len: 0,
                payload: &[],
            },
            transport: Transport::Tcp(TcpSegment {
                src_port: sp,
                dst_port: dp,
                seq,
                ack: 0,
                flags: TcpFlags(flags),
                window: 1024,
                options_raw: &[],
                payload,
            }),
        }
    }

    #[test]
    fn syn_retransmit_is_not_a_new_connection() {
        let mut t = FlowTable::new(FlowConfig::default());
        assert!(
            t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b""))
                .is_empty()
        );
        assert!(
            t.process(Timestamp(1), &tcp(true, TcpFlags::SYN, 100, b""))
                .is_empty()
        );
        assert_eq!(t.len(), 1);
        let old = t.process(Timestamp(2), &tcp(true, TcpFlags::SYN, 999, b""));
        assert_eq!(old.len(), 1);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn data_in_syn_keeps_first_byte() {
        let mut t = FlowTable::new(FlowConfig::default());
        t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b"GET"));
        t.process(Timestamp(1), &tcp(true, TcpFlags::ACK, 104, b" /"));
        let flows = t.drain();
        assert_eq!(flows[0].stream(Direction::ToServer), b"GET /");
    }

    #[test]
    fn late_segment_after_close_is_dropped() {
        let mut t = FlowTable::new(FlowConfig::default());
        t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b""));
        t.process(Timestamp(1), &tcp(true, TcpFlags::ACK, 101, b"hi"));
        t.process(
            Timestamp(2),
            &tcp(true, TcpFlags::FIN | TcpFlags::ACK, 103, b""),
        );
        let closed = t.process(
            Timestamp(3),
            &tcp(false, TcpFlags::FIN | TcpFlags::ACK, 500, b""),
        );
        assert_eq!(closed.len(), 1);
        t.process(Timestamp(4), &tcp(true, TcpFlags::ACK, 101, b"hi"));
        assert!(t.is_empty());
    }
}
