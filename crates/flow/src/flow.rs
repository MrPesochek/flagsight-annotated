use std::time::Duration;

use flagsight_proto::Timestamp;
use flagsight_proto::dns::DnsMessage;
use flagsight_proto::http::{looks_like_request, looks_like_response};
use flagsight_proto::tcp::TcpOptions;
use flagsight_proto::tls::looks_like_tls;

use crate::key::{Direction, Endpoint, L4};
use crate::reassembly::Reassembler;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynInfo {
    pub ttl: u8,
    pub window: u16,
    pub dont_fragment: bool,
    pub options: TcpOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    Open,
    Closed,
    Reset,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppProto {
    Http,
    Tls,
    Dns,
    Unknown,
}

impl std::fmt::Display for AppProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Unknown => "?",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub dir: Direction,
    pub offset: usize,
    pub len: usize,
    pub ts: Timestamp,
}

#[derive(Debug, Clone)]
pub struct Datagram {
    pub dir: Direction,
    pub ts: Timestamp,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub id: u64,
    pub l4: L4,
    pub client: Endpoint,
    pub server: Endpoint,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub ttl: [Option<u8>; 2],
    pub client_syn: Option<SynInfo>,
    pub server_syn: Option<SynInfo>,
    pub fin: [bool; 2],
    pub state: FlowState,
    pub streams: [Reassembler; 2],
    pub chunks: Vec<Chunk>,
    pub datagrams: Vec<Datagram>,
}

impl Flow {
    pub fn new(
        id: u64,
        l4: L4,
        client: Endpoint,
        server: Endpoint,
        ts: Timestamp,
        limit: usize,
    ) -> Self {
        Self {
            id,
            l4,
            client,
            server,
            first_seen: ts,
            last_seen: ts,
            packets: [0; 2],
            bytes: [0; 2],
            ttl: [None; 2],
            client_syn: None,
            server_syn: None,
            fin: [false; 2],
            state: FlowState::Open,
            streams: [Reassembler::new(limit), Reassembler::new(limit)],
            chunks: Vec::new(),
            datagrams: Vec::new(),
        }
    }

    pub fn direction_of(&self, src: Endpoint) -> Direction {
        if src == self.client {
            Direction::ToServer
        } else {
            Direction::ToClient
        }
    }

    pub fn stream(&self, dir: Direction) -> &[u8] {
        self.streams[dir.index()].data()
    }

    pub fn duration(&self) -> Duration {
        self.last_seen.since(self.first_seen)
    }

    pub fn record_chunk(&mut self, dir: Direction, offset: usize, len: usize, ts: Timestamp) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.chunks.last_mut()
            && last.dir == dir
            && last.offset + last.len == offset
        {
            last.len += len;
            return;
        }
        self.chunks.push(Chunk {
            dir,
            offset,
            len,
            ts,
        });
    }

    pub fn timestamp_at(&self, dir: Direction, offset: usize) -> Timestamp {
        self.chunks
            .iter()
            .filter(|c| c.dir == dir)
            .find(|c| offset < c.offset + c.len)
            .map_or(self.first_seen, |c| c.ts)
    }

    pub fn segments(&self) -> impl Iterator<Item = (Chunk, &[u8])> + '_ {
        self.chunks.iter().map(|c| {
            let data = self.stream(c.dir);
            let end = (c.offset + c.len).min(data.len());
            (*c, &data[c.offset.min(end)..end])
        })
    }

    pub fn app_proto(&self) -> AppProto {
        match self.l4 {
            L4::Tcp => {
                let up = self.stream(Direction::ToServer);
                let down = self.stream(Direction::ToClient);
                if looks_like_request(up) || looks_like_response(down) {
                    AppProto::Http
                } else if looks_like_tls(up) {
                    AppProto::Tls
                } else {
                    AppProto::Unknown
                }
            }
            L4::Udp => {
                let is_dns = self.server.port == 53
                    || self.datagrams.first().is_some_and(|d| {
                        DnsMessage::parse(&d.data).is_ok_and(|m| !m.questions.is_empty())
                    });
                if is_dns {
                    AppProto::Dns
                } else {
                    AppProto::Unknown
                }
            }
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.streams.iter().any(|s| s.truncated || s.gaps > 0)
    }
}
