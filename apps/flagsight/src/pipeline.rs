use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flagsight_capture::{CaptureError, PacketSource, RawPacket};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_proto::{ParseError, Timestamp, decode};

use crate::cli::TableArgs;

const CHANNEL_CAPACITY: usize = 4096;
const EXPIRE_EVERY: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_secs(1);

#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct Stats {
    pub packets: u64,
    pub decoded: u64,
    pub skipped: u64,
    pub malformed: u64,
    pub bytes: u64,
}

pub fn flow_config(args: &TableArgs) -> FlowConfig {
    FlowConfig {
        idle_timeout: Duration::from_secs(args.idle_timeout),
        max_stream_bytes: args.max_stream_mb * 1024 * 1024,
        ..FlowConfig::default()
    }
}

pub fn spawn_capture(
    source: PacketSource,
) -> (Receiver<Result<RawPacket, CaptureError>>, JoinHandle<()>) {
    let (tx, rx) = sync_channel(CHANNEL_CAPACITY);
    let handle = thread::spawn(move || {
        for item in source {
            let failed = item.is_err();
            if tx.send(item).is_err() || failed {
                break;
            }
        }
    });
    (rx, handle)
}

pub struct Analyzer {
    table: FlowTable,
    stats: Stats,
    last_expire: Timestamp,
    last_packet: Option<(Timestamp, Instant)>,
}

impl Analyzer {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            table: FlowTable::new(config),
            stats: Stats::default(),
            last_expire: Timestamp::default(),
            last_packet: None,
        }
    }

    pub fn feed(&mut self, raw: &RawPacket) -> Vec<Flow> {
        self.stats.packets += 1;
        self.stats.bytes += u64::from(raw.orig_len);
        self.last_packet = Some((raw.ts, Instant::now()));
        let mut finished = match decode(raw.link, &raw.data) {
            Ok(packet) => {
                self.stats.decoded += 1;
                self.table.process(raw.ts, &packet)
            }
            Err(ParseError::Unsupported { .. }) => {
                self.stats.skipped += 1;
                Vec::new()
            }
            Err(_) => {
                self.stats.malformed += 1;
                Vec::new()
            }
        };
        finished.extend(self.expire_at(raw.ts));
        finished
    }

    pub fn tick(&mut self) -> Vec<Flow> {
        let Some((ts, seen_at)) = self.last_packet else {
            return Vec::new();
        };
        let elapsed = u64::try_from(seen_at.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.expire_at(Timestamp(ts.0.saturating_add(elapsed)))
    }

    fn expire_at(&mut self, now: Timestamp) -> Vec<Flow> {
        if now.since(self.last_expire) < EXPIRE_EVERY {
            return Vec::new();
        }
        self.last_expire = now;
        self.table.expire(now)
    }

    pub fn finish(mut self) -> (Vec<Flow>, Stats) {
        (self.table.drain(), self.stats)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    Capture,
    Wall,
}

pub fn run(
    source: PacketSource,
    config: FlowConfig,
    clock: Clock,
    mut on_flow: impl FnMut(Flow),
) -> anyhow::Result<Stats> {
    let (rx, handle) = spawn_capture(source);
    let mut analyzer = Analyzer::new(config);
    loop {
        let item = match clock {
            Clock::Capture => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Clock::Wall => rx.recv_timeout(TICK),
        };
        match item {
            Ok(Ok(raw)) => analyzer.feed(&raw).into_iter().for_each(&mut on_flow),
            Ok(Err(e)) => {
                eprintln!("warning: capture stopped early: {e}");
                break;
            }
            Err(RecvTimeoutError::Timeout) => analyzer.tick().into_iter().for_each(&mut on_flow),
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let (rest, stats) = analyzer.finish();
    rest.into_iter().for_each(&mut on_flow);
    if handle.join().is_err() {
        anyhow::bail!("capture thread panicked");
    }
    Ok(stats)
}

pub fn collect_flows(
    path: &std::path::Path,
    args: &TableArgs,
) -> anyhow::Result<(Vec<Flow>, Stats)> {
    let source = flagsight_capture::open_file(path)
        .map_err(anyhow::Error::from)
        .map_err(|e| e.context(format!("cannot open {}", path.display())))?;
    let mut flows = Vec::new();
    let stats = run(source, flow_config(args), Clock::Capture, |flow| {
        flows.push(flow)
    })?;
    flows.sort_by_key(|f| f.id);
    Ok((flows, stats))
}
