use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use flagsight_capture::{CaptureError, PacketSource, RawPacket};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_proto::{ParseError, Timestamp, decode};

use crate::cli::TableArgs;

const CHANNEL_CAPACITY: usize = 4096;
const EXPIRE_EVERY: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Clone, Copy)]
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
}

impl Analyzer {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            table: FlowTable::new(config),
            stats: Stats::default(),
            last_expire: Timestamp::default(),
        }
    }

    pub fn feed(&mut self, raw: &RawPacket) -> Vec<Flow> {
        self.stats.packets += 1;
        self.stats.bytes += u64::from(raw.orig_len);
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
        if raw.ts.since(self.last_expire) >= EXPIRE_EVERY {
            self.last_expire = raw.ts;
            finished.extend(self.table.expire(raw.ts));
        }
        finished
    }

    pub fn finish(mut self) -> (Vec<Flow>, Stats) {
        (self.table.drain(), self.stats)
    }
}

pub fn run(
    source: PacketSource,
    config: FlowConfig,
    mut on_flow: impl FnMut(Flow),
) -> anyhow::Result<Stats> {
    let (rx, handle) = spawn_capture(source);
    let mut analyzer = Analyzer::new(config);
    for item in rx {
        match item {
            Ok(raw) => analyzer.feed(&raw).into_iter().for_each(&mut on_flow),
            Err(e) => {
                eprintln!("warning: capture stopped early: {e}");
                break;
            }
        }
    }
    let (rest, stats) = analyzer.finish();
    rest.into_iter().for_each(&mut on_flow);
    if handle.join().is_err() {
        anyhow::bail!("capture thread panicked");
    }
    Ok(stats)
}
