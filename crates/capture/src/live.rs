use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use flagsight_proto::{LinkType, Timestamp};
use pcap::{Active, Capture, Device};

use crate::{CaptureError, RawPacket};

const READ_TIMEOUT_MS: i32 = 100;
const IDLE_SLEEP: Duration = Duration::from_millis(20);

pub struct LiveCapture {
    capture: Capture<Active>,
    link: LinkType,
    stop: Arc<AtomicBool>,
}

impl LiveCapture {
    pub fn open(
        interface: &str,
        filter: Option<&str>,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, CaptureError> {
        let mut capture = Capture::from_device(interface)?
            .promisc(true)
            .snaplen(65535)
            .timeout(READ_TIMEOUT_MS)
            .immediate_mode(true)
            .open()?
            .setnonblock()?;
        if let Some(filter) = filter {
            capture.filter(filter, true)?;
        }
        let dlt = capture.get_datalink().0;
        let link = u32::try_from(dlt)
            .ok()
            .and_then(LinkType::from_dlt)
            .ok_or(CaptureError::UnsupportedLinkType(dlt as u32))?;
        Ok(Self {
            capture,
            link,
            stop,
        })
    }

    pub fn interfaces() -> Result<Vec<String>, CaptureError> {
        Ok(Device::list()?.into_iter().map(|d| d.name).collect())
    }
}

impl Iterator for LiveCapture {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return None;
            }
            match self.capture.next_packet() {
                Ok(packet) => {
                    let secs = u64::try_from(packet.header.ts.tv_sec).unwrap_or(0);
                    let micros = u64::try_from(packet.header.ts.tv_usec).unwrap_or(0);
                    return Some(Ok(RawPacket {
                        ts: Timestamp::from_parts(secs, micros),
                        link: self.link,
                        data: packet.data.to_vec(),
                        orig_len: packet.header.len,
                    }));
                }
                Err(pcap::Error::TimeoutExpired) => thread::sleep(IDLE_SLEEP),
                Err(pcap::Error::NoMorePackets) => return None,
                Err(e) => return Some(Err(e.into())),
            }
        }
    }
}
