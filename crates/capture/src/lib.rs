mod error;
#[cfg(feature = "live")]
pub mod live;
pub mod pcap_file;
pub mod pcapng;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

pub use error::CaptureError;
use flagsight_proto::{LinkType, Timestamp};

#[derive(Debug, Clone)]
pub struct RawPacket {
    pub ts: Timestamp,
    pub link: LinkType,
    pub data: Vec<u8>,
    pub orig_len: u32,
}

pub type PacketSource = Box<dyn Iterator<Item = Result<RawPacket, CaptureError>> + Send>;

pub fn open_file(path: &Path) -> Result<PacketSource, CaptureError> {
    let mut reader = BufReader::new(File::open(path)?);
    let head = reader.fill_buf()?;
    if head.len() < 4 {
        return Err(CaptureError::UnknownFormat);
    }
    let magic = [head[0], head[1], head[2], head[3]];
    if pcapng::is_pcapng(magic) {
        Ok(Box::new(pcapng::PcapNgReader::new(reader)?))
    } else {
        Ok(Box::new(pcap_file::PcapReader::new(reader)?))
    }
}
