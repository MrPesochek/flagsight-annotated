use std::io::{ErrorKind, Read};

use flagsight_proto::{LinkType, Timestamp};

use crate::{CaptureError, RawPacket};

const MAGIC_MICROS: u32 = 0xa1b2_c3d4;
const MAGIC_NANOS: u32 = 0xa1b2_3c4d;
const MAX_RECORD: u32 = 256 * 1024;

pub struct PcapReader<R> {
    reader: R,
    big_endian: bool,
    nanos: bool,
    link: LinkType,
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut header = [0u8; 24];
        reader.read_exact(&mut header)?;
        let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let (big_endian, nanos) = match (magic_le, magic_be) {
            (MAGIC_MICROS, _) => (false, false),
            (MAGIC_NANOS, _) => (false, true),
            (_, MAGIC_MICROS) => (true, false),
            (_, MAGIC_NANOS) => (true, true),
            _ => return Err(CaptureError::UnknownFormat),
        };
        let mut this = Self {
            reader,
            big_endian,
            nanos,
            link: LinkType::Ethernet,
        };
        let dlt = this.u32(&header, 20);
        this.link = LinkType::from_dlt(dlt).ok_or(CaptureError::UnsupportedLinkType(dlt))?;
        Ok(this)
    }

    pub fn link_type(&self) -> LinkType {
        self.link
    }

    fn u32(&self, buf: &[u8], at: usize) -> u32 {
        let bytes = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    fn read_record(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let mut header = [0u8; 16];
        if !read_exact_or_eof(&mut self.reader, &mut header)? {
            return Ok(None);
        }
        let secs = u64::from(self.u32(&header, 0));
        let frac = u64::from(self.u32(&header, 4));
        let caplen = self.u32(&header, 8);
        let orig_len = self.u32(&header, 12);
        if caplen > MAX_RECORD {
            return Err(CaptureError::Corrupted("record larger than 256 KiB"));
        }

        let mut data = vec![0u8; caplen as usize];
        self.reader.read_exact(&mut data)?;
        let micros = if self.nanos { frac / 1000 } else { frac };
        Ok(Some(RawPacket {
            ts: Timestamp::from_parts(secs, micros),
            link: self.link,
            data,
            orig_len,
        }))
    }
}

impl<R: Read> Iterator for PcapReader<R> {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_record().transpose()
    }
}

pub(crate) fn read_exact_or_eof(
    reader: &mut impl Read,
    buf: &mut [u8],
) -> Result<bool, CaptureError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(CaptureError::Corrupted(
                    "file ends in the middle of a record",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_pcap() -> Vec<u8> {
        let mut file = Vec::new();
        file.extend_from_slice(&MAGIC_MICROS.to_le_bytes());
        file.extend_from_slice(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&65535u32.to_le_bytes());
        file.extend_from_slice(&101u32.to_le_bytes());
        file.extend_from_slice(&10u32.to_le_bytes());
        file.extend_from_slice(&500u32.to_le_bytes());
        file.extend_from_slice(&3u32.to_le_bytes());
        file.extend_from_slice(&3u32.to_le_bytes());
        file.extend_from_slice(&[1, 2, 3]);
        file
    }

    #[test]
    fn reads_records() {
        let file = tiny_pcap();
        let reader = PcapReader::new(&file[..]).unwrap();
        assert_eq!(reader.link_type(), LinkType::RawIp);
        let packets: Vec<_> = reader.collect::<Result<_, _>>().unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].data, vec![1, 2, 3]);
        assert_eq!(packets[0].ts, Timestamp::from_parts(10, 500));
    }

    #[test]
    fn truncated_record_is_an_error() {
        let mut file = tiny_pcap();
        file.pop();
        let mut reader = PcapReader::new(&file[..]).unwrap();
        assert!(reader.next().unwrap().is_err());
    }

    #[test]
    fn bad_magic_is_rejected() {
        let file = [0u8; 24];
        assert!(matches!(
            PcapReader::new(&file[..]),
            Err(CaptureError::UnknownFormat)
        ));
    }
}
