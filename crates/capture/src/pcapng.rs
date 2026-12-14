use std::io::Read;

use flagsight_proto::{LinkType, Timestamp};

use crate::pcap_file::read_exact_or_eof;
use crate::{CaptureError, RawPacket};

const BLOCK_SECTION_HEADER: u32 = 0x0a0d_0d0a;
const BLOCK_INTERFACE: u32 = 0x0000_0001;
const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
const OPTION_TS_RESOLUTION: u16 = 9;
const MAX_BLOCK: u32 = 16 * 1024 * 1024;

pub fn is_pcapng(magic: [u8; 4]) -> bool {
    u32::from_le_bytes(magic) == BLOCK_SECTION_HEADER
}

#[derive(Debug, Clone, Copy)]
struct Interface {
    link: Option<LinkType>,
    dlt: u32,
    units_per_sec: u64,
}

pub struct PcapNgReader<R> {
    reader: R,
    big_endian: bool,
    interfaces: Vec<Interface>,
}

impl<R: Read> PcapNgReader<R> {
    pub fn new(reader: R) -> Result<Self, CaptureError> {
        Ok(Self {
            reader,
            big_endian: false,
            interfaces: Vec::new(),
        })
    }

    fn u16(&self, buf: &[u8], at: usize) -> u16 {
        let bytes = [buf[at], buf[at + 1]];
        if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }
    }

    fn u32(&self, buf: &[u8], at: usize) -> u32 {
        let bytes = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    fn next_block(&mut self) -> Result<Option<(u32, Vec<u8>)>, CaptureError> {
        let mut head = [0u8; 8];
        if !read_exact_or_eof(&mut self.reader, &mut head)? {
            return Ok(None);
        }
        let kind = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        if kind == BLOCK_SECTION_HEADER {
            let mut magic = [0u8; 4];
            self.reader.read_exact(&mut magic)?;
            self.big_endian = match u32::from_le_bytes(magic) {
                BYTE_ORDER_MAGIC => false,
                _ if u32::from_be_bytes(magic) == BYTE_ORDER_MAGIC => true,
                _ => return Err(CaptureError::UnknownFormat),
            };
            self.interfaces.clear();
            let total = self.u32(&head, 4);
            let rest = self.checked_len(total, 12)?;
            let mut body = vec![0u8; rest];
            self.reader.read_exact(&mut body)?;
            return Ok(Some((kind, Vec::new())));
        }

        let kind = self.u32(&head, 0);
        let total = self.u32(&head, 4);
        let rest = self.checked_len(total, 8)?;
        let mut body = vec![0u8; rest];
        self.reader.read_exact(&mut body)?;
        body.truncate(rest.saturating_sub(4));
        Ok(Some((kind, body)))
    }

    fn checked_len(&self, total: u32, already_read: u32) -> Result<usize, CaptureError> {
        if total < already_read + 4 || total > MAX_BLOCK || !total.is_multiple_of(4) {
            return Err(CaptureError::Corrupted("bad pcapng block length"));
        }
        Ok((total - already_read) as usize)
    }

    fn add_interface(&mut self, body: &[u8]) -> Result<(), CaptureError> {
        if body.len() < 8 {
            return Err(CaptureError::Corrupted("short interface block"));
        }
        let dlt = u32::from(self.u16(body, 0));
        let mut units_per_sec = 1_000_000;
        let mut pos = 8;
        while pos + 4 <= body.len() {
            let code = self.u16(body, pos);
            let len = usize::from(self.u16(body, pos + 2));
            if code == 0 {
                break;
            }
            if code == OPTION_TS_RESOLUTION && len >= 1 && pos + 4 < body.len() {
                let raw = body[pos + 4];
                let exp = u32::from(raw & 0x7f);
                units_per_sec = if raw & 0x80 == 0 {
                    10u64.checked_pow(exp).unwrap_or(1_000_000)
                } else {
                    2u64.checked_pow(exp).unwrap_or(1_000_000)
                };
            }
            pos += 4 + len.div_ceil(4) * 4;
        }
        self.interfaces.push(Interface {
            link: LinkType::from_dlt(dlt),
            dlt,
            units_per_sec,
        });
        Ok(())
    }

    fn packet(
        &self,
        iface_id: usize,
        ts_units: u64,
        data: &[u8],
        orig_len: u32,
    ) -> Result<RawPacket, CaptureError> {
        let iface = self
            .interfaces
            .get(iface_id)
            .ok_or(CaptureError::Corrupted(
                "packet references unknown interface",
            ))?;
        let link = iface
            .link
            .ok_or(CaptureError::UnsupportedLinkType(iface.dlt))?;
        let micros = u128::from(ts_units) * 1_000_000 / u128::from(iface.units_per_sec);
        Ok(RawPacket {
            ts: Timestamp(u64::try_from(micros).unwrap_or(u64::MAX)),
            link,
            data: data.to_vec(),
            orig_len,
        })
    }

    fn read_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        while let Some((kind, body)) = self.next_block()? {
            match kind {
                BLOCK_INTERFACE => self.add_interface(&body)?,
                BLOCK_ENHANCED_PACKET => {
                    if body.len() < 20 {
                        return Err(CaptureError::Corrupted("short packet block"));
                    }
                    let iface = self.u32(&body, 0) as usize;
                    let ts = u64::from(self.u32(&body, 4)) << 32 | u64::from(self.u32(&body, 8));
                    let caplen = self.u32(&body, 12) as usize;
                    let orig_len = self.u32(&body, 16);
                    let data = body
                        .get(20..20 + caplen)
                        .ok_or(CaptureError::Corrupted("packet longer than block"))?;
                    return self.packet(iface, ts, data, orig_len).map(Some);
                }
                BLOCK_SIMPLE_PACKET => {
                    if body.len() < 4 {
                        return Err(CaptureError::Corrupted("short simple packet block"));
                    }
                    let orig_len = self.u32(&body, 0);
                    let caplen = (orig_len as usize).min(body.len() - 4);
                    return self.packet(0, 0, &body[4..4 + caplen], orig_len).map(Some);
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

impl<R: Read> Iterator for PcapNgReader<R> {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_packet().transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let total = (12 + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&total.to_le_bytes());
        out
    }

    #[test]
    fn reads_enhanced_packets_with_nanosecond_resolution() {
        let mut shb = Vec::new();
        shb.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&u64::MAX.to_le_bytes());

        let mut idb = vec![101, 0, 0, 0, 0, 0, 1, 0];
        idb.extend_from_slice(&[9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);

        let ts: u64 = 2_000_000_500;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ts as u32).to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(&3u32.to_le_bytes());
        epb.extend_from_slice(&[7, 8, 9, 0]);

        let mut file = block(BLOCK_SECTION_HEADER, &shb);
        file.extend(block(BLOCK_INTERFACE, &idb));
        file.extend(block(BLOCK_ENHANCED_PACKET, &epb));

        let packets: Vec<_> = PcapNgReader::new(&file[..])
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].link, LinkType::RawIp);
        assert_eq!(packets[0].data, vec![7, 8, 9]);
        assert_eq!(packets[0].ts, Timestamp(2_000_000));
    }
}
