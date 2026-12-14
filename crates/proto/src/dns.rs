use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ParseError;
use crate::bytes::{Reader, be16, need};

const MAX_POINTER_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Name(String),
    Txt(String),
    Other(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: DnsData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

impl DnsMessage {
    pub fn parse(buf: &[u8]) -> Result<Self, ParseError> {
        need(buf, 12, "dns")?;
        let flags = be16(buf, 2);
        let qdcount = be16(buf, 4);
        let ancount = be16(buf, 6);
        if qdcount > 64 || ancount > 256 {
            return Err(ParseError::malformed("dns", "too many records"));
        }

        let mut reader = Reader::new(buf, "dns");
        reader.skip(12)?;

        let mut questions = Vec::with_capacity(usize::from(qdcount));
        for _ in 0..qdcount {
            let name = read_name(buf, &mut reader)?;
            let qtype = reader.u16()?;
            reader.skip(2)?;
            questions.push(DnsQuestion { name, qtype });
        }

        let mut answers = Vec::with_capacity(usize::from(ancount));
        for _ in 0..ancount {
            let name = read_name(buf, &mut reader)?;
            let rtype = reader.u16()?;
            reader.skip(2)?;
            let ttl = reader.u32()?;
            let rdlen = usize::from(reader.u16()?);
            let rdata_start = reader.pos();
            let rdata = reader.take(rdlen)?;
            let data = match (rtype, rdlen) {
                (1, 4) => DnsData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    DnsData::Aaaa(Ipv6Addr::from(octets))
                }
                (2 | 5 | 12, _) => {
                    let mut sub = Reader::new(buf, "dns");
                    sub.skip(rdata_start)?;
                    DnsData::Name(read_name(buf, &mut sub)?)
                }
                (16, _) => DnsData::Txt(read_txt(rdata)),
                _ => DnsData::Other(rdlen),
            };
            answers.push(DnsAnswer {
                name,
                rtype,
                ttl,
                data,
            });
        }

        Ok(Self {
            id: be16(buf, 0),
            is_response: flags & 0x8000 != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            rcode: (flags & 0x000f) as u8,
            questions,
            answers,
        })
    }
}

fn read_name(packet: &[u8], reader: &mut Reader<'_>) -> Result<String, ParseError> {
    let mut name = String::new();
    let mut pos = reader.pos();
    let mut jumped = false;
    let mut jumps = 0;

    loop {
        need(packet, pos + 1, "dns")?;
        let len = packet[pos];
        match len & 0xc0 {
            0xc0 => {
                need(packet, pos + 2, "dns")?;
                let target = usize::from(be16(packet, pos) & 0x3fff);
                if !jumped {
                    reader.skip(pos + 2 - reader.pos())?;
                    jumped = true;
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(ParseError::malformed("dns", "compression loop"));
                }
                pos = target;
            }
            0x00 => {
                let len = usize::from(len);
                if len == 0 {
                    if !jumped {
                        reader.skip(pos + 1 - reader.pos())?;
                    }
                    return Ok(name);
                }
                need(packet, pos + 1 + len, "dns")?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(&packet[pos + 1..pos + 1 + len]));
                pos += 1 + len;
                if name.len() > 255 {
                    return Err(ParseError::malformed("dns", "name too long"));
                }
            }
            _ => return Err(ParseError::malformed("dns", "bad label type")),
        }
    }
}

fn read_txt(rdata: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < rdata.len() {
        let len = usize::from(rdata[i]);
        let end = (i + 1 + len).min(rdata.len());
        out.push_str(&String::from_utf8_lossy(&rdata[i + 1..end]));
        i = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> Vec<u8> {
        let mut msg = vec![0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        msg.extend_from_slice(b"\x04team\x03ctf\x00");
        msg.extend_from_slice(&[0, 1, 0, 1]);
        msg.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 60, 1, 2]);
        msg
    }

    #[test]
    fn parses_question_and_compressed_answer() {
        let msg = DnsMessage::parse(&response()).unwrap();
        assert!(msg.is_response);
        assert_eq!(msg.id, 0xabcd);
        assert_eq!(msg.questions[0].name, "team.ctf");
        assert_eq!(msg.answers[0].name, "team.ctf");
        assert_eq!(msg.answers[0].data, DnsData::A(Ipv4Addr::new(10, 60, 1, 2)));
    }

    #[test]
    fn pointer_loop_is_rejected() {
        let mut msg = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[0xc0, 12]);
        assert!(DnsMessage::parse(&msg).is_err());
    }
}
