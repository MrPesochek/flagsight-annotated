use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ParseError;
use crate::bytes::{be16, need};

const IPV4_DONT_FRAGMENT: u16 = 0x4000;
const IPV4_MORE_FRAGMENTS: u16 = 0x2000;
const IPV4_OFFSET_MASK: u16 = 0x1fff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpProto {
    Icmp,
    Tcp,
    Udp,
    Icmpv6,
    Other(u8),
}

impl From<u8> for IpProto {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            58 => Self::Icmpv6,
            other => Self::Other(other),
        }
    }
}

impl std::fmt::Display for IpProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Icmp => f.write_str("icmp"),
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::Icmpv6 => f.write_str("icmpv6"),
            Self::Other(n) => write!(f, "ip/{n}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IpPacket<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: IpProto,
    pub ttl: u8,
    pub id: u16,
    pub dont_fragment: bool,
    pub fragment: bool,
    pub total_len: u16,
    pub payload: &'a [u8],
}

impl<'a> IpPacket<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 1, "ip")?;
        match buf[0] >> 4 {
            4 => Self::parse_v4(buf),
            6 => Self::parse_v6(buf),
            version => Err(ParseError::Unsupported {
                layer: "ip",
                value: u32::from(version),
            }),
        }
    }

    fn parse_v4(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 20, "ipv4")?;
        let header_len = usize::from(buf[0] & 0x0f) * 4;
        if header_len < 20 {
            return Err(ParseError::malformed("ipv4", "header length below 20"));
        }
        need(buf, header_len, "ipv4")?;

        let total_len = be16(buf, 2);
        let end = usize::from(total_len).clamp(header_len, buf.len());
        let flags = be16(buf, 6);
        let fragment = flags & IPV4_MORE_FRAGMENTS != 0 || flags & IPV4_OFFSET_MASK != 0;

        Ok(Self {
            src: IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15])),
            dst: IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19])),
            proto: IpProto::from(buf[9]),
            ttl: buf[8],
            id: be16(buf, 4),
            dont_fragment: flags & IPV4_DONT_FRAGMENT != 0,
            fragment,
            total_len,
            payload: &buf[header_len..end],
        })
    }

    fn parse_v6(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 40, "ipv6")?;
        let payload_len = usize::from(be16(buf, 4));
        let end = (40 + payload_len).min(buf.len());

        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&buf[8..24]);
        dst.copy_from_slice(&buf[24..40]);

        let mut next = buf[6];
        let mut offset = 40;
        let mut fragment = false;
        loop {
            match next {
                0 | 43 | 60 => {
                    need(&buf[..end], offset + 8, "ipv6")?;
                    let len = (usize::from(buf[offset + 1]) + 1) * 8;
                    next = buf[offset];
                    offset += len;
                }
                44 => {
                    need(&buf[..end], offset + 8, "ipv6")?;
                    fragment = true;
                    next = buf[offset];
                    offset += 8;
                }
                _ => break,
            }
        }
        need(&buf[..end], offset, "ipv6")?;

        Ok(Self {
            src: IpAddr::V6(Ipv6Addr::from(src)),
            dst: IpAddr::V6(Ipv6Addr::from(dst)),
            proto: IpProto::from(next),
            ttl: buf[7],
            id: 0,
            dont_fragment: false,
            fragment,
            total_len: u16::try_from(end).unwrap_or(u16::MAX),
            payload: &buf[offset..end],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_header(total_len: u16, flags: u16) -> Vec<u8> {
        let mut h = vec![
            0x45, 0, 0, 0, 0x12, 0x34, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        h[2..4].copy_from_slice(&total_len.to_be_bytes());
        h[6..8].copy_from_slice(&flags.to_be_bytes());
        h
    }

    #[test]
    fn ethernet_padding_is_trimmed_by_total_length() {
        let mut buf = ipv4_header(22, IPV4_DONT_FRAGMENT);
        buf.extend_from_slice(&[1, 2, 0, 0, 0, 0]);
        let ip = IpPacket::parse(&buf).unwrap();
        assert_eq!(ip.payload, &[1, 2]);
        assert!(ip.dont_fragment);
        assert!(!ip.fragment);
        assert_eq!(ip.proto, IpProto::Tcp);
        assert_eq!(ip.ttl, 64);
    }

    #[test]
    fn detects_fragments() {
        let buf = ipv4_header(20, IPV4_MORE_FRAGMENTS);
        assert!(IpPacket::parse(&buf).unwrap().fragment);
    }

    #[test]
    fn rejects_unknown_version() {
        let err = IpPacket::parse(&[0x75]).unwrap_err();
        assert_eq!(
            err,
            ParseError::Unsupported {
                layer: "ip",
                value: 7
            }
        );
    }
}
