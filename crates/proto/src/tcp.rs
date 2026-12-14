use crate::ParseError;
use crate::bytes::{be16, be32, need};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    pub fn has(self, mask: u8) -> bool {
        self.0 & mask == mask
    }

    pub fn is_syn(self) -> bool {
        self.has(Self::SYN) && !self.has(Self::ACK)
    }

    pub fn is_syn_ack(self) -> bool {
        self.has(Self::SYN | Self::ACK)
    }
}

impl std::fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const NAMES: [(u8, char); 8] = [
            (TcpFlags::SYN, 'S'),
            (TcpFlags::ACK, 'A'),
            (TcpFlags::FIN, 'F'),
            (TcpFlags::RST, 'R'),
            (TcpFlags::PSH, 'P'),
            (TcpFlags::URG, 'U'),
            (TcpFlags::ECE, 'E'),
            (TcpFlags::CWR, 'C'),
        ];
        for (mask, name) in NAMES {
            if self.has(mask) {
                write!(f, "{name}")?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamp: Option<(u32, u32)>,
    pub layout: String,
}

#[derive(Debug, Clone, Copy)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub options_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 20, "tcp")?;
        let header_len = usize::from(buf[12] >> 4) * 4;
        if header_len < 20 {
            return Err(ParseError::malformed("tcp", "data offset below 5"));
        }
        need(buf, header_len, "tcp")?;

        Ok(Self {
            src_port: be16(buf, 0),
            dst_port: be16(buf, 2),
            seq: be32(buf, 4),
            ack: be32(buf, 8),
            flags: TcpFlags(buf[13]),
            window: be16(buf, 14),
            options_raw: &buf[20..header_len],
            payload: &buf[header_len..],
        })
    }

    pub fn options(&self) -> TcpOptions {
        let mut opts = TcpOptions::default();
        let raw = self.options_raw;
        let mut i = 0;
        while i < raw.len() {
            let kind = raw[i];
            match kind {
                0 => {
                    push_token(&mut opts.layout, "E");
                    break;
                }
                1 => {
                    push_token(&mut opts.layout, "N");
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let Some(&len) = raw.get(i + 1) else { break };
            let len = usize::from(len);
            if len < 2 || i + len > raw.len() {
                break;
            }
            let body = &raw[i + 2..i + len];
            match (kind, body.len()) {
                (2, 2) => {
                    opts.mss = Some(be16(body, 0));
                    push_token(&mut opts.layout, "M");
                }
                (3, 1) => {
                    opts.window_scale = Some(body[0]);
                    push_token(&mut opts.layout, "W");
                }
                (4, 0) => {
                    opts.sack_permitted = true;
                    push_token(&mut opts.layout, "S");
                }
                (8, 8) => {
                    opts.timestamp = Some((be32(body, 0), be32(body, 4)));
                    push_token(&mut opts.layout, "T");
                }
                _ => push_token(&mut opts.layout, &format!("?{kind}")),
            }
            i += len;
        }
        opts
    }
}

fn push_token(layout: &mut String, token: &str) {
    if !layout.is_empty() {
        layout.push(',');
    }
    layout.push_str(token);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_with_options() -> Vec<u8> {
        let mut seg = vec![
            0x9c,
            0x40,
            0x00,
            0x50,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0xa0,
            TcpFlags::SYN,
            0xfa,
            0xf0,
            0,
            0,
            0,
            0,
        ];
        seg.extend_from_slice(&[
            2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
        ]);
        seg
    }

    #[test]
    fn parses_header_and_flags() {
        let buf = syn_with_options();
        let seg = TcpSegment::parse(&buf).unwrap();
        assert_eq!(seg.src_port, 40000);
        assert_eq!(seg.dst_port, 80);
        assert!(seg.flags.is_syn());
        assert!(!seg.flags.is_syn_ack());
        assert_eq!(seg.flags.to_string(), "S");
        assert!(seg.payload.is_empty());
    }

    #[test]
    fn parses_options_in_order() {
        let buf = syn_with_options();
        let opts = TcpSegment::parse(&buf).unwrap().options();
        assert_eq!(opts.mss, Some(1460));
        assert_eq!(opts.window_scale, Some(7));
        assert!(opts.sack_permitted);
        assert_eq!(opts.timestamp, Some((1, 0)));
        assert_eq!(opts.layout, "M,S,T,N,W");
    }

    #[test]
    fn flags_display_combines_bits() {
        let flags = TcpFlags(TcpFlags::SYN | TcpFlags::ACK);
        assert_eq!(flags.to_string(), "SA");
        assert!(flags.is_syn_ack());
    }
}
