use crate::ParseError;
use crate::bytes::{be16, need};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddr(pub [u8; 6]);

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EthernetFrame<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
    pub vlan: Option<u16>,
    pub payload: &'a [u8],
}

impl<'a> EthernetFrame<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 14, "ethernet")?;
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&buf[0..6]);
        src.copy_from_slice(&buf[6..12]);

        let mut ethertype = be16(buf, 12);
        let mut offset = 14;
        let mut vlan = None;
        while ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
            need(buf, offset + 4, "ethernet")?;
            vlan = Some(be16(buf, offset) & 0x0fff);
            ethertype = be16(buf, offset + 2);
            offset += 4;
        }

        Ok(Self {
            dst: MacAddr(dst),
            src: MacAddr(src),
            ethertype,
            vlan,
            payload: &buf[offset..],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vlan_tagged_frame() {
        let mut frame = vec![0xff; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x2a, 0x08, 0x00, 0xde, 0xad]);
        let eth = EthernetFrame::parse(&frame).unwrap();
        assert_eq!(eth.vlan, Some(42));
        assert_eq!(eth.ethertype, ETHERTYPE_IPV4);
        assert_eq!(eth.payload, &[0xde, 0xad]);
    }

    #[test]
    fn short_frame_is_truncated_error() {
        let err = EthernetFrame::parse(&[0; 10]).unwrap_err();
        assert!(matches!(
            err,
            ParseError::Truncated {
                need: 14,
                got: 10,
                ..
            }
        ));
    }
}
