use crate::ParseError;
use crate::bytes::{be16, need};
use crate::ethernet::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, EthernetFrame};
use crate::icmp::IcmpMessage;
use crate::ip::{IpPacket, IpProto};
use crate::tcp::TcpSegment;
use crate::udp::UdpDatagram;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Null,
    Ethernet,
    RawIp,
    LinuxSll,
    LinuxSll2,
}

impl LinkType {
    pub fn from_dlt(dlt: u32) -> Option<Self> {
        match dlt {
            0 => Some(Self::Null),
            1 => Some(Self::Ethernet),
            12 | 101 | 228 | 229 => Some(Self::RawIp),
            113 => Some(Self::LinuxSll),
            276 => Some(Self::LinuxSll2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Transport<'a> {
    Tcp(TcpSegment<'a>),
    Udp(UdpDatagram<'a>),
    Icmp(IcmpMessage<'a>),
    Other,
}

#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub ip: IpPacket<'a>,
    pub transport: Transport<'a>,
}

impl Packet<'_> {
    pub fn ports(&self) -> Option<(u16, u16)> {
        match &self.transport {
            Transport::Tcp(t) => Some((t.src_port, t.dst_port)),
            Transport::Udp(u) => Some((u.src_port, u.dst_port)),
            _ => None,
        }
    }

    pub fn payload(&self) -> &[u8] {
        match &self.transport {
            Transport::Tcp(t) => t.payload,
            Transport::Udp(u) => u.payload,
            Transport::Icmp(i) => i.payload,
            Transport::Other => self.ip.payload,
        }
    }
}

pub fn decode(link: LinkType, frame: &[u8]) -> Result<Packet<'_>, ParseError> {
    let ip_bytes = network_layer(link, frame)?;
    let ip = IpPacket::parse(ip_bytes)?;
    if ip.fragment {
        return Ok(Packet {
            ip,
            transport: Transport::Other,
        });
    }
    let transport = match ip.proto {
        IpProto::Tcp => Transport::Tcp(TcpSegment::parse(ip.payload)?),
        IpProto::Udp => Transport::Udp(UdpDatagram::parse(ip.payload)?),
        IpProto::Icmp | IpProto::Icmpv6 => Transport::Icmp(IcmpMessage::parse(ip.payload)?),
        IpProto::Other(_) => Transport::Other,
    };
    Ok(Packet { ip, transport })
}

fn network_layer(link: LinkType, frame: &[u8]) -> Result<&[u8], ParseError> {
    let (ethertype, payload) = match link {
        LinkType::RawIp => return Ok(frame),
        LinkType::Null => {
            need(frame, 4, "null")?;
            return Ok(&frame[4..]);
        }
        LinkType::Ethernet => {
            let eth = EthernetFrame::parse(frame)?;
            (eth.ethertype, eth.payload)
        }
        LinkType::LinuxSll => {
            need(frame, 16, "sll")?;
            (be16(frame, 14), &frame[16..])
        }
        LinkType::LinuxSll2 => {
            need(frame, 20, "sll2")?;
            (be16(frame, 0), &frame[20..])
        }
    };
    match ethertype {
        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => Ok(payload),
        other => Err(ParseError::Unsupported {
            layer: "link",
            value: u32::from(other),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_raw_ip_udp() {
        let mut buf = vec![
            0x45, 0, 0, 30, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        buf.extend_from_slice(&[0x13, 0x88, 0x00, 0x35, 0x00, 0x0a, 0, 0, b'h', b'i']);
        let pkt = decode(LinkType::RawIp, &buf).unwrap();
        assert_eq!(pkt.ports(), Some((5000, 53)));
        assert_eq!(pkt.payload(), b"hi");
    }

    #[test]
    fn arp_is_unsupported() {
        let mut frame = vec![0; 12];
        frame.extend_from_slice(&[0x08, 0x06, 0, 0]);
        let err = decode(LinkType::Ethernet, &frame).unwrap_err();
        assert!(matches!(err, ParseError::Unsupported { layer: "link", .. }));
    }
}
