//! Склейка уровней: из «сырого» кадра получить разобранный пакет (IP + транспорт).
//!
//! Здесь же `LinkType` — тип канального уровня. В файле pcap он записан числом (DLT) в заголовке
//! и говорит, с чего начинается каждый кадр: с Ethernet-заголовка, сразу с IP или с
//! псевдозаголовка Linux.

use crate::ParseError;
use crate::bytes::{be16, need};
use crate::ethernet::{ETHERTYPE_IPV4, ETHERTYPE_IPV6, EthernetFrame};
use crate::icmp::IcmpMessage;
use crate::ip::{IpPacket, IpProto};
use crate::tcp::TcpSegment;
use crate::udp::UdpDatagram;

// Поддерживаемые типы канального уровня.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    // BSD loopback: 4 байта «семейство адресов», затем IP.
    Null,
    Ethernet,
    // Кадр начинается сразу с IP-заголовка.
    RawIp,
    // Linux «cooked capture» (SLL): так пишет tcpdump при захвате с интерфейса `any`, когда
    // настоящего Ethernet-заголовка нет. Вместо него псевдозаголовок 16 байт (SLL) или 20 байт
    // (SLL2), в котором есть EtherType. На A/D CTF дампы часто снимают именно так.
    LinuxSll,
    LinuxSll2,
}

impl LinkType {
    // Числовой код из заголовка файла -> наш enum. `Option`: неизвестный код — это не паника, а
    // None, из которого вызывающий сделает понятную ошибку.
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

// Что лежит внутри IP. Enum с данными: каждый вариант несёт свою структуру. Время жизни `'a`
// «протекает» наверх из вложенных срезов: если хоть одно поле заимствует буфер, вся конструкция
// тоже привязана к нему.
#[derive(Debug, Clone, Copy)]
pub enum Transport<'a> {
    Tcp(TcpSegment<'a>),
    Udp(UdpDatagram<'a>),
    Icmp(IcmpMessage<'a>),
    Other,
}

// Полностью разобранный пакет. Он целиком состоит из чисел и срезов, поэтому Copy и не владеет ни
// одним байтом кучи.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub ip: IpPacket<'a>,
    pub transport: Transport<'a>,
}

// `'_` — анонимное время жизни: в этих методах конкретное имя не нужно, компилятор выведет сам
// (правила elision, лекция 8).
impl Packet<'_> {
    // Порты есть только у TCP и UDP, отсюда Option.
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

// Главная точка входа крейта. Сигнатура `(&[u8]) -> Result<Packet<'_>, _>`: результат заимствует
// `frame`.
//
// Цепочка `?` здесь — это конвейер: каждый уровень либо отдаёт результат следующему, либо вся
// функция сразу возвращает его ошибку (лонгриды 02/04 «Оператор ? под капотом»). Типы ошибок
// совпадают (везде ParseError), поэтому преобразование через From не требуется.
pub fn decode(link: LinkType, frame: &[u8]) -> Result<Packet<'_>, ParseError> {
    let ip_bytes = network_layer(link, frame)?;
    let ip = IpPacket::parse(ip_bytes)?;
    // IP-фрагменты не разбираем: транспортный заголовок есть только в первом фрагменте, а сборку
    // фрагментов мы не делаем. Такой пакет помечается Transport::Other. Это осознанное
    // ограничение (в CTF-сетях фрагментация практически не встречается).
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

// Снимает канальный заголовок и возвращает срез, начинающийся с IP. Для вариантов без EtherType —
// ранний return; для остальных match возвращает пару (ethertype, payload), и ниже общая проверка
// «внутри действительно IP».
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
            // SLL: 16 байт, EtherType в последних двух (смещение 14).
            need(frame, 16, "sll")?;
            (be16(frame, 14), &frame[16..])
        }
        LinkType::LinuxSll2 => {
            // SLL2: 20 байт, EtherType в первых двух.
            need(frame, 20, "sll2")?;
            (be16(frame, 0), &frame[20..])
        }
    };
    match ethertype {
        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => Ok(payload),
        // ARP, LLDP и прочее не-IP: не ошибка формата, а «не наш протокол» — вариант Unsupported.
        // Конвейер считает такие пакеты отдельно (skipped).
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
