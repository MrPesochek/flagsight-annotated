//! Разбор DNS-сообщений (запрос/ответ «имя -> адрес»), обычно UDP, порт 53.
//!
//! Формат: заголовок 12 байт (id, флаги, счётчики записей), затем секция вопросов и секция
//! ответов. Имена записаны метками: байт длины + символы, в конце нулевой байт:
//! `\x04team\x03ctf\x00` = "team.ctf". Для экономии места имя может заканчиваться «указателем
//! сжатия» — ссылкой на место в сообщении, где это имя уже встречалось.
//!
//! В отличие от TCP/IP-парсеров, результат здесь владеющий (String, Vec): имя из-за сжатия
//! собирается из разных мест сообщения и не является одним непрерывным срезом, так что zero-copy
//! тут невозможен без усложнений. DNS-пакеты маленькие и редкие — аллокация оправдана.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ParseError;
use crate::bytes::{Reader, be16, need};

// Ограничение на число переходов по указателям сжатия. Без него злонамеренный пакет с указателем
// «на самого себя» отправил бы парсер в бесконечный цикл — классическая атака на DNS-парсеры.
const MAX_POINTER_JUMPS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

// Данные ответа зависят от типа записи: A — IPv4-адрес, AAAA — IPv6, NS/CNAME/PTR — имя, TXT —
// текст. Для остальных храним только длину. Enum с данными делает невозможным состояние «тип A, а
// внутри строка».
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
    // Заголовок фиксированный, читаем по смещениям: 0 — id (по нему ответ сопоставляется с
    // запросом), 2 — флаги, 4 — число вопросов, 6 — число ответов.
    pub fn parse(buf: &[u8]) -> Result<Self, ParseError> {
        need(buf, 12, "dns")?;
        let flags = be16(buf, 2);
        let qdcount = be16(buf, 4);
        let ancount = be16(buf, 6);
        // Счётчики приходят из пакета, и по ним ниже выделяется память (`Vec::with_capacity`).
        // Ограничиваем их разумными значениями, чтобы пакет из 12 байт не заставил нас выделять
        // десятки тысяч элементов.
        if qdcount > 64 || ancount > 256 {
            return Err(ParseError::malformed("dns", "too many records"));
        }

        // Дальше поля переменной длины — читаем курсором. Заголовок пропускаем.
        let mut reader = Reader::new(buf, "dns");
        reader.skip(12)?;

        // `with_capacity` сразу выделяет место под известное число элементов, чтобы вектор не
        // перевыделялся при push.
        let mut questions = Vec::with_capacity(usize::from(qdcount));
        for _ in 0..qdcount {
            let name = read_name(buf, &mut reader)?;
            let qtype = reader.u16()?;
            // Пропускаем поле class (всегда 1 = IN, «интернет»).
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
            // Запоминаем позицию начала данных: имя внутри RDATA (например, у CNAME) может
            // содержать указатель сжатия, а он отсчитывается от начала всего сообщения, поэтому
            // разбирать его надо в контексте полного буфера, а не отдельного среза rdata.
            let rdata_start = reader.pos();
            let rdata = reader.take(rdlen)?;
            // Сопоставление по паре (тип, длина): запись A обязана быть ровно 4 байта, AAAA — 16.
            // Несовпадение длины уходит в `Other` вместо паники на индексации. Образец `2 | 5 |
            // 12` — NS, CNAME, PTR.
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
            // Разбор битового поля флагов: старший бит (0x8000) — QR (0 запрос, 1 ответ); биты
            // 11–14 — opcode; младшие 4 бита — rcode (код результата, 3 = NXDOMAIN). Здесь `as
            // u8` безопасен: значение предварительно ограничено маской 0x0f и гарантированно
            // помещается в байт. Это тот случай, когда `as` оправдан (лонгрид 15).
            is_response: flags & 0x8000 != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            rcode: (flags & 0x000f) as u8,
            questions,
            answers,
        })
    }
}

// Читает имя, начиная с позиции курсора, и передвигает курсор за него.
//
// Тонкость: при встрече указателя сжатия дальнейшее чтение идёт «в другом месте» сообщения, но
// курсор должен остаться сразу после указателя (2 байта). Поэтому есть локальная `pos` (где
// читаем сейчас) и флаг `jumped` (курсор уже выставлен, больше его не трогаем).
//
// `packet` и `reader` — две ссылки на один буфер: общий неизменяемый срез и курсор с изменяемой
// позицией. Конфликта заимствований нет, потому что сам буфер никто не меняет.
fn read_name(packet: &[u8], reader: &mut Reader<'_>) -> Result<String, ParseError> {
    let mut name = String::new();
    let mut pos = reader.pos();
    let mut jumped = false;
    let mut jumps = 0;

    loop {
        need(packet, pos + 1, "dns")?;
        let len = packet[pos];
        // Два старших бита байта длины задают тип: 00 — обычная метка (длина до 63), 11 —
        // указатель сжатия, 01 и 10 зарезервированы.
        match len & 0xc0 {
            0xc0 => {
                need(packet, pos + 2, "dns")?;
                // Указатель — 14 бит (маска 0x3fff) смещения от начала сообщения.
                let target = usize::from(be16(packet, pos) & 0x3fff);
                if !jumped {
                    reader.skip(pos + 2 - reader.pos())?;
                    jumped = true;
                }
                jumps += 1;
                // Защита от зацикленных указателей.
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
                // `from_utf8_lossy` возвращает Cow<str>: если байты — корректный UTF-8, это
                // заимствование без копии; иначе новая строка с символами-заменителями. Паники на
                // «кривых» байтах нет (лонгрид 12 про Cow).
                name.push_str(&String::from_utf8_lossy(&packet[pos + 1..pos + 1 + len]));
                pos += 1 + len;
                // По стандарту имя не длиннее 255 байт; заодно это ограничивает рост строки при
                // переходах по указателям.
                if name.len() > 255 {
                    return Err(ParseError::malformed("dns", "name too long"));
                }
            }
            _ => return Err(ParseError::malformed("dns", "bad label type")),
        }
    }
}

// TXT-запись: одна или несколько строк «байт длины + текст». Склеиваем все. `.min(rdata.len())` —
// если длина врёт, берём сколько есть.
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

    // Тестовый ответ: вопрос "team.ctf" типа A и один ответ, в котором имя задано указателем 0xc0
    // 0x0c (смещение 12 — сразу после заголовка, где лежит имя из вопроса).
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

    // Указатель по смещению 12 ссылается на смещение 12, то есть сам на себя.
    #[test]
    fn pointer_loop_is_rejected() {
        let mut msg = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(&[0xc0, 12]);
        assert!(DnsMessage::parse(&msg).is_err());
    }
}
