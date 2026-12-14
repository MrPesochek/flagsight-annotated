//! Чтение формата pcapng — преемника pcap (его по умолчанию пишет Wireshark).
//!
//! Отличия от pcap: файл состоит из типизированных блоков, в одном файле может быть несколько
//! интерфейсов с разными типами канала и разной точностью времени, у блоков есть опции
//! (комментарии, имена интерфейсов).
//!
//! Каждый блок: тип (4 байта), полная длина (4), тело, снова полная длина (4, чтобы файл можно
//! было читать с конца). Все длины кратны 4. Нас интересуют блоки: Section Header (начало секции,
//! задаёт порядок байт), Interface Description (описание интерфейса), Enhanced Packet (пакет с
//! номером интерфейса и временем), Simple Packet (пакет без метаданных). Неизвестные блоки
//! пропускаются по длине — так формат расширяется без поломки старых читателей.

use std::io::Read;

use flagsight_proto::{LinkType, Timestamp};

use crate::pcap_file::read_exact_or_eof;
use crate::{CaptureError, RawPacket};

// Тип блока заголовка секции 0x0a0d0d0a — палиндром: он читается одинаково при любом порядке
// байт. Сам порядок байт определяется следующим полем — BYTE_ORDER_MAGIC.
const BLOCK_SECTION_HEADER: u32 = 0x0a0d_0d0a;
const BLOCK_INTERFACE: u32 = 0x0000_0001;
const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;
const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
// Опция интерфейса if_tsresol (код 9): в каких единицах записано время пакетов.
const OPTION_TS_RESOLUTION: u16 = 9;
// Предел размера блока — защита от выделения гигабайтов по вранью в поле длины.
const MAX_BLOCK: u32 = 16 * 1024 * 1024;

// Используется в open_file для выбора формата по первым 4 байтам.
pub fn is_pcapng(magic: [u8; 4]) -> bool {
    u32::from_le_bytes(magic) == BLOCK_SECTION_HEADER
}

// Описание одного интерфейса секции. `link: Option<LinkType>` — тип канала может быть нам
// неизвестен; это не повод отказываться от всего файла, ошибка возникнет только если с такого
// интерфейса реально придёт пакет. `dlt` хранится для текста этой ошибки.
#[derive(Debug, Clone, Copy)]
struct Interface {
    link: Option<LinkType>,
    dlt: u32,
    units_per_sec: u64,
}

// Состояние читателя: порядок байт текущей секции и список её интерфейсов (пакеты ссылаются на
// интерфейс по индексу в этом списке).
pub struct PcapNgReader<R> {
    reader: R,
    big_endian: bool,
    interfaces: Vec<Interface>,
}

impl<R: Read> PcapNgReader<R> {
    // Конструктор ничего не читает: первый блок будет разобран при первом вызове next(). Result в
    // сигнатуре — для единообразия с PcapReader::new.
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

    // Читает следующий блок и возвращает его тип и тело (без завершающего поля длины). Ok(None) —
    // конец файла.
    fn next_block(&mut self) -> Result<Option<(u32, Vec<u8>)>, CaptureError> {
        let mut head = [0u8; 8];
        if !read_exact_or_eof(&mut self.reader, &mut head)? {
            return Ok(None);
        }
        let kind = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        // Заголовок секции разбирается особо: порядок байт ещё неизвестен, поэтому сначала читаем
        // магическое число и только потом можем правильно прочитать длину блока. Тип блока —
        // палиндром, его можно сравнивать, не зная порядка байт.
        if kind == BLOCK_SECTION_HEADER {
            let mut magic = [0u8; 4];
            self.reader.read_exact(&mut magic)?;
            self.big_endian = match u32::from_le_bytes(magic) {
                BYTE_ORDER_MAGIC => false,
                // Образец `_` с условием: «любое значение, если оно в big-endian равно магии».
                _ if u32::from_be_bytes(magic) == BYTE_ORDER_MAGIC => true,
                _ => return Err(CaptureError::UnknownFormat),
            };
            // Новая секция — новая нумерация интерфейсов.
            self.interfaces.clear();
            let total = self.u32(&head, 4);
            // Уже прочитано 12 байт блока (тип, длина, магия); остаток тела нам не нужен, но его
            // надо вычитать, чтобы встать на начало следующего блока.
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
        // Отрезаем завершающие 4 байта (повтор длины блока).
        body.truncate(rest.saturating_sub(4));
        Ok(Some((kind, body)))
    }

    // Проверка поля длины: не меньше уже прочитанного + завершающее поле, не больше предела,
    // кратно 4. Возвращает, сколько байт осталось дочитать.
    fn checked_len(&self, total: u32, already_read: u32) -> Result<usize, CaptureError> {
        if total < already_read + 4 || total > MAX_BLOCK || !total.is_multiple_of(4) {
            return Err(CaptureError::Corrupted("bad pcapng block length"));
        }
        Ok((total - already_read) as usize)
    }

    // Блок описания интерфейса: тип канала (2 байта), резерв (2), snaplen (4), затем опции.
    fn add_interface(&mut self, body: &[u8]) -> Result<(), CaptureError> {
        if body.len() < 8 {
            return Err(CaptureError::Corrupted("short interface block"));
        }
        let dlt = u32::from(self.u16(body, 0));
        // Точность времени по умолчанию — микросекунды.
        let mut units_per_sec = 1_000_000;
        let mut pos = 8;
        // Опции — TLV: код (2), длина (2), значение, дополненное до границы 4 байт. Код 0 — конец
        // списка.
        while pos + 4 <= body.len() {
            let code = self.u16(body, pos);
            let len = usize::from(self.u16(body, pos + 2));
            if code == 0 {
                break;
            }
            if code == OPTION_TS_RESOLUTION && len >= 1 && pos + 4 < body.len() {
                let raw = body[pos + 4];
                // Байт if_tsresol: старший бит выбирает основание (0 — степень десяти, 1 —
                // степень двойки), младшие 7 бит — показатель. Например, 6 -> 10^6 единиц в
                // секунде (микросекунды), 9 -> наносекунды. `checked_pow` возвращает None при
                // переполнении вместо паники — тогда берём значение по умолчанию.
                let exp = u32::from(raw & 0x7f);
                units_per_sec = if raw & 0x80 == 0 {
                    10u64.checked_pow(exp).unwrap_or(1_000_000)
                } else {
                    2u64.checked_pow(exp).unwrap_or(1_000_000)
                };
            }
            // `div_ceil(4) * 4` — округление длины вверх до кратного 4 (выравнивание опций).
            pos += 4 + len.div_ceil(4) * 4;
        }
        self.interfaces.push(Interface {
            link: LinkType::from_dlt(dlt),
            dlt,
            units_per_sec,
        });
        Ok(())
    }

    // Собирает RawPacket: находит интерфейс по индексу, проверяет, что его тип канала
    // поддерживается, и переводит время в микросекунды.
    fn packet(
        &self,
        iface_id: usize,
        ts_units: u64,
        data: &[u8],
        orig_len: u32,
    ) -> Result<RawPacket, CaptureError> {
        let iface = self
            .interfaces
            // `.get()` вместо индексации: пакет может сослаться на несуществующий интерфейс — это
            // ошибка в файле, а не повод для паники.
            .get(iface_id)
            .ok_or(CaptureError::Corrupted(
                "packet references unknown interface",
            ))?;
        let link = iface
            .link
            .ok_or(CaptureError::UnsupportedLinkType(iface.dlt))?;
        // Умножение выполняем в u128: `ts_units * 1_000_000` в u64 могло бы переполниться
        // (ts_units — произвольное 64-битное число из файла). Обратно в u64 — через try_from с
        // запасным значением.
        let micros = u128::from(ts_units) * 1_000_000 / u128::from(iface.units_per_sec);
        Ok(RawPacket {
            ts: Timestamp(u64::try_from(micros).unwrap_or(u64::MAX)),
            link,
            // Копируем байты пакета из тела блока в собственный Vec: RawPacket должен владеть
            // данными (см. комментарий к RawPacket).
            data: data.to_vec(),
            orig_len,
        })
    }

    // Читает блоки, пока не встретит пакет. `while let Some(..) = self.next_block()?` — цикл,
    // пока есть блоки; `?` внутри условия пробрасывает ошибку чтения.
    fn read_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        while let Some((kind, body)) = self.next_block()? {
            match kind {
                BLOCK_INTERFACE => self.add_interface(&body)?,
                BLOCK_ENHANCED_PACKET => {
                    if body.len() < 20 {
                        return Err(CaptureError::Corrupted("short packet block"));
                    }
                    let iface = self.u32(&body, 0) as usize;
                    // Время в EPB — два 32-битных слова (старшее, младшее), склеиваем сдвигом в
                    // одно 64-битное число.
                    let ts = u64::from(self.u32(&body, 4)) << 32 | u64::from(self.u32(&body, 8));
                    let caplen = self.u32(&body, 12) as usize;
                    let orig_len = self.u32(&body, 16);
                    let data = body
                        // `.get(диапазон)` возвращает None, если диапазон выходит за границы
                        // тела, — проверка «заявленная длина пакета не больше блока» без паники.
                        .get(20..20 + caplen)
                        .ok_or(CaptureError::Corrupted("packet longer than block"))?;
                    // `.map(Some)` превращает Result<RawPacket> в Result<Option<RawPacket>>.
                    return self.packet(iface, ts, data, orig_len).map(Some);
                }
                // Simple Packet Block: только длина и данные, без времени и номера интерфейса —
                // считаем, что интерфейс 0, время 0.
                BLOCK_SIMPLE_PACKET => {
                    if body.len() < 4 {
                        return Err(CaptureError::Corrupted("short simple packet block"));
                    }
                    let orig_len = self.u32(&body, 0);
                    let caplen = (orig_len as usize).min(body.len() - 4);
                    return self.packet(0, 0, &body[4..4 + caplen], orig_len).map(Some);
                }
                // Остальные блоки (статистика, разрешение имён и т.п.) игнорируем.
                _ => {}
            }
        }
        Ok(None)
    }
}

// Тот же приём, что в PcapReader: внутренний метод с удобным `?` и transpose для превращения в
// формат итератора.
impl<R: Read> Iterator for PcapNgReader<R> {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.read_packet().transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Тестовый помощник: оборачивает тело в блок (тип, длина, тело, длина).
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let total = (12 + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&total.to_le_bytes());
        out
    }

    // Файл из трёх блоков: заголовок секции, интерфейс raw IP с точностью 10^-9 (опция 9 = 9) и
    // один пакет. Время 2_000_000_500 нс должно превратиться в 2_000_000 мкс.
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
