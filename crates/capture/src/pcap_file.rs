//! Чтение классического формата pcap (libpcap, tcpdump).
//!
//! Формат простой. В начале файла глобальный заголовок 24 байта: магическое число (4), версия
//! (2+2), часовой пояс и точность (4+4, не используются), snaplen (4), тип канального уровня (4).
//! Дальше до конца файла идут записи: заголовок 16 байт (секунды, доля секунды, сколько байт
//! сохранено, сколько было в сети) и сами байты пакета.
//!
//! Магическое число решает сразу два вопроса. Порядок байт: файл пишется в «родном» порядке
//! машины-автора, и если число прочиталось «задом наперёд», все поля надо разворачивать. И
//! единицы долей секунды: 0xa1b2c3d4 — микросекунды, 0xa1b23c4d — наносекунды.
//!
//! Парсер написан вручную (без libpcap) намеренно: формат занимает сто строк, а чтение файлов
//! должно работать и там, где libpcap не установлена.

use std::io::{ErrorKind, Read};

use flagsight_proto::{LinkType, Timestamp};

use crate::{CaptureError, RawPacket};

// `_` в числовых литералах — просто разделитель для читаемости.
const MAGIC_MICROS: u32 = 0xa1b2_c3d4;
const MAGIC_NANOS: u32 = 0xa1b2_3c4d;
// Верхняя граница размера одной записи. Без неё повреждённый файл с caplen = 0xffffffff заставил
// бы нас выделить 4 ГБ памяти.
const MAX_RECORD: u32 = 256 * 1024;

// Обобщённая структура: `R` — любой источник байтов. В программе это BufReader<File>, в тестах —
// срез `&[u8]` (он тоже реализует Read). Благодаря дженерику тесты не создают временных файлов
// (лекция 4, обобщения).
pub struct PcapReader<R> {
    reader: R,
    big_endian: bool,
    nanos: bool,
    link: LinkType,
}

// Ограничение `R: Read` стоит на блоке impl, а не на объявлении структуры: требуем трейт там, где
// реально пользуемся его методами (лонгрид 06 «Bound в точке использования»).
impl<R: Read> PcapReader<R> {
    // `mut reader: R` — читатель передаётся по значению (структура становится его владельцем),
    // `mut` позволяет читать из него прямо в конструкторе.
    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut header = [0u8; 24];
        // `read_exact` читает ровно столько байт, сколько в буфере, или возвращает ошибку. Буфер
        // — массив на стеке `[0u8; 24]`, без аллокации.
        reader.read_exact(&mut header)?;
        // Читаем магическое число обоими способами и смотрим, какой дал известное значение. match
        // по кортежу с `_` («что угодно»): порядок веток важен, срабатывает первая подходящая.
        let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let (big_endian, nanos) = match (magic_le, magic_be) {
            (MAGIC_MICROS, _) => (false, false),
            (MAGIC_NANOS, _) => (false, true),
            (_, MAGIC_MICROS) => (true, false),
            (_, MAGIC_NANOS) => (true, true),
            _ => return Err(CaptureError::UnknownFormat),
        };
        // Сначала создаём структуру с временным значением link — чтобы прочитать настоящий тип
        // канала методом `self.u32`, которому уже нужен флаг big_endian.
        let mut this = Self {
            reader,
            big_endian,
            nanos,
            link: LinkType::Ethernet,
        };
        let dlt = this.u32(&header, 20);
        // `ok_or` превращает Option в Result: None -> Err(UnsupportedLinkType), затем `?`.
        this.link = LinkType::from_dlt(dlt).ok_or(CaptureError::UnsupportedLinkType(dlt))?;
        Ok(this)
    }

    pub fn link_type(&self) -> LinkType {
        self.link
    }

    // Читает u32 с учётом порядка байт файла.
    fn u32(&self, buf: &[u8], at: usize) -> u32 {
        let bytes = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }

    // Читает одну запись. Тип результата `Result<Option<RawPacket>, _>` различает три исхода:
    // Ok(Some) — пакет, Ok(None) — нормальный конец файла, Err — ошибка. Внутри удобно
    // пользоваться `?`.
    fn read_record(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let mut header = [0u8; 16];
        // Конец файла ровно на границе записи — штатное завершение, а не ошибка.
        if !read_exact_or_eof(&mut self.reader, &mut header)? {
            return Ok(None);
        }
        // `u64::from(u32)` — расширение без потерь (From), не `as`.
        let secs = u64::from(self.u32(&header, 0));
        let frac = u64::from(self.u32(&header, 4));
        let caplen = self.u32(&header, 8);
        let orig_len = self.u32(&header, 12);
        if caplen > MAX_RECORD {
            return Err(CaptureError::Corrupted("record larger than 256 KiB"));
        }

        // `caplen as usize`: u32 -> usize на 64-битной платформе расширяющее преобразование, а
        // значение уже ограничено проверкой выше. Вектор нужной длины заполняется нулями, затем в
        // него читаются байты пакета.
        let mut data = vec![0u8; caplen as usize];
        self.reader.read_exact(&mut data)?;
        // Приводим время к микросекундам независимо от формата файла.
        let micros = if self.nanos { frac / 1000 } else { frac };
        Ok(Some(RawPacket {
            ts: Timestamp::from_parts(secs, micros),
            link: self.link,
            data,
            orig_len,
        }))
    }
}

// Реализация трейта Iterator: достаточно определить ассоциированный тип Item и один метод next —
// и структура работает в цикле for и со всеми адаптерами (take, map, collect...).
impl<R: Read> Iterator for PcapReader<R> {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        // `transpose` «выворачивает» вложенность: Result<Option<T>, E> -> Option<Result<T, E>>.
        // Ok(Some(p)) -> Some(Ok(p)); Ok(None) -> None (итератор закончился); Err(e) ->
        // Some(Err(e)). Именно такой вид нужен итератору по Result.
        self.read_record().transpose()
    }
}

// Как read_exact, но отличает «файл кончился ровно здесь» (Ok(false)) от «файл оборвался посреди
// записи» (ошибка). Стандартный read_exact эти случаи не различает.
//
// `pub(crate)` — видна внутри крейта (её использует и pcapng), но не входит в публичный API
// (лекция 5, уровни публичности).
//
// `&mut impl Read` — эксклюзивная ссылка на любой читатель.
pub(crate) fn read_exact_or_eof(
    reader: &mut impl Read,
    buf: &mut [u8],
) -> Result<bool, CaptureError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            // `read` вернул 0 байт — конец данных. Образец с условием (match guard) разделяет
            // «ничего не прочитали» и «прочитали часть».
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(CaptureError::Corrupted(
                    "file ends in the middle of a record",
                ));
            }
            Ok(n) => filled += n,
            // Системный вызов прерван сигналом (EINTR) — это не ошибка, просто повторяем чтение.
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // `.into()` — явное преобразование io::Error -> CaptureError через тот же From, что
            // использует `?`.
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Минимальный pcap в памяти: заголовок (little-endian, микросекунды, тип канала 101 = raw IP)
    // и одна запись из 3 байт со временем 10 с + 500 мкс.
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
        // Собираем итератор по Result в `Result<Vec<_>, _>` — первая ошибка прервала бы сбор.
        let packets: Vec<_> = reader.collect::<Result<_, _>>().unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].data, vec![1, 2, 3]);
        assert_eq!(packets[0].ts, Timestamp::from_parts(10, 500));
    }

    // Отрезаем последний байт: файл обрывается посреди записи.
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
