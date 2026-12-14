//! TCP-сегмент — транспортный уровень.
//!
//! TCP даёт приложению надёжный упорядоченный поток байтов поверх ненадёжного IP. Для этого
//! каждый байт потока пронумерован: поле seq — номер первого байта данных в сегменте, поле ack —
//! номер байта, который получатель ждёт следующим. Сегменты могут приходить не по порядку,
//! дублироваться и теряться — восстановлением порядка занимается крейт flow (модуль reassembly),
//! а здесь только разбор заголовка.
//!
//! Установление соединения («тройное рукопожатие»): клиент шлёт SYN со своим начальным номером
//! ISN, сервер отвечает SYN+ACK со своим ISN, клиент подтверждает ACK. Закрытие: каждая сторона
//! шлёт FIN; RST — аварийный обрыв.

use crate::ParseError;
use crate::bytes::{be16, be32, need};

// Флаги TCP — один байт, где каждый бит — отдельный признак. Newtype над u8 вместо восьми полей
// bool: занимает 1 байт, копируется как число и хранит ровно то, что было в пакете (лонгрид 15,
// часть про битовые маски).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    // Ассоциированные константы-маски: у каждой установлен ровно один бит (0x01 = 0000_0001, 0x02
    // = 0000_0010, ...). Комбинация флагов — побитовое ИЛИ: `SYN | ACK` = 0x12.
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    // Проверка «установлены ВСЕ биты маски»: И с маской оставляет только интересующие биты, затем
    // сравниваем с самой маской. Для одного бита это то же, что `!= 0`, но корректно работает и
    // для составной маски (см. is_syn_ack).
    pub fn has(self, mask: u8) -> bool {
        self.0 & mask == mask
    }

    // «Чистый» SYN — первый пакет рукопожатия от клиента: SYN есть, ACK нет.
    pub fn is_syn(self) -> bool {
        self.has(Self::SYN) && !self.has(Self::ACK)
    }

    // SYN+ACK — второй пакет рукопожатия, ответ сервера.
    pub fn is_syn_ack(self) -> bool {
        self.has(Self::SYN | Self::ACK)
    }
}

impl std::fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Таблица «маска -> буква» в виде константного массива кортежей. Печать флагов в стиле
        // tcpdump: SYN+ACK -> "SA", PSH+ACK -> "AP".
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
                // `write!` возвращает fmt::Result; `?` пробрасывает ошибку записи наверх.
                write!(f, "{name}")?;
            }
        }
        Ok(())
    }
}

// Разобранные опции TCP. В отличие от TcpSegment это владеющая структура (String внутри): её
// сохраняют в описании потока надолго, когда буфера пакета уже нет.
//
// `layout` — порядок опций в виде строки, например "M,S,T,N,W". Разные ОС и сетевые стеки
// расставляют опции в SYN по-разному, поэтому порядок — часть «отпечатка» клиента (пригодится на
// следующих этапах для распознавания эксплойтов по сетевому почерку).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamp: Option<(u32, u32)>,
    pub layout: String,
}

// Zero-copy сегмент: числа скопированы (они по 2–4 байта), а опции и данные — срезы исходного
// буфера. derive(Copy) возможен, потому что `&'a [u8]` — Copy: копируется указатель с длиной, а
// не байты.
//
// `'a` читается так: «этот сегмент нельзя держать дольше, чем жив буфер пакета». Попытка
// сохранить TcpSegment в таблице потоков после освобождения буфера — ошибка компиляции, а не
// use-after-free, как было бы в C (лонгрид 01; лекция 8).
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
    // Заголовок TCP: 0 — порт источника, 2 — порт назначения, 4 — seq, 8 — ack, 12 — data offset
    // (старшие 4 бита), 13 — флаги, 14 — окно. Минимум 20 байт.
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 20, "tcp")?;
        // Data offset — длина заголовка в 32-битных словах (как IHL в IPv4): сдвигаем на 4 бита
        // вправо и умножаем на 4. Значение меньше 5 слов (20 байт) невозможно. Всё, что между
        // 20-м байтом и header_len, — опции.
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

    // Разбор опций вынесен в отдельный метод и выполняется лениво: он аллоцирует String, а нужен
    // только для SYN-пакетов. Обычные сегменты данных за опции не платят.
    //
    // Формат опций — TLV (type-length-value): байт вида, байт полной длины, тело. Исключения: 0
    // (End of Options) и 1 (NOP, выравнивание) состоят из одного байта.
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
            // let-else: если образец не совпал (байта длины нет — опции обрезаны), выполняется
            // ветка else, которая обязана выйти из потока управления (здесь break). `raw.get(i)`
            // в отличие от `raw[i]` возвращает Option и не паникует.
            let Some(&len) = raw.get(i + 1) else { break };
            let len = usize::from(len);
            // Защита от мусора: длина меньше 2 зациклила бы разбор (i не растёт), а длина за
            // пределами буфера привела бы к панике на срезе.
            if len < 2 || i + len > raw.len() {
                break;
            }
            let body = &raw[i + 2..i + len];
            // Сопоставляем сразу вид опции и длину тела: опция с неожиданной длиной уходит в
            // ветку `_` и не разбирается. 2 — MSS (максимальный размер сегмента), 3 — Window
            // Scale, 4 — SACK Permitted, 8 — Timestamps.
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

// Дописывает токен в строку через запятую. `&mut String` — эксклюзивная ссылка: функция меняет
// чужую строку, не забирая владение (лекция 2).
fn push_token(layout: &mut String, token: &str) {
    if !layout.is_empty() {
        layout.push(',');
    }
    layout.push_str(token);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Тестовый SYN: порты 40000 -> 80, data offset 0xa0 (10 слов = 40 байт заголовка), затем 20
    // байт опций: MSS=1460, SACK, Timestamps, NOP, WScale=7.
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
