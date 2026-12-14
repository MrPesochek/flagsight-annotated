//! Разбор HTTP/1.x: запросы и ответы из собранного TCP-потока.
//!
//! HTTP/1.x — текстовый протокол: стартовая строка, заголовки `Имя: значение`, пустая строка,
//! затем тело. Строки разделяются `\r\n`, конец заголовков — `\r\n\r\n`.
//!
//! Где кончается тело, определяется одним из трёх способов: заголовок `Content-Length: N` (ровно
//! N байт); `Transfer-Encoding: chunked` (тело идёт кусками, перед каждым его длина в hex, конец
//! — кусок длины 0); либо «до закрытия соединения». Кроме того, тело может быть сжато
//! (`Content-Encoding: gzip`).
//!
//! Здесь сходятся две идеи курса. Zero-copy: метод, путь, имена и значения заголовков — это `&'a
//! str`, срезы исходного потока (лонгрид 01). И Cow: тело обычно тоже срез (Content-Length), но
//! при chunked его приходится склеивать из кусков в новый Vec; тип `Cow<'a, [u8]>` выражает «либо
//! заимствовано, либо своё» и откладывает решение до времени выполнения (лонгрид 12 «Cow: владеть
//! или заимствовать»).

use std::borrow::Cow;
use std::io::Read;

use flate2::read::{GzDecoder, ZlibDecoder};

use crate::ParseError;

// Известные методы. По ним же отличаем HTTP от произвольного TCP.
const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];
// Предел размера распакованного тела — защита от «zip-бомбы»: несколько килобайт gzip могут
// распаковаться в гигабайты.
const MAX_DECODED_BODY: u64 = 16 * 1024 * 1024;

// Заголовок — пара срезов. Регистр и порядок заголовков сохраняются как в трафике: это тоже часть
// «почерка» клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

// Разобранный запрос. Всё, кроме `headers` (вектор пар ссылок) и, возможно, тела, указывает
// внутрь исходного буфера. Структура Clone, но не Copy: Vec и Cow владеют памятью.
//
// `complete` — тело получено целиком (false, если поток оборвался раньше, чем обещал
// Content-Length).
#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub version: &'a str,
    pub headers: Vec<Header<'a>>,
    // `Cow<'a, [u8]>` — enum из двух вариантов: Borrowed(&'a [u8]) или Owned(Vec<u8>). Читается
    // одинаково в обоих случаях (Cow реализует Deref в `[u8]`), поэтому потребителю всё равно,
    // какой вариант внутри.
    pub body: Cow<'a, [u8]>,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse<'a> {
    pub version: &'a str,
    pub status: u16,
    pub reason: &'a str,
    pub headers: Vec<Header<'a>>,
    pub body: Cow<'a, [u8]>,
    pub complete: bool,
}

// Дешёвая эвристика: поток начинается с «МЕТОД пробел». Проверка пробела отсекает случайные
// совпадения вроде "GETX". `.any()` останавливается на первом совпадении.
pub fn looks_like_request(buf: &[u8]) -> bool {
    METHODS
        .iter()
        .any(|m| buf.len() > m.len() && buf.starts_with(m.as_bytes()) && buf[m.len()] == b' ')
}

pub fn looks_like_response(buf: &[u8]) -> bool {
    buf.starts_with(b"HTTP/1.")
}

// Поиск заголовка без учёта регистра (имена заголовков в HTTP регистронезависимы).
//
// Тонкость с временами жизни: возвращается `&'a str`, привязанное к ИСХОДНОМУ буферу, а не к
// срезу `headers`. Значение можно продолжать использовать даже после того, как вектор заголовков
// уничтожен.
pub fn find_header<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value)
}

impl<'a> HttpRequest<'a> {
    // Возвращает разобранный запрос и число потреблённых байт — чтобы вызывающий мог продолжить
    // разбор следующего запроса в том же соединении (keep-alive).
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), ParseError> {
        // `head` — всё до пустой строки, уже как &str; `body_start` — смещение начала тела.
        let (head, body_start) = split_head(buf)?;
        let mut lines = head.split("\r\n");
        // `split` возвращает ленивый итератор срезов: ничего не копируется. `unwrap_or_default()`
        // — это не `unwrap`: при None вернётся значение по умолчанию (пустая строка), которое не
        // пройдёт проверку ниже.
        let start = lines.next().unwrap_or_default();
        // Стартовая строка запроса: "GET /path HTTP/1.1". `splitn(3, ' ')` — не более трёх
        // частей.
        let mut parts = start.splitn(3, ' ');
        let method = parts.next().unwrap_or_default();
        let target = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();
        if !METHODS.contains(&method) || target.is_empty() || !version.starts_with("HTTP/") {
            return Err(ParseError::malformed("http", "bad request line"));
        }
        let headers = parse_headers(lines)?;

        let rest = &buf[body_start..];
        // Выбор способа определения границы тела. У запроса без Content-Length и без chunked тела
        // нет (длина 0).
        let (body, used, complete) = if is_chunked(&headers) {
            decode_chunked(rest)
        } else {
            let len = content_length(&headers).unwrap_or(0);
            take_body(rest, len)
        };

        Ok((
            Self {
                method,
                target,
                version,
                headers,
                body,
                complete,
            },
            body_start + used,
        ))
    }

    pub fn header(&self, name: &str) -> Option<&'a str> {
        find_header(&self.headers, name)
    }

    // Путь без query-строки и фрагмента: "/api/login?next=1" -> "/api/login".
    pub fn path(&self) -> &'a str {
        self.target.split(['?', '#']).next().unwrap_or(self.target)
    }

    pub fn query(&self) -> Option<&'a str> {
        self.target
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
    }
}

// Ответ разбирается похоже, но правила длины тела сложнее и зависят от запроса.
impl<'a> HttpResponse<'a> {
    // `request_method` нужен, потому что ответ на HEAD содержит Content-Length, но не содержит
    // тела.
    pub fn parse(buf: &'a [u8], request_method: Option<&str>) -> Result<(Self, usize), ParseError> {
        let (head, body_start) = split_head(buf)?;
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default();
        let mut parts = start.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        // Цепочка над Option: взять вторую часть, попытаться разобрать как u16 (`.parse().ok()`
        // превращает Result в Option), а отсутствие значения превратить в ошибку через `ok_or` —
        // и `?` вернёт её.
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(ParseError::malformed("http", "bad status code"))?;
        let reason = parts.next().unwrap_or_default();
        if !version.starts_with("HTTP/") {
            return Err(ParseError::malformed("http", "bad status line"));
        }
        let headers = parse_headers(lines)?;

        let rest = &buf[body_start..];
        // Ответы без тела по стандарту: на HEAD, 1xx, 204 No Content, 304 Not Modified.
        let no_body = request_method == Some("HEAD")
            || (100..200).contains(&status)
            || status == 204
            || status == 304;
        let (body, used, complete) = if no_body {
            // Пустой срез, но с правильным временем жизни `'a`.
            (Cow::Borrowed(&rest[..0]), 0, true)
        } else if is_chunked(&headers) {
            decode_chunked(rest)
        } else if let Some(len) = content_length(&headers) {
            take_body(rest, len)
        } else {
            // Нет ни Content-Length, ни chunked: тело — всё до закрытия соединения (стиль
            // HTTP/1.0).
            (Cow::Borrowed(rest), rest.len(), true)
        };

        Ok((
            Self {
                version,
                status,
                reason,
                headers,
                body,
                complete,
            },
            body_start + used,
        ))
    }

    pub fn header(&self, name: &str) -> Option<&'a str> {
        find_header(&self.headers, name)
    }

    // Тело после снятия сжатия. Возвращает Cow: если сжатия нет (или распаковка не удалась) —
    // заимствование существующего тела без копии, иначе новый вектор с распакованными данными.
    // `Cow<'_, [u8]>` привязан к `&self`.
    //
    // gzip и deflate — форматы сжатия на алгоритме DEFLATE (LZ77 + коды Хаффмана), различаются
    // обёрткой и контрольной суммой.
    pub fn decoded_body(&self) -> Cow<'_, [u8]> {
        let encoding = self.header("content-encoding").unwrap_or_default();
        let decoded = if encoding.eq_ignore_ascii_case("gzip") {
            read_limited(GzDecoder::new(&self.body[..]))
        } else if encoding.eq_ignore_ascii_case("deflate") {
            read_limited(ZlibDecoder::new(&self.body[..]))
        } else {
            None
        };
        match decoded {
            Some(bytes) => Cow::Owned(bytes),
            None => Cow::Borrowed(&self.body[..]),
        }
    }
}

// Читает из декодера не больше MAX_DECODED_BODY байт. `impl Read` в аргументе — статический
// полиморфизм: принимается любой тип с трейтом Read (GzDecoder, ZlibDecoder). `.take(n)` —
// адаптер из std::io, ограничивающий число читаемых байт. `.ok()?` — ошибка распаковки
// превращается в None (покажем тело как есть).
fn read_limited(reader: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(MAX_DECODED_BODY).read_to_end(&mut out).ok()?;
    Some(out)
}

// Ищет конец заголовков. `windows(4)` — скользящее окно по срезу, `position` — индекс первого
// окна, равного `\r\n\r\n`. Если не нашли — заголовки ещё не дошли целиком (Truncated).
fn split_head(buf: &[u8]) -> Result<(&str, usize), ParseError> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ParseError::Truncated {
            layer: "http",
            need: buf.len() + 1,
            got: buf.len(),
        })?;
    // `from_utf8` проверяет корректность UTF-8 и возвращает &str на те же байты, без копирования.
    // `map_err` заменяет тип ошибки на наш ParseError.
    let head = std::str::from_utf8(&buf[..end])
        .map_err(|_| ParseError::malformed("http", "head is not utf-8"))?;
    Ok((head, end + 4))
}

// Принимает любой итератор строк (`impl Iterator<Item = &'a str>`), возвращает вектор заголовков.
//
// Приём «collect в Result»: итератор выдаёт `Result<Header, ParseError>`, а `.collect()` собирает
// их в `Result<Vec<Header>, ParseError>` — останавливается на первой ошибке и возвращает её
// (лонгрид 08 «Первая ошибка — не всегда лучший ответ» разбирает этот приём и его альтернативу —
// накопление всех ошибок).
fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Vec<Header<'a>>, ParseError> {
    lines
        .map(|line| {
            line.split_once(':')
                .map(|(name, value)| Header {
                    name: name.trim(),
                    value: value.trim(),
                })
                .ok_or(ParseError::malformed("http", "header without colon"))
        })
        .collect()
}

// `is_some_and` — «Option содержит значение, и оно удовлетворяет условию».
fn is_chunked(headers: &[Header<'_>]) -> bool {
    find_header(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

fn content_length(headers: &[Header<'_>]) -> Option<usize> {
    find_header(headers, "content-length").and_then(|v| v.parse().ok())
}

// Тело по Content-Length: берём сколько есть, но не больше обещанного. Третий элемент — получено
// ли всё.
fn take_body(rest: &[u8], len: usize) -> (Cow<'_, [u8]>, usize, bool) {
    let used = len.min(rest.len());
    (Cow::Borrowed(&rest[..used]), used, used == len)
}

// Chunked-кодирование: сервер не знает длину ответа заранее и шлёт куски:
//    4\r\nFLAG\r\n      <- длина в hex, данные
//    3\r\n{x}\r\n
//    0\r\n\r\n          <- кусок нулевой длины = конец
// Результат всегда `Cow::Owned`: куски разделены служебными строками, непрерывного среза с телом
// в исходном буфере нет — приходится копировать в новый Vec. Любая неожиданность (нет `\r\n`, не
// hex) — возвращаем то, что успели собрать, с complete = false.
//
// После нулевого куска могут идти «трейлеры» — дополнительные заголовки, которые сервер смог
// посчитать только в конце (например, контрольная сумма):
//    0\r\nX-Sum: 1\r\n\r\n
// Тело заканчивается после пустой строки, закрывающей трейлеры, а не после первого `\r\n`.
//
// Важно помнить, что длину куска пишет противоположная сторона, то есть в CTF — противник. Вся
// арифметика с ней обязана быть безопасной при любом значении вплоть до usize::MAX.
fn decode_chunked(rest: &[u8]) -> (Cow<'_, [u8]>, usize, bool) {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        // let-else: если `\r\n` не найден, данные оборвались — выходим.
        let Some(line_len) = rest[pos..].windows(2).position(|w| w == b"\r\n") else {
            return (Cow::Owned(out), rest.len(), false);
        };
        let line = String::from_utf8_lossy(&rest[pos..pos + line_len]);
        // После длины может идти «расширение куска» через `;` — отбрасываем.
        let size_hex = line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return (Cow::Owned(out), rest.len(), false);
        };
        pos += line_len + 2;
        // Последний кусок. После него идёт либо сразу пустая строка (`\r\n` — трейлеров нет),
        // либо строки трейлеров, заканчивающиеся пустой строкой (`\r\n\r\n`). Считаем, где это
        // кончается, чтобы вернуть точное число потреблённых байт: по нему вызывающий находит
        // начало СЛЕДУЮЩЕГО сообщения в том же соединении (keep-alive).
        //
        // Раньше искался просто первый `\r\n`. При наличии трейлеров разбор останавливался после
        // первой их строки, и остаток (`\r\n` или ещё трейлеры) принимался за начало следующего
        // ответа — все последующие обмены в соединении разъезжались. `windows(4)` — скользящее
        // окно из четырёх байт; если конца нет (данные оборваны), считаем потреблённым всё.
        if size == 0 {
            let trailers = &rest[pos..];
            let trailer_end = if trailers.starts_with(b"\r\n") {
                pos + 2
            } else {
                trailers
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map_or(rest.len(), |i| pos + i + 4)
            };
            return (Cow::Owned(out), trailer_end, true);
        }
        // `size` пришёл из сети: строка `ffffffffffffffff` — корректный hex и даёт usize::MAX.
        // Обычное `pos + size` на таком значении переполняется: в debug-сборке это паника
        // (анализатор падает от одного пакета противника), в release — молчаливое заворачивание
        // через ноль, `end` оказывается МЕНЬШЕ `pos`, и срез `rest[pos..end]` паникует уже в
        // любой сборке. `saturating_add` — сложение с насыщением: при переполнении результат
        // равен usize::MAX, а следующий `min` обрезает его до длины буфера.
        let end = pos.saturating_add(size).min(rest.len());
        out.extend_from_slice(&rest[pos..end]);
        // «Кусок получен не целиком?» Прежняя запись `end < pos + size` содержала то же
        // переполнение. `end - pos` переполниться не может (end >= pos по построению) и равно
        // числу реально взятых байт.
        if end - pos < size {
            return (Cow::Owned(out), rest.len(), false);
        }
        // Пропускаем `\r\n` после данных куска.
        pos = (end + 2).min(rest.len());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    // Проверяет: регистр заголовка сохранён, поиск регистронезависим, тело — Borrowed (без
    // копии), после запроса остался хвост "GET" — начало следующего.
    #[test]
    fn parses_request_with_body_and_keeps_header_case() {
        let raw = b"POST /api/login?next=%2F HTTP/1.1\r\nHost: x\r\nX-Custom: 1\r\nContent-Length: 5\r\n\r\nhelloGET";
        let (req, used) = HttpRequest::parse(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path(), "/api/login");
        assert_eq!(req.query(), Some("next=%2F"));
        assert_eq!(req.headers[1].name, "X-Custom");
        assert_eq!(req.header("content-length"), Some("5"));
        assert_eq!(&req.body[..], b"hello");
        assert!(matches!(req.body, Cow::Borrowed(_)));
        assert_eq!(&raw[used..], b"GET");
    }

    // Chunked-тело склеено из двух кусков и обязано быть Owned. `matches!` — макрос «подходит ли
    // значение под образец».
    #[test]
    fn chunked_body_is_owned() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nFLAG\r\n3\r\n{x}\r\n0\r\n\r\n";
        let (resp, used) = HttpResponse::parse(raw, Some("GET")).unwrap();
        assert_eq!(&resp.body[..], b"FLAG{x}");
        assert!(matches!(resp.body, Cow::Owned(_)));
        assert!(resp.complete);
        assert_eq!(used, raw.len());
    }

    #[test]
    fn gzip_body_is_decoded() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"secret FLAG").unwrap();
        let gz = enc.finish().unwrap();
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        raw.extend_from_slice(&gz);
        let (resp, _) = HttpResponse::parse(&raw, None).unwrap();
        assert_eq!(&resp.decoded_body()[..], b"secret FLAG");
    }

    #[test]
    fn head_response_has_no_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        let (resp, used) = HttpResponse::parse(raw, Some("HEAD")).unwrap();
        assert!(resp.body.is_empty());
        assert_eq!(used, raw.len());
    }

    // Длина куска 0xffffffffffffffff = usize::MAX на 64-битной платформе. Тесты собираются в
    // debug-профиле, где переполнение — паника, так что до исправления этот тест падал. Теперь
    // тело — то, что реально пришло ("abc"), а сообщение помечено как неполное.
    #[test]
    fn huge_chunk_size_does_not_overflow() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc";
        let (resp, _) = HttpResponse::parse(raw, None).unwrap();
        assert!(!resp.complete);
        assert_eq!(&resp.body[..], b"abc");
    }

    // После нулевого куска идёт трейлер `X-Sum: 1` и пустая строка, затем начало следующего
    // ответа. `used` должен указывать ровно на него — трейлер не попадает ни в тело, ни в
    // следующее сообщение.
    #[test]
    fn chunked_trailers_are_skipped() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nX-Sum: 1\r\n\r\nHTTP/1.1";
        let (resp, used) = HttpResponse::parse(raw, None).unwrap();
        assert_eq!(&resp.body[..], b"A");
        assert_eq!(&raw[used..], b"HTTP/1.1");
    }

    #[test]
    fn rejects_non_http() {
        assert!(HttpRequest::parse(b"\x16\x03\x01 binary\r\n\r\n").is_err());
        assert!(!looks_like_request(b"GETX /"));
        assert!(looks_like_request(b"GET / HTTP/1.1"));
    }
}
