//! Вывод результатов: таблица потоков, JSON, подробный показ одного потока.
//!
//! Здесь снова работает `Cow`: функции подготовки текста к печати возвращают исходную строку без
//! копии, если менять её не пришлось, и новую — только когда пришлось (лонгрид 12).

use std::borrow::Cow;

use flagsight_flow::{AppProto, Direction, Flow, FlowState, http_exchanges};
use flagsight_proto::http::Header;
use flagsight_proto::tls::ClientHello;
use serde::Serialize;

use crate::pipeline::Stats;

// Краткая сводка о потоке — то, что печатается в таблице или в JSON. В отличие от Flow не
// содержит данных соединения и занимает мало памяти.
//
// `#[derive(Serialize)]` — процедурный макрос serde: генерирует код, превращающий структуру в
// JSON (имена полей становятся ключами, Option::None — null). Поля — владеющие String, а не
// ссылки: сводка переживает поток, из которого построена.
#[derive(Debug, Serialize)]
pub struct FlowSummary {
    pub id: u64,
    pub proto: String,
    pub app: String,
    pub client: String,
    pub server: String,
    pub start: f64,
    pub duration_ms: u128,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub client_ttl: Option<u8>,
    pub state: &'static str,
    pub http_requests: usize,
    pub first_request: Option<String>,
    pub sni: Option<String>,
    pub ja3: Option<String>,
    pub truncated: bool,
}

impl FlowSummary {
    // Строит сводку. Протокол-зависимая часть (HTTP-обмены, TLS ClientHello) разбирается только
    // для соответствующих потоков.
    pub fn from_flow(flow: &Flow) -> Self {
        let app = flow.app_proto();
        // if как выражение: обе ветки дают Vec одного типа. Вектор обменов заимствует `flow`, но
        // сводка забирает из него только собственные значения (числа, String), так что на поток
        // она не ссылается.
        let exchanges = if app == AppProto::Http {
            http_exchanges(flow)
        } else {
            Vec::new()
        };
        let hello = if app == AppProto::Tls {
            // `.ok()` превращает Result в Option: неудачный разбор ClientHello — не ошибка
            // программы, просто у потока не будет SNI и JA3.
            ClientHello::parse(flow.stream(Direction::ToServer)).ok()
        } else {
            None
        };
        Self {
            id: flow.id,
            proto: flow.l4.to_string(),
            app: app.to_string(),
            client: flow.client.to_string(),
            server: flow.server.to_string(),
            start: flow.first_seen.secs_f64(),
            duration_ms: flow.duration().as_millis(),
            packets: flow.packets,
            bytes: flow.bytes,
            client_ttl: flow.ttl[Direction::ToServer.index()],
            state: state_name(flow.state),
            http_requests: exchanges.len(),
            first_request: exchanges
                .first()
                .map(|e| format!("{} {}", e.request.method, e.request.target)),
            // `as_ref()` превращает &Option<T> в Option<&T>, чтобы не забрать значение из `hello`
            // (оно нужно строкой ниже). `and_then` — для функции, которая сама возвращает Option;
            // `map(ClientHello::ja3)` — метод, переданный как функция.
            sni: hello.as_ref().and_then(|h| h.sni.clone()),
            ja3: hello.as_ref().map(ClientHello::ja3),
            truncated: flow.is_truncated(),
        }
    }

    // Одна строка таблицы. В колонке detail — первый HTTP-запрос или имя сервера из TLS.
    pub fn print_line(&self) {
        // `as_deref()` даёт Option<&str> из Option<String>; `.or(...)` — запасной вариант;
        // `unwrap_or("")` — безопасное значение по умолчанию (не путать с unwrap).
        let detail = self
            .first_request
            .as_deref()
            .or(self.sni.as_deref())
            .unwrap_or("");
        println!(
            // Спецификаторы формата: `>` — выравнивание вправо, `<` — влево, число — ширина
            // колонки.
            "{:>6}  {:<4} {:<5} {:>21} -> {:<21} {:>7}ms {:>5}/{:<5} {:>9}/{:<9} {:<7} {}",
            self.id,
            self.proto,
            self.app,
            self.client,
            self.server,
            self.duration_ms,
            self.packets[0],
            self.packets[1],
            self.bytes[0],
            self.bytes[1],
            self.state,
            truncate(detail, 60),
        );
    }
}

pub fn print_header() {
    println!(
        "{:>6}  {:<4} {:<5} {:>21}    {:<21} {:>9} {:>11} {:>19} {:<7} detail",
        "id", "l4", "app", "client", "server", "duration", "pkts up/dn", "bytes up/dn", "state"
    );
}

// Статистика печатается в stderr, чтобы не смешиваться с данными в stdout.
pub fn print_stats(stats: &Stats, flows: usize) {
    eprintln!(
        "packets: {}  decoded: {}  skipped: {}  malformed: {}  bytes: {}  flows: {}",
        stats.packets, stats.decoded, stats.skipped, stats.malformed, stats.bytes, flows
    );
}

// match без ветки `_`: если в FlowState появится новый вариант, компилятор потребует добавить его
// сюда.
fn state_name(state: FlowState) -> &'static str {
    match state {
        FlowState::Open => "open",
        FlowState::Closed => "closed",
        FlowState::Reset => "reset",
        FlowState::Expired => "idle",
    }
}

// Обрезает строку до `max` символов, добавляя «…». Возвращает Cow: короткая строка возвращается
// как есть (Borrowed, без аллокации), длинная — новая String (Owned). Считаем символы
// (`chars()`), а не байты: резать UTF-8 посреди многобайтового символа нельзя — срез по такому
// индексу вызвал бы панику.
fn truncate(s: &str, max: usize) -> Cow<'_, str> {
    if s.chars().count() <= max {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.chars().take(max).chain(std::iter::once('…')).collect())
    }
}

// Готовит произвольные байты к показу в терминале. Чистый текст возвращается без копии; двоичные
// данные экранируются как `\x00` — иначе управляющие символы могли бы испортить вывод (или
// выполнить escape-последовательности терминала, что в трафике противника вполне вероятно).
pub fn printable(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        // Ветка match с условием (guard): строка — корректный UTF-8 и в ней нет управляющих
        // символов, кроме перевода строки, возврата каретки и табуляции.
        Ok(s)
            if !s
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
        {
            Cow::Borrowed(s)
        }
        _ => Cow::Owned(
            bytes
                .iter()
                // Каждый байт превращается в строку: печатные ASCII — как есть, остальные — в
                // виде \xNN. `0x20..=0x7e` — образец-диапазон. `collect()` склеивает строки в
                // одну String.
                .map(|&b| match b {
                    b'\n' | b'\r' | b'\t' | 0x20..=0x7e => char::from(b).to_string(),
                    _ => format!("\\x{b:02x}"),
                })
                .collect(),
        ),
    }
}

// Подробный показ потока для команды `show`: шапка, отпечаток SYN, TLS, затем HTTP-обмены, а если
// это не HTTP (или задан --raw) — сырые куски данных в хронологическом порядке.
pub fn print_flow(flow: &Flow, raw: bool, max_body: usize) {
    let summary = FlowSummary::from_flow(flow);
    println!(
        "flow {}  {} {} -> {}  app={}  packets={}/{}  bytes={}/{}  state={}",
        flow.id,
        flow.l4,
        flow.client,
        flow.server,
        summary.app,
        flow.packets[0],
        flow.packets[1],
        flow.bytes[0],
        flow.bytes[1],
        summary.state,
    );
    // Сопоставление по ссылке: `&flow.client_syn` — заимствуем содержимое Option, не перемещая
    // его.
    if let Some(syn) = &flow.client_syn {
        println!(
            "client syn: ttl={} win={} df={} mss={:?} wscale={:?} opts={}",
            syn.ttl,
            syn.window,
            syn.dont_fragment,
            syn.options.mss,
            syn.options.window_scale,
            syn.options.layout
        );
    }
    // Строка про TLS печатается, если есть JA3, то есть ClientHello разобран. SNI необязателен:
    // клиент, идущий по IP-адресу (типичный эксплойт), расширение server_name не шлёт. Раньше
    // требовались и SNI, и JA3, и строка для таких соединений пропадала целиком. `as_deref`
    // превращает &Option<String> в Option<&str>, `unwrap_or("-")` подставляет прочерк.
    if let Some(ja3) = &summary.ja3 {
        println!(
            "tls: sni={} ja3={ja3}",
            summary.sni.as_deref().unwrap_or("-")
        );
    }
    println!();

    let exchanges = if raw {
        Vec::new()
    } else {
        http_exchanges(flow)
    };
    if exchanges.is_empty() {
        print_segments(flow, max_body);
        return;
    }
    for ex in &exchanges {
        let req = &ex.request;
        println!(
            "[{}] #{} -> {} {} {}",
            ex.request_ts, ex.index, req.method, req.target, req.version
        );
        print_headers(&req.headers);
        print_body(&req.body, max_body);
        // Ответ и его время либо есть оба, либо нет — сопоставляем парой.
        match (&ex.response, ex.response_ts) {
            (Some(resp), Some(ts)) => {
                println!(
                    "[{ts}] #{} <- {} {} {}",
                    ex.index, resp.version, resp.status, resp.reason
                );
                print_headers(&resp.headers);
                // Тело ответа показываем распакованным (gzip/deflate). `&Cow<[u8]>` автоматически
                // приводится к `&[u8]` (deref coercion).
                print_body(&resp.decoded_body(), max_body);
            }
            _ => println!("    (no response)"),
        }
        println!();
    }
}

// `Header<'_>` — анонимное время жизни: функции неважно, сколько живут заголовки, она только
// читает их.
fn print_headers(headers: &[Header<'_>]) {
    for h in headers {
        println!("    {}: {}", h.name, h.value);
    }
}

// Печатает не больше `max` байт тела с отступом и сообщает, сколько осталось за кадром.
fn print_body(body: &[u8], max: usize) {
    if body.is_empty() {
        return;
    }
    let shown = &body[..body.len().min(max)];
    println!();
    for line in printable(shown).lines() {
        println!("    {line}");
    }
    if body.len() > max {
        println!("    ... {} more bytes", body.len() - max);
    }
}

// Сырой диалог: чанки TCP-потока по порядку, затем UDP-датаграммы.
fn print_segments(flow: &Flow, max: usize) {
    for (chunk, data) in flow.segments() {
        println!("[{}] {} {} bytes", chunk.ts, chunk.dir.arrow(), data.len());
        print_body(data, max);
        println!();
    }
    for d in &flow.datagrams {
        println!("[{}] {} {} bytes", d.ts, d.dir.arrow(), d.data.len());
        print_body(&d.data, max);
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Проверяет именно вариант Cow: чистый текст не должен копироваться.
    #[test]
    fn printable_borrows_clean_text() {
        assert!(matches!(printable(b"GET / HTTP/1.1\r\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn printable_escapes_binary() {
        assert_eq!(printable(b"a\x00b"), "a\\x00b");
    }
}
