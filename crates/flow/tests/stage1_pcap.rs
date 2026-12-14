//! Интеграционный тест: настоящий pcap-файл проходит весь путь capture -> proto -> flow.
//!
//! Файлы в каталоге `tests/` крейта — отдельные тестовые программы: они видят только ПУБЛИЧНЫЙ
//! API крейта, как внешний пользователь. Этим они отличаются от модульных тестов `#[cfg(test)]
//! mod tests` внутри исходников, которым доступно и приватное.
//!
//! Дамп `tests/data/stage1.pcap` создаётся скриптом `tools/gen_demo.py` (scapy) и содержит:
//! HTTP-соединение из трёх запросов (один ответ сжат gzip, пришёл с перестановкой сегментов и
//! ретрансмиссией; ещё один — chunked), «сырой» TCP-сервис на порту 31337, DNS-запрос с ответом и
//! один ICMP ping.

// Атрибут с `!` относится ко всему файлу (крейту интеграционного теста). Исключение из clippy.toml
// (allow-unwrap-in-tests) действует только внутри функций `#[test]` и модулей `#[cfg(test)]`, а
// вспомогательная функция `load` ниже — обычная функция, и на её `.unwrap()` линт unwrap_used
// срабатывал: `cargo clippy --all-targets -- -D warnings` завершался ошибкой. Весь этот файл —
// тестовый код, паника здесь и есть способ сообщить о провале, поэтому линт выключен явно.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use flagsight_capture::open_file;
use flagsight_flow::{AppProto, Direction, FlowConfig, FlowState, FlowTable, L4, http_exchanges};
use flagsight_proto::decode;

// Повторяет конвейер приложения в одном потоке, без каналов. `env!("CARGO_MANIFEST_DIR")` —
// макрос, подставляющий при компиляции путь к каталогу крейта: тест находит файл независимо от
// текущего каталога.
fn load(name: &str) -> Vec<flagsight_flow::Flow> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/data")
        .join(name);
    let mut table = FlowTable::new(FlowConfig::default());
    let mut flows = Vec::new();
    // Здесь важна цепочка владения и заимствования: `raw` владеет байтами пакета;
    // `decode(&raw.data)` возвращает Packet, заимствующий `raw`; `table.process(.., &packet)`
    // копирует нужное в таблицу. К следующей итерации `raw` уничтожается, но в таблице на него
    // уже никто не ссылается.
    //
    // Про unwrap: `load` — не `#[test]`-функция, поэтому unwrap здесь разрешён атрибутом
    // `#![allow(clippy::unwrap_used)]` в начале файла, а не настройкой clippy.toml.
    for raw in open_file(&path).unwrap() {
        let raw = raw.unwrap();
        let packet = decode(raw.link, &raw.data).unwrap();
        flows.extend(table.process(raw.ts, &packet));
    }
    flows.extend(table.drain());
    flows.sort_by_key(|f| f.id);
    flows
}

#[test]
fn reassembles_http_with_reordered_and_retransmitted_segments() {
    let flows = load("stage1.pcap");
    // Три потока: HTTP, сырой TCP и DNS. ICMP портов не имеет и потоком не становится.
    assert_eq!(flows.len(), 3);

    let http = &flows[0];
    assert_eq!(http.app_proto(), AppProto::Http);
    assert_eq!(http.state, FlowState::Closed);
    assert_eq!(http.server.port, 8080);
    // Несмотря на перестановку и повтор сегментов, поток собран без дыр.
    assert!(!http.is_truncated());

    let exchanges = http_exchanges(http);
    assert_eq!(exchanges.len(), 3);
    let gz = exchanges[1].response.as_ref().unwrap();
    // Второй ответ: 4 КБ, сжат gzip, сегменты переставлены — и всё же распаковывается. Если бы
    // сборка перепутала хоть байт, gzip не раскрылся бы.
    assert!(gz.decoded_body().ends_with(b" saved"));
    let chunked = exchanges[2].response.as_ref().unwrap();
    // Третий ответ: chunked, тело склеено из кусков; внутри — «флаг».
    assert_eq!(&chunked.body[..], b"secret: TEAM001_AAAAAAAAAAAAAAAAAAAAA=");
}

#[test]
fn raw_tcp_and_dns_flows() {
    let flows = load("stage1.pcap");
    let vault = &flows[1];
    assert_eq!(vault.client.port, 52000);
    assert!(vault.stream(Direction::ToClient).starts_with(b"Welcome"));
    assert_eq!(vault.stream(Direction::ToServer), b"get 1\n");
    // TTL из SYN клиента (в генераторе задан 61, «три прыжка от 64»).
    assert_eq!(vault.client_syn.as_ref().unwrap().ttl, 61);

    let dns = &flows[2];
    assert_eq!(dns.l4, L4::Udp);
    assert_eq!(dns.app_proto(), AppProto::Dns);
    assert_eq!(dns.datagrams.len(), 2);
}
