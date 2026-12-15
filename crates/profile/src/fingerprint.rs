//! Отпечаток клиента: приметы соединения, по которым клиентов различают независимо от IP.
//!
//! Что входит в отпечаток и почему это отличает клиентов:
//! - TTL первого пакета клиента. ОС отправляет пакет с начальным TTL (Linux 64, Windows 128),
//!   каждый маршрутизатор уменьшает его на 1. До сервиса доходит «начальный TTL минус число хопов»
//!   — у клиентов из разных сетей значения разные.
//! - Параметры TCP из SYN-пакета: размер окна, MSS, масштаб окна, порядок опций, бит Don't
//!   Fragment. Их выбирает сетевой стек ОС; так работает пассивное определение ОС (утилита p0f).
//! - HTTP: User-Agent, порядок заголовков и регистр их имён. Порядок задаёт HTTP-библиотека
//!   (requests, curl, Go, браузер), и подделать его труднее, чем User-Agent: надо знать, что именно
//!   копировать.
//! - JA3 — хеш параметров TLS ClientHello: отпечаток TLS-библиотеки.
//!
//! Каждое поле — `Option`: None означает «у этого соединения такой приметы нет» (у UDP нет SYN, у
//! не-HTTP нет заголовков). При сравнении поле учитывается, только если оно есть у обоих
//! отпечатков.

use std::fmt;

use flagsight_flow::{AppProto, Direction, Flow, http_exchanges};
use flagsight_proto::http::Header;
use flagsight_proto::tls::ClientHello;
use serde::{Deserialize, Serialize};

use crate::hash::fnv1a;

// Набор derive:
// - `Default` — все поля None: «пустой» отпечаток, от него удобно строить через
//   `..Self::default()`;
// - `PartialEq, Eq, Hash` — отпечатки можно сравнивать и класть в множества;
// - `Serialize, Deserialize` (serde) — процедурные макросы (лекция 12) генерируют код превращения
//   структуры в JSON и обратно; так отпечаток попадает в файл эталона. Option сериализуется как
//   значение или `null`.
// Строки здесь владеющие (`String`), а не срезы потока: отпечаток должен пережить Flow — его
// сохраняют в файл и сравнивают с отпечатками других соединений.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    // TTL первого пакета от клиента, как он дошёл до точки захвата.
    pub ttl: Option<u8>,
    // Поля из SYN-пакета клиента: окно, MSS (максимальный размер сегмента), масштаб окна.
    pub window: Option<u16>,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    // Порядок TCP-опций в SYN одной строкой, например `M,S,T,N,W` (MSS, SACK, Timestamp, NOP,
    // Window scale) — строится в proto/tcp.rs. Разные ОС перечисляют опции в разном порядке.
    pub tcp_options: Option<String>,
    pub dont_fragment: Option<bool>,
    // User-Agent первого запроса. `Some("")` — запрос был, но заголовка нет (это тоже примета),
    // None — соединение не HTTP.
    pub user_agent: Option<String>,
    // Имена заголовков первого запроса в нижнем регистре через запятую, без «переменчивых» (см.
    // VOLATILE_HEADERS).
    pub header_order: Option<String>,
    pub header_case: Option<String>,
    // JA3 — только для TLS-соединений.
    pub ja3: Option<String>,
}

// Накопитель для взвешенного сравнения: `matched` — сумма весов совпавших полей, `total` — сумма
// весов всех полей, которые удалось сравнить.
#[derive(Debug, Clone, Copy)]
struct Weight {
    matched: f64,
    total: f64,
}

impl Weight {
    // Обобщённый метод: `T: PartialEq` — любой тип, значения которого можно сравнить на равенство
    // (u8, u16, bool, String). Компилятор создаст отдельную копию метода для каждого
    // использованного типа — мономорфизация, вызов без накладных расходов (лекция 4; лонгрид 05
    // «Цена generic-абстракции»).
    fn compare<T: PartialEq>(&mut self, a: &Option<T>, b: &Option<T>, weight: f64) {
        // Сопоставление сразу двух Option через кортеж: ветка выполняется, только если значение
        // есть у обоих. Если хотя бы у одного None, поле не сравнивается вовсе — не добавляет ни к
        // `matched`, ни к `total`. Отсутствие приметы — это не «не совпало», а «нет данных».
        if let (Some(a), Some(b)) = (a, b) {
            self.total += weight;
            if a == b {
                self.matched += weight;
            }
        }
    }
}

impl Fingerprint {
    // Построить отпечаток соединения. Всё берётся из начала соединения: SYN-пакет и первый запрос.
    pub fn from_flow(flow: &Flow) -> Self {
        let mut fp = Self {
            // `flow.ttl` — массив из двух элементов по направлениям; берём направление «к серверу»,
            // то есть пакеты клиента. Остальные поля — None (`..Self::default()`, struct update
            // syntax).
            ttl: flow.ttl[Direction::ToServer.index()],
            ..Self::default()
        };
        // SYN-пакет клиента сохраняет сборщик потоков (этап 1). Его может не быть: UDP или
        // TCP-соединение, начало которого не попало в захват.
        if let Some(syn) = &flow.client_syn {
            fp.window = Some(syn.window);
            fp.mss = syn.options.mss;
            fp.wscale = syn.options.window_scale;
            // `clone()` — строка копируется: отпечаток владеет своими данными.
            fp.tcp_options = Some(syn.options.layout.clone());
            fp.dont_fragment = Some(syn.dont_fragment);
        }
        // match по протоколу исчерпывающий: при появлении нового варианта AppProto компилятор
        // потребует решить, какие приметы у него есть.
        match flow.app_proto() {
            AppProto::Http => {
                // Только первый запрос соединения: у последующих набор заголовков меняется
                // (появляется Cookie), а нам нужен «почерк» библиотеки.
                if let Some(ex) = http_exchanges(flow).first() {
                    let headers = &ex.request.headers;
                    fp.user_agent = Some(ex.request.header("user-agent").unwrap_or("").to_string());
                    fp.header_order = Some(header_order(headers));
                    fp.header_case = Some(header_case(headers).to_string());
                }
            }
            AppProto::Tls => {
                // Ошибка разбора ClientHello здесь не ошибка программы: просто у отпечатка не будет
                // JA3.
                if let Ok(hello) = ClientHello::parse(flow.stream(Direction::ToServer)) {
                    fp.ja3 = Some(hello.ja3());
                }
            }
            AppProto::Dns | AppProto::Unknown => {}
        }
        fp
    }

    // Короткий стабильный идентификатор отпечатка: 16 шестнадцатеричных цифр — FNV-1a от шести
    // примет. Нужен, чтобы ссылаться на отпечаток в отчётах, в правилах (`fp.id`) и чтобы
    // группировать события по «почерку». В хеш входят не все поля — только самые характерные; MSS,
    // масштаб окна, DF и регистр заголовков не участвуют.
    pub fn id(&self) -> String {
        // Числа переводятся в текст; None превращается в пустую строку (`unwrap_or_default` —
        // значение по умолчанию для String).
        let ttl = self.ttl.map(|t| t.to_string()).unwrap_or_default();
        let window = self.window.map(|w| w.to_string()).unwrap_or_default();
        // Массив из шести срезов байт на стеке. `as_deref()` превращает `&Option<String>` в
        // `Option<&str>`, не забирая строку; `as_bytes()` — взгляд на те же байты как на `&[u8]`,
        // без копирования.
        let parts: [&[u8]; 6] = [
            ttl.as_bytes(),
            window.as_bytes(),
            self.tcp_options.as_deref().unwrap_or("").as_bytes(),
            self.user_agent.as_deref().unwrap_or("").as_bytes(),
            self.header_order.as_deref().unwrap_or("").as_bytes(),
            self.ja3.as_deref().unwrap_or("").as_bytes(),
        ];
        // `{:016x}` — шестнадцатеричная запись, дополненная нулями до 16 знаков.
        format!("{:016x}", fnv1a(&parts))
    }

    // Сходство двух отпечатков: число от 0.0 до 1.0 — доля совпавшего веса среди сравнимых полей.
    //
    // Веса отражают, насколько примета характерна и насколько трудно её подделать:
    // - 3.0 — порядок HTTP-заголовков и JA3: задаются библиотекой, случайно не совпадают;
    // - 2.0 — TTL, порядок TCP-опций, User-Agent: TTL и опции зависят от ОС и расстояния в сети;
    //   User-Agent характерен, но подделывается одной строкой, поэтому он не важнее остальных;
    // - 1.0 — окно, MSS, масштаб окна, регистр заголовков: у многих клиентов значения одинаковые;
    // - 0.5 — бит DF: почти у всех современных систем он установлен.
    // Сумма всех весов для HTTP-соединения — 13.5 (JA3 не участвует); порог 0.85 допускает
    // расхождение не больше чем на 2.0. Атакующий, который скопировал User-Agent чекера, но шлёт
    // заголовки в другом порядке и с другого стека TCP, порог не проходит (тест
    // `spoofed_user_agent_is_not_enough`).
    pub fn similarity(&self, other: &Fingerprint) -> f64 {
        let mut w = Weight {
            matched: 0.0,
            total: 0.0,
        };
        w.compare(&self.ttl, &other.ttl, 2.0);
        w.compare(&self.window, &other.window, 1.0);
        w.compare(&self.mss, &other.mss, 1.0);
        w.compare(&self.wscale, &other.wscale, 1.0);
        w.compare(&self.tcp_options, &other.tcp_options, 2.0);
        w.compare(&self.dont_fragment, &other.dont_fragment, 0.5);
        w.compare(&self.user_agent, &other.user_agent, 2.0);
        w.compare(&self.header_order, &other.header_order, 3.0);
        w.compare(&self.header_case, &other.header_case, 1.0);
        w.compare(&self.ja3, &other.ja3, 3.0);
        // Не удалось сравнить ни одного поля — сходство 0, а не деление на ноль (0.0 / 0.0 дало бы
        // NaN).
        if w.total == 0.0 {
            0.0
        } else {
            w.matched / w.total
        }
    }
}

// Печать отпечатка одной строкой — для команды `learn`. Реализация трейта `Display` даёт типу и
// `{}` в format!, и метод `to_string()`.
impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Вложенная вспомогательная функция, видна только внутри `fmt`: Option печатается как
        // значение или «-». `ToString::to_string` передан как функция, без замыкания.
        fn show<T: fmt::Display>(v: &Option<T>) -> String {
            v.as_ref()
                .map_or_else(|| "-".to_string(), ToString::to_string)
        }
        write!(
            f,
            "ttl={} win={} mss={} ws={} opts={} ua={:?} headers={} case={}",
            show(&self.ttl),
            show(&self.window),
            show(&self.mss),
            show(&self.wscale),
            show(&self.tcp_options),
            // User-Agent печатается через `{:?}` — в кавычках и с экранированием: в нём бывают
            // пробелы и управляющие символы, а строку формирует клиент.
            self.user_agent.as_deref().unwrap_or("-"),
            show(&self.header_order),
            show(&self.header_case),
        )?;
        if let Some(ja3) = &self.ja3 {
            write!(f, " ja3={ja3}")?;
        }
        Ok(())
    }
}

// Заголовки, присутствие которых зависит от запроса, а не от библиотеки: длина и тип тела есть
// только у POST, Cookie и Authorization появляются после входа. Если их не убрать, у одного и того
// же клиента порядок заголовков в GET и POST был бы разным, и отпечатки не совпали бы. Массив
// фиксированной длины `[&str; 6]`.
const VOLATILE_HEADERS: [&str; 6] = [
    "content-length",
    "content-type",
    "transfer-encoding",
    "cookie",
    "authorization",
    "origin",
];

// Имена заголовков в нижнем регистре через запятую, в порядке следования, без переменчивых. С этапа
// 3 функция живёт здесь (раньше была в detect/features.rs): признак `http.header_order` и отпечаток
// обязаны считаться одинаково.
pub fn header_order(headers: &[Header<'_>]) -> String {
    headers
        .iter()
        .map(|h| h.name.to_ascii_lowercase())
        // `name` здесь — `&String`; `contains` у массива `&str` ждёт `&&str`, отсюда
        // `&name.as_str()`.
        .filter(|name| !VOLATILE_HEADERS.contains(&name.as_str()))
        .collect::<Vec<_>>()
        .join(",")
}

// Стиль регистра имён: `lower` (так пишут HTTP/2-подобные клиенты и некоторые библиотеки),
// `canonical` (`User-Agent` — каждая часть с заглавной) или `mixed`. Результат — `&'static str`:
// одна из трёх строк-литералов.
pub fn header_case(headers: &[Header<'_>]) -> &'static str {
    // Два локальных замыкания-предиката; они ничего не захватывают и нужны только ради читаемости.
    let is_lower = |name: &str| !name.chars().any(|c| c.is_ascii_uppercase());
    let is_canonical = |name: &str| {
        name.split('-').all(|part| {
            let mut chars = part.chars();
            // Часть имени между дефисами канонична, если первый символ заглавный (или части нет
            // вовсе), а остальные не заглавные. `chars` — один итератор: `next()` забирает первый
            // символ, `all` проверяет оставшиеся.
            chars.next().is_none_or(|c| c.is_ascii_uppercase())
                && chars.all(|c| !c.is_ascii_uppercase())
        })
    };
    if headers.iter().all(|h| is_lower(h.name)) {
        "lower"
    } else if headers.iter().all(|h| is_canonical(h.name)) {
        "canonical"
    } else {
        "mixed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Отпечаток чекера из демо-игры (python-requests на Linux, два хопа до сервиса).
    fn checker() -> Fingerprint {
        Fingerprint {
            ttl: Some(62),
            window: Some(64240),
            mss: Some(1460),
            wscale: Some(7),
            tcp_options: Some("M,S,T,N,W".into()),
            dont_fragment: Some(true),
            user_agent: Some("python-requests/2.31.0".into()),
            header_order: Some("host,user-agent,accept-encoding,accept,connection".into()),
            header_case: Some("canonical".into()),
            ja3: None,
        }
    }

    #[test]
    fn identical_fingerprints_score_one() {
        assert_eq!(checker().similarity(&checker()), 1.0);
        assert_eq!(checker().id(), checker().id());
    }

    // Атакующий скопировал User-Agent, но TTL, окно, порядок TCP-опций и порядок заголовков у него
    // свои: совпало 2 + 1 + 1 + 0.5 + 1 = 5.5 из 13.5, сходство около 0.41.
    #[test]
    fn spoofed_user_agent_is_not_enough() {
        let mut attacker = checker();
        attacker.ttl = Some(61);
        attacker.window = Some(29200);
        attacker.tcp_options = Some("M,N,W,S,T".into());
        attacker.header_order = Some("host,user-agent,accept".into());
        let score = checker().similarity(&attacker);
        assert!(score < 0.6, "score {score}");
        assert_ne!(checker().id(), attacker.id());
    }

    #[test]
    fn header_helpers() {
        // Замыкание теста: заголовки из литералов (время жизни 'static).
        let headers = |names: &[&'static str]| -> Vec<Header<'static>> {
            names
                .iter()
                .map(|n| Header { name: n, value: "" })
                .collect()
        };
        assert_eq!(header_case(&headers(&["host", "user-agent"])), "lower");
        assert_eq!(header_case(&headers(&["Host", "User-Agent"])), "canonical");
        assert_eq!(header_case(&headers(&["Host", "user-agent"])), "mixed");
        assert_eq!(
            header_order(&headers(&["Host", "Content-Length", "Accept"])),
            "host,accept"
        );
    }

    // Важное свойство и одновременно слабое место: у `partial` есть только User-Agent, он совпал —
    // сходство 1.0, хотя сравнивалось одно поле из десяти. Чем беднее отпечаток, тем легче ему
    // совпасть с эталоном.
    #[test]
    fn missing_fields_are_not_compared() {
        let partial = Fingerprint {
            user_agent: Some("python-requests/2.31.0".into()),
            ..Fingerprint::default()
        };
        assert_eq!(checker().similarity(&partial), 1.0);
        assert_eq!(Fingerprint::default().similarity(&partial), 0.0);
    }
}
