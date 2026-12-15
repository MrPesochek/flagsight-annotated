//! Извлечение признаков: из собранного соединения (`Flow`) получается один или несколько объектов
//! анализа (`Subject`), у каждого — свой набор признаков (`FeatureSet`).
//!
//! Что считается объектом анализа:
//!
//! - HTTP-соединение — отдельный объект на каждую пару запрос/ответ (в keep-alive соединении их
//!   может быть много, и атакой бывает только один из них);
//! - прочий TCP — один объект на весь поток;
//! - UDP — один объект на все датаграммы потока.
//!
//! Группы признаков (префикс имени) и их смысл в Attack-Defense:
//!
//! - `net.*` — сетевой «почерк» клиента: TTL, размер окна, MSS, порядок TCP-опций в SYN. Эти поля
//!   заполняет ядро ОС, а не программа, поэтому по ним можно отличать машины друг от друга
//!   (например, чекер от команды-соперника), даже если те подделали User-Agent.
//! - `http.*` — устройство запроса: метод, путь, число параметров, порядок и регистр заголовков
//!   (отпечаток HTTP-библиотеки), cookie/авторизация, код ответа.
//! - `content.*` — что лежит внутри: энтропия, спецсимволы, кодировки, ключевые слова SQL,
//!   оболочки, шаблонов, обхода каталогов (см. content.rs).
//! - `flag.*` — сколько строк, похожих на флаг, в запросе и в ответе. Флаг в ответе — главное
//!   событие A/D: либо чекер проверяет, что флаг на месте, либо его только что украли.
//! - `dns.*` — длина имени и энтропия метки: признаки DNS-туннеля (вывоз данных в именах).
//! - `client.*` — поведение клиента за всё время наблюдения (см. clients.rs).
//! - `fp.*` (этап 3) — отпечаток клиента и его сходство с эталоном чекера: `fp.id`,
//!   `fp.checker_score`, `fp.is_checker` (см. крейт profile).
//! - `fp.*` (этап 3) — отпечаток клиента и его сходство с эталоном чекера: `fp.id`,
//!   `fp.checker_score`, `fp.is_checker` (см. крейт profile).
//! - `fp.*` (этап 3) — отпечаток клиента и его сходство с эталоном чекера: `fp.id`,
//!   `fp.checker_score`, `fp.is_checker` (см. крейт profile).
//! - `fp.*` (этап 3) — отпечаток клиента и его сходство с эталоном чекера: `fp.id`,
//!   `fp.checker_score`, `fp.is_checker` (см. крейт profile).
//! - `fp.*` (этап 3) — отпечаток клиента и его сходство с эталоном чекера: `fp.id`,
//!   `fp.checker_score`, `fp.is_checker` (см. крейт profile).
//!
//! Владение. `extract` принимает `&'a Flow` и возвращает `Vec<Subject<'a>>`: признаки и разобранные
//! HTTP-обмены заимствуют байты потока и не могут его пережить — это проверяет компилятор (лекция
//! 8; лонгрид 01 «Искусство Zero-copy»).

use std::borrow::Cow;
// Mutex с трекером клиентов приходит сюда по ссылке; MutexGuard — «пропуск» к данным, пока он жив,
// блокировка удерживается; PoisonError нужен для обработки «отравленного» мьютекса (см. `lock`
// внизу файла). Arc — для эталона чекера (этап 3).
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use flagsight_flow::{AppProto, Direction, Flow, HttpExchange, L4, http_exchanges};
// Этап 3: функции разбора заголовков переехали в крейт profile и импортируются оттуда.
use flagsight_profile::fingerprint::{header_case, header_order};
use flagsight_profile::{Baseline, Fingerprint, Verdict};
use flagsight_proto::Timestamp;
use flagsight_proto::dns::DnsMessage;
use flagsight_proto::http::HttpRequest;
// `regex::bytes::Regex` ищет по `&[u8]`, а не по `&str`: флаг надо находить и в бинарном потоке,
// который не является корректным UTF-8.
use regex::bytes::Regex;
use serde::Serialize;

use crate::clients::{ClientSnapshot, ClientTracker};
use crate::content::{
    SHELL_KEYWORDS, SQL_KEYWORDS, TEMPLATE_KEYWORDS, TRAVERSAL_KEYWORDS, count_keywords,
    count_special, entropy, has_base64, has_hex, is_double_url_encoded, is_url_encoded, url_decode,
};
use crate::value::FeatureSet;

// Полный список имён признаков — «словарь» для проверки правил: имя, которого здесь нет, в
// rules.yaml считается опечаткой (RuleProblem::UnknownFeature). Тип `&[&str]` — срез, длина не
// входит в тип: при добавлении признака не нужно править число. Интеграционный тест
// `every_extracted_feature_is_known` следит, чтобы extract не выдавал имён не из этого списка.
pub const KNOWN_FEATURES: &[&str] = &[
    "net.proto",
    "net.app",
    "net.server_port",
    "net.client_ttl",
    "net.client_window",
    "net.client_mss",
    "net.client_wscale",
    "net.client_options",
    "net.client_df",
    "net.duration_ms",
    "net.packets_up",
    "net.packets_down",
    "net.bytes_up",
    "net.bytes_down",
    "http.method",
    "http.path",
    "http.path_depth",
    "http.params",
    "http.max_value_len",
    "http.max_value_entropy",
    "http.headers",
    "http.header_order",
    "http.header_case",
    "http.nonstandard_headers",
    "http.user_agent",
    "http.content_type",
    "http.body_len",
    "http.content_type_mismatch",
    "http.has_cookie",
    "http.has_auth",
    "http.status",
    "http.status_class",
    "http.response_len",
    "content.len",
    "content.entropy",
    "content.special_chars",
    "content.url_encoded",
    "content.double_url_encoded",
    "content.base64",
    "content.hex",
    "content.sql_keywords",
    "content.shell_keywords",
    "content.template_keywords",
    "content.traversal",
    "content.nonprintable",
    "flag.in_request",
    "flag.in_response",
    "dns.qname",
    "dns.qname_len",
    "dns.label_entropy",
    "client.flows",
    "client.requests",
    "client.distinct_paths",
    "client.error_ratio",
    "client.rate_per_min",
    // Этап 3: признаки отпечатка клиента. Их, как и остальные, можно использовать в rules.yaml —
    // например, правило на конкретный `fp.id`.
    "fp.id",
    "fp.checker_score",
    "fp.is_checker",
];

// Заголовки, которые шлют обычные браузеры и HTTP-библиотеки. Всё остальное считается
// «нестандартным»: самодельные эксплойты нередко добавляют свои заголовки или пропускают привычные.
const STANDARD_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "accept-charset",
    "connection",
    "keep-alive",
    "content-type",
    "content-length",
    "transfer-encoding",
    "cookie",
    "authorization",
    "referer",
    "origin",
    "cache-control",
    "pragma",
    "upgrade-insecure-requests",
    "if-modified-since",
    "if-none-match",
    "range",
    "te",
    "dnt",
    "expect",
    "x-requested-with",
    "x-csrf-token",
    "x-forwarded-for",
    "priority",
];

// Вид объекта анализа. `#[serde(tag = "kind")]` — «внутренний тег»: в JSON получается
// `{"kind":"http","index":1}` или `{"kind":"stream"}`; `rename_all = "snake_case"` переводит имена
// вариантов в нижний регистр. Тип маленький и Copy — его удобно класть в каждый Alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubjectKind {
    // `index` — порядковый номер обмена в соединении (с нуля), как в команде `show`.
    Http { index: usize },
    Stream,
    Datagrams,
}

// Объект анализа: что это, когда произошло, его признаки и (для HTTP) сам разобранный обмен —
// детекторам он нужен, чтобы достать тело ответа. Всё заимствует у Flow, отсюда `'a`.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    pub kind: SubjectKind,
    pub ts: Timestamp,
    pub features: FeatureSet<'a>,
    pub exchange: Option<HttpExchange<'a>>,
}

// Извлекатель признаков. Хранит одно — скомпилированное регулярное выражение флага: компиляция
// regex дорогая (строится автомат), поэтому она делается один раз при создании Engine, а не на
// каждый запрос.
pub struct Extractor {
    flag: Regex,
    // Эталон чекера, если его передали (`--baseline`). None — эталона нет, чекером не считается
    // никто.
    baseline: Option<Arc<Baseline>>,
}

impl Extractor {
    pub fn new(flag: Regex) -> Self {
        Self {
            flag,
            baseline: None,
        }
    }

    // Вызывается из `Engine::with_baseline`, пока движок ещё строится и принадлежит одному
    // владельцу — поэтому хватает обычного `&mut self`, без блокировок.
    pub fn set_baseline(&mut self, baseline: Arc<Baseline>) {
        self.baseline = Some(baseline);
    }

    pub fn flag_regex(&self) -> &Regex {
        &self.flag
    }

    // Сколько раз шаблон флага встретился в байтах. `find_iter` выдаёт непересекающиеся совпадения
    // лениво; `count` их пересчитывает, ничего не сохраняя.
    pub fn count_flags(&self, bytes: &[u8]) -> usize {
        self.flag.find_iter(bytes).count()
    }

    // Главная функция модуля. Сигнатура связывает времена жизни явно: результат живёт не дольше
    // `flow` (`'a`), но не привязан ни к `&self`, ни к `clients` — их заимствования кончаются при
    // возврате.
    //
    // Трекер клиентов приходит как `&Mutex<ClientTracker>`, а не как `&mut ClientTracker`. С `&mut`
    // вызывающий был бы обязан захватить блокировку до вызова и держать её до возврата — то есть на
    // всё время разбора HTTP, распаковки gzip и поиска по содержимому. Тогда потоки-анализаторы
    // выполняли бы самую тяжёлую часть работы строго по очереди, и от пула не было бы толку. Получив
    // сам мьютекс, функция захватывает его только там, где действительно трогает статистику:
    // каждое `lock(clients).метод(..)` — отдельный короткий захват. Guard здесь — временное
    // значение, оно уничтожается в конце оператора (на `;`), и блокировка сразу отпускается.
    pub fn extract<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Vec<Subject<'a>> {
        // Клиент определяется по IP-адресу без порта.
        let client = flow.client.ip.to_string();
        lock(clients).record_flow(&client, flow.first_seen);
        // Сетевые признаки одинаковы для всех объектов одного соединения — считаем их один раз.
        let mut base = FeatureSet::default();
        net_features(flow, &mut base);
        // Этап 3: признаки отпечатка — тоже общие для всех объектов соединения.
        self.fingerprint_features(flow, &mut base);

        // HTTP-обмены есть только у TCP-потока, опознанного как HTTP. `http_exchanges` (этап 1)
        // возвращает обмены, заимствующие данные потока. Список может оказаться пустым, хотя поток
        // и похож на HTTP: например, запрос оборван или испорчен так, что не разобрался.
        let exchanges = if flow.l4 == L4::Tcp && flow.app_proto() == AppProto::Http {
            http_exchanges(flow)
        } else {
            Vec::new()
        };
        // HTTP: по объекту на каждый обмен. Если же обменов нет, код идёт дальше и разбирает поток
        // как сырой TCP. Раньше такой «HTTP без обменов» не давал ни одного объекта анализа, и флаг
        // в нём проходил незамеченным — достаточно было послать сервису намеренно кривой запрос.
        if !exchanges.is_empty() {
            return exchanges
                .into_iter()
                .map(|ex| {
                    // Копия общих сетевых признаков для этого обмена. Клонирование дешёвое: числа
                    // копируются, а заимствованный текст (Cow::Borrowed) копируется как ссылка;
                    // выделение памяти происходит только для немногих владеющих строк (например,
                    // `net.client_options`).
                    let mut fs = base.clone();
                    self.http_features(&ex, &mut fs);
                    let status = ex.response.as_ref().map(|r| r.status);
                    // Статистика клиента обновляется в порядке запросов, и снимок берётся сразу
                    // после: первый запрос клиента увидит `client.requests = 1`, второй — 2 и так
                    // далее. Блокировка берётся здесь, ПОСЛЕ тяжёлого `http_features`, и только на
                    // этот один оператор; обратно возвращается снимок (Copy), а не ссылка внутрь
                    // трекера, поэтому guard можно сразу отпустить.
                    //
                    // Цена коротких захватов: между двумя запросами одного соединения в трекер
                    // может вклиниться другой поток с запросом того же клиента. Счётчики от этого
                    // не портятся (каждое обновление целиком под блокировкой), но снимок зависит от
                    // порядка работы потоков — при `--workers 1` результат детерминирован.
                    let snap = lock(clients).record_request(
                        &client,
                        ex.request_ts,
                        ex.request.path(),
                        status,
                    );
                    client_features(snap, &mut fs);
                    Subject {
                        kind: SubjectKind::Http { index: ex.index },
                        ts: ex.request_ts,
                        features: fs,
                        // Сам обмен перемещается (move) в Subject: после этого `ex` в замыкании
                        // недоступен, поэтому всё нужное из него прочитано выше.
                        exchange: Some(ex),
                    }
                })
                .collect();
        }

        // Не HTTP (или HTTP, из которого не удалось выделить ни одного обмена): один объект на всё
        // соединение. Здесь `base` больше не понадобится — перемещаем его без копии.
        let mut fs = base;
        // Ветки различаются только тем, откуда брать байты, и видом объекта; общий хвост (признаки
        // клиента и сборка Subject) вынесен после match. match — выражение: его значение (вид
        // объекта) попадает в `kind`.
        let kind = match flow.l4 {
            // TCP (свой текстовый или бинарный протокол): «запрос» — всё, что отправил клиент,
            // «ответ» — всё, что отправил сервер.
            L4::Tcp => {
                let up = flow.stream(Direction::ToServer);
                let down = flow.stream(Direction::ToClient);
                // Байты клиента как текст: `from_utf8_lossy` возвращает Cow — для корректного UTF-8
                // копии не будет.
                self.content_features(&String::from_utf8_lossy(up), up, &mut fs);
                fs.set("flag.in_request", self.count_flags(up));
                fs.set("flag.in_response", self.count_flags(down));
                SubjectKind::Stream
            }
            // UDP: все датаграммы потока склеиваются по направлениям.
            L4::Udp => {
                let (up, down) = datagram_bytes(flow);
                self.content_features(&String::from_utf8_lossy(&up), &up, &mut fs);
                fs.set("flag.in_request", self.count_flags(&up));
                fs.set("flag.in_response", self.count_flags(&down));
                if flow.app_proto() == AppProto::Dns {
                    dns_features(flow, &mut fs);
                }
                SubjectKind::Datagrams
            }
        };
        // Снимок статистики клиента — ещё один короткий захват блокировки.
        client_features(lock(clients).snapshot(&client), &mut fs);
        vec![Subject {
            kind,
            ts: flow.first_seen,
            features: fs,
            exchange: None,
        }]
    }

    // Признаки `fp.*`: идентификатор отпечатка, сходство с эталоном чекера и готовый ответ «это
    // чекер».
    //
    // `self.baseline.as_ref()` превращает `&Option<Arc<Baseline>>` в `Option<&Arc<Baseline>>`.
    // `map_or(значение_для_None, функция_для_Some)`: без эталона вердикт — `Unknown` со сходством
    // 0. Отпечаток строится на каждое соединение заново (в том числе разбирается первый
    // HTTP-запрос) — это повторная работа: HTTP-обмены чуть ниже разбираются ещё раз.
    fn fingerprint_features(&self, flow: &Flow, fs: &mut FeatureSet<'_>) {
        let fingerprint = Fingerprint::from_flow(flow);
        let verdict = self
            .baseline
            .as_ref()
            .map_or(Verdict::Unknown { best: 0.0 }, |b| b.classify(&fingerprint));
        fs.set("fp.id", fingerprint.id());
        fs.set("fp.checker_score", verdict.score());
        fs.set("fp.is_checker", verdict.is_checker());
    }

    // Признаки одного HTTP-обмена. Обратите внимание на сигнатуру: `ex: &HttpExchange<'a>` и `fs:
    // &mut FeatureSet<'a>` — в набор можно класть строки, живущие `'a` (то есть срезы потока), хотя
    // сама ссылка `ex` живёт короче. Это возможно, потому что поля запроса (`method`, `target`,
    // заголовки) — это `&'a str`, копируемые из структуры как значения.
    fn http_features<'a>(&self, ex: &HttpExchange<'a>, fs: &mut FeatureSet<'a>) {
        let req = &ex.request;
        let path = req.path();
        // Метод и путь — срезы исходного потока: в набор попадает Cow::Borrowed, без копирования.
        fs.set("http.method", req.method);
        fs.set("http.path", path);
        fs.set(
            "http.path_depth",
            path.split('/').filter(|s| !s.is_empty()).count(),
        );
        fs.set("http.headers", req.headers.len());
        // Порядок и регистр заголовков — «отпечаток» HTTP-клиента: у requests, curl, браузера и
        // самописного эксплойта они разные, и подделывают их редко. В A/D по ним видно, что
        // «браузер» на самом деле скрипт, или что два разных IP используют один и тот же
        // инструмент.
        //
        // С этапа 3 обе функции живут в крейте profile (fingerprint.rs): отпечаток клиента и эти
        // признаки должны считаться одним кодом. Заодно изменилось значение `http.header_order`:
        // из него исключены «переменчивые» заголовки (Content-Length, Content-Type, Cookie,
        // Authorization и др.), чтобы GET и POST одного клиента давали одну строку.
        fs.set("http.header_order", header_order(&req.headers));
        fs.set("http.header_case", header_case(&req.headers));
        fs.set(
            "http.nonstandard_headers",
            req.headers
                .iter()
                // Нестандартным считается заголовок не из списка и не начинающийся с `sec-`
                // (служебные заголовки браузеров: Sec-Fetch-*, Sec-CH-UA-*).
                .filter(|h| {
                    !STANDARD_HEADERS.contains(&h.name.to_ascii_lowercase().as_str())
                        && !h.name.to_ascii_lowercase().starts_with("sec-")
                })
                .count(),
        );
        fs.set(
            "http.user_agent",
            // `unwrap_or_default` для `Option<&str>` даёт пустую строку: признак есть всегда,
            // просто пустой.
            req.header("user-agent").unwrap_or_default(),
        );
        let content_type = req.header("content-type").unwrap_or_default();
        fs.set("http.content_type", content_type);
        fs.set("http.body_len", req.body.len());
        fs.set(
            "http.content_type_mismatch",
            content_type_mismatch(content_type, &req.body),
        );
        // Есть ли cookie или заголовок Authorization: запрос к закрытым данным без них — повод
        // присмотреться (возможно, обход авторизации).
        fs.set("http.has_cookie", req.header("cookie").is_some());
        fs.set("http.has_auth", req.header("authorization").is_some());

        // Значения параметров (из строки запроса и тела) — через них обычно и передают нагрузку.
        // Длина и энтропия самого «тяжёлого» значения: очень длинный или очень «случайный» параметр
        // — признак шеллкода, сериализованного объекта или зашифрованных данных.
        let params = params(req, content_type);
        fs.set("http.params", params.len());
        fs.set(
            "http.max_value_len",
            params.iter().map(|v| v.len()).max().unwrap_or(0),
        );
        fs.set(
            "http.max_value_entropy",
            params
                .iter()
                .map(|v| entropy(v.as_bytes()))
                // У f64 нет `Ord` (из-за NaN), поэтому `Iterator::max` недоступен; максимум
                // считается свёрткой с `f64::max`.
                .fold(0.0, f64::max),
        );

        // Содержимое анализируется по строке «цель запроса + тело»: атакующий ввод бывает и в пути,
        // и в параметрах, и в теле. Заголовки сюда не входят.
        let body_text = String::from_utf8_lossy(&req.body);
        let input = format!("{} {}", req.target, body_text);
        self.content_features(&input, input.as_bytes(), fs);
        fs.set("flag.in_request", self.count_flags(input.as_bytes()));

        // Признаки ответа. Ответа может не быть (соединение оборвалось, дамп обрезан).
        match &ex.response {
            Some(resp) => {
                // `decoded_body()` снимает chunked и gzip (этап 1): флаг ищется в том, что реально
                // получил клиент, а не в сжатых байтах.
                let body = resp.decoded_body();
                fs.set("http.status", resp.status);
                fs.set("http.status_class", resp.status / 100);
                fs.set("http.response_len", body.len());
                // Флаг может уйти и в заголовке ответа (например, в Set-Cookie) — считаем и там.
                let in_headers: usize = resp
                    .headers
                    .iter()
                    .map(|h| self.count_flags(h.value.as_bytes()))
                    .sum();
                fs.set("flag.in_response", self.count_flags(&body) + in_headers);
            }
            // Без ответа статус, его класс и длина ответа равны 0, флагов в ответе нет. Признаки
            // задаются явно во всех ветках: отсутствующий признак в правилах не совпадает никогда
            // (даже в `!=`), и правило вида `http.status_class != 2` молча пропускало бы запросы,
            // на которые сервис не ответил.
            None => {
                fs.set("http.status", 0u16);
                fs.set("http.status_class", 0u16);
                fs.set("http.response_len", 0usize);
                fs.set("flag.in_response", 0usize);
            }
        }
    }

    // Признаки содержимого. Сюда приходит и текст (`raw_text`), и исходные байты (`raw`): энтропия
    // и непечатаемые символы считаются по байтам, всё остальное — по тексту.
    fn content_features(&self, raw_text: &str, raw: &[u8], fs: &mut FeatureSet<'_>) {
        // Ключевые слова ищутся в дважды декодированном тексте в нижнем регистре: так `%27%20UNION`
        // и `%2527` приводятся к одному виду с обычной записью. А вот сами признаки кодирования
        // (`url_encoded`, `double_url_encoded`) считаются по исходному тексту — после декодирования
        // их уже не видно.
        let decoded = url_decode(raw_text);
        let lower = url_decode(&decoded).to_lowercase();
        fs.set("content.len", raw.len());
        fs.set("content.entropy", entropy(raw));
        fs.set("content.special_chars", count_special(decoded.as_bytes()));
        fs.set("content.url_encoded", is_url_encoded(raw_text));
        fs.set(
            "content.double_url_encoded",
            is_double_url_encoded(raw_text),
        );
        fs.set("content.base64", has_base64(&decoded));
        fs.set("content.hex", has_hex(&decoded));
        fs.set(
            "content.sql_keywords",
            count_keywords(&lower, &SQL_KEYWORDS),
        );
        fs.set(
            "content.shell_keywords",
            count_keywords(&lower, &SHELL_KEYWORDS),
        );
        fs.set(
            "content.template_keywords",
            count_keywords(&lower, &TEMPLATE_KEYWORDS),
        );
        fs.set(
            "content.traversal",
            count_keywords(&lower, &TRAVERSAL_KEYWORDS),
        );
        fs.set(
            // Управляющие байты, кроме перевода строки и табуляции, и DEL (0x7f). В текстовом
            // протоколе их быть не должно: это признак бинарной нагрузки (шеллкод, эксплойт на
            // переполнение).
            "content.nonprintable",
            raw.iter()
                .filter(|&&b| b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t') || b == 0x7f)
                .count(),
        );
    }
}

// Захват блокировки трекера. `lock()` возвращает Result: Err означает, что мьютекс «отравлен»
// (poisoned) — какой-то поток запаниковал, держа блокировку. По умолчанию принято делать `unwrap()`
// и падать следом, но у нас `unwrap` запрещён линтером, да и причин падать нет: в трекере лежат
// счётчики, и недописанное обновление одного клиента не ломает остальные. `PoisonError::into_inner`
// достаёт guard из ошибки, и работа продолжается (лонгрид 09 «Что происходит после panic!»).
//
// Возвращается MutexGuard: пока он жив, блокировка удерживается; освобождается она автоматически
// при его уничтожении (RAII, Drop). Вызов методов трекера через guard работает благодаря
// Deref/DerefMut. `'_` в типе — время жизни заимствования мьютекса: guard не может пережить его.
fn lock(clients: &Mutex<ClientTracker>) -> MutexGuard<'_, ClientTracker> {
    clients.lock().unwrap_or_else(PoisonError::into_inner)
}

// Сетевые признаки соединения. Индекс 0 в массивах `[T; 2]` — направление «к серверу», 1 — «к
// клиенту» (так устроен Flow на этапе 1).
fn net_features(flow: &Flow, fs: &mut FeatureSet<'_>) {
    // `to_string()` создаёт String -> Cow::Owned: у Display нет готового среза, который можно было
    // бы заимствовать.
    fs.set("net.proto", flow.l4.to_string());
    fs.set("net.app", flow.app_proto().to_string());
    fs.set("net.server_port", flow.server.port);
    fs.set("net.client_ttl", flow.ttl[0].unwrap_or(0));
    // `as_millis()` возвращает u128; для длительности соединения в миллисекундах u64 хватает с
    // запасом, поэтому `as` здесь безопасен.
    fs.set("net.duration_ms", flow.duration().as_millis() as u64);
    fs.set("net.packets_up", flow.packets[0]);
    fs.set("net.packets_down", flow.packets[1]);
    fs.set("net.bytes_up", flow.bytes[0]);
    fs.set("net.bytes_down", flow.bytes[1]);
    // Параметры из SYN клиента — отпечаток TCP-стека его ОС. Если SYN не попал в дамп, этих
    // признаков просто нет; правило, которое на них ссылается, тогда не сработает (отсутствующий
    // признак ни с чем не совпадает).
    if let Some(syn) = &flow.client_syn {
        fs.set("net.client_window", syn.window);
        fs.set("net.client_mss", syn.options.mss.unwrap_or(0));
        fs.set("net.client_wscale", syn.options.window_scale.unwrap_or(0));
        fs.set("net.client_options", syn.options.layout.clone());
        fs.set("net.client_df", syn.dont_fragment);
    }
}

// Поведенческие признаки из снимка статистики клиента.
fn client_features(snap: ClientSnapshot, fs: &mut FeatureSet<'_>) {
    fs.set("client.flows", snap.flows);
    fs.set("client.requests", snap.requests);
    fs.set("client.distinct_paths", snap.distinct_paths);
    fs.set("client.error_ratio", snap.error_ratio);
    fs.set("client.rate_per_min", snap.rate_per_min);
}

// Признаки DNS: первый запрос клиента, разобранный парсером этапа 1. `let ... else` (let-else):
// если подходящей датаграммы нет — выходим.
fn dns_features(flow: &Flow, fs: &mut FeatureSet<'_>) {
    let Some(msg) = flow
        .datagrams
        .iter()
        .filter(|d| d.dir == Direction::ToServer)
        // `find_map` — первый элемент, для которого замыкание вернуло Some: первая датаграмма,
        // которая разобралась как DNS.
        .find_map(|d| DnsMessage::parse(&d.data).ok())
    else {
        return;
    };
    if let Some(q) = msg.questions.first() {
        // Самая длинная метка имени (часть между точками). При туннелировании данные кодируют в
        // метке — она получается длинной и «случайной» (высокая энтропия), в отличие от обычных
        // `www`, `mail`.
        let longest = q
            .name
            .split('.')
            .max_by_key(|l| l.len())
            .unwrap_or_default();
        fs.set("dns.qname_len", q.name.len());
        fs.set("dns.label_entropy", entropy(longest.as_bytes()));
        fs.set("dns.qname", q.name.clone());
    }
}

// Склейка датаграмм по направлениям. В отличие от TCP здесь копирование неизбежно: датаграммы лежат
// в памяти отдельными буферами.
fn datagram_bytes(flow: &Flow) -> (Vec<u8>, Vec<u8>) {
    let mut up = Vec::new();
    let mut down = Vec::new();
    for d in &flow.datagrams {
        match d.dir {
            Direction::ToServer => up.extend_from_slice(&d.data),
            Direction::ToClient => down.extend_from_slice(&d.data),
        }
    }
    (up, down)
}

// Значения параметров запроса: из query string, из тела формы или из JSON. Результат — `Vec<Cow<'a,
// str>>`: значения из строки запроса, которым не понадобилось декодирование, остаются срезами
// потока.
fn params<'a>(req: &HttpRequest<'a>, content_type: &str) -> Vec<Cow<'a, str>> {
    let mut values: Vec<Cow<'a, str>> = req
        .query()
        .into_iter()
        // `query()` возвращает Option; `into_iter().flat_map(..)` превращает «возможно, строку» в
        // поток её частей (для None — пустой).
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
        // Берём часть после `=` (если `=` нет — пустую строку) и декодируем.
        .map(|p| url_decode(p.split_once('=').map_or("", |(_, v)| v)))
        .collect();

    let ct = content_type.to_ascii_lowercase();
    if ct.contains("x-www-form-urlencoded") {
        // Тело формы. `body` — локальная переменная, поэтому значения из неё нельзя вернуть как
        // заимствованные с временем жизни `'a`: компилятор не пропустит ссылку на локальные данные.
        // Приходится делать их владеющими (`into_owned`).
        let body = String::from_utf8_lossy(&req.body);
        values.extend(body.split('&').filter(|p| !p.is_empty()).map(|p| {
            Cow::Owned(url_decode(p.split_once('=').map_or("", |(_, v)| v)).into_owned())
        }));
    // let-chain (Rust 1.88, edition 2024): условие и сопоставление с образцом в одном `if`.
    } else if ct.contains("json")
        && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&req.body)
    {
        collect_json_leaves(&json, &mut values);
    }
    values
}

// Рекурсивный обход JSON: собрать все «листья» (строки, числа, булевы) на любой глубине вложения.
fn collect_json_leaves(value: &serde_json::Value, out: &mut Vec<Cow<'_, str>>) {
    match value {
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_json_leaves(v, out)),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_json_leaves(v, out)),
        serde_json::Value::String(s) => out.push(Cow::Owned(s.clone())),
        other => out.push(Cow::Owned(other.to_string())),
    }
}

// Тело не соответствует заявленному Content-Type: тела нет вовсе — не считается; тело без заголовка
// — несоответствие; `json`, который не разбирается как JSON; форма без единого `=` или с
// управляющими байтами. Так выглядят запросы, собранные вручную, и нагрузка, замаскированная под
// обычную форму.
fn content_type_mismatch(content_type: &str, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let ct = content_type.to_ascii_lowercase();
    if ct.is_empty() {
        true
    } else if ct.contains("json") {
        serde_json::from_slice::<serde_json::Value>(body).is_err()
    } else if ct.contains("x-www-form-urlencoded") {
        !body.contains(&b'=') || body.iter().any(|&b| b < 0x20)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatch_detection() {
        assert!(content_type_mismatch("application/json", b"a=1"));
        assert!(!content_type_mismatch("application/json", b"{\"a\":1}"));
        assert!(content_type_mismatch("", b"x"));
        assert!(!content_type_mismatch("", b""));
    }
}
