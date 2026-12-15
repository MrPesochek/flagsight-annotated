//! Событие — одно действие клиента: HTTP-обмен «запрос-ответ» либо целое не-HTTP-соединение.
//!
//! Соединение — неподходящая единица для цепочки: в одном keep-alive соединении бывает несколько
//! запросов, а один сценарий атаки идёт через несколько соединений. Поэтому соединения разбираются
//! на события, и дальше алгоритм работает с ними.
//!
//! Времена жизни (лекция 8). `Event<'a>` ничего не копирует из соединения: `flow: &'a Flow` —
//! ссылка на него, а HTTP-обмен и срезы `up`/`down` заимствуют байты его потоков. Параметр `'a` в
//! типе означает «событие не может пережить соединения, из которых сделано» — компилятор не даст
//! уничтожить `Vec<Flow>`, пока жив хоть один Event (лонгрид 01 «Искусство Zero-copy»).

use std::borrow::Cow;

use flagsight_flow::{Direction, Flow, HttpExchange, http_exchanges};
use flagsight_profile::{Baseline, Fingerprint};
use flagsight_proto::Timestamp;
use regex::bytes::Regex;

// Содержимое события — enum с данными (лекция 3): либо разобранный HTTP-обмен, либо два сырых
// среза.
//
// Почему `Box<HttpExchange>`. Размер enum равен размеру самого большого варианта (плюс метка
// варианта). `HttpExchange` — 224 байта (запрос и ответ со своими векторами заголовков и
// Cow-телами), а вариант `Raw` — 32 байта (два «толстых» указателя: адрес и длина). Без Box каждое
// значение EventBody занимало бы 224 байта, даже если это Raw; с Box вариант Http — один указатель
// на кучу, и весь enum укладывается в 32 байта. События лежат в векторах, сортируются и
// перемещаются между векторами, так что размер элемента — это объём копируемой памяти. Цена — одно
// выделение в куче на HTTP-обмен (лекция 7 про Box; лекция 9 «Data Layout»: размер и выравнивание
// типов). На слишком разные по размеру варианты указывает и clippy (lint `large_enum_variant`).
#[derive(Debug, Clone)]
pub enum EventBody<'a> {
    Http(Box<HttpExchange<'a>>),
    // Не-HTTP: данные клиента (up) и сервера (down) — срезы потоков соединения, без копирования.
    Raw { up: &'a [u8], down: &'a [u8] },
}

// Событие. Заимствованная часть — `flow` и `body`; собственная — то, что посчитано при создании:
// идентификатор отпечатка, флаги-пометки и токены сессии (их приходится хранить как String: это
// ключи в таблицах группировки).
#[derive(Debug, Clone)]
pub struct Event<'a> {
    pub flow: &'a Flow,
    // Время события: для HTTP — время запроса, для сырого потока — начало соединения.
    pub ts: Timestamp,
    pub body: EventBody<'a>,
    pub fingerprint: String,
    // «Богатый» отпечаток — в нём есть порядок HTTP-заголовков или JA3. Только по такому события
    // связываются между собой: отпечаток из одних TCP-полей одинаков у половины Linux-машин.
    pub rich_fingerprint: bool,
    pub is_checker: bool,
    // Токены сессии: пары `имя=значение` из Cookie и Set-Cookie и значение Authorization.
    pub tokens: Vec<String>,
}

impl<'a> Event<'a> {
    // HTTP-обмен, если событие — HTTP. `Some(ex)`: `ex` имеет тип `&Box<HttpExchange>`, а вернуть
    // надо `&HttpExchange` — срабатывает deref coercion, Box «прозрачен» для ссылок. В результате
    // явно написано `HttpExchange<'a>`: время жизни данных внутри обмена — `'a` (соединение), а не
    // время жизни `&self`.
    pub fn exchange(&self) -> Option<&HttpExchange<'a>> {
        match &self.body {
            EventBody::Http(ex) => Some(ex),
            EventBody::Raw { .. } => None,
        }
    }

    // Номер обмена внутри соединения (для HTTP).
    pub fn index(&self) -> Option<usize> {
        self.exchange().map(|ex| ex.index)
    }

    // Байты запроса «для поиска»: у HTTP — цель запроса, значения заголовков и тело, склеенные
    // через перевод строки; у сырого потока — данные клиента как есть.
    //
    // Возвращается `Cow<'a, [u8]>` — «либо заимствовано, либо своё» (лонгрид 12 «Cow: владеть или
    // заимствовать»): для HTTP буфер приходится собирать (Owned), для сырого потока достаточно
    // вернуть срез (Borrowed), и копирования нет. Вызывающий работает с обоими случаями одинаково —
    // как с `&[u8]`.
    pub fn request_bytes(&self) -> Cow<'a, [u8]> {
        match &self.body {
            EventBody::Http(ex) => {
                let req = &ex.request;
                let mut out = Vec::new();
                out.extend_from_slice(req.target.as_bytes());
                for h in &req.headers {
                    out.push(b'\n');
                    out.extend_from_slice(h.value.as_bytes());
                }
                out.push(b'\n');
                out.extend_from_slice(&req.body);
                Cow::Owned(out)
            }
            EventBody::Raw { up, .. } => Cow::Borrowed(up),
        }
    }

    // Байты ответа: декодированное тело HTTP (после снятия chunked/gzip) или данные сервера. Здесь
    // время жизни результата — `'_`, то есть привязано к `&self`: `decoded_body()` вызывается у
    // ответа, до которого мы дошли через ссылку на событие. `Cow::Borrowed(&[])` — пустой срез;
    // ссылка на пустой массив-литерал живёт `'static` и подходит под любое время жизни.
    pub fn response_bytes(&self) -> Cow<'_, [u8]> {
        match &self.body {
            EventBody::Http(ex) => match &ex.response {
                Some(resp) => resp.decoded_body(),
                None => Cow::Borrowed(&[]),
            },
            EventBody::Raw { down, .. } => Cow::Borrowed(down),
        }
    }

    // Флаги в ответе этого события: в теле и (для HTTP) в значениях заголовков ответа — там же, где
    // их ищет детектор FlagLeak. Результат — владеющие строки без повторов.
    pub fn flags(&self, flag: &Regex) -> Vec<String> {
        let mut out: Vec<String> = flag
            // `&Cow<[u8]>` превращается в `&[u8]` через Deref. Временное значение Cow живёт до
            // конца оператора — как раз пока по нему идёт поиск.
            .find_iter(&self.response_bytes())
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .collect();
        // `and_then` сцепляет два «может не быть»: событие может быть не HTTP, у обмена может не
        // быть ответа. `as_ref()` превращает `&Option<T>` в `Option<&T>`.
        if let Some(resp) = self.exchange().and_then(|ex| ex.response.as_ref()) {
            out.extend(
                resp.headers
                    .iter()
                    .flat_map(|h| flag.find_iter(h.value.as_bytes()))
                    .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()),
            );
        }
        // `dedup` убирает только соседние повторы, поэтому сначала сортировка.
        out.sort();
        out.dedup();
        out
    }

    // Эвристики по пути запроса: похоже ли на регистрацию или вход. Нужны, чтобы находить начало
    // сценария (см. `split_sessions`).
    pub fn is_register(&self) -> bool {
        self.path_has(&["register", "signup", "sign-up", "sign_up"])
    }

    pub fn is_login(&self) -> bool {
        self.path_has(&["login", "signin", "sign-in", "auth"])
    }

    fn path_has(&self, words: &[&str]) -> bool {
        self.exchange().is_some_and(|ex| {
            let path = ex.request.path().to_ascii_lowercase();
            words.iter().any(|w| path.contains(w))
        })
    }

    // Заголовок шага для печати: `GET /path -> 200` или размеры сырого потока.
    pub fn title(&self) -> String {
        match &self.body {
            EventBody::Http(ex) => {
                let status = ex
                    .response
                    .as_ref()
                    // `map_or_else` — два замыкания: что вернуть для None и что для Some. Строка
                    // «-» создаётся, только если ответа действительно нет.
                    .map_or_else(|| "-".to_string(), |r| r.status.to_string());
                format!("{} {} -> {status}", ex.request.method, ex.request.target)
            }
            EventBody::Raw { up, down } => {
                format!("raw tcp {} bytes up, {} bytes down", up.len(), down.len())
            }
        }
    }
}

// Превратить соединения в события, упорядоченные по времени. В сигнатуре `'a` связывает вход и
// выход: события заимствуют у `flows`. У `baseline` время жизни своё (анонимное) — из эталона в
// события ничего не заимствуется, только результат `is_checker`.
pub fn collect_events<'a>(flows: &'a [Flow], baseline: Option<&Baseline>) -> Vec<Event<'a>> {
    let mut events = Vec::new();
    for flow in flows {
        // Отпечаток и вердикт считаются один раз на соединение и копируются во все его события.
        let fp = Fingerprint::from_flow(flow);
        let id = fp.id();
        let rich = fp.header_order.is_some() || fp.ja3.is_some();
        // Без эталона чекером не считается никто.
        let is_checker = baseline.is_some_and(|b| b.classify(&fp).is_checker());
        let exchanges = http_exchanges(flow);
        // HTTP-обменов нет — соединение становится одним «сырым» событием. Пустые соединения
        // (только рукопожатие) пропускаются. `continue` — к следующему соединению.
        if exchanges.is_empty() {
            let up = flow.stream(Direction::ToServer);
            let down = flow.stream(Direction::ToClient);
            if up.is_empty() && down.is_empty() {
                continue;
            }
            events.push(Event {
                flow,
                ts: flow.first_seen,
                body: EventBody::Raw { up, down },
                fingerprint: id.clone(),
                rich_fingerprint: rich,
                is_checker,
                tokens: Vec::new(),
            });
            continue;
        }
        // `for ex in exchanges` забирает вектор по значению: каждый обмен перемещается в
        // `Box::new(ex)` без копирования.
        for ex in exchanges {
            // Токены надо достать ДО перемещения `ex` в Box — после него переменной `ex`
            // пользоваться нельзя.
            let tokens = session_tokens(&ex);
            events.push(Event {
                flow,
                ts: ex.request_ts,
                body: EventBody::Http(Box::new(ex)),
                fingerprint: id.clone(),
                rich_fingerprint: rich,
                is_checker,
                tokens,
            });
        }
    }
    // Ключ сортировки — кортеж: кортежи сравниваются поэлементно, слева направо. Время — главный
    // критерий, номер соединения и номер обмена делают порядок однозначным при равном времени.
    // `Option<usize>` тоже сравним: None меньше любого Some.
    events.sort_by_key(|e| (e.ts, e.flow.id, e.index()));
    events
}

// Токены сессии из обмена. Из запроса: каждая пара `имя=значение` заголовка Cookie и значение
// Authorization. Из ответа: первая часть Set-Cookie (до `;` — дальше идут атрибуты Path, HttpOnly).
// Токен из Set-Cookie связывает ответ на вход со следующими запросами, которые эту cookie
// предъявляют, — даже если они придут с другого адреса.
fn session_tokens(ex: &HttpExchange<'_>) -> Vec<String> {
    let mut tokens = Vec::new();
    for h in &ex.request.headers {
        // Имена заголовков HTTP нечувствительны к регистру; `eq_ignore_ascii_case` сравнивает без
        // создания новой строки.
        if h.name.eq_ignore_ascii_case("cookie") {
            tokens.extend(
                h.value
                    .split(';')
                    .map(|c| c.trim().to_string())
                    .filter(|c| c.contains('=')),
            );
        } else if h.name.eq_ignore_ascii_case("authorization") {
            tokens.push(h.value.trim().to_string());
        }
    }
    if let Some(resp) = &ex.response {
        tokens.extend(
            resp.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
                // `filter_map` — «преобразовать и отбросить None» за один шаг.
                .filter_map(|h| h.value.split(';').next())
                .map(|c| c.trim().to_string())
                .filter(|c| c.contains('=')),
        );
    }
    tokens.sort();
    tokens.dedup();
    tokens
}
