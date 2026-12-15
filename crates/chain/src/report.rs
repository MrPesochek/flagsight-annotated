//! Сборка отчёта о цепочках атак: главная функция крейта `attack_chains` и структуры результата.
//!
//! Здесь заканчивается заимствование. Всё, что выше (события, акторы, сессии), — представления,
//! ссылающиеся на байты соединений. `ChainReport` и `StepReport` состоят только из владеющих данных
//! (String, Vec, числа): их можно вернуть из функции, пережить ими `Vec<Flow>`, напечатать и
//! записать в JSON.

// Трейт `fmt::Write` даёт макросам `write!`/`writeln!` возможность писать в `String`.
use std::fmt::Write;

use flagsight_flow::Flow;
use flagsight_profile::Baseline;
use regex::bytes::Regex;
use serde::Serialize;

use crate::actors::{ChainConfig, group_actors};
use crate::deps::{Dependency, find_dependencies};
use crate::event::{Event, EventBody, collect_events};

// Один шаг цепочки: когда, в каком соединении и обмене, кто с кем, краткий заголовок, тексты
// запроса и ответа (обрезанные до `max_body`), найденные флаги и зависимости, которыми этот шаг
// пользуется (`uses`). `derive(Serialize)` — структура пишется в JSON под именами полей.
#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub step: usize,
    // Время дважды: числом (секунды с 1970 года — удобно программам) и строкой (удобно человеку).
    pub ts: f64,
    pub time: String,
    pub flow_id: u64,
    pub exchange: Option<usize>,
    pub client: String,
    pub server: String,
    pub title: String,
    pub request: String,
    pub response: String,
    pub flags: Vec<String>,
    pub uses: Vec<Dependency>,
}

// Цепочка: одна сессия одного актора, закончившаяся утечкой флага.
#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    pub actor: usize,
    pub ips: Vec<String>,
    pub fingerprints: Vec<String>,
    pub leaked_flags: Vec<String>,
    pub steps: Vec<StepReport>,
}

// Главная функция: соединения -> цепочки атак. Пять аргументов-ссылок: функция ничего не забирает и
// ничего не хранит.
//
// Порядок работы:
// - Шаг 1. `collect_events` — соединения превращаются в события, по времени.
// - Шаг 2. `group_actors` — события группируются в акторов и сессии.
// - Шаг 3. Актор-чекер пропускается целиком: его чтения флагов — штатная работа.
// - Шаг 4. В каждой сессии ищется ПОСЛЕДНЕЕ событие, в ответе которого есть флаг. Нет такого —
//   сессия не атака (флаг не утёк). Есть — цепочкой считаются все события сессии до него
//   включительно: то, что клиент делал после кражи, уже не объясняет, как он её добился.
// - Шаг 5. `find_dependencies` — связи по данным между шагами.
pub fn attack_chains(
    flows: &[Flow],
    flag: &Regex,
    baseline: Option<&Baseline>,
    config: &ChainConfig,
    max_body: usize,
) -> Vec<ChainReport> {
    let events = collect_events(flows, baseline);
    let mut reports = Vec::new();
    for actor in group_actors(events, config) {
        if actor.is_checker {
            continue;
        }
        for session in &actor.sessions {
            // `rposition` — поиск с конца: номер последнего события с флагом. `let ... else {
            // continue }` — нет утечки, переходим к следующей сессии.
            let Some(last_leak) = session
                .events
                .iter()
                .rposition(|e| !e.flags(flag).is_empty())
            else {
                continue;
            };
            // Срез событий от начала сессии до утечки включительно — заимствование части вектора,
            // без копий.
            let steps = &session.events[..=last_leak];
            let deps = find_dependencies(steps);
            // Все флаги цепочки одним списком: `flat_map` склеивает списки флагов отдельных шагов.
            let mut leaked: Vec<String> = steps.iter().flat_map(|e| e.flags(flag)).collect();
            leaked.sort();
            leaked.dedup();
            // Здесь заимствованные данные превращаются в собственные: адреса — в строки,
            // идентификаторы отпечатков клонируются. `ToString::to_string` передан как функция.
            reports.push(ChainReport {
                actor: actor.id,
                ips: actor.ips.iter().map(ToString::to_string).collect(),
                fingerprints: actor.fingerprints.iter().cloned().collect(),
                leaked_flags: leaked,
                steps: steps
                    .iter()
                    .enumerate()
                    .map(|(i, e)| step_report(i, e, flag, &deps, max_body))
                    .collect(),
            });
        }
    }
    reports
}

fn step_report(
    step: usize,
    event: &Event<'_>,
    flag: &Regex,
    deps: &[Dependency],
    max_body: usize,
) -> StepReport {
    let (request, response) = render(event, max_body);
    StepReport {
        step,
        ts: event.ts.secs_f64(),
        time: event.ts.to_string(),
        flow_id: event.flow.id,
        exchange: event.index(),
        client: event.flow.client.to_string(),
        server: event.flow.server.to_string(),
        title: event.title(),
        request,
        response,
        flags: event.flags(flag),
        // Зависимости, ведущие в этот шаг. `cloned()` — копии: отчёт владеет своими данными.
        uses: deps.iter().filter(|d| d.to_step == step).cloned().collect(),
    }
}

// Тексты запроса и ответа для показа человеку: стартовая строка, заголовки, тело (не длиннее
// `max_body`).
fn render(event: &Event<'_>, max_body: usize) -> (String, String) {
    match &event.body {
        EventBody::Http(ex) => {
            let req = &ex.request;
            let mut request = format!("{} {} {}\n", req.method, req.target, req.version);
            for h in &req.headers {
                // `writeln!` в String возвращает `fmt::Result`, хотя запись в строку не может
                // завершиться ошибкой. Результат помечен `#[must_use]`, поэтому его явно
                // отбрасывают: `let _ =`. Это дешевле, чем `push_str(&format!(..))`: не создаётся
                // промежуточная строка.
                let _ = writeln!(request, "{}: {}", h.name, h.value);
            }
            if !req.body.is_empty() {
                request.push('\n');
                request.push_str(&clip(&req.body, max_body));
            }
            let response = match &ex.response {
                Some(resp) => {
                    let mut text = format!("{} {} {}\n", resp.version, resp.status, resp.reason);
                    for h in &resp.headers {
                        let _ = writeln!(text, "{}: {}", h.name, h.value);
                    }
                    let body = resp.decoded_body();
                    if !body.is_empty() {
                        text.push('\n');
                        text.push_str(&clip(&body, max_body));
                    }
                    text
                }
                None => String::new(),
            };
            (request, response)
        }
        EventBody::Raw { up, down } => (clip(up, max_body), clip(down, max_body)),
    }
}

// Превратить байты в печатный текст: не больше `max` байт, печатные символы ASCII как есть,
// остальное — в виде `\xNN`, возврат каретки отбрасывается. Трафик формирует противник: выводить
// его байты в терминал как есть нельзя (управляющие последовательности могут испортить экран или
// подделать вывод).
fn clip(bytes: &[u8], max: usize) -> String {
    // `min` защищает от выхода за границу: срез `[..n]` при n больше длины вызвал бы панику.
    let shown = &bytes[..bytes.len().min(max)];
    let mut text: String = shown
        .iter()
        .map(|&b| match b {
            // Образец с диапазоном байт. Каждая ветка возвращает String, `collect()` склеивает их в
            // одну строку.
            b'\n' | b'\t' | 0x20..=0x7e => char::from(b).to_string(),
            b'\r' => String::new(),
            _ => format!("\\x{b:02x}"),
        })
        .collect();
    if bytes.len() > max {
        let _ = write!(text, "... ({} more bytes)", bytes.len() - max);
    }
    text
}
