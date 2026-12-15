//! Детектор утечки флага: в ответе сервера клиенту есть строка, похожая на флаг.
//!
//! Это главное событие Attack-Defense CTF. Флаги раз в раунд кладёт в сервис проверяющая система
//! (чекер) и позже забирает, проверяя, что сервис жив; команда-соперник крадёт их через уязвимость
//! и сдаёт жюри. В трафике оба случая выглядят одинаково: флаг уходит от сервиса наружу. Детектор
//! сообщает о каждом; отличать чекер от атакующего — задача следующего этапа (по сетевому «почерку»
//! и поведению), поэтому чтения чекера пока тоже попадают в отчёт.

use std::borrow::Cow;

use flagsight_flow::{Direction, Flow};
use regex::bytes::Regex;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::Severity;

// У детектора своя копия регулярного выражения флага. Regex внутри — указатель со счётчиком ссылок,
// `clone()` не компилирует шаблон заново.
pub struct FlagLeak {
    flag: Regex,
}

impl FlagLeak {
    pub fn new(flag: Regex) -> Self {
        Self { flag }
    }

    // Достаёт сами флаги из ответа. Для HTTP — из значений заголовков и из декодированного тела
    // (после снятия chunked/gzip), для остального TCP — из потока «к клиенту». Искать нужно там же,
    // где признак `flag.in_response` их считает (см. features.rs): иначе флаг, ушедший в
    // `Set-Cookie`, был бы посчитан, но не найден, и срабатывания бы не было.
    //
    // `Cow<'a, [u8]>` объединяет источники разной природы: `decoded_body()` возвращает Cow (Owned,
    // если пришлось распаковывать), а заголовки и поток — это просто срезы (Borrowed). Обе
    // ссылки-аргумента помечены одним `'a`, чтобы результат мог заимствовать из любого из них.
    fn leaked<'a>(&self, flow: &'a Flow, subject: &'a Subject<'_>) -> Vec<String> {
        // Куски ответа, в которых ищем флаг. Вектор может остаться пустым (HTTP-запрос без ответа:
        // утечки быть не могло) — тогда и результат пуст.
        let mut parts: Vec<Cow<'a, [u8]>> = Vec::new();
        match &subject.exchange {
            Some(ex) => {
                if let Some(resp) = &ex.response {
                    // Значения всех заголовков ответа — заимствованные срезы потока. `extend`
                    // дописывает в вектор всё, что выдаёт итератор.
                    parts.extend(
                        resp.headers
                            .iter()
                            .map(|h| Cow::Borrowed(h.value.as_bytes())),
                    );
                    parts.push(resp.decoded_body());
                }
            }
            None => parts.push(Cow::Borrowed(flow.stream(Direction::ToClient))),
        }
        let mut flags: Vec<String> = parts
            .iter()
            // `flat_map`: для каждого куска — свой итератор совпадений, а наружу идёт один общий
            // поток. `part` имеет тип `&Cow<[u8]>` и превращается в `&[u8]` через deref coercion.
            .flat_map(|part| self.flag.find_iter(part))
            // Совпадение — байты; для сообщения превращаем их в String.
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .collect();
        // `dedup` убирает только СОСЕДНИЕ повторы, поэтому сначала сортировка: одинаковые флаги
        // оказываются рядом, даже если в ответе между ними стоял другой флаг (A, B, A) или один
        // нашёлся в заголовке, а второй в теле.
        flags.sort();
        flags.dedup();
        flags
    }
}

impl Detector for FlagLeak {
    fn name(&self) -> &'static str {
        "flag-leak"
    }

    // Быстрая проверка по уже посчитанному признаку: если флагов в ответе нет (так в подавляющем
    // большинстве запросов), повторный поиск не запускается.
    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>) {
        if subject.features.num("flag.in_response") == 0.0 {
            return;
        }
        let flags = self.leaked(flow, subject);
        if flags.is_empty() {
            return;
        }
        // Срабатывание всегда Critical: утечка флага — прямая потеря очков.
        out.push(
            Alert::new(flow, subject, self.name(), "flag-in-response")
                .severity(Severity::Critical)
                .message(format!(
                    "{} flag(s) sent to {}: {}",
                    flags.len(),
                    flow.client.ip,
                    flags.join(", ")
                )),
        );
    }
}
