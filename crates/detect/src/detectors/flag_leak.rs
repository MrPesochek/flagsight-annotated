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

    // Достаёт сами флаги из ответа. Для HTTP — из декодированного тела (после снятия chunked/gzip),
    // для остального TCP — из потока «к клиенту».
    //
    // `Cow<'a, [u8]>` объединяет два источника разной природы: `decoded_body()` возвращает Cow
    // (Owned, если пришлось распаковывать), а поток — это просто срез (Borrowed). Обе
    // ссылки-аргумента помечены одним `'a`, чтобы результат мог заимствовать из любого из них.
    fn leaked<'a>(&self, flow: &'a Flow, subject: &'a Subject<'_>) -> Vec<String> {
        let response: Cow<'a, [u8]> = match &subject.exchange {
            Some(ex) => match &ex.response {
                Some(resp) => resp.decoded_body(),
                // HTTP-запрос без ответа: утечки быть не могло.
                None => return Vec::new(),
            },
            None => Cow::Borrowed(flow.stream(Direction::ToClient)),
        };
        let mut flags: Vec<String> = self
            .flag
            .find_iter(&response)
            // Совпадение — байты; для сообщения превращаем их в String.
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .collect();
        // `dedup` убирает только СОСЕДНИЕ повторы (один и тот же флаг дважды подряд).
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
