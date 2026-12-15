//! Встроенные подсказки: простые пороги по признакам содержимого, которые работают даже без файла
//! правил. Серьёзность всегда Info — это «обрати внимание», а не обвинение; по умолчанию такие
//! срабатывания не печатаются (`--min-severity low`), но видны в `inspect` и в JSON-отчёте.

use flagsight_flow::Flow;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::Severity;

// Таблица подсказок: (имя, признак, порог, текст). Данные отделены от кода: новая подсказка — это
// новая строка таблицы, цикл ниже не меняется. Массив кортежей фиксированной длины, все строки —
// литералы ('static).
const HINTS: [(&str, &str, f64, &str); 4] = [
    (
        "hint:sqli",
        "content.sql_keywords",
        2.0,
        "possible SQL injection",
    ),
    (
        "hint:cmdi",
        "content.shell_keywords",
        3.0,
        "possible command injection",
    ),
    (
        "hint:ssti",
        "content.template_keywords",
        2.0,
        "possible template injection",
    ),
    (
        "hint:traversal",
        "content.traversal",
        1.0,
        "possible path traversal",
    ),
];

// Unit-структура без полей: у детектора нет состояния, нужен только тип, для которого можно
// реализовать трейт. Размер такого значения — ноль байт, и `Box::new(Hints)` не выделяет память.
pub struct Hints;

impl Detector for Hints {
    fn name(&self) -> &'static str {
        "hints"
    }

    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>) {
        // Массив из Copy-элементов обходится по значению; кортеж сразу разбирается на части.
        for (rule, feature, threshold, text) in HINTS {
            let value = subject.features.num(feature);
            if value >= threshold {
                out.push(
                    Alert::new(flow, subject, self.name(), rule)
                        .severity(Severity::Info)
                        .message(format!("{text} ({feature} = {value})")),
                );
            }
        }
    }
}
