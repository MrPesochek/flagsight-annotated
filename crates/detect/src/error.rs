//! Ошибки загрузки правил.
//!
//! Два уровня. `RuleError` — «почему набор правил не загрузился»: файл не прочитан, YAML
//! синтаксически неверен, плох шаблон флага или есть содержательные проблемы в правилах.
//! `RuleProblem` — одна такая содержательная проблема.
//!
//! Содержательные проблемы копятся все (`Invalid(Vec<RuleProblem>)`), а не обрываются на первой:
//! если в файле три опечатки, человек должен увидеть три сообщения сразу, а не исправлять по одной
//! за запуск (лонгрид 08 «Первая ошибка — не всегда лучший ответ»). Синтаксическая ошибка YAML,
//! наоборот, фатальна и одна: если файл не разобран, проверять нечего.
//!
//! Типы — перечисления на thiserror: вызывающий код может различать варианты через match, а
//! человеку показывается текст из `#[error(..)]` (лекция 5; лонгрид 07).

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    // Вариант с именованными полями: к ошибке ввода-вывода добавлен путь, иначе в сообщении было бы
    // только «No such file or directory» без указания, какой файл. Поэтому здесь нет `#[from]` —
    // ошибку строим вручную через map_err (см. RuleSet::load). Поле с именем `source` thiserror
    // автоматически считает причиной (`Error::source()`).
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    // `#[from]` генерирует `impl From<serde_norway::Error> for RuleError`, и оператор `?` сам
    // превращает ошибку разбора YAML в этот вариант (лонгриды 02 и 04 про `?`).
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_norway::Error),
    // Без `#[from]`: regex::Error возникает в двух разных местах (шаблон флага и шаблон в правиле),
    // и автоматическое преобразование скрыло бы, какой именно случай перед нами.
    #[error("invalid flag_regex: {0}")]
    FlagRegex(regex::Error),
    // Сообщение собирается из всех накопленных проблем, по одной на строку. `.0` в атрибуте —
    // первое поле варианта-кортежа.
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<RuleProblem>),
}

// Одна проблема в одном правиле. В каждой есть имя правила — чтобы было понятно, куда смотреть.
// PartialEq/Eq нужны тестам (сравнивать и сопоставлять варианты).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleProblem {
    // Опечатка в имени признака: правило с `http.pth` молча никогда бы не сработало — худший вид
    // ошибки. Поэтому имена сверяются со списком KNOWN_FEATURES.
    #[error("rule `{rule}`: unknown feature `{feature}`")]
    UnknownFeature { rule: String, feature: String },
    // Текст ошибки regex хранится строкой, а не самим regex::Error: так RuleProblem остаётся
    // простым (Clone + Eq).
    #[error("rule `{rule}`: bad regex for `{feature}`: {message}")]
    BadRegex {
        rule: String,
        feature: String,
        message: String,
    },
    // Оператор не сочетается с типом значения: например, `>` со строкой. `&'static str` — эти
    // подписи берутся из кода, а не из файла.
    #[error("rule `{rule}`: operator `{op}` needs a {expected} value for `{feature}`")]
    WrongValue {
        rule: String,
        feature: String,
        op: &'static str,
        expected: &'static str,
    },
    #[error("rule `{rule}` is defined twice")]
    Duplicate { rule: String },
}
