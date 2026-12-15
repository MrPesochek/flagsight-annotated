//! Правила обнаружения из файла `rules.yaml`: разбор, проверка, компиляция и вычисление.
//!
//! Правило — это имя, серьёзность, описание, флажок `ban` и условие `when` над признаками. Условие
//! — дерево: в листьях проверки вида «признак, оператор, значение», в узлах — `all` (И), `any`
//! (ИЛИ), `not` (НЕ).
//!
//! Работа идёт в два шага, и у каждого свои типы:
//!
//!   текст YAML ──serde──► RulesFile / RuleSpec / ConditionSpec   («как написано в файле»)
//!              ──compile──► RuleSet / Rule / Condition           («готово к вычислению»)
//!
//! Зачем два набора типов. «Spec»-типы повторяют форму файла, их целиком строит serde. При
//! компиляции правила проверяются (известен ли признак, подходит ли оператор к значению) и
//! регулярные выражения превращаются в готовые автоматы `Regex`. Это делается один раз при
//! загрузке: вычисление условия на каждом запросе — уже только сравнения и запуск готового
//! автомата. Компилировать regex при каждой проверке было бы на порядки медленнее. Заодно
//! скомпилированное условие (`Condition`) приватно: снаружи нельзя собрать правило в обход
//! проверки.
//!
//! Ошибки. Синтаксическая ошибка YAML фатальна и возвращается сразу. Содержательные проблемы
//! (опечатка в имени признака, плохой regex, дубликат имени) накапливаются в `Vec<RuleProblem>` и
//! возвращаются все вместе (лонгрид 08 «Первая ошибка — не всегда лучший ответ»).

use std::collections::HashSet;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{RuleError, RuleProblem};
use crate::features::KNOWN_FEATURES;
use crate::value::{FeatureSet, Value};

// Формат флага по умолчанию: 31 заглавная буква или цифра и знак `=` — распространённый формат
// A/D-соревнований (на таких движках, как ForcAD). Меняется строкой `flag_regex` в файле правил или
// опцией `--flag-regex`.
pub const DEFAULT_FLAG_REGEX: &str = "[A-Z0-9]{31}=";

// Серьёзность срабатывания. Варианты перечислены по возрастанию, и `derive(PartialOrd, Ord)`
// упорядочивает их именно в порядке объявления: Info < Low < Medium < High < Critical. На этом
// работают фильтр `--min-severity` (`a.severity >= min`) и сортировка срабатываний.
//
// `rename_all = "lowercase"` — в YAML и JSON варианты пишутся строчными: `severity: high`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Deserialize, Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    // Вариант по умолчанию для `derive(Default)`: правило без `severity` получает Info.
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// Display — для печати в отчётах (`[high]`). Строки те же, что в serde, но написаны явно: Display и
// Serialize — независимые механизмы.
impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

// Оператор сравнения. `#[serde(rename = "==")]` — как вариант записывается в файле: в YAML пишут
// `op: ">="`, serde превращает строку в Op::Ge. Неизвестный оператор — ошибка разбора.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Op {
    #[serde(rename = "==")]
    Eq,
    #[serde(rename = "!=")]
    Ne,
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = "contains")]
    Contains,
    #[serde(rename = "matches")]
    Matches,
    #[serde(rename = "in")]
    In,
}

impl Op {
    // Имя оператора для сообщений об ошибках. match без `_`: при добавлении варианта компилятор
    // потребует дописать и эту ветку.
    fn name(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Contains => "contains",
            Self::Matches => "matches",
            Self::In => "in",
        }
    }
}

// Значение-образец из файла правил. `#[serde(untagged)]` — тип определяется по форме данных: serde
// по очереди пробует варианты сверху вниз и берёт первый подошедший. `true` -> Bool, `3` и `0.5` ->
// Num, `"abc"` -> Text, `[GET, POST]` -> List. Порядок вариантов важен: Bool и Num стоят раньше
// Text.
//
// Элементы списка — снова `Literal` (рекурсивный тип, через Vec это допустимо): каждый элемент
// разбирается по тем же правилам, поэтому в списке могут быть и строки, и числа — `[GET, POST]`,
// `[80, 8080]`. Раньше здесь был `Vec<String>`, и список чисел не разбирался вовсе.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum Literal {
    Bool(bool),
    Num(f64),
    Text(String),
    List(Vec<Literal>),
}

// Условие в том виде, как оно записано в файле. Снова `untagged`: вариант выбирается по набору
// ключей. Словарь с ключом `all` -> All, с ключом `any` -> Any, с ключом `not` -> Not, а словарь с
// ключами `feature`/`op`/`value` -> Check. Так грамматика «И / ИЛИ / НЕ / проверка» описана одним
// рекурсивным перечислением, и разборщик писать не нужно — его генерирует derive (лекция 12).
//
// Цена удобства: если запись не подошла ни под один вариант, сообщение serde общее («data did not
// match any variant of untagged enum ConditionSpec»), без указания конкретной ошибки.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ConditionSpec {
    All {
        // Вложенные условия — тип ссылается сам на себя. Через Vec это допустимо: вектор хранит
        // элементы в куче, размер самого перечисления остаётся конечным.
        all: Vec<ConditionSpec>,
    },
    Any {
        any: Vec<ConditionSpec>,
    },
    Not {
        // А одиночное вложенное значение обязано быть за указателем: без Box тип содержал бы сам
        // себя и имел бы бесконечный размер (лекция 7: Box для рекурсивных типов).
        not: Box<ConditionSpec>,
    },
    Check {
        feature: String,
        op: Op,
        value: Literal,
    },
}

// Правило, как в файле. `#[serde(default)]` — поле можно не указывать, тогда берётся
// `Default::default()`: Info, пустая строка, false. Обязательны только `name` и `when`.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleSpec {
    pub name: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub ban: bool,
    // Этап 3: сигнатура полезной нагрузки для команды `ban` — необязательная строка.
    // `#[serde(default)]` для Option даёт None, если поля в YAML нет.
    #[serde(default)]
    pub signature: Option<String>,
    pub when: ConditionSpec,
}

// Весь файл. Для `flag_regex` значение по умолчанию задаёт функция: у String `Default` — пустая
// строка, а нам нужен DEFAULT_FLAG_REGEX.
#[derive(Debug, Clone, Deserialize)]
pub struct RulesFile {
    #[serde(default = "default_flag_regex")]
    pub flag_regex: String,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

fn default_flag_regex() -> String {
    DEFAULT_FLAG_REGEX.to_string()
}

// Скомпилированное условие — приватный тип. Отличие от ConditionSpec — поле `regex`: для оператора
// `matches` там лежит готовый автомат.
#[derive(Debug, Clone)]
enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Check {
        feature: String,
        op: Op,
        value: Literal,
        // Some только для `matches`. Regex внутри хранит счётчик ссылок (Arc), поэтому `Clone` у
        // Rule дешёвый, а сам Regex — Send + Sync: одним автоматом одновременно пользуются все
        // потоки-анализаторы.
        regex: Option<Regex>,
    },
}

// Скомпилированное правило. Метаданные публичны (их читают детекторы и отчёт), условие приватно —
// вычислить его можно только через `RuleSet::matching`.
#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub severity: Severity,
    pub description: String,
    pub ban: bool,
    // Сигнатура переносится из описания в готовое правило без изменений.
    pub signature: Option<String>,
    condition: Condition,
}

// Набор правил плюс шаблон флага. После создания не меняется: поэтому его можно без блокировок
// делить между потоками через `Arc<RuleSet>`.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub flag_regex: String,
    pub rules: Vec<Rule>,
}

impl RuleSet {
    // Загрузка из файла. Ошибку чтения оборачиваем вручную, чтобы добавить путь; замыкание в
    // `map_err` получает исходную io::Error и кладёт её в поле `source` (сокращённая запись
    // инициализации: `source` вместо `source: source`).
    pub fn load(path: &Path) -> Result<Self, RuleError> {
        let text = std::fs::read_to_string(path).map_err(|source| RuleError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml(&text)
    }

    // Разбор текста. `?` на первой строке превращает serde_norway::Error в RuleError::Yaml через
    // сгенерированный `From` (атрибут `#[from]` в error.rs). Это fail-fast: при синтаксической
    // ошибке дальше идти не с чем.
    pub fn from_yaml(text: &str) -> Result<Self, RuleError> {
        let file: RulesFile = serde_norway::from_str(text)?;
        Self::compile(file)
    }

    // Пустой набор: правил нет, шаблон флага по умолчанию. Используется, когда файла правил нет:
    // встроенные детекторы (утечка флага, подсказки) продолжают работать.
    pub fn empty() -> Self {
        Self {
            flag_regex: default_flag_regex(),
            rules: Vec::new(),
        }
    }

    // Компиляция с накоплением проблем.
    pub fn compile(file: RulesFile) -> Result<Self, RuleError> {
        // Шаблон флага только проверяется (результат отбрасывается, важна ошибка): плохой шаблон —
        // фатальная ошибка всего файла, без флага анализ бессмыслен. Сам автомат построит
        // Engine::new.
        regex::bytes::Regex::new(&file.flag_regex).map_err(RuleError::FlagRegex)?;

        // Сюда складываются все найденные проблемы. Вместо `?` на первой же ошибке — запись в
        // список и продолжение работы (лонгрид 08). `seen` — множество уже встреченных имён, чтобы
        // поймать дубликаты.
        let mut problems = Vec::new();
        let mut seen = HashSet::new();
        let mut rules = Vec::with_capacity(file.rules.len());
        for spec in file.rules {
            // `HashSet::insert` возвращает false, если элемент уже был, — проверка и вставка одним
            // вызовом.
            if !seen.insert(spec.name.clone()) {
                problems.push(RuleProblem::Duplicate {
                    rule: spec.name.clone(),
                });
            }
            // Условие компилируется даже у «плохого» правила: так находятся все проблемы, а не
            // только первая. `&mut problems` — функция дописывает в общий список.
            let condition = compile_condition(&spec.name, spec.when, &mut problems);
            rules.push(Rule {
                name: spec.name,
                severity: spec.severity,
                description: spec.description,
                ban: spec.ban,
                signature: spec.signature,
                condition,
            });
        }

        // Итог: набор правил создаётся, только если проблем нет. Частично корректный набор не
        // возвращается — при перезагрузке на ходу это означало бы, что часть правил молча пропала.
        if problems.is_empty() {
            Ok(Self {
                flag_regex: file.flag_regex,
                rules,
            })
        } else {
            Err(RuleError::Invalid(problems))
        }
    }

    // Найти правило по имени — линейный поиск (правил десятки). Нужен команде `ban`: по имени
    // правила из срабатывания она достаёт его сигнатуру. Результат заимствует у набора:
    // `Option<&Rule>`.
    pub fn find(&self, name: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.name == name)
    }

    // Правила, сработавшие на данном наборе признаков. Возвращается ленивый итератор ссылок на
    // правила. Время жизни `'r` связывает результат с `&self`, но не с `features`: у набора
    // признаков своё, анонимное время жизни. `move` переносит ссылку `features` внутрь замыкания
    // фильтра.
    pub fn matching<'r>(&'r self, features: &FeatureSet<'_>) -> impl Iterator<Item = &'r Rule> {
        self.rules
            .iter()
            .filter(move |r| r.condition.eval(features))
    }
}

// Рекурсивная компиляция условия: дерево ConditionSpec превращается в дерево Condition. Аргумент
// `spec` принимается по значению — строки из него перемещаются в результат без копирования.
// `problems: &mut Vec<..>` — «выходной параметр» для накопления ошибок.
fn compile_condition(
    rule: &str,
    spec: ConditionSpec,
    problems: &mut Vec<RuleProblem>,
) -> Condition {
    match spec {
        ConditionSpec::All { all } => Condition::All(
            all.into_iter()
                .map(|c| compile_condition(rule, c, problems))
                .collect(),
        ),
        ConditionSpec::Any { any } => Condition::Any(
            any.into_iter()
                .map(|c| compile_condition(rule, c, problems))
                .collect(),
        ),
        // `*not` — достать значение из Box (перемещение из кучи), скомпилировать и упаковать
        // обратно.
        ConditionSpec::Not { not } => {
            Condition::Not(Box::new(compile_condition(rule, *not, problems)))
        }
        ConditionSpec::Check { feature, op, value } => {
            // Проверка 1: признак с таким именем существует.
            if !KNOWN_FEATURES.contains(&feature.as_str()) {
                problems.push(RuleProblem::UnknownFeature {
                    rule: rule.to_string(),
                    feature: feature.clone(),
                });
            }
            // Проверка 2: оператор сочетается с типом значения. match по кортежу перечисляет все
            // пары; для каждого оператора сначала стоит «правильный» образец, затем `_` — всё
            // остальное для этого оператора. Образцы с `|` объединяют несколько вариантов.
            let expected = match (op, &value) {
                (Op::Gt | Op::Ge | Op::Lt | Op::Le, Literal::Num(_)) => None,
                (Op::Gt | Op::Ge | Op::Lt | Op::Le, _) => Some("number"),
                (Op::Contains | Op::Matches, Literal::Text(_)) => None,
                (Op::Contains | Op::Matches, _) => Some("string"),
                (Op::In, Literal::List(_)) => None,
                (Op::In, _) => Some("list"),
                (Op::Eq | Op::Ne, Literal::List(_)) => Some("scalar"),
                (Op::Eq | Op::Ne, _) => None,
            };
            if let Some(expected) = expected {
                problems.push(RuleProblem::WrongValue {
                    rule: rule.to_string(),
                    feature: feature.clone(),
                    op: op.name(),
                    expected,
                });
            }
            // Проверка 3 и собственно компиляция: для `matches` строим Regex. Ошибка не прерывает
            // работу — она записывается в список, а в правило кладётся None (такое правило всё
            // равно не попадёт в результат: список проблем не пуст).
            let regex = match (&op, &value) {
                (Op::Matches, Literal::Text(pattern)) => match Regex::new(pattern) {
                    Ok(re) => Some(re),
                    Err(e) => {
                        problems.push(RuleProblem::BadRegex {
                            rule: rule.to_string(),
                            feature: feature.clone(),
                            message: e.to_string(),
                        });
                        None
                    }
                },
                _ => None,
            };
            Condition::Check {
                feature,
                op,
                value,
                regex,
            }
        }
    }
}

// Вычисление условия — рекурсивный обход дерева. `all`/`any` итераторов «ленивые»: `all`
// останавливается на первом false, `any` — на первом true (короткое замыкание, как у `&&` и `||`).
impl Condition {
    fn eval(&self, features: &FeatureSet<'_>) -> bool {
        match self {
            Self::All(items) => items.iter().all(|c| c.eval(features)),
            Self::Any(items) => items.iter().any(|c| c.eval(features)),
            Self::Not(inner) => !inner.eval(features),
            // Проверка листа: признака в наборе может не быть (например, `dns.qname` у
            // HTTP-запроса) — тогда результат false при любом операторе. Следствие: `not` над
            // отсутствующим признаком даёт true.
            Self::Check {
                feature,
                op,
                value,
                regex,
            } => features
                .get(feature)
                .is_some_and(|actual| compare(actual, *op, value, regex.as_ref())),
        }
    }
}

// Сравнение фактического значения признака с образцом. Числовые операторы работают через `as_num`
// (булево считается 0/1); `contains` и `in` — только с текстом; `contains` не различает регистр.
fn compare(actual: &Value<'_>, op: Op, expected: &Literal, regex: Option<&Regex>) -> bool {
    match (op, expected) {
        (Op::Eq, _) => equals(actual, expected),
        (Op::Ne, _) => !equals(actual, expected),
        (Op::Gt | Op::Ge | Op::Lt | Op::Le, Literal::Num(n)) => {
            actual.as_num().is_some_and(|a| match op {
                Op::Gt => a > *n,
                Op::Ge => a >= *n,
                Op::Lt => a < *n,
                _ => a <= *n,
            })
        }
        (Op::Contains, Literal::Text(t)) => actual
            .as_text()
            .is_some_and(|a| a.to_lowercase().contains(&t.to_lowercase())),
        // Для `matches` берётся заранее построенный автомат — ничего не компилируется на горячем
        // пути.
        (Op::Matches, _) => match (actual.as_text(), regex) {
            (Some(a), Some(re)) => re.is_match(a),
            // Сочетания, отвергнутые при компиляции (например, `>` со строкой), сюда не доходят;
            // ветка нужна для исчерпывающего match.
            _ => false,
        },
        // `in`: значение равно хотя бы одному элементу списка. Сравнение — то же `equals`, что и у
        // `==`, поэтому числа сравниваются с числами, текст с текстом, а элемент другого типа
        // просто не совпадает.
        (Op::In, Literal::List(items)) => items.iter().any(|item| equals(actual, item)),
        _ => false,
    }
}

// Равенство с учётом типов. Числа сравниваются с допуском EPSILON: значение из YAML и вычисленное
// значение могут отличаться в последнем бите. Число и булево сравнимы между собой (`value: true`
// для счётчика означает «не ноль»). Разные типы (текст и число) не равны никогда.
fn equals(actual: &Value<'_>, expected: &Literal) -> bool {
    match (actual, expected) {
        (Value::Bool(a), Literal::Bool(b)) => a == b,
        (Value::Num(a), Literal::Num(b)) => (a - b).abs() < f64::EPSILON,
        (Value::Text(a), Literal::Text(b)) => a == b,
        (Value::Num(a), Literal::Bool(b)) => (*a != 0.0) == *b,
        (Value::Bool(a), Literal::Num(b)) => f64::from(u8::from(*a)) == *b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Сырой строковый литерал `r#"..."#`: кавычки и обратные косые черты внутри не экранируются для
    // Rust — удобно для YAML и регулярных выражений.
    const YAML: &str = r#"
flag_regex: "FLAG\\{[a-z]+\\}"
rules:
  - name: sqli
    severity: high
    ban: true
    when:
      any:
        - { feature: content.sql_keywords, op: ">=", value: 2 }
        - { feature: http.path, op: matches, value: "(?i)union.+select" }
  - name: odd-client
    when:
      all:
        - { feature: http.user_agent, op: contains, value: "python" }
        - not: { feature: http.method, op: in, value: [GET, POST] }
  - name: ports
    when: { feature: net.server_port, op: in, value: [80, 8080] }
"#;

    fn features(pairs: &[(&'static str, Value<'static>)]) -> FeatureSet<'static> {
        let mut fs = FeatureSet::default();
        for (k, v) in pairs {
            fs.set(k, v.clone());
        }
        fs
    }

    #[test]
    fn parses_and_evaluates_nested_conditions() {
        let rules = RuleSet::from_yaml(YAML).unwrap();
        assert_eq!(rules.flag_regex, "FLAG\\{[a-z]+\\}");
        assert_eq!(rules.rules.len(), 3);
        assert!(rules.rules[0].ban);

        let fs = features(&[("content.sql_keywords", Value::from(3usize))]);
        let names: Vec<_> = rules.matching(&fs).map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["sqli"]);

        let fs = features(&[
            ("http.user_agent", Value::from("Python-urllib/3.11")),
            ("http.method", Value::from("PUT")),
        ]);
        let names: Vec<_> = rules.matching(&fs).map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["odd-client"]);
    }

    // `in` со списком чисел: порт 8080 входит в `[80, 8080]`, срабатывает только правило `ports`.
    #[test]
    fn in_accepts_numbers() {
        let rules = RuleSet::from_yaml(YAML).unwrap();
        let fs = features(&[("net.server_port", Value::from(8080u16))]);
        let names: Vec<_> = rules.matching(&fs).map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["ports"]);
    }

    #[test]
    fn missing_feature_never_matches() {
        let rules = RuleSet::from_yaml(YAML).unwrap();
        assert_eq!(rules.matching(&FeatureSet::default()).count(), 0);
    }

    // Главный тест накопления: в одном файле четыре разные проблемы — и в результате все четыре, в
    // порядке обнаружения.
    #[test]
    fn collects_every_problem_instead_of_stopping_at_first() {
        let bad = r#"
rules:
  - name: a
    when: { feature: http.nope, op: ">", value: 1 }
  - name: a
    when: { feature: http.path, op: matches, value: "(" }
  - name: c
    when: { feature: http.status, op: ">", value: "x" }
"#;
        // let-else в тесте: либо достаём список проблем, либо тест падает.
        let Err(RuleError::Invalid(problems)) = RuleSet::from_yaml(bad) else {
            panic!("expected validation errors");
        };
        assert_eq!(problems.len(), 4);
        assert!(matches!(problems[0], RuleProblem::UnknownFeature { .. }));
        assert!(matches!(problems[1], RuleProblem::Duplicate { .. }));
        assert!(matches!(problems[2], RuleProblem::BadRegex { .. }));
        assert!(matches!(problems[3], RuleProblem::WrongValue { .. }));
    }

    // А синтаксическая ошибка — отдельный вариант RuleError::Yaml, без списка.
    #[test]
    fn yaml_syntax_error_is_reported_first() {
        assert!(matches!(
            RuleSet::from_yaml("rules: [ {"),
            Err(RuleError::Yaml(_))
        ));
    }
}
