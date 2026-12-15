//! Значение признака (`Value`) и набор признаков одного объекта анализа (`FeatureSet`).
//!
//! Признак — это пара «имя → значение», например `http.path = "/api/notes"`, `content.sql_keywords
//! = 3`, `http.has_cookie = true`. Значения бывают трёх видов (булево, число, текст), поэтому
//! `Value` — перечисление с данными (лекция 3).
//!
//! Главный вопрос модуля — кто владеет текстом. Большинство текстовых признаков — это куски уже
//! собранного потока: метод, путь, User-Agent лежат в `Flow`, и копировать их незачем. Но некоторые
//! приходится создавать (`header_order` — склеенная строка, имя DNS-запроса). Тип, который умеет и
//! то, и другое, — `Cow<'a, str>` («clone on write»): либо `Borrowed(&'a str)`, либо
//! `Owned(String)` (лекция 8; лонгрид 12 «Cow: владеть или заимствовать»; лонгрид 01 «Искусство
//! Zero-copy»). Отсюда параметр времени жизни у `Value<'a>` и `FeatureSet<'a>`: набор признаков не
//! может пережить поток, из которого он заимствует.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

// `#[serde(untagged)]` — при сериализации не писать имя варианта. Без него JSON выглядел бы как
// `{"Num": 3.0}`; с ним — просто `3.0`, `true` или `"/api"`. Именно так признаки печатаются в
// `inspect --json`.
//
// Eq вывести нельзя: внутри f64, а для него равенство не рефлексивно (NaN != NaN), поэтому только
// PartialEq.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Value<'a> {
    Bool(bool),
    // Все числа хранятся как f64: счётчики, длины, порты, доли, энтропия. Один числовой тип
    // упрощает сравнение в правилах (`>=`, `<`); f64 точно представляет целые до 2^53, для наших
    // счётчиков это с огромным запасом.
    Num(f64),
    // Текст: заимствованный из потока или собственный.
    Text(Cow<'a, str>),
}

// `impl Value<'_>` — методам конкретное время жизни неважно, поэтому оно анонимное (лекция 8).
impl Value<'_> {
    // «Значение как число». Bool приводится к 0/1 через цепочку `From`: bool -> u8 -> f64. Обе
    // конвертации без потерь, поэтому `as` не нужен (лонгрид 15 — про опасности `as`).
    pub fn as_num(&self) -> Option<f64> {
        match self {
            Self::Num(n) => Some(*n),
            Self::Bool(b) => Some(f64::from(u8::from(*b))),
            Self::Text(_) => None,
        }
    }

    // `Some(t)` при `t: &Cow<str>` превращается в `Option<&str>` автоматически: Cow реализует Deref
    // в str, срабатывает deref coercion.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    // «Истинность», как в скриптовых языках: false, 0 и пустая строка — ложь.
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Num(n) => *n != 0.0,
            Self::Text(t) => !t.is_empty(),
        }
    }

    // Отвязка от времени жизни: заимствованный текст копируется в String, результат —
    // `Value<'static>`, который ни от чего не зависит и может жить сколько угодно (лонгрид 12:
    // `Cow::into_owned`). Метод принимает `self` по значению: старое значение потребляется, и уже
    // принадлежащая нам строка не копируется второй раз.
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Self::Bool(b) => Value::Bool(b),
            Self::Num(n) => Value::Num(n),
            Self::Text(t) => Value::Text(Cow::Owned(t.into_owned())),
        }
    }
}

// Человекочитаемый вывод для `inspect`. Охранное условие (match guard) `if n.fract() == 0.0`
// печатает целые без дробной части (3, а не 3.000); `{t:?}` (Debug) выводит строку в кавычках и
// экранирует управляющие символы — терминал не пострадает от байтов из трафика.
impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{b}"),
            // Здесь `as i64` безопасен: охранное условие уже проверило, что число целое и меньше
            // 10^15, то есть обрезания не будет (лонгрид 15).
            Self::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => write!(f, "{}", *n as i64),
            Self::Num(n) => write!(f, "{n:.3}"),
            Self::Text(t) => write!(f, "{t:?}"),
        }
    }
}

// Набор `From<..>` — чтобы `FeatureSet::set` принимал «что угодно, превращаемое в Value»:
// `fs.set("http.status", 200u16)`, `fs.set("http.path", path)`. Это статический полиморфизм через
// трейт (лекция 4).
impl From<bool> for Value<'_> {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<f64> for Value<'_> {
    fn from(v: f64) -> Self {
        Self::Num(v)
    }
}

// usize и u64 в f64 без потерь преобразовать нельзя (в f64 всего 53 бита мантиссы), поэтому
// `From<usize> for f64` в стандартной библиотеке нет и приходится писать `as`. Здесь это осознанный
// компромисс: длины и счётчики у нас далеки от 2^53.
impl From<usize> for Value<'_> {
    fn from(v: usize) -> Self {
        Self::Num(v as f64)
    }
}

impl From<u64> for Value<'_> {
    fn from(v: u64) -> Self {
        Self::Num(v as f64)
    }
}

// А u16 и u8 в f64 помещаются всегда — есть честный `f64::from`.
impl From<u16> for Value<'_> {
    fn from(v: u16) -> Self {
        Self::Num(f64::from(v))
    }
}

impl From<u8> for Value<'_> {
    fn from(v: u8) -> Self {
        Self::Num(f64::from(v))
    }
}

// Ключевая реализация: из `&'a str` получается `Value<'a>` с Cow::Borrowed — ни одного байта не
// копируется, но значение теперь привязано к времени жизни исходной строки.
impl<'a> From<&'a str> for Value<'a> {
    fn from(v: &'a str) -> Self {
        Self::Text(Cow::Borrowed(v))
    }
}

// Строка, созданная на месте, отдаётся во владение (Cow::Owned). Время жизни `'_` здесь любое:
// владеющее значение ни от чего не зависит.
impl From<String> for Value<'_> {
    fn from(v: String) -> Self {
        Self::Text(Cow::Owned(v))
    }
}

impl<'a> From<Cow<'a, str>> for Value<'a> {
    fn from(v: Cow<'a, str>) -> Self {
        Self::Text(v)
    }
}

// Набор признаков. `#[serde(transparent)]` — сериализовать как само поле `values`, то есть как
// обычный JSON-объект {имя: значение}, без обёртки.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct FeatureSet<'a> {
    // BTreeMap, а не HashMap: это упорядоченный словарь, обход идёт по возрастанию ключей. Поэтому
    // вывод `inspect` и JSON стабильны от запуска к запуску, а признаки с общим префиксом (`http.`,
    // `net.`) оказываются рядом — на этом построена группировка в output::print_subject. У HashMap
    // порядок обхода случайный.
    //
    // Ключ — `&'static str`: имена признаков — строковые литералы из кода, они живут всю программу
    // и не требуют выделения памяти.
    values: BTreeMap<&'static str, Value<'a>>,
}

impl<'a> FeatureSet<'a> {
    // `impl Into<Value<'a>>` — обобщённый аргумент: компилятор создаст отдельную версию `set` для
    // каждого типа значения (мономорфизация; лекция 4, лонгрид 05).
    pub fn set(&mut self, name: &'static str, value: impl Into<Value<'a>>) {
        self.values.insert(name, value.into());
    }

    // Имя при чтении — обычный `&str` (не обязательно 'static): искать можно и по строке из файла
    // правил.
    pub fn get(&self, name: &str) -> Option<&Value<'a>> {
        self.values.get(name)
    }

    // Удобные читатели для детекторов: отсутствующий признак читается как 0 / пустая строка.
    // `Value::as_num` передан как функция — без замыкания.
    pub fn num(&self, name: &str) -> f64 {
        self.get(name).and_then(Value::as_num).unwrap_or(0.0)
    }

    pub fn text(&self, name: &str) -> &str {
        self.get(name).and_then(Value::as_text).unwrap_or("")
    }

    // Итератор по парам в порядке имён. `impl Iterator` скрывает конкретный тип адаптера; `*k`
    // превращает `&&'static str` в `&'static str`.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &Value<'a>)> {
        self.values.iter().map(|(k, v)| (*k, v))
    }

    // То же, что Value::into_owned, для всего набора: результат `FeatureSet<'static>` можно
    // хранить, когда исходного Flow уже нет (например, сложить в базу на следующих этапах). Сейчас
    // метод используется только в тесте — это заготовка под этап 3.
    pub fn into_owned(self) -> FeatureSet<'static> {
        FeatureSet {
            values: self
                .values
                .into_iter()
                .map(|(k, v)| (k, v.into_owned()))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Тест фиксирует оба свойства: пока набор жив, текст заимствован (Borrowed); после into_owned
    // исходную строку можно уничтожить (`drop(path)`), а данные остаются. Без into_owned компилятор
    // не позволил бы `drop(path)` при живом `fs`.
    #[test]
    fn borrowed_text_stays_borrowed_until_into_owned() {
        let path = String::from("/api");
        let mut fs = FeatureSet::default();
        fs.set("http.path", path.as_str());
        assert!(matches!(
            fs.get("http.path"),
            Some(Value::Text(Cow::Borrowed(_)))
        ));
        let owned = fs.into_owned();
        drop(path);
        assert_eq!(owned.text("http.path"), "/api");
    }

    #[test]
    fn display_formats_numbers() {
        assert_eq!(Value::from(3usize).to_string(), "3");
        assert_eq!(Value::from(0.5).to_string(), "0.500");
        assert_eq!(Value::from("x").to_string(), "\"x\"");
    }
}
