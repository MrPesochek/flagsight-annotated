//! Зависимости по данным между шагами: «значение из ответа шага i использовано в запросе шага j».
//!
//! Именно это превращает список запросов в цепочку: видно, что cookie из ответа на вход предъявлена
//! дальше, а идентификатор чужой заметки взят из ответа на запрос списка.
//!
//! Алгоритм (`find_dependencies`), для событий сессии по порядку:
//! - Шаг 1. Запрос текущего шага разбирается на части: путь, строка запроса, cookie, authorization,
//!   прочие заголовки, тело (для не-HTTP — весь поток клиента).
//! - Шаг 2. Каждое известное значение ищется в этих частях как отдельный токен. Нашлось —
//!   записываем зависимость «шаг-источник → текущий шаг» с указанием места.
//! - Шаг 3. Из ответа текущего шага извлекаются значения, которые сервер СООБЩИЛ клиенту:
//!   Set-Cookie, части адреса из Location, листья JSON, поля HTML-форм и ссылки, токены с цифрами в
//!   сыром тексте.
//! - Шаг 4. Значение запоминается как известное, только если клиент сам не присылал его раньше:
//!   иначе это эхо — сервер вернул то, что клиент и так знал (свой логин), и зависимостью это не
//!   является.
//!
//! Ограничения. Сравнение буквальное: значение, которое клиент перекодировал (URL-кодирование,
//! base64, часть JWT), не найдётся. Короткие числа дают ложные связи (в ответе было `"count": 12`,
//! а в следующем запросе `/page/12`). Значение, которое атакующий узнал вне этой сессии, источника
//! не получит. Поиск квадратичный по числу шагов сессии — для сессий в десятки запросов это
//! незаметно.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::event::{Event, EventBody};

// Не больше 64 значений из одного ответа: большой JSON-список не должен раздувать таблицу известных
// значений.
const MAX_VALUES_PER_STEP: usize = 64;

// Регулярные выражения компилируются один раз за запуск программы.
//
// `static` — глобальное значение с временем жизни `'static`. Инициализатор обычного `static` обязан
// вычисляться на этапе компиляции, а `Regex::new` — обычный код времени выполнения. `LazyLock` (из
// стандартной библиотеки, с Rust 1.80) решает это: хранит замыкание и выполняет его при ПЕРВОМ
// обращении, а затем отдаёт готовое значение. Он потокобезопасен: если два потока обратятся
// одновременно, замыкание выполнится ровно один раз, второй поток подождёт. Раньше для этого
// подключали крейты `lazy_static` или `once_cell`.
//
// Почему `Option<Regex>`. `Regex::new` возвращает Result; шаблон здесь — константа, и ошибка
// невозможна, но доказать это компилятору нельзя. `unwrap()` в проекте запрещён линтером, поэтому
// `.ok()` превращает Result в Option, а место использования пишет `if let Some(re)`: если бы шаблон
// оказался неверным, этот вид значений просто не извлекался бы, без паники.
//
// `r#"..."#` — «сырая» строка: внутри можно писать кавычки и обратные косые черты без
// экранирования. `(?i)` — без учёта регистра; скобки — группы захвата (имя поля и его значение).
static HTML_INPUT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)<input[^>]*name="([^"]+)"[^>]*value="([^"]*)""#).ok());
// Адреса из `href`, `action`, `src`. `(?:...)` — группа без захвата.
static HTML_LINK: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:href|action|src)="([^"]+)""#).ok());
// Для сырого текста: «слово» из букв, цифр, `_` и `-`, в котором есть хотя бы одна цифра, —
// идентификаторы и токены, но не обычные слова.
static TEXT_TOKEN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_\-]*[0-9][A-Za-z0-9_\-]*").ok());

// Значение, которое сервер сообщил клиенту: на каком шаге, само значение и откуда оно (`json id`,
// `set-cookie session`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Produced {
    pub step: usize,
    pub value: String,
    pub source: String,
}

// Зависимость: значение, полученное на шаге `from_step`, использовано в запросе шага `to_step`.
// `used_in` — `&'static str`: место использования всегда одна из строк-литералов («path»,
// «cookie»), выделять под неё память незачем.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependency {
    pub from_step: usize,
    pub to_step: usize,
    pub value: String,
    pub source: String,
    pub used_in: &'static str,
}

// Значения, которые ответ этого события сообщает клиенту.
pub fn produced_values(step: usize, event: &Event<'_>) -> Vec<Produced> {
    let mut out = Vec::new();
    // Замыкание-приёмник: все источники значений сдают их сюда, а оно в одном месте обрезает
    // пробелы, отсеивает неинтересное и следит за лимитом. Замыкание изменяет `out` — захватывает
    // его по `&mut` и имеет тип `FnMut`, поэтому сама переменная объявлена `let mut push`. Пока
    // замыкание живо, `out` занят им; вернуть `out` можно после последнего вызова `push`
    // (заимствование заканчивается по последнему использованию).
    let mut push = |value: &str, source: String| {
        let value = value.trim();
        if is_interesting(value) && out.len() < MAX_VALUES_PER_STEP {
            out.push(Produced {
                step,
                value: value.to_string(),
                source,
            });
        }
    };

    match &event.body {
        EventBody::Http(ex) => {
            // `let ... else`: либо образец подошёл и `resp` доступен дальше, либо выполняется ветка
            // `else`, которая обязана выйти из функции. Запрос без ответа ничего не сообщил.
            let Some(resp) = &ex.response else {
                return out;
            };
            for h in resp
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            {
                // Первая часть Set-Cookie до `;` делится по первому `=` на имя и значение.
                // `and_then` — потому что оба шага возвращают Option.
                if let Some((name, value)) =
                    h.value.split(';').next().and_then(|c| c.split_once('='))
                {
                    push(value, format!("set-cookie {}", name.trim()));
                }
            }
            // Адрес перенаправления режется по разделителям URL: в `/notes/105` значение — `105`.
            // `split` принимает массив символов — «любой из них».
            if let Some(location) = resp.header("location") {
                for part in location.split(['/', '?', '&', '=']) {
                    push(part, "redirect".to_string());
                }
            }
            let body = resp.decoded_body();
            // Пробуем разобрать тело как JSON в универсальное дерево `Value` (структуры ответа мы
            // не знаем заранее). `::<Value>` — «турбофиш»: тип результата указан явно, потому что
            // вывести его неоткуда. Получилось — обходим дерево; нет — считаем тело текстом/HTML.
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
                walk_json(&json, "", &mut push);
            } else {
                let text = String::from_utf8_lossy(&body);
                // Первое обращение к `HTML_INPUT` скомпилирует regex; `as_ref()` даёт
                // `Option<&Regex>`. LazyLock разыменовывается в своё содержимое через Deref.
                if let Some(re) = HTML_INPUT.as_ref() {
                    for caps in re.captures_iter(&text) {
                        // `caps[1]`, `caps[2]` — группы захвата: имя поля и значение.
                        push(&caps[2], format!("html input {}", &caps[1]));
                    }
                }
                if let Some(re) = HTML_LINK.as_ref() {
                    for caps in re.captures_iter(&text) {
                        for part in caps[1].split(['/', '?', '&', '=']) {
                            push(part, "html link".to_string());
                        }
                    }
                }
            }
        }
        // Не-HTTP: в тексте ответа берём все токены с цифрами.
        EventBody::Raw { down, .. } => {
            let text = String::from_utf8_lossy(down);
            if let Some(re) = TEXT_TOKEN.as_ref() {
                for m in re.find_iter(&text) {
                    push(m.as_str(), "text".to_string());
                }
            }
        }
    }
    out
}

// Рекурсивный обход дерева JSON. Значениями считаются листья — строки и числа; `key` — имя поля,
// под которым лист лежит (для элементов массива — имя самого массива).
//
// `push: &mut impl FnMut(&str, String)` — приёмник передаётся как изменяемая ссылка на «какое-то
// замыкание» (статическая диспетчеризация, лекция 4). Ссылка, а не значение, — чтобы одно и то же
// замыкание можно было передать в рекурсивные вызовы много раз.
fn walk_json(value: &serde_json::Value, key: &str, push: &mut impl FnMut(&str, String)) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                walk_json(v, k, push);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                walk_json(v, key, push);
            }
        }
        serde_json::Value::String(s) => push(s, format!("json {key}")),
        serde_json::Value::Number(n) => push(&n.to_string(), format!("json {key}")),
        // match исчерпывающий: у `Value` шесть вариантов, два последних значениями не считаем.
        serde_json::Value::Bool(_) | serde_json::Value::Null => {}
    }
}

// Фильтр значений, годных для связывания. Слишком короткие совпадали бы случайно, слишком длинные —
// это содержимое, а не идентификатор. Число — от двух цифр, прочее — от четырёх символов и не
// служебное слово.
fn is_interesting(value: &str) -> bool {
    let len = value.len();
    if !(2..=256).contains(&len) {
        return false;
    }
    if value.chars().all(|c| c.is_ascii_digit()) {
        return len >= 2;
    }
    len >= 4
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "none" | "http" | "https"
        )
}

// Части запроса, в которых ищутся значения, с названием места. Результат — вектор пар (место,
// текст).
//
// Текст — `Cow<'e, str>`: путь, строка запроса и значения заголовков — срезы (Borrowed, `.into()`
// превращает `&str` в Cow), а тело — байты, и `String::from_utf8_lossy` сама возвращает Cow:
// Borrowed, если это корректный UTF-8, и Owned с заменой битых байт иначе (лонгрид 12). Время жизни
// `'e` — заимствование у события.
fn request_parts<'e>(event: &'e Event<'_>) -> Vec<(&'static str, std::borrow::Cow<'e, str>)> {
    match &event.body {
        EventBody::Http(ex) => {
            let req = &ex.request;
            let mut parts = vec![("path", req.path().into())];
            if let Some(q) = req.query() {
                parts.push(("query", q.into()));
            }
            for h in &req.headers {
                let place = if h.name.eq_ignore_ascii_case("cookie") {
                    "cookie"
                } else if h.name.eq_ignore_ascii_case("authorization") {
                    "authorization"
                } else {
                    "header"
                };
                // Host пропускаем: в нём адрес и порт сервиса, числа из него давали бы ложные
                // совпадения.
                if !h.name.eq_ignore_ascii_case("host") {
                    parts.push((place, h.value.into()));
                }
            }
            if !req.body.is_empty() {
                parts.push(("body", String::from_utf8_lossy(&req.body)));
            }
            parts
        }
        EventBody::Raw { up, .. } => vec![("raw", String::from_utf8_lossy(up))],
    }
}

// Есть ли `needle` в `haystack` как отдельный токен: слева и справа от него не буква и не цифра
// (или край строки). Иначе `101` находилось бы внутри `1011`.
fn contains_token(haystack: &str, needle: &str) -> bool {
    // `match_indices` выдаёт позиции всех вхождений; срезы `haystack[..i]` и `haystack[i + len..]`
    // корректны, потому что границы вхождения подстроки всегда попадают на границы символов UTF-8.
    haystack.match_indices(needle).any(|(i, _)| {
        let before = haystack[..i].chars().next_back();
        let after = haystack[i + needle.len()..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_ascii_alphanumeric());
        boundary(before) && boundary(after)
    })
}

// Найти зависимости в сессии (алгоритм описан в начале файла).
pub fn find_dependencies(events: &[Event<'_>]) -> Vec<Dependency> {
    // Известные значения: значение -> где оно получено (если сервер сообщил его повторно, запись
    // заменяется более поздней). BTreeMap — чтобы обход и порядок результата не зависели от
    // запуска.
    let mut known: BTreeMap<String, Produced> = BTreeMap::new();
    let mut deps = Vec::new();
    for (step, event) in events.iter().enumerate() {
        let parts = request_parts(event);
        // Шаг 2: какие из известных значений есть в этом запросе. `find` возвращает первую
        // подходящую часть — место использования; образец `(place, _)` берёт из пары только
        // название.
        for produced in known.values() {
            if let Some((place, _)) = parts
                .iter()
                .find(|(_, text)| contains_token(text, &produced.value))
            {
                deps.push(Dependency {
                    from_step: produced.step,
                    to_step: step,
                    value: produced.value.clone(),
                    source: produced.source.clone(),
                    used_in: place,
                });
            }
        }
        // Шаги 3-4: новые значения из ответа. Проверка на эхо просматривает запросы всех шагов до
        // текущего включительно (`events[..=step]`): если клиент уже присылал это значение, сервер
        // его не «сообщил».
        for produced in produced_values(step, event) {
            let echoed = events[..=step].iter().any(|e| {
                request_parts(e)
                    .iter()
                    .any(|(_, text)| contains_token(text, &produced.value))
            });
            if !echoed {
                known.insert(produced.value.clone(), produced);
            }
        }
    }
    deps.sort_by_key(|d| (d.to_step, d.from_step));
    deps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_boundaries() {
        assert!(contains_token("/api/notes/101", "101"));
        assert!(!contains_token("/api/notes/1011", "101"));
        assert!(contains_token("session=abcd1234; x=1", "abcd1234"));
    }

    #[test]
    fn interesting_values() {
        assert!(is_interesting("101"));
        assert!(!is_interesting("7"));
        assert!(!is_interesting("true"));
        assert!(!is_interesting("ok"));
        assert!(is_interesting("a1b2c3d4"));
    }
}
