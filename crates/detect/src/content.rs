//! Эвристики над содержимым запроса: энтропия, признаки кодировок, счётчики «подозрительных» слов.
//!
//! Здесь нет ни сети, ни потоков — только чистые функции над `&str` / `&[u8]`, поэтому модуль легко
//! тестировать.
//!
//! Важно понимать природу этих признаков: это эвристики, а не доказательства. Слово `select` в
//! запросе не означает SQL-инъекцию (так может называться поле формы), а отсутствие ключевых слов
//! не означает, что запрос безобиден. Поэтому функции возвращают числа («сколько разных признаков
//! атаки встретилось»), а решение — какой порог считать тревогой — вынесено в правила (rules.yaml),
//! которые меняются на ходу без пересборки. В A/D CTF это рабочий подход: трафика немного, сервисы
//! известны, и аналитик быстро подстраивает пороги под свой сервис.

use std::borrow::Cow;

// Признаки SQL-инъекции (SQLi): атакующий дописывает в параметр кусок SQL, чтобы изменить запрос
// сервиса к базе. `union select` — вытащить данные из другой таблицы; `' or`, `or 1=1` — сделать
// условие всегда истинным; `'='` — то же самое в виде сравнения строк (`' or '1'='1`: кавычки
// вокруг знака равенства в обычных данных почти не встречаются); `--`, `/*` — закомментировать
// хвост исходного запроса; `sleep(` / `pg_sleep` / `benchmark(` — «слепая» инъекция по времени
// ответа; `information_schema` — разведка структуры базы.
//
// Массив фиксированной длины `[&str; 15]`: размер — часть типа и проверяется компилятором.
pub const SQL_KEYWORDS: [&str; 15] = [
    "union",
    "'='",
    "select",
    "sleep(",
    "benchmark(",
    "information_schema",
    "' or",
    "\" or",
    "or 1=1",
    "--",
    "/*",
    "order by",
    "drop ",
    "insert into",
    "pg_sleep",
];
// Признаки внедрения команд ОС (command injection): разделители и подстановки оболочки (`;`, `|`,
// `&&`, обратная кавычка, `$(`) и типичные команды. По отдельности они встречаются и в обычном
// трафике, поэтому правило требует сразу несколько.
pub const SHELL_KEYWORDS: [&str; 14] = [
    ";",
    "|",
    "`",
    "$(",
    "&&",
    "/bin/",
    "/etc/passwd",
    "cat ",
    "wget ",
    "curl ",
    "nc ",
    "bash",
    "sh -c",
    "python -c",
];
// Признаки внедрения в шаблон (SSTI, server-side template injection): синтаксис шаблонизаторов (`{{
// }}`, `{% %}`, `${ }`, `<% %>`) и цепочки вроде `__class__`/`__globals__`, через которые из
// шаблона Jinja2 добираются до выполнения кода.
pub const TEMPLATE_KEYWORDS: [&str; 9] = [
    "{{",
    "}}",
    "{%",
    "${",
    "#{",
    "__class__",
    "__globals__",
    "config.",
    "<%",
];
// Признаки выхода из каталога (path traversal): `../` позволяет прочитать файл вне разрешённой
// папки (например, `/static/../../etc/passwd`). `..;/` — вариант, который обходит нормализацию пути
// на некоторых прокси и серверах приложений; `/etc/passwd` и `/proc/self` — типичные цели чтения.
// Закодированных вариантов (`..%2f`, `%2e%2e`) в списке нет намеренно: поиск идёт по тексту после
// двух URL-декодирований (см. content_features), где от них остаётся обычное `../`, так что такие
// строки никогда бы не совпали.
pub const TRAVERSAL_KEYWORDS: [&str; 5] = ["../", "..\\", "..;/", "/etc/passwd", "/proc/self"];
// «Спецсимволы», которыми ломают синтаксис SQL, оболочки, HTML и шаблонов. Байтовый строковый
// литерал `b"..."` имеет тип `&[u8; N]`.
const SPECIAL_CHARS: &[u8] = b"<>'\"`;|&$(){}[]\\";

// Энтропия Шеннона в битах на байт: H = −Σ p(b) · log2 p(b), где p(b) — доля байта b во входе. Это
// мера «непредсказуемости»: у строки из одного символа H = 0; у английского текста около 4–4.5; у
// base64 около 6; у сжатых и зашифрованных данных близко к максимуму 8. Высокая энтропия значения
// параметра — признак закодированной или зашифрованной нагрузки, а у метки DNS-имени — признак
// туннеля (данные вывозят, кодируя их в имени запроса).
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    // Гистограмма: сколько раз встретился каждый из 256 возможных байтов. Массив на стеке, без
    // выделения памяти. `usize::from(b)` — индекс из u8 без `as` (лонгрид 15).
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        // Байты, которых нет, пропускаем: у них p = 0, а log2(0) не определён. Образец `|&&c|`
        // снимает две ссылки: iter() даёт `&usize`, filter добавляет ещё одну.
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

// Декодирование URL-кодирования (`%27` -> `'`, `+` -> пробел). Возвращает `Cow`: если в строке нет
// ни `%`, ни `+`, декодировать нечего — отдаём исходную строку без копии (Borrowed); иначе строим
// новую (Owned). Большинство обычных запросов идут по быстрому пути (лонгрид 12).
pub fn url_decode(input: &str) -> Cow<'_, str> {
    // `contains` с массивом символов — «есть ли хотя бы один из них».
    if !input.contains(['%', '+']) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            // Охранное условие проверяет, что после `%` есть ещё два байта, поэтому индексы i+1 и
            // i+2 ниже не выйдут за границу (индексация за пределы среза — это паника).
            b'%' if i + 2 < bytes.len() => {
                match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        // Два шестнадцатеричных разряда собираются в байт: старший сдвигается на 4
                        // бита.
                        out.push(hi << 4 | lo);
                        i += 2;
                    }
                    // Некорректная последовательность (`%zz`) оставляется как есть: декодер не
                    // должен падать или терять данные на кривом вводе.
                    _ => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    // После декодирования байты могут не быть корректным UTF-8 (например, `%ff`), поэтому
    // `from_utf8_lossy` заменяет плохие последовательности на символ U+FFFD, а не возвращает
    // ошибку.
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

// Значение шестнадцатеричной цифры. Диапазоны в образцах match (`b'0'..=b'9'`) — и проверка, и
// ветвление сразу; `None` — «не цифра».
fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// Есть ли в строке хотя бы одна настоящая последовательность `%XX`. `windows(3)` — скользящее окно
// из трёх соседних байтов; окна за границу среза не выходят по построению.
pub fn is_url_encoded(input: &str) -> bool {
    input
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && hex_value(w[1]).is_some() && hex_value(w[2]).is_some())
}

// Двойное кодирование: `%2527` — это закодированный `%27`, то есть закодированная кавычка. В
// обычном трафике почти не встречается; так обходят фильтры, которые декодируют вход один раз
// (фильтр видит безобидное `%27`, а приложение декодирует второй раз и получает `'`). Ищем `%25`
// (закодированный знак процента), за которым идут две шестнадцатеричные цифры.
pub fn is_double_url_encoded(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    lower.match_indices("%25").any(|(i, _)| {
        lower
            .as_bytes()
            // `get` с диапазоном возвращает Option: если строка кончилась раньше — None, а не
            // паника.
            .get(i + 3..i + 5)
            .is_some_and(|h| h.iter().all(|&b| hex_value(b).is_some()))
    })
}

// Разбивает строку на «слова» из разрешённых символов. `allowed: impl Fn(char) -> bool` — функция
// обобщена по замыканию; `move` перемещает его внутрь возвращаемого итератора. Результат — `impl
// Iterator<Item = &str>`: срезы исходной строки, без копирования.
fn tokens(input: &str, allowed: impl Fn(char) -> bool) -> impl Iterator<Item = &str> {
    input
        .split(move |c: char| !allowed(c))
        .filter(|t| !t.is_empty())
}

// Похоже ли что-нибудь на base64: длинное слово из алфавита base64, в котором есть и цифры (или
// `+`, `/`), и строчные, и заглавные буквы. Требование «смеси» отсекает обычные длинные слова вроде
// `administrator`. В base64 прячут нагрузку от простых фильтров и переносят бинарные данные.
pub fn has_base64(input: &str) -> bool {
    let alphabet = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/');
    tokens(input, alphabet).any(|t| {
        t.len() >= 16
            && t.chars()
                .any(|c| c.is_ascii_digit() || c == '+' || c == '/')
            && t.chars().any(|c| c.is_ascii_lowercase())
            && t.chars().any(|c| c.is_ascii_uppercase())
    })
}

// Похоже ли на шестнадцатеричные данные: не менее четырёх `\x..` (шеллкод в виде escape-кодов),
// либо `0x` и от 8 цифр, либо слово из 32+ шестнадцатеричных цифр (хеши, ключи, бинарные данные).
pub fn has_hex(input: &str) -> bool {
    let escaped = input.matches("\\x").count() >= 4;
    let long = tokens(input, |c| c.is_ascii_alphanumeric()).any(|t| {
        // `strip_prefix` возвращает остаток, если префикс был; по разнице длин узнаём, был ли `0x`.
        let digits = t.strip_prefix("0x").unwrap_or(t);
        let min = if digits.len() < t.len() { 8 } else { 32 };
        digits.len() >= min && digits.chars().all(|c| c.is_ascii_hexdigit())
    });
    escaped || long
}

// Сколько спецсимволов во входе.
pub fn count_special(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| SPECIAL_CHARS.contains(b)).count()
}

// Сколько РАЗНЫХ ключевых слов из списка встретилось (а не сколько всего вхождений): десять точек с
// запятой в тексте — один признак, а не десять. Вход должен быть уже в нижнем регистре — об этом
// говорит имя параметра.
pub fn count_keywords(haystack_lower: &str, keywords: &[&str]) -> usize {
    keywords
        .iter()
        .filter(|k| haystack_lower.contains(*k))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(b"aaaa"), 0.0);
        assert!((entropy(b"ab") - 1.0).abs() < 1e-9);
    }

    // Тест закрепляет обещание про Cow и поведение на обрывке `%2` в конце строки.
    #[test]
    fn url_decode_borrows_when_nothing_to_do() {
        assert!(matches!(url_decode("plain"), Cow::Borrowed(_)));
        assert_eq!(url_decode("a%20b+c%2"), "a b c%2");
        assert_eq!(url_decode("%2527"), "%27");
    }

    #[test]
    fn encodings() {
        assert!(is_url_encoded("id=1%27"));
        assert!(!is_url_encoded("100%"));
        assert!(is_double_url_encoded("id=1%2527"));
        assert!(!is_double_url_encoded("id=1%27"));
        assert!(has_base64("token=dGVzdDEyMzQ1Njc4OTAxMjM0"));
        assert!(!has_base64("username=administrator"));
        assert!(has_hex("\\x41\\x42\\x43\\x44"));
        assert!(has_hex("0xdeadbeef"));
    }

    #[test]
    fn keywords() {
        let q = "id=1' or 1=1 union select password from users--";
        assert!(count_keywords(q, &SQL_KEYWORDS) >= 4);
        assert_eq!(count_keywords("name=bob", &SQL_KEYWORDS), 0);
        assert_eq!(count_special(b"<script>"), 2);
    }
}
