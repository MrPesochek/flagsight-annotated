use std::borrow::Cow;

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
pub const TRAVERSAL_KEYWORDS: [&str; 5] = ["../", "..\\", "..;/", "/etc/passwd", "/proc/self"];
const SPECIAL_CHARS: &[u8] = b"<>'\"`;|&$(){}[]\\";

pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn url_decode(input: &str) -> Cow<'_, str> {
    if !input.contains(['%', '+']) {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn is_url_encoded(input: &str) -> bool {
    input
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && hex_value(w[1]).is_some() && hex_value(w[2]).is_some())
}

pub fn is_double_url_encoded(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    lower.match_indices("%25").any(|(i, _)| {
        lower
            .as_bytes()
            .get(i + 3..i + 5)
            .is_some_and(|h| h.iter().all(|&b| hex_value(b).is_some()))
    })
}

fn tokens(input: &str, allowed: impl Fn(char) -> bool) -> impl Iterator<Item = &str> {
    input
        .split(move |c: char| !allowed(c))
        .filter(|t| !t.is_empty())
}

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

pub fn has_hex(input: &str) -> bool {
    let escaped = input.matches("\\x").count() >= 4;
    let long = tokens(input, |c| c.is_ascii_alphanumeric()).any(|t| {
        let digits = t.strip_prefix("0x").unwrap_or(t);
        let min = if digits.len() < t.len() { 8 } else { 32 };
        digits.len() >= min && digits.chars().all(|c| c.is_ascii_hexdigit())
    });
    escaped || long
}

pub fn count_special(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| SPECIAL_CHARS.contains(b)).count()
}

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
