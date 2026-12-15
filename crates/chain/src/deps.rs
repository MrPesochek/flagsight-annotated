use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::event::{Event, EventBody};

const MAX_VALUES_PER_STEP: usize = 64;

static HTML_INPUT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)<input[^>]*name="([^"]+)"[^>]*value="([^"]*)""#).ok());
static HTML_LINK: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:href|action|src)="([^"]+)""#).ok());
static TEXT_TOKEN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_\-]*[0-9][A-Za-z0-9_\-]*").ok());

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Produced {
    pub step: usize,
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependency {
    pub from_step: usize,
    pub to_step: usize,
    pub value: String,
    pub source: String,
    pub used_in: &'static str,
}

pub fn produced_values(step: usize, event: &Event<'_>) -> Vec<Produced> {
    let mut out = Vec::new();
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
            let Some(resp) = &ex.response else {
                return out;
            };
            for h in resp
                .headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            {
                if let Some((name, value)) =
                    h.value.split(';').next().and_then(|c| c.split_once('='))
                {
                    push(value, format!("set-cookie {}", name.trim()));
                }
            }
            if let Some(location) = resp.header("location") {
                for part in location.split(['/', '?', '&', '=']) {
                    push(part, "redirect".to_string());
                }
            }
            let body = resp.decoded_body();
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
                walk_json(&json, "", &mut push);
            } else {
                let text = String::from_utf8_lossy(&body);
                if let Some(re) = HTML_INPUT.as_ref() {
                    for caps in re.captures_iter(&text) {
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
        serde_json::Value::Bool(_) | serde_json::Value::Null => {}
    }
}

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

fn contains_token(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(i, _)| {
        let before = haystack[..i].chars().next_back();
        let after = haystack[i + needle.len()..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_ascii_alphanumeric());
        boundary(before) && boundary(after)
    })
}

pub fn find_dependencies(events: &[Event<'_>]) -> Vec<Dependency> {
    let mut known: BTreeMap<String, Produced> = BTreeMap::new();
    let mut deps = Vec::new();
    for (step, event) in events.iter().enumerate() {
        let parts = request_parts(event);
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
