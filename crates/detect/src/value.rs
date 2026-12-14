use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Value<'a> {
    Bool(bool),
    Num(f64),
    Text(Cow<'a, str>),
}

impl Value<'_> {
    pub fn as_num(&self) -> Option<f64> {
        match self {
            Self::Num(n) => Some(*n),
            Self::Bool(b) => Some(f64::from(u8::from(*b))),
            Self::Text(_) => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Num(n) => *n != 0.0,
            Self::Text(t) => !t.is_empty(),
        }
    }

    pub fn into_owned(self) -> Value<'static> {
        match self {
            Self::Bool(b) => Value::Bool(b),
            Self::Num(n) => Value::Num(n),
            Self::Text(t) => Value::Text(Cow::Owned(t.into_owned())),
        }
    }
}

impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{b}"),
            Self::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => write!(f, "{}", *n as i64),
            Self::Num(n) => write!(f, "{n:.3}"),
            Self::Text(t) => write!(f, "{t:?}"),
        }
    }
}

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

impl<'a> From<&'a str> for Value<'a> {
    fn from(v: &'a str) -> Self {
        Self::Text(Cow::Borrowed(v))
    }
}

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

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct FeatureSet<'a> {
    values: BTreeMap<&'static str, Value<'a>>,
}

impl<'a> FeatureSet<'a> {
    pub fn set(&mut self, name: &'static str, value: impl Into<Value<'a>>) {
        self.values.insert(name, value.into());
    }

    pub fn get(&self, name: &str) -> Option<&Value<'a>> {
        self.values.get(name)
    }

    pub fn num(&self, name: &str) -> f64 {
        self.get(name).and_then(Value::as_num).unwrap_or(0.0)
    }

    pub fn text(&self, name: &str) -> &str {
        self.get(name).and_then(Value::as_text).unwrap_or("")
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &Value<'a>)> {
        self.values.iter().map(|(k, v)| (*k, v))
    }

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
