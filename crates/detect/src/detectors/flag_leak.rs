use std::borrow::Cow;

use flagsight_flow::{Direction, Flow};
use regex::bytes::Regex;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::Severity;

pub struct FlagLeak {
    flag: Regex,
}

impl FlagLeak {
    pub fn new(flag: Regex) -> Self {
        Self { flag }
    }

    fn leaked<'a>(&self, flow: &'a Flow, subject: &'a Subject<'_>) -> Vec<String> {
        let mut parts: Vec<Cow<'a, [u8]>> = Vec::new();
        match &subject.exchange {
            Some(ex) => {
                if let Some(resp) = &ex.response {
                    parts.extend(
                        resp.headers
                            .iter()
                            .map(|h| Cow::Borrowed(h.value.as_bytes())),
                    );
                    parts.push(resp.decoded_body());
                }
            }
            None => parts.push(Cow::Borrowed(flow.stream(Direction::ToClient))),
        }
        let mut flags: Vec<String> = parts
            .iter()
            .flat_map(|part| self.flag.find_iter(part))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
            .collect();
        flags.sort();
        flags.dedup();
        flags
    }
}

impl Detector for FlagLeak {
    fn name(&self) -> &'static str {
        "flag-leak"
    }

    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>) {
        if subject.features.num("flag.in_response") == 0.0 {
            return;
        }
        let flags = self.leaked(flow, subject);
        if flags.is_empty() {
            return;
        }
        let to_checker = subject
            .features
            .get("fp.is_checker")
            .is_some_and(|v| v.is_truthy());
        let alert = if to_checker {
            Alert::new(flow, subject, self.name(), "flag-to-checker")
                .severity(Severity::Info)
                .message(format!(
                    "checker {} read {} flag(s)",
                    flow.client.ip,
                    flags.len()
                ))
        } else {
            Alert::new(flow, subject, self.name(), "flag-in-response")
                .severity(Severity::Critical)
                .message(format!(
                    "{} flag(s) sent to {}: {}",
                    flags.len(),
                    flow.client.ip,
                    flags.join(", ")
                ))
        };
        out.push(alert);
    }
}
