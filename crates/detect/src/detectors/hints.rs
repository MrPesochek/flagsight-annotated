use flagsight_flow::Flow;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::Severity;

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

pub struct Hints;

impl Detector for Hints {
    fn name(&self) -> &'static str {
        "hints"
    }

    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>) {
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
