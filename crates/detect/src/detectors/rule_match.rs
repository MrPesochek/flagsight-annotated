use std::sync::Arc;

use flagsight_flow::Flow;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::RuleSet;

pub struct RuleMatch {
    rules: Arc<RuleSet>,
}

impl RuleMatch {
    pub fn new(rules: Arc<RuleSet>) -> Self {
        Self { rules }
    }
}

impl Detector for RuleMatch {
    fn name(&self) -> &'static str {
        "rules"
    }

    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>) {
        for rule in self.rules.matching(&subject.features) {
            let message = if rule.description.is_empty() {
                format!("rule {} matched", rule.name)
            } else {
                rule.description.clone()
            };
            out.push(
                Alert::new(flow, subject, self.name(), rule.name.as_str())
                    .severity(rule.severity)
                    .ban(rule.ban)
                    .message(message),
            );
        }
    }
}
