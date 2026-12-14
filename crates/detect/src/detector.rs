use flagsight_flow::Flow;
use serde::Serialize;

use crate::features::{Subject, SubjectKind};
use crate::rules::Severity;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Alert {
    pub flow_id: u64,
    pub subject: SubjectKind,
    pub ts: f64,
    pub client: String,
    pub server: String,
    pub detector: &'static str,
    pub rule: String,
    pub severity: Severity,
    pub ban: bool,
    pub message: String,
}

impl Alert {
    pub fn new(
        flow: &Flow,
        subject: &Subject<'_>,
        detector: &'static str,
        rule: impl Into<String>,
    ) -> Self {
        Self {
            flow_id: flow.id,
            subject: subject.kind,
            ts: subject.ts.secs_f64(),
            client: flow.client.to_string(),
            server: flow.server.to_string(),
            detector,
            rule: rule.into(),
            severity: Severity::Info,
            ban: false,
            message: String::new(),
        }
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn ban(mut self, ban: bool) -> Self {
        self.ban = ban;
        self
    }

    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }
}

pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;

    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>);
}
