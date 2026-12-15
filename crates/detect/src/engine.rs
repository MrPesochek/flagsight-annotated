use std::sync::{Arc, Mutex};

use flagsight_flow::Flow;
use flagsight_profile::Baseline;
use regex::bytes::Regex;

use crate::clients::ClientTracker;
use crate::detector::{Alert, Detector};
use crate::detectors::{FlagLeak, Hints, RuleMatch};
use crate::error::RuleError;
use crate::features::{Extractor, Subject};
use crate::rules::RuleSet;

pub struct Engine {
    extractor: Extractor,
    detectors: Vec<Box<dyn Detector>>,
    rules: Arc<RuleSet>,
}

#[derive(Debug)]
pub struct Analysis<'a> {
    pub subjects: Vec<Subject<'a>>,
    pub alerts: Vec<Alert>,
}

impl Engine {
    pub fn new(rules: RuleSet) -> Result<Self, RuleError> {
        let flag = Regex::new(&rules.flag_regex).map_err(RuleError::FlagRegex)?;
        let rules = Arc::new(rules);
        let detectors: Vec<Box<dyn Detector>> = vec![
            Box::new(FlagLeak::new(flag.clone())),
            Box::new(RuleMatch::new(Arc::clone(&rules))),
            Box::new(Hints),
        ];
        Ok(Self {
            extractor: Extractor::new(flag),
            detectors,
            rules,
        })
    }

    pub fn with_baseline(mut self, baseline: Baseline) -> Self {
        self.extractor.set_baseline(Arc::new(baseline));
        self
    }

    pub fn with_detector(mut self, detector: Box<dyn Detector>) -> Self {
        self.detectors.push(detector);
        self
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn detector_names(&self) -> Vec<&'static str> {
        self.detectors.iter().map(|d| d.name()).collect()
    }

    pub fn extract<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Vec<Subject<'a>> {
        self.extractor.extract(flow, clients)
    }

    pub fn analyze<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Analysis<'a> {
        let subjects = self.extract(flow, clients);
        let mut alerts = Vec::new();
        for subject in &subjects {
            for detector in &self.detectors {
                detector.inspect(flow, subject, &mut alerts);
            }
        }
        alerts.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.total_cmp(&b.ts)));
        Analysis { subjects, alerts }
    }
}
