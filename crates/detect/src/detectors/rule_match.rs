//! Детектор правил: прогоняет признаки объекта через набор правил из rules.yaml и для каждого
//! сработавшего правила создаёт срабатывание с его серьёзностью, флажком `ban` и описанием.

use std::sync::Arc;

use flagsight_flow::Flow;

use crate::detector::{Alert, Detector};
use crate::features::Subject;
use crate::rules::RuleSet;

pub struct RuleMatch {
    // Набор правил общий с Engine (тому он нужен для `rules()`), поэтому лежит в Arc: два
    // владельца, один экземпляр. Arc, а не Rc: детектор обязан быть Send + Sync, а Rc не является
    // ни тем, ни другим (лекция 7; лонгрид 11 «Устройство Rc, цена Arc»). Сам RuleSet неизменяем,
    // поэтому Mutex не нужен.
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
            // Текст срабатывания: описание из файла, а если его нет — стандартная фраза.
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
