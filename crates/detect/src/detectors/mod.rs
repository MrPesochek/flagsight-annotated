//! Встроенные детекторы. Сами модули приватны; наружу выходят только три типа — как именно они
//! разложены по файлам, пользователю крейта знать не нужно.

mod flag_leak;
mod hints;
mod rule_match;

pub use flag_leak::FlagLeak;
pub use hints::Hints;
pub use rule_match::RuleMatch;
