//! Корень крейта `flagsight-detect`: признаки, правила и детекторы.
//!
//! Конвейер внутри крейта:
//!
//!   &Flow ──► Extractor::extract ──► Vec<Subject<'a>>  (каждый несёт FeatureSet<'a>)
//!                                        │
//!                 для каждого Subject:   ▼
//!             Vec<Box<dyn Detector>>: FlagLeak, RuleMatch, Hints ──► Vec<Alert>
//!
//! Модули по слоям: `value` (значение признака и набор признаков), `content` (эвристики над
//! текстом: энтропия, кодировки, ключевые слова), `clients` (статистика поведения клиента),
//! `features` (сборка всех признаков из Flow), `rules` (YAML-правила и их компиляция), `error`
//! (типы ошибок), `detector` (трейт Detector и структура Alert), `detectors` (три реализации),
//! `engine` (склейка всего в один объект).

// Все модули публичные: приложению и тестам нужны и отдельные части (например,
// `features::KNOWN_FEATURES`).
pub mod clients;
pub mod content;
pub mod detector;
pub mod detectors;
pub mod engine;
pub mod error;
pub mod features;
pub mod rules;
pub mod value;

// Реэкспорт: самые ходовые типы доступны прямо из корня (`flagsight_detect::Engine`), пользователю
// крейта не нужно знать, в каком они модуле (лекция 5, `pub use`).
pub use clients::ClientTracker;
pub use detector::{Alert, Detector};
pub use engine::{Analysis, Engine};
pub use error::{RuleError, RuleProblem};
pub use features::{Subject, SubjectKind};
pub use rules::{RuleSet, Severity};
pub use value::{FeatureSet, Value};
