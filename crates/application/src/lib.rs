//! Use cases of flagsight.
//!
//! The use cases talk to the outside world only through the traits
//! declared here, so they can be tested without real files.

// Один модуль на сценарий. Сейчас сценарий один — «посмотреть, что за файл».
mod inspect;

pub use inspect::{CaptureInfo, CaptureSource, FileHead, InspectError, inspect_capture};
