//! Domain types of flagsight.
//!
//! This crate knows nothing about files, sockets or the command line.

// Модули приватные (`mod`, а не `pub mod`). Наружу выставляем только нужные типы через `pub use` —
// так внутреннюю раскладку по файлам можно менять, не ломая тех, кто нами пользуется (неделя 5).
mod error;
mod format;

// Реэкспорт: снаружи пишут `flagsight_domain::DomainError`, а не
// `flagsight_domain::error::DomainError`.
pub use error::DomainError;
pub use format::{ByteOrder, CaptureFormat, Precision};
