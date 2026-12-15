//! Domain types of flagsight.
//!
//! This crate knows nothing about files, sockets or the command line.

mod error;
mod format;

pub use error::DomainError;
pub use format::{ByteOrder, CaptureFormat, Precision};
