//! Use cases of flagsight.
//!
//! The use cases talk to the outside world only through the traits
//! declared here, so they can be tested without real files.

mod inspect;

pub use inspect::{CaptureInfo, CaptureSource, FileHead, InspectError, inspect_capture};
