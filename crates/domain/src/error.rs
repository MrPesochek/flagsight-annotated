use thiserror::Error;

/// Errors raised when raw data breaks a domain rule.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DomainError {
    /// The first four bytes do not belong to any supported capture format.
    #[error("unknown capture magic {0:02x?}")]
    UnknownMagic([u8; 4]),
}
