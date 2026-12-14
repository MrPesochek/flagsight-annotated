#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("{layer}: need {need} bytes, got {got}")]
    Truncated {
        layer: &'static str,
        need: usize,
        got: usize,
    },
    #[error("{layer}: unsupported value {value:#x}")]
    Unsupported { layer: &'static str, value: u32 },
    #[error("{layer}: malformed ({reason})")]
    Malformed {
        layer: &'static str,
        reason: &'static str,
    },
}

impl ParseError {
    pub fn malformed(layer: &'static str, reason: &'static str) -> Self {
        Self::Malformed { layer, reason }
    }
}
