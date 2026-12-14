#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a pcap or pcapng file")]
    UnknownFormat,
    #[error("unsupported link type {0}")]
    UnsupportedLinkType(u32),
    #[error("corrupted capture: {0}")]
    Corrupted(&'static str),
    #[cfg(feature = "live")]
    #[error("live capture: {0}")]
    Live(#[from] pcap::Error),
}
