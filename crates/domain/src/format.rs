use std::fmt;

use crate::DomainError;

const PCAP_MICROS: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_NANOS: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAPNG: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

/// Byte order of the numbers inside a capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

/// Resolution of packet timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// Timestamps count microseconds.
    Micros,
    /// Timestamps count nanoseconds.
    Nanos,
}

/// File format of a packet capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    /// Classic libpcap format.
    Pcap {
        /// Byte order the file was written in.
        order: ByteOrder,
        /// Resolution of the timestamps.
        precision: Precision,
    },
    /// The newer block-based pcapng format.
    PcapNg,
}

impl CaptureFormat {
    /// Detects the format from the first four bytes of a file.
    ///
    /// ```
    /// use flagsight_domain::{ByteOrder, CaptureFormat, Precision};
    ///
    /// let format = CaptureFormat::from_magic([0xd4, 0xc3, 0xb2, 0xa1])?;
    /// assert_eq!(
    ///     format,
    ///     CaptureFormat::Pcap { order: ByteOrder::Little, precision: Precision::Micros },
    /// );
    /// # Ok::<(), flagsight_domain::DomainError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnknownMagic`] when the bytes match no known format.
    pub fn from_magic(magic: [u8; 4]) -> Result<Self, DomainError> {
        let mut reversed = magic;
        reversed.reverse();
        match (magic, reversed) {
            (PCAPNG, _) => Ok(Self::PcapNg),
            (PCAP_MICROS, _) => Ok(Self::pcap(ByteOrder::Big, Precision::Micros)),
            (PCAP_NANOS, _) => Ok(Self::pcap(ByteOrder::Big, Precision::Nanos)),
            (_, PCAP_MICROS) => Ok(Self::pcap(ByteOrder::Little, Precision::Micros)),
            (_, PCAP_NANOS) => Ok(Self::pcap(ByteOrder::Little, Precision::Nanos)),
            _ => Err(DomainError::UnknownMagic(magic)),
        }
    }

    fn pcap(order: ByteOrder, precision: Precision) -> Self {
        Self::Pcap { order, precision }
    }
}

impl fmt::Display for ByteOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Little => f.write_str("little-endian"),
            Self::Big => f.write_str("big-endian"),
        }
    }
}

impl fmt::Display for Precision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Micros => f.write_str("microseconds"),
            Self::Nanos => f.write_str("nanoseconds"),
        }
    }
}

impl fmt::Display for CaptureFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pcap { order, precision } => write!(f, "pcap ({order}, {precision})"),
            Self::PcapNg => f.write_str("pcapng"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_little_endian_pcap() {
        let format = CaptureFormat::from_magic([0xd4, 0xc3, 0xb2, 0xa1]).unwrap();
        assert_eq!(
            format,
            CaptureFormat::pcap(ByteOrder::Little, Precision::Micros)
        );
    }

    #[test]
    fn detects_big_endian_pcap() {
        let format = CaptureFormat::from_magic([0xa1, 0xb2, 0xc3, 0xd4]).unwrap();
        assert_eq!(
            format,
            CaptureFormat::pcap(ByteOrder::Big, Precision::Micros)
        );
    }

    #[test]
    fn detects_nanosecond_pcap_in_both_orders() {
        let little = CaptureFormat::from_magic([0x4d, 0x3c, 0xb2, 0xa1]).unwrap();
        let big = CaptureFormat::from_magic([0xa1, 0xb2, 0x3c, 0x4d]).unwrap();
        assert_eq!(
            little,
            CaptureFormat::pcap(ByteOrder::Little, Precision::Nanos)
        );
        assert_eq!(big, CaptureFormat::pcap(ByteOrder::Big, Precision::Nanos));
    }

    #[test]
    fn detects_pcapng() {
        let format = CaptureFormat::from_magic([0x0a, 0x0d, 0x0d, 0x0a]).unwrap();
        assert_eq!(format, CaptureFormat::PcapNg);
    }

    #[test]
    fn rejects_unknown_magic() {
        let magic = *b"GIF8";
        assert_eq!(
            CaptureFormat::from_magic(magic),
            Err(DomainError::UnknownMagic(magic))
        );
    }

    #[test]
    fn displays_human_readable_names() {
        let format = CaptureFormat::pcap(ByteOrder::Little, Precision::Nanos);
        assert_eq!(format.to_string(), "pcap (little-endian, nanoseconds)");
        assert_eq!(CaptureFormat::PcapNg.to_string(), "pcapng");
    }
}
