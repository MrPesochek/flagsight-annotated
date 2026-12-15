use std::path::Path;

use flagsight_domain::{CaptureFormat, DomainError};
use thiserror::Error;

/// Size and leading bytes of a capture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHead {
    size: u64,
    magic: Option<[u8; 4]>,
}

impl FileHead {
    /// Builds a head from the file size and the bytes read from its start.
    ///
    /// Only the first four bytes are kept; fewer than four means the file
    /// has no magic at all.
    ///
    /// ```
    /// use flagsight_application::FileHead;
    ///
    /// let head = FileHead::new(100, &[1, 2, 3, 4, 5]);
    /// assert_eq!(head.magic(), Some([1, 2, 3, 4]));
    /// assert_eq!(FileHead::new(2, &[1, 2]).magic(), None);
    /// ```
    pub fn new(size: u64, start: &[u8]) -> Self {
        let magic = match start {
            [a, b, c, d, ..] => Some([*a, *b, *c, *d]),
            _ => None,
        };
        Self { size, magic }
    }

    /// Size of the whole file in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The first four bytes, if the file has that many.
    pub fn magic(&self) -> Option<[u8; 4]> {
        self.magic
    }
}

/// Something that can give the head of a capture file.
pub trait CaptureSource {
    /// Error returned when the file cannot be read.
    type Error: std::error::Error + 'static;

    /// Reads the size and the first bytes of the file at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be opened or read.
    fn head(&self, path: &Path) -> Result<FileHead, Self::Error>;
}

/// What `inspect_capture` learned about a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureInfo {
    /// Detected file format.
    pub format: CaptureFormat,
    /// Size of the file in bytes.
    pub size: u64,
}

/// Errors of the inspect use case.
#[derive(Debug, Error)]
pub enum InspectError<E: std::error::Error + 'static> {
    /// The source could not read the file.
    #[error("cannot read the file")]
    Source(#[source] E),
    /// The file is shorter than any capture header.
    #[error("file is too short to be a capture ({0} bytes)")]
    TooShort(u64),
    /// The file is not a capture.
    #[error(transparent)]
    Format(#[from] DomainError),
}

/// Detects the format and size of the capture file at `path`.
///
/// # Errors
///
/// Fails when the source cannot read the file, the file is too short,
/// or its magic is unknown.
pub fn inspect_capture<S: CaptureSource>(
    source: &S,
    path: &Path,
) -> Result<CaptureInfo, InspectError<S::Error>> {
    let head = source.head(path).map_err(InspectError::Source)?;
    let magic = head.magic().ok_or(InspectError::TooShort(head.size()))?;
    let format = CaptureFormat::from_magic(magic)?;
    Ok(CaptureInfo {
        format,
        size: head.size(),
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use flagsight_domain::{ByteOrder, Precision};

    use super::*;

    struct FakeSource(Result<FileHead, io::ErrorKind>);

    impl CaptureSource for FakeSource {
        type Error = io::Error;

        fn head(&self, _path: &Path) -> Result<FileHead, io::Error> {
            self.0.clone().map_err(io::Error::from)
        }
    }

    fn inspect(source: FakeSource) -> Result<CaptureInfo, InspectError<io::Error>> {
        inspect_capture(&source, Path::new("dump.pcap"))
    }

    #[test]
    fn reports_format_and_size() {
        let head = FileHead::new(1024, &[0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00]);
        let info = inspect(FakeSource(Ok(head))).unwrap();
        assert_eq!(info.size, 1024);
        assert_eq!(
            info.format,
            CaptureFormat::Pcap {
                order: ByteOrder::Little,
                precision: Precision::Micros,
            }
        );
    }

    #[test]
    fn short_file_is_not_a_capture() {
        let head = FileHead::new(3, &[0xd4, 0xc3, 0xb2]);
        let err = inspect(FakeSource(Ok(head))).unwrap_err();
        assert!(matches!(err, InspectError::TooShort(3)));
    }

    #[test]
    fn unknown_magic_is_a_format_error() {
        let head = FileHead::new(10, b"GIF89a");
        let err = inspect(FakeSource(Ok(head))).unwrap_err();
        assert!(matches!(
            err,
            InspectError::Format(DomainError::UnknownMagic(_))
        ));
    }

    #[test]
    fn source_errors_are_kept_as_the_cause() {
        let err = inspect(FakeSource(Err(io::ErrorKind::NotFound))).unwrap_err();
        let InspectError::Source(cause) = err else {
            panic!("expected a source error, got {err:?}");
        };
        assert_eq!(cause.kind(), io::ErrorKind::NotFound);
    }
}
