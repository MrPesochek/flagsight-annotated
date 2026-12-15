use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use flagsight_application::{CaptureSource, FileHead};
use thiserror::Error;

const HEAD_LEN: u64 = 4;

/// Errors of the filesystem adapter.
#[derive(Debug, Error)]
pub enum FsError {
    /// The file could not be opened.
    #[error("cannot open {}", path.display())]
    Open {
        /// Path of the file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The file was opened but reading it failed.
    #[error("cannot read {}", path.display())]
    Read {
        /// Path of the file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

/// Reads capture files from the local filesystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsCaptures;

impl CaptureSource for FsCaptures {
    type Error = FsError;

    fn head(&self, path: &Path) -> Result<FileHead, FsError> {
        let file = File::open(path).map_err(|source| FsError::Open {
            path: path.to_path_buf(),
            source,
        })?;
        let read_error = |source| FsError::Read {
            path: path.to_path_buf(),
            source,
        };
        let size = file.metadata().map_err(read_error)?.len();
        let mut start = Vec::new();
        file.take(HEAD_LEN)
            .read_to_end(&mut start)
            .map_err(read_error)?;
        Ok(FileHead::new(size, &start))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!("flagsight-{}-{name}", std::process::id()));
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn reads_size_and_magic() {
        let path = temp_file("head", &[0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00]);
        let head = FsCaptures.head(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(head.size(), 6);
        assert_eq!(head.magic(), Some([0x0a, 0x0d, 0x0d, 0x0a]));
    }

    #[test]
    fn empty_file_has_no_magic() {
        let path = temp_file("empty", &[]);
        let head = FsCaptures.head(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(head.size(), 0);
        assert_eq!(head.magic(), None);
    }

    #[test]
    fn missing_file_is_an_open_error() {
        let err = FsCaptures
            .head(Path::new("/no/such/dump.pcap"))
            .unwrap_err();
        assert!(matches!(err, FsError::Open { .. }));
        assert_eq!(err.to_string(), "cannot open /no/such/dump.pcap");
    }
}
