use md5::{Digest, Md5};

use crate::ParseError;
use crate::bytes::Reader;

const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_ALPN: u16 = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u16,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
}

pub fn looks_like_tls(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == CONTENT_HANDSHAKE && buf[1] == 3 && buf[2] <= 4
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

impl ClientHello {
    pub fn parse(buf: &[u8]) -> Result<Self, ParseError> {
        let mut rec = Reader::new(buf, "tls");
        if rec.u8()? != CONTENT_HANDSHAKE {
            return Err(ParseError::malformed("tls", "not a handshake record"));
        }
        rec.skip(2)?;
        let record_len = usize::from(rec.u16()?);
        let body = rec.take(record_len.min(rec.remaining()))?;

        let mut hs = Reader::new(body, "tls");
        if hs.u8()? != HANDSHAKE_CLIENT_HELLO {
            return Err(ParseError::malformed("tls", "not a client hello"));
        }
        hs.u24()?;
        let mut hello = Self {
            version: hs.u16()?,
            ..Self::default()
        };
        hs.skip(32)?;
        let session_len = usize::from(hs.u8()?);
        hs.skip(session_len)?;

        let ciphers_len = usize::from(hs.u16()?);
        let mut ciphers = Reader::new(hs.take(ciphers_len)?, "tls");
        while ciphers.remaining() >= 2 {
            hello.ciphers.push(ciphers.u16()?);
        }
        let compression_len = usize::from(hs.u8()?);
        hs.skip(compression_len)?;

        if hs.remaining() < 2 {
            return Ok(hello);
        }
        let ext_len = usize::from(hs.u16()?);
        let mut exts = Reader::new(hs.take(ext_len.min(hs.remaining()))?, "tls");
        while exts.remaining() >= 4 {
            let kind = exts.u16()?;
            let len = usize::from(exts.u16()?);
            let data = exts.take(len)?;
            hello.extensions.push(kind);
            hello.read_extension(kind, data)?;
        }
        Ok(hello)
    }

    fn read_extension(&mut self, kind: u16, data: &[u8]) -> Result<(), ParseError> {
        let mut r = Reader::new(data, "tls");
        match kind {
            EXT_SERVER_NAME => {
                r.u16()?;
                if r.u8()? == 0 {
                    let len = usize::from(r.u16()?);
                    self.sni = Some(String::from_utf8_lossy(r.take(len)?).into_owned());
                }
            }
            EXT_SUPPORTED_GROUPS => {
                let len = usize::from(r.u16()?);
                let mut list = Reader::new(r.take(len)?, "tls");
                while list.remaining() >= 2 {
                    self.groups.push(list.u16()?);
                }
            }
            EXT_EC_POINT_FORMATS => {
                let len = usize::from(r.u8()?);
                self.point_formats = r.take(len)?.to_vec();
            }
            EXT_ALPN => {
                let len = usize::from(r.u16()?);
                let mut list = Reader::new(r.take(len)?, "tls");
                while list.remaining() > 0 {
                    let n = usize::from(list.u8()?);
                    self.alpn
                        .push(String::from_utf8_lossy(list.take(n)?).into_owned());
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn ja3_string(&self) -> String {
        fn join<T: ToString + Copy>(items: &[T], skip: impl Fn(T) -> bool) -> String {
            items
                .iter()
                .copied()
                .filter(|&v| !skip(v))
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join("-")
        }
        format!(
            "{},{},{},{},{}",
            self.version,
            join(&self.ciphers, is_grease),
            join(&self.extensions, is_grease),
            join(&self.groups, is_grease),
            join(&self.point_formats, |_| false),
        )
    }

    pub fn ja3(&self) -> String {
        let digest = Md5::digest(self.ja3_string().as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello() -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x0a, 0x0a, 0, 0]);
        let host = b"svc.team1.ctf";
        let sni_list_len = (host.len() + 3) as u16;
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni_list_len + 2).to_be_bytes());
        ext.extend_from_slice(&sni_list_len.to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
        ext.extend_from_slice(&[0, 10, 0, 6, 0, 4, 0, 29, 0, 23]);
        ext.extend_from_slice(&[0, 11, 0, 2, 1, 0]);

        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0, 6, 0x1a, 0x1a, 0x13, 0x01, 0xc0, 0x2f]);
        hello.extend_from_slice(&[1, 0]);
        hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hello.extend_from_slice(&ext);

        let mut hs = vec![HANDSHAKE_CLIENT_HELLO, 0];
        hs.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        hs.extend_from_slice(&hello);

        let mut rec = vec![CONTENT_HANDSHAKE, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_and_builds_ja3_without_grease() {
        let buf = client_hello();
        assert!(looks_like_tls(&buf));
        let hello = ClientHello::parse(&buf).unwrap();
        assert_eq!(hello.sni.as_deref(), Some("svc.team1.ctf"));
        assert_eq!(hello.ja3_string(), "771,4865-49199,0-10-11,29-23,0");
        assert_eq!(hello.ja3().len(), 32);
    }

    #[test]
    fn grease_detection() {
        assert!(is_grease(0x1a1a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x0a1a));
    }
}
