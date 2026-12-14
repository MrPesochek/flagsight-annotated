use std::borrow::Cow;
use std::io::Read;

use flate2::read::{GzDecoder, ZlibDecoder};

use crate::ParseError;

const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];
const MAX_DECODED_BODY: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub version: &'a str,
    pub headers: Vec<Header<'a>>,
    pub body: Cow<'a, [u8]>,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse<'a> {
    pub version: &'a str,
    pub status: u16,
    pub reason: &'a str,
    pub headers: Vec<Header<'a>>,
    pub body: Cow<'a, [u8]>,
    pub complete: bool,
}

pub fn looks_like_request(buf: &[u8]) -> bool {
    METHODS
        .iter()
        .any(|m| buf.len() > m.len() && buf.starts_with(m.as_bytes()) && buf[m.len()] == b' ')
}

pub fn looks_like_response(buf: &[u8]) -> bool {
    buf.starts_with(b"HTTP/1.")
}

pub fn find_header<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value)
}

impl<'a> HttpRequest<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), ParseError> {
        let (head, body_start) = split_head(buf)?;
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default();
        let mut parts = start.splitn(3, ' ');
        let method = parts.next().unwrap_or_default();
        let target = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();
        if !METHODS.contains(&method) || target.is_empty() || !version.starts_with("HTTP/") {
            return Err(ParseError::malformed("http", "bad request line"));
        }
        let headers = parse_headers(lines)?;

        let rest = &buf[body_start..];
        let (body, used, complete) = if is_chunked(&headers) {
            decode_chunked(rest)
        } else {
            let len = content_length(&headers).unwrap_or(0);
            take_body(rest, len)
        };

        Ok((
            Self {
                method,
                target,
                version,
                headers,
                body,
                complete,
            },
            body_start + used,
        ))
    }

    pub fn header(&self, name: &str) -> Option<&'a str> {
        find_header(&self.headers, name)
    }

    pub fn path(&self) -> &'a str {
        self.target.split(['?', '#']).next().unwrap_or(self.target)
    }

    pub fn query(&self) -> Option<&'a str> {
        self.target
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
    }
}

impl<'a> HttpResponse<'a> {
    pub fn parse(buf: &'a [u8], request_method: Option<&str>) -> Result<(Self, usize), ParseError> {
        let (head, body_start) = split_head(buf)?;
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default();
        let mut parts = start.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(ParseError::malformed("http", "bad status code"))?;
        let reason = parts.next().unwrap_or_default();
        if !version.starts_with("HTTP/") {
            return Err(ParseError::malformed("http", "bad status line"));
        }
        let headers = parse_headers(lines)?;

        let rest = &buf[body_start..];
        let no_body = request_method == Some("HEAD")
            || (100..200).contains(&status)
            || status == 204
            || status == 304;
        let (body, used, complete) = if no_body {
            (Cow::Borrowed(&rest[..0]), 0, true)
        } else if is_chunked(&headers) {
            decode_chunked(rest)
        } else if let Some(len) = content_length(&headers) {
            take_body(rest, len)
        } else {
            (Cow::Borrowed(rest), rest.len(), true)
        };

        Ok((
            Self {
                version,
                status,
                reason,
                headers,
                body,
                complete,
            },
            body_start + used,
        ))
    }

    pub fn header(&self, name: &str) -> Option<&'a str> {
        find_header(&self.headers, name)
    }

    pub fn decoded_body(&self) -> Cow<'_, [u8]> {
        let encoding = self.header("content-encoding").unwrap_or_default();
        let decoded = if encoding.eq_ignore_ascii_case("gzip") {
            read_limited(GzDecoder::new(&self.body[..]))
        } else if encoding.eq_ignore_ascii_case("deflate") {
            read_limited(ZlibDecoder::new(&self.body[..]))
        } else {
            None
        };
        match decoded {
            Some(bytes) => Cow::Owned(bytes),
            None => Cow::Borrowed(&self.body[..]),
        }
    }
}

fn read_limited(reader: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(MAX_DECODED_BODY).read_to_end(&mut out).ok()?;
    Some(out)
}

fn split_head(buf: &[u8]) -> Result<(&str, usize), ParseError> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ParseError::Truncated {
            layer: "http",
            need: buf.len() + 1,
            got: buf.len(),
        })?;
    let head = std::str::from_utf8(&buf[..end])
        .map_err(|_| ParseError::malformed("http", "head is not utf-8"))?;
    Ok((head, end + 4))
}

fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Vec<Header<'a>>, ParseError> {
    lines
        .map(|line| {
            line.split_once(':')
                .map(|(name, value)| Header {
                    name: name.trim(),
                    value: value.trim(),
                })
                .ok_or(ParseError::malformed("http", "header without colon"))
        })
        .collect()
}

fn is_chunked(headers: &[Header<'_>]) -> bool {
    find_header(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

fn content_length(headers: &[Header<'_>]) -> Option<usize> {
    find_header(headers, "content-length").and_then(|v| v.parse().ok())
}

fn take_body(rest: &[u8], len: usize) -> (Cow<'_, [u8]>, usize, bool) {
    let used = len.min(rest.len());
    (Cow::Borrowed(&rest[..used]), used, used == len)
}

fn decode_chunked(rest: &[u8]) -> (Cow<'_, [u8]>, usize, bool) {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_len) = rest[pos..].windows(2).position(|w| w == b"\r\n") else {
            return (Cow::Owned(out), rest.len(), false);
        };
        let line = String::from_utf8_lossy(&rest[pos..pos + line_len]);
        let size_hex = line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return (Cow::Owned(out), rest.len(), false);
        };
        pos += line_len + 2;
        if size == 0 {
            let trailers = &rest[pos..];
            let trailer_end = if trailers.starts_with(b"\r\n") {
                pos + 2
            } else {
                trailers
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map_or(rest.len(), |i| pos + i + 4)
            };
            return (Cow::Owned(out), trailer_end, true);
        }
        let end = pos.saturating_add(size).min(rest.len());
        out.extend_from_slice(&rest[pos..end]);
        if end - pos < size {
            return (Cow::Owned(out), rest.len(), false);
        }
        pos = (end + 2).min(rest.len());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn parses_request_with_body_and_keeps_header_case() {
        let raw = b"POST /api/login?next=%2F HTTP/1.1\r\nHost: x\r\nX-Custom: 1\r\nContent-Length: 5\r\n\r\nhelloGET";
        let (req, used) = HttpRequest::parse(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path(), "/api/login");
        assert_eq!(req.query(), Some("next=%2F"));
        assert_eq!(req.headers[1].name, "X-Custom");
        assert_eq!(req.header("content-length"), Some("5"));
        assert_eq!(&req.body[..], b"hello");
        assert!(matches!(req.body, Cow::Borrowed(_)));
        assert_eq!(&raw[used..], b"GET");
    }

    #[test]
    fn chunked_body_is_owned() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nFLAG\r\n3\r\n{x}\r\n0\r\n\r\n";
        let (resp, used) = HttpResponse::parse(raw, Some("GET")).unwrap();
        assert_eq!(&resp.body[..], b"FLAG{x}");
        assert!(matches!(resp.body, Cow::Owned(_)));
        assert!(resp.complete);
        assert_eq!(used, raw.len());
    }

    #[test]
    fn gzip_body_is_decoded() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"secret FLAG").unwrap();
        let gz = enc.finish().unwrap();
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        raw.extend_from_slice(&gz);
        let (resp, _) = HttpResponse::parse(&raw, None).unwrap();
        assert_eq!(&resp.decoded_body()[..], b"secret FLAG");
    }

    #[test]
    fn head_response_has_no_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        let (resp, used) = HttpResponse::parse(raw, Some("HEAD")).unwrap();
        assert!(resp.body.is_empty());
        assert_eq!(used, raw.len());
    }

    #[test]
    fn huge_chunk_size_does_not_overflow() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc";
        let (resp, _) = HttpResponse::parse(raw, None).unwrap();
        assert!(!resp.complete);
        assert_eq!(&resp.body[..], b"abc");
    }

    #[test]
    fn chunked_trailers_are_skipped() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nX-Sum: 1\r\n\r\nHTTP/1.1";
        let (resp, used) = HttpResponse::parse(raw, None).unwrap();
        assert_eq!(&resp.body[..], b"A");
        assert_eq!(&raw[used..], b"HTTP/1.1");
    }

    #[test]
    fn rejects_non_http() {
        assert!(HttpRequest::parse(b"\x16\x03\x01 binary\r\n\r\n").is_err());
        assert!(!looks_like_request(b"GETX /"));
        assert!(looks_like_request(b"GET / HTTP/1.1"));
    }
}
