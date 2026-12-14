use crate::ParseError;
use crate::bytes::need;

#[derive(Debug, Clone, Copy)]
pub struct IcmpMessage<'a> {
    pub kind: u8,
    pub code: u8,
    pub payload: &'a [u8],
}

impl<'a> IcmpMessage<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 8, "icmp")?;
        Ok(Self {
            kind: buf[0],
            code: buf[1],
            payload: &buf[8..],
        })
    }

    pub fn describe(&self, v6: bool) -> &'static str {
        match (v6, self.kind) {
            (false, 0) | (true, 129) => "echo-reply",
            (false, 8) | (true, 128) => "echo-request",
            (false, 3) | (true, 1) => "unreachable",
            (false, 11) | (true, 3) => "time-exceeded",
            (true, 135) => "neighbor-solicit",
            (true, 136) => "neighbor-advert",
            _ => "other",
        }
    }
}
