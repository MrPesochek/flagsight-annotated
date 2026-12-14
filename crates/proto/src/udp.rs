use crate::ParseError;
use crate::bytes::{be16, need};

#[derive(Debug, Clone, Copy)]
pub struct UdpDatagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Self, ParseError> {
        need(buf, 8, "udp")?;
        let len = usize::from(be16(buf, 4)).clamp(8, buf.len());
        Ok(Self {
            src_port: be16(buf, 0),
            dst_port: be16(buf, 2),
            payload: &buf[8..len],
        })
    }
}
