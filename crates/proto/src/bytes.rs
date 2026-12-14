use crate::ParseError;

pub fn need(buf: &[u8], len: usize, layer: &'static str) -> Result<(), ParseError> {
    if buf.len() < len {
        return Err(ParseError::Truncated {
            layer,
            need: len,
            got: buf.len(),
        });
    }
    Ok(())
}

pub fn be16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

pub fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    layer: &'static str,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], layer: &'static str) -> Self {
        Self { buf, pos: 0, layer }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        need(&self.buf[self.pos..], len, self.layer)?;
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, ParseError> {
        Ok(be16(self.take(2)?, 0))
    }

    pub fn u24(&mut self) -> Result<u32, ParseError> {
        let b = self.take(3)?;
        Ok(u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]))
    }

    pub fn u32(&mut self) -> Result<u32, ParseError> {
        Ok(be32(self.take(4)?, 0))
    }

    pub fn skip(&mut self, len: usize) -> Result<(), ParseError> {
        self.take(len).map(|_| ())
    }
}
