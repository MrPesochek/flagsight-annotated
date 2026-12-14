use std::collections::BTreeMap;

const MAX_PENDING_SEGMENTS: usize = 1024;

#[derive(Debug, Clone)]
pub struct Reassembler {
    isn: Option<u32>,
    base: Option<u32>,
    data: Vec<u8>,
    pending: BTreeMap<usize, Vec<u8>>,
    limit: usize,
    pub truncated: bool,
    pub gaps: u32,
}

impl Reassembler {
    pub fn new(limit: usize) -> Self {
        Self {
            isn: None,
            base: None,
            data: Vec::new(),
            pending: BTreeMap::new(),
            limit,
            truncated: false,
            gaps: 0,
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn has_base(&self) -> bool {
        self.base.is_some()
    }

    pub fn isn(&self) -> Option<u32> {
        self.isn
    }

    pub fn set_isn(&mut self, isn: u32) {
        if self.base.is_none() {
            self.isn = Some(isn);
            self.base = Some(isn.wrapping_add(1));
        }
    }

    pub fn push(&mut self, seq: u32, payload: &[u8]) -> usize {
        if payload.is_empty() || self.truncated {
            return 0;
        }
        let base = *self.base.get_or_insert(seq);
        let mut payload = payload;
        let mut offset = seq.wrapping_sub(base);
        if offset > u32::MAX / 2 {
            let behind = base.wrapping_sub(seq) as usize;
            if behind >= payload.len() {
                return 0;
            }
            payload = &payload[behind..];
            offset = 0;
        }
        let offset = offset as usize;

        let before = self.data.len();
        if offset <= self.data.len() {
            self.append_at(offset, payload);
            self.drain_pending();
        } else if self.pending.len() < MAX_PENDING_SEGMENTS {
            self.pending
                .entry(offset)
                .or_insert_with(|| payload.to_vec());
        } else {
            self.truncated = true;
        }
        self.data.len() - before
    }

    pub fn flush(&mut self) -> usize {
        let before = self.data.len();
        while let Some((offset, segment)) = self.pending.pop_first() {
            if offset > self.data.len() {
                self.gaps += 1;
                self.append(&segment);
            } else {
                self.append_at(offset, &segment);
            }
        }
        self.data.len() - before
    }

    fn drain_pending(&mut self) {
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() > self.data.len() {
                break;
            }
            let (offset, segment) = entry.remove_entry();
            self.append_at(offset, &segment);
        }
    }

    fn append_at(&mut self, offset: usize, payload: &[u8]) {
        let overlap = self.data.len() - offset;
        if overlap < payload.len() {
            self.append(&payload[overlap..]);
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        let room = self.limit.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_segments_after_syn() {
        let mut r = Reassembler::new(1024);
        r.set_isn(1000);
        assert_eq!(r.push(1001, b"GET "), 4);
        assert_eq!(r.push(1005, b"/flag"), 5);
        assert_eq!(r.data(), b"GET /flag");
    }

    #[test]
    fn out_of_order_segment_waits_for_gap() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        assert_eq!(r.push(6, b"world"), 0);
        assert_eq!(r.push(1, b"hello"), 10);
        assert_eq!(r.data(), b"helloworld");
    }

    #[test]
    fn retransmits_and_overlaps_are_ignored() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        r.push(1, b"abcd");
        assert_eq!(r.push(1, b"abcd"), 0);
        assert_eq!(r.push(3, b"cdef"), 2);
        assert_eq!(r.data(), b"abcdef");
    }

    #[test]
    fn sequence_wraparound() {
        let mut r = Reassembler::new(1024);
        r.set_isn(u32::MAX - 2);
        r.push(u32::MAX - 1, b"ab");
        r.push(0, b"cd");
        assert_eq!(r.data(), b"abcd");
    }

    #[test]
    fn midstream_start_and_old_retransmit() {
        let mut r = Reassembler::new(1024);
        r.push(500, b"xyz");
        assert_eq!(r.push(498, b"01xyz!"), 1);
        assert_eq!(r.data(), b"xyz!");
    }

    #[test]
    fn limit_truncates() {
        let mut r = Reassembler::new(4);
        r.push(0, b"abcdef");
        assert_eq!(r.data(), b"abcd");
        assert!(r.truncated);
    }

    #[test]
    fn nothing_is_buffered_after_limit() {
        let mut r = Reassembler::new(2);
        r.set_isn(0);
        r.push(1, b"abc");
        assert_eq!(r.push(10, b"zz"), 0);
        assert_eq!(r.flush(), 0);
        assert_eq!(r.gaps, 0);
    }

    #[test]
    fn flush_appends_after_gap() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        r.push(1, b"ab");
        r.push(10, b"zz");
        assert_eq!(r.flush(), 2);
        assert_eq!(r.gaps, 1);
        assert_eq!(r.data(), b"abzz");
    }
}
