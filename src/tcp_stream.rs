//! Rebuild the data of one direction of a TCP connection.

use std::collections::HashMap;

/// Half of the TCP sequence space. A sequence that is this far or more
/// after the next expected byte counts as being after it.
const HALF_SEQUENCE: u32 = 1 << 31;

/// How many segments can wait for a gap before the missing bytes count as
/// lost.
pub const MAX_PENDING_SEGMENTS: usize = 16;

/// Join the TCP segments of one direction in sequence order.
///
/// A game packet can be split across two or more TCP segments, and one
/// segment can hold several game packets. The stream keeps the bytes that
/// are not parsed yet, so the next segment completes them.
#[derive(Debug, Default)]
pub struct TcpStream {
    next_sequence: Option<u32>,
    first_sequence: Option<u32>,
    buffer: Vec<u8>,
    pending: HashMap<u32, Vec<u8>>,
}

impl TcpStream {
    /// Start an empty stream. The sequence of the first segment added is
    /// the start of the stream.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start an empty stream whose first data byte has this sequence
    /// number, known from the SYN of the connection.
    #[must_use]
    pub fn starting_at(sequence: u32) -> Self {
        Self {
            next_sequence: Some(sequence),
            first_sequence: Some(sequence),
            ..Self::default()
        }
    }

    /// The sequence number of the first data byte of the stream.
    #[must_use]
    pub fn first_sequence(&self) -> Option<u32> {
        self.first_sequence
    }

    /// The bytes joined in order that are not taken yet.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }

    /// Some segments wait for the bytes of a gap.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Append the new bytes of a TCP segment to the stream.
    ///
    /// A retransmitted segment adds only the bytes that are not in the
    /// stream yet. A segment after a gap (it arrived before an earlier one)
    /// waits until the gap is filled. When more than
    /// [`MAX_PENDING_SEGMENTS`] segments wait, the missing bytes count as
    /// lost: the stream drops its bytes and starts again at the first
    /// waiting segment.
    pub fn add(&mut self, sequence: u32, payload: &[u8]) {
        let next = *self.next_sequence.get_or_insert(sequence);
        self.first_sequence.get_or_insert(sequence);

        if next.wrapping_sub(sequence) >= HALF_SEQUENCE {
            let waiting = self.pending.entry(sequence).or_default();
            if payload.len() > waiting.len() {
                *waiting = payload.to_vec();
            }
            if self.pending.len() > MAX_PENDING_SEGMENTS {
                self.skip_gap();
            }
            return;
        }

        self.append(sequence, payload);
        self.add_pending();
    }

    /// Take the first bytes of the stream, or all of them when there are
    /// fewer.
    pub fn pop(&mut self, size: usize) -> Vec<u8> {
        let size = size.min(self.buffer.len());
        self.buffer.drain(..size).collect()
    }

    /// Count how many bytes of the stream are before the sequence number.
    /// A value of [`HALF_SEQUENCE`] or more means that the sequence is after
    /// the next expected byte.
    fn distance(&self, sequence: u32) -> u32 {
        self.next_sequence
            .unwrap_or(sequence)
            .wrapping_sub(sequence)
    }

    /// Append the bytes of a segment that starts at or before the next
    /// expected byte.
    fn append(&mut self, sequence: u32, payload: &[u8]) {
        let offset = self.distance(sequence) as usize;
        if offset >= payload.len() {
            return;
        }

        self.buffer.extend_from_slice(&payload[offset..]);
        // A TCP segment is far shorter than the sequence space.
        #[allow(clippy::cast_possible_truncation)]
        let length = payload.len() as u32;
        self.next_sequence = Some(sequence.wrapping_add(length));
    }

    /// Append the waiting segments that the stream reached.
    fn add_pending(&mut self) {
        while let Some(sequence) = self
            .pending
            .keys()
            .copied()
            .find(|&sequence| self.distance(sequence) < HALF_SEQUENCE)
        {
            if let Some(payload) = self.pending.remove(&sequence) {
                self.append(sequence, &payload);
            }
        }
    }

    /// Drop the bytes before a gap that was not filled and start again at
    /// the first waiting segment.
    fn skip_gap(&mut self) {
        self.buffer.clear();
        let start = self.next_sequence.unwrap_or_default();
        self.next_sequence = self
            .pending
            .keys()
            .copied()
            .min_by_key(|&sequence| sequence.wrapping_sub(start));
        self.add_pending();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream_with(segments: &[(u32, &[u8])]) -> TcpStream {
        let mut stream = TcpStream::new();
        for &(sequence, payload) in segments {
            stream.add(sequence, payload);
        }
        stream
    }

    #[test]
    fn new_stream_is_empty() {
        let stream = TcpStream::new();

        assert_eq!(stream.next_sequence, None);
        assert_eq!(stream.first_sequence(), None);
        assert_eq!(stream.buffer(), b"");
        assert!(!stream.has_pending());
    }

    #[test]
    fn starting_at_a_known_sequence() {
        let mut stream = TcpStream::starting_at(101);

        stream.add(103, b"\x03");
        stream.add(101, b"\x01\x02");

        assert_eq!(stream.buffer(), b"\x01\x02\x03");
        assert_eq!(stream.next_sequence, Some(104));
        assert_eq!(stream.first_sequence(), Some(101));
    }

    #[test]
    fn add_in_order() {
        let stream = stream_with(&[(100, b"\x01\x02"), (102, b"\x03")]);

        assert_eq!(stream.buffer(), b"\x01\x02\x03");
        assert_eq!(stream.next_sequence, Some(103));
        assert_eq!(stream.first_sequence(), Some(100));
    }

    #[test]
    fn add_skips_a_retransmit() {
        let stream = stream_with(&[(100, b"\x01\x02"), (100, b"\x01\x02")]);

        assert_eq!(stream.buffer(), b"\x01\x02");
        assert_eq!(stream.next_sequence, Some(102));
    }

    #[test]
    fn add_a_retransmit_with_new_bytes() {
        let stream = stream_with(&[(100, b"\x01\x02"), (101, b"\x02\x03\x04")]);

        assert_eq!(stream.buffer(), b"\x01\x02\x03\x04");
        assert_eq!(stream.next_sequence, Some(104));
    }

    #[test]
    fn add_after_a_gap_waits() {
        let stream = stream_with(&[(100, b"\x01\x02"), (200, b"\x09")]);

        assert_eq!(stream.buffer(), b"\x01\x02");
        assert_eq!(stream.next_sequence, Some(102));
        assert_eq!(stream.pending, HashMap::from([(200, b"\x09".to_vec())]));
    }

    #[test]
    fn add_out_of_order_fills_the_gap() {
        // The order of a live capture: the segment at 5882 arrives late.
        let stream = stream_with(&[
            (5875, &[1; 7]),
            (5973, &[3; 54]),
            (6027, &[4; 12]),
            (5882, &[2; 91]),
        ]);

        let expected = [[1; 7].as_slice(), &[2; 91], &[3; 54], &[4; 12]].concat();
        assert_eq!(stream.buffer(), expected);
        assert_eq!(stream.next_sequence, Some(6039));
        assert!(!stream.has_pending());
    }

    #[test]
    fn add_pending_keeps_the_longer_segment() {
        let stream = stream_with(&[
            (100, b"\x01"),
            (110, b"\x05\x06"),
            (110, b"\x05"),
            (101, &[2; 9]),
        ]);

        let expected = [b"\x01".as_slice(), &[2; 9], b"\x05\x06"].concat();
        assert_eq!(stream.buffer(), expected);
        assert!(!stream.has_pending());
    }

    #[test]
    fn add_pending_overlap() {
        let stream = stream_with(&[(100, b"\x01"), (103, b"\x04\x05"), (101, b"\x02\x03\x04")]);

        assert_eq!(stream.buffer(), b"\x01\x02\x03\x04\x05");
        assert_eq!(stream.next_sequence, Some(105));
    }

    #[test]
    fn add_a_gap_not_filled_starts_again() {
        let mut stream = stream_with(&[(100, b"\x01\x02")]);

        // The bytes from 102 to 199 never arrive.
        for index in 0..=MAX_PENDING_SEGMENTS {
            let byte = u8::try_from(index).expect("a small index");
            let sequence = 300 - 10 * u32::from(byte);
            stream.add(sequence, &[byte; 10]);
        }

        let expected: Vec<u8> = (0..=MAX_PENDING_SEGMENTS)
            .rev()
            .flat_map(|index| [u8::try_from(index).expect("a small index"); 10])
            .collect();
        assert_eq!(stream.buffer(), expected);
        assert_eq!(stream.next_sequence, Some(310));
        assert!(!stream.has_pending());
    }

    #[test]
    fn add_when_the_sequence_wraps() {
        let stream = stream_with(&[(u32::MAX, b"\x01\x02"), (1, b"\x03")]);

        assert_eq!(stream.buffer(), b"\x01\x02\x03");
        assert_eq!(stream.next_sequence, Some(2));
    }

    #[test]
    fn pop() {
        let mut stream = stream_with(&[(0, b"\x01\x02\x03")]);

        assert_eq!(stream.pop(2), b"\x01\x02");
        assert_eq!(stream.buffer(), b"\x03");
        assert_eq!(stream.pop(5), b"\x03");
        assert_eq!(stream.buffer(), b"");
    }
}
