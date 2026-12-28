//! How messages are cut into frames, and found again in a noisy byte stream.
//!
//! ```text
//! E5 5A | version | kind | from (16) | to (16) | session (8) | number (8)
//!       | fragment (2) | fragments (2) | length (2) | data | CRC-32C (4)
//! ```
//! Numbers are big-endian. The CRC covers everything after the two start bytes.
//! It only finds transmission errors; encryption protects against people.

use crate::secure::SessionId;

const START: [u8; 2] = [0xE5, 0x5A];
const VERSION: u8 = 1;
const HEADER: usize = 58;
const CRC: usize = 4;
/// Most data in one frame. An error costs at most one frame.
pub const MAX_DATA: usize = 1024;
/// Longest node ID, because addresses have a fixed size.
pub const MAX_ID: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    HelloReply = 2,
    /// The first message of a new session, so that the other side knows that
    /// it works.
    Ready = 3,
    /// "I do not know this session", for example after a restart.
    NoSession = 4,
    Request = 5,
    Reply = 6,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        use Kind::*;
        [Hello, HelloReply, Ready, NoSession, Request, Reply]
            .into_iter()
            .find(|kind| *kind as u8 == byte)
    }
}

/// The address of a node: its ID, filled up with zeros.
pub type Address = [u8; MAX_ID];

pub fn address(id: &str) -> Address {
    let mut address = [0; MAX_ID];
    let length = id.len().min(MAX_ID);
    address[..length].copy_from_slice(&id.as_bytes()[..length]);
    address
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub from: Address,
    pub to: Address,
    pub session: SessionId,
    /// Which request this belongs to.
    pub number: u64,
    pub fragment: u16,
    pub fragments: u16,
    pub data: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.data.len() + CRC);
        bytes.extend(START);
        bytes.extend([VERSION, self.kind as u8]);
        bytes.extend(self.from);
        bytes.extend(self.to);
        bytes.extend(self.session);
        bytes.extend(self.number.to_be_bytes());
        bytes.extend(self.fragment.to_be_bytes());
        bytes.extend(self.fragments.to_be_bytes());
        bytes.extend((self.data.len() as u16).to_be_bytes());
        bytes.extend(&self.data);
        let crc = crc32c::crc32c(&bytes[START.len()..]);
        bytes.extend(crc.to_be_bytes());
        bytes
    }
}

/// Cuts a message into encoded frames. `frame` has everything but the data.
/// None if the message is too large.
pub fn split(frame: &Frame, data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let count = data.len().div_ceil(MAX_DATA).max(1);
    let fragments = u16::try_from(count).ok()?;
    let encode = |fragment: u16| {
        let start = usize::from(fragment) * MAX_DATA;
        let end = data.len().min(start + MAX_DATA);
        let frame = Frame {
            fragment,
            fragments,
            data: data[start..end].to_vec(),
            ..frame.clone()
        };
        frame.encode()
    };
    Some((0..fragments).map(encode).collect())
}

/// Finds frames in received bytes, skipping over anything damaged.
#[derive(Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    /// Bytes that were not part of a valid frame.
    pub skipped: u64,
}

impl Decoder {
    pub fn add(&mut self, bytes: &[u8]) {
        self.buffer.extend(bytes);
    }

    pub fn next_frame(&mut self) -> Option<Frame> {
        let mut position = 0;
        let mut found = None;
        while found.is_none() {
            let rest = &self.buffer[position..];
            match parse(rest) {
                Parsed::Frame(frame, length) => {
                    position += length;
                    found = Some(*frame);
                }
                Parsed::Incomplete => break,
                // The length may be what is damaged, so only one byte is skipped.
                Parsed::Invalid => {
                    let next = rest[1..].iter().position(|byte| *byte == START[0]);
                    let skipped = next.map_or(rest.len(), |next| next + 1);
                    self.skipped += skipped as u64;
                    position += skipped;
                }
            }
        }
        self.buffer.drain(..position);
        found
    }
}

enum Parsed {
    Frame(Box<Frame>, usize),
    Incomplete,
    Invalid,
}

fn parse(bytes: &[u8]) -> Parsed {
    // As early as possible, so that noise is not waited on.
    let expected = [START[0], START[1], VERSION];
    if bytes.iter().zip(expected).any(|(byte, expected)| *byte != expected) {
        return Parsed::Invalid;
    }
    if bytes.len() < HEADER {
        return Parsed::Incomplete;
    }
    let number = |start: usize| u16::from_be_bytes([bytes[start], bytes[start + 1]]);
    let length = usize::from(number(56));
    let (fragment, fragments) = (number(52), number(54));
    let Some(kind) = Kind::from_byte(bytes[3]) else {
        return Parsed::Invalid;
    };
    if length > MAX_DATA || fragment >= fragments {
        return Parsed::Invalid;
    }
    let end = HEADER + length;
    if bytes.len() < end + CRC {
        return Parsed::Incomplete;
    }
    if crc32c::crc32c(&bytes[START.len()..end]).to_be_bytes() != bytes[end..end + CRC] {
        return Parsed::Invalid;
    }
    fn part<const N: usize>(bytes: &[u8], start: usize) -> [u8; N] {
        bytes[start..start + N].try_into().expect("the length was checked")
    }
    let frame = Frame {
        kind,
        from: part(bytes, 4),
        to: part(bytes, 20),
        session: part(bytes, 36),
        number: u64::from_be_bytes(part(bytes, 44)),
        fragment,
        fragments,
        data: bytes[HEADER..end].to_vec(),
    };
    Parsed::Frame(Box::new(frame), end + CRC)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(number: u64) -> Frame {
        Frame {
            kind: Kind::Request,
            from: address("Node_001"),
            to: address("Node_002"),
            session: [7; 8],
            number,
            fragment: 0,
            fragments: 1,
            data: Vec::new(),
        }
    }

    fn decode(bytes: &[u8]) -> Vec<Frame> {
        let mut decoder = Decoder::default();
        decoder.add(bytes);
        std::iter::from_fn(|| decoder.next_frame()).collect()
    }

    #[test]
    fn messages_of_any_size_come_back() {
        for size in [0, 1, MAX_DATA, MAX_DATA + 1, 30_000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31) as u8).collect();
            let frames = split(&frame(5), &data).unwrap();
            assert_eq!(frames.len(), size.div_ceil(MAX_DATA).max(1));
            // Byte by byte, as a serial port may deliver them.
            let mut decoder = Decoder::default();
            let mut received = Vec::new();
            for byte in frames.concat() {
                decoder.add(&[byte]);
                while let Some(frame) = decoder.next_frame() {
                    assert_eq!(usize::from(frame.fragments), frames.len());
                    received.extend(frame.data);
                }
            }
            assert_eq!((received, decoder.skipped), (data, 0));
        }
        assert!(split(&frame(5), &vec![0; MAX_DATA * 70_000]).is_none());
    }

    #[test]
    fn damage_never_gets_through_and_costs_one_frame() {
        let mut damaged = frame(1);
        damaged.data = vec![0xE5; 40];
        let good = frame(2);
        let bytes = damaged.encode();
        for i in 0..bytes.len() {
            for bit in 0..8 {
                let mut bytes = bytes.clone();
                bytes[i] ^= 1 << bit;
                bytes.extend(good.encode());
                // A longer length waits for more data, which comes at some time.
                bytes.extend([0; HEADER + MAX_DATA]);
                assert_eq!(decode(&bytes), [good.clone()], "byte {i}, bit {bit}");
            }
        }
        // Bytes missing or added.
        let mut lossy = bytes.clone();
        lossy.remove(30);
        let noise = [0xE5, 0x5A, 1, 0xE5, 0x5A];
        let stream = [&noise[..], &lossy, &noise, &good.encode(), &noise].concat();
        assert_eq!(decode(&stream), [good]);
    }
}
