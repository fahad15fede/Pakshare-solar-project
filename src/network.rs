//! Signed messages and how they travel over TCP.
//!
//! One connection carries one request and one reply, each a single line of
//! JSON. JSON is for easy debugging and may be replaced by a binary format;
//! only `send` and `receive` depend on it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::crypto::{MLDSA, PostQuantumSignature, signature_text};

const MAX_MESSAGE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageType {
    /// A trade for the mempool. Answered with `Ack`.
    Transaction,
    /// A replacement leader asking to take over. Answered with `Promise`.
    NewRound,
    Promise,
    /// A leader's block. Answered with `Vote`.
    BlockProposal,
    Vote,
    /// An approved block with the votes that prove it. Answered with `Ack`.
    BlockCommit,
    /// A request for missing blocks. Answered with `SyncResponse`.
    SyncRequest,
    SyncResponse,
    Ack,
}

/// The signed envelope around everything sent between nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    #[serde(rename = "type")]
    pub message_type: MessageType,
    pub sender: String,
    // JSON text rather than nested JSON, so the exact signed bytes are kept.
    payload: String,
    #[serde(with = "signature_text")]
    signature: Vec<u8>,
}

impl Message {
    pub fn new<T: Serialize>(message_type: MessageType, payload: &T, key: &MLDSA) -> Self {
        let mut message = Message {
            message_type,
            sender: key.public_key_id.clone(),
            payload: serde_json::to_string(payload).expect("payloads always serialize to JSON"),
            signature: Vec::new(),
        };
        message.signature = key.sign(&message.signing_data());
        message
    }

    /// Whether this message was signed by the owner of `key`.
    pub fn verify(&self, key: &MLDSA) -> bool {
        self.sender == key.public_key_id && key.verify(&self.signing_data(), &self.signature)
    }

    /// The payload, or None if the message has another type or is malformed.
    pub fn read<T: DeserializeOwned>(&self, expected: MessageType) -> Option<T> {
        if self.message_type != expected {
            return None;
        }
        serde_json::from_str(&self.payload).ok()
    }

    // The type is included so a signed payload cannot be reused as another type.
    fn signing_data(&self) -> Vec<u8> {
        serde_json::to_vec(&(self.message_type, &self.sender, &self.payload))
            .expect("strings always serialize to JSON")
    }
}

/// Answer to a message that needs no other data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub accepted: bool,
    pub reason: Option<String>,
}

/// Sends a message and waits for the reply. The reply is not verified.
/// The reply may take longer than connecting, as the peer may have a large block
/// to check, while an offline peer should be noticed quickly.
pub fn request(
    addr: SocketAddr,
    message: &Message,
    connect_timeout: Duration,
    reply_timeout: Duration,
) -> io::Result<Message> {
    let stream = TcpStream::connect_timeout(&addr, connect_timeout)?;
    set_timeouts(&stream, reply_timeout)?;
    send(&stream, message)?;
    receive(&stream)
}

pub fn set_timeouts(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

pub fn send(mut writer: impl Write, message: &Message) -> io::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    writer.write_all(&line)
}

pub fn receive(reader: impl Read) -> io::Result<Message> {
    let mut line = Vec::new();
    BufReader::new(reader.take(MAX_MESSAGE_BYTES)).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        let reason = "message is incomplete or too large";
        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
    }
    Ok(serde_json::from_slice(&line)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack() -> Ack {
        Ack {
            accepted: true,
            reason: None,
        }
    }

    #[test]
    fn message_survives_sending() {
        let key = MLDSA::new("A".to_string());
        let mut bytes = Vec::new();
        send(&mut bytes, &Message::new(MessageType::Ack, &ack(), &key)).unwrap();

        let received = receive(bytes.as_slice()).unwrap();
        assert!(received.verify(&key));
        assert_eq!(received.read(MessageType::Ack), Some(ack()));
        assert_eq!(received.read::<Ack>(MessageType::Vote), None);
    }

    #[test]
    fn detects_changed_message() {
        let key = MLDSA::new("A".to_string());
        let message = Message::new(MessageType::Ack, &ack(), &key);

        let mut changed = message.clone();
        changed.payload = changed.payload.replace("true", "false");
        assert!(!changed.verify(&key));

        let mut changed = message.clone();
        changed.message_type = MessageType::Vote;
        assert!(!changed.verify(&key));

        let mut changed = message.clone();
        changed.sender = "B".to_string();
        assert!(!changed.verify(&MLDSA::new("B".to_string())));

        assert!(!message.verify(&MLDSA::new("B".to_string())));
    }

    #[test]
    fn rejects_incomplete_or_invalid_data() {
        assert!(receive(&b"{\"type\":\"ACK\""[..]).is_err());
        assert!(receive(&b"not json\n"[..]).is_err());
        assert!(receive(&b""[..]).is_err());
    }
}
