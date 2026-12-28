//! Encryption between two nodes, for RS-485 links and internet connections.
//!
//! This is separate from the signatures in the blockchain. The keys of a
//! session come from ML-KEM-768 and are thrown away with it, so recorded
//! traffic stays secret even if a node key leaks later. ML-DSA signatures of the
//! handshake show who is on the other side. Data is encrypted with
//! ChaCha20-Poly1305, which is fast on processors without AES instructions.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{MLDSA, PostQuantumSignature, signature_text};

/// What a session is used for. A handshake for one cannot be used for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    LocalLink,
    Internet,
}

impl Purpose {
    fn label(self) -> &'static str {
        match self {
            Purpose::LocalLink => "electro-share handshake 1: local link",
            Purpose::Internet => "electro-share handshake 1: internet",
        }
    }
}

/// First message of a handshake.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub from: String,
    pub to: String,
    /// ML-KEM public key, new for every handshake.
    #[serde(with = "signature_text")]
    kem_key: Vec<u8>,
    #[serde(with = "signature_text")]
    signature: Vec<u8>,
}

/// The answer to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloReply {
    #[serde(with = "signature_text")]
    ciphertext: Vec<u8>,
    #[serde(with = "signature_text")]
    signature: Vec<u8>,
}

/// A handshake that waits for the answer.
pub struct Pending {
    purpose: Purpose,
    hello: Hello,
    secret: DecapsulationKey,
}

pub type SessionId = [u8; 8];

/// The keys that two nodes share until one of them restarts.
pub struct Session {
    pub id: SessionId,
    seal: LessSafeKey,
    open: LessSafeKey,
}

// Length before each part, so that parts cannot be shifted.
fn hash(purpose: Purpose, step: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [purpose.label().as_bytes(), step.as_bytes()].iter().chain(parts) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

fn hello_hash(purpose: Purpose, hello: &Hello) -> [u8; 32] {
    hash(purpose, "hello", &[hello.from.as_bytes(), hello.to.as_bytes(), &hello.kem_key])
}

fn reply_hash(purpose: Purpose, hello: &Hello, ciphertext: &[u8]) -> [u8; 32] {
    hash(purpose, "reply", &[&hello_hash(purpose, hello), ciphertext])
}

/// Starts a handshake.
pub fn hello(purpose: Purpose, key: &MLDSA, to: &str) -> Pending {
    let secret = DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM keys can be generated");
    let public = secret.encapsulation_key().and_then(|key| Ok(key.key_bytes()?.as_ref().to_vec()));
    let mut hello = Hello {
        from: key.public_key_id.clone(),
        to: to.to_string(),
        kem_key: public.expect("ML-KEM keys have a public part"),
        signature: Vec::new(),
    };
    hello.signature = key.sign(&hello_hash(purpose, &hello));
    Pending { purpose, hello, secret }
}

/// Answers a handshake. `peer` is the key of the node that claims to send it.
/// Someone could repeat an old `Hello`, so nothing is certain before the first
/// message that `Session::open` accepts.
pub fn answer(
    purpose: Purpose,
    key: &MLDSA,
    peer: &MLDSA,
    hello: &Hello,
) -> Option<(HelloReply, Session)> {
    if hello.from != peer.public_key_id
        || hello.to != key.public_key_id
        || !peer.verify(&hello_hash(purpose, hello), &hello.signature)
    {
        return None;
    }
    let kem_key = EncapsulationKey::new(&ML_KEM_768, &hello.kem_key).ok()?;
    let (ciphertext, secret) = kem_key.encapsulate().ok()?;
    let ciphertext = ciphertext.as_ref().to_vec();
    let transcript = reply_hash(purpose, hello, &ciphertext);
    let reply = HelloReply {
        ciphertext,
        signature: key.sign(&transcript),
    };
    Some((reply, Session::new(purpose, secret.as_ref(), &transcript, false)?))
}

impl Pending {
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// None if the answer is not from the expected node or not for this
    /// handshake.
    pub fn finish(&self, peer: &MLDSA, reply: &HelloReply) -> Option<Session> {
        let transcript = reply_hash(self.purpose, &self.hello, &reply.ciphertext);
        if self.hello.to != peer.public_key_id || !peer.verify(&transcript, &reply.signature) {
            return None;
        }
        let secret = self.secret.decapsulate(Ciphertext::from(&reply.ciphertext[..])).ok()?;
        Session::new(self.purpose, secret.as_ref(), &transcript, true)
    }
}

impl Session {
    fn new(purpose: Purpose, secret: &[u8], transcript: &[u8], started: bool) -> Option<Self> {
        let key = |step: &str| {
            let bytes = hash(purpose, step, &[secret, transcript]);
            Some(LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &bytes).ok()?))
        };
        let (first, second) = (key("key of the first node")?, key("key of the second node")?);
        let (seal, open) = if started { (first, second) } else { (second, first) };
        Some(Session {
            id: transcript[..8].try_into().ok()?,
            seal,
            open,
        })
    }

    /// Encrypts data. `kind` and `number` together must never be used twice
    /// in a session, except to send exactly the same data again.
    pub fn seal(&self, kind: u8, number: u64, mut data: Vec<u8>) -> Vec<u8> {
        self.seal
            .seal_in_place_append_tag(nonce(kind, number), Aad::empty(), &mut data)
            .expect("messages are far below the size limit of the cipher");
        data
    }

    /// Decrypts data. None if it was changed or is not from the other node.
    /// The caller has to notice repeats by their number.
    pub fn open(&self, kind: u8, number: u64, mut data: Vec<u8>) -> Option<Vec<u8>> {
        let opened = self.open.open_in_place(nonce(kind, number), Aad::empty(), &mut data);
        let length = opened.ok()?.len();
        data.truncate(length);
        Some(data)
    }
}

fn nonce(kind: u8, number: u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[0] = kind;
    nonce[4..].copy_from_slice(&number.to_be_bytes());
    Nonce::assume_unique_for_key(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn sessions() -> (Session, Session) {
        let pending = hello(Purpose::Internet, &key("A"), "B");
        let (reply, b) = answer(Purpose::Internet, &key("B"), &key("A"), pending.hello()).unwrap();
        (pending.finish(&key("B"), &reply).unwrap(), b)
    }

    #[test]
    fn both_sides_understand_each_other_and_nobody_else() {
        let (a, b) = sessions();
        assert_eq!(a.id, b.id);
        let sealed = a.seal(1, 7, b"500 Wh".to_vec());
        assert!(!sealed.windows(6).any(|part| part == b"500 Wh"));
        assert_eq!(b.open(1, 7, sealed.clone()).unwrap(), b"500 Wh");
        let back = b.seal(1, 7, b"yes".to_vec());
        assert_eq!(a.open(1, 7, back).unwrap(), b"yes");

        assert!(b.open(1, 8, sealed.clone()).is_none(), "other number");
        assert!(b.open(2, 7, sealed.clone()).is_none(), "other kind");
        assert!(a.open(1, 7, sealed.clone()).is_none(), "sent back to its sender");
        assert!(sessions().1.open(1, 7, sealed.clone()).is_none(), "other session");
        let mut changed = sealed;
        changed[0] ^= 1;
        assert!(b.open(1, 7, changed).is_none());
    }

    #[test]
    fn refuses_impostors() {
        let purpose = Purpose::Internet;
        let pending = hello(purpose, &key("A"), "B");
        let good = pending.hello();
        assert!(answer(Purpose::LocalLink, &key("B"), &key("A"), good).is_none());
        assert!(answer(purpose, &key("C"), &key("A"), good).is_none(), "for someone else");
        assert!(answer(purpose, &key("B"), &key("C"), good).is_none(), "from someone else");
        let mut forged = hello(purpose, &key("C"), "B").hello().clone();
        forged.from = "A".to_string();
        assert!(answer(purpose, &key("B"), &key("A"), &forged).is_none());

        let (reply, _) = answer(purpose, &key("B"), &key("A"), good).unwrap();
        assert!(pending.finish(&key("C"), &reply).is_none());
        assert!(hello(purpose, &key("A"), "B").finish(&key("B"), &reply).is_none(), "old reply");
    }
}
