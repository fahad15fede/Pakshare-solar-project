//! The only place that knows about the signature algorithm.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ParsedPublicKey, PqdsaKeyPair,
    PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
};

// ML-DSA-44 (FIPS 204) has the smallest signatures: 2420 bytes, with public
// keys of 1312 bytes. To change the security level, change both lines.
const SIGNING: &PqdsaSigningAlgorithm = &ML_DSA_44_SIGNING;
const VERIFYING: &PqdsaVerificationAlgorithm = &ML_DSA_44;

pub trait PostQuantumSignature {
    /// Panics if this is only a public key.
    fn sign(&self, message: &[u8]) -> Vec<u8>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

/// Writes a signature as base64 text. The default, a JSON list of numbers, is
/// almost three times as large and slow enough to hold up consensus.
/// Use with `#[serde(with = "signature_text")]`.
pub mod signature_text {
    use base64::prelude::{BASE64_STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    // Binary formats such as CBOR hold the plain bytes instead.
    struct Bytes;

    impl serde::de::Visitor<'_> for Bytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "bytes")
        }

        fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Vec<u8>, E> {
            Ok(bytes.to_vec())
        }
    }

    pub fn serialize<S: Serializer>(signature: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if !serializer.is_human_readable() {
            return serializer.serialize_bytes(signature);
        }
        serializer.serialize_str(&BASE64_STANDARD.encode(signature))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        if !deserializer.is_human_readable() {
            return deserializer.deserialize_byte_buf(Bytes);
        }
        let text = String::deserialize(deserializer)?;
        BASE64_STANDARD.decode(text).map_err(D::Error::custom)
    }

    /// A signature on its own, for example in a list.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
    pub struct Signature(#[serde(with = "super::signature_text")] pub Vec<u8>);

    /// The same for a signature that may be missing.
    pub mod optional {
        use super::*;

        pub fn serialize<S: Serializer>(
            signature: &Option<Vec<u8>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match signature {
                Some(signature) => serializer.serialize_some(&Signature(signature.clone())),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Ok(Option::<Signature>::deserialize(deserializer)?.map(|signature| signature.0))
        }
    }
}

#[derive(Debug)]
pub struct KeyError {
    path: PathBuf,
    reason: String,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key file {}: {}", self.path.display(), self.reason)
    }
}

impl std::error::Error for KeyError {}

/// The ML-DSA key of a node. Can always verify, and can sign
/// if it includes the private key.
#[derive(Clone)]
pub struct MLDSA {
    pub public_key_id: String,
    public_key: ParsedPublicKey,
    private_key: Option<PqdsaKeyPair>,
}

// Written by hand so that a private key can never end up in a log.
impl fmt::Debug for MLDSA {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MLDSA({})", self.public_key_id)
    }
}

impl MLDSA {
    /// Creates a random key and saves it as `<id>.key` (private) and
    /// `<id>.pub` (public). Never replaces an existing key.
    pub fn create(dir: &Path, id: &str) -> Result<(), KeyError> {
        let (private_path, public_path) = (private_path(dir, id), public_path(dir, id));
        let failed = |reason: &str| key_error(&private_path)(reason);
        let pair = PqdsaKeyPair::generate(SIGNING).map_err(|_| failed("could not be generated"))?;
        let private = pair.to_pkcs8v1().map_err(|_| failed("could not be encoded"))?;

        fs::create_dir_all(dir).map_err(|e| key_error(dir)(e))?;
        write_new(&private_path, private.as_ref(), true).map_err(|e| key_error(&private_path)(e))?;
        write_new(&public_path, pair.public_key().as_ref(), false)
            .map_err(|e| key_error(&public_path)(e))
    }

    pub fn exists(dir: &Path, id: &str) -> bool {
        private_path(dir, id).exists()
    }

    /// Loads a key for signing. Only its owner should have this file.
    pub fn load_private(dir: &Path, id: &str) -> Result<Self, KeyError> {
        let path = private_path(dir, id);
        let bytes = fs::read(&path).map_err(|e| key_error(&path)(e))?;
        let pair = PqdsaKeyPair::from_pkcs8(SIGNING, &bytes).map_err(|e| key_error(&path)(e))?;
        Self::from_pair(id, pair).ok_or_else(|| key_error(&path)("invalid key"))
    }

    /// Loads the public key of someone else.
    pub fn load_public(dir: &Path, id: &str) -> Result<Self, KeyError> {
        let path = public_path(dir, id);
        let bytes = fs::read(&path).map_err(|e| key_error(&path)(e))?;
        let public_key =
            ParsedPublicKey::new(VERIFYING, bytes).map_err(|e| key_error(&path)(e))?;
        Ok(MLDSA {
            public_key_id: id.to_string(),
            public_key,
            private_key: None,
        })
    }

    fn from_pair(id: &str, pair: PqdsaKeyPair) -> Option<Self> {
        Some(MLDSA {
            public_key_id: id.to_string(),
            public_key: ParsedPublicKey::new(VERIFYING, pair.public_key().as_ref()).ok()?,
            private_key: Some(pair),
        })
    }

    /// A key derived from its name, so that tests need no key files. Anyone
    /// can derive it, so it must never exist outside tests.
    #[cfg(test)]
    pub fn new(id: String) -> Self {
        use sha2::{Digest, Sha256};
        let pair = PqdsaKeyPair::from_seed(SIGNING, &Sha256::digest(&id)).unwrap();
        Self::from_pair(&id, pair).unwrap()
    }
}

impl PostQuantumSignature for MLDSA {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let pair = self.private_key.as_ref();
        let pair = pair.expect("signing needs a private key");
        let mut signature = vec![0; SIGNING.signature_len()];
        let length = pair
            .sign(message, &mut signature)
            .expect("ML-DSA signing does not fail with a valid key");
        signature.truncate(length);
        signature
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.public_key.verify_sig(message, signature).is_ok()
    }
}

fn private_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.key"))
}

fn public_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.pub"))
}

fn key_error<R: ToString>(path: &Path) -> impl FnOnce(R) -> KeyError {
    let path = path.to_path_buf();
    move |reason| KeyError {
        path,
        reason: reason.to_string(),
    }
}

// Fails if the file exists. Private files are readable by their owner only.
fn write_new(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::TestDir;

    #[test]
    fn accepts_only_the_signed_message_and_signer() {
        let key = MLDSA::new("A".to_string());
        let signature = key.sign(b"500 Wh");
        assert_eq!(signature.len(), 2420);
        assert!(key.verify(b"500 Wh", &signature));

        assert!(!key.verify(b"5000 Wh", &signature));
        assert!(!MLDSA::new("B".to_string()).verify(b"500 Wh", &signature));
        for i in [0, 1000, 2419] {
            let mut changed = signature.clone();
            changed[i] ^= 1;
            assert!(!key.verify(b"500 Wh", &changed));
        }
        assert!(!key.verify(b"500 Wh", &signature[..2419]));
        assert!(!key.verify(b"500 Wh", &[]));
        // The old placeholder signature.
        assert!(!key.verify(b"500 Wh", b"A500 Wh"));
    }

    #[test]
    fn saved_keys_work_together() {
        let dir = TestDir::new();
        assert!(!MLDSA::exists(&dir.0, "A"));
        MLDSA::create(&dir.0, "A").unwrap();
        MLDSA::create(&dir.0, "B").unwrap();
        assert!(MLDSA::exists(&dir.0, "A"));

        let signature = MLDSA::load_private(&dir.0, "A").unwrap().sign(b"message");
        assert!(MLDSA::load_public(&dir.0, "A").unwrap().verify(b"message", &signature));
        assert!(!MLDSA::load_public(&dir.0, "B").unwrap().verify(b"message", &signature));
    }

    #[test]
    fn never_replaces_a_key() {
        let dir = TestDir::new();
        MLDSA::create(&dir.0, "A").unwrap();
        let before = fs::read(private_path(&dir.0, "A")).unwrap();
        assert!(MLDSA::create(&dir.0, "A").is_err());
        assert_eq!(fs::read(private_path(&dir.0, "A")).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_is_readable_by_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        MLDSA::create(&dir.0, "A").unwrap();
        let mode = fs::metadata(private_path(&dir.0, "A")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn reports_missing_and_damaged_keys() {
        let dir = TestDir::new();
        MLDSA::create(&dir.0, "A").unwrap();
        fs::write(private_path(&dir.0, "A"), "damaged").unwrap();
        fs::write(public_path(&dir.0, "A"), "damaged").unwrap();
        assert!(MLDSA::load_private(&dir.0, "A").unwrap_err().to_string().contains("A.key"));
        assert!(MLDSA::load_public(&dir.0, "A").unwrap_err().to_string().contains("A.pub"));
        assert!(MLDSA::load_public(&dir.0, "B").unwrap_err().to_string().contains("B.pub"));
    }

    #[test]
    #[should_panic(expected = "signing needs a private key")]
    fn public_key_cannot_sign() {
        let dir = TestDir::new();
        MLDSA::create(&dir.0, "A").unwrap();
        MLDSA::load_public(&dir.0, "A").unwrap().sign(b"message");
    }
}
