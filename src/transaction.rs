use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{MLDSA, PostQuantumSignature, signature_text};

/// An energy trade agreed between two gateways.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transaction {
    pub id: String,
    pub seller_gateway_id: String,
    pub buyer_gateway_id: String,
    pub energy_wh: u64,
    pub timestamp: String,

    #[serde(with = "signature_text")]
    pub seller_signature: Vec<u8>,
    // The buyer's confirmation. While this is None the transaction is only an
    // offer, and validators reject it.
    #[serde(with = "signature_text::optional")]
    pub buyer_signature: Option<Vec<u8>>,
}

impl Transaction {
    /// Creates a trade signed by the seller and not yet confirmed by the buyer.
    pub fn new(
        seller_gateway_id: String,
        buyer_gateway_id: String,
        energy_wh: u64,
        seller_key: &MLDSA,
    ) -> Self {
        let mut tx = Transaction {
            id: Uuid::new_v4().to_string(),
            seller_gateway_id,
            buyer_gateway_id,
            energy_wh,
            timestamp: Utc::now().to_rfc3339(),
            seller_signature: Vec::new(),
            buyer_signature: None,
        };
        tx.seller_signature = seller_key.sign(&tx.signing_data());
        tx
    }

    /// The bytes both gateways sign: every field except the signatures.
    ///
    /// Encoded as a JSON array so that field boundaries are unambiguous.
    pub fn signing_data(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.id,
            &self.seller_gateway_id,
            &self.buyer_gateway_id,
            self.energy_wh,
            &self.timestamp,
        ))
        .expect("strings and integers always serialize to JSON")
    }

    pub fn verify_seller(&self, seller_key: &MLDSA) -> bool {
        seller_key.verify(&self.signing_data(), &self.seller_signature)
    }

    /// Returns None if the buyer has not signed yet.
    pub fn verify_buyer(&self, buyer_key: &MLDSA) -> Option<bool> {
        self.buyer_signature
            .as_ref()
            .map(|signature| buyer_key.verify(&self.signing_data(), signature))
    }
}
