use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::merkle;
use crate::crypto::{MLDSA, PostQuantumSignature, signature_text};

/// An energy trade agreed between two nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    pub id: String,
    pub seller_node: String,
    pub buyer_node: String,
    pub energy_wh: u64,
    /// Price of all the energy, in the smallest unit of the currency (paisa).
    pub price: u64,
    pub timestamp: String,
    /// How this trade is settled, agreed by both nodes: as part of a
    /// settlement between them, or on its own in the chain. This keeps a trade
    /// from being settled twice.
    pub rollup: bool,

    #[serde(with = "signature_text")]
    pub seller_signature: Vec<u8>,
    // The buyer's confirmation. While this is None the transaction is only an
    // offer, and validators reject it.
    #[serde(with = "signature_text::optional")]
    pub buyer_signature: Option<Vec<u8>>,
}

impl Transaction {
    /// A trade that is settled directly in the chain, at 2 per Wh.
    #[cfg(test)]
    pub fn new(
        seller_node: String,
        buyer_node: String,
        energy_wh: u64,
        seller_key: &MLDSA,
    ) -> Self {
        let price = energy_wh * 2;
        Self::offer(false, seller_node, buyer_node, energy_wh, price, seller_key)
    }

    /// Creates a trade signed by the seller and not yet confirmed by the buyer.
    pub fn offer(
        rollup: bool,
        seller_node: String,
        buyer_node: String,
        energy_wh: u64,
        price: u64,
        seller_key: &MLDSA,
    ) -> Self {
        let mut tx = Transaction {
            id: Uuid::new_v4().to_string(),
            seller_node,
            buyer_node,
            energy_wh,
            price,
            timestamp: Utc::now().to_rfc3339(),
            rollup,
            seller_signature: Vec::new(),
            buyer_signature: None,
        };
        tx.seller_signature = seller_key.sign(&tx.signing_data());
        tx
    }

    /// The bytes both nodes sign: every field except the signatures.
    ///
    /// Encoded as a JSON array so that field boundaries are unambiguous.
    pub fn signing_data(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.id,
            &self.seller_node,
            &self.buyer_node,
            self.energy_wh,
            self.price,
            &self.timestamp,
            self.rollup,
        ))
        .expect("strings and integers always serialize to JSON")
    }

    /// Hash of everything except the signatures. Merkle trees are built from
    /// these, so signatures can be dropped later without breaking any proof.
    pub fn content_hash(&self) -> String {
        merkle::hash_bytes(&self.signing_data())
    }

    pub fn drop_signatures(&mut self) {
        self.seller_signature = Vec::new();
        self.buyer_signature = None;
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

/// Changes a trade in a block without signing it again.
#[cfg(test)]
pub fn set_energy(record: &mut crate::settlement::Record, energy_wh: u64) {
    match record {
        crate::settlement::Record::Trade(tx) => tx.energy_wh = energy_wh,
        other => panic!("not a trade: {other:?}"),
    }
}
