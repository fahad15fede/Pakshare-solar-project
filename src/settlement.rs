//! What goes into blocks: single trades, and settlements that stand for many
//! trades between the same two nodes.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::validator::block::BlockHeader;
use crate::validator::consensus::{Commit, ValidatorSet};
use crate::crypto::{MLDSA, PostQuantumSignature, signature_text};
use crate::merkle::{self, Step};
use crate::network::Message;
use crate::rollup::{CheckpointHeader, HourlyHeader};
use crate::transaction::Transaction;

/// No single record may hold more energy than this (1 GWh). It keeps absurd
/// amounts from overflowing the totals.
pub const MAX_RECORD_WH: u64 = 1_000_000_000;
/// The same for the price.
pub const MAX_RECORD_PRICE: u64 = 1_000_000_000_000;
/// The smallest amount of energy that nodes trade: 0.1 kWh.
pub const MIN_TRADE_WH: u64 = 100;

/// The known nodes and the keys to verify their signatures.
#[derive(Debug, Clone, Default)]
pub struct Participants {
    pub nodes: HashMap<String, MLDSA>,
}

impl From<Vec<MLDSA>> for Participants {
    fn from(nodes: Vec<MLDSA>) -> Self {
        Participants {
            nodes: nodes
                .into_iter()
                .map(|key| (key.public_key_id.clone(), key))
                .collect(),
        }
    }
}

/// One entry in a block.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Record {
    Trade(Transaction),
    Settlement(Settlement),
}

impl Record {
    pub fn id(&self) -> &str {
        match self {
            Record::Trade(tx) => &tx.id,
            Record::Settlement(settlement) => &settlement.id,
        }
    }

    pub fn content_hash(&self) -> String {
        match self {
            Record::Trade(tx) => tx.content_hash(),
            Record::Settlement(settlement) => settlement.content_hash(),
        }
    }

    /// Makes the record about ten times smaller. Only for records in the
    /// chain, because there the votes of the validators vouch for it.
    pub fn drop_signatures(&mut self) {
        match self {
            Record::Trade(tx) => tx.drop_signatures(),
            Record::Settlement(settlement) => settlement.drop_signatures(),
        }
    }
}

/// Who traded how much in a record.
pub struct Amounts<'a> {
    pub seller: &'a str,
    pub buyer: &'a str,
    pub energy_wh: u64,
    pub price: u64,
}

impl Record {
    pub fn amounts(&self) -> Amounts<'_> {
        match self {
            Record::Trade(tx) => Amounts {
                seller: &tx.seller_node,
                buyer: &tx.buyer_node,
                energy_wh: tx.energy_wh,
                price: tx.price,
            },
            Record::Settlement(s) => Amounts {
                seller: &s.seller_node,
                buyer: &s.buyer_node,
                energy_wh: s.energy_wh,
                price: s.price,
            },
        }
    }
}

impl From<Transaction> for Record {
    fn from(tx: Transaction) -> Self {
        Record::Trade(tx)
    }
}

impl From<Settlement> for Record {
    fn from(settlement: Settlement) -> Self {
        Record::Settlement(settlement)
    }
}

/// Many trades between two nodes combined into one record.
///
/// The seller creates it and the buyer confirms it against its own copies of
/// the trades. Validators do not see the trades, but need not trust anyone,
/// because both sides signed. Each trade can be proven against `merkle_root`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settlement {
    /// Always `<seller>><buyer>#<sequence>`.
    pub id: String,
    pub seller_node: String,
    pub buyer_node: String,
    /// Counts the settlements of this seller with this buyer from 0, without
    /// gaps. The chain remembers only the last one to refuse repeats, so older
    /// ones can be pruned.
    pub sequence: u64,
    /// Milliseconds since 1970.
    pub period_start: u64,
    pub period_end: u64,
    pub trade_count: u64,
    pub energy_wh: u64,
    /// Total price in the smallest unit of the currency (paisa).
    pub price: u64,
    pub merkle_root: String,

    #[serde(with = "signature_text")]
    seller_signature: Vec<u8>,
    #[serde(with = "signature_text::optional")]
    pub buyer_signature: Option<Vec<u8>>,
}

impl Settlement {
    /// Combines trades that were already checked, signed by the seller and not
    /// yet confirmed by the buyer.
    pub fn new(
        trades: &[Transaction],
        buyer_node: &str,
        sequence: u64,
        period_start: u64,
        period_end: u64,
        seller_key: &MLDSA,
    ) -> Self {
        let seller_node = seller_key.public_key_id.clone();
        let mut settlement = Settlement {
            id: format!("{}#{sequence}", pair(&seller_node, buyer_node)),
            seller_node,
            buyer_node: buyer_node.to_string(),
            sequence,
            period_start,
            period_end,
            trade_count: trades.len() as u64,
            energy_wh: total(trades, |tx| tx.energy_wh),
            price: total(trades, |tx| tx.price),
            merkle_root: trades_root(trades),
            seller_signature: Vec::new(),
            buyer_signature: None,
        };
        settlement.seller_signature = seller_key.sign(&settlement.signing_data());
        settlement
    }

    /// Whether the settlement stands for exactly these trades.
    pub fn matches(&self, trades: &[Transaction]) -> bool {
        self.trade_count == trades.len() as u64
            && self.energy_wh == total(trades, |tx| tx.energy_wh)
            && self.price == total(trades, |tx| tx.price)
            && self.merkle_root == trades_root(trades)
    }

    pub fn has_expected_id(&self) -> bool {
        self.id == format!("{}#{}", self.pair(), self.sequence)
    }

    /// Identifies the seller and buyer together.
    pub fn pair(&self) -> String {
        pair(&self.seller_node, &self.buyer_node)
    }

    /// Hash of everything except the signatures, see `Transaction`.
    pub fn content_hash(&self) -> String {
        merkle::hash_bytes(&self.signing_data())
    }

    pub fn drop_signatures(&mut self) {
        self.seller_signature = Vec::new();
        self.buyer_signature = None;
    }

    pub fn verify_seller(&self, key: &MLDSA) -> bool {
        key.verify(&self.signing_data(), &self.seller_signature)
    }

    /// Returns None if the buyer has not confirmed yet.
    pub fn verify_buyer(&self, key: &MLDSA) -> Option<bool> {
        let signature = self.buyer_signature.as_ref()?;
        Some(key.verify(&self.signing_data(), signature))
    }

    /// What both nodes sign: everything except the signatures.
    pub fn signing_data(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            "settlement",
            &self.id,
            &self.seller_node,
            &self.buyer_node,
            self.sequence,
            self.period_start,
            self.period_end,
            self.trade_count,
            self.energy_wh,
            self.price,
            &self.merkle_root,
        ))
        .expect("strings and integers always serialize to JSON")
    }
}

/// The hashes that the Merkle tree of a settlement is made of.
pub fn trade_hashes(trades: &[Transaction]) -> Vec<String> {
    trades.iter().map(Transaction::content_hash).collect()
}

fn trades_root(trades: &[Transaction]) -> String {
    merkle::root(&trade_hashes(trades))
}

fn pair(seller: &str, buyer: &str) -> String {
    format!("{seller}>{buyer}")
}

fn total(trades: &[Transaction], amount: impl Fn(&Transaction) -> u64) -> u64 {
    trades.iter().fold(0, |sum, tx| sum.saturating_add(amount(tx)))
}

/// The signed votes for a block. They prove that a majority of the validators
/// agreed to everything whose hash is in its header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub block: BlockHeader,
    pub round: u64,
    pub votes: Vec<Message>,
}

impl Approval {
    pub fn verify(&self, validators: &ValidatorSet) -> bool {
        validators.has_quorum(&self.votes, self.block.height, &self.block.hash(), self.round)
    }
}

impl From<&Commit> for Approval {
    fn from(commit: &Commit) -> Self {
        Approval {
            block: commit.block.header(),
            round: commit.round,
            votes: commit.votes.clone(),
        }
    }
}

/// The header of an hourly block with the votes for the block that contains its
/// hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedHour {
    pub header: HourlyHeader,
    pub approval: Approval,
}

/// The same for a daily checkpoint. This is what other groups get to see.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub header: CheckpointHeader,
    pub approval: Approval,
}

impl SignedCheckpoint {
    pub fn verify(&self, validators: &ValidatorSet) -> bool {
        self.approval.block.rollups.checkpoint.as_ref() == Some(&self.header.hash())
            && self.approval.verify(validators)
    }
}

impl SignedHour {
    pub fn verify(&self, validators: &ValidatorSet) -> bool {
        self.approval.block.rollups.hourly.as_ref() == Some(&self.header.hash())
            && self.approval.verify(validators)
    }
}

/// Proof that a record is in the chain. It stays valid after the block is
/// pruned, and only the public keys of the validators are needed to check it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainProof {
    pub record_path: Vec<Step>,
    pub header: BlockHeader,
    pub block_path: Vec<Step>,
    pub hour: SignedHour,
}

impl ChainProof {
    pub fn verify(&self, record: &Record, validators: &ValidatorSet) -> bool {
        let root = &self.hour.header.settlement_merkle_root;
        merkle::verify(&record.content_hash(), &self.record_path, &self.header.merkle_root)
            && merkle::verify(&self.header.hash(), &self.block_path, root)
            && self.hour.verify(validators)
    }
}

/// Proof of a single trade: trade -> settlement -> block -> hourly block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradeProof {
    pub trade: Transaction,
    pub trade_path: Vec<Step>,
    pub settlement: Settlement,
    pub chain: ChainProof,
}

impl TradeProof {
    pub fn verify(&self, validators: &ValidatorSet) -> bool {
        merkle::verify(&self.trade.content_hash(), &self.trade_path, &self.settlement.merkle_root)
            && self.chain.verify(&self.settlement.clone().into(), validators)
    }
}
