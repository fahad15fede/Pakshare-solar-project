use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::transaction::Transaction;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    Empty,
    WrongHeight { expected: u64, found: u64 },
    WrongPreviousHash,
    WrongMerkleRoot,
    WrongBlockHash,
    DuplicateTransaction(String),
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "block has no transactions"),
            Self::WrongHeight { expected, found } => {
                write!(f, "expected block height {expected}, found {found}")
            }
            Self::WrongPreviousHash => write!(f, "previous hash does not match the chain"),
            Self::WrongMerkleRoot => write!(f, "Merkle root does not match the transactions"),
            Self::WrongBlockHash => write!(f, "block hash does not match its contents"),
            Self::DuplicateTransaction(id) => write!(f, "duplicate transaction: {id}"),
        }
    }
}

impl std::error::Error for BlockError {}

/// A group of transactions linked to the block before it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub height: u64,
    pub previous_hash: String,
    pub timestamp: String,
    pub transactions: Vec<Transaction>,
    pub merkle_root: String,
    pub block_hash: String,
}

impl Block {
    pub fn new(height: u64, previous_hash: String, transactions: Vec<Transaction>) -> Self {
        let mut block = Block {
            height,
            previous_hash,
            timestamp: Utc::now().to_rfc3339(),
            merkle_root: merkle_root(&transactions),
            transactions,
            block_hash: String::new(),
        };
        block.block_hash = block.compute_hash();
        block
    }

    /// Checks that the block's hashes match its contents.
    pub fn verify_hashes(&self) -> Result<(), BlockError> {
        if self.merkle_root != merkle_root(&self.transactions) {
            return Err(BlockError::WrongMerkleRoot);
        }
        if self.block_hash != self.compute_hash() {
            return Err(BlockError::WrongBlockHash);
        }
        Ok(())
    }

    // Transactions are covered through the Merkle root.
    fn compute_hash(&self) -> String {
        let header = serde_json::to_vec(&(
            self.height,
            &self.previous_hash,
            &self.timestamp,
            &self.merkle_root,
        ))
        .expect("strings and integers always serialize to JSON");
        to_hex(&Sha256::digest(header))
    }
}

/// Merkle root over whole transactions, signatures included.
///
/// Leaves and inner nodes are hashed with different prefixes so one cannot be
/// passed off as the other. An unpaired node moves up a level unchanged;
/// duplicating it would let two different lists share a root.
fn merkle_root(transactions: &[Transaction]) -> String {
    let mut level: Vec<[u8; 32]> = transactions
        .iter()
        .map(|tx| {
            let bytes = serde_json::to_vec(tx).expect("transactions always serialize to JSON");
            Sha256::new().chain_update([0]).chain_update(bytes).finalize().into()
        })
        .collect();

    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|nodes| match nodes {
                [left, right] => Sha256::new()
                    .chain_update([1])
                    .chain_update(left)
                    .chain_update(right)
                    .finalize()
                    .into(),
                _ => nodes[0],
            })
            .collect();
    }

    match level.first() {
        Some(root) => to_hex(root),
        None => to_hex(&Sha256::digest([])),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MLDSA;

    fn txs(count: u64) -> Vec<Transaction> {
        let key = MLDSA::new("A".to_string());
        (1..=count)
            .map(|wh| Transaction::new("A".to_string(), "B".to_string(), wh, &key))
            .collect()
    }

    #[test]
    fn new_block_has_matching_hashes() {
        for count in 1..=5 {
            assert_eq!(Block::new(1, "prev".to_string(), txs(count)).verify_hashes(), Ok(()));
        }
    }

    #[test]
    fn detects_changed_transaction() {
        // Every position, including the unpaired last one.
        for i in 0..5 {
            let mut block = Block::new(1, "prev".to_string(), txs(5));
            block.transactions[i].energy_wh += 1;
            assert_eq!(block.verify_hashes(), Err(BlockError::WrongMerkleRoot));
        }
    }

    #[test]
    fn detects_changed_header() {
        let block = Block::new(1, "prev".to_string(), txs(1));

        let mut changed = block.clone();
        changed.height = 2;
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));

        let mut changed = block.clone();
        changed.previous_hash = "other".to_string();
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));

        let mut changed = block;
        changed.timestamp = "2020-01-01T00:00:00+00:00".to_string();
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));
    }

    #[test]
    fn merkle_root_depends_on_order_and_repeats() {
        let list = txs(3);
        let root = merkle_root(&list);

        let mut reordered = list.clone();
        reordered.swap(0, 1);
        assert_ne!(merkle_root(&reordered), root);

        let mut repeated = list.clone();
        repeated.push(list[2].clone());
        assert_ne!(merkle_root(&repeated), root);
    }

    #[test]
    fn hashes_survive_json_round_trip() {
        let block = Block::new(1, "prev".to_string(), txs(3));
        let json = serde_json::to_string(&block).unwrap();
        let loaded: Block = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.verify_hashes(), Ok(()));
        assert_eq!(loaded.block_hash, block.block_hash);
    }
}
