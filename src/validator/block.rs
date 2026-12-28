use std::fmt;

use serde::{Deserialize, Serialize};

use crate::merkle;
use crate::settlement::Record;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    Empty,
    WrongHeight { expected: u64, found: u64 },
    WrongPreviousHash,
    WrongMerkleRoot,
    WrongBlockHash,
    WrongTime,
    WrongHourlyBlock,
    WrongCheckpoint,
    DuplicateTransaction(String),
    UntimelyTrade(String),
    MissingSettlement(String),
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
            Self::WrongTime => write!(f, "block time is not valid"),
            Self::WrongHourlyBlock => write!(f, "hourly block does not match the chain"),
            Self::WrongCheckpoint => write!(f, "checkpoint does not match the chain"),
            Self::UntimelyTrade(id) => write!(f, "trade is too old or from the future: {id}"),
            Self::MissingSettlement(id) => write!(f, "earlier settlement missing before {id}"),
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
    #[serde(flatten)]
    pub rollups: Rollups,
    pub transactions: Vec<Record>,
    pub merkle_root: String,
    pub block_hash: String,
}

/// Hashes of what is rolled up right before a block. The votes for the block
/// show that a majority agreed to them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollups {
    /// The hourly block of the last hour with settlements, if it just ended.
    pub hourly: Option<String>,
    /// The daily checkpoint, if a day ended.
    pub checkpoint: Option<String>,
}

/// The part of a block that its hash covers. The transactions are covered
/// through the Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub previous_hash: String,
    pub timestamp: String,
    #[serde(flatten)]
    pub rollups: Rollups,
    pub merkle_root: String,
}

impl BlockHeader {
    pub fn hash(&self) -> String {
        merkle::hash_json(self)
    }
}

/// The hashes that the Merkle tree of a block is made of.
pub fn record_hashes(records: &[Record]) -> Vec<String> {
    records.iter().map(Record::content_hash).collect()
}

fn records_root(records: &[Record]) -> String {
    merkle::root(&record_hashes(records))
}

impl Block {
    pub fn new<R: Into<Record>>(
        height: u64,
        previous_hash: String,
        timestamp: String,
        rollups: Rollups,
        transactions: Vec<R>,
    ) -> Self {
        let transactions: Vec<Record> = transactions.into_iter().map(R::into).collect();
        let mut block = Block {
            height,
            previous_hash,
            timestamp,
            rollups,
            merkle_root: records_root(&transactions),
            transactions,
            block_hash: String::new(),
        };
        block.block_hash = block.header().hash();
        block
    }

    pub fn header(&self) -> BlockHeader {
        BlockHeader {
            height: self.height,
            previous_hash: self.previous_hash.clone(),
            timestamp: self.timestamp.clone(),
            rollups: self.rollups.clone(),
            merkle_root: self.merkle_root.clone(),
        }
    }

    /// Checks that the block's hashes match its contents.
    pub fn verify_hashes(&self) -> Result<(), BlockError> {
        if self.merkle_root != records_root(&self.transactions) {
            return Err(BlockError::WrongMerkleRoot);
        }
        if self.block_hash != self.header().hash() {
            return Err(BlockError::WrongBlockHash);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MLDSA;
    use crate::transaction::{Transaction, set_energy};

    fn txs(count: u64) -> Vec<Transaction> {
        let key = MLDSA::new("A".to_string());
        (1..=count)
            .map(|wh| Transaction::new("A".to_string(), "B".to_string(), wh, &key))
            .collect()
    }

    fn block(transactions: Vec<Transaction>) -> Block {
        let time = "2026-01-01T00:00:00+00:00".to_string();
        Block::new(1, "prev".to_string(), time, Rollups::default(), transactions)
    }

    #[test]
    fn new_block_has_matching_hashes() {
        for count in 1..=5 {
            assert_eq!(block(txs(count)).verify_hashes(), Ok(()));
        }
    }

    #[test]
    fn detects_changed_transaction() {
        // Every position, including the unpaired last one.
        for i in 0..5 {
            let mut block = block(txs(5));
            set_energy(&mut block.transactions[i], 1000);
            assert_eq!(block.verify_hashes(), Err(BlockError::WrongMerkleRoot));
        }
    }

    #[test]
    fn detects_changed_header() {
        let block = block(txs(1));

        let mut changed = block.clone();
        changed.height = 2;
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));

        let mut changed = block.clone();
        changed.previous_hash = "other".to_string();
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));

        let mut changed = block.clone();
        changed.rollups.checkpoint = Some("other".to_string());
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));

        let mut changed = block;
        changed.timestamp = "2020-01-01T00:00:00+00:00".to_string();
        assert_eq!(changed.verify_hashes(), Err(BlockError::WrongBlockHash));
    }

    #[test]
    fn merkle_root_depends_on_order_and_repeats() {
        let list = txs(3);
        let root = merkle::root(&list);

        let mut reordered = list.clone();
        reordered.swap(0, 1);
        assert_ne!(merkle::root(&reordered), root);

        let mut repeated = list.clone();
        repeated.push(list[2].clone());
        assert_ne!(merkle::root(&repeated), root);
    }

    #[test]
    fn hashes_survive_json_round_trip() {
        let block = block(txs(3));
        let json = serde_json::to_string(&block).unwrap();
        let loaded: Block = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.verify_hashes(), Ok(()));
        assert_eq!(loaded.block_hash, block.block_hash);
    }
}
