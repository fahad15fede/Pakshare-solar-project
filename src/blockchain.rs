use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::block::{Block, BlockError};
use crate::storage::{Storage, StorageError};
use crate::transaction::Transaction;

#[derive(Debug)]
pub enum ChainError {
    Rejected(BlockError),
    Storage(StorageError),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(e) => write!(f, "block rejected: {e}"),
            Self::Storage(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// The chain of blocks, saved to disk as it grows.
/// The first block has height 0 and an all-zero previous hash.
pub struct Blockchain {
    blocks: Vec<Block>,
    // IDs of every transaction in the chain, for duplicate protection.
    transaction_ids: HashSet<String>,
    storage: Storage,
}

impl Blockchain {
    /// Loads the chain from disk, verifying every block's hashes and links.
    /// An empty or missing directory gives an empty chain.
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        let storage = Storage::open(dir)?;
        let saved = storage.load()?;
        let mut chain = Blockchain {
            blocks: Vec::new(),
            transaction_ids: HashSet::new(),
            storage,
        };
        for block in saved {
            chain.check(&block).map_err(|e| StorageError::InvalidFile {
                path: chain.storage.block_path(block.height),
                reason: e.to_string(),
            })?;
            chain.push(block);
        }
        Ok(chain)
    }

    /// Number of blocks, which is also the height of the next block.
    pub fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Up to `limit` blocks, starting at the given height.
    pub fn blocks_from(&self, height: u64, limit: usize) -> &[Block] {
        let start = usize::try_from(height).unwrap_or(usize::MAX).min(self.blocks.len());
        let end = start.saturating_add(limit).min(self.blocks.len());
        &self.blocks[start..end]
    }

    /// The file holding the block at this height.
    pub fn file_of(&self, height: u64) -> PathBuf {
        self.storage.block_path(height)
    }

    pub fn contains_transaction(&self, id: &str) -> bool {
        self.transaction_ids.contains(id)
    }

    /// Builds the next block without adding it to the chain.
    pub fn build_next(&self, transactions: Vec<Transaction>) -> Block {
        Block::new(self.block_count(), self.tip_hash(), transactions)
    }

    /// Checks a block, saves it to disk, then adds it to the chain.
    /// If any step fails, the chain is unchanged.
    /// Does not check transaction signatures.
    pub fn append(&mut self, block: Block) -> Result<(), ChainError> {
        self.check(&block).map_err(ChainError::Rejected)?;
        self.storage.save(&block).map_err(ChainError::Storage)?;
        self.push(block);
        Ok(())
    }

    /// Checks that a block fits on top of the chain: height, link, hashes and
    /// no repeated transactions. Does not check transaction signatures.
    pub fn check(&self, block: &Block) -> Result<(), BlockError> {
        if block.transactions.is_empty() {
            return Err(BlockError::Empty);
        }
        let expected = self.block_count();
        if block.height != expected {
            return Err(BlockError::WrongHeight {
                expected,
                found: block.height,
            });
        }
        if block.previous_hash != self.tip_hash() {
            return Err(BlockError::WrongPreviousHash);
        }
        block.verify_hashes()?;

        let mut ids = HashSet::new();
        for tx in &block.transactions {
            if self.contains_transaction(&tx.id) || !ids.insert(&tx.id) {
                return Err(BlockError::DuplicateTransaction(tx.id.clone()));
            }
        }
        Ok(())
    }

    fn push(&mut self, block: Block) {
        self.transaction_ids
            .extend(block.transactions.iter().map(|tx| tx.id.clone()));
        self.blocks.push(block);
    }

    /// Hash of the newest block, or all zeros if there is none.
    pub fn tip_hash(&self) -> String {
        match self.blocks.last() {
            Some(block) => block.block_hash.clone(),
            None => "0".repeat(64),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::crypto::MLDSA;
    use crate::storage::TestDir;

    fn tx() -> Transaction {
        let key = MLDSA::new("A".to_string());
        Transaction::new("A".to_string(), "B".to_string(), 500, &key)
    }

    fn chain_with(dir: &TestDir, blocks: usize) -> Blockchain {
        let mut chain = Blockchain::open(&dir.0).unwrap();
        for _ in 0..blocks {
            chain.append(chain.build_next(vec![tx()])).unwrap();
        }
        chain
    }

    fn assert_rejected(chain: &mut Blockchain, block: Block, expected: BlockError) {
        let count = chain.block_count();
        match chain.append(block) {
            Err(ChainError::Rejected(e)) => assert_eq!(e, expected),
            other => panic!("expected {expected:?}, got {other:?}"),
        }
        assert_eq!(chain.block_count(), count);
    }

    fn open_error(dir: &TestDir) -> String {
        Blockchain::open(&dir.0).err().expect("open should fail").to_string()
    }

    #[test]
    fn links_blocks() {
        let dir = TestDir::new();
        let chain = chain_with(&dir, 2);
        assert_eq!(chain.blocks[0].height, 0);
        assert_eq!(chain.blocks[0].previous_hash, "0".repeat(64));
        assert_eq!(chain.blocks[1].previous_hash, chain.blocks[0].block_hash);
    }

    #[test]
    fn rejects_blocks_that_do_not_fit() {
        let dir = TestDir::new();
        let mut chain = chain_with(&dir, 1);
        let tip = chain.tip_hash();

        let block = chain.build_next(vec![]);
        assert_rejected(&mut chain, block, BlockError::Empty);

        let block = Block::new(2, tip, vec![tx()]);
        let expected = BlockError::WrongHeight { expected: 1, found: 2 };
        assert_rejected(&mut chain, block, expected);

        let block = Block::new(1, "0".repeat(64), vec![tx()]);
        assert_rejected(&mut chain, block, BlockError::WrongPreviousHash);

        let mut block = chain.build_next(vec![tx()]);
        block.transactions[0].energy_wh = 5000;
        assert_rejected(&mut chain, block, BlockError::WrongMerkleRoot);
    }

    #[test]
    fn rejects_repeated_transactions() {
        let dir = TestDir::new();
        let mut chain = chain_with(&dir, 1);

        let old = chain.blocks[0].transactions[0].clone();
        let expected = BlockError::DuplicateTransaction(old.id.clone());
        let block = chain.build_next(vec![old]);
        assert_rejected(&mut chain, block, expected);

        let new = tx();
        let expected = BlockError::DuplicateTransaction(new.id.clone());
        let block = chain.build_next(vec![new.clone(), new]);
        assert_rejected(&mut chain, block, expected);
    }

    #[test]
    fn reloads_and_continues_after_restart() {
        let dir = TestDir::new();
        let tip = chain_with(&dir, 3).tip_hash();

        let mut chain = Blockchain::open(&dir.0).unwrap();
        assert_eq!(chain.block_count(), 3);
        assert_eq!(chain.tip_hash(), tip);

        chain.append(chain.build_next(vec![tx()])).unwrap();
        assert_eq!(Blockchain::open(&dir.0).unwrap().block_count(), 4);
    }

    #[test]
    fn loads_blocks_in_numeric_order() {
        // Sorted as text, block_10 would come before block_2.
        let dir = TestDir::new();
        chain_with(&dir, 12);
        assert_eq!(Blockchain::open(&dir.0).unwrap().block_count(), 12);
    }

    #[test]
    fn ignores_unfinished_write() {
        let dir = TestDir::new();
        chain_with(&dir, 1);
        fs::write(dir.0.join("block_1.json.tmp"), "{\"height\":").unwrap();

        let mut chain = Blockchain::open(&dir.0).unwrap();
        assert_eq!(chain.block_count(), 1);
        chain.append(chain.build_next(vec![tx()])).unwrap();
    }

    #[test]
    fn refuses_tampered_file() {
        let dir = TestDir::new();
        chain_with(&dir, 2);
        let path = dir.0.join("block_0.json");
        let json = fs::read_to_string(&path).unwrap();
        let changed = json.replace("\"energy_wh\":500", "\"energy_wh\":5000");
        assert_ne!(json, changed);
        fs::write(&path, changed).unwrap();

        let error = open_error(&dir);
        assert!(error.contains("block_0.json") && error.contains("Merkle root"), "{error}");
    }

    #[test]
    fn refuses_damaged_or_missing_file() {
        let dir = TestDir::new();
        chain_with(&dir, 3);
        let path = dir.0.join("block_1.json");

        fs::write(&path, "not json").unwrap();
        assert!(open_error(&dir).contains("block_1.json"));

        fs::remove_file(&path).unwrap();
        assert!(open_error(&dir).contains("expected block height 1, found 2"));
    }
}
