use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use crate::block::{Block, BlockError};
use crate::blockchain::{Blockchain, ChainError};
use crate::consensus::{Proposal, ValidatorSet, Vote};
use crate::crypto::MLDSA;
use crate::mempool::Mempool;
use crate::storage::StorageError;
use crate::transaction::Transaction;

/// Default for `Validator::max_block_transactions`.
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    DuplicateTransaction,
    ZeroEnergy,
    UnknownParticipant(String),
    SameParticipant,
    InvalidSellerSignature,
    MissingBuyerSignature,
    InvalidBuyerSignature,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTransaction => write!(f, "duplicate transaction ID"),
            Self::ZeroEnergy => write!(f, "energy must be above 0 Wh"),
            Self::UnknownParticipant(id) => write!(f, "unknown participant: {id}"),
            Self::SameParticipant => write!(f, "seller and buyer are the same"),
            Self::InvalidSellerSignature => write!(f, "invalid seller signature"),
            Self::MissingBuyerSignature => write!(f, "not confirmed by the buyer"),
            Self::InvalidBuyerSignature => write!(f, "invalid buyer signature"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Why a validator voted against a proposed block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalError {
    NotLeader { expected: String, found: String },
    TooManyTransactions { limit: usize, found: usize },
    Block(BlockError),
    Transaction { id: String, error: ValidationError },
}

impl fmt::Display for ProposalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLeader { expected, found } => {
                write!(f, "proposed by {found}, but the leader is {expected}")
            }
            Self::TooManyTransactions { limit, found } => {
                write!(f, "{found} transactions, but the limit is {limit}")
            }
            Self::Block(e) => write!(f, "{e}"),
            Self::Transaction { id, error } => write!(f, "transaction {id}: {error}"),
        }
    }
}

impl std::error::Error for ProposalError {}

pub struct Validator {
    id: String,
    validators: ValidatorSet,
    // Known gateways and the key used to verify each one's signatures.
    participants: HashMap<String, MLDSA>,
    pub mempool: Mempool,
    pub chain: Blockchain,
    pub max_block_transactions: usize,
}

impl Validator {
    /// Starts a validator, recovering any chain saved in `blocks_dir`.
    pub fn open(
        id: String,
        validators: ValidatorSet,
        blocks_dir: &Path,
    ) -> Result<Self, StorageError> {
        Ok(Validator {
            id,
            validators,
            participants: HashMap::new(),
            mempool: Mempool::new(),
            chain: Blockchain::open(blocks_dir)?,
            max_block_transactions: MAX_TRANSACTIONS_PER_BLOCK,
        })
    }

    pub fn register(&mut self, key: MLDSA) {
        self.participants.insert(key.public_key_id.clone(), key);
    }

    /// Validates a transaction and, if accepted, adds it to the mempool.
    pub fn submit(&mut self, tx: Transaction) -> Result<(), ValidationError> {
        if self.chain.contains_transaction(&tx.id) || self.mempool.contains(&tx.id) {
            return Err(ValidationError::DuplicateTransaction);
        }
        self.check_transaction(&tx)?;
        if !self.mempool.add_transaction(tx) {
            return Err(ValidationError::DuplicateTransaction);
        }
        Ok(())
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Proposes a block of the oldest pending transactions, up to the block
    /// limit. Changes nothing: the block is added by `commit` once approved.
    /// Returns None if nothing is pending.
    pub fn propose(&self) -> Option<Proposal> {
        let pending = self.mempool.pending();
        let count = pending.len().min(self.max_block_transactions);
        if count == 0 {
            return None;
        }
        Some(Proposal {
            leader_id: self.id.clone(),
            block: self.chain.build_next(pending[..count].to_vec()),
        })
    }

    pub fn vote(&self, proposal: &Proposal) -> Vote {
        Vote {
            validator_id: self.id.clone(),
            block_hash: proposal.block.block_hash.clone(),
            result: self.verify_proposal(proposal),
        }
    }

    /// Adds an approved block to the chain and drops its transactions from the
    /// mempool. If that fails they stay pending.
    pub fn commit(&mut self, block: Block) -> Result<(), ChainError> {
        self.chain.append(block.clone())?;
        self.mempool.remove_committed(&block.transactions);
        Ok(())
    }

    fn verify_proposal(&self, proposal: &Proposal) -> Result<(), ProposalError> {
        let block = &proposal.block;

        let leader = self.validators.leader(block.height);
        if proposal.leader_id != leader {
            return Err(ProposalError::NotLeader {
                expected: leader.to_string(),
                found: proposal.leader_id.clone(),
            });
        }
        if block.transactions.len() > self.max_block_transactions {
            return Err(ProposalError::TooManyTransactions {
                limit: self.max_block_transactions,
                found: block.transactions.len(),
            });
        }
        self.chain.check(block).map_err(ProposalError::Block)?;

        // Checked here even if the transaction is also in our mempool, because
        // the leader's copy may differ from ours.
        for tx in &block.transactions {
            self.check_transaction(tx)
                .map_err(|error| ProposalError::Transaction {
                    id: tx.id.clone(),
                    error,
                })?;
        }
        Ok(())
    }

    // Checks everything except duplicates. Cheap rules run first; signature
    // verification is the expensive step.
    fn check_transaction(&self, tx: &Transaction) -> Result<(), ValidationError> {
        if tx.energy_wh == 0 {
            return Err(ValidationError::ZeroEnergy);
        }

        let seller_key = self.participant(&tx.seller_gateway_id)?;
        let buyer_key = self.participant(&tx.buyer_gateway_id)?;

        if tx.seller_gateway_id == tx.buyer_gateway_id {
            return Err(ValidationError::SameParticipant);
        }
        if !tx.verify_seller(seller_key) {
            return Err(ValidationError::InvalidSellerSignature);
        }
        match tx.verify_buyer(buyer_key) {
            Some(true) => Ok(()),
            Some(false) => Err(ValidationError::InvalidBuyerSignature),
            None => Err(ValidationError::MissingBuyerSignature),
        }
    }

    fn participant(&self, id: &str) -> Result<&MLDSA, ValidationError> {
        self.participants
            .get(id)
            .ok_or_else(|| ValidationError::UnknownParticipant(id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PostQuantumSignature;
    use crate::storage::TestDir;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn validator(dir: &TestDir) -> Validator {
        let validators = ValidatorSet::new(vec!["V".to_string()]).unwrap();
        let mut v = Validator::open("V".to_string(), validators, &dir.0).unwrap();
        v.register(key("A"));
        v.register(key("B"));
        v
    }

    // The only validator, so its own proposal needs no other votes.
    fn create_block(v: &mut Validator) -> Result<Option<Block>, ChainError> {
        let Some(proposal) = v.propose() else {
            return Ok(None);
        };
        assert_eq!(v.vote(&proposal).result, Ok(()));
        v.commit(proposal.block.clone())?;
        Ok(Some(proposal.block))
    }

    fn tx(seller: &str, buyer: &str, energy_wh: u64, signer: &str) -> Transaction {
        let mut tx =
            Transaction::new(seller.to_string(), buyer.to_string(), energy_wh, &key(signer));
        tx.buyer_signature = Some(key(buyer).sign(&tx.signing_data()));
        tx
    }

    fn assert_rejected(tx: Transaction, expected: ValidationError) {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        assert_eq!(v.submit(tx), Err(expected));
        assert_eq!(v.mempool.size(), 0);
    }

    #[test]
    fn accepts_valid_transactions_in_order() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let (first, second) = (tx("A", "B", 500, "A"), tx("B", "A", 200, "B"));
        let ids = [first.id.clone(), second.id.clone()];
        assert_eq!(v.submit(first), Ok(()));
        assert_eq!(v.submit(second), Ok(()));
        let pending: Vec<_> = v.mempool.pending().iter().map(|t| t.id.clone()).collect();
        assert_eq!(pending, ids);
    }

    #[test]
    fn rejects_duplicate() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let t = tx("A", "B", 500, "A");
        assert_eq!(v.submit(t.clone()), Ok(()));
        assert_eq!(v.submit(t), Err(ValidationError::DuplicateTransaction));
        assert_eq!(v.mempool.size(), 1);
    }

    #[test]
    fn rejects_zero_energy() {
        assert_rejected(tx("A", "B", 0, "A"), ValidationError::ZeroEnergy);
    }

    #[test]
    fn rejects_unknown_seller_and_buyer() {
        let unknown = || ValidationError::UnknownParticipant("X".to_string());
        assert_rejected(tx("X", "B", 500, "X"), unknown());
        assert_rejected(tx("A", "X", 500, "A"), unknown());
    }

    #[test]
    fn rejects_trade_with_self() {
        assert_rejected(tx("A", "A", 500, "A"), ValidationError::SameParticipant);
    }

    #[test]
    fn rejects_signer_other_than_seller() {
        assert_rejected(tx("A", "B", 500, "B"), ValidationError::InvalidSellerSignature);
    }

    #[test]
    fn rejects_changed_energy() {
        let mut t = tx("A", "B", 500, "A");
        t.energy_wh = 5000;
        assert_rejected(t, ValidationError::InvalidSellerSignature);
    }

    #[test]
    fn rejects_trade_not_confirmed_by_buyer() {
        let mut t = tx("A", "B", 500, "A");
        t.buyer_signature = None;
        assert_rejected(t, ValidationError::MissingBuyerSignature);
    }

    #[test]
    fn rejects_seller_signature_reused_as_buyer_signature() {
        let mut t = tx("A", "B", 500, "A");
        t.buyer_signature = Some(t.seller_signature.clone());
        assert_rejected(t, ValidationError::InvalidBuyerSignature);
    }

    #[test]
    fn signing_data_keeps_field_boundaries() {
        // Plain concatenation would give "G11500" for both of these.
        let mut a = tx("A", "G1", 1500, "A");
        let first = a.signing_data();
        a.buyer_gateway_id = "G11".to_string();
        a.energy_wh = 500;
        assert_ne!(first, a.signing_data());
    }

    #[test]
    fn block_takes_pending_transactions() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        assert!(create_block(&mut v).unwrap().is_none());

        let t = tx("A", "B", 500, "A");
        v.submit(t.clone()).unwrap();
        v.submit(tx("B", "A", 200, "B")).unwrap();

        let block = create_block(&mut v).unwrap().unwrap();
        assert_eq!(block.transactions.len(), 2);
        assert_eq!(block.transactions[0].id, t.id);
        assert_eq!(v.chain.block_count(), 1);
        assert_eq!(v.mempool.size(), 0);

        assert_eq!(v.submit(t), Err(ValidationError::DuplicateTransaction));
        assert!(create_block(&mut v).unwrap().is_none());
    }

    #[test]
    fn block_limit_leaves_the_rest_pending() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        v.max_block_transactions = 2;
        let txs: Vec<_> = (1..=5).map(|wh| tx("A", "B", wh, "A")).collect();
        for t in &txs {
            v.submit(t.clone()).unwrap();
        }

        let mut committed = Vec::new();
        let mut sizes = Vec::new();
        while let Some(block) = create_block(&mut v).unwrap() {
            sizes.push(block.transactions.len());
            committed.extend(block.transactions.into_iter().map(|t| t.id));
        }
        assert_eq!(sizes, [2, 2, 1]);
        assert_eq!(committed, txs.iter().map(|t| t.id.clone()).collect::<Vec<_>>());
    }

    #[test]
    fn rejects_old_transaction_after_restart() {
        let dir = TestDir::new();
        let t = tx("A", "B", 500, "A");
        let mut v = validator(&dir);
        v.submit(t.clone()).unwrap();
        create_block(&mut v).unwrap();
        drop(v);

        let mut v = validator(&dir);
        assert_eq!(v.chain.block_count(), 1);
        assert_eq!(v.submit(t), Err(ValidationError::DuplicateTransaction));
    }

    #[test]
    fn failed_save_keeps_transactions_pending() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        v.submit(tx("A", "B", 500, "A")).unwrap();

        std::fs::remove_dir_all(&dir.0).unwrap();
        assert!(matches!(create_block(&mut v), Err(ChainError::Storage(_))));
        assert_eq!((v.chain.block_count(), v.mempool.size()), (0, 1));

        std::fs::create_dir(&dir.0).unwrap();
        assert!(create_block(&mut v).unwrap().is_some());
        assert_eq!((v.chain.block_count(), v.mempool.size()), (1, 0));
    }
}
