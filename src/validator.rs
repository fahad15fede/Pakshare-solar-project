use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::block::{Block, BlockError};
use crate::blockchain::{Blockchain, ChainError};
use crate::consensus::{Ballot, NewRound, Proposal, ValidatorSet, Vote};
use crate::crypto::MLDSA;
use crate::mempool::{Mempool, PendingSave};
use crate::storage::{StorageError, read_json, write_atomic};
use crate::transaction::Transaction;

/// Default for `Validator::max_block_transactions`.
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    DuplicateTransaction,
    StillSaving,
    ZeroEnergy,
    UnknownParticipant(String),
    SameParticipant,
    InvalidSellerSignature,
    MissingBuyerSignature,
    InvalidBuyerSignature,
    Storage(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTransaction => write!(f, "duplicate transaction ID"),
            Self::StillSaving => write!(f, "transaction is still being saved, try again"),
            Self::ZeroEnergy => write!(f, "energy must be above 0 Wh"),
            Self::UnknownParticipant(id) => write!(f, "unknown participant: {id}"),
            Self::SameParticipant => write!(f, "seller and buyer are the same"),
            Self::InvalidSellerSignature => write!(f, "invalid seller signature"),
            Self::MissingBuyerSignature => write!(f, "not confirmed by the buyer"),
            Self::InvalidBuyerSignature => write!(f, "invalid buyer signature"),
            Self::Storage(e) => write!(f, "could not save the transaction: {e}"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Why a validator voted against a proposed block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalError {
    NotLeader { expected: String, found: String },
    OldRound { current: u64, found: u64 },
    SecondProposal,
    TooManyTransactions { limit: usize, found: usize },
    Block(BlockError),
    Transaction { id: String, error: ValidationError },
    Storage(String),
}

impl fmt::Display for ProposalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLeader { expected, found } => {
                write!(f, "proposed by {found}, but the leader is {expected}")
            }
            Self::OldRound { current, found } => {
                write!(f, "round {found} is over, now in round {current}")
            }
            Self::SecondProposal => write!(f, "another block was proposed in this round"),
            Self::TooManyTransactions { limit, found } => {
                write!(f, "{found} transactions, but the limit is {limit}")
            }
            Self::Block(e) => write!(f, "{e}"),
            Self::Transaction { id, error } => write!(f, "transaction {id}: {error}"),
            Self::Storage(e) => write!(f, "could not save the vote: {e}"),
        }
    }
}

impl std::error::Error for ProposalError {}

pub struct Validator {
    validators: ValidatorSet,
    ballot: Ballot,
    ballot_path: PathBuf,
    // Known gateways and the key used to verify each one's signatures.
    participants: HashMap<String, MLDSA>,
    pub mempool: Mempool,
    pub chain: Blockchain,
    pub max_block_transactions: usize,
}

impl Validator {
    /// Starts a validator, recovering the chain, the last vote and the pending
    /// transactions saved in `dir`. `gateways` are the known participants.
    pub fn open(
        validators: ValidatorSet,
        gateways: Vec<MLDSA>,
        dir: &Path,
    ) -> Result<Self, StorageError> {
        let ballot_path = dir.join("vote_state.json");
        let mut validator = Validator {
            validators,
            ballot: read_json(&ballot_path)?.unwrap_or_default(),
            ballot_path,
            participants: gateways
                .into_iter()
                .map(|key| (key.public_key_id.clone(), key))
                .collect(),
            mempool: Mempool::open(&dir.join("pending"))?,
            chain: Blockchain::open(dir)?,
            max_block_transactions: MAX_TRANSACTIONS_PER_BLOCK,
        };
        validator.check_recovered()?;
        Ok(validator)
    }

    fn check_recovered(&mut self) -> Result<(), StorageError> {
        // Hashes alone would not reveal a chain that was rewritten completely.
        for block in self.chain.blocks_from(0, usize::MAX) {
            for tx in &block.transactions {
                self.check_transaction(tx).map_err(|e| StorageError::InvalidFile {
                    path: self.chain.file_of(block.height),
                    reason: format!("transaction {}: {e}", tx.id),
                })?;
            }
        }

        // Left over if we stopped between saving a block and tidying up.
        let committed: Vec<Transaction> = self
            .mempool
            .pending()
            .iter()
            .filter(|tx| self.chain.contains_transaction(&tx.id))
            .cloned()
            .collect();
        self.mempool.remove_committed(&committed);

        // A damaged transaction would make every block we propose invalid.
        for tx in self.mempool.pending() {
            self.check_transaction(tx).map_err(|e| StorageError::InvalidFile {
                path: self.mempool.file_of(&tx.id).unwrap_or_default(),
                reason: e.to_string(),
            })?;
        }
        Ok(())
    }

    pub fn gateway_key(&self, id: &str) -> Option<&MLDSA> {
        self.participants.get(id)
    }

    /// Validates a transaction, saves it and adds it to the mempool.
    #[cfg(test)]
    pub fn submit(&mut self, tx: Transaction) -> Result<(), ValidationError> {
        let save = self.begin_submit(tx)?;
        let written = save.write();
        self.finish_submit(save, written)
    }

    /// First step of accepting a transaction: validates it. The caller then
    /// calls `PendingSave::write`, without holding any lock on the validator,
    /// and passes the result to `finish_submit`.
    pub fn begin_submit(&mut self, tx: Transaction) -> Result<PendingSave, ValidationError> {
        if self.chain.contains_transaction(&tx.id) || self.mempool.contains(&tx.id) {
            return Err(ValidationError::DuplicateTransaction);
        }
        // Not reported as a duplicate, since it could still be lost.
        if self.mempool.is_saving(&tx.id) {
            return Err(ValidationError::StillSaving);
        }
        self.check_transaction(&tx)?;
        Ok(self.mempool.begin_save(tx))
    }

    /// Last step. Once this returns Ok, the transaction is on disk and
    /// survives a crash.
    pub fn finish_submit(
        &mut self,
        save: PendingSave,
        written: Result<(), StorageError>,
    ) -> Result<(), ValidationError> {
        // Another validator's block may have included it in the meantime.
        let committed = self.chain.contains_transaction(&save.tx.id);
        self.mempool.finish_save(save, written.is_ok() && !committed);
        if committed {
            return Ok(());
        }
        written.map_err(|e| ValidationError::Storage(e.to_string()))
    }

    /// Builds a block of the oldest pending transactions, up to the block
    /// limit. Returns None if nothing is pending.
    pub fn build_block(&self) -> Option<Block> {
        let pending = self.mempool.pending();
        let count = pending.len().min(self.max_block_transactions);
        if count == 0 {
            return None;
        }
        Some(self.chain.build_next(pending[..count].to_vec()))
    }

    /// Whether there is something to decide at the current height.
    pub fn has_work(&self) -> bool {
        !self.mempool.pending().is_empty() || self.ballot().accepted.is_some()
    }

    /// This validator's promises and approvals at the current height.
    pub fn ballot(&self) -> Ballot {
        let height = self.chain.block_count();
        if self.ballot.height == height {
            self.ballot.clone()
        } else {
            Ballot {
                height,
                ..Ballot::default()
            }
        }
    }

    /// Agrees to ignore earlier rounds, and returns the proposal this
    /// validator last approved at this height, if any.
    pub fn promise(
        &mut self,
        leader_id: &str,
        request: &NewRound,
    ) -> Result<Option<Proposal>, ProposalError> {
        let mut ballot = self.check_turn(leader_id, request.height, request.round)?;
        if request.round > ballot.promised_round {
            ballot.promised_round = request.round;
            self.save_ballot(ballot.clone())?;
        }
        Ok(ballot.accepted)
    }

    /// Votes on a proposal. An approval is saved to disk before this returns.
    pub fn vote(&mut self, leader_id: &str, proposal: &Proposal) -> Vote {
        let result = self.accept(leader_id, proposal);
        Vote {
            height: proposal.block.height,
            round: proposal.round,
            block_hash: proposal.block.block_hash.clone(),
            approve: result.is_ok(),
            reason: result.err().map(|e| e.to_string()),
        }
    }

    fn accept(&mut self, leader_id: &str, proposal: &Proposal) -> Result<(), ProposalError> {
        let mut ballot = self.check_turn(leader_id, proposal.block.height, proposal.round)?;
        if let Some(accepted) = &ballot.accepted
            && accepted.round == proposal.round
            && accepted.block.block_hash != proposal.block.block_hash
        {
            return Err(ProposalError::SecondProposal);
        }
        self.verify_block(&proposal.block)?;

        ballot.promised_round = proposal.round;
        ballot.accepted = Some(proposal.clone());
        self.save_ballot(ballot)
    }

    // Checks that the height is current, the sender leads this round, and no
    // later round was promised.
    fn check_turn(&self, sender: &str, height: u64, round: u64) -> Result<Ballot, ProposalError> {
        let ballot = self.ballot();
        if height != ballot.height {
            return Err(ProposalError::Block(BlockError::WrongHeight {
                expected: ballot.height,
                found: height,
            }));
        }
        let leader = self.validators.leader(height, round);
        if sender != leader {
            return Err(ProposalError::NotLeader {
                expected: leader.to_string(),
                found: sender.to_string(),
            });
        }
        if round < ballot.promised_round {
            return Err(ProposalError::OldRound {
                current: ballot.promised_round,
                found: round,
            });
        }
        Ok(ballot)
    }

    fn save_ballot(&mut self, ballot: Ballot) -> Result<(), ProposalError> {
        let json = serde_json::to_vec(&ballot).expect("ballots always serialize to JSON");
        write_atomic(&self.ballot_path, &json)
            .map_err(|e| ProposalError::Storage(e.to_string()))?;
        self.ballot = ballot;
        Ok(())
    }

    /// Adds an approved block to the chain and drops its transactions from the
    /// mempool. If that fails they stay pending. Does not check approval.
    pub fn commit(&mut self, block: Block) -> Result<(), ChainError> {
        self.chain.append(block.clone())?;
        self.mempool.remove_committed(&block.transactions);
        Ok(())
    }

    /// Checks that a block fits on the chain and every trade in it is valid.
    pub fn verify_block(&self, block: &Block) -> Result<(), ProposalError> {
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
        let validators = ValidatorSet::new(vec![key("V")]).unwrap();
        Validator::open(validators, vec![key("A"), key("B")], &dir.0).unwrap()
    }

    // The only validator, so its own proposal needs no other votes.
    fn create_block(v: &mut Validator) -> Result<Option<Block>, ChainError> {
        let Some(block) = v.build_block() else {
            return Ok(None);
        };
        assert_eq!(v.verify_block(&block), Ok(()));
        v.commit(block.clone())?;
        Ok(Some(block))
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

    // One of four validators, so that rounds have different leaders.
    fn voter(dir: &TestDir) -> Validator {
        let keys = ["V0", "V1", "V2", "V3"].map(key).to_vec();
        let gateways = vec![key("A"), key("B")];
        Validator::open(ValidatorSet::new(keys).unwrap(), gateways, &dir.0).unwrap()
    }

    fn proposal(v: &Validator, round: u64, tx: Transaction) -> Proposal {
        Proposal {
            round,
            block: v.chain.build_next(vec![tx]),
        }
    }

    #[test]
    fn rejects_bad_proposals() {
        let dir = TestDir::new();
        let mut v = voter(&dir);
        let good = proposal(&v, 0, tx("A", "B", 500, "A"));

        let expected = ProposalError::NotLeader {
            expected: "V0".to_string(),
            found: "V1".to_string(),
        };
        assert_eq!(v.accept("V1", &good), Err(expected));

        let mut tampered = good.clone();
        tampered.block.transactions[0].energy_wh = 5000;
        let expected = ProposalError::Block(BlockError::WrongMerkleRoot);
        assert_eq!(v.accept("V0", &tampered), Err(expected));

        let mut offer = tx("A", "B", 500, "A");
        offer.buyer_signature = None;
        let expected = ProposalError::Transaction {
            id: offer.id.clone(),
            error: ValidationError::MissingBuyerSignature,
        };
        assert_eq!(v.accept("V0", &proposal(&v, 0, offer)), Err(expected));

        let mut big = good.clone();
        big.block = v.chain.build_next(vec![tx("A", "B", 1, "A"), tx("A", "B", 2, "A")]);
        v.max_block_transactions = 1;
        let expected = ProposalError::TooManyTransactions { limit: 1, found: 2 };
        assert_eq!(v.accept("V0", &big), Err(expected));

        assert!(v.ballot().accepted.is_none());
        assert!(v.vote("V0", &good).approve);
    }

    #[test]
    fn remembers_votes_and_promises_after_restart() {
        let dir = TestDir::new();
        let mut v = voter(&dir);
        let first = proposal(&v, 0, tx("A", "B", 1, "A"));
        let second = proposal(&v, 0, tx("A", "B", 2, "A"));
        assert_eq!(v.accept("V0", &first), Ok(()));
        drop(v);

        let mut v = voter(&dir);
        assert_eq!(v.accept("V0", &second), Err(ProposalError::SecondProposal));
        assert_eq!(v.accept("V0", &first), Ok(()), "same proposal again is fine");

        let request = NewRound { height: 0, round: 1 };
        let accepted = v.promise("V1", &request).unwrap().unwrap();
        assert_eq!(accepted.block.block_hash, first.block.block_hash);
        drop(v);

        let mut v = voter(&dir);
        let expected = ProposalError::OldRound { current: 1, found: 0 };
        assert_eq!(v.accept("V0", &first), Err(expected));
    }

    #[test]
    fn votes_do_not_carry_over_to_the_next_height() {
        let dir = TestDir::new();
        let mut v = voter(&dir);
        let first = proposal(&v, 4, tx("A", "B", 1, "A"));
        assert_eq!(v.accept("V0", &first), Ok(()));
        v.commit(first.block).unwrap();

        assert!(!v.has_work());
        let next = proposal(&v, 0, tx("A", "B", 2, "A"));
        assert_eq!(v.accept("V1", &next), Ok(()));
    }

    #[test]
    fn pending_transactions_survive_restart_in_order() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        // More than ten, so that sorting file names as text would fail.
        let txs: Vec<_> = (1..=12).map(|wh| tx("A", "B", wh, "A")).collect();
        for t in &txs {
            v.submit(t.clone()).unwrap();
        }
        drop(v);

        let mut v = validator(&dir);
        let ids = |v: &Validator| -> Vec<String> {
            v.mempool.pending().iter().map(|t| t.id.clone()).collect()
        };
        assert_eq!(ids(&v), txs.iter().map(|t| t.id.clone()).collect::<Vec<_>>());
        assert_eq!(v.submit(txs[0].clone()), Err(ValidationError::DuplicateTransaction));

        let new = tx("A", "B", 13, "A");
        v.submit(new.clone()).unwrap();
        assert_eq!(ids(&validator(&dir)).last(), Some(&new.id));

        create_block(&mut v).unwrap().unwrap();
        assert_eq!(validator(&dir).mempool.size(), 0);
    }

    #[test]
    fn transaction_counts_only_once_saved() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let t = tx("A", "B", 500, "A");
        let save = v.begin_submit(t.clone()).unwrap();
        assert_eq!(v.submit(t.clone()), Err(ValidationError::StillSaving));
        assert_eq!(v.mempool.size(), 0);
        let written = save.write();
        assert_eq!(v.finish_submit(save, written), Ok(()));
        assert_eq!(v.submit(t), Err(ValidationError::DuplicateTransaction));
    }

    #[test]
    fn transaction_committed_while_saving_does_not_stay_pending() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let t = tx("A", "B", 500, "A");
        let save = v.begin_submit(t.clone()).unwrap();
        let written = save.write();
        v.commit(v.chain.build_next(vec![t])).unwrap();
        assert_eq!(v.finish_submit(save, written), Ok(()));
        assert_eq!(v.mempool.size(), 0);
        assert_eq!(std::fs::read_dir(dir.0.join("pending")).unwrap().count(), 0);
    }

    #[test]
    fn unfinished_file_is_removed_on_start() {
        let dir = TestDir::new();
        drop(validator(&dir));
        std::fs::write(dir.0.join("pending/7.json.tmp"), "").unwrap();
        assert_eq!(validator(&dir).mempool.size(), 0);
        assert!(!dir.0.join("pending/7.json.tmp").exists());
    }

    #[test]
    fn leftover_file_of_committed_transaction_is_removed() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let t = tx("A", "B", 500, "A");
        v.submit(t.clone()).unwrap();
        let file = v.mempool.file_of(&t.id).unwrap();
        let saved = std::fs::read(&file).unwrap();
        create_block(&mut v).unwrap();
        assert!(!file.exists());

        // As if we had crashed before removing it.
        std::fs::write(&file, saved).unwrap();
        assert_eq!(validator(&dir).mempool.size(), 0);
        assert!(!file.exists());
    }

    #[test]
    fn transaction_that_cannot_be_saved_is_rejected() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        std::fs::remove_dir_all(dir.0.join("pending")).unwrap();
        let result = v.submit(tx("A", "B", 500, "A"));
        assert!(matches!(result, Err(ValidationError::Storage(_))));
        assert_eq!(v.mempool.size(), 0);
    }

    #[test]
    fn refuses_to_start_with_forged_chain() {
        // Correct hashes, but the trade is signed by someone else.
        let dir = TestDir::new();
        let mut v = validator(&dir);
        v.commit(v.chain.build_next(vec![tx("A", "B", 500, "B")])).unwrap();

        let set = ValidatorSet::new(vec![key("V")]).unwrap();
        let error = Validator::open(set, vec![key("A"), key("B")], &dir.0).err().unwrap();
        let error = error.to_string();
        assert!(error.contains("block_0.json") && error.contains("invalid seller"), "{error}");
    }

    #[test]
    fn refuses_to_start_with_damaged_pending_transaction() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let t = tx("A", "B", 500, "A");
        v.submit(t.clone()).unwrap();
        let file = v.mempool.file_of(&t.id).unwrap();
        let json = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, json.replace(":500", ":5000")).unwrap();

        let set = ValidatorSet::new(vec![key("V")]).unwrap();
        let error = Validator::open(set, vec![key("A"), key("B")], &dir.0).err().unwrap();
        assert!(error.to_string().contains("invalid seller signature"), "{error}");
    }
}
