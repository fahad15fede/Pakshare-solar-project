//! A validator: checks what nodes send, agrees on blocks with the others
//! and keeps the chain. `Validator` decides, `server` does the talking.

pub mod block;
pub mod blockchain;
pub mod consensus;
pub mod mempool;
pub mod server;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use uuid::Uuid;

use crate::validator::block::{Block, BlockError, Rollups};
use crate::validator::blockchain::{
    Blockchain, CLOCK_TOLERANCE_MS, ChainConfig, ChainError, Snapshot, time_ms,
};
use crate::validator::consensus::{Ballot, Commit, NewRound, Proposal, ValidatorSet, Vote};
use crate::crypto::MLDSA;
use crate::validator::mempool::{Mempool, PendingSave};
use crate::settlement::{
    MAX_RECORD_PRICE, MAX_RECORD_WH, MIN_TRADE_WH, Participants, Record, Settlement,
};
use crate::storage::{StorageError, read_json, write_atomic};
use crate::transaction::Transaction;

/// Default for `Validator::max_block_transactions`.
pub const MAX_TRANSACTIONS_PER_BLOCK: usize = 100;

/// How many settlements of the same seller and buyer may be pending. Keeps
/// memory small if there is no majority for a long time; the seller and buyer
/// keep the others.
const MAX_AHEAD: u64 = 500;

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
    InvalidId,
    WrongRoute { rollup: bool },
    TooMuchEnergy,
    TooLittleEnergy,
    PriceTooHigh,
    Untimely,
    TooFarAhead,
    InvalidTotals,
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
            Self::InvalidId => write!(f, "invalid ID"),
            Self::WrongRoute { rollup: true } => {
                write!(f, "this trade must be part of a settlement")
            }
            Self::WrongRoute { rollup: false } => write!(f, "this trade must be settled directly"),
            Self::TooMuchEnergy => write!(f, "energy is above the limit of {MAX_RECORD_WH} Wh"),
            Self::TooLittleEnergy => write!(f, "energy of a trade is below {MIN_TRADE_WH} Wh"),
            Self::PriceTooHigh => write!(f, "price is above the limit of {MAX_RECORD_PRICE}"),
            Self::TooFarAhead => write!(f, "too many earlier settlements are missing"),
            Self::Untimely => write!(f, "trade is too old or from the future"),
            Self::InvalidTotals => write!(f, "settlement totals or period are not valid"),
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
    FromTheFuture,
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
            Self::FromTheFuture => write!(f, "block time is ahead of this validator's clock"),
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
    participants: Arc<Participants>,
    pub mempool: Mempool,
    pub chain: Blockchain,
    pub max_block_transactions: usize,
}

impl Validator {
    /// Starts a validator, recovering the chain, the last vote and the pending
    /// transactions saved in `dir`.
    #[cfg(test)]
    pub fn open(
        validators: ValidatorSet,
        participants: impl Into<Participants>,
        dir: &Path,
    ) -> Result<Self, StorageError> {
        Self::open_with(validators, participants, dir, ChainConfig::endless_hour())
    }

    /// The same, with settings for checkpoints and pruning.
    pub fn open_with(
        validators: ValidatorSet,
        participants: impl Into<Participants>,
        dir: &Path,
        config: ChainConfig,
    ) -> Result<Self, StorageError> {
        let ballot_path = dir.join("vote_state.json");
        let mut validator = Validator {
            validators,
            ballot: read_json(&ballot_path)?.unwrap_or_default(),
            ballot_path,
            participants: Arc::new(participants.into()),
            mempool: Mempool::open(&dir.join("pending"))?,
            chain: Blockchain::open_with(dir, config)?,
            max_block_transactions: MAX_TRANSACTIONS_PER_BLOCK,
        };
        validator.check_recovered()?;
        Ok(validator)
    }

    fn check_recovered(&mut self) -> Result<(), StorageError> {
        // Hashes alone would not reveal a chain that was rewritten completely.
        // The votes for the newest block cover everything before it.
        let newest = self.chain.block_count().saturating_sub(1);
        for commit in self.chain.blocks_from(newest, 1)? {
            if !self.validators.is_approved(&commit) {
                return Err(StorageError::InvalidFile {
                    path: self.chain.block_path(newest),
                    reason: "not enough valid votes".to_string(),
                });
            }
        }

        // Left over if we stopped between saving a block and tidying up.
        self.tidy_mempool();

        // A damaged transaction would make every block we propose invalid.
        for tx in self.mempool.pending() {
            self.check_record(tx).map_err(|e| StorageError::InvalidFile {
                path: self.mempool.file_of(tx.id()).unwrap_or_default(),
                reason: e.to_string(),
            })?;
        }
        Ok(())
    }

    // Drops what is in the chain already or can never get into it.
    fn tidy_mempool(&mut self) {
        let useless = |record: &&Record| {
            let expired = matches!(record, Record::Trade(tx) if self.chain.is_expired(tx));
            expired || self.chain.state().contains(record)
        };
        let useless: Vec<Record> =
            self.mempool.pending().iter().filter(useless).cloned().collect();
        self.mempool.remove_committed(&useless);
    }

    pub fn participant_key(&self, id: &str) -> Option<&MLDSA> {
        self.participants.nodes.get(id)
    }

    /// Validates a transaction, saves it and adds it to the mempool.
    #[cfg(test)]
    pub fn submit(&mut self, tx: impl Into<Record>) -> Result<(), ValidationError> {
        let tx = tx.into();
        self.check_new(&tx)?.run(&tx)?;
        let save = self.begin_submit(tx)?;
        let written = save.write();
        self.finish_submit(save, written)
    }

    /// Whether a record is new, and what is left to check about it. That is
    /// slow and needs no access to the validator.
    pub fn check_new(&self, record: &Record) -> Result<RecordCheck, ValidationError> {
        self.check_unknown(record)?;
        Ok(RecordCheck(self.participants.clone()))
    }

    fn check_unknown(&self, tx: &Record) -> Result<(), ValidationError> {
        if self.chain.state().contains(tx) || self.mempool.contains(tx.id()) {
            return Err(ValidationError::DuplicateTransaction);
        }
        // Not reported as a duplicate, since it could still be lost.
        if self.mempool.is_saving(tx.id()) {
            return Err(ValidationError::StillSaving);
        }
        match tx {
            Record::Trade(trade) if !Blockchain::is_timely(trade, now_ms()) => {
                Err(ValidationError::Untimely)
            }
            Record::Settlement(s)
                if s.sequence >= self.chain.state().next_settlement(&s.pair()) + MAX_AHEAD =>
            {
                Err(ValidationError::TooFarAhead)
            }
            _ => Ok(()),
        }
    }

    /// First step of accepting a transaction whose contents were checked. The
    /// caller then calls `PendingSave::write`, without holding any lock on the validator,
    /// and passes the result to `finish_submit`.
    pub fn begin_submit(&mut self, tx: Record) -> Result<PendingSave, ValidationError> {
        self.check_unknown(&tx)?;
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
        let committed = self.chain.state().contains(&save.tx);
        self.mempool.finish_save(save, written.is_ok() && !committed);
        if committed {
            return Ok(());
        }
        written.map_err(|e| ValidationError::Storage(e.to_string()))
    }

    /// Builds a block of the oldest pending transactions, up to the block
    /// limit. The block may be empty if an hour or a day has to be rolled up.
    /// Returns None if there is nothing to do.
    pub fn build_block(&self) -> Option<Block> {
        let pending = self.mempool.pending();
        let selected = self.chain.select(pending, self.max_block_transactions);
        if selected.is_empty() && !self.chain.needs_closing() {
            return None;
        }
        Some(self.chain.build_next(selected.into_iter().cloned().collect::<Vec<Record>>()))
    }

    /// Whether there is something to decide at the current height.
    pub fn has_work(&self) -> bool {
        self.ballot().accepted.is_some()
            || self.chain.can_use_any(self.mempool.pending())
            || self.chain.needs_closing()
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
        // Only checked while voting: once a majority approved, it is final.
        let time = time_ms(&proposal.block.timestamp).unwrap_or(u64::MAX);
        if time > now_ms().saturating_add(CLOCK_TOLERANCE_MS) {
            return Err(ProposalError::FromTheFuture);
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

    /// Checks that a block was approved, adds it to the chain and drops its
    /// transactions from the mempool. If that fails they stay pending.
    pub fn commit(&mut self, commit: &Commit) -> Result<(), ChainError> {
        if !self.validators.is_approved(commit) {
            return Err(ChainError::NotApproved);
        }
        self.chain.append(commit)?;
        self.mempool.remove_committed(&commit.block.transactions);
        if commit.block.rollups != Rollups::default() {
            self.tidy_mempool();
        }
        Ok(())
    }

    /// Continues from a checkpoint of another validator, because the blocks
    /// this one is missing were pruned.
    pub fn restore(&mut self, snapshot: Snapshot) -> Result<(), ChainError> {
        if !self.validators.is_approved(&snapshot.commit) {
            return Err(ChainError::NotApproved);
        }
        self.chain.restore(snapshot)?;
        self.tidy_mempool();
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
            self.check_record(tx)
                .map_err(|error| ProposalError::Transaction {
                    id: tx.id().to_string(),
                    error,
                })?;
        }
        Ok(())
    }

    // Checks everything except duplicates.
    fn check_record(&self, record: &Record) -> Result<(), ValidationError> {
        check_record(record, &self.participants)
    }
}

/// The part of checking a record that needs no lock.
pub struct RecordCheck(Arc<Participants>);

impl RecordCheck {
    pub fn run(&self, record: &Record) -> Result<(), ValidationError> {
        check_record(record, &self.0)
    }
}

fn check_record(record: &Record, participants: &Participants) -> Result<(), ValidationError> {
    match record {
        Record::Trade(tx) => check_trade(tx, participants, false),
        Record::Settlement(settlement) => check_settlement(settlement, participants),
    }
}

fn check_settlement(
    settlement: &Settlement,
    participants: &Participants,
) -> Result<(), ValidationError> {
    if !settlement.has_expected_id() {
        return Err(ValidationError::InvalidId);
    }
    if settlement.period_start >= settlement.period_end || settlement.trade_count == 0 {
        return Err(ValidationError::InvalidTotals);
    }
    if settlement.energy_wh < settlement.trade_count.saturating_mul(MIN_TRADE_WH) {
        return Err(ValidationError::TooLittleEnergy);
    }
    check_parties(
        &settlement.seller_node,
        &settlement.buyer_node,
        (settlement.energy_wh, settlement.price),
        participants,
        |key| settlement.verify_seller(key),
        |key| settlement.verify_buyer(key),
    )
}

/// Checks a trade that is about to be settled as part of a settlement, if
/// `rollup`, or else directly in the chain.
pub fn check_trade(
    tx: &Transaction,
    participants: &Participants,
    rollup: bool,
) -> Result<(), ValidationError> {
    // Settlement IDs have another form, so no trade can take one.
    if Uuid::parse_str(&tx.id).is_err() {
        return Err(ValidationError::InvalidId);
    }
    if tx.rollup != rollup {
        return Err(ValidationError::WrongRoute { rollup: tx.rollup });
    }
    if rollup && tx.energy_wh < MIN_TRADE_WH {
        return Err(ValidationError::TooLittleEnergy);
    }
    check_parties(
        &tx.seller_node,
        &tx.buyer_node,
        (tx.energy_wh, tx.price),
        participants,
        |key| tx.verify_seller(key),
        |key| tx.verify_buyer(key),
    )
}

// The rules shared by trades and settlements. Cheap ones run first; verifying
// signatures is the expensive step. A missing buyer signature is reported last,
// so it means that everything else is fine.
fn check_parties(
    seller: &str,
    buyer: &str,
    (energy_wh, price): (u64, u64),
    participants: &Participants,
    verify_seller: impl Fn(&MLDSA) -> bool,
    verify_buyer: impl Fn(&MLDSA) -> Option<bool>,
) -> Result<(), ValidationError> {
    if energy_wh == 0 {
        return Err(ValidationError::ZeroEnergy);
    }
    if energy_wh > MAX_RECORD_WH {
        return Err(ValidationError::TooMuchEnergy);
    }
    if price > MAX_RECORD_PRICE {
        return Err(ValidationError::PriceTooHigh);
    }
    let key = |id: &str| {
        let key = participants.nodes.get(id);
        key.ok_or_else(|| ValidationError::UnknownParticipant(id.to_string()))
    };
    let (seller_key, buyer_key) = (key(seller)?, key(buyer)?);
    if seller == buyer {
        return Err(ValidationError::SameParticipant);
    }
    if !verify_seller(seller_key) {
        return Err(ValidationError::InvalidSellerSignature);
    }
    match verify_buyer(buyer_key) {
        Some(true) => Ok(()),
        Some(false) => Err(ValidationError::InvalidBuyerSignature),
        None => Err(ValidationError::MissingBuyerSignature),
    }
}

/// Milliseconds since 1970.
pub fn now_ms() -> u64 {
    u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PostQuantumSignature;
    use crate::storage::TestDir;
    use crate::transaction::set_energy;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn validator(dir: &TestDir) -> Validator {
        let validators = ValidatorSet::new(vec![key("V")]).unwrap();
        Validator::open(validators, vec![key("A"), key("B")], &dir.0).unwrap()
    }

    fn approved(block: Block) -> Commit {
        Commit::approved_by(block, 0, &["V"])
    }

    // The only validator, so its own proposal needs no other votes.
    fn create_block(v: &mut Validator) -> Result<Option<Block>, ChainError> {
        let Some(block) = v.build_block() else {
            return Ok(None);
        };
        assert_eq!(v.verify_block(&block), Ok(()));
        v.commit(&approved(block.clone()))?;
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
        let pending: Vec<_> = v.mempool.pending().iter().map(|t| t.id().to_string()).collect();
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
        a.buyer_node = "G11".to_string();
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
        assert_eq!(block.transactions[0].id(), t.id);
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
            committed.extend(block.transactions.into_iter().map(|t| t.id().to_string()));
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
        let nodes = vec![key("A"), key("B")];
        Validator::open(ValidatorSet::new(keys).unwrap(), nodes, &dir.0).unwrap()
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
        set_energy(&mut tampered.block.transactions[0], 5000);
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
        let ids = ["V0", "V1", "V2"];
        v.commit(&Commit::approved_by(first.block, 4, &ids)).unwrap();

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
            v.mempool.pending().iter().map(|t| t.id().to_string()).collect()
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
        let save = v.begin_submit(t.clone().into()).unwrap();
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
        let save = v.begin_submit(t.clone().into()).unwrap();
        let written = save.write();
        v.commit(&approved(v.chain.build_next(vec![t]))).unwrap();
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
        // Correct hashes, but the validator never voted for this block.
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let block = v.chain.build_next(vec![tx("A", "B", 500, "A")]);
        let forged = Commit::approved_by(block, 0, &["X"]);
        assert!(matches!(v.commit(&forged), Err(ChainError::NotApproved)));
        v.chain.append(&forged).unwrap();

        let set = ValidatorSet::new(vec![key("V")]).unwrap();
        let error = Validator::open(set, vec![key("A"), key("B")], &dir.0).err().unwrap();
        let error = error.to_string();
        assert!(error.contains("block_0.json") && error.contains("valid votes"), "{error}");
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

    fn settlement(sequence: u64, trades: &[Transaction]) -> Settlement {
        let mut s = Settlement::new(trades, "B", sequence, 1000, 2000, &key("A"));
        s.buyer_signature = Some(key("B").sign(&s.signing_data()));
        s
    }

    #[test]
    fn settlement_goes_into_a_block_once() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let s = settlement(0, &[tx("A", "B", 500, "A"), tx("A", "B", 200, "A")]);
        assert_eq!(v.submit(s.clone()), Ok(()));
        let block = create_block(&mut v).unwrap().unwrap();
        assert_eq!(block.transactions[0].id(), "A>B#0");
        assert_eq!(v.chain.state().balances["A"].sold_wh, 700);
        assert_eq!(v.chain.state().balances["A"].earned, 1400);
        assert_eq!(v.chain.state().balances["B"].bought_wh, 700);

        let mut v = validator(&dir);
        assert_eq!(v.submit(s), Err(ValidationError::DuplicateTransaction));
    }

    #[test]
    fn settlement_waits_for_the_one_before_it() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let trades = [tx("A", "B", 500, "A")];
        v.submit(settlement(1, &trades)).unwrap();
        assert!(!v.has_work());
        assert!(create_block(&mut v).unwrap().is_none());
        v.submit(settlement(0, &trades)).unwrap();
        assert!(v.has_work());
        let block = create_block(&mut v).unwrap().unwrap();
        let ids: Vec<_> = block.transactions.iter().map(Record::id).collect();
        assert_eq!(ids, ["A>B#0", "A>B#1"]);
    }

    #[test]
    fn rejects_bad_settlements() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let good = settlement(0, &[tx("A", "B", 500, "A")]);
        let mut check = |change: fn(&mut Settlement), expected| {
            let mut changed = good.clone();
            change(&mut changed);
            assert_eq!(v.submit(changed), Err(expected));
        };
        check(|s| s.trade_count = 0, ValidationError::InvalidTotals);
        check(|s| s.period_start = 2000, ValidationError::InvalidTotals);
        check(|s| s.id = "A>B#1".to_string(), ValidationError::InvalidId);
        check(|s| s.energy_wh = 0, ValidationError::TooLittleEnergy);
        check(|s| s.energy_wh = MAX_RECORD_WH + 1, ValidationError::TooMuchEnergy);
        check(|s| s.price = MAX_RECORD_PRICE + 1, ValidationError::PriceTooHigh);
        check(|s| s.price += 1, ValidationError::InvalidSellerSignature);
        check(|s| s.energy_wh = 99, ValidationError::TooLittleEnergy);
        check(|s| s.energy_wh = 501, ValidationError::InvalidSellerSignature);
        check(|s| s.trade_count = 2, ValidationError::InvalidSellerSignature);
        check(|s| s.merkle_root.clear(), ValidationError::InvalidSellerSignature);
        // The seller alone cannot claim a sale.
        check(|s| s.buyer_signature = None, ValidationError::MissingBuyerSignature);
        let own = |s: &mut Settlement| s.buyer_signature = Some(key("A").sign(&s.signing_data()));
        check(own, ValidationError::InvalidBuyerSignature);
        assert_eq!(v.submit(good), Ok(()));
    }

    #[test]
    fn trade_can_only_take_its_signed_route() {
        let dir = TestDir::new();
        let mut v = validator(&dir);
        let mut t = Transaction::offer(true, "A".to_string(), "B".to_string(), 100, 5, &key("A"));
        t.buyer_signature = Some(key("B").sign(&t.signing_data()));
        let expected = ValidationError::WrongRoute { rollup: true };
        assert_eq!(v.submit(t.clone()), Err(expected));
        assert_eq!(check_trade(&t, &v.participants, true), Ok(()));

        // Changing the route breaks the signatures.
        t.rollup = false;
        assert_eq!(v.submit(t), Err(ValidationError::InvalidSellerSignature));
    }

    #[test]
    fn trade_cannot_block_a_settlement_id() {
        let mut t = tx("A", "B", 500, "A");
        t.id = "A>B#0".to_string();
        assert_rejected(t, ValidationError::InvalidId);
    }

    #[test]
    fn rejects_trades_with_a_wrong_time() {
        for hours in [-25, 1] {
            let mut t = tx("A", "B", 500, "A");
            t.timestamp = (Utc::now() + chrono::Duration::hours(hours)).to_rfc3339();
            assert_rejected(t, ValidationError::Untimely);
        }
    }

    #[test]
    fn does_not_vote_for_a_block_from_the_future() {
        let dir = TestDir::new();
        let mut v = voter(&dir);
        let mut t = tx("A", "B", 500, "A");
        let time = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        t.timestamp = time.clone();
        let block = Block::new(0, "0".repeat(64), time, Rollups::default(), vec![t]);
        let proposal = Proposal { round: 0, block };
        assert_eq!(v.accept("V0", &proposal), Err(ProposalError::FromTheFuture));
    }
}
