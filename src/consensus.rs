use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use crate::block::Block;
use crate::blockchain::ChainError;
use crate::crypto::MLDSA;
use crate::storage::StorageError;
use crate::transaction::Transaction;
use crate::validator::{ProposalError, ValidationError, Validator};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorSetError {
    Empty,
    Duplicate(String),
}

impl fmt::Display for ValidatorSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "at least one validator is required"),
            Self::Duplicate(id) => write!(f, "validator listed twice: {id}"),
        }
    }
}

impl std::error::Error for ValidatorSetError {}

/// The permissioned validators, in rotation order. Every validator must use
/// the same list in the same order.
#[derive(Debug, Clone)]
pub struct ValidatorSet {
    ids: Vec<String>,
}

impl ValidatorSet {
    pub fn new(ids: Vec<String>) -> Result<Self, ValidatorSetError> {
        if ids.is_empty() {
            return Err(ValidatorSetError::Empty);
        }
        let mut seen = HashSet::new();
        if let Some(id) = ids.iter().find(|id| !seen.insert(*id)) {
            return Err(ValidatorSetError::Duplicate(id.clone()));
        }
        Ok(ValidatorSet { ids })
    }

    /// The validator allowed to propose the block at this height.
    pub fn leader(&self, height: u64) -> &str {
        &self.ids[self.leader_index(height)]
    }

    fn leader_index(&self, height: u64) -> usize {
        (height % self.ids.len() as u64) as usize
    }

    /// Approvals needed to accept a block: more than half of all validators.
    pub fn quorum(&self) -> usize {
        self.ids.len() / 2 + 1
    }

    /// Whether enough different validators approved this exact block.
    pub fn is_approved(&self, block: &Block, votes: &[Vote]) -> bool {
        let approvals: HashSet<&String> = votes
            .iter()
            .filter(|v| v.result.is_ok() && v.block_hash == block.block_hash)
            .map(|v| &v.validator_id)
            .filter(|id| self.ids.contains(id))
            .collect();
        approvals.len() >= self.quorum()
    }
}

/// A block put forward by a leader. Not signed yet: validators are trusted
/// and run in one process until Phase 6.
#[derive(Debug, Clone)]
pub struct Proposal {
    pub leader_id: String,
    pub block: Block,
}

/// One validator's answer to a proposal, with the reason if it is a no.
#[derive(Debug, Clone)]
pub struct Vote {
    pub validator_id: String,
    pub block_hash: String,
    pub result: Result<(), ProposalError>,
}

/// What happened to one proposal.
#[derive(Debug)]
pub struct Round {
    pub proposal: Proposal,
    pub votes: Vec<Vote>,
    pub approved: bool,
    /// Validators that could not add an approved block, for example because
    /// they are missing earlier blocks or their disk failed.
    pub failed_commits: Vec<(String, ChainError)>,
}

/// All validators in one process, talking through function calls.
/// Phase 6 replaces this with real networking.
pub struct LocalNetwork {
    validators: ValidatorSet,
    // One per entry in `validators`, in the same order.
    nodes: Vec<Validator>,
}

impl LocalNetwork {
    /// Starts every validator, each with its own chain in `base_dir/<id>`.
    pub fn open(validators: ValidatorSet, base_dir: &Path) -> Result<Self, StorageError> {
        let nodes = validators
            .ids
            .iter()
            .map(|id| Validator::open(id.clone(), validators.clone(), &base_dir.join(id)))
            .collect::<Result<_, _>>()?;
        Ok(LocalNetwork { validators, nodes })
    }

    pub fn register_gateway(&mut self, key: MLDSA) {
        for node in &mut self.nodes {
            node.register(key.clone());
        }
    }

    /// Sends a transaction to every validator. Returns the first rejection.
    pub fn submit(&mut self, tx: &Transaction) -> Result<(), ValidationError> {
        let results: Vec<_> = self.nodes.iter_mut().map(|n| n.submit(tx.clone())).collect();
        results.into_iter().collect()
    }

    /// Runs one round: the leader proposes, everyone votes, and an approved
    /// block is added to every chain. Returns None if the leader has nothing
    /// to propose.
    pub fn run_round(&mut self) -> Option<Round> {
        let height = self.block_count();
        let leader = &self.nodes[self.validators.leader_index(height)];
        let proposal = leader.propose()?;
        Some(self.decide(proposal))
    }

    fn decide(&mut self, proposal: Proposal) -> Round {
        let votes: Vec<Vote> = self.nodes.iter().map(|n| n.vote(&proposal)).collect();
        let approved = self.validators.is_approved(&proposal.block, &votes);

        let mut failed_commits = Vec::new();
        if approved {
            for node in &mut self.nodes {
                if let Err(e) = node.commit(proposal.block.clone()) {
                    failed_commits.push((node.id().to_string(), e));
                }
            }
        }
        Round {
            proposal,
            votes,
            approved,
            failed_commits,
        }
    }

    /// Length of the longest chain among the validators.
    pub fn block_count(&self) -> u64 {
        self.nodes.iter().map(|n| n.chain.block_count()).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::BlockError;
    use crate::crypto::PostQuantumSignature;
    use crate::storage::TestDir;

    const IDS: [&str; 4] = ["V_A", "V_B", "V_C", "V_D"];

    fn set() -> ValidatorSet {
        ValidatorSet::new(IDS.map(String::from).to_vec()).unwrap()
    }

    fn network(dir: &TestDir) -> LocalNetwork {
        let mut net = LocalNetwork::open(set(), &dir.0).unwrap();
        net.register_gateway(MLDSA::new("A".to_string()));
        net.register_gateway(MLDSA::new("B".to_string()));
        net
    }

    fn offer() -> Transaction {
        let seller = MLDSA::new("A".to_string());
        Transaction::new("A".to_string(), "B".to_string(), 500, &seller)
    }

    fn trade() -> Transaction {
        let mut tx = offer();
        tx.buyer_signature = Some(MLDSA::new("B".to_string()).sign(&tx.signing_data()));
        tx
    }

    fn approvals(round: &Round) -> usize {
        round.votes.iter().filter(|v| v.result.is_ok()).count()
    }

    fn assert_all_reject(net: &mut LocalNetwork, proposal: Proposal, expected: ProposalError) {
        let before = net.block_count();
        let round = net.decide(proposal);
        assert!(!round.approved);
        for vote in &round.votes {
            assert_eq!(vote.result, Err(expected.clone()));
        }
        assert_eq!(net.block_count(), before);
    }

    #[test]
    fn validator_set_must_be_usable() {
        assert_eq!(ValidatorSet::new(vec![]).unwrap_err(), ValidatorSetError::Empty);
        let ids = vec!["A".to_string(), "A".to_string()];
        let expected = ValidatorSetError::Duplicate("A".to_string());
        assert_eq!(ValidatorSet::new(ids).unwrap_err(), expected);
    }

    #[test]
    fn quorum_is_more_than_half() {
        let quorum = |n: usize| {
            ValidatorSet::new((0..n).map(|i| i.to_string()).collect()).unwrap().quorum()
        };
        assert_eq!([1, 2, 3, 4, 5].map(quorum), [1, 2, 2, 3, 3]);
    }

    #[test]
    fn leaders_rotate_and_chains_stay_identical() {
        let dir = TestDir::new();
        let mut net = network(&dir);
        let mut leaders = Vec::new();
        for _ in 0..5 {
            net.submit(&trade()).unwrap();
            let round = net.run_round().unwrap();
            assert!(round.approved && round.failed_commits.is_empty());
            assert_eq!(approvals(&round), 4);
            leaders.push(round.proposal.leader_id);
            for node in &net.nodes {
                assert_eq!(node.chain.tip_hash(), round.proposal.block.block_hash);
                assert_eq!(node.mempool.size(), 0);
            }
        }
        assert_eq!(leaders, ["V_A", "V_B", "V_C", "V_D", "V_A"]);
    }

    #[test]
    fn no_round_without_transactions() {
        let dir = TestDir::new();
        assert!(network(&dir).run_round().is_none());
    }

    #[test]
    fn rotation_continues_after_restart() {
        let dir = TestDir::new();
        let tx = trade();
        let mut net = network(&dir);
        net.submit(&tx).unwrap();
        net.run_round().unwrap();
        drop(net);

        let mut net = network(&dir);
        assert_eq!(net.submit(&tx), Err(ValidationError::DuplicateTransaction));
        net.submit(&trade()).unwrap();
        assert_eq!(net.run_round().unwrap().proposal.leader_id, "V_B");
    }

    #[test]
    fn rejects_proposal_out_of_turn() {
        let dir = TestDir::new();
        let mut net = network(&dir);
        net.submit(&trade()).unwrap();
        let proposal = net.nodes[1].propose().unwrap();
        let expected = ProposalError::NotLeader {
            expected: "V_A".to_string(),
            found: "V_B".to_string(),
        };
        assert_all_reject(&mut net, proposal, expected);
    }

    #[test]
    fn rejects_block_containing_invalid_transaction() {
        // Correct hashes, but the trade was never confirmed by the buyer.
        let dir = TestDir::new();
        let mut net = network(&dir);
        let tx = offer();
        let expected = ProposalError::Transaction {
            id: tx.id.clone(),
            error: ValidationError::MissingBuyerSignature,
        };
        let proposal = Proposal {
            leader_id: "V_A".to_string(),
            block: net.nodes[0].chain.build_next(vec![tx]),
        };
        assert_all_reject(&mut net, proposal, expected);
    }

    #[test]
    fn rejects_tampered_and_oversized_blocks() {
        let dir = TestDir::new();
        let mut net = network(&dir);
        net.submit(&trade()).unwrap();
        net.submit(&trade()).unwrap();
        let proposal = net.nodes[0].propose().unwrap();

        let mut tampered = proposal.clone();
        tampered.block.transactions[0].energy_wh = 5000;
        let expected = ProposalError::Block(BlockError::WrongMerkleRoot);
        assert_all_reject(&mut net, tampered, expected);

        for node in &mut net.nodes {
            node.max_block_transactions = 1;
        }
        let expected = ProposalError::TooManyTransactions { limit: 1, found: 2 };
        assert_all_reject(&mut net, proposal, expected);
    }

    #[test]
    fn needs_three_of_four_distinct_approvals() {
        let dir = TestDir::new();
        let net = network(&dir);
        let block = net.nodes[0].chain.build_next(vec![trade()]);
        let vote = |id: &str| Vote {
            validator_id: id.to_string(),
            block_hash: block.block_hash.clone(),
            result: Ok(()),
        };
        let approved = |votes: &[Vote]| set().is_approved(&block, votes);

        assert!(approved(&[vote("V_A"), vote("V_B"), vote("V_C")]));
        assert!(!approved(&[vote("V_A"), vote("V_B")]));
        assert!(!approved(&[vote("V_A"), vote("V_B"), vote("V_B")]));
        assert!(!approved(&[vote("V_A"), vote("V_B"), vote("stranger")]));

        let mut other_block = vote("V_C");
        other_block.block_hash = "other".to_string();
        assert!(!approved(&[vote("V_A"), vote("V_B"), other_block]));
    }

    #[test]
    fn one_validator_behind_does_not_stop_the_round() {
        let dir = TestDir::new();
        let mut net = network(&dir);
        net.submit(&trade()).unwrap();
        net.run_round().unwrap();
        drop(net);

        // V_D loses its saved chain.
        std::fs::remove_dir_all(dir.0.join("V_D")).unwrap();
        let mut net = network(&dir);
        net.submit(&trade()).unwrap();
        let round = net.run_round().unwrap();
        assert!(round.approved);
        assert_eq!(approvals(&round), 3);
        assert_eq!(round.failed_commits.len(), 1);
        assert_eq!(round.failed_commits[0].0, "V_D");
        assert_eq!(net.block_count(), 2);
    }
}
