//! Consensus rules and message contents. `Validator` applies the rules and
//! `Node` carries the messages.
//!
//! Each height is decided in rounds, each with one leader. Round 0 belongs to
//! the regular leader. If no block is approved in time, the next validator
//! leads round 1, and so on.
//!
//! A replacement leader cannot know whether an earlier leader's block was
//! already approved, so it first asks the others what they voted for
//! (`NewRound`) and must propose that block again if there is one. Any two
//! majorities share a validator, so an approved block is always found and two
//! different blocks can never both be approved at one height. This is the
//! Paxos algorithm. It handles crashed validators, not dishonest ones.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::validator::block::Block;
use crate::validator::blockchain::Snapshot;
use crate::crypto::MLDSA;
use crate::network::{Message, MessageType};
use crate::settlement::Participants;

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
    keys: Vec<MLDSA>,
}

impl ValidatorSet {
    pub fn new(keys: Vec<MLDSA>) -> Result<Self, ValidatorSetError> {
        if keys.is_empty() {
            return Err(ValidatorSetError::Empty);
        }
        let mut seen = HashSet::new();
        if let Some(key) = keys.iter().find(|k| !seen.insert(&k.public_key_id)) {
            return Err(ValidatorSetError::Duplicate(key.public_key_id.clone()));
        }
        Ok(ValidatorSet { keys })
    }

    pub fn key(&self, id: &str) -> Option<&MLDSA> {
        self.keys.iter().find(|k| k.public_key_id == id)
    }

    /// Every validator is a node that trades as well.
    pub fn participants(&self) -> Participants {
        self.keys.clone().into()
    }

    /// The only validator allowed to propose in this round.
    pub fn leader(&self, height: u64, round: u64) -> &str {
        let count = self.keys.len() as u64;
        let index = (height % count + round % count) % count;
        &self.keys[index as usize].public_key_id
    }

    /// Votes needed to accept a block: more than half of all validators.
    pub fn quorum(&self) -> usize {
        self.keys.len() / 2 + 1
    }

    /// Whether this is a validator's signed yes for exactly this block and round.
    pub fn is_approval(&self, message: &Message, height: u64, hash: &str, round: u64) -> bool {
        let signed = self.key(&message.sender).is_some_and(|key| message.verify(key));
        signed
            && message.read::<Vote>(MessageType::Vote).is_some_and(|vote| {
                vote.approve
                    && vote.height == height
                    && vote.round == round
                    && vote.block_hash == hash
            })
    }

    /// Whether the votes prove that enough different validators approved.
    pub fn is_approved(&self, commit: &Commit) -> bool {
        let block = &commit.block;
        self.has_quorum(&commit.votes, block.height, &block.block_hash, commit.round)
    }

    pub fn has_quorum(&self, votes: &[Message], height: u64, hash: &str, round: u64) -> bool {
        let voters: HashSet<&String> = votes
            .iter()
            .filter(|vote| self.is_approval(vote, height, hash, round))
            .map(|vote| &vote.sender)
            .collect();
        voters.len() >= self.quorum()
    }
}

/// A block put forward by the leader of a round.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub round: u64,
    pub block: Block,
}

/// A validator's decision on a proposal, with the reason if it is a no.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vote {
    pub height: u64,
    pub round: u64,
    pub block_hash: String,
    pub approve: bool,
    pub reason: Option<String>,
}

/// A replacement leader's request to take over a height.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRound {
    pub height: u64,
    pub round: u64,
}

/// Answer to `NewRound`. If granted, the validator will ignore earlier rounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Promise {
    pub height: u64,
    pub round: u64,
    pub granted: bool,
    /// The last proposal this validator approved at this height.
    pub accepted: Option<Proposal>,
}

/// An approved block with the signed votes that prove it. This is also how
/// blocks are saved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Commit {
    pub round: u64,
    pub block: Block,
    pub votes: Vec<Message>,
}

/// A commit without its block, which everyone who voted has already.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approved {
    pub height: u64,
    pub round: u64,
    pub block_hash: String,
    pub votes: Vec<Message>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRequest {
    pub from_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub blocks: Vec<Commit>,
    /// Sent if the requested blocks are pruned.
    pub snapshot: Option<Snapshot>,
}

/// What a validator has promised and approved at one height. Saved to disk
/// before every answer, so a restart cannot make it contradict itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ballot {
    pub height: u64,
    pub promised_round: u64,
    pub accepted: Option<Proposal>,
}

#[cfg(test)]
impl Commit {
    /// A block approved by these validators, with keys made by `MLDSA::new`.
    pub fn approved_by(block: Block, round: u64, ids: &[&str]) -> Self {
        let vote = Vote {
            height: block.height,
            round,
            block_hash: block.block_hash.clone(),
            approve: true,
            reason: None,
        };
        let sign = |id: &&str| Message::new(MessageType::Vote, &vote, &MLDSA::new(id.to_string()));
        Commit {
            round,
            votes: ids.iter().map(sign).collect(),
            block,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::Transaction;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn set(ids: &[&str]) -> ValidatorSet {
        ValidatorSet::new(ids.iter().map(|id| key(id)).collect()).unwrap()
    }

    #[test]
    fn validator_set_must_be_usable() {
        assert_eq!(ValidatorSet::new(vec![]).unwrap_err(), ValidatorSetError::Empty);
        let expected = ValidatorSetError::Duplicate("A".to_string());
        assert_eq!(ValidatorSet::new(vec![key("A"), key("A")]).unwrap_err(), expected);
    }

    #[test]
    fn quorum_is_more_than_half() {
        let ids = ["A", "B", "C", "D", "E"];
        assert_eq!([1, 2, 3, 4, 5].map(|n| set(&ids[..n]).quorum()), [1, 2, 2, 3, 3]);
    }

    #[test]
    fn leader_changes_with_height_and_round() {
        let set = set(&["A", "B", "C", "D"]);
        assert_eq!([0, 1, 2, 3, 4].map(|h| set.leader(h, 0)), ["A", "B", "C", "D", "A"]);
        assert_eq!([0, 1, 2, 3, 4].map(|r| set.leader(1, r)), ["B", "C", "D", "A", "B"]);
    }

    #[test]
    fn approval_needs_a_majority_of_signed_votes() {
        let set = set(&["A", "B", "C", "D"]);
        let tx = Transaction::new("G".to_string(), "H".to_string(), 1, &key("G"));
        let block = Block::new(0, "prev".to_string(), String::new(), Default::default(), vec![tx]);
        let vote = |id: &str, round, approve, hash: &str| {
            let vote = Vote {
                height: 0,
                round,
                block_hash: hash.to_string(),
                approve,
                reason: None,
            };
            Message::new(MessageType::Vote, &vote, &key(id))
        };
        let yes = |id: &str| vote(id, 1, true, &block.block_hash);
        let approved = |third: Message| {
            set.is_approved(&Commit {
                round: 1,
                block: block.clone(),
                votes: vec![yes("A"), yes("B"), third],
            })
        };

        assert!(approved(yes("C")));
        assert!(!approved(yes("B")), "repeated voter");
        assert!(!approved(yes("X")), "not a validator");
        assert!(!approved(vote("C", 1, false, &block.block_hash)), "voted no");
        assert!(!approved(vote("C", 0, true, &block.block_hash)), "other round");
        assert!(!approved(vote("C", 1, true, "other")), "other block");
        let mut forged = yes("X");
        forged.sender = "C".to_string();
        assert!(!approved(forged), "forged sender");
    }
}
