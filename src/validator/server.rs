//! The validator of a running node: answers messages from others and takes its
//! turn as leader. The state lock is never held while waiting for the network.

use std::fmt::Display;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::validator::blockchain::{Blockchain, ChainConfig, State as ChainState};
use crate::validator::consensus::{
    Approved, Commit, NewRound, Promise, Proposal, SyncRequest, SyncResponse, ValidatorSet, Vote,
};
use crate::crypto::MLDSA;
use crate::network::{self, Ack, Message, MessageType, Peers};
use crate::rollup::{DailyCheckpoint, HourlyBlock, Level, PeriodCheckpoint};
use crate::settlement::{Participants, Record, Settlement};
use crate::storage::StorageError;
use crate::transaction::Transaction;
use crate::validator::{ValidationError, Validator, now_ms};

const POLL_INTERVAL: Duration = Duration::from_millis(25);
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
/// Time between making old blocks smaller, so that the work of a whole hour is
/// spread out.
const SHRINK_INTERVAL: Duration = Duration::from_millis(100);
/// How often to ask someone for news, in case a message got lost.
const SYNC_INTERVAL: Duration = Duration::from_secs(20);
const MAX_SYNC_BLOCKS: usize = 5;
/// Later blocks are left out of a sync response once it holds this many trades.
const MAX_SYNC_TRANSACTIONS: usize = 100;

#[derive(Debug, Clone)]
pub struct Peer {
    pub id: String,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// How long to wait for a block before moving to the next leader. This and
    /// `request_timeout` are for round 0 and grow in later rounds.
    pub round_timeout: Duration,
    /// How long to wait for one peer. Should be well below `round_timeout`.
    pub request_timeout: Duration,
    /// Timeouts grow with each failed round, up to this many times. With fixed
    /// ones, a block too large to be checked in time would fail in every round
    /// forever. A higher limit means slower recovery after long outages.
    pub max_timeout_factor: u32,
    /// Shortest time between blocks, unless a block is full. The votes for a
    /// block are larger than a few settlements, so fewer blocks need less space.
    pub block_interval: Duration,
    /// Settings for checkpoints and pruning.
    pub chain: ChainConfig,
    /// Print what the node is doing.
    pub log: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            round_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(1),
            max_timeout_factor: 5,
            block_interval: Duration::from_secs(1),
            chain: ChainConfig::default(),
            log: true,
        }
    }
}

struct State {
    validator: Validator,
    height: u64,
    round: u64,
    // When waiting for this round's block began. None while there is no work.
    waiting_since: Option<Instant>,
    // Whether we already took our turn as leader in this round.
    led: bool,
    last_prune: Instant,
    last_block: Option<Instant>,
}

impl State {
    fn enter_round(&mut self, round: u64) {
        self.round = round;
        self.waiting_since = None;
        self.led = false;
    }
}

struct Shared {
    key: MLDSA,
    validators: ValidatorSet,
    peers: Arc<dyn Peers>,
    config: ServerConfig,
    state: Mutex<State>,
    stop: AtomicBool,
}

/// A validator running in background threads. Dropping it stops it.
pub struct ValidatorServer {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl ValidatorServer {
    /// Without a listener, others are only heard through `ValidatorHandle`.
    pub fn start(
        key: MLDSA,
        validators: ValidatorSet,
        participants: impl Into<Participants>,
        listener: Option<TcpListener>,
        peers: Arc<dyn Peers>,
        dir: &Path,
        config: ServerConfig,
    ) -> Result<Self, StorageError> {
        let validator = Validator::open_with(
            validators.clone(),
            participants,
            dir,
            config.chain.clone(),
        )?;
        let pending = validator.mempool.size();
        if let Some(listener) = &listener {
            listener.set_nonblocking(true).map_err(|source| StorageError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        }

        let shared = Arc::new(Shared {
            key,
            validators,
            peers,
            config,
            state: Mutex::new(State {
                height: validator.chain.block_count(),
                validator,
                round: 0,
                waiting_since: None,
                led: false,
                last_prune: Instant::now(),
                last_block: None,
            }),
            stop: AtomicBool::new(false),
        });
        shared.log(format!(
            "started with {} block(s), {pending} pending trade(s)",
            shared.block_count()
        ));

        let runner = shared.clone();
        let shrinker = shared.clone();
        let mut threads = vec![
            thread::spawn(move || runner.run()),
            thread::spawn(move || shrinker.shrink_blocks()),
        ];
        if let Some(listener) = listener {
            let server = shared.clone();
            threads.push(thread::spawn(move || server.serve(&listener)));
        }
        Ok(ValidatorServer { shared, threads })
    }

    #[cfg(test)]
    pub fn block_count(&self) -> u64 {
        self.shared.block_count()
    }

    pub fn handle(&self) -> ValidatorHandle {
        ValidatorHandle(self.shared.clone())
    }
}

/// Access to the validator for the other parts of its node.
#[derive(Clone)]
pub struct ValidatorHandle(Arc<Shared>);

impl ValidatorHandle {
    /// Answers a message from the overlay or from the tools of this node.
    pub fn answer(&self, message: &Message) -> Message {
        self.0.answer(message)
    }

    /// Handles a message whose sender does not want an answer.
    pub fn hear(&self, message: &Message) {
        if let Err(reason) = self.0.try_hear(message) {
            self.0.log_rejected(message, &reason);
        }
    }

    /// Accepts a record of this node and passes it on. A record that is there
    /// already is fine.
    pub fn submit(&self, record: Record) -> Result<(), String> {
        let shared = &self.0;
        let message = shared.record_message(&record);
        match shared.accept(record) {
            Ok(()) => {
                shared.peers.announce(message);
                Ok(())
            }
            Err(ValidationError::DuplicateTransaction) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Whether a record waits to get into a block.
    pub fn is_pending(&self, record_id: &str) -> bool {
        self.0.state().validator.mempool.contains(record_id)
    }

    /// Looks something up. Holds up voting, so it should be quick.
    pub fn read_chain<T>(&self, read: impl FnOnce(&Blockchain) -> T) -> T {
        read(&self.0.state().validator.chain)
    }
}

impl Drop for ValidatorServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// A question about the readable ledger. None means the last finished one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LedgerRequest {
    /// The hour as its start, for example 2026-01-31T12:00:00Z.
    Hour(Option<String>),
    /// The day as in its checkpoint, for example 2026-01-31.
    Day(Option<String>),
    /// A week, month, year or decade by its first day.
    Period(Level, Option<String>),
}

/// None if there were no settlements, or it is not over or no longer kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LedgerResponse {
    Hour(Option<HourlyBlock>),
    Day(Option<DailyCheckpoint>),
    Period(Option<Box<PeriodCheckpoint>>),
}

/// What a validator knows, for monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateResponse {
    pub block_count: u64,
    /// Blocks before this one are pruned.
    pub oldest_block: u64,
    /// Days, and longer times, that are not part of something longer.
    pub checkpoints: usize,
    pub periods: usize,
    pub tip_hash: String,
    pub pending: usize,
    pub state: ChainState,
}

/// Sends a trade to one validator, which passes it on to the others.
pub fn submit_transaction(
    validator: &Peer,
    validators: &ValidatorSet,
    tx: &Transaction,
    node: &MLDSA,
    timeout: Duration,
) -> io::Result<Ack> {
    let message = Message::new(MessageType::Transaction, tx, node);
    submit(validator, validators.key(&validator.id), &message, timeout)
}

/// Sends a trade or settlement. `receiver_key` is used to verify the answer.
pub fn submit(
    receiver: &Peer,
    receiver_key: Option<&MLDSA>,
    message: &Message,
    timeout: Duration,
) -> io::Result<Ack> {
    let reply = network::request(receiver.addr, message, timeout, timeout)?;
    receiver_key
        .filter(|key| reply.verify(key))
        .and_then(|_| reply.read(MessageType::Ack))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid reply"))
}

// Returns the reply only if the expected validator signed it.
fn check_reply(reply: Message, id: &str, validators: &ValidatorSet) -> Option<Message> {
    validators
        .key(id)
        .is_some_and(|key| reply.verify(key))
        .then_some(reply)
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("a node thread crashed")
    }

    fn block_count(&self) -> u64 {
        self.state().validator.chain.block_count()
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn log(&self, text: impl Display) {
        if self.config.log {
            // `println!` would crash the validator if the log is on a full disk.
            let _ = writeln!(io::stdout(), "[{}] {text}", self.key.public_key_id);
        }
    }

    fn message<T: Serialize>(&self, message_type: MessageType, payload: &T) -> Message {
        Message::new(message_type, payload, &self.key)
    }

    // ---- Answering messages ----

    fn serve(&self, listener: &TcpListener) {
        network::serve(
            listener,
            self.longest_request_timeout(),
            || self.stopping(),
            |message| self.answer(message),
            |error| self.log(error),
        );
    }

    fn answer(&self, message: &Message) -> Message {
        self.try_answer(message).unwrap_or_else(|reason| {
            self.log_rejected(message, &reason);
            self.message(MessageType::Ack, &Ack::no(reason))
        })
    }

    fn log_rejected(&self, message: &Message, reason: &str) {
        self.log(format!(
            "rejected {:?} from {}: {reason}",
            message.message_type, message.sender
        ));
    }

    // Saves the work of signing an answer that nobody wants.
    fn try_hear(&self, message: &Message) -> Result<(), String> {
        let record = match message.message_type {
            MessageType::Transaction => read::<Transaction>(message)?.into(),
            MessageType::Settlement => read::<Settlement>(message)?.into(),
            MessageType::BlockApproved => {
                self.check_validator(message)?;
                return self.on_approved(&message.sender, read(message)?);
            }
            _ => return Err("unexpected message type".to_string()),
        };
        // The record is signed by its seller and buyer, so it does not matter
        // who passes it on.
        match self.accept(record) {
            Ok(()) | Err(ValidationError::DuplicateTransaction | ValidationError::StillSaving) => {
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn check_validator(&self, message: &Message) -> Result<(), String> {
        let key = self.validators.key(&message.sender);
        if !message.verify(key.ok_or("not a validator")?) {
            return Err("invalid message signature".to_string());
        }
        Ok(())
    }

    fn try_answer(&self, message: &Message) -> Result<Message, String> {
        match message.message_type {
            MessageType::Transaction => {
                return self.on_record(message, read::<Transaction>(message)?.into());
            }
            MessageType::Settlement => {
                return self.on_record(message, read::<Settlement>(message)?.into());
            }
            MessageType::BlockApproved => {
                return self.try_hear(message).map(|()| self.accepted());
            }
            MessageType::ProofRequest => return self.on_proof_request(message),
            MessageType::LedgerRequest => return self.on_ledger_request(message),
            _ => {}
        }

        // Everything else may only come from a validator.
        self.check_validator(message)?;
        match message.message_type {
            MessageType::NewRound => self.on_new_round(&message.sender, &read(message)?),
            MessageType::BlockProposal => self.on_proposal(&message.sender, &read(message)?),
            MessageType::BlockCommit => self.on_commit(&message.sender, read(message)?),
            MessageType::SyncRequest => self.on_sync_request(&read(message)?),
            MessageType::StateRequest => Ok(self.on_state_request()),
            _ => Err("unexpected message type".to_string()),
        }
    }

    fn on_record(&self, message: &Message, record: Record) -> Result<Message, String> {
        let from_validator = self.validators.key(&message.sender);
        let key = {
            let state = self.state();
            let key = from_validator.or_else(|| state.validator.participant_key(&message.sender));
            key.cloned()
        };
        if !message.verify(&key.ok_or("unknown sender")?) {
            return Err("invalid message signature".to_string());
        }
        let news = self.record_message(&record);
        self.accept(record).map_err(|e| e.to_string())?;
        self.peers.announce(news);
        Ok(self.accepted())
    }

    fn record_message(&self, record: &Record) -> Message {
        match record {
            Record::Trade(tx) => self.message(MessageType::Transaction, tx),
            Record::Settlement(settlement) => self.message(MessageType::Settlement, settlement),
        }
    }

    // Checks a record and saves it as pending. The slow parts, which are its
    // signatures and the disk, happen without the lock, so voting goes on.
    fn accept(&self, record: Record) -> Result<(), ValidationError> {
        let check = self.state().validator.check_new(&record)?;
        check.run(&record)?;
        let save = self.state().validator.begin_submit(record)?;
        let written = save.write();
        self.state().validator.finish_submit(save, written)
    }

    fn on_approved(&self, sender: &str, approved: Approved) -> Result<(), String> {
        let accepted = self.state().validator.ballot().accepted;
        let block = accepted.map(|proposal| proposal.block).filter(|block| {
            (block.height, &block.block_hash) == (approved.height, &approved.block_hash)
        });
        match block {
            Some(block) => self.add_block(&Commit {
                round: approved.round,
                block,
                votes: approved.votes,
            }),
            None => {
                if approved.height >= self.block_count() {
                    self.sync_from(sender);
                }
                Ok(())
            }
        }
    }

    // For messages that nodes may send as well as validators.
    fn check_participant(&self, state: &State, message: &Message) -> Result<(), String> {
        let key = self.validators.key(&message.sender);
        let key = key.or_else(|| state.validator.participant_key(&message.sender));
        if !message.verify(key.ok_or("unknown sender")?) {
            return Err("invalid message signature".to_string());
        }
        Ok(())
    }

    fn on_proof_request(&self, message: &Message) -> Result<Message, String> {
        let state = self.state();
        self.check_participant(&state, message)?;
        let record_id: String = read(message)?;
        let status = state.validator.chain.status(&record_id).map_err(|e| e.to_string())?;
        drop(state);
        Ok(self.message(MessageType::ProofResponse, &status))
    }

    fn on_ledger_request(&self, message: &Message) -> Result<Message, String> {
        let state = self.state();
        self.check_participant(&state, message)?;
        let chain = &state.validator.chain;
        let response = match read(message)? {
            LedgerRequest::Hour(hour) => {
                chain.hourly_block(hour.as_deref()).map(LedgerResponse::Hour)
            }
            LedgerRequest::Day(date) => {
                chain.daily_checkpoint(date.as_deref()).map(LedgerResponse::Day)
            }
            LedgerRequest::Period(level, from) => chain
                .period(level, from.as_deref())
                .map(|period| LedgerResponse::Period(period.map(Box::new))),
        };
        drop(state);
        Ok(self.message(MessageType::LedgerResponse, &response.map_err(|e| e.to_string())?))
    }

    fn on_state_request(&self) -> Message {
        let state = self.state();
        let chain = &state.validator.chain;
        let response = StateResponse {
            block_count: chain.block_count(),
            oldest_block: chain.oldest_block(),
            checkpoints: chain.checkpoints().len(),
            periods: chain.periods().len(),
            tip_hash: chain.tip_hash(),
            pending: state.validator.mempool.size(),
            state: chain.state().clone(),
        };
        drop(state);
        self.message(MessageType::StateResponse, &response)
    }

    fn on_new_round(&self, sender: &str, request: &NewRound) -> Result<Message, String> {
        self.catch_up(sender, request.height);
        let result = self.state().validator.promise(sender, request);
        if let Err(reason) = &result {
            self.log(format!("refused round {} of {sender}: {reason}", request.round));
        }
        let promise = Promise {
            height: request.height,
            round: request.round,
            granted: result.is_ok(),
            accepted: result.ok().flatten(),
        };
        Ok(self.message(MessageType::Promise, &promise))
    }

    fn on_proposal(&self, sender: &str, proposal: &Proposal) -> Result<Message, String> {
        self.catch_up(sender, proposal.block.height);
        let vote = self.state().validator.vote(sender, proposal);
        if let Some(reason) = &vote.reason {
            self.log(format!("voted no on block {} of {sender}: {reason}", vote.height));
        }
        Ok(self.message(MessageType::Vote, &vote))
    }

    fn on_commit(&self, sender: &str, commit: Commit) -> Result<Message, String> {
        self.catch_up(sender, commit.block.height);
        self.add_block(&commit)?;
        Ok(self.accepted())
    }

    fn on_sync_request(&self, request: &SyncRequest) -> Result<Message, String> {
        let state = self.state();
        let chain = &state.validator.chain;
        let mut response = SyncResponse {
            blocks: Vec::new(),
            snapshot: None,
        };
        if request.from_height < chain.oldest_block() {
            response.snapshot = chain.snapshot().map_err(|e| e.to_string())?;
        } else {
            let blocks = chain.blocks_from(request.from_height, MAX_SYNC_BLOCKS);
            let mut transactions = 0;
            for commit in blocks.map_err(|e| e.to_string())? {
                // Always at least one block, however large.
                transactions += commit.block.transactions.len();
                if !response.blocks.is_empty() && transactions > MAX_SYNC_TRANSACTIONS {
                    break;
                }
                response.blocks.push(commit);
            }
        }
        drop(state);
        Ok(self.message(MessageType::SyncResponse, &response))
    }

    fn accepted(&self) -> Message {
        self.message(MessageType::Ack, &Ack::yes())
    }

    // Adds a decided block, unless it is already there.
    fn add_block(&self, commit: &Commit) -> Result<(), String> {
        let mut state = self.state();
        let height = commit.block.height;
        if height < state.validator.chain.block_count() {
            return Ok(());
        }
        state.validator.commit(commit).map_err(|e| e.to_string())?;
        state.last_block = Some(Instant::now());
        drop(state);
        self.log(format!("added block {height}"));
        if commit.block.rollups.hourly.is_some() {
            self.log(format!("hourly block of everything before block {height}"));
        }
        if commit.block.rollups.checkpoint.is_some() {
            self.log(format!("daily checkpoint of everything before block {height}"));
        }
        Ok(())
    }

    // ---- Talking to other validators ----

    fn timeout_in(&self, base: Duration, round: u64) -> Duration {
        let factor = u32::try_from(round.saturating_add(1)).unwrap_or(u32::MAX);
        base * factor.min(self.config.max_timeout_factor)
    }

    fn longest_request_timeout(&self) -> Duration {
        self.timeout_in(self.config.request_timeout, u64::MAX)
    }

    // Sends a request and returns the reply if that validator really signed it.
    fn ask(&self, peer: &str, message: &Message) -> Option<Message> {
        let reply = self.peers.ask(peer, message, self.longest_request_timeout())?;
        check_reply(reply, peer, &self.validators)
    }

    // Asks everyone at once and returns their replies, which are not checked yet.
    // Later rounds wait longer.
    fn broadcast(&self, message: Message, round: u64) -> Receiver<Message> {
        self.peers.broadcast(message, self.timeout_in(self.config.request_timeout, round))
    }

    // Fetches missing blocks from a sender that is ahead of us.
    fn catch_up(&self, sender: &str, height: u64) {
        if height > self.block_count() && sender != self.key.public_key_id {
            self.sync_from(sender);
        }
    }

    fn sync_from_all(&self) {
        for peer in self.peers.ids() {
            self.sync_from(&peer);
        }
    }

    // The peer is not trusted: blocks come with the votes that approved them. If
    // the blocks were pruned, it sends its newest checkpoint instead.
    fn sync_from(&self, peer: &str) {
        while !self.stopping() {
            let from_height = self.block_count();
            let request = self.message(MessageType::SyncRequest, &SyncRequest { from_height });
            let response = self
                .ask(peer, &request)
                .and_then(|reply| reply.read::<SyncResponse>(MessageType::SyncResponse));
            let Some(response) = response else { return };

            if let Some(snapshot) = response.snapshot {
                let height = snapshot.checkpoint.header.height;
                let restored = self.state().validator.restore(snapshot);
                if let Err(reason) = restored {
                    self.log(format!("bad checkpoint {height} from {peer}: {reason}"));
                    return;
                }
                self.log(format!("continued from checkpoint {height} of {peer}"));
            }
            for commit in response.blocks {
                if let Err(reason) = self.add_block(&commit) {
                    let height = commit.block.height;
                    self.log(format!("bad block {height} from {peer}: {reason}"));
                    return;
                }
            }
            if self.block_count() == from_height {
                return;
            }
        }
    }

    fn shrink_blocks(&self) {
        let mut last_error = String::new();
        while !self.stopping() {
            thread::sleep(SHRINK_INTERVAL);
            let next = self.state().validator.chain.next_to_shrink();
            let Some((height, storage)) = next else { continue };
            let result = storage
                .write_small_block(height)
                .and_then(|()| self.state().validator.chain.finish_shrinking(height));
            // Tried again and again if the disk is full, but logged once.
            if let Err(e) = result
                && e.to_string() != last_error
            {
                last_error = e.to_string();
                self.log(format!("could not make an old block smaller: {e}"));
            }
        }
    }

    // ---- Taking turns as leader ----

    fn run(&self) {
        self.sync_from_all();
        let mut last_sync = Instant::now();
        let mut turn = 0;
        while !self.stopping() {
            if last_sync.elapsed() >= SYNC_INTERVAL {
                let ids = self.peers.ids();
                if let Some(peer) = ids.get(turn % ids.len().max(1)) {
                    self.sync_from(peer);
                }
                turn += 1;
                last_sync = Instant::now();
            }
            match self.next_step() {
                Step::Wait => thread::sleep(POLL_INTERVAL),
                // We may be waiting for a block the others already have.
                Step::TimedOut => self.sync_from_all(),
                Step::Lead { height, round } => {
                    if let Err(reason) = self.lead(height, round) {
                        self.log(format!("no decision on block {height}: {reason}"));
                    }
                }
            }
        }
    }

    fn next_step(&self) -> Step {
        let mut state = self.state();
        // Blocks get old even if no new ones are added.
        if state.last_prune.elapsed() >= PRUNE_INTERVAL {
            state.last_prune = Instant::now();
            state.validator.chain.prune(now_ms());
        }
        let ballot = state.validator.ballot();
        if state.height != ballot.height {
            state.height = ballot.height;
            state.enter_round(0);
        }
        // Follow a leader that is already in a later round.
        if ballot.promised_round > state.round {
            state.enter_round(ballot.promised_round);
        }
        let is_early = state.last_block.is_some_and(|t| t.elapsed() < self.config.block_interval);
        let is_full = state.validator.mempool.size() >= state.validator.max_block_transactions;
        if (is_early && !is_full) || !state.validator.has_work() {
            state.waiting_since = None;
            return Step::Wait;
        }

        let (height, round) = (state.height, state.round);
        let leader = self.validators.leader(height, round);
        let waited = state.waiting_since.get_or_insert_with(Instant::now).elapsed();
        if waited >= self.timeout_in(self.config.round_timeout, round) {
            state.enter_round(round.saturating_add(1));
            drop(state);
            self.log(format!("no block {height} from {leader} in time, trying the next leader"));
            return Step::TimedOut;
        }
        if leader == self.key.public_key_id && !state.led {
            state.led = true;
            return Step::Lead { height, round };
        }
        Step::Wait
    }

    fn lead(&self, height: u64, round: u64) -> Result<(), String> {
        let earlier = if round == 0 {
            // Nobody can have voted before round 0, except on our own proposal
            // if we restarted since.
            self.state().validator.ballot().accepted
        } else {
            self.take_over(NewRound { height, round })?
        };
        let block = match earlier {
            Some(proposal) => proposal.block,
            None => match self.state().validator.build_block() {
                Some(block) => block,
                None => return Ok(()),
            },
        };
        let proposal = Proposal { round, block };

        // Our own vote is saved first, so after a restart we cannot propose a
        // different block in the same round.
        let id = &self.key.public_key_id;
        let own_vote: Vote = self.state().validator.vote(id, &proposal);
        if let Some(reason) = own_vote.reason {
            return Err(reason);
        }
        let mut votes = vec![self.message(MessageType::Vote, &own_vote)];

        let quorum = self.validators.quorum();
        if votes.len() < quorum {
            let message = self.message(MessageType::BlockProposal, &proposal);
            for reply in self.broadcast(message, round) {
                if self.validators.is_approval(&reply, height, &proposal.block.block_hash, round) {
                    votes.push(reply);
                }
                if votes.len() >= quorum {
                    break;
                }
            }
        }
        if votes.len() < quorum {
            return Err(format!("{} of {quorum} votes needed", votes.len()));
        }

        let transactions = proposal.block.transactions.len();
        self.log(format!(
            "leading round {round}: block {height} with {transactions} trade(s) approved"
        ));
        let commit = Commit {
            round,
            block: proposal.block,
            votes,
        };
        self.add_block(&commit)?;
        let approved = Approved {
            height,
            round,
            block_hash: commit.block.block_hash,
            votes: commit.votes,
        };
        self.peers.announce(self.message(MessageType::BlockApproved, &approved));
        Ok(())
    }

    // Asks for permission to lead a later round. Returns the proposal that
    // must be repeated, if any validator already approved one.
    fn take_over(&self, request: NewRound) -> Result<Option<Proposal>, String> {
        let id = &self.key.public_key_id;
        let own = self.state().validator.promise(id, &request);
        let mut accepted = vec![own.map_err(|e| e.to_string())?];

        let quorum = self.validators.quorum();
        if accepted.len() < quorum {
            let message = self.message(MessageType::NewRound, &request);
            for reply in self.broadcast(message, request.round) {
                let sender = reply.sender.clone();
                if let Some(reply) = check_reply(reply, &sender, &self.validators)
                    && let Some(promise) = reply.read::<Promise>(MessageType::Promise)
                    && promise.granted
                    && promise.height == request.height
                    && promise.round == request.round
                {
                    accepted.push(promise.accepted);
                }
                if accepted.len() >= quorum {
                    break;
                }
            }
        }
        if accepted.len() < quorum {
            return Err(format!("{} of {quorum} validators reachable", accepted.len()));
        }
        Ok(accepted.into_iter().flatten().max_by_key(|p| p.round))
    }
}

enum Step {
    Wait,
    TimedOut,
    Lead { height: u64, round: u64 },
}

pub fn read<T: serde::de::DeserializeOwned>(message: &Message) -> Result<T, String> {
    message
        .read(message.message_type)
        .ok_or_else(|| "malformed payload".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::block::Block;
    use crate::validator::blockchain::RecordStatus;
    use crate::crypto::PostQuantumSignature;
    use crate::rollup::Periods;
    use crate::storage::TestDir;
    use std::net::TcpStream;

    const IDS: [&str; 4] = ["V0", "V1", "V2", "V3"];
    const TIMEOUT: Duration = Duration::from_secs(2);

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn set() -> ValidatorSet {
        ValidatorSet::new(IDS.map(key).to_vec()).unwrap()
    }

    fn trade(energy_wh: u64) -> Transaction {
        let mut tx = Transaction::new("A".to_string(), "B".to_string(), energy_wh, &key("A"));
        tx.buyer_signature = Some(key("B").sign(&tx.signing_data()));
        tx
    }

    #[derive(Clone, Copy, PartialEq)]
    enum LinkState {
        Up,
        Down,
        /// Requests arrive but the answers are lost.
        LosesReplies,
    }

    /// One connection for each request, straight to every validator.
    struct Direct(Vec<Peer>);

    impl Peers for Direct {
        fn ids(&self) -> Vec<String> {
            self.0.iter().map(|peer| peer.id.clone()).collect()
        }

        fn broadcast(&self, message: Message, timeout: Duration) -> Receiver<Message> {
            let (sender, receiver) = std::sync::mpsc::channel();
            let message = Arc::new(message);
            for peer in self.0.clone() {
                let (sender, message) = (sender.clone(), message.clone());
                thread::spawn(move || {
                    if let Ok(reply) = network::request(peer.addr, &message, timeout, timeout) {
                        let _ = sender.send(reply);
                    }
                });
            }
            receiver
        }

        fn announce(&self, message: Message) {
            self.broadcast(message, TIMEOUT);
        }

        fn ask(&self, id: &str, message: &Message, timeout: Duration) -> Option<Message> {
            let peer = self.0.iter().find(|peer| peer.id == id)?;
            network::request(peer.addr, message, timeout, timeout).ok()
        }
    }

    /// A small proxy for each direction between two validators, so that
    /// connections can fail while the validators keep running.
    struct Links {
        states: Arc<Mutex<[[LinkState; 4]; 4]>>,
        addrs: Vec<Vec<SocketAddr>>,
        stop: Arc<AtomicBool>,
        threads: Vec<JoinHandle<()>>,
    }

    impl Links {
        fn new(peers: &[Peer]) -> Self {
            let states = Arc::new(Mutex::new([[LinkState::Up; 4]; 4]));
            let stop = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();
            let mut addrs = Vec::new();
            for from in 0..4 {
                let mut row = Vec::new();
                for (to, peer) in peers.iter().enumerate() {
                    let listener = TcpListener::bind((peer.addr.ip(), 0)).unwrap();
                    listener.set_nonblocking(true).unwrap();
                    row.push(listener.local_addr().unwrap());
                    let (states, stop, target) = (states.clone(), stop.clone(), peer.addr);
                    threads.push(thread::spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            let Ok((stream, _)) = listener.accept() else {
                                thread::sleep(Duration::from_millis(2));
                                continue;
                            };
                            let states = states.clone();
                            thread::spawn(move || {
                                let state = || states.lock().unwrap()[from][to];
                                let _ = forward(&stream, target, state);
                            });
                        }
                    }));
                }
                addrs.push(row);
            }
            Links {
                states,
                addrs,
                stop,
                threads,
            }
        }

        fn set_all(&self, state: impl Fn(usize, usize) -> LinkState) {
            let mut states = self.states.lock().unwrap();
            for (from, row) in states.iter_mut().enumerate() {
                for (to, link) in row.iter_mut().enumerate() {
                    *link = state(from, to);
                }
            }
        }

        /// Validators can only reach others with the same group number.
        fn split(&self, groups: [u8; 4]) {
            self.set_all(|from, to| {
                if groups[from] == groups[to] {
                    LinkState::Up
                } else {
                    LinkState::Down
                }
            });
        }

        fn reconnect(&self) {
            self.set_all(|_, _| LinkState::Up);
        }
    }

    impl Drop for Links {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }

    fn forward(
        stream: &TcpStream,
        target: SocketAddr,
        state: impl Fn() -> LinkState,
    ) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        network::set_timeouts(stream, TIMEOUT)?;
        let message = network::receive(stream)?;
        if state() == LinkState::Down {
            return Ok(());
        }
        let reply = network::request(target, &message, TIMEOUT, TIMEOUT)?;
        if state() == LinkState::Up {
            network::send(stream, &reply)?;
        }
        Ok(())
    }

    struct Cluster {
        nodes: [Option<ValidatorServer>; 4],
        peers: Vec<Peer>,
        // If set, validators reach each other only through these.
        links: Option<Links>,
        dir: TestDir,
        submitted: Mutex<Vec<String>>,
        config: ServerConfig,
    }

    impl Cluster {
        // Reserves four addresses and starts the given validators.
        fn start(running: &[usize]) -> Self {
            Self::start_in(TestDir::new(), running, false)
        }

        fn start_linked() -> Self {
            Self::start_in(TestDir::new(), &[0, 1, 2, 3], true)
        }

        fn start_in(dir: TestDir, running: &[usize], linked: bool) -> Self {
            // Every test gets its own loopback address (Linux accepts all of
            // 127.0.0.0/8). On a shared one, another test could take over the
            // port of an offline validator and pose as it.
            let [a, b, c, ..] = *uuid::Uuid::new_v4().as_bytes();
            let ip = std::net::Ipv4Addr::new(127, a, b, c.clamp(1, 254));
            let listeners = IDS.map(|_| TcpListener::bind((ip, 0)).unwrap());
            let peers: Vec<Peer> = IDS
                .iter()
                .zip(&listeners)
                .map(|(id, listener)| Peer {
                    id: id.to_string(),
                    addr: listener.local_addr().unwrap(),
                })
                .collect();
            let mut cluster = Cluster {
                nodes: [None, None, None, None],
                links: linked.then(|| Links::new(&peers)),
                peers,
                dir,
                submitted: Mutex::new(Vec::new()),
                config: ServerConfig {
                    round_timeout: Duration::from_millis(500),
                    request_timeout: Duration::from_millis(400),
                    max_timeout_factor: 5,
                    block_interval: Duration::ZERO,
                    chain: ChainConfig::endless_hour(),
                    log: false,
                },
            };
            for (i, listener) in listeners.into_iter().enumerate() {
                if running.contains(&i) {
                    cluster.start_node(i, listener);
                }
            }
            cluster
        }

        fn start_node(&mut self, i: usize, listener: TcpListener) {
            let mut peers = self.peers.clone();
            if let Some(links) = &self.links {
                for (to, peer) in peers.iter_mut().enumerate() {
                    peer.addr = links.addrs[i][to];
                }
            }
            peers.remove(i);
            let config = self.config.clone();
            let nodes = vec![key("A"), key("B")];
            let dir = self.dir.0.join(IDS[i]);
            let node = ValidatorServer::start(
                key(IDS[i]),
                set(),
                nodes,
                Some(listener),
                Arc::new(Direct(peers)),
                &dir,
                config,
            );
            self.nodes[i] = Some(node.unwrap());
        }

        fn restart(&mut self, i: usize) {
            // An unrelated connection may briefly hold the port.
            for _ in 0..100 {
                if let Ok(listener) = TcpListener::bind(self.peers[i].addr) {
                    return self.start_node(i, listener);
                }
                thread::sleep(Duration::from_millis(50));
            }
            panic!("could not bind {}", self.peers[i].addr);
        }

        fn submit(&self, i: usize, tx: &Transaction) -> Ack {
            self.submitted.lock().unwrap().push(tx.id.clone());
            submit_transaction(&self.peers[i], &set(), tx, &key("A"), TIMEOUT).unwrap()
        }

        fn send(&self, i: usize, message: &Message) -> Message {
            network::request(self.peers[i].addr, message, TIMEOUT, TIMEOUT).unwrap()
        }

        fn running(&self) -> impl Iterator<Item = &ValidatorServer> {
            self.nodes.iter().flatten()
        }

        fn links(&self) -> &Links {
            self.links.as_ref().unwrap()
        }

        fn block_counts(&self) -> Vec<u64> {
            self.running().map(ValidatorServer::block_count).collect()
        }

        // Waits until every validator has the same chain, holding exactly the
        // submitted trades.
        fn wait_for_all_trades(&self) {
            let mut expected = self.submitted.lock().unwrap().clone();
            expected.sort();
            let deadline = Instant::now() + Duration::from_secs(60);
            let trades = |node: &ValidatorServer| {
                let state = node.shared.state();
                let blocks = state.validator.chain.blocks_from(0, usize::MAX).unwrap();
                let mut ids: Vec<String> = blocks
                    .iter()
                    .flat_map(|commit| &commit.block.transactions)
                    .map(|tx| tx.id().to_string())
                    .collect();
                ids.sort();
                ids
            };
            while self.running().any(|n| trades(n) != expected) {
                let counts = self.block_counts();
                let rounds: Vec<u64> = self.running().map(|n| n.shared.state().round).collect();
                assert!(
                    Instant::now() < deadline,
                    "trades missing, blocks: {counts:?}, rounds: {rounds:?}"
                );
                thread::sleep(POLL_INTERVAL);
            }
            self.wait_for(self.block_counts()[0]);
            assert!(self.running().all(|n| n.shared.state().validator.mempool.size() == 0));
        }

        // Waits until all running nodes have exactly this many identical blocks.
        fn wait_for(&self, count: u64) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while self.running().any(|n| n.block_count() < count) {
                let counts: Vec<_> = self.running().map(|n| n.block_count()).collect();
                assert!(Instant::now() < deadline, "stuck at {counts:?}, expected {count}");
                thread::sleep(POLL_INTERVAL);
            }
            let tips: Vec<_> = self
                .running()
                .map(|n| n.shared.state().validator.chain.tip_hash())
                .collect();
            if tips.iter().any(|t| *t != tips[0]) {
                let submitted = self.submitted.lock().unwrap();
                for node in self.running() {
                    let state = node.shared.state();
                    let blocks = state.validator.chain.blocks_from(0, usize::MAX).unwrap();
                    let foreign = blocks
                        .iter()
                        .flat_map(|commit| &commit.block.transactions)
                        .filter(|tx| !submitted.iter().any(|id| id == tx.id()))
                        .count();
                    eprintln!("{} blocks, {foreign} trades not from this test", blocks.len());
                }
                panic!("chains differ");
            }
            assert!(self.running().all(|n| n.block_count() == count));
        }
    }

    fn assert_refused(reply: &Message, expected: &str) {
        let ack: Ack = reply.read(MessageType::Ack).unwrap();
        assert!(!ack.accepted);
        assert!(ack.reason.unwrap().contains(expected));
    }

    #[test]
    fn trade_sent_to_one_validator_reaches_all() {
        let cluster = Cluster::start(&[0, 1, 2, 3]);
        for i in 0..5 {
            assert!(cluster.submit(i % 4, &trade(i as u64 + 1)).accepted);
            cluster.wait_for(i as u64 + 1);
        }
    }

    #[test]
    fn refuses_bad_trades() {
        let cluster = Cluster::start(&[0, 1, 2, 3]);
        let mut offer = trade(1);
        offer.buyer_signature = None;
        let ack = cluster.submit(0, &offer);
        assert_eq!(ack.reason.unwrap(), "not confirmed by the buyer");

        let tx = trade(1);
        assert!(cluster.submit(0, &tx).accepted);
        cluster.wait_for(1);
        assert_eq!(cluster.submit(3, &tx).reason.unwrap(), "duplicate transaction ID");
    }

    #[test]
    fn offline_leader_is_skipped_and_catches_up_later() {
        let mut cluster = Cluster::start(&[1, 2, 3]);
        // More blocks than one sync response holds. V0 should lead 0, 4 and 8.
        for i in 0..9 {
            assert!(cluster.submit(1, &trade(i + 1)).accepted);
            cluster.wait_for(i + 1);
        }

        cluster.restart(0);
        cluster.wait_for(9);

        // With V1 gone, the returned V0 is needed for a majority.
        cluster.nodes[1] = None;
        assert!(cluster.submit(2, &trade(100)).accepted);
        cluster.wait_for(10);
    }

    #[test]
    fn waits_without_a_majority() {
        let mut cluster = Cluster::start(&[0, 1]);
        assert!(cluster.submit(0, &trade(1)).accepted);
        thread::sleep(Duration::from_millis(1500));
        cluster.wait_for(0);

        cluster.restart(2);
        cluster.wait_for(1);
    }

    #[test]
    fn accepted_trade_survives_a_restart() {
        // Only V0 is running, so nobody else can have the trade.
        let mut cluster = Cluster::start(&[0]);
        assert!(cluster.submit(0, &trade(1)).accepted);
        cluster.nodes[0] = None;

        for i in [1, 2, 3] {
            cluster.restart(i);
        }
        cluster.restart(0);
        cluster.wait_for(1);
    }

    #[test]
    fn replacement_leader_repeats_a_block_that_may_be_approved() {
        // V0 proposed a block that V0, V2 and V3 approved. V0 saved it, then
        // went offline before telling anyone.
        let dir = TestDir::new();
        let open = |id: &str| {
            Validator::open(set(), vec![key("A"), key("B")], &dir.0.join(id)).unwrap()
        };
        let mut v0 = open("V0");
        let block = v0.chain.build_next(vec![trade(1)]);
        let proposal = Proposal { round: 0, block };
        assert!(v0.vote("V0", &proposal).approve);
        let commit = Commit::approved_by(proposal.block.clone(), 0, &["V0", "V2", "V3"]);
        v0.commit(&commit).unwrap();
        for id in ["V2", "V3"] {
            assert!(open(id).vote("V0", &proposal).approve);
        }
        drop(v0);

        // V1 knows nothing of that block and has a trade of its own.
        let mut cluster = Cluster::start_in(dir, &[1, 2, 3], false);
        assert!(cluster.submit(1, &trade(2)).accepted);
        cluster.wait_for(2);
        cluster.restart(0);
        cluster.wait_for(2);

        let node = cluster.nodes[1].as_ref().unwrap();
        let state = node.shared.state();
        let first = &state.validator.chain.blocks_from(0, 1).unwrap()[0];
        assert_eq!(first.block.block_hash, proposal.block.block_hash);
    }

    #[test]
    fn refuses_unauthorized_messages() {
        let cluster = Cluster::start(&[0]);
        let request = SyncRequest { from_height: 0 };

        let message = Message::new(MessageType::SyncRequest, &request, &key("A"));
        assert_refused(&cluster.send(0, &message), "not a validator");

        let mut forged = message;
        forged.sender = "V1".to_string();
        assert_refused(&cluster.send(0, &forged), "invalid message signature");

        let message = Message::new(MessageType::Transaction, &trade(1), &key("stranger"));
        assert_refused(&cluster.send(0, &message), "unknown sender");

        let message = Message::new(MessageType::BlockProposal, &request, &key("V1"));
        assert_refused(&cluster.send(0, &message), "malformed payload");
    }

    #[test]
    fn refuses_commit_without_enough_votes() {
        let cluster = Cluster::start(&[0]);
        let time = chrono::Utc::now().to_rfc3339();
        let block = Block::new(0, "0".repeat(64), time, Default::default(), vec![trade(1)]);
        let commit = |voters: &[&str]| {
            let commit = Commit::approved_by(block.clone(), 0, voters);
            Message::new(MessageType::BlockCommit, &commit, &key("V1"))
        };

        assert_refused(&cluster.send(0, &commit(&["V1", "V2"])), "not enough valid votes");
        cluster.wait_for(0);

        cluster.send(0, &commit(&["V1", "V2", "V3"]));
        cluster.wait_for(1);
    }

    #[test]
    fn slow_validators_still_agree_on_a_full_block() {
        // Handling a full block takes much longer than these timeouts.
        let mut cluster = Cluster::start(&[]);
        cluster.config.round_timeout = Duration::from_millis(120);
        cluster.config.request_timeout = Duration::from_millis(40);
        cluster.config.max_timeout_factor = 50;
        cluster.restart(0);
        for wh in 1..=100 {
            assert!(cluster.submit(0, &trade(wh)).accepted);
        }
        for i in 1..4 {
            cluster.restart(i);
        }
        cluster.wait_for_all_trades();
    }

    #[test]
    fn even_split_stops_until_reconnected() {
        let cluster = Cluster::start_linked();
        assert!(cluster.submit(0, &trade(1)).accepted);
        cluster.wait_for(1);

        cluster.links().split([0, 0, 1, 1]);
        // Each half gets its own trades, but neither has a majority.
        for i in 0..4 {
            assert!(cluster.submit(i, &trade(10 + i as u64)).accepted);
        }
        thread::sleep(Duration::from_millis(2500));
        assert_eq!(cluster.block_counts(), [1, 1, 1, 1]);

        cluster.links().reconnect();
        cluster.wait_for_all_trades();
    }

    #[test]
    fn isolated_leader_cannot_add_blocks_and_catches_up() {
        let cluster = Cluster::start_linked();
        // V0 leads block 0, but nobody can reach it and it can reach nobody.
        cluster.links().split([0, 1, 1, 1]);
        assert!(cluster.submit(0, &trade(1)).accepted);
        for wh in 2..=7 {
            assert!(cluster.submit(1, &trade(wh)).accepted);
            let deadline = Instant::now() + Duration::from_secs(20);
            while cluster.block_counts()[1..].iter().any(|c| *c < wh - 1) {
                assert!(Instant::now() < deadline, "majority is stuck");
                thread::sleep(POLL_INTERVAL);
            }
        }
        assert_eq!(cluster.block_counts(), [0, 6, 6, 6]);

        cluster.links().reconnect();
        cluster.wait_for_all_trades();
    }

    #[test]
    fn unreliable_connections_never_split_the_chain() {
        let cluster = Cluster::start_linked();
        for step in 0..60 {
            let random = *uuid::Uuid::new_v4().as_bytes();
            cluster.links().set_all(|from, to| match random[from * 4 + to] % 4 {
                0 | 1 => LinkState::Up,
                2 => LinkState::Down,
                _ => LinkState::LosesReplies,
            });
            assert!(cluster.submit(step % 4, &trade(step as u64 + 1)).accepted);
            thread::sleep(Duration::from_millis(60));
        }
        cluster.links().reconnect();
        // Chains only grow, so equal chains now mean they never differed.
        cluster.wait_for_all_trades();
    }

    fn ask<T: serde::de::DeserializeOwned>(
        cluster: &Cluster,
        i: usize,
        types: (MessageType, MessageType),
        payload: &impl Serialize,
        sender: &str,
    ) -> T {
        let message = Message::new(types.0, payload, &key(sender));
        cluster.send(i, &message).read(types.1).unwrap()
    }

    fn short_periods(keep_blocks_for: Duration) -> ChainConfig {
        ChainConfig {
            periods: Periods {
                hour: Duration::from_secs(1),
                hours_per_day: 2,
            },
            keep_blocks_for,
            ..ChainConfig::default()
        }
    }

    fn states(cluster: &Cluster) -> Vec<StateResponse> {
        let types = (MessageType::StateRequest, MessageType::StateResponse);
        let running = (0..4).filter(|i| cluster.nodes[*i].is_some());
        running.map(|i| ask(cluster, i, types, &(), "V1")).collect()
    }

    // Until all are at the same block and `done`.
    fn wait_for_states(cluster: &Cluster, done: impl Fn(&StateResponse) -> bool) -> StateResponse {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut states = states(cluster);
            if states.iter().all(|s| s.tip_hash == states[0].tip_hash && done(s)) {
                assert!(states.iter().all(|s| s.state == states[0].state));
                return states.remove(0);
            }
            assert!(Instant::now() < deadline, "stuck");
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn pruned_validators_help_others_with_a_checkpoint() {
        let mut cluster = Cluster::start(&[]);
        cluster.config.chain = short_periods(Duration::ZERO);
        for i in [1, 2, 3] {
            cluster.restart(i);
        }
        let first = trade(1);
        assert!(cluster.submit(1, &first).accepted);
        for i in 1..4 {
            thread::sleep(Duration::from_millis(1100));
            assert!(cluster.submit(1, &trade(i + 1)).accepted);
        }
        // V0 was offline all the time, and nobody has the first blocks.
        wait_for_states(&cluster, |s| s.oldest_block > 2 && s.state.total_energy_wh == 10);
        cluster.restart(0);
        wait_for_states(&cluster, |s| s.state.total_energy_wh == 10);
        // A trade in a pruned block still cannot be repeated.
        assert_eq!(cluster.submit(0, &first).reason.unwrap(), "duplicate transaction ID");

        // It takes part again, also after another restart.
        cluster.nodes[0] = None;
        cluster.restart(0);
        cluster.nodes[1] = None;
        assert!(cluster.submit(0, &trade(100)).accepted);
        let types = (MessageType::StateRequest, MessageType::StateResponse);
        let deadline = Instant::now() + Duration::from_secs(20);
        while ask::<StateResponse>(&cluster, 0, types, &(), "V2").state.total_energy_wh < 110 {
            assert!(Instant::now() < deadline, "trade not added");
            thread::sleep(POLL_INTERVAL);
        }
    }

    #[test]
    fn hours_and_days_are_rolled_up_without_new_trades() {
        let mut cluster = Cluster::start(&[]);
        cluster.config.chain = short_periods(Duration::from_secs(60));
        for i in 0..4 {
            cluster.restart(i);
        }
        let types = (MessageType::ProofRequest, MessageType::ProofResponse);
        let tx = trade(1);
        assert!(matches!(ask(&cluster, 2, types, &tx.id, "A"), RecordStatus::Unknown));
        cluster.submit(0, &tx);
        let end = wait_for_states(&cluster, |s| s.checkpoints == 1);
        // At most one block each for the trade, the hour and the day, however
        // long nothing happens.
        assert!(end.block_count <= 3, "{}", end.block_count);
        thread::sleep(Duration::from_millis(2500));
        assert_eq!(wait_for_states(&cluster, |_| true).block_count, end.block_count);

        let RecordStatus::Proven(proof) = ask(&cluster, 2, types, &tx.id, "A") else {
            panic!("not proven");
        };
        assert!(proof.verify(&tx.clone().into(), &set()));
        assert!(!proof.verify(&trade(1).into(), &set()), "another trade");
        let strangers = ValidatorSet::new(vec![key("X")]).unwrap();
        assert!(!proof.verify(&tx.clone().into(), &strangers), "other validators");

        // Any node can read the ledger.
        let types = (MessageType::LedgerRequest, MessageType::LedgerResponse);
        let request = LedgerRequest::Hour(None);
        let LedgerResponse::Hour(Some(hour)) = ask(&cluster, 3, types, &request, "B") else {
            panic!("no hourly block");
        };
        assert_eq!((hour.sellers[0].node_id.as_str(), hour.sellers[0].energy_wh), ("A", 1));
        assert_eq!((hour.buyers[0].node_id.as_str(), hour.buyers[0].price), ("B", 2));
        assert_eq!(hour.settlement_ids, [tx.id]);
        assert_eq!(hour.header, proof.hour.header);
        let request = LedgerRequest::Day(None);
        let LedgerResponse::Day(Some(day)) = ask(&cluster, 3, types, &request, "B") else {
            panic!("no daily checkpoint");
        };
        assert!(day.header.contains(&hour.header));
        assert_eq!((day.header.total_energy_wh, day.header.total_price), (1, 2));
        assert_eq!(day.account_balances["A"].earned, 2);
        let request = LedgerRequest::Hour(Some("2020-01-01T00:00:00Z".to_string()));
        assert!(matches!(
            ask(&cluster, 3, types, &request, "B"),
            LedgerResponse::Hour(None)
        ));

        for message_type in [MessageType::ProofRequest, MessageType::LedgerRequest] {
            let message = Message::new(message_type, &"x", &key("stranger"));
            assert_refused(&cluster.send(2, &message), "unknown sender");
        }
        let message = Message::new(MessageType::StateRequest, &(), &key("A"));
        assert_refused(&cluster.send(2, &message), "not a validator");
    }
}
