use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::validator::block::{Block, BlockError, Rollups, record_hashes};
use crate::validator::consensus::Commit;
use crate::merkle;
use crate::rollup::{
    Checkpoint, CheckpointHeader, DailyCheckpoint, History, HourlyBlock, HourlyHeader, LastBlock,
    Level, OpenDay, OpenHour, PeriodCheckpoint, PeriodHeader, Periods,
};
use crate::settlement::{Amounts, Approval, ChainProof, Record, SignedCheckpoint, SignedHour};
use crate::storage::{Storage, StorageError};
use crate::transaction::Transaction;

/// A trade settled directly in the chain must get into a block within this
/// time. Its ID is only remembered that long to refuse repeats.
pub const MAX_TRADE_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// How far clocks may be apart.
pub const CLOCK_TOLERANCE_MS: u64 = 5 * 60 * 1000;

#[derive(Debug)]
pub enum ChainError {
    Rejected(BlockError),
    NotApproved,
    InvalidSnapshot(String),
    Storage(StorageError),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(e) => write!(f, "block rejected: {e}"),
            Self::NotApproved => write!(f, "not enough valid votes"),
            Self::InvalidSnapshot(e) => write!(f, "invalid checkpoint: {e}"),
            Self::Storage(e) => write!(f, "storage error: {e}"),
        }
    }
}

impl std::error::Error for ChainError {}

#[derive(Debug, Clone)]
pub struct ChainConfig {
    pub periods: Periods,
    /// How long settlement blocks are kept after they were rolled up into an
    /// hourly block. Never deleted before a daily checkpoint covers them.
    /// Nodes must fetch their proofs within this time.
    pub keep_blocks_for: Duration,
    /// How long hourly blocks are kept at least. They always stay until a daily
    /// checkpoint covers them, and as long as their settlement blocks. Checkpoints
    /// stay until they are rolled up into a longer one, and decades forever.
    pub keep_hours_for: Duration,
}

impl Default for ChainConfig {
    fn default() -> Self {
        ChainConfig {
            periods: Periods::default(),
            keep_blocks_for: Duration::from_secs(24 * 60 * 60),
            keep_hours_for: Duration::ZERO,
        }
    }
}

#[cfg(test)]
impl ChainConfig {
    /// With an hour that does not end, so that tests of other things do not
    /// depend on the time of day.
    pub fn endless_hour() -> Self {
        ChainConfig {
            periods: Periods {
                hour: Duration::from_secs(1_000_000_000),
                hours_per_day: 24,
            },
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Balance {
    pub sold_wh: u64,
    pub bought_wh: u64,
    /// Money, in the same unit as the price of trades.
    pub earned: u64,
    pub paid: u64,
}

/// The result of all blocks so far. Together with the history of checkpoints,
/// this is all that must be kept forever.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub total_energy_wh: u64,
    pub total_price: u64,
    pub balances: BTreeMap<String, Balance>,
    /// For each seller and buyer, the number of their next settlement.
    pub next_settlements: BTreeMap<String, u64>,
    /// IDs of recent trades settled directly, and until when to keep them.
    pub trade_ids: BTreeMap<String, u64>,
}

impl State {
    /// Whether this record was already settled.
    pub fn contains(&self, record: &Record) -> bool {
        match record {
            Record::Trade(tx) => self.trade_ids.contains_key(&tx.id),
            Record::Settlement(s) => s.sequence < self.next_settlement(&s.pair()),
        }
    }

    pub fn next_settlement(&self, pair: &str) -> u64 {
        self.next_settlements.get(pair).copied().unwrap_or(0)
    }

    fn apply(&mut self, record: &Record) {
        match record {
            Record::Trade(tx) => {
                let expiry = time_ms(&tx.timestamp).unwrap_or(0) + MAX_TRADE_AGE_MS;
                self.trade_ids.insert(tx.id.clone(), expiry);
            }
            Record::Settlement(s) => {
                self.next_settlements.insert(s.pair(), s.sequence + 1);
            }
        }
        let Amounts { seller, buyer, energy_wh, price } = record.amounts();
        let add = |total: &mut u64, amount| *total = total.saturating_add(amount);
        add(&mut self.total_energy_wh, energy_wh);
        add(&mut self.total_price, price);
        let account = self.balances.entry(seller.to_string()).or_default();
        add(&mut account.sold_wh, energy_wh);
        add(&mut account.earned, price);
        let account = self.balances.entry(buyer.to_string()).or_default();
        add(&mut account.bought_wh, energy_wh);
        add(&mut account.paid, price);
    }
}

/// Everything a validator needs to join without the pruned blocks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub checkpoint: Checkpoint,
    /// The first block after the checkpoint. It contains the hash of the
    /// checkpoint, so its votes prove that a majority agreed to it.
    pub commit: Commit,
}

/// How far a record has come.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Unknown,
    /// A settlement in a block that was pruned, so it can no longer be proven.
    Pruned,
    /// In a block that is not part of an hourly block yet.
    Committed {
        /// When the hour ends, in milliseconds since 1970.
        hour_end: u64,
    },
    Proven(Box<ChainProof>),
}

struct BlockInfo {
    hash: String,
    timestamp: String,
}

/// What has to be rolled up before a new block, because an hour or a day ended.
#[derive(Default)]
struct Closing {
    hourly: Option<HourlyBlock>,
    checkpoint: Option<Checkpoint>,
    /// The day that goes on, if there is no checkpoint.
    day: Option<OpenDay>,
}

// The seller and buyer, and the number, if this is the ID of a settlement.
fn split_id(record_id: &str) -> Option<(&str, u64)> {
    let (pair, sequence) = record_id.rsplit_once('#')?;
    Some((pair, sequence.parse().ok()?))
}

/// Which block holds which record. Settlements of a seller and buyer are
/// numbered without gaps, so the first one in each block is enough. That keeps
/// millions of records in little memory.
#[derive(Default)]
struct Index {
    trades: HashMap<String, u64>,
    settlements: HashMap<String, VecDeque<(u64, u64)>>,
}

impl Index {
    fn insert(&mut self, record: &Record, height: u64) {
        match record {
            Record::Trade(tx) => {
                self.trades.insert(tx.id.clone(), height);
            }
            Record::Settlement(s) => {
                let blocks = self.settlements.entry(s.pair()).or_default();
                if blocks.back().is_none_or(|(_, last)| *last != height) {
                    blocks.push_back((s.sequence, height));
                }
            }
        }
    }

    fn get(&self, record_id: &str) -> Option<u64> {
        let Some((pair, sequence)) = split_id(record_id) else {
            return self.trades.get(record_id).copied();
        };
        let blocks = self.settlements.get(pair)?;
        let after = blocks.partition_point(|(first, _)| *first <= sequence);
        Some(blocks.get(after.checked_sub(1)?)?.1)
    }

    fn remove_before(&mut self, height: u64) {
        self.trades.retain(|_, block| *block >= height);
        for blocks in self.settlements.values_mut() {
            let old = blocks.partition_point(|(_, block)| *block < height);
            blocks.drain(..old);
        }
        self.settlements.retain(|_, blocks| !blocks.is_empty());
    }
}

/// The chain: recent blocks on disk, and the state after the newest one.
/// The first block has height 0 and an all-zero previous hash.
pub struct Blockchain {
    config: ChainConfig,
    storage: Storage,
    // Height of the oldest block not pruned.
    base: u64,
    // From `base` on. The blocks themselves stay on disk.
    recent: VecDeque<BlockInfo>,
    // Where to find records, for the same blocks.
    index: Index,
    // Blocks before this one have no record signatures any more.
    shrunk: u64,
    // The finished hours of the same blocks.
    hours: VecDeque<HourlyHeader>,
    state: State,
    history: History,
    // Both only exist if they have settlements, so a quiet network adds no
    // blocks.
    open_hour: Option<OpenHour>,
    open_day: Option<OpenDay>,
    // The checkpoint we started from, until the block that contains it follows.
    due: Option<Checkpoint>,
    // Hourly blocks before this one were removed already.
    oldest_hour: u64,
}

impl Blockchain {
    /// Loads the chain from disk, verifying hashes, links and checkpoints.
    /// An empty or missing directory gives an empty chain.
    pub fn open_with(dir: &Path, config: ChainConfig) -> Result<Self, StorageError> {
        let storage = Storage::open(dir)?;
        let heights = storage.block_heights()?;
        let mut chain = Self::empty(storage, config);

        // Without block 0, the first blocks were pruned, so the state comes from
        // the first checkpoint after them.
        if let Some(first) = heights.first().filter(|first| **first > 0) {
            let checkpoints = chain.storage.state_heights()?;
            if let Some(height) = checkpoints.into_iter().find(|height| height >= first) {
                let checkpoint = chain.storage.load_checkpoint(height)?;
                let path = chain.storage.state_path(height);
                chain
                    .start_from(checkpoint)
                    .map_err(|reason| StorageError::InvalidFile { path, reason })?;
                chain.load_history(*first)?;
            }
        }
        let next = chain.block_count();
        for height in heights.into_iter().filter(|height| *height >= next) {
            let commit = chain.storage.load_block(height)?;
            let closing = chain.verify(&commit.block).map_err(|e| StorageError::InvalidFile {
                path: chain.storage.block_path(height),
                reason: e.to_string(),
            })?;
            chain.push(&commit.block, closing);
        }
        Ok(chain)
    }

    // Loads the blocks before the checkpoint we start from. They are not needed
    // to continue, but nodes may still want proofs of what is in them.
    fn load_history(&mut self, mut first: u64) -> Result<(), StorageError> {
        let Some(checkpoint) = self.due.as_ref().map(|c| c.header.clone()) else {
            return Ok(());
        };
        let mut hours = VecDeque::new();
        for index in self.storage.hours()?.into_iter().rev() {
            let hour = self.storage.load_hour(index)?.header;
            if hour.start >= checkpoint.height {
                continue;
            }
            if hour.start < first {
                // Pruning was cut short in the middle of this hour.
                first = first.max(hour.height);
                break;
            }
            if !checkpoint.contains(&hour) {
                return Err(StorageError::InvalidFile {
                    path: self.storage.hour_path(index),
                    reason: "not part of the daily checkpoint".to_string(),
                });
            }
            hours.push_front(hour);
        }
        let mut previous: Option<String> = None;
        let mut recent = VecDeque::new();
        for height in first..checkpoint.height {
            let block = self.storage.load_block(height)?.block;
            let is_linked = previous.is_none_or(|hash| hash == block.previous_hash);
            let is_last = height + 1 == checkpoint.height;
            if block.verify_hashes().is_err()
                || !is_linked
                || (is_last && block.block_hash != checkpoint.block_hash)
            {
                return Err(StorageError::InvalidFile {
                    path: self.storage.block_path(height),
                    reason: "does not match the chain".to_string(),
                });
            }
            for record in &block.transactions {
                self.index.insert(record, height);
            }
            previous = Some(block.block_hash.clone());
            recent.push_back(BlockInfo {
                hash: block.block_hash,
                timestamp: block.timestamp,
            });
        }
        self.storage.remove_blocks_before(first);
        (self.base, self.recent, self.hours) = (first, recent, hours);
        Ok(())
    }

    fn empty(storage: Storage, config: ChainConfig) -> Self {
        Blockchain {
            config,
            storage,
            base: 0,
            recent: VecDeque::new(),
            index: Index::default(),
            shrunk: 0,
            hours: VecDeque::new(),
            state: State::default(),
            history: History::default(),
            open_hour: None,
            open_day: None,
            due: None,
            oldest_hour: 0,
        }
    }

    // Continues from a checkpoint instead of the first block. That a majority
    // agreed to it is checked with the next block, which contains its hash.
    fn start_from(&mut self, checkpoint: Checkpoint) -> Result<(), String> {
        if !checkpoint.history.leads_to(&checkpoint.header) {
            return Err("checkpoints do not follow each other".to_string());
        }
        if merkle::hash_json(&checkpoint.state) != checkpoint.header.state_hash {
            return Err("state does not match its hash".to_string());
        }
        self.base = checkpoint.header.height;
        self.state = checkpoint.state.clone();
        self.history = checkpoint.history.clone();
        self.due = Some(checkpoint);
        Ok(())
    }

    pub fn block_path(&self, height: u64) -> PathBuf {
        self.storage.block_path(height)
    }

    /// Number of blocks ever added, which is also the height of the next block.
    pub fn block_count(&self) -> u64 {
        self.base + self.recent.len() as u64
    }

    /// Height of the oldest block not pruned.
    pub fn oldest_block(&self) -> u64 {
        self.base
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The daily checkpoints of weeks that are not rolled up yet.
    pub fn checkpoints(&self) -> &[CheckpointHeader] {
        &self.history.days
    }

    /// The decades, years, months and weeks that are kept.
    pub fn periods(&self) -> &[PeriodHeader] {
        &self.history.periods
    }

    /// A week, month, year or decade by its first day, or by default the last one.
    pub fn period(
        &self,
        level: Level,
        from: Option<&str>,
    ) -> Result<Option<PeriodCheckpoint>, StorageError> {
        let mut headers = self.periods().iter().rev().filter(|header| header.level == level);
        let header = headers.find(|header| from.is_none_or(|from| header.from == from));
        header.map_or(Ok(None), |header| self.storage.load_period(level, header.height))
    }

    /// The readable ledger of an hour, by default of the last finished one. The
    /// hour is given as in its header.
    pub fn hourly_block(&self, hour: Option<&str>) -> Result<Option<HourlyBlock>, StorageError> {
        let index = match hour {
            None => self.storage.hours()?.last().copied(),
            Some(hour) => time_ms(hour).map(|time| self.config.periods.hour_of(time)),
        };
        let Some(index) = index.filter(|index| self.storage.hour_path(*index).exists()) else {
            return Ok(None);
        };
        self.storage.load_hour(index).map(Some)
    }

    /// The checkpoint of a day, by default of the last finished one.
    pub fn daily_checkpoint(
        &self,
        date: Option<&str>,
    ) -> Result<Option<DailyCheckpoint>, StorageError> {
        let header = match date {
            None => self.checkpoints().last(),
            Some(date) => self.checkpoints().iter().rev().find(|header| header.date == date),
        };
        header.map_or(Ok(None), |header| self.storage.load_daily(header.height))
    }

    /// Up to `limit` blocks from the given height on, as far as not pruned.
    pub fn blocks_from(&self, height: u64, limit: usize) -> Result<Vec<Commit>, StorageError> {
        (height.max(self.base)..self.block_count())
            .take(limit)
            .map(|height| self.storage.load_block(height))
            .collect()
    }

    /// The newest checkpoint, for validators that need already pruned blocks.
    pub fn snapshot(&self) -> Result<Option<Snapshot>, StorageError> {
        let Some(newest) = self.checkpoints().last() else {
            return Ok(None);
        };
        Ok(Some(Snapshot {
            checkpoint: self.storage.load_checkpoint(newest.height)?,
            commit: self.storage.load_block(newest.height)?,
        }))
    }

    /// Replaces the chain by a newer snapshot whose votes were checked.
    pub fn restore(&mut self, snapshot: Snapshot) -> Result<(), ChainError> {
        let Snapshot { checkpoint, commit } = snapshot;
        let height = checkpoint.header.height;
        if height <= self.block_count() {
            return Err(ChainError::InvalidSnapshot("older than this chain".to_string()));
        }
        // Checked on a copy, so that a bad snapshot changes nothing.
        let mut chain = Self::empty(self.storage.clone(), self.config.clone());
        chain
            .start_from(checkpoint.clone())
            .map_err(ChainError::InvalidSnapshot)?;
        let closing = chain.verify(&commit.block).map_err(ChainError::Rejected)?;

        // If this is cut short, the validator starts empty and syncs again.
        self.storage.remove_all_blocks().map_err(ChainError::Storage)?;
        let approval = Approval::from(&commit);
        self.storage.save_checkpoint(&checkpoint, approval).map_err(ChainError::Storage)?;
        self.storage.save(&commit).map_err(ChainError::Storage)?;
        chain.push(&commit.block, closing);
        chain.storage.remove_rolled_up(&chain.history);
        *self = chain;
        Ok(())
    }

    /// Whether the time of a trade allows it into a block of the given time.
    pub fn is_timely(tx: &Transaction, block_ms: u64) -> bool {
        time_ms(&tx.timestamp).is_some_and(|ms| {
            ms <= block_ms.saturating_add(CLOCK_TOLERANCE_MS)
                && ms.saturating_add(MAX_TRADE_AGE_MS) > block_ms
        })
    }

    /// Whether a trade came too late to ever get into a block.
    pub fn is_expired(&self, tx: &Transaction) -> bool {
        let time = time_ms(&self.next_timestamp()).unwrap_or(0);
        time_ms(&tx.timestamp).is_none_or(|ms| ms.saturating_add(MAX_TRADE_AGE_MS) <= time)
    }

    /// Whether `select` would pick anything.
    pub fn can_use_any(&self, pending: &[Record]) -> bool {
        let time = time_ms(&self.next_timestamp()).unwrap_or(0);
        pending.iter().any(|record| match record {
            Record::Trade(tx) => Self::is_timely(tx, time) && !self.state.contains(record),
            Record::Settlement(s) => s.sequence == self.state.next_settlement(&s.pair()),
        })
    }

    /// Picks the records for the next block, oldest first. Settlements whose
    /// predecessor is missing have to wait.
    pub fn select<'a>(&self, pending: &'a [Record], limit: usize) -> Vec<&'a Record> {
        let time = time_ms(&self.next_timestamp()).unwrap_or(0);
        let mut settlements: HashMap<String, BTreeMap<u64, &Record>> = HashMap::new();
        for record in pending {
            if let Record::Settlement(s) = record {
                settlements.entry(s.pair()).or_default().insert(s.sequence, record);
            }
        }
        let mut next: HashMap<String, u64> = HashMap::new();
        let mut selected = Vec::new();
        for record in pending {
            if selected.len() == limit {
                break;
            }
            match record {
                Record::Trade(tx) => {
                    if Self::is_timely(tx, time) && !self.state.contains(record) {
                        selected.push(record);
                    }
                }
                Record::Settlement(s) => {
                    let pair = s.pair();
                    let sequence = next
                        .entry(pair.clone())
                        .or_insert_with(|| self.state.next_settlement(&pair));
                    if let Some(record) = settlements[&pair].get(sequence) {
                        selected.push(*record);
                        *sequence += 1;
                    }
                }
            }
        }
        selected
    }

    /// Whether an hour or a day with settlements is over, so that a block is
    /// needed even if nothing is pending.
    pub fn needs_closing(&self) -> bool {
        let time = time_ms(&self.next_timestamp()).unwrap_or(0);
        let hour = self.config.periods.hour_of(time);
        let day = self.config.periods.day_of(hour);
        self.open_hour.as_ref().is_some_and(|open| open.index < hour)
            || self.open_day.as_ref().is_some_and(|open| open.index < day)
    }

    /// Builds the next block without adding it to the chain.
    pub fn build_next<R: Into<Record>>(&self, transactions: Vec<R>) -> Block {
        self.build_at(self.next_timestamp(), transactions)
    }

    fn build_at<R: Into<Record>>(&self, timestamp: String, transactions: Vec<R>) -> Block {
        let closing = self.close(time_ms(&timestamp).unwrap_or(0));
        Block::new(
            self.block_count(),
            self.tip_hash(),
            timestamp,
            Rollups {
                hourly: closing.hourly.map(|block| block.header.hash()),
                checkpoint: closing.checkpoint.map(|checkpoint| checkpoint.header.hash()),
            },
            transactions,
        )
    }

    // Rolls up the hour and the day that end with a block of the given time.
    fn close(&self, time_ms: u64) -> Closing {
        if let Some(checkpoint) = &self.due {
            return Closing {
                checkpoint: Some(checkpoint.clone()),
                ..Closing::default()
            };
        }
        let periods = &self.config.periods;
        let hour = periods.hour_of(time_ms);
        let mut day = self.open_day.clone();
        let hourly = self.open_hour.as_ref().filter(|open| open.index < hour).map(|open| {
            let height = self.block_count();
            let block = open.close(periods, height, &self.block_hashes(open.start, height));
            let index = periods.day_of(open.index);
            day.get_or_insert_with(|| OpenDay::new(index)).add(&block.header);
            block
        });
        let checkpoint = match (day.take(), self.recent.back()) {
            (Some(open), Some(last)) if open.index < periods.day_of(hour) => {
                // Repeats of older trades are refused because of their age.
                let mut state = self.state.clone();
                let last_ms = self.tip_ms();
                state.trade_ids.retain(|_, expiry| *expiry > last_ms);
                let last = LastBlock {
                    height: self.block_count() - 1,
                    hash: last.hash.clone(),
                    timestamp: last.timestamp.clone(),
                };
                Some(open.close(periods, state, last, &self.history))
            }
            (open, _) => {
                day = open;
                None
            }
        };
        Closing { hourly, checkpoint, day }
    }

    // Now, or the time of the newest block if our clock is behind.
    fn next_timestamp(&self) -> String {
        let now = Utc::now().to_rfc3339();
        match self.tip_timestamp() {
            Some(tip) if time_ms(tip) > time_ms(&now) => tip.to_string(),
            _ => now,
        }
    }

    /// Checks a block, saves it to disk, then adds it to the chain. If any
    /// step fails, the chain is unchanged. Does not check votes or the
    /// signatures of records.
    pub fn append(&mut self, commit: &Commit) -> Result<(), ChainError> {
        let closing = self.verify(&commit.block).map_err(ChainError::Rejected)?;
        // The block comes last, because the others are only valid with it.
        if let Some(hour) = &closing.hourly {
            let mut hour = hour.clone();
            hour.approval = Some(commit.into());
            self.storage.save_hour(hour.header.hour_id, &hour).map_err(ChainError::Storage)?;
        }
        if let Some(checkpoint) = &closing.checkpoint {
            self.save_periods(checkpoint, commit).map_err(ChainError::Storage)?;
            self.storage.save_checkpoint(checkpoint, commit.into()).map_err(ChainError::Storage)?;
        }
        self.storage.save(commit).map_err(ChainError::Storage)?;
        let is_checkpoint = closing.checkpoint.is_some();
        self.push(&commit.block, closing);
        if is_checkpoint {
            self.storage.remove_rolled_up(&self.history);
        }
        self.prune(self.tip_ms());
        Ok(())
    }

    // Saves the weeks and longer times that are new in this checkpoint.
    fn save_periods(&self, checkpoint: &Checkpoint, commit: &Commit) -> Result<(), StorageError> {
        for header in &checkpoint.history.periods {
            if self.history.periods.contains(header) {
                continue;
            }
            // Missing if we were offline at its end. Others have them.
            let Some(account_balances) = self.storage.balances_at(header.height)? else {
                continue;
            };
            self.storage.save_period(&PeriodCheckpoint {
                header: header.clone(),
                account_balances,
                confirmed_by: SignedCheckpoint {
                    header: checkpoint.header.clone(),
                    approval: commit.into(),
                },
            })?;
        }
        Ok(())
    }

    /// Checks that a block fits on top of the chain. Does not check the
    /// signatures of records.
    pub fn check(&self, block: &Block) -> Result<(), BlockError> {
        self.verify(block).map(|_| ())
    }

    fn verify(&self, block: &Block) -> Result<Closing, BlockError> {
        let rollups = &block.rollups;
        if block.transactions.is_empty() && *rollups == Rollups::default() {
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
        let time = time_ms(&block.timestamp).ok_or(BlockError::WrongTime)?;
        if self.tip_timestamp().and_then(time_ms).is_some_and(|tip| time < tip) {
            return Err(BlockError::WrongTime);
        }
        let closing = self.close(time);
        if rollups.checkpoint != closing.checkpoint.as_ref().map(|c| c.header.hash()) {
            return Err(BlockError::WrongCheckpoint);
        }
        let hourly = match (&self.due, &rollups.hourly) {
            // We do not have that hour, but the checkpoint tells its hash.
            (Some(checkpoint), Some(_)) => {
                let last = checkpoint.header.hourly_roots.last();
                last.map(|root| root.hourly_block_hash.clone())
            }
            _ => closing.hourly.as_ref().map(|block| block.header.hash()),
        };
        if rollups.hourly != hourly {
            return Err(BlockError::WrongHourlyBlock);
        }
        block.verify_hashes()?;

        let mut trade_ids = HashSet::new();
        let mut next: HashMap<String, u64> = HashMap::new();
        for record in &block.transactions {
            let duplicate = || BlockError::DuplicateTransaction(record.id().to_string());
            if self.state.contains(record) {
                return Err(duplicate());
            }
            match record {
                Record::Trade(tx) => {
                    if !trade_ids.insert(&tx.id) {
                        return Err(duplicate());
                    }
                    if !Self::is_timely(tx, time) {
                        return Err(BlockError::UntimelyTrade(tx.id.clone()));
                    }
                }
                Record::Settlement(s) => {
                    let pair = s.pair();
                    let expected = next
                        .entry(pair.clone())
                        .or_insert_with(|| self.state.next_settlement(&pair));
                    if s.sequence < *expected {
                        return Err(duplicate());
                    }
                    if s.sequence > *expected {
                        return Err(BlockError::MissingSettlement(s.id.clone()));
                    }
                    *expected += 1;
                }
            }
        }
        Ok(closing)
    }

    fn push(&mut self, block: &Block, closing: Closing) {
        self.due = None;
        if let Some(hour) = closing.hourly {
            self.hours.push_back(hour.header);
            self.open_hour = None;
        }
        self.open_day = closing.day;
        if let Some(checkpoint) = closing.checkpoint {
            self.history = checkpoint.history;
            self.history.days.push(checkpoint.header);
            self.state = checkpoint.state;
        }
        let time = time_ms(&block.timestamp).unwrap_or(0);
        for record in &block.transactions {
            self.index.insert(record, block.height);
            self.state.apply(record);
            let hour = self.config.periods.hour_of(time);
            self.open_hour.get_or_insert_with(|| OpenHour::new(hour, block.height)).add(record);
        }
        self.recent.push_back(BlockInfo {
            hash: block.block_hash.clone(),
            timestamp: block.timestamp.clone(),
        });
    }

    // Both heights must not be pruned.
    fn block_hashes(&self, start: u64, end: u64) -> Vec<&String> {
        let range = (start - self.base) as usize..(end - self.base) as usize;
        self.recent.range(range).map(|info| &info.hash).collect()
    }

    /// Removes settlement blocks and hourly blocks that are old enough. What a
    /// daily checkpoint does not cover yet always stays.
    pub fn prune(&mut self, now_ms: u64) {
        let Some(newest) = self.checkpoints().last().map(|header| header.height) else {
            return;
        };
        // Counted from the block that contains the hourly block. Only then can
        // nodes get their proofs, which may be long after the settlements if
        // there was nothing to do in between.
        let keep = self.config.keep_blocks_for.as_millis() as u64;
        let is_old = |height: &u64| {
            let info = &self.recent[(height - self.base) as usize];
            time_ms(&info.timestamp).is_some_and(|ms| ms.saturating_add(keep) <= now_ms)
        };
        let ends = self.hours.iter().rev().map(|hour| hour.height);
        if let Some(height) = ends.filter(|height| *height <= newest).find(is_old)
            && height > self.base
        {
            self.storage.remove_blocks_before(height);
            // The state is needed to start from the remaining blocks.
            let states = self.storage.state_heights().unwrap_or_default();
            if let Some(checkpoint) = states.into_iter().find(|state| *state >= height) {
                self.storage.remove_states_before(checkpoint);
            }
            self.recent.drain(..(height - self.base) as usize);
            self.index.remove_before(height);
            self.hours.retain(|hour| hour.start >= height);
            self.base = height;
        }

        // Hours of which we have the blocks, or which are in no checkpoint, are
        // all in `hours`.
        let periods = &self.config.periods;
        let keep = self.config.keep_hours_for.as_millis() as u64;
        let mut oldest = periods.hour_of(now_ms.saturating_sub(keep));
        if let Some(hour) = self.hours.front() {
            oldest = oldest.min(periods.hour_of(time_ms(&hour.hour).unwrap_or(0)));
        }
        if oldest > self.oldest_hour {
            self.storage.remove_hours_before(oldest);
            self.oldest_hour = oldest;
        }
    }

    /// The block with a record, if it is not pruned.
    pub fn height_of(&self, record_id: &str) -> Option<u64> {
        let height = self.index.get(record_id)?;
        // The index only knows where settlements start.
        match split_id(record_id) {
            Some((pair, sequence)) if sequence >= self.state.next_settlement(pair) => None,
            _ => Some(height),
        }
    }

    /// The finished hour that a block belongs to.
    pub fn hour_with(&self, height: u64) -> Option<&HourlyHeader> {
        let position = self.hours.partition_point(|hour| hour.height <= height);
        self.hours.get(position).filter(|hour| hour.start <= height)
    }

    /// An hour with the votes for it, and the hashes of its blocks.
    pub fn signed_hour(
        &self,
        hour: &HourlyHeader,
    ) -> Result<(SignedHour, Vec<String>), StorageError> {
        let next = self.storage.load_block(hour.height)?;
        let hashes = self.block_hashes(hour.start, hour.height).into_iter().cloned().collect();
        let signed = SignedHour {
            header: hour.clone(),
            approval: (&next).into(),
        };
        Ok((signed, hashes))
    }

    /// The newest daily checkpoint with the votes for it.
    pub fn signed_checkpoint(&self) -> Result<Option<SignedCheckpoint>, StorageError> {
        let Some(header) = self.checkpoints().last() else {
            return Ok(None);
        };
        let next = self.storage.load_block(header.height)?;
        Ok(Some(SignedCheckpoint {
            header: header.clone(),
            approval: (&next).into(),
        }))
    }

    /// The next block of a finished hour that can be made smaller. The slow part
    /// is done with the returned storage, without access to the chain.
    pub fn next_to_shrink(&mut self) -> Option<(u64, Storage)> {
        let end = self.hours.back().map_or(0, |hour| hour.height);
        self.shrunk = self.shrunk.max(self.base);
        (self.shrunk < end).then(|| (self.shrunk, self.storage.clone()))
    }

    /// Uses the smaller copy of a block, unless the block was pruned meanwhile.
    pub fn finish_shrinking(&mut self, height: u64) -> Result<(), StorageError> {
        if height >= self.base {
            self.storage.use_small_block(height)?;
            self.shrunk = height + 1;
        }
        Ok(())
    }

    /// Finds a record and proves it if its block is part of an hourly block.
    pub fn status(&self, record_id: &str) -> Result<RecordStatus, StorageError> {
        let Some(height) = self.height_of(record_id) else {
            let is_settled = split_id(record_id)
                .is_some_and(|(pair, sequence)| sequence < self.state.next_settlement(pair));
            return Ok(if is_settled { RecordStatus::Pruned } else { RecordStatus::Unknown });
        };
        let Some(hour) = self.hour_with(height) else {
            let open = self.open_hour.as_ref().map_or(0, |open| open.index + 1);
            return Ok(RecordStatus::Committed {
                hour_end: open.saturating_mul(self.config.periods.hour_ms()),
            });
        };
        let block = self.storage.load_block(height)?.block;
        let position = block.transactions.iter().position(|r| r.id() == record_id);
        let record_path = position.and_then(|i| merkle::path(&record_hashes(&block.transactions), i));
        let hashes = self.block_hashes(hour.start, hour.height);
        let block_path = merkle::path(&hashes, (height - hour.start) as usize);
        let (Some(record_path), Some(block_path)) = (record_path, block_path) else {
            return Ok(RecordStatus::Unknown);
        };
        let next = self.storage.load_block(hour.height)?;
        Ok(RecordStatus::Proven(Box::new(ChainProof {
            record_path,
            header: block.header(),
            block_path,
            hour: SignedHour {
                header: hour.clone(),
                approval: (&next).into(),
            },
        })))
    }

    /// Hash of the newest block, or all zeros if there is none.
    pub fn tip_hash(&self) -> String {
        match (self.recent.back(), &self.due) {
            (Some(info), _) => info.hash.clone(),
            (None, Some(checkpoint)) => checkpoint.header.block_hash.clone(),
            (None, None) => "0".repeat(64),
        }
    }

    fn tip_ms(&self) -> u64 {
        self.tip_timestamp().and_then(time_ms).unwrap_or(0)
    }

    fn tip_timestamp(&self) -> Option<&str> {
        match (self.recent.back(), &self.due) {
            (Some(info), _) => Some(&info.timestamp),
            (None, Some(checkpoint)) => Some(&checkpoint.header.timestamp),
            (None, None) => None,
        }
    }
}

/// Milliseconds since 1970 of a timestamp in a block or trade.
pub fn time_ms(timestamp: &str) -> Option<u64> {
    let time = DateTime::parse_from_rfc3339(timestamp).ok()?;
    u64::try_from(time.timestamp_millis()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::consensus::ValidatorSet;
    use crate::crypto::{MLDSA, PostQuantumSignature};
    use crate::rollup::Trader;
    use crate::settlement::{Settlement, TradeProof};
    use crate::storage::TestDir;
    use crate::transaction::set_energy;
    use std::fs;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn trade(energy_wh: u64) -> Transaction {
        let mut tx = Transaction::new("A".to_string(), "B".to_string(), energy_wh, &key("A"));
        tx.buyer_signature = Some(key("B").sign(&tx.signing_data()));
        tx
    }

    fn settlement(sequence: u64, trades: &[Transaction]) -> Settlement {
        Settlement::new(trades, "B", sequence, 1000, 2000, &key("A"))
    }

    // Real hours and days. Blocks are kept for a day or pruned at once.
    fn config(prune: bool) -> ChainConfig {
        ChainConfig {
            keep_blocks_for: Duration::from_secs(if prune { 0 } else { 24 * 60 * 60 }),
            ..ChainConfig::default()
        }
    }

    fn open(dir: &TestDir, prune: bool) -> Blockchain {
        Blockchain::open_with(&dir.0, config(prune)).unwrap()
    }

    // A time on the simulated clock, which starts at midnight.
    fn at(hour: u64, minute: u64) -> String {
        let start = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap();
        (start + Duration::from_secs((hour * 60 + minute) * 60)).to_rfc3339()
    }

    fn block_at<R: Into<Record>>(chain: &Blockchain, time: &str, records: Vec<R>) -> Block {
        let mut records: Vec<Record> = records.into_iter().map(R::into).collect();
        for record in &mut records {
            if let Record::Trade(tx) = record {
                tx.timestamp = time.to_string();
            }
        }
        chain.build_at(time.to_string(), records)
    }

    fn add_at<R: Into<Record>>(chain: &mut Blockchain, time: &str, records: Vec<R>) -> Commit {
        let commit = Commit::approved_by(block_at(chain, time, records), 0, &["V"]);
        chain.append(&commit).unwrap();
        commit
    }

    // A block that only rolls up.
    fn close_at(chain: &mut Blockchain, time: &str) -> Commit {
        add_at(chain, time, Vec::<Record>::new())
    }

    // Adds blocks with trades of 1 Wh, 2 Wh and so on to the first hour.
    fn grow(chain: &mut Blockchain, blocks: u64) {
        for wh in 1..=blocks {
            add_at(chain, &at(0, wh), vec![trade(wh)]);
        }
    }

    // One trade in each of these hours, of as many Wh as the hour.
    fn run_hours(chain: &mut Blockchain, hours: std::ops::RangeInclusive<u64>) {
        for hour in hours {
            add_at(chain, &at(hour, 30), vec![trade(hour)]);
        }
    }

    fn files(dir: &TestDir, kind: &str) -> usize {
        let names = fs::read_dir(&dir.0).unwrap().map(|e| e.unwrap().file_name());
        names.filter(|name| name.to_str().unwrap().starts_with(kind)).count()
    }

    fn error(dir: &TestDir) -> String {
        Blockchain::open_with(&dir.0, config(false)).err().unwrap().to_string()
    }

    // Changes a saved file.
    fn change(dir: &TestDir, name: &str, from: &str, to: &str) {
        let path = dir.0.join(name);
        let json = fs::read_to_string(&path).unwrap();
        assert!(json.contains(from), "{from} not in {name}");
        fs::write(path, json.replacen(from, to, 1)).unwrap();
    }

    #[test]
    fn blocks_are_linked_and_reloaded_in_order() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        // More than ten, so that sorting file names as text would fail.
        grow(&mut chain, 12);
        let reloaded = open(&dir, false);
        assert_eq!(reloaded.block_count(), 12);
        assert_eq!(reloaded.tip_hash(), chain.tip_hash());
        assert_eq!(reloaded.state(), chain.state());

        let blocks = reloaded.blocks_from(0, 100).unwrap();
        assert_eq!(blocks[0].block.previous_hash, "0".repeat(64));
        for pair in blocks.windows(2) {
            assert_eq!(pair[1].block.previous_hash, pair[0].block.block_hash);
        }
        assert_eq!(reloaded.blocks_from(10, 1).unwrap().len(), 1);
        assert!(reloaded.blocks_from(12, 5).unwrap().is_empty());
    }

    #[test]
    fn rejects_blocks_that_do_not_fit() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        let Record::Trade(first) = add_at(&mut chain, &at(0, 1), vec![trade(1)]).block.transactions
            .remove(0)
        else {
            panic!("not a trade");
        };
        let now = at(0, 2);
        let good = block_at(&chain, &now, vec![trade(2)]);
        // Changes a good block and corrects its hashes.
        let check = |change: &dyn Fn(&mut Block)| {
            let mut block = good.clone();
            change(&mut block);
            let b = block;
            let b =
                Block::new(b.height, b.previous_hash, b.timestamp, b.rollups, b.transactions);
            chain.check(&b)
        };
        assert_eq!(check(&|_| {}), Ok(()));
        assert_eq!(check(&|b| b.transactions.clear()), Err(BlockError::Empty));
        let expected = BlockError::WrongHeight { expected: 1, found: 2 };
        assert_eq!(check(&|b| b.height = 2), Err(expected));
        let result = check(&|b| b.previous_hash = "other".to_string());
        assert_eq!(result, Err(BlockError::WrongPreviousHash));
        for time in ["2020-01-01T00:00:00Z", "yesterday"] {
            assert_eq!(check(&|b| b.timestamp = time.to_string()), Err(BlockError::WrongTime));
        }
        // Nothing may be rolled up before the hour is over, but has to be then.
        let fake = Some("x".to_string());
        let result = check(&|b| b.rollups.checkpoint = fake.clone());
        assert_eq!(result, Err(BlockError::WrongCheckpoint));
        let result = check(&|b| b.rollups.hourly = fake.clone());
        assert_eq!(result, Err(BlockError::WrongHourlyBlock));
        let result = check(&|b| b.timestamp = at(1, 0));
        assert_eq!(result, Err(BlockError::WrongHourlyBlock));
        let result = check(&|b| b.timestamp = at(24, 0));
        assert_eq!(result, Err(BlockError::WrongCheckpoint));

        let mut block = good.clone();
        set_energy(&mut block.transactions[0], 9);
        assert_eq!(chain.check(&block), Err(BlockError::WrongMerkleRoot));
        let repeated = |tx: &Transaction| Err(BlockError::DuplicateTransaction(tx.id.clone()));
        let block = block_at(&chain, &now, vec![first.clone()]);
        assert_eq!(chain.check(&block), repeated(&first));
        let twice = trade(3);
        let block = block_at(&chain, &now, vec![twice.clone(), twice.clone()]);
        assert_eq!(chain.check(&block), repeated(&twice));
    }

    #[test]
    fn settlements_follow_each_other() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        let s = |sequence| settlement(sequence, &[trade(5)]);
        let missing = |id: &str| Err(BlockError::MissingSettlement(id.to_string()));
        let repeated = |id: &str| Err(BlockError::DuplicateTransaction(id.to_string()));
        assert_eq!(chain.check(&chain.build_next(vec![s(1)])), missing("A>B#1"));
        assert_eq!(chain.check(&chain.build_next(vec![s(0), s(2)])), missing("A>B#2"));
        assert_eq!(chain.check(&chain.build_next(vec![s(0), s(0)])), repeated("A>B#0"));
        add_at(&mut chain, &at(0, 1), vec![s(0), s(1)]);
        assert_eq!(chain.check(&chain.build_next(vec![s(1)])), repeated("A>B#1"));
        add_at(&mut chain, &at(0, 2), vec![s(2)]);
    }

    #[test]
    fn counts_energy_and_balances() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        add_at(&mut chain, &at(0, 1), vec![trade(100), trade(50)]);
        add_at(&mut chain, &at(0, 2), vec![settlement(0, &[trade(7), trade(3)])]);
        let state = chain.state();
        assert_eq!((state.total_energy_wh, state.total_price), (160, 320));
        let (none, sold) = (Balance::default(), Balance { sold_wh: 160, earned: 320, ..Balance::default() });
        assert_eq!(state.balances["A"], sold);
        assert_eq!(state.balances["B"], Balance { bought_wh: 160, paid: 320, ..none });
    }

    #[test]
    fn hours_and_days_are_rolled_up() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        // Two settlement blocks at noon, one at 3 pm.
        let first = add_at(&mut chain, &at(12, 10), vec![trade(100), trade(200)]);
        let second = add_at(&mut chain, &at(12, 50), vec![settlement(0, &[trade(300)])]);
        assert!(chain.hourly_block(None).unwrap().is_none());
        add_at(&mut chain, &at(15, 0), vec![trade(50)]);

        let hour = chain.hourly_block(Some("2026-01-01T12:00:00Z")).unwrap().unwrap();
        assert_eq!((hour.header.start, hour.header.height), (0, 2));
        assert_eq!((hour.header.total_energy_wh, hour.header.total_price), (600, 1200));
        let trader = |id: &str| Trader {
            node_id: id.to_string(),
            energy_wh: 600,
            price: 1200,
        };
        assert_eq!((&hour.sellers, &hour.buyers), (&vec![trader("A")], &vec![trader("B")]));
        assert_eq!(hour.settlement_ids.len(), 3);
        assert_eq!(hour.settlement_ids[2], "A>B#0");
        assert_eq!((hour.header.hour.as_str(), hour.header.end.as_str()), ("2026-01-01T12:00:00Z", "2026-01-01T13:00:00Z"));
        let changes = hour.balance_changes.iter().map(|c| (c.node_id.as_str(), c.energy_wh, c.money));
        assert_eq!(changes.collect::<Vec<_>>(), [("A", -600, 1200), ("B", 600, -1200)]);
        assert_eq!(hour.approval.unwrap().block.height, 2);
        let hashes = [first.block.block_hash, second.block.block_hash];
        assert_eq!(hour.header.settlement_merkle_root, merkle::root(&hashes));

        // The day ends, without anything new to settle.
        assert!(chain.daily_checkpoint(None).unwrap().is_none());
        close_at(&mut chain, &at(24, 1));
        let last = chain.hourly_block(None).unwrap().unwrap();
        assert_eq!(last.header.hour, "2026-01-01T15:00:00Z");
        assert!(chain.hourly_block(Some("2026-01-01T13:00:00Z")).unwrap().is_none());
        let day = chain.daily_checkpoint(Some("2026-01-01")).unwrap().unwrap();
        assert_eq!((day.header.total_energy_wh, day.header.total_price), (650, 1300));
        assert_eq!(day.header.hourly_roots.len(), 2);
        assert!(day.header.contains(&hour.header) && day.header.contains(&last.header));
        assert_eq!(day.account_balances["A"].sold_wh, 650);

        // The next day has its own totals, but balances go on.
        add_at(&mut chain, &at(30, 0), vec![trade(7)]);
        close_at(&mut chain, &at(31, 0));
        close_at(&mut chain, &at(48, 0));
        for chain in [&chain, &open(&dir, false)] {
            let day = chain.daily_checkpoint(None).unwrap().unwrap();
            assert_eq!((day.header.date.as_str(), day.header.total_energy_wh), ("2026-01-02", 7));
            assert_eq!(day.account_balances["A"].sold_wh, 657);
            assert_eq!(chain.checkpoints().len(), 2);
        }
        // Nothing is left to roll up, so no more blocks are needed.
        assert!(!chain.needs_closing());
        let block = block_at(&chain, &at(100, 0), Vec::<Record>::new());
        assert_eq!(chain.check(&block), Err(BlockError::Empty));
    }

    #[test]
    fn refuses_changed_or_missing_files() {
        for (name, from, to, expected) in [
            ("block_1.json", "\"energy_wh\":2,", "\"energy_wh\":9,", "block_1.json"),
            ("block_1.json", "{", "", "block_1.json"),
            ("block_1.json", "\"height\":1,", "\"height\":4,", "contains block 4"),
        ] {
            let dir = TestDir::new();
            grow(&mut open(&dir, false), 3);
            change(&dir, name, from, to);
            assert!(error(&dir).contains(expected), "{}", error(&dir));
        }
        let dir = TestDir::new();
        grow(&mut open(&dir, false), 3);
        fs::remove_file(dir.0.join("block_1.json")).unwrap();
        assert!(error(&dir).contains("block_2.json"), "{}", error(&dir));
    }

    #[test]
    fn ignores_an_unfinished_write() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        grow(&mut chain, 1);
        fs::write(dir.0.join("block_1.json.tmp"), "{\"half").unwrap();
        assert_eq!(open(&dir, false).block_count(), 1);
        add_at(&mut chain, &at(0, 9), vec![trade(1)]);
        assert_eq!(open(&dir, false).block_count(), 2);
    }

    #[test]
    fn rollups_replace_pruned_blocks() {
        let dir = TestDir::new();
        let mut chain = open(&dir, true);
        let first = trade(1000);
        add_at(&mut chain, &at(0, 30), vec![first.clone()]);
        run_hours(&mut chain, 1..=23);
        // Rolled up by the hour, but needed until the day has a checkpoint.
        assert_eq!((chain.oldest_block(), files(&dir, "hour_")), (0, 23));
        run_hours(&mut chain, 24..=26);
        assert_eq!((chain.oldest_block(), chain.block_count()), (24, 27));
        let count = |kind| files(&dir, kind);
        assert_eq!((count("block_"), count("hour_"), count("day_"), count("state_")), (3, 2, 1, 1));
        let total = 1000 + (1..=26).sum::<u64>();
        assert_eq!(chain.state().total_energy_wh, total);

        let reloaded = open(&dir, true);
        assert_eq!(reloaded.state(), chain.state());
        assert_eq!(reloaded.checkpoints(), chain.checkpoints());
        assert_eq!((reloaded.oldest_block(), reloaded.block_count()), (24, 27));

        // Repeats of pruned trades are still noticed, from memory or by age.
        for time in [at(26, 40), at(60, 0)] {
            let block = chain.build_at(time.clone(), vec![Transaction {
                timestamp: at(0, 30),
                ..first.clone()
            }]);
            assert!(chain.check(&block).is_err());
        }
    }

    #[test]
    fn blocks_are_kept_for_a_day() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        run_hours(&mut chain, 0..=24);
        assert_eq!(chain.oldest_block(), 0);
        // Block 0 was rolled up with block 1, at 1:30.
        add_at(&mut chain, &at(25, 29), vec![trade(1)]);
        assert_eq!(chain.oldest_block(), 0);
        add_at(&mut chain, &at(25, 30), vec![trade(1)]);
        assert_eq!(chain.oldest_block(), 1);
        run_hours(&mut chain, 26..=40);
        assert_eq!(chain.oldest_block(), 16);

        // What is older than the checkpoint can be proven after a restart too.
        let reloaded = open(&dir, false);
        assert_eq!((reloaded.oldest_block(), reloaded.block_count()), (16, chain.block_count()));
        assert_eq!(reloaded.state(), chain.state());
        assert_eq!(reloaded.hours, chain.hours);
        let id = chain.blocks_from(16, 1).unwrap()[0].block.transactions[0].id().to_string();
        assert!(matches!(reloaded.status(&id).unwrap(), RecordStatus::Proven(_)));

        // Without new blocks, the time alone is enough.
        let mut chain = reloaded;
        // Hour 21 was rolled up at 22:30, which is more than a day before 47:00.
        chain.prune(time_ms(&at(47, 0)).unwrap());
        assert_eq!(chain.oldest_block(), 22);
    }

    #[test]
    fn hourly_blocks_can_be_kept_longer_than_settlement_blocks() {
        let dir = TestDir::new();
        let week = Duration::from_secs(7 * 24 * 60 * 60);
        let config = ChainConfig { keep_hours_for: week, ..config(false) };
        let mut chain = Blockchain::open_with(&dir.0, config).unwrap();
        for day in 0..10 {
            add_at(&mut chain, &at(day * 24 + 12, 0), vec![trade(1)]);
        }
        let hour = |day: u64| format!("2026-01-{:02}T12:00:00Z", day + 1);
        let has = |chain: &Blockchain, day| {
            chain.hourly_block(Some(&hour(day))).unwrap().is_some()
        };
        let kept: Vec<u64> = (0..10).filter(|day| has(&chain, *day)).collect();
        assert_eq!(kept, [2, 3, 4, 5, 6, 7, 8]);
        // The first four days, Thursday to Sunday, are a week by now.
        assert!(chain.daily_checkpoint(Some("2026-01-01")).unwrap().is_none());
        assert!(chain.daily_checkpoint(Some("2026-01-08")).unwrap().is_some());
        assert_eq!((files(&dir, "day_"), files(&dir, "week_")), (5, 1));
        assert_eq!(files(&dir, "state_"), 2);
        assert_eq!(files(&dir, "block_"), 2);
    }

    #[test]
    fn proofs_are_available_after_a_quiet_time() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        let commit = add_at(&mut chain, &at(1, 0), vec![trade(1)]);
        let id = commit.block.transactions[0].id().to_string();
        let RecordStatus::Committed { hour_end } = chain.status(&id).unwrap() else {
            panic!("not committed");
        };
        assert_eq!(Some(hour_end), time_ms(&at(2, 0)));
        // As if all validators were offline for days.
        add_at(&mut chain, &at(100, 0), vec![trade(2)]);
        add_at(&mut chain, &at(123, 0), vec![trade(3)]);
        assert!(matches!(open(&dir, false).status(&id).unwrap(), RecordStatus::Proven(_)));
        add_at(&mut chain, &at(124, 0), vec![trade(4)]);
        assert_eq!(chain.oldest_block(), 1);
    }

    #[test]
    fn pruning_can_be_interrupted_anywhere() {
        // Two blocks per hour. Pruning at 30:30 removes the blocks up to hour 6,
        // and pruning at 49:00 also the state of the first day.
        let make = |dir: &TestDir, hours: u64| {
            let mut chain = open(dir, false);
            for hour in 0..=hours {
                add_at(&mut chain, &at(hour, 0), vec![trade(1)]);
                add_at(&mut chain, &at(hour, 30), vec![trade(1)]);
            }
            chain
        };
        for (hours, removed_blocks, states) in [(24, 12, 1), (48, 60, 2)] {
            let source = TestDir::new();
            let keep_all = ChainConfig {
                keep_blocks_for: Duration::from_secs(1_000_000_000),
                ..ChainConfig::default()
            };
            drop(make(&source, 0));
            let mut chain = Blockchain::open_with(&source.0, keep_all).unwrap();
            for hour in 1..=hours {
                add_at(&mut chain, &at(hour, 0), vec![trade(1)]);
                add_at(&mut chain, &at(hour, 30), vec![trade(1)]);
            }
            assert_eq!(files(&source, "state_"), states);
            for removed in 0..=removed_blocks {
                let dir = TestDir::new();
                fs::create_dir_all(&dir.0).unwrap();
                for entry in fs::read_dir(&source.0).unwrap() {
                    let entry = entry.unwrap();
                    fs::copy(entry.path(), dir.0.join(entry.file_name())).unwrap();
                }
                for height in 0..removed {
                    fs::remove_file(dir.0.join(format!("block_{height}.json"))).unwrap();
                }
                let mut reloaded = open(&dir, false);
                assert_eq!(reloaded.tip_hash(), chain.tip_hash(), "{removed} removed");
                assert_eq!(reloaded.state(), chain.state());
                // Hours of which a block is missing are dropped.
                assert_eq!(reloaded.oldest_block(), (removed as u64).div_ceil(2) * 2);
                add_at(&mut reloaded, &at(hours + 1, 0), vec![trade(1)]);
                assert_eq!(open(&dir, false).block_count(), chain.block_count() + 1);
            }
        }
    }

    #[test]
    fn refuses_changed_rollups() {
        let make = || {
            let dir = TestDir::new();
            run_hours(&mut open(&dir, false), 0..=30);
            dir
        };
        let dir = make();
        assert!(!dir.0.join("block_0.json").exists());
        change(&dir, "state_24.json", "\"sold_wh\":276", "\"sold_wh\":999");
        assert!(error(&dir).contains("state does not match"), "{}", error(&dir));
        let dir = make();
        change(&dir, "state_24.json", "\"start\":0", "\"start\":1");
        assert!(error(&dir).contains("do not follow"), "{}", error(&dir));
        // Changed consistently, but the next block contains the original hash.
        let dir = make();
        change(&dir, "state_24.json", "\"total_price\":", "\"total_price\":1");
        assert!(error(&dir).contains("checkpoint does not match"), "{}", error(&dir));
        let dir = make();
        fs::remove_file(dir.0.join("state_24.json")).unwrap();
        assert!(!error(&dir).is_empty());
        // A block and an hour from before the checkpoint.
        let dir = make();
        change(&dir, "block_10.json", "\"energy_wh\":10,", "\"energy_wh\":99,");
        assert!(error(&dir).contains("block_10.json"), "{}", error(&dir));
        let hour = time_ms(&at(10, 0)).unwrap() / 3_600_000;
        let dir = make();
        change(&dir, &format!("hour_{hour}.json"), "\"total_energy_wh\":10", "\"total_energy_wh\":99");
        assert!(error(&dir).contains("not part of the daily"), "{}", error(&dir));
        let dir = make();
        change(&dir, &format!("hour_{hour}.json"), "\"energy_wh\":10", "\"energy_wh\":99");
        assert!(error(&dir).contains("lists do not match"), "{}", error(&dir));
        // The balances of a day are only checked when asked for.
        let dir = make();
        change(&dir, "day_24.json", "\"sold_wh\":276", "\"sold_wh\":999");
        assert!(open(&dir, false).daily_checkpoint(None).is_err());
    }

    #[test]
    fn restores_from_a_snapshot() {
        let (dir, other) = (TestDir::new(), TestDir::new());
        let mut source = open(&dir, true);
        let mut chain = open(&other, true);
        assert!(source.snapshot().unwrap().is_none());
        // The other one has the first block, then misses the rest.
        chain.append(&add_at(&mut source, &at(0, 30), vec![trade(1)])).unwrap();
        run_hours(&mut source, 1..=50);
        let snapshot = source.snapshot().unwrap().unwrap();
        // The block after the checkpoint also contains an hourly block.
        assert!(snapshot.commit.block.rollups.hourly.is_some());

        let mut bad = snapshot.clone();
        bad.checkpoint.state.total_energy_wh += 1;
        assert!(matches!(chain.restore(bad), Err(ChainError::InvalidSnapshot(_))));
        let mut bad = snapshot.clone();
        bad.checkpoint.header.total_price += 1;
        assert!(matches!(chain.restore(bad), Err(ChainError::Rejected(_))));
        let mut bad = snapshot.clone();
        bad.checkpoint.history = History::default();
        assert!(matches!(chain.restore(bad), Err(ChainError::InvalidSnapshot(_))));
        assert_eq!((chain.block_count(), open(&other, true).block_count()), (1, 1));

        chain.restore(snapshot.clone()).unwrap();
        assert_eq!(chain.block_count(), 49);
        for commit in source.blocks_from(49, 10).unwrap() {
            chain.append(&commit).unwrap();
        }
        let reloaded = open(&other, true);
        for chain in [&chain, &reloaded] {
            assert_eq!(chain.state(), source.state());
            assert_eq!(chain.tip_hash(), source.tip_hash());
            assert_eq!(chain.checkpoints(), source.checkpoints());
        }
        // The days go on the same way.
        for commit in (51..=75).map(|h| add_at(&mut source, &at(h, 30), vec![trade(h)])) {
            chain.append(&commit).unwrap();
        }
        assert_eq!(chain.checkpoints(), source.checkpoints());
        assert_eq!(open(&other, true).state(), source.state());
        // Never goes back.
        assert!(matches!(chain.restore(snapshot), Err(ChainError::InvalidSnapshot(_))));
    }

    #[test]
    fn trade_is_provable_after_its_block_is_pruned() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        add_at(&mut chain, &at(1, 0), vec![trade(1)]);
        let trades: Vec<_> = (1..=5).map(trade).collect();
        let s = settlement(0, &trades);
        add_at(&mut chain, &at(1, 1), vec![s.clone()]);
        add_at(&mut chain, &at(1, 2), vec![trade(1)]);
        assert!(matches!(chain.status("A>B#0").unwrap(), RecordStatus::Committed { .. }));
        assert!(matches!(chain.status("A>B#1").unwrap(), RecordStatus::Unknown));
        close_at(&mut chain, &at(2, 0));
        let RecordStatus::Proven(proof) = chain.status("A>B#0").unwrap() else {
            panic!("not proven");
        };

        // Prune the block. Only the daily checkpoint and the proof are left.
        run_hours(&mut chain, 24..=26);
        assert!(chain.oldest_block() > 1);
        assert!(matches!(chain.status("A>B#0").unwrap(), RecordStatus::Pruned));
        assert!(matches!(chain.status("A>B#1").unwrap(), RecordStatus::Unknown));
        assert!(chain.checkpoints()[0].contains(&proof.hour.header));

        let validators = ValidatorSet::new(vec![key("V")]).unwrap();
        let good = TradeProof {
            trade: trades[3].clone(),
            trade_path: merkle::path(&crate::settlement::trade_hashes(&trades), 3).unwrap(),
            settlement: s,
            chain: *proof,
        };
        assert!(good.verify(&validators));
        let check = |change: fn(&mut TradeProof), what: &str| {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(!bad.verify(&validators), "changed {what}");
        };
        check(|p| p.trade.energy_wh += 1, "energy");
        check(|p| p.trade.price += 1, "price");
        check(|p| p.settlement.energy_wh += 1, "settlement");
        let root = |p: &mut TradeProof| p.chain.hour.header.settlement_merkle_root.push('0');
        check(root, "hourly root");
        check(|p| p.chain.hour.approval.votes.clear(), "votes");
        check(|p| p.trade = trade(4), "trade");
    }

    fn shrink(chain: &mut Blockchain, limit: usize) {
        for _ in 0..limit {
            let Some((height, storage)) = chain.next_to_shrink() else { return };
            storage.write_small_block(height).unwrap();
            chain.finish_shrinking(height).unwrap();
        }
    }

    #[test]
    fn finished_hours_need_no_record_signatures() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        let s = settlement(0, &[trade(5)]);
        add_at(&mut chain, &at(1, 0), vec![s.clone()]);
        add_at(&mut chain, &at(1, 1), vec![settlement(1, &[trade(6)])]);
        shrink(&mut chain, 100);
        let size = |height: u64| fs::metadata(dir.0.join(format!("block_{height}.json"))).unwrap().len();
        let before = size(0);
        add_at(&mut chain, &at(2, 0), vec![settlement(2, &[trade(7)])]);
        shrink(&mut chain, 1);
        assert!(size(0) + 3000 < before && size(1) > size(0) + 3000);
        shrink(&mut chain, 100);
        assert!(size(1) + 3000 < before && size(2) > size(0) + 3000);

        // A block that was pruned in the meantime does not come back.
        let base = std::mem::replace(&mut chain.base, 9);
        chain.storage.write_small_block(1).unwrap();
        chain.finish_shrinking(8).unwrap();
        assert!(!dir.0.join("block_8.json").exists());
        chain.base = base;

        // Still loaded, provable and good enough for others.
        let reloaded = open(&dir, false);
        assert_eq!(reloaded.tip_hash(), chain.tip_hash());
        let RecordStatus::Proven(proof) = reloaded.status("A>B#0").unwrap() else {
            panic!("not proven");
        };
        assert!(proof.verify(&s.into(), &ValidatorSet::new(vec![key("V")]).unwrap()));
        let other = TestDir::new();
        let mut copy = open(&other, false);
        for commit in reloaded.blocks_from(0, 10).unwrap() {
            copy.append(&commit).unwrap();
        }
        assert_eq!(copy.state(), chain.state());
        let heights = [("A>B#0", 0), ("A>B#1", 1), ("A>B#2", 2)];
        assert!(heights.iter().all(|(id, height)| chain.height_of(id) == Some(*height)));
        assert_eq!(chain.height_of("A>B#3"), None);
    }

    #[test]
    fn old_trades_are_refused_so_their_ids_can_be_forgotten() {
        let dir = TestDir::new();
        let mut chain = open(&dir, true);
        let first = add_at(&mut chain, &at(1, 0), vec![trade(1)]).block.transactions.remove(0);
        add_at(&mut chain, &at(20, 0), vec![trade(1)]);
        add_at(&mut chain, &at(25, 0), vec![trade(1)]);
        // The checkpoint of the second day, whose last block is 24 hours after the
        // first trade, forgets that one.
        add_at(&mut chain, &at(48, 0), vec![trade(1)]);
        assert_eq!(chain.state().trade_ids.len(), 3);
        assert!(!chain.state().trade_ids.contains_key(first.id()));
        let block = chain.build_at(at(48, 1), vec![first.clone()]);
        let expected = BlockError::UntimelyTrade(first.id().to_string());
        assert_eq!(chain.check(&block), Err(expected));
        let Record::Trade(first) = first else { panic!("not a trade") };
        assert!(chain.is_expired(&first));
    }

    // One trade at noon of each of these days, of as many Wh as the day.
    fn run_days(chain: &mut Blockchain, days: std::ops::RangeInclusive<u64>) {
        for day in days {
            add_at(chain, &at(day * 24 + 12, 0), vec![trade(day + 1)]);
        }
    }

    fn levels(chain: &Blockchain) -> [usize; 4] {
        Level::ALL.map(|level| chain.periods().iter().filter(|p| p.level == level).count())
    }

    #[test]
    fn days_become_weeks_months_and_years() {
        let (dir, late) = (TestDir::new(), TestDir::new());
        let mut chain = open(&dir, false);
        // 2026 begins on a Thursday, so the first week has four days.
        run_days(&mut chain, 0..=4);
        // A week is rolled up with the first checkpoint after it.
        assert_eq!((levels(&chain), chain.checkpoints().len()), ([0, 0, 0, 0], 4));
        run_days(&mut chain, 5..=5);
        assert_eq!((levels(&chain), chain.checkpoints().len()), ([1, 0, 0, 0], 1));
        let week = chain.period(Level::Week, None).unwrap().unwrap();
        assert_eq!((week.header.from.as_str(), week.header.until.as_str()), ("2026-01-01", "2026-01-05"));
        assert_eq!((week.header.total_energy_wh, week.header.roots.len()), (10, 4));
        assert_eq!(week.account_balances["A"].sold_wh, 10);
        let validators = ValidatorSet::new(vec![key("V")]).unwrap();
        assert!(week.verify(&validators));
        let mut bad = week.clone();
        bad.header.total_energy_wh += 1;
        assert!(!bad.verify(&validators));
        let mut bad = week;
        bad.confirmed_by.approval.votes.clear();
        assert!(!bad.verify(&validators));

        run_days(&mut chain, 6..=32);
        assert_eq!(levels(&chain), [0, 1, 0, 0]);
        let month = chain.period(Level::Month, None).unwrap().unwrap();
        assert_eq!((month.header.roots.len(), month.header.total_energy_wh), (5, 496));
        assert_eq!(month.header.until, "2026-02-01");
        run_days(&mut chain, 33..=366);
        assert_eq!(levels(&chain), [0, 0, 1, 0]);
        // The newest checkpoint is that of Friday, 2027-03-26.
        run_days(&mut chain, 367..=450);
        assert_eq!((levels(&chain), chain.checkpoints().len()), ([3, 2, 1, 0], 5));
        let year = chain.period(Level::Year, None).unwrap().unwrap();
        assert!(year.verify(&validators));
        assert_eq!((year.header.total_energy_wh, year.header.roots.len()), ((1..=365).sum(), 12));
        assert_eq!(year.account_balances["A"].sold_wh, (1..=365).sum::<u64>());

        // Nothing is lost, and nothing else is kept.
        let periods = chain.periods().iter().map(|p| p.total_energy_wh).sum::<u64>();
        let days = chain.checkpoints().iter().map(|d| d.total_energy_wh).sum::<u64>();
        assert_eq!(periods + days + 451, chain.state().total_energy_wh);
        let count = |kind| files(&dir, kind);
        assert_eq!([count("week_"), count("month_"), count("year_")], [3, 2, 1]);
        assert_eq!((count("day_"), count("state_")), (chain.checkpoints().len(), 2));
        assert_eq!(count("hour_"), 1);

        // Others can restart and join from that.
        let reloaded = open(&dir, false);
        assert_eq!((reloaded.state(), &reloaded.history), (chain.state(), &chain.history));
        let mut joined = open(&late, false);
        let snapshot = chain.snapshot().unwrap().unwrap();
        let mut bad = snapshot.clone();
        bad.checkpoint.history.periods[0].total_energy_wh += 1;
        assert!(matches!(joined.restore(bad), Err(ChainError::InvalidSnapshot(_))));
        joined.restore(snapshot).unwrap();
        for day in 451..=530 {
            let commit = add_at(&mut chain, &at(day * 24 + 12, 0), vec![trade(1)]);
            joined.append(&commit).unwrap();
        }
        assert_eq!(joined.history, chain.history);
        assert_eq!(open(&late, false).history, chain.history);
        assert!(joined.period(Level::Month, None).unwrap().unwrap().verify(&validators));
    }

    #[test]
    fn a_long_quiet_time_is_rolled_up_at_once() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        run_days(&mut chain, 0..=3);
        // Two years later. Several levels are rolled up together.
        run_days(&mut chain, 700..=701);
        assert_eq!((levels(&chain), chain.checkpoints().len()), ([0, 0, 1, 0], 1));
        let year = chain.period(Level::Year, None).unwrap().unwrap();
        assert_eq!((year.header.total_energy_wh, year.account_balances["B"].bought_wh), (10, 10));
        assert_eq!(open(&dir, false).history, chain.history);
    }

    #[test]
    fn ten_years_become_a_decade() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        // One trade in the summer of every year from 2026 on.
        let run_years = |chain: &mut Blockchain, years: std::ops::RangeInclusive<u64>| {
            years.for_each(|year| run_days(chain, year * 365 + 200..=year * 365 + 200));
        };
        run_years(&mut chain, 0..=10);
        assert_eq!(levels(&chain), [0, 0, 9, 0]);
        run_years(&mut chain, 11..=11);
        assert_eq!((levels(&chain), chain.checkpoints().len()), ([0, 0, 0, 1], 1));
        let decade = chain.period(Level::Decade, None).unwrap().unwrap();
        assert!(decade.verify(&ValidatorSet::new(vec![key("V")]).unwrap()));
        let header = &decade.header;
        assert_eq!((header.from.as_str(), header.until.as_str()), ("2026-01-01", "2036-01-01"));
        assert_eq!(header.roots.len(), 10);
        let energy: u64 = (0..10).map(|year| year * 365 + 201).sum();
        assert_eq!((header.total_energy_wh, decade.account_balances["A"].sold_wh), (energy, energy));
        run_years(&mut chain, 12..=21);
        assert_eq!(levels(&chain), [0, 0, 0, 2]);
        assert_eq!((files(&dir, "year_"), files(&dir, "decade_")), (0, 2));
        assert_eq!(open(&dir, false).history, chain.history);
    }

    /// Takes long: cargo test --release ten_years -- --ignored --nocapture
    #[test]
    #[ignore]
    fn ten_years_stay_small() {
        let dir = TestDir::new();
        let mut chain = open(&dir, false);
        for day in 0..3660 {
            run_days(&mut chain, day..=day);
            if day % 730 == 729 {
                let sizes = fs::read_dir(&dir.0).unwrap().map(|e| e.unwrap().metadata().unwrap().len());
                let (bytes, count) = sizes.fold((0, 0), |(sum, n), size| (sum + size, n + 1));
                println!("day {}: {bytes} bytes in {count} files, {:?}", day + 1, levels(&chain));
                assert!(bytes < 2_000_000);
            }
        }
        let largest = |kind: &str| {
            let files = fs::read_dir(&dir.0).unwrap().map(|e| e.unwrap());
            let files = files.filter(|f| f.file_name().to_str().unwrap().starts_with(kind));
            files.map(|f| f.metadata().unwrap().len()).max()
        };
        for kind in ["block_", "hour_", "day_", "week_", "month_", "decade_", "state_"] {
            println!("largest {kind}: {:?} bytes", largest(kind));
        }
        // The first days of 2036 are a week already.
        assert_eq!(levels(&chain), [1, 0, 0, 1]);
        assert_eq!(open(&dir, false).history, chain.history);
    }
}
