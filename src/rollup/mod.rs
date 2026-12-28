//! How the ledger gets smaller with time: settlement blocks are rolled up into
//! one hourly block per hour, and the hourly blocks into one daily checkpoint.
//!
//! Each step keeps the Merkle root of what it replaces, so an old settlement
//! can still be proven after the details are gone.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat};
use serde::{Deserialize, Serialize};

use crate::validator::blockchain::{Balance, State};
use crate::merkle;
use crate::settlement::{Approval, Record};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// How long an hour and a day are. Tests use shorter ones. Must be the same for
/// all validators.
#[derive(Debug, Clone)]
pub struct Periods {
    pub hour: Duration,
    pub hours_per_day: u64,
}

impl Default for Periods {
    fn default() -> Self {
        Periods {
            hour: Duration::from_secs(60 * 60),
            hours_per_day: 24,
        }
    }
}

impl Periods {
    pub fn hour_ms(&self) -> u64 {
        (self.hour.as_millis() as u64).max(1)
    }

    /// Hours since 1970. Days begin at midnight UTC.
    pub fn hour_of(&self, time_ms: u64) -> u64 {
        time_ms / self.hour_ms()
    }

    pub fn day_of(&self, hour: u64) -> u64 {
        hour / self.hours_per_day.max(1)
    }

    pub fn hour_name(&self, hour: u64) -> String {
        to_text(hour.saturating_mul(self.hour_ms()))
    }

    fn date(&self, day: u64) -> String {
        let length = self.hour_ms().saturating_mul(self.hours_per_day.max(1));
        let start = to_text(day.saturating_mul(length));
        match start.split_once('T') {
            Some((date, _)) if length == DAY_MS => date.to_string(),
            _ => start,
        }
    }
}

fn to_text(time_ms: u64) -> String {
    let time = i64::try_from(time_ms).ok().and_then(DateTime::from_timestamp_millis);
    time.unwrap_or_default().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// What one node sold or bought within an hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trader {
    pub node_id: String,
    pub energy_wh: u64,
    pub price: u64,
}

/// The part of an hourly block that proofs need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyHeader {
    /// Counts the hours since 1970.
    pub hour_id: u64,
    /// When the hour began and ended.
    pub hour: String,
    pub end: String,
    /// Covers the settlement blocks from `start` up to, not including, `height`.
    pub start: u64,
    pub height: u64,
    pub total_energy_wh: u64,
    pub total_price: u64,
    /// Merkle root of the hashes of the settlement blocks.
    pub settlement_merkle_root: String,
    /// Hash of the lists in the hourly block.
    pub contents_hash: String,
}

impl HourlyHeader {
    pub fn hash(&self) -> String {
        merkle::hash_json(self)
    }
}

/// How the balance of one node changed within an hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalanceChange {
    pub node_id: String,
    /// Bought minus sold.
    pub energy_wh: i64,
    /// Earned minus paid.
    pub money: i64,
}

/// The readable ledger of one hour.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyBlock {
    pub header: HourlyHeader,
    pub sellers: Vec<Trader>,
    pub buyers: Vec<Trader>,
    pub balance_changes: Vec<BalanceChange>,
    pub settlement_ids: Vec<String>,
    /// The signatures of the validators. Only missing until the block after the
    /// hour is approved.
    pub approval: Option<Approval>,
}

impl HourlyBlock {
    fn contents_hash(&self) -> String {
        merkle::hash_json(&(
            &self.sellers,
            &self.buyers,
            &self.balance_changes,
            &self.settlement_ids,
        ))
    }

    /// Whether the lists are those that the header stands for.
    pub fn is_intact(&self) -> bool {
        self.header.contents_hash == self.contents_hash()
    }
}

/// An hour that is still going on.
#[derive(Debug, Clone)]
pub struct OpenHour {
    pub index: u64,
    /// Its first settlement block.
    pub start: u64,
    // Energy and price per node.
    sellers: BTreeMap<String, (u64, u64)>,
    buyers: BTreeMap<String, (u64, u64)>,
    settlement_ids: Vec<String>,
}

impl OpenHour {
    pub fn new(index: u64, start: u64) -> Self {
        OpenHour {
            index,
            start,
            sellers: BTreeMap::new(),
            buyers: BTreeMap::new(),
            settlement_ids: Vec::new(),
        }
    }

    pub fn add(&mut self, record: &Record) {
        let amounts = record.amounts();
        self.settlement_ids.push(record.id().to_string());
        for (traders, id) in
            [(&mut self.sellers, amounts.seller), (&mut self.buyers, amounts.buyer)]
        {
            let total = traders.entry(id.to_string()).or_default();
            total.0 = total.0.saturating_add(amounts.energy_wh);
            total.1 = total.1.saturating_add(amounts.price);
        }
    }

    /// `block_hashes` are those of the blocks from `start` to before `height`.
    pub fn close(&self, periods: &Periods, height: u64, block_hashes: &[&String]) -> HourlyBlock {
        let list = |traders: &BTreeMap<String, (u64, u64)>| -> Vec<Trader> {
            let trader = |(id, (energy_wh, price)): (&String, &(u64, u64))| Trader {
                node_id: id.clone(),
                energy_wh: *energy_wh,
                price: *price,
            };
            traders.iter().map(trader).collect()
        };
        let signed = |amount: u64| i64::try_from(amount).unwrap_or(i64::MAX);
        let mut changes: BTreeMap<&String, (i64, i64)> = BTreeMap::new();
        for (id, (energy_wh, price)) in &self.sellers {
            let change = changes.entry(id).or_default();
            *change = (change.0 - signed(*energy_wh), change.1.saturating_add(signed(*price)));
        }
        for (id, (energy_wh, price)) in &self.buyers {
            let change = changes.entry(id).or_default();
            *change = (change.0.saturating_add(signed(*energy_wh)), change.1.saturating_sub(signed(*price)));
        }
        let change = |(id, (energy_wh, money)): (&String, (i64, i64))| BalanceChange {
            node_id: id.clone(),
            energy_wh,
            money,
        };
        let sellers = list(&self.sellers);
        let mut block = HourlyBlock {
            header: HourlyHeader {
                hour_id: self.index,
                hour: periods.hour_name(self.index),
                end: periods.hour_name(self.index + 1),
                start: self.start,
                height,
                total_energy_wh: sellers.iter().fold(0, |sum, t| sum.saturating_add(t.energy_wh)),
                total_price: sellers.iter().fold(0, |sum, t| sum.saturating_add(t.price)),
                settlement_merkle_root: merkle::root(block_hashes),
                contents_hash: String::new(),
            },
            sellers,
            buyers: list(&self.buyers),
            balance_changes: changes.into_iter().map(change).collect(),
            settlement_ids: self.settlement_ids.clone(),
            approval: None,
        };
        block.header.contents_hash = block.contents_hash();
        block
    }
}

/// What a daily checkpoint keeps of an hourly block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyRoot {
    pub hour: String,
    pub settlement_merkle_root: String,
    pub hourly_block_hash: String,
}

/// The finished hours of a day that is still going on.
#[derive(Debug, Clone)]
pub struct OpenDay {
    pub index: u64,
    total_energy_wh: u64,
    total_price: u64,
    hourly_roots: Vec<HourlyRoot>,
}

impl OpenDay {
    pub fn new(index: u64) -> Self {
        OpenDay {
            index,
            total_energy_wh: 0,
            total_price: 0,
            hourly_roots: Vec::new(),
        }
    }

    pub fn add(&mut self, hour: &HourlyHeader) {
        self.total_energy_wh = self.total_energy_wh.saturating_add(hour.total_energy_wh);
        self.total_price = self.total_price.saturating_add(hour.total_price);
        self.hourly_roots.push(HourlyRoot {
            hour: hour.hour.clone(),
            settlement_merkle_root: hour.settlement_merkle_root.clone(),
            hourly_block_hash: hour.hash(),
        });
    }

    /// `state` is the one after `last`, the newest block.
    pub fn close(
        self,
        periods: &Periods,
        state: State,
        last: LastBlock,
        previous: Option<&CheckpointHeader>,
    ) -> Checkpoint {
        Checkpoint {
            header: CheckpointHeader {
                date: periods.date(self.index),
                start: previous.map_or(0, |header| header.height),
                height: last.height + 1,
                block_hash: last.hash,
                timestamp: last.timestamp,
                total_energy_wh: self.total_energy_wh,
                total_price: self.total_price,
                hourly_roots: self.hourly_roots,
                balances_hash: merkle::hash_json(&state.balances),
                state_hash: merkle::hash_json(&state),
                previous: previous.map_or(String::new(), CheckpointHeader::hash),
            },
            state,
        }
    }
}

pub struct LastBlock {
    pub height: u64,
    pub hash: String,
    pub timestamp: String,
}

/// The part of a daily checkpoint that every validator keeps in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointHeader {
    pub date: String,
    /// Covers the blocks from `start` up to, not including, `height`.
    pub start: u64,
    pub height: u64,
    /// Hash and time of the last block covered.
    pub block_hash: String,
    pub timestamp: String,
    /// Traded on this day.
    pub total_energy_wh: u64,
    pub total_price: u64,
    pub hourly_roots: Vec<HourlyRoot>,
    pub balances_hash: String,
    pub state_hash: String,
    /// Hash of the previous checkpoint header, empty for the first.
    pub previous: String,
}

impl CheckpointHeader {
    pub fn hash(&self) -> String {
        merkle::hash_json(self)
    }

    /// Whether this day includes exactly this hour.
    pub fn contains(&self, hour: &HourlyHeader) -> bool {
        let hash = hour.hash();
        self.hourly_roots.iter().any(|root| root.hourly_block_hash == hash)
    }
}

/// A daily checkpoint with everything needed to continue from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub header: CheckpointHeader,
    pub state: State,
}

/// What is kept of a day forever.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyCheckpoint {
    pub header: CheckpointHeader,
    /// All-time totals of every node at the end of the day.
    pub account_balances: BTreeMap<String, Balance>,
    /// The signatures of the validators.
    pub approval: Option<Approval>,
}

impl DailyCheckpoint {
    pub fn is_intact(&self) -> bool {
        self.header.balances_hash == merkle::hash_json(&self.account_balances)
    }
}

impl From<&Checkpoint> for DailyCheckpoint {
    fn from(checkpoint: &Checkpoint) -> Self {
        DailyCheckpoint {
            header: checkpoint.header.clone(),
            account_balances: checkpoint.state.balances.clone(),
            approval: None,
        }
    }
}
