//! How the ledger gets smaller with time: settlement blocks are rolled up into
//! one hourly block per hour, the hourly blocks into one daily checkpoint, the
//! days into weeks, months, years and decades. Only the decades are kept forever.
//!
//! Each step keeps the hashes of what it replaces, so an old settlement can still
//! be proven after the details are gone.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat};
use serde::{Deserialize, Serialize};

use crate::validator::blockchain::{Balance, State};
use crate::merkle;
use crate::settlement::{Approval, Record, SignedCheckpoint};
use crate::validator::consensus::ValidatorSet;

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

    /// `state` is the one after `last`, the newest block. Longer times
    /// that ended before this day are rolled up in `history` at the same time.
    pub fn close(
        self,
        periods: &Periods,
        state: State,
        last: LastBlock,
        history: &History,
    ) -> Checkpoint {
        let history = history.roll_up(periods, self.index);
        Checkpoint {
            header: CheckpointHeader {
                day: self.index,
                date: periods.date(self.index),
                start: history.height(),
                height: last.height + 1,
                block_hash: last.hash,
                timestamp: last.timestamp,
                total_energy_wh: self.total_energy_wh,
                total_price: self.total_price,
                hourly_roots: self.hourly_roots,
                balances_hash: merkle::hash_json(&state.balances),
                state_hash: merkle::hash_json(&state),
                history: history.hashes(),
            },
            history,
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
    /// Counts the days since 1970.
    pub day: u64,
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
    /// Hashes of everything that is kept of the time before, oldest first. So
    /// the votes for this checkpoint are also votes for all of that.
    pub history: Vec<String>,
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
    /// What is kept of the time before.
    pub history: History,
    pub state: State,
}

/// What is kept of a day until its week is rolled up.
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

/// What days are rolled up into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Monday to Sunday, but cut at the end of a month, so that every week is part
    /// of one month.
    Week,
    /// Months and years of the calendar.
    Month,
    Year,
    /// Ten years, counted from the first year of the chain.
    Decade,
}

impl Level {
    pub const ALL: [Level; 4] = [Level::Week, Level::Month, Level::Year, Level::Decade];

    pub fn name(self) -> &'static str {
        match self {
            Level::Week => "week",
            Level::Month => "month",
            Level::Year => "year",
            Level::Decade => "decade",
        }
    }

    /// The first day of the period that a day is in, and the first one after it.
    /// Days are counted since 1970, and `first_day` is any in the first year of the
    /// chain.
    fn range(self, day: u64, first_day: u64) -> (u64, u64) {
        let (year, month) = year_and_month(day);
        let month_range = (first_of_month(year, month), first_of_month(year, month + 1));
        match self {
            Level::Week => {
                // 1970 began on a Thursday.
                let monday = (day + 3) / 7 * 7;
                let (start, end) = month_range;
                (start.max(monday.saturating_sub(3)), end.min(monday + 4))
            }
            Level::Month => month_range,
            Level::Year => (first_of_month(year, 1), first_of_month(year + 1, 1)),
            Level::Decade => {
                let first = year_and_month(first_day).0;
                let start = first + year.saturating_sub(first) / 10 * 10;
                (first_of_month(start, 1), first_of_month(start + 10, 1))
            }
        }
    }
}

// The calendar is calculated here because days can be very short in tests, and
// then there are more years than a date library allows. Years are counted from
// March of the year 0, so that leap days come last.
const DAYS_BEFORE_1970: u64 = 719_468;

fn year_and_month(day: u64) -> (u64, u64) {
    let day = day + DAYS_BEFORE_1970;
    let (era, day) = (day / 146_097, day % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let year = era * 400 + year;
    if month < 10 { (year, month + 3) } else { (year + 1, month - 9) }
}

// Month 13 is the first one of the next year.
fn first_of_month(year: u64, month: u64) -> u64 {
    let (year, month) = if month > 12 { (year + 1, month - 12) } else { (year, month) };
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 - DAYS_BEFORE_1970
}

/// A week, month, year or decade that is over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodHeader {
    pub level: Level,
    /// Its first day, counted since 1970.
    pub day: u64,
    /// The same as a date, and the day after its last one.
    pub from: String,
    pub until: String,
    /// Covers the blocks from `start` up to, not including, `height`.
    pub start: u64,
    pub height: u64,
    /// Hash and time of the last block covered.
    pub block_hash: String,
    pub timestamp: String,
    pub total_energy_wh: u64,
    pub total_price: u64,
    /// Hashes of the shorter checkpoints that it replaces.
    pub roots: Vec<String>,
    /// As in the last of them.
    pub balances_hash: String,
    pub state_hash: String,
}

impl PeriodHeader {
    pub fn hash(&self) -> String {
        merkle::hash_json(self)
    }

    fn part(&self) -> Part {
        Part {
            day: self.day,
            start: self.start,
            height: self.height,
            block_hash: self.block_hash.clone(),
            timestamp: self.timestamp.clone(),
            total_energy_wh: self.total_energy_wh,
            total_price: self.total_price,
            hash: self.hash(),
            balances_hash: self.balances_hash.clone(),
            state_hash: self.state_hash.clone(),
        }
    }
}

// What a period needs to know of a day or a shorter period in it.
struct Part {
    day: u64,
    start: u64,
    height: u64,
    block_hash: String,
    timestamp: String,
    total_energy_wh: u64,
    total_price: u64,
    hash: String,
    balances_hash: String,
    state_hash: String,
}

impl CheckpointHeader {
    fn part(&self) -> Part {
        Part {
            day: self.day,
            start: self.start,
            height: self.height,
            block_hash: self.block_hash.clone(),
            timestamp: self.timestamp.clone(),
            total_energy_wh: self.total_energy_wh,
            total_price: self.total_price,
            hash: self.hash(),
            balances_hash: self.balances_hash.clone(),
            state_hash: self.state_hash.clone(),
        }
    }
}

// Combines parts, oldest first, into one header for each period.
fn combine(level: Level, periods: &Periods, parts: Vec<Part>, first_day: u64) -> Vec<PeriodHeader> {
    let mut combined: Vec<PeriodHeader> = Vec::new();
    for part in parts {
        let (day, end) = level.range(part.day, first_day);
        if combined.last().is_none_or(|last| last.day != day) {
            combined.push(PeriodHeader {
                level,
                day,
                from: periods.date(day),
                until: periods.date(end),
                start: part.start,
                height: 0,
                block_hash: String::new(),
                timestamp: String::new(),
                total_energy_wh: 0,
                total_price: 0,
                roots: Vec::new(),
                balances_hash: String::new(),
                state_hash: String::new(),
            });
        }
        let Some(header) = combined.last_mut() else { continue };
        header.height = part.height;
        header.block_hash = part.block_hash;
        header.timestamp = part.timestamp;
        header.total_energy_wh = header.total_energy_wh.saturating_add(part.total_energy_wh);
        header.total_price = header.total_price.saturating_add(part.total_price);
        header.roots.push(part.hash);
        header.balances_hash = part.balances_hash;
        header.state_hash = part.state_hash;
    }
    combined
}

/// Everything that is kept of finished days: all decades, then the years, months,
/// weeks and days that are not part of something longer yet. At most about 9 years,
/// 11 months, 5 weeks and 7 days, so it hardly grows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    /// Oldest first, so longer ones come before shorter ones.
    pub periods: Vec<PeriodHeader>,
    pub days: Vec<CheckpointHeader>,
}

impl History {
    // Rolls up all weeks, months, years and decades that ended before this day. It only
    // depends on the chain, so all validators do the same.
    fn roll_up(&self, periods: &Periods, day: u64) -> History {
        let mut next = self.clone();
        let oldest = self.periods.first().map(|header| header.day);
        let first_day = oldest.or(self.days.first().map(|header| header.day)).unwrap_or(day);
        let is_over = |level: Level, part: u64| level.range(part, first_day).1 <= day;
        let end = next.days.partition_point(|header| is_over(Level::Week, header.day));
        let parts = next.days.drain(..end).map(|header| header.part()).collect();
        next.periods.extend(combine(Level::Week, periods, parts, first_day));
        for levels in Level::ALL.windows(2) {
            let (below, level) = (levels[0], levels[1]);
            let start = next.periods.partition_point(|p| p.level > below);
            let end = next
                .periods
                .partition_point(|p| p.level > below || (p.level == below && is_over(level, p.day)));
            let parts = next.periods[start..end].iter().map(PeriodHeader::part).collect();
            next.periods.splice(start..end, combine(level, periods, parts, first_day));
        }
        next
    }

    pub fn hashes(&self) -> Vec<String> {
        let periods = self.periods.iter().map(PeriodHeader::hash);
        periods.chain(self.days.iter().map(CheckpointHeader::hash)).collect()
    }

    /// The first block after all of this.
    pub fn height(&self) -> u64 {
        let last = self.periods.last().map(|header| header.height);
        self.days.last().map(|header| header.height).or(last).unwrap_or(0)
    }

    /// Whether this is what `next` was made after, without gaps.
    pub fn leads_to(&self, next: &CheckpointHeader) -> bool {
        let periods = self.periods.iter().map(|header| (header.start, header.height));
        let days = self.days.iter().chain([next]).map(|header| (header.start, header.height));
        let mut height = 0;
        let is_linked = periods.chain(days).all(|(start, end)| {
            let follows = start == height && end > start;
            height = end;
            follows
        });
        is_linked && next.history == self.hashes()
    }

    /// Everything before this block is part of something longer than `level`, or
    /// than a day.
    pub fn rolled_up(&self, level: Option<Level>) -> u64 {
        let longer = self.periods.iter().rev().find(|header| Some(header.level) > level);
        longer.map_or(0, |header| header.height)
    }
}

/// What is kept of a week, month, year or decade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeriodCheckpoint {
    pub header: PeriodHeader,
    /// All-time totals of every node at the end of it.
    pub account_balances: BTreeMap<String, Balance>,
    /// The daily checkpoint that was made at the same time, whose votes cover it.
    pub confirmed_by: SignedCheckpoint,
}

impl PeriodCheckpoint {
    pub fn is_intact(&self) -> bool {
        self.header.balances_hash == merkle::hash_json(&self.account_balances)
    }

    pub fn verify(&self, validators: &ValidatorSet) -> bool {
        self.is_intact()
            && self.confirmed_by.header.history.contains(&self.header.hash())
            && self.confirmed_by.verify(validators)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, Days, NaiveDate, Weekday};

    #[test]
    fn periods_follow_the_calendar() {
        let start = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
        let date = |day: u64| start + Days::new(day);
        // Until 2106, which includes 2100, a year without a leap day.
        for day in 0..50_000 {
            let today = date(day);
            assert_eq!(year_and_month(day), (today.year() as u64, u64::from(today.month())));
            for level in Level::ALL {
                // The chain begins in 2026, so there are no decades before that.
                if level == Level::Decade && today.year() < 2026 {
                    continue;
                }
                let (first, end) = level.range(day, 20_500);
                assert!(first <= day && day < end, "{level:?} of {today}");
                let (first, end) = (date(first), date(end));
                match level {
                    Level::Week => {
                        assert!(first.weekday() == Weekday::Mon || first.day() == 1);
                        assert!(end.weekday() == Weekday::Mon || end.day() == 1);
                        assert!((end - first).num_days() <= 7);
                        assert_eq!(first.month(), today.month());
                    }
                    Level::Month => {
                        assert_eq!((first.day(), end.day()), (1, 1));
                        assert_eq!((first.month(), end.month()), (today.month(), today.month() % 12 + 1));
                    }
                    Level::Year => assert_eq!((first.ordinal(), end.year()), (1, today.year() + 1)),
                    Level::Decade => {
                        assert_eq!((first.ordinal(), end.ordinal()), (1, 1));
                        assert_eq!((first.year() % 10, end.year() - first.year()), (6, 10));
                    }
                }
            }
        }
    }
}
