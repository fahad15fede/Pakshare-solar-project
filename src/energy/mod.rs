//! What a node does with the energy of its inverter: it offers surplus to its
//! neighbours in small trades (micro transactions), which both sides sign, and
//! combines every ten with the same neighbour into one settlement for the chain.
//!
//! All of this happens over local cables and works without internet. A trade is
//! final only when the validators have confirmed its settlement.
//!
//! Every step is saved before anyone is told about it, and every message can
//! be repeated safely, so a node may lose power at any moment.

pub mod allocation;
pub mod archive;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Display;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::crypto::signature_text::Signature;
use crate::crypto::{MLDSA, PostQuantumSignature};
use crate::energy::allocation::Allocation;
use crate::energy::archive::{Archive, HourWriter, Settled};
use crate::local::link::{Handler, Link, LinkConfig, decode, encode};
use crate::local::wire::Wire;
use crate::settlement::{MAX_RECORD_PRICE, MAX_RECORD_WH, Participants, Settlement};
use crate::storage::journal::Journal;
use crate::storage::{StorageError, io_error};
use crate::transaction::Transaction;
use crate::validator::blockchain::{CLOCK_TOLERANCE_MS, time_ms};
use crate::validator::server::ValidatorHandle;
use crate::validator::{ValidationError, check_trade, now_ms};

/// Buyers do not agree to offers older than this.
const MAX_OFFER_AGE_MS: u64 = 60 * 60 * 1000;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// The seller sends a settlement to the validators at once. The buyer does it
/// only if it is still missing after this time.
const BUYER_WAITS_MS: u64 = 30_000;
/// How long to collect settlements before saving them as a batch.
const STORE_INTERVAL: Duration = Duration::from_secs(1);
/// Only a placeholder until real prices are set.
const DEFAULT_PRICE_PER_KWH: u64 = 2000;

#[derive(Debug, Clone)]
pub struct EnergyConfig {
    /// Energy of one trade.
    pub trade_wh: u64,
    /// This many trades with one buyer become a settlement.
    pub settlement_size: usize,
    /// Fewer trades are settled after this time, so that a rest does not wait
    /// forever.
    pub settlement_wait: Duration,
    /// Asked for 1 kWh, in the smallest unit of the currency (paisa).
    pub price_per_kwh: u64,
    /// Offers above this are refused.
    pub max_price_per_kwh: u64,
    /// How long to keep trades after their settlement was proven, and how much
    /// space they may use.
    pub keep_trades_for: Duration,
    pub max_archive_bytes: u64,
    /// How long to leave a neighbour alone that does not answer.
    pub retry_after: Duration,
    /// How often to ask a neighbour whether it needs energy.
    pub ask_interval: Duration,
    /// How often to look for settlements in the chain.
    pub check_interval: Duration,
    pub link: LinkConfig,
    /// Print what the node is doing.
    pub log: bool,
}

impl Default for EnergyConfig {
    fn default() -> Self {
        EnergyConfig {
            trade_wh: 100,
            settlement_size: 10,
            settlement_wait: Duration::from_secs(60),
            price_per_kwh: DEFAULT_PRICE_PER_KWH,
            max_price_per_kwh: DEFAULT_PRICE_PER_KWH,
            keep_trades_for: Duration::from_secs(7 * 24 * 60 * 60),
            max_archive_bytes: 4_000_000_000,
            retry_after: Duration::from_secs(5),
            ask_interval: Duration::from_secs(1),
            check_interval: Duration::from_secs(10),
            link: LinkConfig::default(),
            log: true,
        }
    }
}

/// What the inverter measured since its last reading.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reading {
    /// Milliseconds since 1970. Must grow, so that no reading counts twice.
    pub time: u64,
    pub generated_wh: u64,
    pub used_wh: u64,
}

/// What a node tells its neighbours about its energy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnergyNow {
    pub available_wh: u64,
    pub needed_wh: u64,
    pub price_per_kwh: u64,
}

/// Messages over a local link, all of which can be repeated.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum Request {
    Energy(EnergyNow),
    /// Trades signed by the seller.
    Offer(Vec<Transaction>),
    /// A settlement signed by the seller. The buyer has the trades already, so
    /// their IDs in order are enough.
    Settle {
        settlement: Box<Settlement>,
        trade_ids: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Reply {
    Energy(EnergyNow),
    Offer(OfferAnswer),
    Settle(Signature),
    Refused(String),
}

/// The buyer agrees to the first trades of an offer, or to none. The others will
/// not be accepted later either.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OfferAnswer {
    signatures: Vec<Signature>,
    /// Why the next one was refused.
    reason: Option<String>,
    /// How much the buyer still needs.
    needed_wh: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighbourStatus {
    pub id: String,
    pub connected: bool,
    pub energy: EnergyNow,
}

/// A summary for monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnergyStatus {
    pub available_wh: u64,
    pub needed_wh: u64,
    /// In offers that were not answered yet.
    pub reserved_wh: u64,
    /// In trades that are not part of a signed settlement yet.
    pub unsettled_sold_wh: u64,
    pub unsettled_bought_wh: u64,
    /// Settlements that are not proven by the chain yet.
    pub waiting_settlements: usize,
    pub proven_settlements: usize,
    pub neighbours: Vec<NeighbourStatus>,
}

/// Everything about dealings with one neighbour.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Partner {
    /// Offered but not answered.
    offer: Vec<Transaction>,
    /// Confirmed by the buyer, not settled.
    sales: Vec<Transaction>,
    /// A settlement of the first of these sales, not confirmed by the buyer.
    proposed: Option<Settlement>,
    next_sale: u64,
    /// Confirmed by us, not settled.
    purchases: Vec<Transaction>,
    next_purchase: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    last_reading: u64,
    energy: Allocation,
    partners: BTreeMap<String, Partner>,
    /// New settlements, until they are saved together as a batch.
    outbox: Vec<Settled>,
    next_batch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Event {
    /// Replaces everything before it.
    State(Box<State>),
    Reading(Reading),
    Offered(Vec<Transaction>),
    /// The buyer signed the first trades of its offer and refused the others.
    Answered {
        buyer: String,
        signatures: Vec<Signature>,
    },
    Bought(Vec<Transaction>),
    Proposed(Box<Settlement>),
    SaleSettled(Box<Settled>),
    PurchaseSettled(Box<Settled>),
    /// This many settlements are in a batch now.
    Stored(usize),
}

fn energy_of(trades: &[Transaction]) -> u64 {
    trades.iter().map(|tx| tx.energy_wh).sum()
}

impl State {
    fn partner(&mut self, id: &str) -> &mut Partner {
        self.partners.entry(id.to_string()).or_default()
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::State(state) => *self = *state,
            Event::Reading(reading) => {
                self.last_reading = reading.time;
                self.energy.add_reading(reading.generated_wh, reading.used_wh);
            }
            Event::Offered(trades) => {
                if let Some(buyer) = trades.first().map(|tx| tx.buyer_node.clone()) {
                    self.energy.reserve(&buyer, energy_of(&trades));
                    self.partner(&buyer).offer = trades;
                }
            }
            Event::Answered { buyer, signatures } => {
                let partner = self.partner(&buyer);
                let offer = std::mem::take(&mut partner.offer);
                let signed = offer.into_iter().zip(signatures).map(|(mut tx, signature)| {
                    tx.buyer_signature = Some(signature.0);
                    tx
                });
                let sold: Vec<Transaction> = signed.collect();
                let sold_wh = energy_of(&sold);
                partner.sales.extend(sold);
                self.energy.settle(&buyer, sold_wh);
            }
            Event::Bought(trades) => {
                self.energy.buy(energy_of(&trades));
                if let Some(seller) = trades.first().map(|tx| tx.seller_node.clone()) {
                    self.partner(&seller).purchases.extend(trades);
                }
            }
            Event::Proposed(settlement) => {
                let buyer = settlement.buyer_node.clone();
                self.partner(&buyer).proposed = Some(*settlement);
            }
            Event::SaleSettled(settled) => {
                let partner = self.partner(&settled.settlement.buyer_node);
                let count = settled.trades.len().min(partner.sales.len());
                partner.sales.drain(..count);
                partner.proposed = None;
                partner.next_sale += 1;
                self.outbox.push(*settled);
            }
            Event::PurchaseSettled(settled) => {
                let ids: HashSet<&String> = settled.trades.iter().map(|tx| &tx.id).collect();
                let partner = self.partner(&settled.settlement.seller_node);
                partner.purchases.retain(|tx| !ids.contains(&tx.id));
                partner.next_purchase += 1;
                self.outbox.push(*settled);
            }
            Event::Stored(count) => {
                self.outbox.drain(..count.min(self.outbox.len()));
                self.next_batch += 1;
            }
        }
    }
}

struct Core {
    state: State,
    journal: Journal,
    archive: Archive,
    /// Trades refused recently, so a delayed copy of the offer is not accepted
    /// after the seller was told no.
    refused: HashMap<String, u64>,
    /// What the neighbours last said about their energy.
    neighbours: BTreeMap<String, EnergyNow>,
}

impl Core {
    fn open(dir: &Path) -> Result<Self, StorageError> {
        let archive = Archive::open(dir)?;
        let (mut journal, events) = Journal::open::<Event>(&dir.join("journal.json"))?;
        let mut state = State::default();
        for event in events {
            state.apply(event);
        }
        // Not needed to go on, so a full disk must not keep the node from starting.
        let _ = journal.compact(&Event::State(Box::new(state.clone())));
        Ok(Core {
            state,
            journal,
            archive,
            refused: HashMap::new(),
            neighbours: BTreeMap::new(),
        })
    }

    /// Saves events, then applies them. If saving fails nothing changes.
    fn record(&mut self, events: Vec<Event>) -> Result<(), String> {
        self.journal.append(&events).map_err(|e| e.to_string())?;
        events.into_iter().for_each(|event| self.state.apply(event));
        if self.journal.needs_compacting() {
            // If this fails the longer journal is still complete.
            let _ = self.journal.compact(&Event::State(Box::new(self.state.clone())));
        }
        Ok(())
    }
}

struct Shared {
    key: MLDSA,
    participants: Participants,
    validator: ValidatorHandle,
    links: OnceLock<Vec<Link>>,
    config: EnergyConfig,
    core: Mutex<Core>,
    stop: AtomicBool,
}

/// The energy side of a node, running in background threads. Dropping it stops
/// it.
pub struct Energy {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Energy {
    /// `cables` are the neighbours with the cables to them.
    pub fn start(
        key: MLDSA,
        participants: Participants,
        validator: ValidatorHandle,
        cables: Vec<(String, Box<dyn Wire>)>,
        dir: &Path,
        config: EnergyConfig,
    ) -> Result<Self, StorageError> {
        std::fs::create_dir_all(dir).map_err(io_error(dir))?;
        let shared = Arc::new(Shared {
            key,
            participants,
            validator,
            links: OnceLock::new(),
            config,
            core: Mutex::new(Core::open(dir)?),
            stop: AtomicBool::new(false),
        });
        let mut links = Vec::new();
        for (peer, wire) in cables {
            let Some(peer_key) = shared.participants.nodes.get(&peer).cloned() else { continue };
            // Weak, or the links would keep themselves alive.
            let weak = Arc::downgrade(&shared);
            let handler: Handler = Box::new(move |data| answer(&weak, &peer, &data));
            let link = shared.config.link.clone();
            links.push(Link::start(shared.key.clone(), peer_key, wire, link, handler));
        }
        let count = links.len();
        let _ = shared.links.set(links);
        // One thread for each neighbour, so that a slow one holds up nobody.
        let mut threads: Vec<JoinHandle<()>> = (0..count)
            .map(|index| {
                let trader = shared.clone();
                thread::spawn(move || trader.trade_with(&trader.links()[index]))
            })
            .collect();
        let keeper = shared.clone();
        threads.push(thread::spawn(move || keeper.keep_records()));
        Ok(Energy { shared, threads })
    }

    pub fn add_reading(&self, reading: Reading) -> Result<(), String> {
        self.shared.on_reading(reading)
    }

    pub fn status(&self) -> Result<EnergyStatus, String> {
        self.shared.status()
    }
}

impl Drop for Energy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        // The threads are gone, so this is the last use and stops the links.
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            shared.links.take();
        }
    }
}

fn answer(shared: &Weak<Shared>, peer: &str, data: &[u8]) -> Vec<u8> {
    let reply = match (shared.upgrade(), decode::<Request>(data)) {
        (Some(shared), Some(request)) => shared.answer(peer, request),
        _ => Err("not understood".to_string()),
    };
    encode(&reply.unwrap_or_else(Reply::Refused))
}

impl Shared {
    fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().expect("an energy thread crashed")
    }

    fn links(&self) -> &[Link] {
        self.links.get().map_or(&[], Vec::as_slice)
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn sleep(&self, time: Duration) {
        let end = Instant::now() + time;
        while !self.stopping() && Instant::now() < end {
            thread::sleep(POLL_INTERVAL.min(time));
        }
    }

    fn id(&self) -> &str {
        &self.key.public_key_id
    }

    fn log(&self, text: impl Display) {
        if self.config.log {
            // `println!` would crash the node if the log is on a full disk.
            let _ = writeln!(io::stdout(), "[{}] {text}", self.id());
        }
    }

    fn status(&self) -> Result<EnergyStatus, String> {
        let core = self.core();
        let partners = || core.state.partners.values();
        let link = |link: &Link| NeighbourStatus {
            id: link.peer().to_string(),
            connected: link.is_connected(),
            energy: core.neighbours.get(link.peer()).cloned().unwrap_or_default(),
        };
        let proven = archive::count_proven(core.archive.proven_dir());
        Ok(EnergyStatus {
            available_wh: core.state.energy.available_wh(),
            needed_wh: core.state.energy.needed_wh(),
            reserved_wh: core.state.energy.reserved_wh(),
            unsettled_sold_wh: partners().map(|p| energy_of(&p.sales)).sum(),
            unsettled_bought_wh: partners().map(|p| energy_of(&p.purchases)).sum(),
            waiting_settlements: core.state.outbox.len()
                + core.archive.waiting().values().map(Vec::len).sum::<usize>(),
            proven_settlements: proven.map_err(|e| e.to_string())?,
            neighbours: self.links().iter().map(link).collect(),
        })
    }

    fn energy_now(&self, core: &Core) -> EnergyNow {
        EnergyNow {
            available_wh: core.state.energy.available_wh(),
            needed_wh: core.state.energy.needed_wh(),
            price_per_kwh: self.config.price_per_kwh,
        }
    }

    // ---- Answering neighbours ----

    fn answer(&self, peer: &str, request: Request) -> Result<Reply, String> {
        let result = match request {
            Request::Energy(energy) => {
                let mut core = self.core();
                core.neighbours.insert(peer.to_string(), energy);
                Ok(Reply::Energy(self.energy_now(&core)))
            }
            Request::Offer(trades) => self.on_offer(peer, trades).map(Reply::Offer),
            Request::Settle { settlement, trade_ids } => {
                self.on_settlement(peer, *settlement, trade_ids).map(Reply::Settle)
            }
        };
        if let Err(reason) = &result {
            self.log(format!("refused a message from {peer}: {reason}"));
        }
        result
    }

    fn on_reading(&self, reading: Reading) -> Result<(), String> {
        if reading.generated_wh.max(reading.used_wh) > MAX_RECORD_WH {
            return Err(format!("energy is above the limit of {MAX_RECORD_WH} Wh"));
        }
        if reading.time > now_ms().saturating_add(CLOCK_TOLERANCE_MS) {
            return Err("reading is from the future".to_string());
        }
        let mut core = self.core();
        if reading.time <= core.state.last_reading {
            return Err(ALREADY_RECORDED.to_string());
        }
        core.record(vec![Event::Reading(reading)])
    }

    fn on_offer(&self, seller: &str, trades: Vec<Transaction>) -> Result<OfferAnswer, String> {
        if trades.len() > self.config.settlement_size.max(MAX_OFFER) {
            return Err("too many trades at once".to_string());
        }
        if trades.iter().any(|tx| tx.seller_node != seller || tx.buyer_node != self.id()) {
            return Err("not a trade between us".to_string());
        }
        // The signatures take the longest and need no access to the state.
        let checks: Vec<Result<(), String>> =
            trades.iter().map(|tx| self.check_offer(tx)).collect();
        let mut core = self.core();
        let now = now_ms();
        core.refused.retain(|_, expiry| *expiry > now);
        let mut answer = OfferAnswer::default();
        let mut bought: Vec<Transaction> = Vec::new();
        for (mut tx, check) in trades.into_iter().zip(checks) {
            // Our earlier answer may have been lost.
            let purchases = core.state.partners.get(seller).map(|partner| &partner.purchases);
            let known = purchases.and_then(|list| list.iter().find(|known| known.id == tx.id));
            if let Some(known) = known.or_else(|| bought.iter().find(|known| known.id == tx.id)) {
                if known.signing_data() != tx.signing_data() {
                    return Err("another trade has this ID".to_string());
                }
                let signature = known.buyer_signature.clone().unwrap_or_default();
                answer.signatures.push(Signature(signature));
                continue;
            }
            let needed_wh = core.state.energy.needed_wh() - energy_of(&bought);
            let refusal = if answer.reason.is_some() {
                Some("comes after a refused one".to_string())
            } else if core.refused.contains_key(&tx.id) {
                Some("refused before".to_string())
            } else if tx.energy_wh > needed_wh {
                Some("less or no energy needed".to_string())
            } else {
                check.err()
            };
            if let Some(reason) = refusal {
                core.refused.insert(tx.id, now + MAX_OFFER_AGE_MS + CLOCK_TOLERANCE_MS);
                answer.reason.get_or_insert(reason);
                continue;
            }
            let signature = self.key.sign(&tx.signing_data());
            answer.signatures.push(Signature(signature.clone()));
            tx.buyer_signature = Some(signature);
            bought.push(tx);
        }
        if !bought.is_empty() {
            core.record(vec![Event::Bought(bought)])?;
        }
        answer.needed_wh = core.state.energy.needed_wh();
        Ok(answer)
    }

    fn check_offer(&self, tx: &Transaction) -> Result<(), String> {
        let time = time_ms(&tx.timestamp).ok_or("invalid time")?;
        let now = now_ms();
        let too_old = time.saturating_add(MAX_OFFER_AGE_MS) < now;
        if too_old || time > now.saturating_add(CLOCK_TOLERANCE_MS) {
            return Err("offer is too old or from the future".to_string());
        }
        let limit = u128::from(self.config.max_price_per_kwh) * u128::from(tx.energy_wh);
        if u128::from(tx.price) * 1000 > limit {
            return Err("price is too high".to_string());
        }
        match check_trade(tx, &self.participants, true) {
            // Ours is the only thing missing.
            Err(ValidationError::MissingBuyerSignature) => Ok(()),
            Err(reason) => Err(reason.to_string()),
            Ok(()) => Err("already signed".to_string()),
        }
    }

    fn on_settlement(
        &self,
        seller: &str,
        mut settlement: Settlement,
        trade_ids: Vec<String>,
    ) -> Result<Signature, String> {
        if settlement.seller_node != seller || settlement.buyer_node != self.id() {
            return Err("not a settlement between us".to_string());
        }
        if !settlement.has_expected_id() || settlement.period_start >= settlement.period_end {
            return Err("invalid settlement".to_string());
        }
        let mut core = self.core();
        let next = core.state.partner(seller).next_purchase;

        // Signatures differ each time, and both nodes must keep the same one, so
        // a settlement is never signed twice.
        if settlement.sequence < next {
            let is_same = |known: &&Settled| known.settlement.id == settlement.id;
            let saved = match core.state.outbox.iter().find(is_same) {
                Some(settled) => Some(settled.clone()),
                None => core.archive.find(&settlement.id).map_err(|e| e.to_string())?,
            };
            if let Some(saved) = saved
                && saved.settlement.signing_data() == settlement.signing_data()
                && let Some(buyer_signature) = saved.settlement.buyer_signature
            {
                return Ok(Signature(buyer_signature));
            }
        }

        if settlement.sequence != next {
            return Err(format!("expected settlement {next}, not {}", settlement.sequence));
        }
        let purchases: HashMap<&String, &Transaction> =
            core.state.partners[seller].purchases.iter().map(|tx| (&tx.id, tx)).collect();
        let unique: HashSet<&String> = trade_ids.iter().collect();
        if unique.len() != trade_ids.len() {
            return Err("a trade is listed twice".to_string());
        }
        let trades = trade_ids
            .iter()
            .map(|id| purchases.get(id).map(|tx| Transaction::clone(tx)))
            .collect::<Option<Vec<_>>>()
            .ok_or("contains a trade that we did not agree to")?;
        if trades.is_empty() || !settlement.matches(&trades) {
            return Err("settlement does not match the trades".to_string());
        }
        let seller_key = self.participants.nodes.get(seller).ok_or("unknown node")?;
        if !settlement.verify_seller(seller_key) {
            return Err("invalid seller signature".to_string());
        }
        let signature = self.key.sign(&settlement.signing_data());
        settlement.buyer_signature = Some(signature.clone());
        let settled = settled_without_signatures(settlement, trades);
        core.record(vec![Event::PurchaseSettled(Box::new(settled))])?;
        Ok(Signature(signature))
    }

    // ---- Trading with one neighbour ----

    fn trade_with(&self, link: &Link) {
        let mut needed_wh = 0;
        let mut last_question: Option<Instant> = None;
        while !self.stopping() {
            match self.next_step(link, &mut needed_wh, &mut last_question) {
                Ok(true) => {}
                Ok(false) => thread::sleep(POLL_INTERVAL),
                Err(reason) => {
                    // Asks again first, so that no energy is set aside for a
                    // neighbour that is gone.
                    needed_wh = 0;
                    if !self.stopping() {
                        self.log(format!("trading with {} has to wait: {reason}", link.peer()));
                    }
                    self.sleep(self.config.retry_after);
                }
            }
        }
    }

    // Returns whether there was something to do.
    fn next_step(
        &self,
        link: &Link,
        needed_wh: &mut u64,
        last_question: &mut Option<Instant>,
    ) -> Result<bool, String> {
        let trade_wh = self.config.trade_wh;
        let (has_offer, has_surplus) = {
            let core = self.core();
            let partner = core.state.partners.get(link.peer());
            let has_offer = partner.is_some_and(|p| !p.offer.is_empty());
            (has_offer, core.state.energy.available_wh() >= trade_wh)
        };
        let mut is_busy = false;
        if has_offer || (has_surplus && *needed_wh >= trade_wh) {
            *needed_wh = self.sell_to(link, *needed_wh)?;
            is_busy = true;
        } else {
            // Also shows both sides that the other is there.
            let interval = self.config.ask_interval * if has_surplus { 1 } else { 5 };
            if last_question.is_none_or(|time| time.elapsed() >= interval) {
                *last_question = Some(Instant::now());
                *needed_wh = self.ask_energy(link)?.needed_wh;
            }
        }
        Ok(self.settle_with(link)? || is_busy)
    }

    // The link only gives us answers of the neighbour itself.
    fn ask(&self, link: &Link, request: &Request) -> Result<Reply, String> {
        let reply = link.request(&encode(request)).map_err(|e| e.to_string())?;
        match decode(&reply).ok_or("the reply was not understood")? {
            Reply::Refused(reason) => Err(reason),
            reply => Ok(reply),
        }
    }

    fn ask_energy(&self, link: &Link) -> Result<EnergyNow, String> {
        let own = self.energy_now(&self.core());
        let Reply::Energy(energy) = self.ask(link, &Request::Energy(own))? else {
            return Err("answered something else".to_string());
        };
        self.core().neighbours.insert(link.peer().to_string(), energy.clone());
        Ok(energy)
    }

    // Rounded down, so that it is never above the price per kWh.
    fn price_of(&self, energy_wh: u64) -> u64 {
        let price = u128::from(energy_wh) * u128::from(self.config.price_per_kwh) / 1000;
        u64::try_from(price).unwrap_or(u64::MAX)
    }

    // Offers some trades, or repeats the last offer if it was not answered.
    // Returns how much more the buyer needs.
    fn sell_to(&self, link: &Link, needed_wh: u64) -> Result<u64, String> {
        let buyer = link.peer();
        let trade_wh = self.config.trade_wh;
        let trades = {
            let mut core = self.core();
            if core.state.partner(buyer).offer.is_empty() {
                let possible = core.state.energy.trades_possible(trade_wh, needed_wh);
                let count = possible.min(self.config.settlement_size.clamp(1, MAX_OFFER) as u64);
                if count == 0 {
                    return Ok(needed_wh);
                }
                let price = self.price_of(trade_wh);
                let offer = |_| {
                    let ids = (self.id().to_string(), buyer.to_string());
                    Transaction::offer(true, ids.0, ids.1, trade_wh, price, &self.key)
                };
                core.record(vec![Event::Offered((0..count).map(offer).collect())])?;
            }
            core.state.partner(buyer).offer.clone()
        };
        let Reply::Offer(answer) = self.ask(link, &Request::Offer(trades.clone()))? else {
            return Err("answered something else".to_string());
        };
        let key = self.participants.nodes.get(buyer).ok_or("unknown node")?;
        let is_valid = |(tx, signature): (&Transaction, &Signature)| {
            key.verify(&tx.signing_data(), &signature.0)
        };
        if answer.signatures.len() > trades.len()
            || !trades.iter().zip(&answer.signatures).all(is_valid)
        {
            return Err("invalid buyer signature".to_string());
        }
        let refused = answer.signatures.len() < trades.len();
        let mut core = self.core();
        let answered = Event::Answered {
            buyer: buyer.to_string(),
            signatures: answer.signatures,
        };
        // If this completes a settlement, both are saved at once.
        let mut partner = State {
            partners: [(buyer.to_string(), core.state.partner(buyer).clone())].into(),
            ..State::default()
        };
        partner.apply(answered.clone());
        let partner = &partner.partners[buyer];
        let mut events = vec![answered];
        if partner.proposed.is_none()
            && let Some(settlement) = self.next_settlement(buyer, partner)
        {
            events.push(Event::Proposed(Box::new(settlement)));
        }
        core.record(events)?;
        if refused && let Some(reason) = answer.reason {
            drop(core);
            self.log(format!("{buyer} refused a trade: {reason}"));
            // Whatever it says, not the same again right away.
            return Ok(0);
        }
        Ok(answer.needed_wh)
    }

    // Settles sales to one buyer if it is time. Returns whether it did.
    fn settle_with(&self, link: &Link) -> Result<bool, String> {
        let buyer = link.peer();
        let (mut settlement, trades) = {
            let mut core = self.core();
            let Some(partner) = core.state.partners.get(buyer) else {
                return Ok(false);
            };
            if partner.proposed.is_none() {
                let Some(settlement) = self.next_settlement(buyer, partner) else {
                    return Ok(false);
                };
                core.record(vec![Event::Proposed(Box::new(settlement))])?;
            }
            let partner = &core.state.partners[buyer];
            let Some(settlement) = partner.proposed.clone() else {
                return Ok(false);
            };
            let count = (settlement.trade_count as usize).min(partner.sales.len());
            (settlement, partner.sales[..count].to_vec())
        };
        // The buyer may have delivered it while we were offline. We signed only
        // one settlement with this number, so it must be this one.
        let pair = settlement.pair();
        let next = self.validator.read_chain(|chain| chain.state().next_settlement(&pair));
        if settlement.sequence >= next {
            let request = Request::Settle {
                settlement: Box::new(settlement.clone()),
                trade_ids: trades.iter().map(|tx| tx.id.clone()).collect(),
            };
            let Reply::Settle(signature) = self.ask(link, &request)? else {
                return Err("answered something else".to_string());
            };
            settlement.buyer_signature = Some(signature.0);
            let buyer_key = self.participants.nodes.get(buyer).ok_or("unknown node")?;
            if settlement.verify_buyer(buyer_key) != Some(true) {
                return Err("invalid buyer signature".to_string());
            }
        }
        let mut core = self.core();
        let settled = settled_without_signatures(settlement.clone(), trades);
        core.record(vec![Event::SaleSettled(Box::new(settled))])?;
        drop(core);
        // If this fails, `check_waiting` does it later.
        if settlement.sequence >= next
            && let Err(reason) = self.validator.submit(settlement.into())
        {
            self.log(format!("a settlement with {buyer} has to wait: {reason}"));
        }
        Ok(true)
    }

    fn next_settlement(&self, buyer: &str, partner: &Partner) -> Option<Settlement> {
        let start = time_ms(&partner.sales.first()?.timestamp)?;
        let size = self.config.settlement_size.max(1);
        let wait = self.config.settlement_wait.as_millis() as u64;
        if partner.sales.len() < size && now_ms() < start.saturating_add(wait) {
            return None;
        }
        // As many as fit into one record.
        let (mut energy_wh, mut price) = (0u64, 0u64);
        let fits = |tx: &&Transaction| {
            energy_wh = energy_wh.saturating_add(tx.energy_wh);
            price = price.saturating_add(tx.price);
            energy_wh <= MAX_RECORD_WH && price <= MAX_RECORD_PRICE
        };
        let count = partner.sales.iter().take(size).take_while(fits).count();
        let trades = &partner.sales[..count];
        let end = trades.iter().filter_map(|tx| time_ms(&tx.timestamp)).max()? + 1;
        Some(Settlement::new(trades, buyer, partner.next_sale, start, end.max(start + 1), &self.key))
    }

    // ---- Following settlements into the chain ----

    fn keep_records(&self) {
        let mut last_check: Option<Instant> = None;
        while !self.stopping() {
            if let Err(reason) = self.store_batch() {
                self.log(format!("could not save settlements: {reason}"));
            }
            if last_check.is_none_or(|time| time.elapsed() >= self.config.check_interval) {
                last_check = Some(Instant::now());
                if let Err(reason) = self.check_waiting() {
                    self.log(format!("could not check settlements: {reason}"));
                }
                let proven = self.core().archive.proven_dir().to_path_buf();
                let keep = self.config.keep_trades_for.as_millis() as u64;
                let oldest = now_ms().saturating_sub(keep);
                if let Err(e) = archive::prune(&proven, oldest, self.config.max_archive_bytes) {
                    self.log(format!("could not delete old trades: {e}"));
                }
            }
            self.sleep(STORE_INTERVAL.min(self.config.check_interval));
        }
    }

    // Until then the settlements are only in the journal, which is replaced
    // often and should stay small.
    fn store_batch(&self) -> Result<(), String> {
        let mut core = self.core();
        if core.state.outbox.is_empty() {
            return Ok(());
        }
        let (number, settled) = (core.state.next_batch, core.state.outbox.clone());
        core.archive.save_batch(number, &settled).map_err(|e| e.to_string())?;
        core.record(vec![Event::Stored(settled.len())])
    }

    // Moves settlements of finished hours to the archive, and delivers again
    // what the validators do not have.
    fn check_waiting(&self) -> Result<(), String> {
        let waiting = self.core().archive.waiting().clone();
        // Sellers and buyers whose next settlement has to wait. Later ones then
        // have to wait too.
        let mut stuck: HashSet<String> = HashSet::new();
        let mut writers: BTreeMap<u64, HourWriter> = BTreeMap::new();
        let mut finished = Vec::new();
        for (batch, ids) in waiting {
            if self.stopping() {
                return Ok(());
            }
            let mut missing = HashSet::new();
            // Block and hour of the others.
            let mut places: BTreeMap<u64, HashSet<String>> = BTreeMap::new();
            let mut hours: BTreeMap<u64, u64> = BTreeMap::new();
            // Not in the chain yet, or their hour is not over.
            let mut unfinished: HashSet<String> = HashSet::new();
            let mut unprovable = 0;
            self.validator.read_chain(|chain| {
                for id in ids {
                    let pair = pair_of(&id);
                    let Some(height) = chain.height_of(&id) else {
                        let sequence = id.rsplit_once('#').and_then(|(_, n)| n.parse().ok());
                        // Otherwise its block is pruned already, because we were
                        // offline for too long. It counts, but we cannot prove it.
                        if sequence.is_none_or(|n: u64| n >= chain.state().next_settlement(pair)) {
                            if !stuck.contains(pair) {
                                missing.insert(id.clone());
                            }
                            unfinished.insert(id);
                        } else {
                            unprovable += 1;
                        }
                        continue;
                    };
                    match chain.hour_with(height) {
                        Some(hour) => {
                            hours.insert(height, hour.hour_id);
                            places.entry(height).or_default().insert(id);
                        }
                        None => {
                            unfinished.insert(id);
                        }
                    }
                }
            });
            missing.retain(|id| !self.validator.is_pending(id));
            if !missing.is_empty() {
                self.deliver_again(batch, &missing, &mut stuck)?;
            }
            if places.is_empty() && !unfinished.is_empty() {
                continue;
            }
            // The finished ones do not wait for the others, because their blocks
            // could be pruned before.
            unprovable += self
                .archive_batch(batch, places, &hours, &mut writers)
                .map_err(|e| e.to_string())?;
            if unprovable > 0 {
                self.log(format!(
                    "{unprovable} settlement(s) count but cannot be proven, their blocks are pruned"
                ));
            }
            finished.push((batch, unfinished));
        }
        for writer in writers.into_values() {
            let count = writer.count();
            writer.finish().map_err(|e| e.to_string())?;
            self.log(format!("archived {count} settlement(s) of a finished hour"));
        }
        let mut core = self.core();
        for (batch, unfinished) in finished {
            core.archive.keep_only(batch, &unfinished).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn deliver_again(
        &self,
        batch: u64,
        missing: &HashSet<String>,
        stuck: &mut HashSet<String>,
    ) -> Result<(), String> {
        let settled = self.core().archive.load_batch(batch).map_err(|e| e.to_string())?;
        for Settled { settlement, .. } in settled {
            let (id, pair) = (settlement.id.clone(), settlement.pair());
            if !missing.contains(&id) || stuck.contains(&pair) {
                continue;
            }
            // Normally the seller does it.
            let is_ours = settlement.seller_node == self.id();
            let is_early = now_ms() < settlement.period_end.saturating_add(BUYER_WAITS_MS);
            if !is_ours && is_early {
                stuck.insert(pair);
            } else if let Err(reason) = self.validator.submit(settlement.into()) {
                self.log(format!("settlement {id} has to wait: {reason}"));
                stuck.insert(pair);
            }
        }
        Ok(())
    }

    // Returns how many were pruned in this moment.
    fn archive_batch(
        &self,
        batch: u64,
        places: BTreeMap<u64, HashSet<String>>,
        hours: &BTreeMap<u64, u64>,
        writers: &mut BTreeMap<u64, HourWriter>,
    ) -> Result<usize, StorageError> {
        let mut pruned = 0;
        let settled = self.core().archive.load_batch(batch)?;
        for (height, ids) in places {
            let hour_id = hours[&height];
            if !writers.contains_key(&hour_id) {
                let hour = self.validator.read_chain(|chain| {
                    Some(chain.signed_hour(chain.hour_with(height)?))
                });
                let Some(hour) = hour else {
                    pruned += ids.len();
                    continue;
                };
                let (hour, hashes) = hour?;
                let dir = self.core().archive.proven_dir().to_path_buf();
                let end = time_ms(&hour.header.end).unwrap_or(0);
                writers.insert(hour_id, HourWriter::create(&dir, end, &hour, &hashes)?);
            }
            let block = self.validator.read_chain(|chain| chain.blocks_from(height, 1))?;
            let block = block.into_iter().next().filter(|c| c.block.height == height);
            if let (Some(commit), Some(writer)) = (block, writers.get_mut(&hour_id)) {
                let is_here = |settled: &&Settled| ids.contains(&settled.settlement.id);
                writer.add(&commit.block, settled.iter().filter(is_here).cloned().collect())?;
            } else {
                pruned += ids.len();
            }
        }
        Ok(pruned)
    }
}

// The seller and buyer in the ID of a settlement.
fn pair_of(id: &str) -> &str {
    id.rsplit_once('#').map_or(id, |(pair, _)| pair)
}

fn settled_without_signatures(settlement: Settlement, mut trades: Vec<Transaction>) -> Settled {
    trades.iter_mut().for_each(Transaction::drop_signatures);
    Settled { settlement, trades }
}

/// Most trades in one offer. More would only make each message longer.
const MAX_OFFER: usize = 50;
/// The answer to a reading that was sent before.
pub const ALREADY_RECORDED: &str = "a reading of this time or later is already recorded";

#[cfg(test)]
mod tests;
