mod crypto;
mod energy;
mod local;
mod merkle;
mod network;
mod node;
mod overlay;
mod registry;
mod rollup;
mod secure;
mod settlement;
mod storage;
mod testing;
mod transaction;
mod validator;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crypto::{MLDSA, PostQuantumSignature};
use energy::{EnergyConfig, Reading, archive};
use network::{Ack, Message, MessageType};
use node::{Node, NodeConfig, NodeStatus};
use registry::{Cable, NetworkFile, NodeInfo, Registry, is_valid_id};
use rollup::{Level, Periods};
use settlement::TradeProof;
use testing::stress::{self, Mode};
use transaction::Transaction;
use validator::blockchain::{Balance, ChainConfig};
use validator::server::{LedgerRequest, LedgerResponse, Peer, ServerConfig, StateResponse, submit};

const DATA_DIR: &str = "data";
const KEYS_DIR: &str = "keys";
const DEFAULT_FIRST_PORT: u16 = 7001;
const TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "Usage:
  electro-share                          run a demo of everything
  electro-share keygen <groups> <nodes per group>
                                         create a network for tests on this
                                         computer: network.json and all keys
  electro-share keygen <node>            create only the key of one node, for a
                                         real device

  electro-share node <node>              run a node: one inverter and validator
  electro-share reading <node> <generated Wh> <used Wh>
                                         tell a node what its inverter measured
  electro-share status <node>
  electro-share hour <node> [start]      ask a node who sold and bought in an hour,
                                         e.g. 2026-01-31T12:00:00Z (default: the
                                         last one that is over)
  electro-share energy <node> [date]     how much it sold and bought on a day, from
                                         the hourly blocks (default: today)
  electro-share day <node> [date]        the checkpoint of a day, e.g. 2026-01-31

  electro-share week|month|year|decade <node> [first day]
                                         the checkpoint of a longer time, e.g.
                                         month Node_001 2026-01-01 (default: the
                                         last one that is over)

  electro-share prove <trade ID>         save a proof of a settled trade to a file
  electro-share verify <file>            check such a proof, only needs public keys

Tests, with every node in its own process:
  electro-share network <groups> <nodes per group> <trades each> [--kill]
                                         trade, optionally killing nodes at random,
                                         and check that nothing is lost
  electro-share bench <groups> <nodes per group> <trades per second and node>
                      <seconds>          measure speed, processor time, memory,
                                         storage and network traffic
  electro-share stress <trades> [--kill | --outage <seconds>]
                                         test the validators of one group with many
                                         direct trades
  electro-share trade <Wh> [node]        settle one trade directly in the chain

Settings, as environment variables:
  ELECTRO_SHARE_SETTLEMENT_SIZE     trades in one settlement (default 10)
  ELECTRO_SHARE_SETTLEMENT_SECONDS  settle fewer trades after this time (default 60)
  ELECTRO_SHARE_TRADE_WH            energy of one trade (default 100, the minimum)
  ELECTRO_SHARE_PRICE               asked for 1 kWh, in paisa (default 2000)
  ELECTRO_SHARE_MAX_PRICE           most to pay for 1 kWh, in paisa (default 2000)
  ELECTRO_SHARE_KEEP_SECONDS        how long to keep settlement blocks after rolling
                                    them up (default 86400, one day)
  ELECTRO_SHARE_KEEP_HOURLY_SECONDS the same for hourly blocks (default 0: until
                                    their day and settlement blocks are done)
  ELECTRO_SHARE_KEEP_TRADES_SECONDS how long to keep own proven trades (default
                                    604800, one week)
  ELECTRO_SHARE_ARCHIVE_MB          most space for them (default 1000)
  ELECTRO_SHARE_CHECK_SECONDS       how often to look for own settlements in the
                                    chain (default 10)
  ELECTRO_SHARE_BLOCK_MS            shortest time between blocks (default 1000)
  ELECTRO_SHARE_BAUD                speed of the RS-485 ports (default 1000000)
  ELECTRO_SHARE_FIRST_PORT          first network port for keygen (default 7001)
  ELECTRO_SHARE_HOUR_SECONDS, ELECTRO_SHARE_HOURS_PER_DAY
                                    shorter hours and days for tests, must be the
                                    same for all nodes and never change";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let here = PathBuf::from(".");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        [] => return demo(),
        ["keygen", id] if is_valid_id(id) && id.parse::<usize>().is_err() => {
            MLDSA::create(&here.join(KEYS_DIR), id)?;
            println!("Created keys/{id}.key and keys/{id}.pub. Only the second one may be shared");
            return Ok(());
        }
        ["keygen", groups, size] => {
            return create_network(&here, groups.parse()?, size.parse()?);
        }
        ["network", groups, size, trades] => {
            return testing::simulation::run(groups.parse()?, size.parse()?, trades.parse()?, false);
        }
        ["network", groups, size, trades, "--kill"] => {
            return testing::simulation::run(groups.parse()?, size.parse()?, trades.parse()?, true);
        }
        ["bench", groups, size, rate, seconds] => {
            let seconds = Duration::from_secs(seconds.parse()?);
            return testing::bench::run(groups.parse()?, size.parse()?, rate.parse()?, seconds);
        }
        ["stress", trades] => return stress(trades.parse()?, Mode::Speed),
        ["stress", trades, "--kill"] => return stress(trades.parse()?, Mode::Kill),
        ["stress", trades, "--outage", seconds] => {
            let outage = Duration::from_secs(seconds.parse()?);
            return stress(trades.parse()?, Mode::Outage(outage));
        }
        _ => {}
    }
    if !matches!(
        args[..],
        ["node" | "status" | "prove" | "verify", _]
            | ["reading", _, _, _]
            | ["hour" | "energy" | "day" | "week" | "month" | "year" | "decade" | "trade", _]
            | ["hour" | "energy" | "day" | "week" | "month" | "year" | "decade" | "trade", _, _]
    ) {
        return Err(USAGE.into());
    }
    let site = Site::open(here)?;
    match args[..] {
        ["node", id] => {
            site.start(id, node_config()?)?.wait();
            Ok(())
        }
        ["reading", id, generated, used] => {
            site.send_reading(id, generated.parse()?, used.parse()?)?;
            println!("{id} recorded {generated} Wh generated, {used} Wh used");
            Ok(())
        }
        ["status", id] => site.print_status(id),
        ["hour", id] => site.print_hour(id, None),
        ["hour", id, start] => site.print_hour(id, Some(start)),
        ["energy", id] => site.print_energy(id, None),
        ["energy", id, date] => site.print_energy(id, Some(date)),
        ["day", id] => site.print_day(id, None),
        ["day", id, date] => site.print_day(id, Some(date)),
        [name @ ("week" | "month" | "year" | "decade"), id] => site.print_period(id, name, None),
        [name @ ("week" | "month" | "year" | "decade"), id, from] => site.print_period(id, name, Some(from)),
        ["prove", id] => prove(&site, id),
        ["verify", file] => verify(&site, Path::new(file)),
        ["trade", energy_wh] => site.send_trade(energy_wh.parse()?, &site.first_node()?),
        ["trade", energy_wh, id] => site.send_trade(energy_wh.parse()?, id),
        _ => Err(USAGE.into()),
    }
}

fn setting<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    let name = format!("ELECTRO_SHARE_{name}");
    match std::env::var(&name) {
        Err(_) => Ok(default),
        Ok(value) => value.parse().map_err(|_| format!("invalid {name}: {value}")),
    }
}

fn seconds(name: &str, default: Duration) -> Result<Duration, String> {
    setting(name, default.as_secs()).map(Duration::from_secs)
}

fn node_config() -> Result<NodeConfig, String> {
    let chain = ChainConfig::default();
    let hour = seconds("HOUR_SECONDS", chain.periods.hour)?;
    let hours_per_day = setting("HOURS_PER_DAY", chain.periods.hours_per_day)?;
    if hour.is_zero() || hours_per_day == 0 {
        return Err("hours and days must not have length 0".to_string());
    }
    let server = ServerConfig::default();
    let validator = ServerConfig {
        chain: ChainConfig {
            periods: Periods { hour, hours_per_day },
            keep_blocks_for: seconds("KEEP_SECONDS", chain.keep_blocks_for)?,
            keep_hours_for: seconds("KEEP_HOURLY_SECONDS", chain.keep_hours_for)?,
        },
        block_interval: Duration::from_millis(setting(
            "BLOCK_MS",
            server.block_interval.as_millis() as u64,
        )?),
        ..server
    };

    let energy = EnergyConfig::default();
    let trade_wh = setting("TRADE_WH", energy.trade_wh)?;
    if !(settlement::MIN_TRADE_WH..=settlement::MAX_RECORD_WH).contains(&trade_wh) {
        return Err("ELECTRO_SHARE_TRADE_WH is out of range".to_string());
    }
    let price_per_kwh = setting("PRICE", energy.price_per_kwh)?;
    let highest = u128::from(settlement::MAX_RECORD_PRICE);
    if u128::from(price_per_kwh) * u128::from(trade_wh) / 1000 > highest {
        return Err("ELECTRO_SHARE_PRICE is out of range".to_string());
    }
    let settlement_size = setting("SETTLEMENT_SIZE", energy.settlement_size)?;
    if settlement_size == 0 {
        return Err("ELECTRO_SHARE_SETTLEMENT_SIZE must be at least 1".to_string());
    }
    let check_interval = seconds("CHECK_SECONDS", energy.check_interval)?;
    let default = NodeConfig::default();
    Ok(NodeConfig {
        validator,
        energy: EnergyConfig {
            trade_wh,
            price_per_kwh,
            max_price_per_kwh: setting("MAX_PRICE", energy.max_price_per_kwh)?,
            settlement_size,
            settlement_wait: seconds("SETTLEMENT_SECONDS", energy.settlement_wait)?,
            keep_trades_for: seconds("KEEP_TRADES_SECONDS", energy.keep_trades_for)?,
            max_archive_bytes: setting("ARCHIVE_MB", energy.max_archive_bytes / 1_000_000)?
                .saturating_mul(1_000_000),
            check_interval: check_interval.max(Duration::from_secs(1)),
            ..energy
        },
        baud: setting("BAUD", default.baud)?,
    })
}

/// Creates a network of nodes that all run on this computer.
pub fn create_network(dir: &Path, groups: usize, size: usize) -> Result<(), Box<dyn Error>> {
    let count = groups.checked_mul(size).filter(|count| (1..=20_000).contains(count));
    let count = count.ok_or("a network has 1 to 20000 nodes")?;
    if dir.join("network.json").exists() {
        return Err("network.json exists already".into());
    }
    let first_port = setting("FIRST_PORT", DEFAULT_FIRST_PORT)?;
    let mut ports = first_port..;
    let mut address = || -> Result<SocketAddr, &str> {
        let port = ports.next().ok_or("not enough network ports")?;
        Ok((Ipv4Addr::LOCALHOST, port).into())
    };
    let mut file = NetworkFile::default();
    for i in 0..count {
        file.nodes.push(NodeInfo {
            id: format!("Node_{:03}", i + 1),
            group: (i / size) as u32 + 1,
            address: address()?,
            control: address()?,
        });
    }
    for group in file.nodes.chunks(size) {
        for a in 0..size {
            for b in a + 1..size {
                // In larger groups only to the nearest two on each side.
                let distance = (b - a).min(size - (b - a));
                if distance > 2 {
                    continue;
                }
                let port = address()?;
                file.cables.push(Cable {
                    nodes: [group[a].id.clone(), group[b].id.clone()],
                    ports: [format!("listen:{port}"), format!("connect:{port}")],
                });
            }
        }
    }
    let keys = dir.join(KEYS_DIR);
    for node in &file.nodes {
        if !MLDSA::exists(&keys, &node.id) {
            MLDSA::create(&keys, &node.id)?;
        }
    }
    Registry::save(dir, &file)?;
    if dir == Path::new(".") {
        println!("Created network.json with {groups} group(s) of {size} node(s), and their keys");
    }
    Ok(())
}

/// A directory with a network, for everything that is not a running node.
pub struct Site {
    pub base: PathBuf,
    pub registry: Arc<Registry>,
}

impl Site {
    pub fn open(base: PathBuf) -> Result<Self, Box<dyn Error>> {
        let registry = Arc::new(Registry::load(&base)?);
        Ok(Site { base, registry })
    }

    /// A new network for a test, so that it does not touch real data.
    pub fn temporary(groups: usize, size: usize) -> Result<Self, Box<dyn Error>> {
        let id = uuid::Uuid::new_v4().to_string();
        let base = std::env::current_dir()?.join("stress").join(id);
        create_network(&base, groups, size)?;
        Self::open(base)
    }

    pub fn ids(&self) -> Vec<String> {
        self.registry.nodes().map(|node| node.id.clone()).collect()
    }

    fn first_node(&self) -> Result<String, String> {
        self.ids().into_iter().next().ok_or_else(|| "the network has no nodes".to_string())
    }

    pub fn private_key(&self, id: &str) -> Result<MLDSA, Box<dyn Error>> {
        Ok(MLDSA::load_private(&self.base.join(KEYS_DIR), id)?)
    }

    pub fn node_dir(&self, id: &str) -> PathBuf {
        self.base.join(DATA_DIR).join(id)
    }

    /// Where the tools reach a node.
    pub fn control(&self, id: &str) -> Result<Peer, String> {
        Ok(Peer {
            id: id.to_string(),
            addr: self.registry.node(id)?.control,
        })
    }

    fn start(&self, id: &str, config: NodeConfig) -> Result<Node, Box<dyn Error>> {
        self.registry.node(id)?;
        Node::start(self.private_key(id)?, self.registry.clone(), &self.node_dir(id), config)
    }

    // Asks a node with its own key.
    fn ask<T: serde::de::DeserializeOwned>(
        &self,
        id: &str,
        types: (MessageType, MessageType),
        payload: &impl serde::Serialize,
    ) -> Result<T, Box<dyn Error>> {
        let peer = self.control(id)?;
        let message = Message::new(types.0, payload, &self.private_key(id)?);
        let reply = network::request(peer.addr, &message, TIMEOUT, TIMEOUT);
        let reply = reply.map_err(|e| format!("{id}: {e}"))?;
        if let Some(Ack { reason: Some(reason), .. }) = reply.read(MessageType::Ack) {
            return Err(format!("{id}: {reason}").into());
        }
        Ok(reply.read(types.1).ok_or_else(|| format!("{id}: invalid reply"))?)
    }

    pub fn status(&self, id: &str) -> Result<NodeStatus, Box<dyn Error>> {
        self.ask(id, (MessageType::EnergyRequest, MessageType::EnergyResponse), &())
    }

    pub fn chain(&self, id: &str) -> Result<StateResponse, Box<dyn Error>> {
        self.ask(id, (MessageType::StateRequest, MessageType::StateResponse), &())
    }

    fn ledger(&self, id: &str, request: &LedgerRequest) -> Result<LedgerResponse, Box<dyn Error>> {
        self.ask(id, (MessageType::LedgerRequest, MessageType::LedgerResponse), request)
    }

    pub fn send_reading(&self, id: &str, generated_wh: u64, used_wh: u64) -> Result<(), Box<dyn Error>> {
        let time = validator::now_ms();
        self.repeat_reading(id, &Reading { time, generated_wh, used_wh })
    }

    pub fn repeat_reading(&self, id: &str, reading: &Reading) -> Result<(), Box<dyn Error>> {
        self.ask::<Ack>(id, (MessageType::Reading, MessageType::Ack), reading).map(|_| ())
    }

    fn print_status(&self, id: &str) -> Result<(), Box<dyn Error>> {
        let NodeStatus { energy, connected, sent_bytes, received_bytes, groups } = self.status(id)?;
        let chain = self.chain(id)?;
        println!("{id}, group {}", self.registry.node(id)?.group);
        println!("  surplus to sell:   {} Wh", energy.available_wh);
        println!("  reserved:          {} Wh", energy.reserved_wh);
        println!("  energy needed:     {} Wh", energy.needed_wh);
        println!("  sold, unsettled:   {} Wh", energy.unsettled_sold_wh);
        println!("  bought, unsettled: {} Wh", energy.unsettled_bought_wh);
        println!(
            "  own settlements:   {} waiting for a proof, {} proven",
            energy.waiting_settlements, energy.proven_settlements
        );
        println!("  local links:");
        for neighbour in energy.neighbours {
            let state = if neighbour.connected { "connected" } else { "not connected" };
            let now = neighbour.energy;
            println!(
                "    {}: {state}, has {} Wh, needs {} Wh",
                neighbour.id, now.available_wh, now.needed_wh
            );
        }
        println!("  internet:          connected to {}", connected.join(", "));
        println!("  traffic:           {} sent, {} received", size(sent_bytes), size(received_bytes));
        println!("  blocks:            {} ({} pruned)", chain.block_count, chain.oldest_block);
        println!(
            "  checkpoints:       {} (and {} of longer times)",
            chain.checkpoints, chain.periods
        );
        println!("  pending:           {}", chain.pending);
        println!("  total energy:      {}", kwh(chain.state.total_energy_wh));
        print_balances(&chain.state.balances);
        for (group, summary) in groups {
            println!("  group {group}: {} traded on {}", kwh(summary.energy_wh), summary.date);
        }
        Ok(())
    }

    fn print_hour(&self, id: &str, start: Option<&str>) -> Result<(), Box<dyn Error>> {
        let request = LedgerRequest::Hour(start.map(str::to_string));
        let LedgerResponse::Hour(Some(block)) = self.ledger(id, &request)? else {
            return Err("no hourly block: no settlements, not over yet or no longer kept".into());
        };
        let header = &block.header;
        println!("Hour {} from {} to {}", header.hour_id, header.hour, header.end);
        println!("  total:       {} for {}", kwh(header.total_energy_wh), rupees(header.total_price));
        println!("  settlements: {}", block.settlement_ids.len());
        println!("  Merkle root: {}", header.settlement_merkle_root);
        println!("  signed by:   {}", signers(&block.approval));
        for (action, traders) in [("sold", &block.sellers), ("bought", &block.buyers)] {
            for trader in traders {
                let (energy, price) = (kwh(trader.energy_wh), rupees(trader.price));
                println!("  {} {action} {energy} for {price}", trader.node_id);
            }
        }
        Ok(())
    }

    /// Adds up the finished hours of a day (UTC).
    fn print_energy(&self, id: &str, date: Option<&str>) -> Result<(), Box<dyn Error>> {
        let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let date = date.unwrap_or(&today);
        let start = validator::blockchain::time_ms(&format!("{date}T00:00:00Z"));
        let start = start.ok_or("the date must look like 2026-01-31")?;
        let periods = node_config()?.validator.chain.periods;
        let hours = periods.hour_of(start)..periods.hour_of(start + 24 * 60 * 60 * 1000);
        let (mut sold, mut bought) = ((0, 0), (0, 0));
        for hour in hours {
            let request = LedgerRequest::Hour(Some(periods.hour_name(hour)));
            let LedgerResponse::Hour(Some(block)) = self.ledger(id, &request)? else {
                continue;
            };
            println!("Hour from {}", block.header.hour);
            for (action, traders, total) in
                [("sold", &block.sellers, &mut sold), ("bought", &block.buyers, &mut bought)]
            {
                for trader in traders.iter().filter(|trader| trader.node_id == id) {
                    let (energy, price) = (kwh(trader.energy_wh), rupees(trader.price));
                    println!("  {action} {energy} for {price}");
                    *total = (total.0 + trader.energy_wh, total.1 + trader.price);
                }
            }
        }
        println!("{id} on {date}, in the hours that are over and still kept:");
        println!("  sold {} for {}", kwh(sold.0), rupees(sold.1));
        println!("  bought {} for {}", kwh(bought.0), rupees(bought.1));
        Ok(())
    }

    fn print_day(&self, id: &str, date: Option<&str>) -> Result<(), Box<dyn Error>> {
        let request = LedgerRequest::Day(date.map(str::to_string));
        let LedgerResponse::Day(Some(day)) = self.ledger(id, &request)? else {
            return Err("no daily checkpoint of this day here".into());
        };
        let header = &day.header;
        println!("Checkpoint of {}", header.date);
        println!("  total:       {} for {}", kwh(header.total_energy_wh), rupees(header.total_price));
        println!("  signed by:   {}", signers(&day.approval));
        println!("  state hash:  {}", header.state_hash);
        for root in &header.hourly_roots {
            println!("  hour from {}: Merkle root {}", root.hour, root.settlement_merkle_root);
        }
        println!("  balances at the end of the day:");
        print_balances(&day.account_balances);
        Ok(())
    }

    fn print_period(&self, id: &str, name: &str, from: Option<&str>) -> Result<(), Box<dyn Error>> {
        let level = Level::ALL.into_iter().find(|level| level.name() == name);
        let level = level.ok_or("not a week, month, year or decade")?;
        let request = LedgerRequest::Period(level, from.map(str::to_string));
        let LedgerResponse::Period(Some(period)) = self.ledger(id, &request)? else {
            return Err(format!("no checkpoint of this {name} here").into());
        };
        if !period.verify(&self.registry.validators(self.registry.node(id)?.group)?) {
            return Err(format!("{id} sent an INVALID checkpoint").into());
        }
        let header = &period.header;
        println!("Checkpoint of the {name} from {} until {}", header.from, header.until);
        println!("  total:       {} for {}", kwh(header.total_energy_wh), rupees(header.total_price));
        println!("  replaces:    {} shorter checkpoints", header.roots.len());
        println!("  signed by:   {}", signers(&Some(period.confirmed_by.approval)));
        println!("  state hash:  {}", header.state_hash);
        println!("  balances at the end of the {name}:");
        print_balances(&period.account_balances);
        Ok(())
    }

    /// Creates a trade between the first two nodes of a group, signed by both.
    /// Needs both private keys, so it only works on a test network.
    pub fn direct_trades(&self, group: u32) -> Result<DirectTrades, Box<dyn Error>> {
        let [seller, buyer, ..] = self.registry.group(group) else {
            return Err("the group needs at least two nodes".into());
        };
        Ok(DirectTrades {
            seller: self.private_key(seller)?,
            buyer: self.private_key(buyer)?,
        })
    }

    /// Settles a trade directly in the chain.
    fn send_trade(&self, energy_wh: u64, id: &str) -> Result<(), Box<dyn Error>> {
        let trades = self.direct_trades(self.registry.node(id)?.group)?;
        let message = Message::new(MessageType::Transaction, &trades.create(energy_wh), &trades.seller);
        let ack = submit(&self.control(id)?, Some(&self.registry.key(id)?), &message, TIMEOUT)
            .map_err(|e| format!("{id}: {e}"))?;
        match ack.reason {
            None => println!("Trade of {energy_wh} Wh accepted by {id}"),
            Some(reason) => println!("Trade of {energy_wh} Wh rejected by {id}: {reason}"),
        }
        Ok(())
    }
}

pub struct DirectTrades {
    pub seller: MLDSA,
    buyer: MLDSA,
}

impl DirectTrades {
    pub fn create(&self, energy_wh: u64) -> Transaction {
        let (seller, buyer) = (&self.seller.public_key_id, &self.buyer.public_key_id);
        let price = energy_wh.saturating_mul(2);
        let ids = (seller.clone(), buyer.clone());
        let mut tx = Transaction::offer(false, ids.0, ids.1, energy_wh, price, &self.seller);
        tx.buyer_signature = Some(self.buyer.sign(&tx.signing_data()));
        tx
    }
}

fn signers(approval: &Option<settlement::Approval>) -> String {
    let votes = approval.iter().flat_map(|approval| &approval.votes);
    votes.map(|vote| vote.sender.as_str()).collect::<Vec<_>>().join(", ")
}

fn print_balances(balances: &BTreeMap<String, Balance>) {
    for (id, balance) in balances {
        println!(
            "  {id}: sold {} for {}, bought {} for {}",
            kwh(balance.sold_wh),
            rupees(balance.earned),
            kwh(balance.bought_wh),
            rupees(balance.paid)
        );
    }
}

fn kwh(energy_wh: u64) -> String {
    format!("{}.{:03} kWh", energy_wh / 1000, energy_wh % 1000)
}

fn rupees(paisa: u64) -> String {
    format!("Rs {}.{:02}", paisa / 100, paisa % 100)
}

pub fn size(bytes: u64) -> String {
    match bytes {
        0..1_000_000 => format!("{:.1} KB", bytes as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.2} GB", bytes as f64 / 1e9),
    }
}

/// Finds a trade in the files of the nodes on this computer.
fn prove(site: &Site, trade_id: &str) -> Result<(), Box<dyn Error>> {
    for id in site.ids() {
        let dir = site.node_dir(&id).join("energy");
        if dir.exists()
            && let Some(proof) = archive::find_proof(&dir, trade_id)?
        {
            let file = PathBuf::from(format!("proof_{}.json", proof.trade.id));
            storage::write_json(&file, &proof)?;
            println!("Saved to {}", file.display());
            return verify(site, &file);
        }
    }
    Err("no proven trade with this ID here. A trade can be proven once the hour of \
         its settlement is over"
        .into())
}

pub fn is_valid_proof(site: &Site, proof: &TradeProof) -> Result<bool, Box<dyn Error>> {
    // The group of the seller is also that of the buyer and the validators.
    let group = site.registry.node(&proof.trade.seller_node)?.group;
    Ok(proof.verify(&site.registry.validators(group)?))
}

fn verify(site: &Site, file: &Path) -> Result<(), Box<dyn Error>> {
    let proof: Option<TradeProof> = storage::read_json(file)?;
    let proof = proof.ok_or("file not found")?;
    if !is_valid_proof(site, &proof)? {
        return Err("INVALID: this trade is not in the chain".into());
    }
    let tx = &proof.trade;
    println!(
        "VALID: {} sold {} to {} for {}, in settlement {}, block {}, hour from {}",
        tx.seller_node,
        kwh(tx.energy_wh),
        tx.buyer_node,
        rupees(tx.price),
        proof.settlement.id,
        proof.chain.header.height,
        proof.chain.hour.header.hour
    );
    Ok(())
}

fn stress(trades: usize, mode: Mode) -> Result<(), Box<dyn Error>> {
    let site = Site::temporary(1, 4)?;
    let source = site.direct_trades(1)?;
    let ids = site.ids();
    let setup = stress::Setup {
        validators: site.registry.validators(1)?,
        peers: ids.iter().map(|id| site.control(id)).collect::<Result<_, _>>()?,
        sender: source.seller.clone(),
        new_trade: Box::new(move |energy_wh| source.create(energy_wh)),
        dir: site.base,
    };
    stress::run(&setup, trades, mode)
}

/// Shows the whole path of the energy, in a directory of its own.
fn demo() -> Result<(), Box<dyn Error>> {
    let site = Site::temporary(2, 4)?;
    let result = run_demo(&site);
    let _ = fs::remove_dir_all(&site.base);
    result
}

fn run_demo(site: &Site) -> Result<(), Box<dyn Error>> {
    println!("Two groups of four nodes. In this demo an hour takes 10 seconds and a day has 2 hours");
    let config = NodeConfig {
        validator: ServerConfig {
            chain: ChainConfig {
                periods: Periods {
                    hour: Duration::from_secs(10),
                    hours_per_day: 2,
                },
                keep_blocks_for: Duration::from_secs(5),
                ..ChainConfig::default()
            },
            log: false,
            ..ServerConfig::default()
        },
        energy: EnergyConfig {
            settlement_wait: Duration::from_secs(1),
            check_interval: Duration::from_secs(1),
            retry_after: Duration::from_secs(1),
            log: false,
            ..EnergyConfig::default()
        },
        ..NodeConfig::default()
    };
    let ids = site.ids();
    let mut nodes = Vec::new();
    for id in &ids {
        nodes.push(Some(site.start(id, config.clone())?));
    }
    let total = |id: &str| -> Result<u64, Box<dyn Error>> { Ok(site.chain(id)?.state.total_energy_wh) };

    println!("\n--- {} has 5 kWh left over. {} needs 3 kWh and {} 4 kWh", ids[0], ids[1], ids[2]);
    site.send_reading(&ids[1], 0, 3_000)?;
    site.send_reading(&ids[2], 0, 4_000)?;
    site.send_reading(&ids[0], 7_000, 2_000)?;
    println!("--- They make 50 trades of 0.1 kWh over their local links. Every 10 become a settlement");
    wait(|| Ok(total(&ids[0])? >= 5_000))?;
    site.print_status(&ids[0])?;

    println!("\n--- {} goes offline. The other three validators go on", ids[3]);
    nodes[3] = None;
    site.send_reading(&ids[0], 1_000, 0)?;
    wait(|| Ok(total(&ids[0])? >= 6_000))?;
    println!("--- {} comes back and catches up", ids[3]);
    nodes[3] = Some(site.start(&ids[3], config)?);
    wait(|| Ok(site.chain(&ids[3]).is_ok_and(|chain| chain.state.total_energy_wh >= 6_000)))?;

    println!("\n--- The hour ends: its settlement blocks are rolled up into one hourly block");
    let hour = LedgerRequest::Hour(None);
    wait(|| Ok(matches!(site.ledger(&ids[0], &hour)?, LedgerResponse::Hour(Some(_)))))?;
    site.print_hour(&ids[0], None)?;
    println!("\n--- The day ends: its hourly blocks become one checkpoint, and group 2 hears of it");
    wait(|| Ok(site.chain(&ids[0])?.checkpoints > 0))?;
    site.print_day(&ids[0], None)?;
    wait(|| Ok(site.status(&ids[7])?.groups.contains_key(&1)))?;
    println!("  known to {}: {}", ids[7], site.status(&ids[7])?.groups[&1].hash);
    println!("\n--- The settlement blocks are old enough and removed");
    let dir = site.node_dir(&ids[0]).join("energy");
    let trades = || archive::provable_trades(&dir);
    wait(|| Ok(site.chain(&ids[0])?.oldest_block > 0 && trades()?.len() == 60))?;

    println!("--- The first trade can still be proven, although its block is gone");
    let id = trades()?.swap_remove(0);
    let file = site.base.join("proof.json");
    storage::write_json(&file, &archive::find_proof(&dir, &id)?.ok_or("no proof found")?)?;
    verify(site, &file)
}

fn wait(done: impl Fn() -> Result<bool, Box<dyn Error>>) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done()? {
        if Instant::now() > deadline {
            return Err("took too long".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}
