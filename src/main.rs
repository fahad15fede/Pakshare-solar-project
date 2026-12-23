mod block;
mod blockchain;
mod consensus;
mod crypto;
mod mempool;
mod network;
mod node;
mod storage;
mod stress;
mod transaction;
mod validator;

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use consensus::ValidatorSet;
use crypto::{KeyError, MLDSA, PostQuantumSignature};
use node::{Node, NodeConfig, Peer, submit_transaction};
use stress::Mode;
use transaction::Transaction;

const BLOCKS_DIR: &str = "blocks";
const KEYS_DIR: &str = "keys";
const VALIDATORS: [&str; 4] = ["Validator_A", "Validator_B", "Validator_C", "Validator_D"];
const GATEWAYS: [&str; 2] = ["Gateway_A", "Gateway_B"];
// Validators listen on this port and the ones after it, on this machine only.
// PAKSHARE_FIRST_PORT overrides it.
const DEFAULT_FIRST_PORT: u16 = 7001;

const USAGE: &str = "Usage:
  Pakshare-solar                         run a demo with all four validators
  Pakshare-solar keygen                  create the missing keys of all validators
                                         and gateways in keys/
  Pakshare-solar node <validator>        run one validator, e.g. Validator_A
  Pakshare-solar trade <Wh> [validator]  send a trade from Gateway_A to Gateway_B
  Pakshare-solar stress <trades> [--kill | --outage <seconds>]
                                         send many trades to four processes and check
                                         that none are lost, optionally killing
                                         validators at random or keeping
                                         Validator_B offline";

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
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => demo(),
        ["keygen"] => create_keys(Path::new(KEYS_DIR)),
        ["node", id] => {
            start_node(validator_index(id)?)?.wait();
            Ok(())
        }
        ["trade", energy_wh] => send_trade(energy_wh.parse()?, 0),
        ["trade", energy_wh, id] => send_trade(energy_wh.parse()?, validator_index(id)?),
        ["stress", trades] => stress(trades.parse()?, Mode::Speed),
        ["stress", trades, "--kill"] => stress(trades.parse()?, Mode::Kill),
        ["stress", trades, "--outage", seconds] => {
            let outage = Duration::from_secs(seconds.parse()?);
            stress(trades.parse()?, Mode::Outage(outage))
        }
        _ => Err(USAGE.into()),
    }
}

/// Runs all validators over TCP, takes the next leader offline and brings it back.
fn demo() -> Result<(), Box<dyn Error>> {
    create_keys(Path::new(KEYS_DIR))?;
    let mut nodes = Vec::new();
    for i in 0..VALIDATORS.len() {
        nodes.push(Some(start_node(i)?));
    }
    // A validator that missed blocks earlier catches up first.
    let mut height = nodes.iter().flatten().map(Node::block_count).max().unwrap_or(0);
    wait_for(&nodes, height)?;

    println!("\n--- All validators online");
    send_trade(500, 0)?;
    height += 1;
    wait_for(&nodes, height)?;

    let leader = (height % VALIDATORS.len() as u64) as usize;
    println!("\n--- {} goes offline just before its turn to lead", VALIDATORS[leader]);
    nodes[leader] = None;
    send_trade(750, (leader + 1) % VALIDATORS.len())?;
    height += 1;
    wait_for(&nodes, height)?;

    println!("\n--- {} comes back", VALIDATORS[leader]);
    nodes[leader] = Some(start_node(leader)?);
    wait_for(&nodes, height)?;

    println!("\nAll validators have {height} blocks");
    Ok(())
}

fn wait_for(nodes: &[Option<Node>], height: u64) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while nodes.iter().flatten().any(|n| n.block_count() < height) {
        if Instant::now() > deadline {
            return Err("the validators did not agree in time".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn start_node(index: usize) -> Result<Node, Box<dyn Error>> {
    let id = VALIDATORS[index];
    let keys = Path::new(KEYS_DIR);
    let addr = peer(index).addr;
    // Binding first also stops a second process from using the same data.
    let listener = TcpListener::bind(addr).map_err(|e| format!("{id} cannot use {addr}: {e}"))?;
    let peers = (0..VALIDATORS.len()).filter(|i| *i != index).map(peer).collect();
    let node = Node::start(
        MLDSA::load_private(keys, id)?,
        validator_set(keys)?,
        public_keys(keys, &GATEWAYS)?,
        listener,
        peers,
        &Path::new(BLOCKS_DIR).join(id),
        NodeConfig::default(),
    )?;
    Ok(node)
}

fn stress(trades: usize, mode: Mode) -> Result<(), Box<dyn Error>> {
    // Every run has its own keys, next to its data.
    let dir = std::env::current_dir()?
        .join("stress")
        .join(uuid::Uuid::new_v4().to_string());
    let keys = dir.join(KEYS_DIR);
    create_keys(&keys)?;
    let gateways = Gateways::load(&keys)?;
    let setup = stress::Setup {
        dir,
        validators: validator_set(&keys)?,
        peers: (0..VALIDATORS.len()).map(peer).collect(),
        gateway: gateways.seller.clone(),
        new_trade: Box::new(move |energy_wh| gateways.new_trade(energy_wh)),
    };
    stress::run(&setup, trades, mode)
}

/// Both gateways, for creating test trades. Real gateways would each have only
/// their own private key.
struct Gateways {
    seller: MLDSA,
    buyer: MLDSA,
}

impl Gateways {
    fn load(keys: &Path) -> Result<Self, KeyError> {
        Ok(Gateways {
            seller: MLDSA::load_private(keys, GATEWAYS[0])?,
            buyer: MLDSA::load_private(keys, GATEWAYS[1])?,
        })
    }

    /// A trade signed by both.
    fn new_trade(&self, energy_wh: u64) -> Transaction {
        let mut tx = Transaction::new(
            self.seller.public_key_id.clone(),
            self.buyer.public_key_id.clone(),
            energy_wh,
            &self.seller,
        );
        tx.buyer_signature = Some(self.buyer.sign(&tx.signing_data()));
        tx
    }
}

fn send_trade(energy_wh: u64, validator: usize) -> Result<(), Box<dyn Error>> {
    let keys = Path::new(KEYS_DIR);
    let gateways = Gateways::load(keys)?;
    let tx = gateways.new_trade(energy_wh);
    let peer = peer(validator);
    let timeout = Duration::from_secs(5);
    let ack = submit_transaction(&peer, &validator_set(keys)?, &tx, &gateways.seller, timeout)
        .map_err(|e| format!("{}: {e}", peer.id))?;
    match ack.reason {
        None => println!("Trade of {energy_wh} Wh accepted by {}", peer.id),
        Some(reason) => println!("Trade of {energy_wh} Wh rejected by {}: {reason}", peer.id),
    }
    Ok(())
}

fn create_keys(dir: &Path) -> Result<(), Box<dyn Error>> {
    for id in VALIDATORS.iter().chain(&GATEWAYS) {
        if !MLDSA::exists(dir, id) {
            MLDSA::create(dir, id)?;
            println!("Created key of {id} in {}", dir.display());
        }
    }
    Ok(())
}

fn public_keys(dir: &Path, ids: &[&str]) -> Result<Vec<MLDSA>, KeyError> {
    ids.iter().map(|id| MLDSA::load_public(dir, id)).collect()
}

fn validator_index(id: &str) -> Result<usize, String> {
    VALIDATORS
        .iter()
        .position(|v| *v == id)
        .ok_or_else(|| format!("unknown validator {id}, expected one of {VALIDATORS:?}"))
}

fn validator_set(keys: &Path) -> Result<ValidatorSet, Box<dyn Error>> {
    Ok(ValidatorSet::new(public_keys(keys, &VALIDATORS)?)?)
}

fn peer(index: usize) -> Peer {
    Peer {
        id: VALIDATORS[index].to_string(),
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, first_port() + index as u16)),
    }
}

fn first_port() -> u16 {
    std::env::var("PAKSHARE_FIRST_PORT")
        .ok()
        .and_then(|port| port.parse().ok())
        .unwrap_or(DEFAULT_FIRST_PORT)
}
