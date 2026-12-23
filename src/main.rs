mod block;
mod blockchain;
mod consensus;
mod crypto;
mod mempool;
mod network;
mod node;
mod storage;
mod transaction;
mod validator;

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use consensus::ValidatorSet;
use crypto::{MLDSA, PostQuantumSignature};
use node::{Node, NodeConfig, Peer, submit_transaction};
use transaction::Transaction;

const BLOCKS_DIR: &str = "blocks";
const VALIDATORS: [&str; 4] = ["Validator_A", "Validator_B", "Validator_C", "Validator_D"];
const GATEWAYS: [&str; 2] = ["Gateway_A", "Gateway_B"];
// Validators listen on this port and the ones after it, on this machine only.
const FIRST_PORT: u16 = 7001;

const USAGE: &str = "Usage:
  Pakshare-solar                         run a demo with all four validators
  Pakshare-solar node <validator>        run one validator, e.g. Validator_A
  Pakshare-solar trade <Wh> [validator]  send a trade from Gateway_A to Gateway_B";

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
        ["node", id] => {
            start_node(validator_index(id)?)?.wait();
            Ok(())
        }
        ["trade", energy_wh] => send_trade(energy_wh.parse()?, 0),
        ["trade", energy_wh, id] => send_trade(energy_wh.parse()?, validator_index(id)?),
        _ => Err(USAGE.into()),
    }
}

/// Runs all validators over TCP, takes the next leader offline and brings it back.
fn demo() -> Result<(), Box<dyn Error>> {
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
    let addr = peer(index).addr;
    // Binding first also stops a second process from using the same data.
    let listener = TcpListener::bind(addr).map_err(|e| format!("{id} cannot use {addr}: {e}"))?;
    let peers = (0..VALIDATORS.len()).filter(|i| *i != index).map(peer).collect();
    let node = Node::start(
        key(id),
        validator_set()?,
        GATEWAYS.map(key).to_vec(),
        listener,
        peers,
        &Path::new(BLOCKS_DIR).join(id),
        NodeConfig::default(),
    )?;
    Ok(node)
}

fn send_trade(energy_wh: u64, validator: usize) -> Result<(), Box<dyn Error>> {
    let [seller, buyer] = GATEWAYS.map(key);
    let mut tx = Transaction::new(
        seller.public_key_id.clone(),
        buyer.public_key_id.clone(),
        energy_wh,
        &seller,
    );
    tx.buyer_signature = Some(buyer.sign(&tx.signing_data()));

    let peer = peer(validator);
    let timeout = Duration::from_secs(5);
    let ack = submit_transaction(&peer, &validator_set()?, &tx, &seller, timeout)
        .map_err(|e| format!("{}: {e}", peer.id))?;
    match ack.reason {
        None => println!("Trade of {energy_wh} Wh accepted by {}", peer.id),
        Some(reason) => println!("Trade of {energy_wh} Wh rejected by {}: {reason}", peer.id),
    }
    Ok(())
}

fn validator_index(id: &str) -> Result<usize, String> {
    VALIDATORS
        .iter()
        .position(|v| *v == id)
        .ok_or_else(|| format!("unknown validator {id}, expected one of {VALIDATORS:?}"))
}

fn validator_set() -> Result<ValidatorSet, consensus::ValidatorSetError> {
    ValidatorSet::new(VALIDATORS.map(key).to_vec())
}

fn peer(index: usize) -> Peer {
    Peer {
        id: VALIDATORS[index].to_string(),
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, FIRST_PORT + index as u16)),
    }
}

fn key(id: &str) -> MLDSA {
    MLDSA::new(id.to_string())
}
