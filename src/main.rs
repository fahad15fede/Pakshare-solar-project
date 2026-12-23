mod block;
mod blockchain;
mod consensus;
mod crypto;
mod mempool;
mod storage;
mod transaction;
mod validator;

use std::error::Error;
use std::path::Path;

use consensus::{LocalNetwork, Round, ValidatorSet};
use crypto::{MLDSA, PostQuantumSignature};
use transaction::Transaction;

const BLOCKS_DIR: &str = "blocks";
const VALIDATORS: [&str; 4] = ["Validator_A", "Validator_B", "Validator_C", "Validator_D"];

fn main() -> Result<(), Box<dyn Error>> {
    println!("Energy Validator v0.1");

    let seller = MLDSA::new("Gateway_A".to_string());
    let buyer = MLDSA::new("Gateway_B".to_string());

    let mut network = start_network()?;

    let offer = new_offer(&seller, &buyer, 500);
    submit(&mut network, "offer without buyer signature", &offer);

    let mut last_trade = offer;
    for energy_wh in [500, 750, 1000, 1250] {
        let mut trade = new_offer(&seller, &buyer, energy_wh);
        trade.buyer_signature = Some(buyer.sign(&trade.signing_data()));
        submit(&mut network, &format!("trade of {energy_wh} Wh"), &trade);

        match network.run_round() {
            Some(round) => print_round(&round),
            None => println!("  nothing to propose"),
        }
        last_trade = trade;
    }

    println!("Restarting...");
    drop(network);
    let mut network = start_network()?;
    submit(&mut network, "last trade again", &last_trade);

    Ok(())
}

fn start_network() -> Result<LocalNetwork, Box<dyn Error>> {
    let validators = ValidatorSet::new(VALIDATORS.map(String::from).to_vec())?;
    let mut network = LocalNetwork::open(validators, Path::new(BLOCKS_DIR))?;
    network.register_gateway(MLDSA::new("Gateway_A".to_string()));
    network.register_gateway(MLDSA::new("Gateway_B".to_string()));
    println!("Blocks loaded: {}", network.block_count());
    Ok(network)
}

fn new_offer(seller: &MLDSA, buyer: &MLDSA, energy_wh: u64) -> Transaction {
    Transaction::new(
        seller.public_key_id.clone(),
        buyer.public_key_id.clone(),
        energy_wh,
        seller,
    )
}

fn submit(network: &mut LocalNetwork, label: &str, tx: &Transaction) {
    match network.submit(tx) {
        Ok(()) => println!("{label}: accepted"),
        Err(reason) => println!("{label}: rejected ({reason})"),
    }
}

fn print_round(round: &Round) {
    let approvals = round.votes.iter().filter(|v| v.result.is_ok()).count();
    println!(
        "  block {} proposed by {}: {approvals}/{} approved -> {}",
        round.proposal.block.height,
        round.proposal.leader_id,
        round.votes.len(),
        if round.approved { "accepted" } else { "rejected" }
    );
    for vote in &round.votes {
        if let Err(reason) = &vote.result {
            println!("    {} voted no: {reason}", vote.validator_id);
        }
    }
    for (id, error) in &round.failed_commits {
        println!("    {id} could not add the block: {error}");
    }
}
