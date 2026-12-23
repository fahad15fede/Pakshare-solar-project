mod block;
mod blockchain;
mod crypto;
mod mempool;
mod storage;
mod transaction;
mod validator;

use std::error::Error;
use std::path::Path;

use crypto::{MLDSA, PostQuantumSignature};
use transaction::Transaction;
use validator::Validator;

const BLOCKS_DIR: &str = "blocks";

fn main() -> Result<(), Box<dyn Error>> {
    println!("Energy Validator v0.1");

    let gateway_a = MLDSA::new("Gateway_A".to_string());
    let gateway_b = MLDSA::new("Gateway_B".to_string());

    let mut validator = start_validator()?;

    let mut tx = Transaction::new(
        "Gateway_A".to_string(),
        "Gateway_B".to_string(),
        500,
        &gateway_a,
    );

    tx.buyer_signature = Some(gateway_b.sign(&tx.signing_data()));

    submit(&mut validator, "valid trade", tx.clone());
    submit(&mut validator, "same trade again", tx.clone());

    let mut tampered = Transaction::new(
        "Gateway_A".to_string(),
        "Gateway_B".to_string(),
        500,
        &gateway_a,
    );
    tampered.energy_wh = 5000;
    submit(&mut validator, "tampered trade", tampered);

    println!("Pending transactions: {}", validator.mempool.size());

    match validator.create_block()? {
        Some(block) => {
            println!(
                "Block {} created with {} transaction(s)",
                block.height,
                block.transactions.len()
            );
            println!("  previous hash: {}", block.previous_hash);
            println!("  merkle root:   {}", block.merkle_root);
            println!("  block hash:    {}", block.block_hash);
        }
        None => println!("Nothing to put in a block"),
    }

    println!("Restarting...");
    drop(validator);
    let mut validator = start_validator()?;
    submit(&mut validator, "first trade after restart", tx);

    Ok(())
}

fn start_validator() -> Result<Validator, Box<dyn Error>> {
    let mut validator = Validator::open(Path::new(BLOCKS_DIR))?;
    validator.register(MLDSA::new("Gateway_A".to_string()));
    validator.register(MLDSA::new("Gateway_B".to_string()));
    println!("Blocks loaded: {}", validator.chain.block_count());
    Ok(validator)
}

fn submit(validator: &mut Validator, label: &str, tx: Transaction) {
    match validator.submit(tx) {
        Ok(()) => println!("{label}: accepted"),
        Err(reason) => println!("{label}: rejected ({reason})"),
    }
}
