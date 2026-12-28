//! Runs groups of nodes, lets half of the nodes sell to the other half,
//! optionally kills some of them at random, and checks that all energy is
//! accounted for.

use std::error::Error;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use crate::energy::archive::{find_proof, provable_trades};
use crate::energy::{ALREADY_RECORDED, Reading};
use crate::settlement::MAX_RECORD_WH;
use crate::testing::stress::{Process, random, random_ms};
use crate::validator::now_ms;
use crate::{Site, is_valid_proof};

const TRADE_WH: u64 = 100;
/// Give up if nothing changes for this long.
const STALL_LIMIT: Duration = Duration::from_secs(60);
/// With kills, energy is generated over this time.
const KILL_RUN: Duration = Duration::from_secs(40);
/// Short hours and days, so that all of it happens within the test.
const SETTINGS: [(&str, &str); 5] = [
    ("ELECTRO_SHARE_HOUR_SECONDS", "4"),
    ("ELECTRO_SHARE_HOURS_PER_DAY", "2"),
    ("ELECTRO_SHARE_KEEP_SECONDS", "12"),
    ("ELECTRO_SHARE_SETTLEMENT_SECONDS", "3"),
    ("ELECTRO_SHARE_CHECK_SECONDS", "1"),
];

// Asks until there is an answer, since the process may just be restarting.
fn persist<T>(mut ask: impl FnMut() -> Result<T, Box<dyn Error>>) -> Result<T, Box<dyn Error>> {
    let start = Instant::now();
    loop {
        match ask() {
            Err(_) if start.elapsed() < STALL_LIMIT => thread::sleep(Duration::from_millis(50)),
            result => return result,
        }
    }
}

fn read_inverter(site: &Site, index: usize, id: &str, energy_wh: u64) -> Result<(), Box<dyn Error>> {
    let sells = index.is_multiple_of(2);
    let reading = Reading {
        time: now_ms(),
        generated_wh: if sells { energy_wh } else { 0 },
        used_wh: if sells { 0 } else { energy_wh },
    };
    persist(|| match site.repeat_reading(id, &reading) {
        // An earlier attempt got through, but its answer was lost.
        Err(e) if e.to_string().contains(ALREADY_RECORDED) => Ok(()),
        result => result,
    })
}

pub fn run(groups: usize, size: usize, trades_each: u64, kill: bool) -> Result<(), Box<dyn Error>> {
    let site = Site::temporary(groups, size)?;
    let result = simulate(&site, groups, size, trades_each, kill);
    match &result {
        Ok(()) => fs::remove_dir_all(&site.base)?,
        Err(_) => println!("data kept in {}", site.base.display()),
    }
    result
}

fn simulate(
    site: &Site,
    groups: usize,
    size: usize,
    trades_each: u64,
    kill: bool,
) -> Result<(), Box<dyn Error>> {
    // In larger groups not all are joined by cables, and a seller could be left
    // without a buyer.
    if ![2, 4].contains(&size) || trades_each == 0 {
        return Err("groups of 2 or 4 nodes and at least 1 trade each are needed".into());
    }
    let energy_each = trades_each.checked_mul(TRADE_WH).filter(|wh| *wh <= MAX_RECORD_WH);
    let energy_each = energy_each.ok_or("too many trades")?;
    let group_energy = energy_each * size as u64 / 2;
    let ids = site.ids();
    let trades = trades_each * ids.len() as u64 / 2;
    println!("{groups} group(s) of {size} nodes, {trades} trades of {TRADE_WH} Wh");

    let mut processes = Vec::new();
    for id in &ids {
        processes.push(Process::start(id, &["node", id], &SETTINGS, &site.base)?);
    }
    for id in &ids {
        persist(|| site.status(id))?;
    }
    for process in &mut processes {
        if !process.is_running()? {
            return Err(format!("{} did not start, see its log", process.id).into());
        }
    }

    let start = Instant::now();
    let mut kills = 0;
    if kill {
        const PARTS: u64 = 10;
        for part in 0..PARTS {
            for (i, id) in ids.iter().enumerate() {
                let trades = trades_each * (part + 1) / PARTS - trades_each * part / PARTS;
                if trades > 0 {
                    read_inverter(site, i, id, trades * TRADE_WH)?;
                }
            }
            while start.elapsed() < KILL_RUN.mul_f64((part + 1) as f64 / PARTS as f64) {
                thread::sleep(random_ms(50, 600));
                kills += 1;
                if kills % 10 == 0 {
                    // Like a power cut everywhere.
                    processes.iter_mut().for_each(Process::kill);
                    for process in &mut processes {
                        process.restart()?;
                    }
                    continue;
                }
                let victim = random(processes.len());
                processes[victim].kill();
                thread::sleep(random_ms(0, 500));
                processes[victim].restart()?;
            }
        }
    } else {
        for (i, id) in ids.iter().enumerate() {
            read_inverter(site, i, id, energy_each)?;
        }
    }

    // One node of every group stands for it, all are compared at the end.
    let firsts: Vec<&String> = ids.iter().step_by(size).collect();
    let mut last = (0, Instant::now());
    loop {
        let mut total = 0;
        for id in &firsts {
            total += persist(|| site.chain(id))?.state.total_energy_wh;
        }
        if total >= group_energy * groups as u64 {
            break;
        }
        if total != last.0 {
            last = (total, Instant::now());
        }
        if last.1.elapsed() > STALL_LIMIT {
            return Err(format!("FAILED: only {total} Wh settled").into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    let elapsed = start.elapsed();

    // Until every settlement is proven, all blocks but the last ones are
    // pruned, and every group knows of the last day of all others.
    loop {
        let mut left = Vec::new();
        for id in &ids {
            let status = persist(|| site.status(id))?;
            let chain = persist(|| site.chain(id))?;
            let kept = chain.block_count - chain.oldest_block;
            let waiting = status.energy.waiting_settlements;
            if waiting > 0 || kept > 3 || status.groups.len() + 1 < groups {
                left.push(format!("{id}: {waiting} unproven, {kept} blocks, {} groups", status.groups.len()));
            }
        }
        if left.is_empty() {
            break;
        }
        if start.elapsed() > elapsed + STALL_LIMIT {
            return Err(format!("FAILED:\n  {}", left.join("\n  ")).into());
        }
        thread::sleep(Duration::from_millis(200));
    }
    thread::sleep(Duration::from_secs(1));

    let mut problems = Vec::new();
    let mut proven = 0;
    for (i, id) in ids.iter().enumerate() {
        let chain = site.chain(id)?;
        let first = site.chain(&ids[i / size * size])?;
        if (&chain.tip_hash, &chain.state) != (&first.tip_hash, &first.state) {
            problems.push(format!("{id} has another chain than its group"));
        }
        if chain.state.total_energy_wh != group_energy {
            problems.push(format!("{id}: {} Wh in the chain", chain.state.total_energy_wh));
        }
        let energy = site.status(id)?.energy;
        let left = energy.available_wh
            + energy.needed_wh
            + energy.reserved_wh
            + energy.unsettled_sold_wh
            + energy.unsettled_bought_wh;
        let balance = chain.state.balances.get(id).cloned().unwrap_or_default();
        let settled = balance.sold_wh + balance.bought_wh;
        if left != 0 || settled != energy_each {
            problems.push(format!("{id}: {settled} Wh settled, {left} Wh left"));
        }
        // Every trade is proven without the blocks, which are pruned.
        let dir = site.node_dir(id).join("energy");
        let provable = provable_trades(&dir)?;
        if provable.len() as u64 != trades_each {
            problems.push(format!("{id} can prove {} trades", provable.len()));
        }
        for trade in provable.iter().step_by((provable.len() / 3).max(1)) {
            match find_proof(&dir, trade)? {
                Some(proof) if is_valid_proof(site, &proof)? => proven += 1,
                _ => problems.push(format!("invalid proof of trade {trade}")),
            }
        }
    }

    processes.iter_mut().for_each(Process::record_ram);
    let ram = processes.iter().map(|p| p.peak_ram_kb).max().unwrap_or(0) as f64 / 1024.0;
    println!("  settled:           {} Wh", group_energy * groups as u64);
    println!("  checked proofs:    {proven}");
    println!("  time:              {:.1} s", elapsed.as_secs_f64());
    if kill {
        println!("  kills:             {kills} ({} of them everything at once)", kills / 10);
    }
    println!("  peak RAM:          {ram:.1} MB per node");
    if !problems.is_empty() {
        return Err(format!("FAILED:\n  {}", problems.join("\n  ")).into());
    }
    println!("PASSED");
    Ok(())
}
