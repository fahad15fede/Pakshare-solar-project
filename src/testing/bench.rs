//! Measures what a node needs at a steady rate of trades. Every node sells and
//! buys at that rate.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::testing::stress::Process;
use crate::{Site, size};

const TRADE_WH: u64 = 100;
const WARM_UP: Duration = Duration::from_secs(5);
/// How much energy to have ready, in seconds of trading.
const RESERVE: f64 = 4.0;
const FEEDERS: usize = 8;

/// Totals of all nodes at one moment.
struct Totals {
    time: Instant,
    trades: u64,
    blocks: u64,
    cpu: Duration,
    sent: u64,
    chain_bytes: u64,
    trade_bytes: u64,
}

fn totals(site: &Site, processes: &[Process], group_size: usize) -> Result<Totals, Box<dyn Error>> {
    let mut totals = Totals {
        time: Instant::now(),
        trades: 0,
        blocks: 0,
        cpu: processes.iter().map(Process::cpu_time).sum(),
        sent: 0,
        chain_bytes: 0,
        trade_bytes: 0,
    };
    for (i, id) in site.ids().iter().enumerate() {
        totals.sent += site.status(id)?.sent_bytes;
        totals.chain_bytes += tree_size(&site.node_dir(id).join("chain"))?;
        totals.trade_bytes += tree_size(&site.node_dir(id).join("energy"))?;
        if i % group_size == 0 {
            let chain = site.chain(id)?;
            totals.trades += chain.state.total_energy_wh / TRADE_WH;
            totals.blocks += chain.block_count;
        }
    }
    Ok(totals)
}

fn tree_size(dir: &Path) -> Result<u64, Box<dyn Error>> {
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // A node may delete files at any time.
        let Ok(meta) = entry.metadata() else { continue };
        total += if meta.is_dir() { tree_size(&entry.path())? } else { meta.len() };
    }
    Ok(total)
}

pub fn run(groups: usize, group_size: usize, rate: u64, time: Duration) -> Result<(), Box<dyn Error>> {
    if group_size < 2 || rate == 0 || time.is_zero() {
        return Err("groups of at least 2 nodes, a rate and a time are needed".into());
    }
    let site = Site::temporary(groups, group_size)?;
    let result = measure(&site, groups, group_size, rate, time);
    let _ = fs::remove_dir_all(&site.base);
    result
}

fn measure(
    site: &Site,
    groups: usize,
    group_size: usize,
    rate: u64,
    time: Duration,
) -> Result<(), Box<dyn Error>> {
    let ids = site.ids();
    let count = ids.len() as f64;
    println!(
        "{groups} group(s) of {group_size} nodes, wanted: {rate} trades/s per node, {} in total",
        rate * ids.len() as u64
    );
    let mut processes = Vec::new();
    for id in &ids {
        processes.push(Process::start(id, &["node", id], &[], &site.base)?);
    }
    let start = Instant::now();
    for id in &ids {
        while site.status(id).is_err() {
            if start.elapsed() > Duration::from_secs(30) {
                return Err(format!("{id} did not start").into());
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    let start = Instant::now();
    let mut given = 0;
    let mut first: Option<Totals> = None;
    while start.elapsed() < WARM_UP + time {
        if first.is_none() && start.elapsed() >= WARM_UP {
            first = Some(totals(site, &processes, group_size)?);
        }
        let due = ((start.elapsed().as_secs_f64() + RESERVE) * rate as f64) as u64;
        if due > given {
            let energy = (due - given) * TRADE_WH;
            let feed = |ids: &[String]| -> Result<(), String> {
                for id in ids {
                    site.send_reading(id, 0, energy).map_err(|e| e.to_string())?;
                    // Readings need different times.
                    thread::sleep(Duration::from_millis(2));
                    site.send_reading(id, energy, 0).map_err(|e| e.to_string())?;
                }
                Ok(())
            };
            thread::scope(|scope| {
                let parts = ids.chunks(ids.len().div_ceil(FEEDERS));
                let feeders: Vec<_> = parts.map(|part| scope.spawn(|| feed(part))).collect();
                let results = feeders.into_iter().map(|feeder| feeder.join());
                results.map(|r| r.unwrap_or_else(|_| Err("feeder crashed".to_string()))).collect::<Result<Vec<()>, _>>()
            })?;
            given = due;
        }
        thread::sleep(Duration::from_millis(500));
    }
    let first = first.ok_or("too short")?;
    let last = totals(site, &processes, group_size)?;

    let seconds = (last.time - first.time).as_secs_f64();
    let trades = (last.trades - first.trades) as f64;
    let per_node = |total: u64| (total as f64 / count / seconds) as u64;
    let cpu = (last.cpu - first.cpu).as_secs_f64();
    println!("  confirmed:         {:.0} trades/s, {:.1} per node", trades / seconds, trades / seconds / count);
    println!("  blocks:            {:.2} per second and group", (last.blocks - first.blocks) as f64 / groups as f64 / seconds);
    println!(
        "  processor:         {:.0}% of one core per node, {:.2} ms per trade in all nodes together",
        cpu / seconds / count * 100.0,
        cpu * 1000.0 / trades.max(1.0)
    );
    processes.iter_mut().for_each(Process::record_ram);
    let ram = processes.iter().map(|p| p.peak_ram_kb).max().unwrap_or(0) as f64 / 1024.0;
    println!("  peak RAM:          {ram:.0} MB per node");
    println!("  sent:              {}/s per node over the internet", size(per_node(last.sent - first.sent)));
    println!(
        "  storage growth:    {}/s for the chain and {}/s for own trades, per node",
        size(per_node(last.chain_bytes.saturating_sub(first.chain_bytes))),
        size(per_node(last.trade_bytes.saturating_sub(first.trade_bytes)))
    );
    Ok(())
}
