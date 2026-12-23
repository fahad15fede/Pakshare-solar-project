//! Runs four validator processes, sends many trades, optionally kills
//! validators at random, and checks that nothing was lost.

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::block::Block;
use crate::consensus::ValidatorSet;
use crate::crypto::MLDSA;
use crate::node::{Peer, submit_transaction};
use crate::storage::read_json;
use crate::transaction::Transaction;
use crate::validator::ValidationError;

const SENDERS: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Give up if no validator adds a block for this long.
const STALL_LIMIT: Duration = Duration::from_secs(30);
/// With kills, trades are spread over this long so that many kills happen.
const KILL_RUN: Duration = Duration::from_secs(40);
const POLL: Duration = Duration::from_millis(20);

pub struct Setup {
    pub validators: ValidatorSet,
    pub peers: Vec<Peer>,
    /// Signs the messages that carry trades.
    pub gateway: MLDSA,
    pub new_trade: fn(u64) -> Transaction,
}

struct Process {
    id: String,
    dir: PathBuf,
    child: Child,
    peak_ram_kb: u64,
}

fn spawn(id: &str, dir: &Path) -> Result<Child, Box<dyn Error>> {
    let log = fs::File::options()
        .create(true)
        .append(true)
        .open(dir.join(format!("{id}.log")))?;
    let child = Command::new(std::env::current_exe()?)
        .args(["node", id])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(log.try_clone()?)
        .stdout(log)
        .spawn()?;
    Ok(child)
}

impl Process {
    fn start(id: &str, dir: &Path) -> Result<Self, Box<dyn Error>> {
        let child = spawn(id, dir)?;
        Ok(Process {
            id: id.to_string(),
            dir: dir.to_path_buf(),
            child,
            peak_ram_kb: 0,
        })
    }

    // Peak memory of the running process. Linux only; 0 elsewhere.
    fn record_ram(&mut self) {
        let status = fs::read_to_string(format!("/proc/{}/status", self.child.id()));
        let peak = status.ok().and_then(|text| {
            let line = text.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
            line.split_whitespace().next()?.parse().ok()
        });
        self.peak_ram_kb = self.peak_ram_kb.max(peak.unwrap_or(0));
    }

    fn kill(&mut self) {
        self.record_ram();
        // On Unix this is SIGKILL, so the validator cannot clean up.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn restart(&mut self) -> Result<(), Box<dyn Error>> {
        self.child = spawn(&self.id, &self.dir)?;
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Follows one validator's chain through its block files.
#[derive(Default)]
struct ChainReader {
    dir: PathBuf,
    hashes: Vec<String>,
    transaction_ids: Vec<String>,
}

impl ChainReader {
    fn update(&mut self) -> Result<(), Box<dyn Error>> {
        while let Some(block) = read_json::<Block>(&block_file(&self.dir, self.hashes.len()))? {
            self.hashes.push(block.block_hash);
            self.transaction_ids.extend(block.transactions.into_iter().map(|tx| tx.id));
        }
        Ok(())
    }
}

fn block_file(dir: &Path, height: usize) -> PathBuf {
    dir.join(format!("block_{height}.json"))
}

pub fn run(setup: &Setup, trades: usize, kill: bool) -> Result<(), Box<dyn Error>> {
    let dir = std::env::current_dir()?.join("stress").join(Uuid::new_v4().to_string());
    fs::create_dir_all(&dir)?;
    println!("{trades} trades, random kills: {kill}, data in {}", dir.display());

    let mut processes = Vec::new();
    let mut chains = Vec::new();
    for peer in &setup.peers {
        processes.push(Process::start(&peer.id, &dir)?);
        chains.push(ChainReader {
            dir: dir.join("blocks").join(&peer.id),
            ..ChainReader::default()
        });
    }
    thread::sleep(Duration::from_millis(500));
    for process in &mut processes {
        if process.child.try_wait()?.is_some() {
            return Err(format!("{} did not start, see its log in {}", process.id, dir.display()).into());
        }
    }

    let start = Instant::now();
    let accepted = Mutex::new(Vec::new());
    let sending = AtomicUsize::new(SENDERS);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let mut recoveries = Vec::new();
    let mut kills = 0;
    let mut full_stops = 0;

    let result = thread::scope(|scope| -> Result<Duration, Box<dyn Error>> {
        for sender in 0..SENDERS {
            let (accepted, next, sending, failed) = (&accepted, &next, &sending, &failed);
            scope.spawn(move || {
                while !failed.load(Ordering::Relaxed) {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    if number >= trades {
                        break;
                    }
                    if kill {
                        let due = KILL_RUN.mul_f64(number as f64 / trades as f64);
                        thread::sleep(due.saturating_sub(start.elapsed()));
                    }
                    let tx = (setup.new_trade)(number as u64 + 1);
                    if send_until_accepted(setup, &tx, sender + number, failed) {
                        accepted.lock().expect("a sender crashed").push(tx.id);
                    }
                }
                sending.fetch_sub(1, Ordering::Relaxed);
            });
        }

        let outcome = (|| {
            if kill {
                while sending.load(Ordering::Relaxed) > 0 {
                    thread::sleep(random_ms(100, 600));
                    kills += 1;
                    if kills % 4 == 0 {
                        // Like a power cut: no other validator can help out.
                        full_stops += 1;
                        for process in &mut processes {
                            process.kill();
                        }
                        for process in &mut processes {
                            process.restart()?;
                        }
                        continue;
                    }
                    // Alternate between the next leader and any validator.
                    let victim = if kills % 2 == 0 {
                        for chain in &mut chains {
                            chain.update()?;
                        }
                        let height = chains.iter().map(|c| c.hashes.len()).max().unwrap_or(0);
                        height % processes.len()
                    } else {
                        random(processes.len())
                    };
                    processes[victim].kill();
                    thread::sleep(random_ms(0, 1500));
                    recoveries.push(recover(
                        &mut processes[victim],
                        &mut chains,
                        victim,
                        &setup.peers[victim],
                    )?);
                }
            }
            wait_for_all(&mut chains, trades, &sending)?;
            Ok(start.elapsed())
        })();
        // Lets the senders finish if we stopped early.
        failed.store(outcome.is_err(), Ordering::Relaxed);
        outcome
    });
    for process in &mut processes {
        process.record_ram();
    }
    let elapsed = result.map_err(|e| format!("{e}; data kept in {}", dir.display()))?;

    // Give the last removals of pending files a moment.
    thread::sleep(Duration::from_millis(500));
    let accepted = accepted.into_inner()?;
    let committed: HashSet<&String> = chains[0].transaction_ids.iter().collect();
    let lost = accepted.iter().filter(|id| !committed.contains(id)).count();
    let duplicates = chains[0].transaction_ids.len() - committed.len();
    let identical = chains.iter().all(|c| c.hashes == chains[0].hashes);
    let mut left_pending = 0;
    let mut disk = 0;
    for chain in &chains {
        left_pending += fs::read_dir(chain.dir.join("pending"))?.count();
        disk = disk.max(dir_size(&chain.dir)?);
    }
    let ram = processes.iter().map(|p| p.peak_ram_kb).max().unwrap_or(0);

    println!("  accepted trades:   {}", accepted.len());
    println!("  lost trades:       {lost}");
    println!("  duplicate trades:  {duplicates}");
    println!("  identical chains:  {identical} ({} blocks)", chains[0].hashes.len());
    println!("  left pending:      {left_pending}");
    let seconds = elapsed.as_secs_f64();
    if kill {
        // The sending rate was limited, so trades/s would mean nothing.
        println!("  time:              {seconds:.1} s");
    } else {
        println!("  time:              {seconds:.1} s ({:.0} trades/s)", trades as f64 / seconds);
    }
    println!("  peak RAM:          {:.1} MB per validator", ram as f64 / 1024.0);
    println!("  disk:              {:.1} MB per validator ({} bytes per trade)", disk as f64 / 1e6, disk / trades.max(1) as u64);
    if !recoveries.is_empty() {
        recoveries.sort();
        println!("  kills:             {kills} ({full_stops} of them all validators at once)");
        println!(
            "  recovery time:     median {:.2} s, longest {:.2} s",
            recoveries[recoveries.len() / 2].as_secs_f64(),
            recoveries[recoveries.len() - 1].as_secs_f64()
        );
    }

    drop(processes);
    if accepted.len() == trades && lost == 0 && duplicates == 0 && identical && left_pending == 0 {
        fs::remove_dir_all(&dir)?;
        println!("PASSED");
        Ok(())
    } else {
        Err(format!("FAILED, data kept in {}", dir.display()).into())
    }
}

// Keeps offering a trade to one validator after another until one has it.
fn send_until_accepted(
    setup: &Setup,
    tx: &Transaction,
    first: usize,
    failed: &AtomicBool,
) -> bool {
    for attempt in 0.. {
        if failed.load(Ordering::Relaxed) {
            break;
        }
        let peer = &setup.peers[(first + attempt) % setup.peers.len()];
        let reply =
            submit_transaction(peer, &setup.validators, tx, &setup.gateway, REQUEST_TIMEOUT);
        match reply {
            Ok(ack) if ack.accepted => return true,
            // An earlier attempt got through, but its answer was lost.
            Ok(ack) if ack.reason == Some(ValidationError::DuplicateTransaction.to_string()) => {
                return true;
            }
            _ => thread::sleep(POLL),
        }
    }
    false
}

// Restarts a validator and returns how long it takes to answer connections and
// reach the height the others had at that moment.
fn recover(
    process: &mut Process,
    chains: &mut [ChainReader],
    index: usize,
    peer: &Peer,
) -> Result<Duration, Box<dyn Error>> {
    for chain in chains.iter_mut() {
        chain.update()?;
    }
    let target = chains.iter().map(|c| c.hashes.len()).max().unwrap_or(0);
    let start = Instant::now();
    process.restart()?;
    // Checks for the target block alone, which is quicker than reading all.
    loop {
        let caught_up =
            target == 0 || block_file(&chains[index].dir, target - 1).try_exists()?;
        if caught_up && TcpStream::connect_timeout(&peer.addr, POLL).is_ok() {
            return Ok(start.elapsed());
        }
        if process.child.try_wait()?.is_some() {
            return Err(format!("{} stopped after its restart", process.id).into());
        }
        if start.elapsed() > STALL_LIMIT {
            return Err(format!("{} did not catch up", process.id).into());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

// Waits until everything was sent and is in every chain, or nothing moves.
fn wait_for_all(
    chains: &mut [ChainReader],
    trades: usize,
    sending: &AtomicUsize,
) -> Result<(), Box<dyn Error>> {
    let mut last_change = Instant::now();
    let mut last_total = 0;
    loop {
        for chain in chains.iter_mut() {
            chain.update()?;
        }
        let counts: Vec<usize> = chains.iter().map(|c| c.transaction_ids.len()).collect();
        if sending.load(Ordering::Relaxed) == 0 && counts.iter().all(|c| *c >= trades) {
            return Ok(());
        }
        let total = counts.iter().sum();
        if total != last_total {
            last_total = total;
            last_change = Instant::now();
        }
        if last_change.elapsed() > STALL_LIMIT {
            return Err(format!("FAILED: chains hold {counts:?} of {trades} trades").into());
        }
        thread::sleep(POLL);
    }
}

fn dir_size(dir: &Path) -> Result<u64, Box<dyn Error>> {
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let meta = entry?.metadata()?;
        if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

fn random(limit: usize) -> usize {
    (Uuid::new_v4().as_u128() % limit as u128) as usize
}

fn random_ms(from: usize, to: usize) -> Duration {
    Duration::from_millis((from + random(to - from)) as u64)
}
