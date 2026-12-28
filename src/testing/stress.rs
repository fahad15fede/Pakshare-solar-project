//! Runs one group of four nodes, sends many direct trades, optionally kills
//! nodes at random, and checks that nothing was lost.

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

use crate::validator::consensus::{Commit, ValidatorSet};
use crate::crypto::MLDSA;
use crate::validator::server::{Peer, submit_transaction};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As fast as possible, without failures.
    Speed,
    /// Kill validators at random.
    Kill,
    /// Keep the second validator offline for this long.
    Outage(Duration),
}

impl Mode {
    /// How long sending is spread over, if it is.
    fn sending_time(self) -> Option<Duration> {
        match self {
            Mode::Speed => None,
            Mode::Kill => Some(KILL_RUN),
            // Goes on after the return, to see it take part again.
            Mode::Outage(outage) => Some(outage + Duration::from_secs(15)),
        }
    }
}

pub struct Setup {
    /// Holds everything this run creates. Must contain the keys.
    pub dir: PathBuf,
    pub validators: ValidatorSet,
    pub peers: Vec<Peer>,
    /// Signs the messages that carry trades.
    pub sender: MLDSA,
    pub new_trade: Box<dyn Fn(u64) -> Transaction + Sync>,
}

/// A node in its own process, killed when dropped.
pub struct Process {
    pub id: String,
    args: Vec<String>,
    env: Vec<(&'static str, &'static str)>,
    dir: PathBuf,
    child: Child,
    pub peak_ram_kb: u64,
}

fn spawn(id: &str, args: &[String], env: &[(&str, &str)], dir: &Path) -> Result<Child, Box<dyn Error>> {
    let log = fs::File::options()
        .create(true)
        .append(true)
        .open(dir.join(format!("{id}.log")))?;
    let child = Command::new(std::env::current_exe()?)
        .args(args)
        .envs(env.iter().copied())
        .current_dir(dir)
        .stdin(Stdio::null())
        .stderr(log.try_clone()?)
        .stdout(log)
        .spawn()?;
    Ok(child)
}

impl Process {
    /// Runs this program with the given arguments and logs to `<id>.log`.
    pub fn start(
        id: &str,
        args: &[&str],
        env: &[(&'static str, &'static str)],
        dir: &Path,
    ) -> Result<Self, Box<dyn Error>> {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let child = spawn(id, &args, env, dir)?;
        Ok(Process {
            id: id.to_string(),
            args,
            env: env.to_vec(),
            dir: dir.to_path_buf(),
            child,
            peak_ram_kb: 0,
        })
    }

    // Peak memory of the running process. Linux only; 0 elsewhere.
    pub fn record_ram(&mut self) {
        let status = fs::read_to_string(format!("/proc/{}/status", self.child.id()));
        let peak = status.ok().and_then(|text| {
            let line = text.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
            line.split_whitespace().next()?.parse().ok()
        });
        self.peak_ram_kb = self.peak_ram_kb.max(peak.unwrap_or(0));
    }

    /// Processor time used since the last start. Linux only; 0 elsewhere.
    pub fn cpu_time(&self) -> Duration {
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.child.id()));
        let ticks = stat.ok().and_then(|text| {
            let fields: Vec<&str> = text.rsplit_once(')')?.1.split_whitespace().collect();
            Some(fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?)
        });
        Duration::from_millis(ticks.unwrap_or(0) * 10)
    }

    pub fn is_running(&mut self) -> Result<bool, Box<dyn Error>> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn kill(&mut self) {
        self.record_ram();
        // On Unix this is SIGKILL, so the validator cannot clean up.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn restart(&mut self) -> Result<(), Box<dyn Error>> {
        self.child = spawn(&self.id, &self.args, &self.env, &self.dir)?;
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
        while let Some(commit) = read_json::<Commit>(&block_file(&self.dir, self.hashes.len()))? {
            self.hashes.push(commit.block.block_hash);
            let ids = commit.block.transactions.iter().map(|tx| tx.id().to_string());
            self.transaction_ids.extend(ids);
        }
        Ok(())
    }
}

fn block_file(dir: &Path, height: usize) -> PathBuf {
    dir.join(format!("block_{height}.json"))
}

pub fn run(setup: &Setup, trades: usize, mode: Mode) -> Result<(), Box<dyn Error>> {
    let dir = &setup.dir;
    println!("{trades} trades, mode: {mode:?}, data in {}", dir.display());

    let mut processes = Vec::new();
    let mut chains = Vec::new();
    for peer in &setup.peers {
        processes.push(Process::start(&peer.id, &["node", &peer.id], &[], dir)?);
        chains.push(ChainReader {
            dir: dir.join("data").join(&peer.id).join("chain"),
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
    let mut outage_report = None;

    let result = thread::scope(|scope| -> Result<Duration, Box<dyn Error>> {
        for sender in 0..SENDERS {
            let (accepted, next, sending, failed) = (&accepted, &next, &sending, &failed);
            scope.spawn(move || {
                while !failed.load(Ordering::Relaxed) {
                    let number = next.fetch_add(1, Ordering::Relaxed);
                    if number >= trades {
                        break;
                    }
                    if let Some(time) = mode.sending_time() {
                        let due = time.mul_f64(number as f64 / trades as f64);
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
            if let Mode::Outage(outage) = mode {
                outage_report = Some(take_offline(&mut processes[1], &mut chains, 1, setup, outage)?);
            }
            if mode == Mode::Kill {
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
    if mode != Mode::Speed {
        // The sending rate was limited, so trades/s would mean nothing.
        println!("  time:              {seconds:.1} s");
    } else {
        println!("  time:              {seconds:.1} s ({:.0} trades/s)", trades as f64 / seconds);
    }
    println!("  peak RAM:          {:.1} MB per validator", ram as f64 / 1024.0);
    println!("  disk:              {:.1} MB per validator ({} bytes per trade)", disk as f64 / 1e6, disk / trades.max(1) as u64);
    let mut led_again = true;
    if let Some(report) = outage_report {
        let log = fs::read(dir.join(format!("{}.log", processes[1].id)))?;
        let log = String::from_utf8_lossy(&log[report.log_length..]).into_owned();
        let turns = log.matches("leading round 0:").count();
        led_again = turns > 0;
        println!("  offline for:       {:.0} s", report.offline.as_secs_f64());
        println!("  own pending:       {} trade(s) when it went down", report.pending);
        println!("  missed blocks:     {}", report.missed_blocks);
        println!("  recovery time:     {:.2} s", report.recovery.as_secs_f64());
        println!("  led after return:  {turns} block(s)");
    }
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
    let complete = accepted.len() == trades && lost == 0 && duplicates == 0;
    if complete && identical && left_pending == 0 && led_again {
        fs::remove_dir_all(dir)?;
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
            submit_transaction(peer, &setup.validators, tx, &setup.sender, REQUEST_TIMEOUT);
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

struct OutageReport {
    offline: Duration,
    pending: usize,
    missed_blocks: usize,
    recovery: Duration,
    /// Size of its log on return, to tell what it did afterwards.
    log_length: usize,
}

fn take_offline(
    process: &mut Process,
    chains: &mut [ChainReader],
    index: usize,
    setup: &Setup,
    outage: Duration,
) -> Result<OutageReport, Box<dyn Error>> {
    thread::sleep(Duration::from_secs(2));
    process.kill();
    let start = Instant::now();
    chains[index].update()?;
    let blocks_before = chains[index].hashes.len();
    let pending = fs::read_dir(chains[index].dir.join("pending"))?.count();
    thread::sleep(outage);

    let log = process.dir.join(format!("{}.log", process.id));
    let log_length = fs::metadata(log)?.len() as usize;
    let offline = start.elapsed();
    let recovery = recover(process, chains, index, &setup.peers[index])?;
    let blocks_now = chains.iter().map(|c| c.hashes.len()).max().unwrap_or(0);
    Ok(OutageReport {
        offline,
        pending,
        missed_blocks: blocks_now - blocks_before,
        recovery,
        log_length,
    })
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

pub fn dir_size(dir: &Path) -> Result<u64, Box<dyn Error>> {
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let meta = entry?.metadata()?;
        if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

pub fn random(limit: usize) -> usize {
    (Uuid::new_v4().as_u128() % limit as u128) as usize
}

pub fn random_ms(from: usize, to: usize) -> Duration {
    Duration::from_millis((from + random(to - from)) as u64)
}
