//! The settlements of this node, with everything needed to prove their trades.
//!
//! New settlements are kept in small batches in `waiting` until they are in the
//! chain and their hour is over. Then the signatures are not needed any more,
//! because the votes of the validators prove the hour. All settlements of an hour
//! go into one file in `proven`. So there are never many files, and flash
//! storage is not worn out by many small writes.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::merkle::{self, Step, Tree};
use crate::settlement::{ChainProof, Settlement, SignedHour, TradeProof, trade_hashes};
use crate::storage::{StorageError, io_error, read_json, write_json};
use crate::transaction::Transaction;
use crate::validator::block::{Block, BlockHeader, record_hashes};

/// A settlement signed by both, with its trades. Both nodes signed the Merkle
/// root of the trades, so the signatures of the trades are not kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settled {
    pub settlement: Settlement,
    pub trades: Vec<Transaction>,
}

/// A line in `proven`, after a first line with the `SignedHour`.
#[derive(Serialize, Deserialize)]
struct Proven {
    settlement: Settlement,
    trades: Vec<Transaction>,
    record_path: Vec<Step>,
    header: BlockHeader,
    block_path: Vec<Step>,
}

/// A file in `proven`: `<end of the hour>-<number>-<settlements>.jsonl`.
struct ProvenFile {
    end: u64,
    number: u64,
    count: usize,
    path: PathBuf,
}

pub struct Archive {
    waiting_dir: PathBuf,
    proven_dir: PathBuf,
    /// The settlement IDs in each batch, oldest first.
    waiting: BTreeMap<u64, Vec<String>>,
}

fn proven_dir(dir: &Path) -> PathBuf {
    dir.join("proven")
}

fn proven_files(dir: &Path) -> Result<Vec<ProvenFile>, StorageError> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_error(dir))? {
        let path = entry.map_err(io_error(dir))?.path();
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        let parts: Vec<&str> = name.strip_suffix(".jsonl").unwrap_or_default().split('-').collect();
        if let [end, number, count] = parts[..]
            && let (Ok(end), Ok(number), Ok(count)) = (end.parse(), number.parse(), count.parse())
        {
            files.push(ProvenFile { end, number, count, path });
        }
    }
    files.sort_by_key(|file| (file.end, file.number));
    Ok(files)
}

impl Archive {
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        let (waiting_dir, proven_dir) = (dir.join("waiting"), proven_dir(dir));
        let mut archive = Archive { waiting_dir, proven_dir, waiting: BTreeMap::new() };
        let mut batches = Vec::new();
        for dir in [&archive.waiting_dir, &archive.proven_dir] {
            fs::create_dir_all(dir).map_err(io_error(dir))?;
            for entry in fs::read_dir(dir).map_err(io_error(dir))? {
                let name = entry.map_err(io_error(dir))?.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.ends_with(".tmp") {
                    // Writing was cut short.
                    let _ = fs::remove_file(dir.join(name));
                }
                let number = name.strip_prefix("batch_").and_then(|n| n.strip_suffix(".json"));
                batches.extend(number.and_then(|number| number.parse::<u64>().ok()));
            }
        }
        for number in batches {
            let settled = archive.load_batch(number)?;
            archive.waiting.insert(number, ids(&settled));
        }
        Ok(archive)
    }

    fn batch_path(&self, number: u64) -> PathBuf {
        self.waiting_dir.join(format!("batch_{number}.json"))
    }

    /// Saves a batch, or replaces it by one that contains at least the same.
    pub fn save_batch(&mut self, number: u64, settled: &[Settled]) -> Result<(), StorageError> {
        write_json(&self.batch_path(number), &settled)?;
        self.waiting.insert(number, ids(settled));
        Ok(())
    }

    pub fn load_batch(&self, number: u64) -> Result<Vec<Settled>, StorageError> {
        Ok(read_json(&self.batch_path(number))?.unwrap_or_default())
    }

    pub fn find(&self, id: &str) -> Result<Option<Settled>, StorageError> {
        // Newest first, since that is what others ask about.
        let mut batches = self.waiting.iter().rev();
        let Some((number, _)) = batches.find(|(_, ids)| ids.iter().any(|known| known == id)) else {
            return Ok(None);
        };
        Ok(self.load_batch(*number)?.into_iter().find(|settled| settled.settlement.id == id))
    }

    pub fn waiting(&self) -> &BTreeMap<u64, Vec<String>> {
        &self.waiting
    }

    /// Removes all others from a batch, once they are proven.
    pub fn keep_only(&mut self, number: u64, ids: &HashSet<String>) -> Result<(), StorageError> {
        if ids.is_empty() {
            self.remove_batch(number);
            return Ok(());
        }
        let mut settled = self.load_batch(number)?;
        settled.retain(|settled| ids.contains(&settled.settlement.id));
        self.save_batch(number, &settled)
    }

    fn remove_batch(&mut self, number: u64) {
        // If this fails, it is found again after a restart.
        let _ = fs::remove_file(self.batch_path(number));
        self.waiting.remove(&number);
    }

    pub fn proven_dir(&self) -> &Path {
        &self.proven_dir
    }
}

fn ids(settled: &[Settled]) -> Vec<String> {
    settled.iter().map(|settled| settled.settlement.id.clone()).collect()
}

/// Writes the settlements of one hour, a few at a time, so an hour with many needs
/// no more memory than others.
pub struct HourWriter {
    file: BufWriter<File>,
    temp: PathBuf,
    dir: PathBuf,
    end: u64,
    count: usize,
    start: u64,
    blocks: Tree,
}

impl HourWriter {
    /// `block_hashes` are those of all blocks of the hour.
    pub fn create(
        dir: &Path,
        end: u64,
        hour: &SignedHour,
        block_hashes: &[String],
    ) -> Result<Self, StorageError> {
        let temp = dir.join(format!("{end}.tmp"));
        let file = File::create(&temp).map_err(io_error(&temp))?;
        let mut writer = HourWriter {
            file: BufWriter::new(file),
            temp,
            dir: dir.to_path_buf(),
            end,
            count: 0,
            start: hour.header.start,
            blocks: Tree::new(block_hashes),
        };
        writer.write(hour)?;
        Ok(writer)
    }

    fn write<T: Serialize>(&mut self, value: &T) -> Result<(), StorageError> {
        let mut line = serde_json::to_vec(value).expect("saved data always serializes to JSON");
        line.push(b'\n');
        self.file.write_all(&line).map_err(io_error(&self.temp))
    }

    /// Adds settlements that are in this block.
    pub fn add(&mut self, block: &Block, settled: Vec<Settled>) -> Result<(), StorageError> {
        let records = Tree::new(&record_hashes(&block.transactions));
        let block_path = self.blocks.path((block.height - self.start) as usize);
        for Settled { mut settlement, mut trades } in settled {
            let position = block.transactions.iter().position(|r| r.id() == settlement.id);
            let record_path = position.and_then(|position| records.path(position));
            let (Some(record_path), Some(block_path)) = (record_path, block_path.clone()) else {
                continue;
            };
            settlement.drop_signatures();
            trades.iter_mut().for_each(Transaction::drop_signatures);
            self.write(&Proven {
                settlement,
                trades,
                record_path,
                header: block.header(),
                block_path,
            })?;
            self.count += 1;
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// Once this returns Ok, the batches can be removed.
    pub fn finish(mut self) -> Result<(), StorageError> {
        let finished = self.file.flush().and_then(|()| self.file.get_ref().sync_all());
        finished.map_err(io_error(&self.temp))?;
        // There is one already if a settlement came late.
        let same_hour = proven_files(&self.dir)?.into_iter().filter(|file| file.end == self.end);
        let number = same_hour.map(|file| file.number + 1).max().unwrap_or(0);
        let path = self.dir.join(format!("{}-{number}-{}.jsonl", self.end, self.count));
        fs::rename(&self.temp, &path).map_err(io_error(&path))?;
        let synced = File::open(&self.dir).and_then(|dir| dir.sync_all());
        synced.map_err(io_error(&self.dir))
    }
}

/// How many settlements are proven.
pub fn count_proven(dir: &Path) -> Result<usize, StorageError> {
    Ok(proven_files(dir)?.iter().map(|file| file.count).sum())
}

/// Deletes the oldest files until none is from before `oldest` and all together
/// are no larger than `max_bytes`.
pub fn prune(dir: &Path, oldest: u64, max_bytes: u64) -> Result<(), StorageError> {
    let files = proven_files(dir)?;
    let size = |file: &ProvenFile| fs::metadata(&file.path).map_or(0, |meta| meta.len());
    let mut total: u64 = files.iter().map(size).sum();
    for file in &files {
        if file.end >= oldest && total <= max_bytes {
            break;
        }
        total -= size(file);
        fs::remove_file(&file.path).map_err(io_error(&file.path))?;
    }
    Ok(())
}

// Reads a file line by line until `find` returns something.
fn search<T>(
    file: &ProvenFile,
    mut find: impl FnMut(Proven) -> Option<T>,
) -> Result<Option<(SignedHour, T)>, StorageError> {
    fn parse<T: DeserializeOwned>(path: &Path, line: &str) -> Result<T, StorageError> {
        serde_json::from_str(line).map_err(|e| StorageError::InvalidFile {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })
    }
    let path = &file.path;
    // The node may just have deleted it.
    let Ok(open) = File::open(path) else { return Ok(None) };
    let mut lines = BufReader::new(open).lines();
    let Some(first) = lines.next() else { return Ok(None) };
    let hour = parse(path, &first.map_err(io_error(path))?)?;
    for line in lines {
        if let Some(found) = find(parse(path, &line.map_err(io_error(path))?)?) {
            return Ok(Some((hour, found)));
        }
    }
    Ok(None)
}

/// Finds a trade in the files of a node and combines everything needed to prove
/// it. Changes nothing, so the node may be running.
pub fn find_proof(dir: &Path, trade_id: &str) -> Result<Option<TradeProof>, StorageError> {
    for file in proven_files(&proven_dir(dir))? {
        let found = search(&file, |proven| {
            let position = proven.trades.iter().position(|tx| tx.id == trade_id)?;
            Some((proven, position))
        })?;
        let Some((hour, (proven, position))) = found else { continue };
        let trade_path = merkle::path(&trade_hashes(&proven.trades), position);
        return Ok(trade_path.map(|trade_path| TradeProof {
            trade: proven.trades[position].clone(),
            trade_path,
            settlement: proven.settlement,
            chain: ChainProof {
                record_path: proven.record_path,
                header: proven.header,
                block_path: proven.block_path,
                hour,
            },
        }));
    }
    Ok(None)
}

/// The IDs of all trades that `find_proof` can prove, oldest first.
pub fn provable_trades(dir: &Path) -> Result<Vec<String>, StorageError> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for file in proven_files(&proven_dir(dir))? {
        search(&file, |proven| {
            let new = proven.trades.into_iter().map(|tx| tx.id);
            ids.extend(new.filter(|id| seen.insert(id.clone())));
            None::<()>
        })?;
    }
    Ok(ids)
}
