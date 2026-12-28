use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::settlement::Record;
use crate::storage::{StorageError, io_error, read_json, write_atomic};

/// Pending trades and settlements, kept in arrival order.
///
/// Direct trades are saved to disk, so that an accepted one survives a crash.
/// Settlements are not, because their seller and buyer keep them and send them
/// again until they are in the chain. That saves a slow disk write on every node
/// for every settlement.
///
/// Each trade is a file named by its arrival number. IDs are not used as file
/// names because they come from the network.
///
/// The mempool only guards against duplicates among pending transactions.
/// All other checks, including whether a transaction is already in the chain,
/// happen in `Validator::submit`, which is the way in for new transactions.
pub struct Mempool {
    dir: PathBuf,
    pending: Vec<Record>,
    // Transaction ID to arrival number.
    numbers: HashMap<String, u64>,
    // IDs of transactions being written to disk, not accepted yet.
    saving: HashSet<String>,
    next_number: u64,
}

impl Mempool {
    /// Loads the pending transactions saved in `dir`, creating it if needed.
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(io_error(dir))?;
        let mut saved = Vec::new();
        for entry in fs::read_dir(dir).map_err(io_error(dir))? {
            let name = entry.map_err(io_error(dir))?.file_name();
            let name = name.to_str().unwrap_or_default();
            if name.ends_with(".json.tmp") {
                // Writing was cut short, so this was never accepted.
                fs::remove_file(dir.join(name)).map_err(io_error(dir))?;
                continue;
            }
            let number: Option<u64> = name.strip_suffix(".json").and_then(|n| n.parse().ok());
            saved.extend(number);
        }
        saved.sort_unstable();

        let mut mempool = Mempool {
            dir: dir.to_path_buf(),
            pending: Vec::new(),
            numbers: HashMap::new(),
            saving: HashSet::new(),
            next_number: saved.last().map_or(0, |n| n + 1),
        };
        for number in saved {
            if let Some(tx) = read_json::<Record>(&mempool.file(number))? {
                mempool.numbers.insert(tx.id().to_string(), number);
                mempool.pending.push(tx);
            }
        }
        Ok(mempool)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.numbers.contains_key(id)
    }

    pub fn is_saving(&self, id: &str) -> bool {
        self.saving.contains(id)
    }

    /// First step of adding a transaction: reserves its file. The caller then
    /// calls `PendingSave::write`, which needs no access to the mempool and so
    /// does not block it during the slow disk write, and then `finish_save`.
    pub fn begin_save(&mut self, tx: Record) -> PendingSave {
        let path = self.file(self.next_number);
        self.saving.insert(tx.id().to_string());
        self.next_number += 1;
        PendingSave {
            tx,
            number: self.next_number - 1,
            path,
        }
    }

    /// Last step: adds the transaction if it was saved. Otherwise pass
    /// `keep: false` to forget it.
    pub fn finish_save(&mut self, save: PendingSave, keep: bool) {
        self.saving.remove(save.tx.id());
        if keep {
            self.numbers.insert(save.tx.id().to_string(), save.number);
            self.pending.push(save.tx);
        } else if matches!(save.tx, Record::Trade(_)) {
            let _ = fs::remove_file(save.path);
        }
    }

    /// Drops transactions that are now in the chain.
    pub fn remove_committed(&mut self, committed: &[Record]) {
        for tx in committed {
            if let Some(number) = self.numbers.remove(tx.id()) {
                // If this fails, the leftover file is cleaned up on the next
                // start, because the transaction is already in the chain.
                if matches!(tx, Record::Trade(_)) {
                    let _ = fs::remove_file(self.file(number));
                }
            }
        }
        let numbers = &self.numbers;
        self.pending.retain(|tx| numbers.contains_key(tx.id()));
    }

    pub fn pending(&self) -> &[Record] {
        &self.pending
    }

    /// The file holding a pending transaction.
    pub fn file_of(&self, id: &str) -> Option<PathBuf> {
        self.numbers.get(id).map(|number| self.file(*number))
    }

    fn file(&self, number: u64) -> PathBuf {
        self.dir.join(format!("{number}.json"))
    }

    pub fn size(&self) -> usize {
        self.pending.len()
    }
}

/// A transaction on its way to disk.
pub struct PendingSave {
    pub tx: Record,
    number: u64,
    path: PathBuf,
}

impl PendingSave {
    pub fn write(&self) -> Result<(), StorageError> {
        if matches!(self.tx, Record::Settlement(_)) {
            return Ok(());
        }
        let json = serde_json::to_vec(&self.tx).expect("transactions always serialize to JSON");
        write_atomic(&self.path, &json)
    }
}
