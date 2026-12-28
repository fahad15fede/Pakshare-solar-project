//! Files on disk, written so that a power loss never damages them.

pub mod journal;

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::validator::consensus::Commit;
use crate::settlement::{Approval, Record};
use crate::rollup::{Checkpoint, CheckpointHeader, DailyCheckpoint, HourlyBlock};

#[derive(Debug)]
pub enum StorageError {
    Io { path: PathBuf, source: io::Error },
    InvalidFile { path: PathBuf, reason: String },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::InvalidFile { path, reason } => {
                write!(f, "invalid file {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for StorageError {}

/// Stores settlement blocks, hourly blocks and the parts of daily checkpoints as
/// `<kind>_<number>.json` in one directory.
#[derive(Clone)]
pub struct Storage {
    dir: PathBuf,
}

impl Storage {
    /// Opens the directory, creating it if needed.
    pub fn open(dir: &Path) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(io_error(dir))?;
        Ok(Storage {
            dir: dir.to_path_buf(),
        })
    }

    pub fn block_path(&self, height: u64) -> PathBuf {
        self.path("block", height)
    }

    pub fn header_path(&self, height: u64) -> PathBuf {
        self.path("header", height)
    }

    /// Hourly blocks are numbered by hours since 1970, all others by height.
    pub fn hour_path(&self, hour: u64) -> PathBuf {
        self.path("hour", hour)
    }

    fn path(&self, kind: &str, height: u64) -> PathBuf {
        self.dir.join(format!("{kind}_{height}.json"))
    }

    /// Saves a block with its votes, never replacing a different block.
    pub fn save(&self, commit: &Commit) -> Result<(), StorageError> {
        let path = self.block_path(commit.block.height);
        // The same block may be there if an earlier save failed at the very end.
        if let Some(saved) = read_json::<Commit>(&path)?
            && saved.block.block_hash != commit.block.block_hash
        {
            return Err(StorageError::InvalidFile {
                path,
                reason: "another block is already saved at this height".to_string(),
            });
        }
        write_json(&path, commit)
    }

    fn small_block_path(&self) -> PathBuf {
        self.dir.join("small_block.json")
    }

    /// Prepares a copy of a block without the signatures of its records. They
    /// are most of its size, and the votes for the block vouch for the records.
    pub fn write_small_block(&self, height: u64) -> Result<(), StorageError> {
        let mut commit = self.load_block(height)?;
        commit.block.transactions.iter_mut().for_each(Record::drop_signatures);
        write_json(&self.small_block_path(), &commit)
    }

    /// Replaces the block by the prepared copy.
    pub fn use_small_block(&self, height: u64) -> Result<(), StorageError> {
        let path = self.block_path(height);
        fs::rename(self.small_block_path(), &path).map_err(io_error(&path))
    }

    pub fn load_block(&self, height: u64) -> Result<Commit, StorageError> {
        let commit: Commit = self.load("block", height)?;
        if commit.block.height != height {
            return Err(StorageError::InvalidFile {
                path: self.block_path(height),
                reason: format!("contains block {}", commit.block.height),
            });
        }
        Ok(commit)
    }

    pub fn save_hour(&self, hour: u64, block: &HourlyBlock) -> Result<(), StorageError> {
        write_json(&self.hour_path(hour), block)
    }

    pub fn load_hour(&self, hour: u64) -> Result<HourlyBlock, StorageError> {
        let block: HourlyBlock = self.load("hour", hour)?;
        if !block.is_intact() {
            return Err(StorageError::InvalidFile {
                path: self.hour_path(hour),
                reason: "lists do not match their hash".to_string(),
            });
        }
        Ok(block)
    }

    /// Saves a daily checkpoint. `header` and `day` files are kept forever,
    /// `state` files only as long as they are needed to start.
    pub fn save_checkpoint(
        &self,
        checkpoint: &Checkpoint,
        approval: Approval,
    ) -> Result<(), StorageError> {
        let height = checkpoint.header.height;
        self.save_header(&checkpoint.header)?;
        let mut daily = DailyCheckpoint::from(checkpoint);
        daily.approval = Some(approval);
        write_json(&self.path("day", height), &daily)?;
        write_json(&self.path("state", height), &checkpoint.state)
    }

    pub fn save_header(&self, header: &CheckpointHeader) -> Result<(), StorageError> {
        write_json(&self.header_path(header.height), header)
    }

    pub fn load_checkpoint(&self, height: u64) -> Result<Checkpoint, StorageError> {
        Ok(Checkpoint {
            header: self.load("header", height)?,
            state: self.load("state", height)?,
        })
    }

    /// None if this validator was offline on that day and only has the header.
    pub fn load_daily(&self, height: u64) -> Result<Option<DailyCheckpoint>, StorageError> {
        let path = self.path("day", height);
        let daily: Option<DailyCheckpoint> = read_json(&path)?;
        if daily.as_ref().is_some_and(|daily| !daily.is_intact()) {
            return Err(StorageError::InvalidFile {
                path,
                reason: "balances do not match their hash".to_string(),
            });
        }
        Ok(daily)
    }

    /// The checkpoint headers below this height, oldest first.
    pub fn load_headers(&self, before: u64) -> Result<Vec<CheckpointHeader>, StorageError> {
        let heights = self.heights("header")?.into_iter();
        heights
            .filter(|height| *height < before)
            .map(|height| self.load("header", height))
            .collect()
    }

    pub fn block_heights(&self) -> Result<Vec<u64>, StorageError> {
        self.heights("block")
    }

    pub fn state_heights(&self) -> Result<Vec<u64>, StorageError> {
        self.heights("state")
    }

    pub fn hours(&self) -> Result<Vec<u64>, StorageError> {
        self.heights("hour")
    }

    pub fn remove_blocks_before(&self, height: u64) {
        self.remove_before("block", height);
    }

    pub fn remove_states_before(&self, height: u64) {
        self.remove_before("state", height);
    }

    pub fn remove_hours_before(&self, hour: u64) {
        self.remove_before("hour", hour);
    }

    // Oldest first, so that being cut short leaves no gap. What cannot be
    // removed is tried again the next time.
    fn remove_before(&self, kind: &str, number: u64) {
        for old in self.heights(kind).unwrap_or_default() {
            if old >= number || fs::remove_file(self.path(kind, old)).is_err() {
                break;
            }
        }
    }

    pub fn remove_all_blocks(&self) -> Result<(), StorageError> {
        for height in self.block_heights()?.into_iter().rev() {
            let path = self.block_path(height);
            fs::remove_file(&path).map_err(io_error(&path))?;
        }
        Ok(())
    }

    fn load<T: DeserializeOwned>(&self, kind: &str, height: u64) -> Result<T, StorageError> {
        let path = self.path(kind, height);
        read_json(&path)?.ok_or_else(|| StorageError::InvalidFile {
            path,
            reason: "file is missing".to_string(),
        })
    }

    // Heights of all files of one kind, in order. Other files are ignored.
    fn heights(&self, kind: &str) -> Result<Vec<u64>, StorageError> {
        let mut heights = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_error(&self.dir))? {
            let name = entry.map_err(io_error(&self.dir))?.file_name();
            let height: Option<u64> = name.to_str().and_then(|name| {
                let number = name.strip_prefix(kind)?.strip_prefix('_')?;
                number.strip_suffix(".json")?.parse().ok()
            });
            heights.extend(height);
        }
        heights.sort_unstable();
        Ok(heights)
    }
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StorageError> {
    let json = serde_json::to_vec(value).expect("saved data always serializes to JSON");
    write_atomic(path, &json)
}

/// Writes a file so that losing power midway leaves either the old contents or
/// the new, never a half-written file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), StorageError> {
    let temp = path.with_extension("json.tmp");
    let written = File::create(&temp)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    if let Err(source) = written {
        // Do not let the remains take up space on a disk that may be full.
        let _ = fs::remove_file(&temp);
        return Err(io_error(path)(source));
    }

    // Makes the rename itself survive a power loss.
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = parent.unwrap_or(Path::new("."));
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(io_error(dir))
}

/// Reads a JSON file, or returns None if it does not exist.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, StorageError> {
    let json = match fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result.map_err(io_error(path))?,
    };
    let value = serde_json::from_slice(&json).map_err(|e| StorageError::InvalidFile {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    Ok(Some(value))
}

pub fn io_error(path: &Path) -> impl FnOnce(io::Error) -> StorageError {
    let path = path.to_path_buf();
    move |source| StorageError::Io { path, source }
}

/// A unique directory for one test, deleted afterwards.
#[cfg(test)]
pub struct TestDir(pub PathBuf);

#[cfg(test)]
impl TestDir {
    pub fn new() -> Self {
        TestDir(std::env::temp_dir().join(format!("electro-share-test-{}", uuid::Uuid::new_v4())))
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
