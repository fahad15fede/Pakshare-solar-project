use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use crate::block::Block;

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

/// Stores each block as `block_<height>.json` in one directory.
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
        self.dir.join(format!("block_{height}.json"))
    }

    /// Saves a block, never replacing an existing one.
    pub fn save(&self, block: &Block) -> Result<(), StorageError> {
        let path = self.block_path(block.height);
        if path.try_exists().map_err(io_error(&path))? {
            return Err(StorageError::InvalidFile {
                path,
                reason: "a block is already saved at this height".to_string(),
            });
        }

        let json = serde_json::to_vec(block).expect("blocks always serialize to JSON");
        write_atomic(&path, &json)
    }

    /// Loads all saved blocks in height order. Does not verify the chain.
    pub fn load(&self) -> Result<Vec<Block>, StorageError> {
        let mut heights = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_error(&self.dir))? {
            let name = entry.map_err(io_error(&self.dir))?.file_name();
            // Other files, such as leftover temporary ones, are ignored.
            let height: Option<u64> = name
                .to_str()
                .and_then(|n| n.strip_prefix("block_")?.strip_suffix(".json")?.parse().ok());
            heights.extend(height);
        }
        heights.sort_unstable();
        heights.into_iter().map(|h| self.load_block(h)).collect()
    }

    fn load_block(&self, height: u64) -> Result<Block, StorageError> {
        let path = self.block_path(height);
        let json = fs::read(&path).map_err(io_error(&path))?;
        let invalid = |reason| StorageError::InvalidFile {
            path: path.clone(),
            reason,
        };
        let block: Block = serde_json::from_slice(&json).map_err(|e| invalid(e.to_string()))?;
        if block.height != height {
            return Err(invalid(format!("contains block {}", block.height)));
        }
        Ok(block)
    }
}

/// Writes a file so that losing power midway leaves either the old contents or
/// the new, never a half-written file.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), StorageError> {
    let temp = path.with_extension("json.tmp");
    let mut file = File::create(&temp).map_err(io_error(&temp))?;
    file.write_all(data).map_err(io_error(&temp))?;
    file.sync_all().map_err(io_error(&temp))?;
    fs::rename(&temp, path).map_err(io_error(path))?;

    // Makes the rename itself survive a power loss.
    let dir = path.parent().unwrap_or(Path::new("."));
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
        TestDir(std::env::temp_dir().join(format!("pakshare-test-{}", uuid::Uuid::new_v4())))
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
