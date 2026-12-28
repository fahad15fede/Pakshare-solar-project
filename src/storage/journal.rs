//! A file that events are added to one by one. Replaying them gives back the
//! state after a crash, and one event is either there completely or not at all.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::storage::{StorageError, io_error, write_atomic};

/// A journal is replaced by the current state once it has grown by this much.
const COMPACT_AFTER: u64 = 8 * 1024 * 1024;

pub struct Journal {
    path: PathBuf,
    // None if it has to be opened again.
    file: Option<File>,
    length: u64,
    compact_at: u64,
}

impl Journal {
    /// Opens or creates a journal and returns the events in it.
    pub fn open<E: DeserializeOwned>(path: &Path) -> Result<(Self, Vec<E>), StorageError> {
        if !path.exists() {
            write_atomic(path, b"")?;
        }
        let data = std::fs::read(path).map_err(io_error(path))?;
        // The last line is incomplete if we stopped while writing it. Nobody
        // was told about that event yet.
        let end = data.iter().rposition(|byte| *byte == b'\n').map_or(0, |i| i + 1);
        let events = data[..end]
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(serde_json::from_slice)
            .collect::<Result<_, _>>()
            .map_err(|e| StorageError::InvalidFile {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })?;
        let mut journal = Journal {
            path: path.to_path_buf(),
            file: Some(File::options().write(true).open(path).map_err(io_error(path))?),
            length: end as u64,
            compact_at: 0,
        };
        journal.go_to_end().map_err(io_error(path))?;
        Ok((journal, events))
    }

    // Also removes the remains of an event that could not be written.
    fn go_to_end(&mut self) -> std::io::Result<&mut File> {
        let file = match self.file.take() {
            Some(file) => file,
            None => {
                let file = File::options().write(true).open(&self.path)?;
                self.length = file.metadata()?.len();
                file
            }
        };
        let file = self.file.insert(file);
        file.set_len(self.length)?;
        file.seek(SeekFrom::Start(self.length))?;
        Ok(file)
    }

    /// Adds events. Once this returns Ok they survive a power loss.
    pub fn append<E: Serialize>(&mut self, events: &[E]) -> Result<(), StorageError> {
        // Repeated here in case it failed after an earlier error.
        let path = self.path.clone();
        let line: Vec<u8> = events.iter().flat_map(to_line).collect();
        let file = self.go_to_end().map_err(io_error(&path))?;
        let written = file.write_all(&line).and_then(|()| file.sync_data());
        if let Err(source) = written {
            let _ = self.go_to_end();
            return Err(io_error(&self.path)(source));
        }
        self.length += line.len() as u64;
        Ok(())
    }

    pub fn needs_compacting(&self) -> bool {
        self.length >= self.compact_at
    }

    /// Replaces all events by one that stands for them.
    pub fn compact<E: Serialize>(&mut self, event: &E) -> Result<(), StorageError> {
        // Not tried again with every event if the disk is full.
        self.compact_at = self.length + COMPACT_AFTER;
        let line = to_line(event);
        let written = write_atomic(&self.path, &line);
        // Even after an error the old file may be gone, so its handle must not
        // be used any more.
        self.file = None;
        written?;
        self.length = line.len() as u64;
        self.compact_at = self.length + COMPACT_AFTER;
        Ok(())
    }
}

fn to_line<E: Serialize>(event: &E) -> Vec<u8> {
    let mut line = serde_json::to_vec(event).expect("events always serialize to JSON");
    line.push(b'\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::TestDir;

    fn read(path: &Path) -> Vec<String> {
        Journal::open(path).unwrap().1
    }

    #[test]
    fn keeps_complete_events_only() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("journal.json");
        let (mut journal, events) = Journal::open::<String>(&path).unwrap();
        assert!(events.is_empty());
        for event in ["one", "two", "three"] {
            journal.append(&[event]).unwrap();
        }
        assert_eq!(read(&path), ["one", "two", "three"]);

        // Cut off anywhere within the last event.
        let data = std::fs::read(&path).unwrap();
        for cut in 1..=8 {
            std::fs::write(&path, &data[..data.len() - cut]).unwrap();
            let (mut journal, events) = Journal::open::<String>(&path).unwrap();
            assert_eq!(events, ["one", "two"]);
            journal.append(&["four"]).unwrap();
            assert_eq!(read(&path), ["one", "two", "four"]);
        }
        std::fs::write(&path, "damaged\n\"two\"\n").unwrap();
        assert!(Journal::open::<String>(&path).is_err());
    }

    #[test]
    fn continues_after_compacting() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("journal.json");
        let (mut journal, _) = Journal::open::<String>(&path).unwrap();
        journal.append(&["one"]).unwrap();
        journal.append(&["two"]).unwrap();
        journal.compact(&"both").unwrap();
        assert!(!journal.needs_compacting());
        journal.append(&["three"]).unwrap();
        assert_eq!(read(&path), ["both", "three"]);
    }
}
