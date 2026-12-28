//! A node: the controller of one solar inverter and at the same time a full
//! validator. All nodes are the same and there are no others.
//!
//! ```text
//! inverter -> energy -> local links to neighbours (`local`)
//!               |
//!               v
//!           validator -> the other nodes over the internet (`overlay`)
//! ```

use std::collections::BTreeMap;
use std::error::Error;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::MLDSA;
use crate::energy::{Energy, EnergyConfig, EnergyStatus};
use crate::local::wire;
use crate::network::{self, Ack, Message, MessageType};
use crate::overlay::Overlay;
use crate::registry::Registry;
use crate::settlement::SignedCheckpoint;
use crate::storage::{read_json, write_json};
use crate::validator::now_ms;
use crate::validator::server::{ServerConfig, ValidatorHandle, ValidatorServer, read};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a node repeats its newest daily checkpoint for groups that missed
/// it.
const REPEAT_CHECKPOINT_MS: u64 = 60 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub validator: ServerConfig,
    pub energy: EnergyConfig,
    /// Speed of the serial ports.
    pub baud: u32,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            validator: ServerConfig::default(),
            energy: EnergyConfig::default(),
            baud: 1_000_000,
        }
    }
}

/// The daily checkpoint of another group, with its number.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupCheckpoint {
    pub group: u32,
    pub checkpoint: SignedCheckpoint,
}

/// For monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeStatus {
    pub energy: EnergyStatus,
    pub connected: Vec<String>,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    /// The newest known daily checkpoint of every other group.
    pub groups: BTreeMap<u32, GroupSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupSummary {
    pub date: String,
    pub energy_wh: u64,
    pub hash: String,
}

/// What this node knows of the other groups. One small file for each: a
/// checkpoint contains the hash of the one before, so the newest is enough.
struct OtherGroups {
    dir: PathBuf,
    own: u32,
    registry: Arc<Registry>,
    /// Blocks covered, to tell which is newer.
    known: Mutex<BTreeMap<u32, (u64, GroupSummary)>>,
}

impl OtherGroups {
    fn open(dir: &Path, own: u32, registry: Arc<Registry>) -> Result<Self, Box<dyn Error>> {
        std::fs::create_dir_all(dir)?;
        let groups = OtherGroups {
            dir: dir.to_path_buf(),
            own,
            registry,
            known: Mutex::default(),
        };
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "json")
                && let Some(news) = read_json::<GroupCheckpoint>(&path)?
            {
                groups.remember(&news);
            }
        }
        Ok(groups)
    }

    fn remember(&self, news: &GroupCheckpoint) {
        let header = &news.checkpoint.header;
        let summary = GroupSummary {
            date: header.date.clone(),
            energy_wh: header.total_energy_wh,
            hash: header.hash(),
        };
        self.known().insert(news.group, (header.height, summary));
    }

    fn known(&self) -> std::sync::MutexGuard<'_, BTreeMap<u32, (u64, GroupSummary)>> {
        self.known.lock().expect("a checkpoint thread crashed")
    }

    // Only the validators of a group can sign its checkpoint, so it does not
    // matter who sends it.
    fn on_news(&self, news: &GroupCheckpoint) -> Result<(), String> {
        let height = news.checkpoint.header.height;
        let is_known = self.known().get(&news.group).is_some_and(|(known, _)| *known >= height);
        if news.group == self.own || is_known {
            return Ok(());
        }
        let validators = self.registry.validators(news.group).map_err(|e| e.to_string())?;
        if !news.checkpoint.verify(&validators) {
            return Err("not enough valid votes".to_string());
        }
        let path = self.dir.join(format!("group_{}.json", news.group));
        write_json(&path, news).map_err(|e| e.to_string())?;
        self.remember(news);
        Ok(())
    }
}

/// A running node. Dropping it stops it.
pub struct Node {
    // Stopped in this order, before the fields are dropped.
    energy: Option<Arc<Energy>>,
    overlay: Arc<Overlay>,
    validator: Option<ValidatorServer>,
    threads: Vec<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
}

impl Node {
    /// `key` is the private key of this node, and `dir` holds its data.
    pub fn start(
        key: MLDSA,
        registry: Arc<Registry>,
        dir: &Path,
        config: NodeConfig,
    ) -> Result<Self, Box<dyn Error>> {
        let id = key.public_key_id.clone();
        let info = registry.node(&id)?.clone();
        // Binding first also stops a second process from using the same data.
        let bind = |address| {
            TcpListener::bind(address).map_err(|e| format!("{id} cannot use {address}: {e}"))
        };
        let (control, internet) = (bind(info.control)?, bind(info.address)?);
        control.set_nonblocking(true)?;
        let mut cables = Vec::new();
        for (peer, port) in registry.cables(&id) {
            cables.push((peer, wire::parse(&port, config.baud)?));
        }

        let log = config.validator.log;
        let overlay = Arc::new(Overlay::start(key.clone(), registry.clone(), internet, log)?);
        let validators = registry.validators(info.group)?;
        let participants = validators.participants();
        let validator = ValidatorServer::start(
            key.clone(),
            validators,
            participants.clone(),
            None,
            overlay.clone(),
            &dir.join("chain"),
            config.validator,
        )?;
        let handle = validator.handle();
        let groups = OtherGroups::open(&dir.join("groups"), info.group, registry)?;
        let groups = Arc::new(groups);
        let (hearing, others) = (handle.clone(), groups.clone());
        overlay.set_handler(Arc::new(move |message, wants_reply| {
            if wants_reply {
                return Some(hearing.answer(message));
            }
            if message.message_type == MessageType::Checkpoint {
                if let Ok(news) = read(message) {
                    let _ = others.on_news(&news);
                }
            } else {
                hearing.hear(message);
            }
            None
        }));

        let energy_dir = dir.join("energy");
        let energy = Energy::start(
            key.clone(),
            participants,
            handle.clone(),
            cables,
            &energy_dir,
            config.energy,
        )?;
        let energy = Arc::new(energy);
        let stop = Arc::new(AtomicBool::new(false));
        let tools = Tools {
            key: key.clone(),
            energy: energy.clone(),
            overlay: overlay.clone(),
            validator: handle.clone(),
            groups,
        };
        let (stopping, telling) = (stop.clone(), stop.clone());
        let news = overlay.clone();
        let threads = vec![
            thread::spawn(move || {
                let stopping = || stopping.load(Ordering::Relaxed);
                network::serve(&control, CONTROL_TIMEOUT, stopping, |m| tools.answer(m), |_| {});
            }),
            thread::spawn(move || tell_checkpoints(&key, info.group, &handle, &news, &telling)),
        ];
        Ok(Node {
            energy: Some(energy),
            overlay,
            validator: Some(validator),
            threads,
            stop,
        })
    }

    /// Runs until the process is stopped.
    pub fn wait(mut self) {
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        self.energy = None;
        self.overlay.stop();
        self.validator = None;
    }
}

/// Answers the inverter and the tools on this device, which use the key of the
/// node.
struct Tools {
    key: MLDSA,
    energy: Arc<Energy>,
    overlay: Arc<Overlay>,
    validator: ValidatorHandle,
    groups: Arc<OtherGroups>,
}

impl Tools {
    fn answer(&self, message: &Message) -> Message {
        let result = match message.message_type {
            MessageType::Reading | MessageType::EnergyRequest if !message.verify(&self.key) => {
                Err("only for the owner of this node".to_string())
            }
            MessageType::Reading => read(message)
                .and_then(|reading| self.energy.add_reading(reading))
                .map(|()| Message::new(MessageType::Ack, &Ack::yes(), &self.key)),
            MessageType::EnergyRequest => self
                .status()
                .map(|status| Message::new(MessageType::EnergyResponse, &status, &self.key)),
            _ => Ok(self.validator.answer(message)),
        };
        result.unwrap_or_else(|reason| Message::new(MessageType::Ack, &Ack::no(reason), &self.key))
    }

    fn status(&self) -> Result<NodeStatus, String> {
        let (sent_bytes, received_bytes) = self.overlay.traffic();
        let known = self.groups.known();
        Ok(NodeStatus {
            energy: self.energy.status()?,
            connected: self.overlay.connected(),
            sent_bytes,
            received_bytes,
            groups: known.iter().map(|(group, (_, summary))| (*group, summary.clone())).collect(),
        })
    }
}

// Tells all groups about each new daily checkpoint of this one. Every node of the
// group does it with the same ID, so it is passed on only once.
fn tell_checkpoints(
    key: &MLDSA,
    group: u32,
    validator: &ValidatorHandle,
    overlay: &Overlay,
    stop: &AtomicBool,
) {
    let mut last = (0, 0);
    let mut last_look: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if last_look.is_some_and(|time| time.elapsed() < Duration::from_millis(500)) {
            continue;
        }
        last_look = Some(Instant::now());
        let height = validator.read_chain(|chain| chain.checkpoints().last().map(|c| c.height));
        let Some(height) = height else { continue };
        let now = (height, now_ms() / REPEAT_CHECKPOINT_MS);
        if now == last {
            continue;
        }
        let checkpoint = validator.read_chain(|chain| chain.signed_checkpoint());
        let Ok(Some(checkpoint)) = checkpoint else { continue };
        let id = Sha256::new()
            .chain_update(format!("{group} {} {}", now.1, checkpoint.header.hash()))
            .finalize();
        let news = GroupCheckpoint { group, checkpoint };
        let message = Message::new(MessageType::Checkpoint, &news, key);
        let id = id[..16].try_into().expect("a SHA-256 hash has 32 bytes");
        overlay.tell_everyone(id, message);
        last = now;
    }
}
