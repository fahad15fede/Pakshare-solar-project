//! The authorized nodes: who takes part, in which group, and how to reach them.
//!
//! The network is divided into groups of nodes near each other. The nodes of a
//! group are joined by local cables, trade with each other and are the validators
//! of their own trades. So every node is a validator, and each new group
//! adds its own capacity to the network.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::crypto::{KeyError, MLDSA};
use crate::local::frame::MAX_ID;
use crate::storage::{read_json, write_json};
use crate::validator::consensus::ValidatorSet;

/// Most connections of one node within its group and to other groups.
const GROUP_NEIGHBOURS: usize = 6;
const OTHER_NEIGHBOURS: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub id: String,
    pub group: u32,
    /// Where other nodes reach it over the internet.
    pub address: SocketAddr,
    /// Where its inverter and tools on the same device reach it.
    pub control: SocketAddr,
}

/// A local cable between two nodes and the port it is plugged into on each side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cable {
    pub nodes: [String; 2],
    pub ports: [String; 2],
}

/// The contents of `network.json`. Must be the same on all nodes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkFile {
    pub nodes: Vec<NodeInfo>,
    pub cables: Vec<Cable>,
}

pub struct Registry {
    nodes: BTreeMap<String, NodeInfo>,
    groups: BTreeMap<u32, Vec<String>>,
    cables: Vec<Cable>,
    keys_dir: PathBuf,
    /// Loaded when needed, since there may be thousands.
    keys: Mutex<HashMap<String, MLDSA>>,
}

impl Registry {
    pub fn load(dir: &Path) -> Result<Self, Box<dyn Error>> {
        let path = dir.join("network.json");
        let file: Option<NetworkFile> = read_json(&path)?;
        let file = file.ok_or_else(|| format!("{} is missing. Run keygen first", path.display()))?;
        Ok(Self::new(file, &dir.join("keys"))?)
    }

    pub fn save(dir: &Path, file: &NetworkFile) -> Result<(), Box<dyn Error>> {
        Ok(write_json(&dir.join("network.json"), file)?)
    }

    pub fn new(file: NetworkFile, keys_dir: &Path) -> Result<Self, String> {
        let mut nodes = BTreeMap::new();
        let mut groups: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for node in file.nodes {
            let id = node.id.clone();
            if !is_valid_id(&id) {
                return Err(format!("{id:?} is not a valid node ID"));
            }
            groups.entry(node.group).or_default().push(id.clone());
            if nodes.insert(id.clone(), node).is_some() {
                return Err(format!("node listed twice: {id}"));
            }
        }
        // The order decides who leads, so it must not depend on the file.
        groups.values_mut().for_each(|ids| ids.sort());
        for Cable { nodes: [a, b], .. } in &file.cables {
            let group = |id: &String| nodes.get(id).map(|node| node.group);
            if a == b || group(a).is_none() || group(a) != group(b) {
                return Err(format!("cable between {a} and {b}, which are not in one group"));
            }
        }
        Ok(Registry {
            nodes,
            groups,
            cables: file.cables,
            keys_dir: keys_dir.to_path_buf(),
            keys: Mutex::default(),
        })
    }

    pub fn node(&self, id: &str) -> Result<&NodeInfo, String> {
        self.nodes.get(id).ok_or_else(|| format!("unknown node {id}"))
    }

    pub fn nodes(&self) -> impl Iterator<Item = &NodeInfo> {
        self.nodes.values()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// The nodes of a group, which are its validators.
    pub fn group(&self, group: u32) -> &[String] {
        self.groups.get(&group).map_or(&[], Vec::as_slice)
    }

    pub fn key(&self, id: &str) -> Result<MLDSA, KeyError> {
        let mut keys = self.keys.lock().expect("loading a key does not crash");
        if let Some(key) = keys.get(id) {
            return Ok(key.clone());
        }
        let key = MLDSA::load_public(&self.keys_dir, id)?;
        keys.insert(id.to_string(), key.clone());
        Ok(key)
    }

    #[cfg(test)]
    pub fn add_key(&self, key: MLDSA) {
        self.keys.lock().unwrap().insert(key.public_key_id.clone(), key);
    }

    pub fn validators(&self, group: u32) -> Result<ValidatorSet, Box<dyn Error>> {
        let keys = self.group(group).iter().map(|id| self.key(id));
        Ok(ValidatorSet::new(keys.collect::<Result<_, _>>()?)?)
    }

    /// The cables of a node: who is on the other side, and its own port.
    pub fn cables(&self, id: &str) -> Vec<(String, String)> {
        let mut own = Vec::new();
        for Cable { nodes: [a, b], ports: [port_a, port_b] } in &self.cables {
            if a == id {
                own.push((b.clone(), port_a.clone()));
            } else if b == id {
                own.push((a.clone(), port_b.clone()));
            }
        }
        own
    }

    /// Whom a node keeps connections to: a few nodes of its group, and a few of
    /// other groups. Everyone else is reached through them. Always mutual.
    pub fn neighbours(&self, id: &str) -> Vec<String> {
        let Some(group) = self.nodes.get(id).map(|node| node.group) else {
            return Vec::new();
        };
        let members = self.group(group);
        let position = members.iter().position(|member| member == id).unwrap_or(0);
        let mut found = BTreeSet::new();
        for index in around(position, members.len(), 0.0, GROUP_NEIGHBOURS) {
            found.insert(members[index].clone());
        }
        // Nodes at the same position of other groups. Each position spans
        // another distance, so that news crosses a large network in few steps.
        // Only positions that every group has can be used by all.
        let smallest = self.groups.values().map(Vec::len).min().unwrap_or(0);
        if position < smallest {
            let groups: Vec<&u32> = self.groups.keys().collect();
            let own = groups.iter().position(|other| **other == group).unwrap_or(0);
            let spread = position as f64 / smallest as f64;
            for index in around(own, groups.len(), spread, OTHER_NEIGHBOURS) {
                found.insert(self.group(*groups[index])[position].clone());
            }
        }
        found.remove(id);
        found.into_iter().collect()
    }
}

// Places on a ring in both directions, at distances 1, 2, 4 and so on. `spread`
// between 0 and 1 tells which distance comes first.
fn around(position: usize, count: usize, spread: f64, limit: usize) -> Vec<usize> {
    if count < 2 {
        return Vec::new();
    }
    let steps = (count / 2).ilog2() as usize + 1;
    let first = (spread * steps as f64) as usize;
    let mut found = BTreeSet::new();
    for step in 0..steps.min(limit / 2) {
        let distance = 1 << ((first + step) % steps);
        found.insert((position + distance) % count);
        found.insert((position + count - distance) % count);
    }
    found.into_iter().collect()
}

pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Groups of nodes named 001, 002 and so on, with keys derived from that.
    pub fn network(groups: usize, size: usize, address: impl Fn(usize) -> SocketAddr) -> Registry {
        let nodes: Vec<NodeInfo> = (0..groups * size)
            .map(|i| NodeInfo {
                id: format!("{:05}", i + 1),
                group: (i / size) as u32 + 1,
                address: address(2 * i),
                control: address(2 * i + 1),
            })
            .collect();
        Registry::new(NetworkFile { nodes, cables: Vec::new() }, Path::new("none")).unwrap()
    }

    fn nowhere(_: usize) -> SocketAddr {
        ([127, 0, 0, 1], 1).into()
    }

    #[test]
    fn every_node_reaches_all_others_with_few_connections() {
        for (groups, size) in [(1, 1), (1, 2), (1, 4), (1, 30), (2, 1), (3, 4), (25, 4), (250, 4), (7, 9)] {
            let registry = network(groups, size, nowhere);
            let mut within = 0;
            for node in registry.nodes() {
                let neighbours = registry.neighbours(&node.id);
                assert!(neighbours.len() <= GROUP_NEIGHBOURS + OTHER_NEIGHBOURS);
                assert!(neighbours.iter().all(|other| registry.neighbours(other).contains(&node.id)));
                within = within.max(neighbours.len());
            }
            // Steps until news from the first node is everywhere, and within its
            // group without help from others.
            for only_group in [false, true] {
                let expected = if only_group { size } else { groups * size };
                let mut reached: BTreeSet<String> = ["00001".to_string()].into();
                let mut steps = 0;
                while reached.len() < expected {
                    let next: Vec<String> =
                        reached.iter().flat_map(|id| registry.neighbours(id)).collect();
                    let is_ours = |id: &String| !only_group || registry.node(id).unwrap().group == 1;
                    reached.extend(next.into_iter().filter(is_ours));
                    steps += 1;
                    assert!(steps <= 12, "{groups} groups of {size}: {} reached", reached.len());
                }
            }
        }
    }

    #[test]
    fn refuses_a_wrong_network_file() {
        let node = |id: &str, group| NodeInfo {
            id: id.to_string(),
            group,
            address: nowhere(0),
            control: nowhere(0),
        };
        let error = |nodes: Vec<NodeInfo>, cable: [&str; 2]| {
            let cable = Cable { nodes: cable.map(str::to_string), ports: Default::default() };
            Registry::new(NetworkFile { nodes, cables: vec![cable] }, Path::new("")).err()
        };
        assert_eq!(error(vec![node("A", 1), node("B", 1)], ["A", "B"]), None);
        assert!(error(vec![node("A", 1), node("A", 2)], ["A", "B"]).unwrap().contains("twice"));
        assert!(error(vec![node("A", 1), node("B", 2)], ["A", "B"]).unwrap().contains("cable"));
        assert!(error(vec![node("../A", 1)], ["A", "B"]).unwrap().contains("not a valid"));
        assert!(error(vec![node("12345678901234567", 1)], ["A", "B"]).is_some());
    }
}
