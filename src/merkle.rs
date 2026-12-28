//! Merkle trees: one hash for a whole list, and short proofs that an item is
//! in it.
//!
//! Leaves and inner nodes are hashed with different prefixes so one cannot be
//! passed off as the other. An unpaired node moves up a level unchanged;
//! duplicating it would let two different lists share a root.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Hash = [u8; 32];

/// The hash to combine with on one level of the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Whether the other hash goes on the left.
    pub left: bool,
    pub hash: String,
}

pub fn root<T: Serialize>(items: &[T]) -> String {
    let mut level = leaves(items);
    while level.len() > 1 {
        level = next_level(&level);
    }
    match level.first() {
        Some(root) => to_hex(root),
        None => to_hex(&Sha256::digest([])),
    }
}

/// A whole tree, for many proofs from the same list.
pub struct Tree(Vec<Vec<Hash>>);

impl Tree {
    pub fn new<T: Serialize>(items: &[T]) -> Self {
        let mut levels = vec![leaves(items)];
        while levels[levels.len() - 1].len() > 1 {
            levels.push(next_level(&levels[levels.len() - 1]));
        }
        Tree(levels)
    }

    /// Proof that the item at `index` is in the list. None if there is no such
    /// item.
    pub fn path(&self, mut index: usize) -> Option<Vec<Step>> {
        if index >= self.0[0].len() {
            return None;
        }
        let mut path = Vec::new();
        for level in &self.0 {
            // The neighbour in the pair, if this node has one.
            if let Some(hash) = level.get(index ^ 1) {
                path.push(Step {
                    left: index % 2 == 1,
                    hash: to_hex(hash),
                });
            }
            index /= 2;
        }
        Some(path)
    }
}

/// Proof that the item at `index` is in the list. None if there is no such item.
pub fn path<T: Serialize>(items: &[T], index: usize) -> Option<Vec<Step>> {
    Tree::new(items).path(index)
}

/// Whether the path proves that the item is in the list with this root.
pub fn verify<T: Serialize>(item: &T, path: &[Step], root: &str) -> bool {
    let mut hash = leaf(item);
    for step in path {
        let Some(other) = from_hex(&step.hash) else {
            return false;
        };
        hash = if step.left {
            node(&other, &hash)
        } else {
            node(&hash, &other)
        };
    }
    to_hex(&hash) == root
}

fn leaves<T: Serialize>(items: &[T]) -> Vec<Hash> {
    items.iter().map(leaf).collect()
}

fn next_level(level: &[Hash]) -> Vec<Hash> {
    level
        .chunks(2)
        .map(|nodes| match nodes {
            [left, right] => node(left, right),
            _ => nodes[0],
        })
        .collect()
}

fn leaf<T: Serialize>(item: &T) -> Hash {
    let bytes = serde_json::to_vec(item).expect("ledger items always serialize to JSON");
    Sha256::new().chain_update([0]).chain_update(bytes).finalize().into()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

/// Hash of anything that serializes to JSON.
pub fn hash_json<T: Serialize>(value: &T) -> String {
    let json = serde_json::to_vec(value).expect("ledger items always serialize to JSON");
    to_hex(&Sha256::digest(json))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Hash> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut hash = [0; 32];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_every_item_in_lists_of_any_size() {
        for size in 1..=17u32 {
            let items: Vec<u32> = (0..size).collect();
            let root = root(&items);
            for i in 0..size as usize {
                let path = path(&items, i).unwrap();
                assert!(verify(&items[i], &path, &root));
                assert!(!verify(&99, &path, &root));
            }
            assert_eq!(path(&items, size as usize), None);
        }
    }

    #[test]
    fn rejects_changed_proof() {
        let items: Vec<u32> = (0..5).collect();
        let (root, path) = (root(&items), path(&items, 2).unwrap());
        let mut changed = path.clone();
        changed[0].left = !changed[0].left;
        assert!(!verify(&2, &changed, &root));
        let mut changed = path.clone();
        changed[0].hash = "é".repeat(32);
        assert!(!verify(&2, &changed, &root));
        assert!(!verify(&2, &path[1..], &root));
    }
}
