use std::collections::HashSet;

use crate::transaction::Transaction;

/// Pending transactions, kept in arrival order.
///
/// The mempool only guards against duplicates among pending transactions.
/// All other checks, including whether a transaction is already in the chain,
/// happen in `Validator::submit`, which is the way in for new transactions.
pub struct Mempool {
    pending: Vec<Transaction>,
    pending_ids: HashSet<String>,
}

impl Mempool {
    pub fn new() -> Self {
        Mempool {
            pending: Vec::new(),
            pending_ids: HashSet::new(),
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.pending_ids.contains(id)
    }

    /// Returns false, leaving the mempool unchanged, if the ID is already pending.
    pub fn add_transaction(&mut self, tx: Transaction) -> bool {
        if !self.pending_ids.insert(tx.id.clone()) {
            return false;
        }
        self.pending.push(tx);
        true
    }

    /// Drops transactions that are now in the chain.
    pub fn remove_committed(&mut self, committed: &[Transaction]) {
        for tx in committed {
            self.pending_ids.remove(&tx.id);
        }
        let pending_ids = &self.pending_ids;
        self.pending.retain(|tx| pending_ids.contains(&tx.id));
    }

    pub fn pending(&self) -> &[Transaction] {
        &self.pending
    }

    #[cfg(test)]
    pub fn size(&self) -> usize {
        self.pending.len()
    }
}
