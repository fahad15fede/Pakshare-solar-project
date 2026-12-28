//! Keeps track of energy so that none is promised twice.
//!
//! Surplus is reserved for one buyer when it is offered. It stays reserved until
//! that buyer answered, because the buyer may have agreed even if its answer got
//! lost. When reservations may expire and who comes first is not decided here
//! yet.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    /// Surplus that nobody has been offered.
    available_wh: u64,
    /// Offered and not answered, for each buyer.
    reserved: BTreeMap<String, u64>,
    /// What this node still needs.
    needed_wh: u64,
}

impl Allocation {
    pub fn available_wh(&self) -> u64 {
        self.available_wh
    }

    pub fn needed_wh(&self) -> u64 {
        self.needed_wh
    }

    pub fn reserved_wh(&self) -> u64 {
        self.reserved.values().sum()
    }

    /// What the inverter measured.
    pub fn add_reading(&mut self, generated_wh: u64, used_wh: u64) {
        let surplus = generated_wh.saturating_sub(used_wh);
        let need = used_wh.saturating_sub(generated_wh);
        self.available_wh = self.available_wh.saturating_add(surplus);
        self.needed_wh = self.needed_wh.saturating_add(need);
    }

    /// How many trades of this size can be offered to someone who needs that
    /// much.
    pub fn trades_possible(&self, trade_wh: u64, needed_wh: u64) -> u64 {
        self.available_wh.min(needed_wh) / trade_wh.max(1)
    }

    /// Sets surplus aside for a buyer. False, and nothing changes, if there is
    /// not enough.
    pub fn reserve(&mut self, buyer: &str, energy_wh: u64) -> bool {
        let Some(left) = self.available_wh.checked_sub(energy_wh) else {
            return false;
        };
        self.available_wh = left;
        *self.reserved.entry(buyer.to_string()).or_default() += energy_wh;
        true
    }

    /// Ends the reservation of a buyer that bought this much. The rest can be
    /// offered to others.
    pub fn settle(&mut self, buyer: &str, sold_wh: u64) {
        let reserved = self.reserved.remove(buyer).unwrap_or(0);
        self.available_wh = self.available_wh.saturating_add(reserved.saturating_sub(sold_wh));
    }

    /// Agrees to buy. False, and nothing changes, if less is needed.
    pub fn buy(&mut self, energy_wh: u64) -> bool {
        let Some(left) = self.needed_wh.checked_sub(energy_wh) else {
            return false;
        };
        self.needed_wh = left;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_promised_twice() {
        let mut energy = Allocation::default();
        energy.add_reading(6_000, 1_000);
        // 5 kWh cannot go to both.
        assert!(energy.reserve("B", 5_000));
        assert!(!energy.reserve("C", 5_000));
        assert_eq!((energy.available_wh(), energy.reserved_wh()), (0, 5_000));
        // B takes only 3 kWh, so C can have the rest.
        energy.settle("B", 3_000);
        assert_eq!(energy.trades_possible(100, 10_000), 20);
        assert!(energy.reserve("C", 2_000));
        energy.settle("C", 2_000);
        energy.settle("C", 2_000);
        assert_eq!((energy.available_wh(), energy.reserved_wh()), (0, 0));

        energy.add_reading(0, 250);
        assert!(energy.buy(200) && !energy.buy(100));
        assert_eq!(energy.needed_wh(), 50);
    }
}
