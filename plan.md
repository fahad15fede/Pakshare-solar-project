# Pakshare Solar - Edge Blockchain Validator Plan

## Project Overview

A lightweight, post-quantum-first blockchain validator written in Rust for a decentralized solar energy trading network.

The goal is to build an edge-based validator that can run on gateway devices connected to solar inverters.

The blockchain is:

- Custom-built in Rust
- Permissioned network
- Edge-focused
- Post-quantum cryptography first
- Lightweight (no smart contracts)
- Designed for IoT energy settlement

---

## Phase 1 - Minimal Validator Foundation ✅

**Goal:**\
Build the basic blockchain components without networking or distributed consensus.

### Rust Project Setup ✅

Implemented:

- Rust Cargo project
- Modular source structure

Current structure:
```
src/
├── main.rs
├── transaction.rs
├── crypto.rs
├── mempool.rs
├── block.rs
├── blockchain.rs
└── storage.rs
```

### Transaction System ✅

Transaction structure:
```
Transaction
├── id
├── seller_gateway_id
├── buyer_gateway_id
├── energy_wh
├── timestamp
├── seller_signature
└── buyer_signature (optional only during prototype testing, mandatory in final design)
```

Features:

- Unique transaction IDs
- Energy transaction data
- Timestamp generation
- Serialization support

### Transaction Authorization

The final design uses two-party gateway confirmation:

- Seller gateway signs the energy offer.
- Buyer gateway confirms the purchase.
- Validators verify both signatures.

For early development phases, one signature (the seller's) may be used temporarily to test the pipeline.

A transaction without buyer confirmation is only an offer, not a completed energy trade. Before Phase 5 (consensus), validators must reject transactions with no buyer signature.

### Post-Quantum Cryptography Layer ✅

Created a crypto abstraction layer.

Current design:
```
Transaction
     │
     ▼
PostQuantumSignature trait
     │
     ▼
ML-DSA implementation
```

- **Current:** Placeholder ML-DSA implementation for testing flow
- **Future:** Replace internals with real ML-DSA library

> **Important:**
>
> - No ECDSA
> - No RSA
> - No Ed25519
>
> The system must remain **post-quantum only**.

---

## Phase 2 - Transaction Validation and Mempool ✅

**Goal:**\
Create the validator's first real behavior.

### Transaction Verification

Flow:
```
Incoming Transaction
        │
        ▼
Verify PQ signature
        │
        ▼
Check transaction rules
        │
        ▼
  Accept / Reject
```

Checks:

- Valid seller signature
- Valid buyer signature (checked if present; required in the final design)
- Positive energy amount
- Unique transaction ID
- Valid participants

### Mempool

Create temporary transaction storage.

Flow:
```
Gateway ──► Validator ──► Mempool ──► Block creation
```

Features:

- Add transactions
- Remove committed transactions
- Reject duplicates
- Track pending transactions

---

## Phase 3 - Block System ✅

**Goal:**\
Create the first blockchain block.

Block structure:
```
Block
├── height
├── previous_hash
├── timestamp
├── transactions
├── merkle_root
└── block_hash
```

Features:

- Block creation
- SHA-256 hashing
- Previous block linking
- Transaction inclusion

---

## Phase 4 - Blockchain Storage ✅

**Goal:**\
Persist blockchain data.

Initial implementation (simple JSON storage):
```
blocks/
├── block_0.json
├── block_1.json
└── block_2.json
```

Later (possible upgrades):

- RocksDB
- Custom storage engine

Requirements:

- Save blocks
- Load blockchain and verify every block on startup
- Recover after restart
- Rebuild used transaction IDs from saved blocks, so old transactions stay rejected
- Limit block size (`MAX_TRANSACTIONS_PER_BLOCK = 100` by default)

---

## Phase 5 - Rotating Leader Consensus

**Goal:**\
Add lightweight permissioned consensus.

Validator model:

- Gateway A
- Gateway B
- Gateway C
- Gateway D

Leader rotation:

- **Round 1:** Gateway A leader
- **Round 2:** Gateway B leader
- **Round 3:** Gateway C leader

Implement:

- Validator registry
- Leader selection
- Block proposal
- Validator voting
- Block approval

Initial assumptions:

- Trusted validators
- No Byzantine handling initially

---

## Phase 6 - Validator Networking

**Goal:**\
Make validators communicate.

Communication options:

- gRPC
- TCP
- Message passing

Messages:

- `TransactionMessage`
- `BlockProposal`
- `VoteMessage`
- `SyncRequest`

---

## Phase 7 - Multiple Validator Testing

**Goal:**\
Run multiple validator nodes locally.

Topology:
```
Validator 1 ── Validator 2 ── Validator 3 ── Validator 4
```

Tests:

- Block propagation
- Leader rotation
- Voting
- Synchronization

---

## Phase 8 - Performance Benchmarking

**Goal:**\
Measure actual requirements.

Benchmark targets:

- 100 TPS
- 500 TPS
- 1,000 TPS
- 5,000 TPS
- 10,000 TPS

Metrics to measure:

- Transactions per second (TPS)
- CPU usage
- RAM usage
- Storage growth
- Block creation time
- Signature verification time
- Network overhead

---

## Phase 9 - Real Post-Quantum Integration

Replace placeholder cryptography with production implementations.

### ML-DSA

Used for:

- Transaction signatures
- Block signatures
- Validator identity

### ML-KEM

Used for:

- Secure validator communication

---

## Phase 10 - Edge Optimization

Optimize for gateway hardware.

Target specifications:

- **CPU:** ARM Cortex-A53/A55
- **RAM:** 1–2 GB
- **Storage:** 16–32 GB eMMC
- **OS:** Linux

Optimizations:

- Reduce memory usage
- Optimize storage
- Batch transactions
- Reduce network overhead

---

## Future Research Features

Possible additions:

- Dynamic validator selection
- Offline transaction queue
- Gateway-to-gateway settlement
- Checkpoint pruning
- Merkle proofs
- Validator reputation
- Fault tolerance
- Byzantine consensus improvements

---

## Current Status

### Completed

- ✅ Rust setup
- ✅ Transaction model
- ✅ Post-quantum crypto abstraction
- ✅ Transaction signing flow
- ✅ Transaction validation + Mempool
- ✅ Block system
- ✅ Blockchain storage

### Next

- ➡️ **Phase 5:** Rotating leader consensus (first make the buyer signature mandatory)

---

## AI / Developer Instructions

> Do not rewrite completed phases. Continue from the current state and follow `PLAN.md` phase by phase to keep the architecture consistent.

