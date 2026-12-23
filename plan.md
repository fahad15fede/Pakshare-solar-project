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
└── buyer_signature (mandatory)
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

A transaction without buyer confirmation is only an offer, not a completed energy trade. Validators reject transactions with no buyer signature.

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

- **Phases 1-7:** Placeholder for testing the flow
- **Since Phase 8:** Real ML-DSA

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
- Valid buyer signature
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
- Save each pending transaction to disk (`pending/`) before accepting it, and recover it after a crash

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

## Phase 5 - Rotating Leader Consensus ✅

**Goal:**\
Add lightweight permissioned consensus.

Validators:

- Validator_A
- Validator_B
- Validator_C
- Validator_D

Leader rotation: `height % validator_count`

- **Block 0:** Validator_A leader
- **Block 1:** Validator_B leader
- **Block 2:** Validator_C leader
- **Block 3:** Validator_D leader
- **Block 4:** Validator_A leader again

Block approval: more than half of all validators (3 of 4).

Implemented:

- Buyer signature mandatory
- Validator registry
- Leader selection
- Block proposal
- Validator voting
- Block approval

Initial assumptions:

- Trusted validators
- No Byzantine handling initially

---

## Phase 6 - Validator Networking ✅

**Goal:**\
Make validators communicate.

Transport: TCP with one JSON message per line. JSON is only for easy debugging and may be replaced by a binary format after benchmarking.

Message structure:
```
Message
├── type
├── sender
├── payload
└── signature
```

Message types:

- `TRANSACTION`
- `BLOCK_PROPOSAL` / `VOTE`
- `BLOCK_COMMIT` (approved block with the signed votes that prove it)
- `NEW_ROUND` / `PROMISE` (a replacement leader takes over)
- `SYNC_REQUEST` / `SYNC_RESPONSE`
- `ACK`

Implemented:

- Signed proposals and votes, verified on receipt
- Block synchronization for validators that are behind
- Offline leader: after a timeout (3 seconds), the next validator leads. Leader: `(height + round) % validator_count`
- Votes are saved to disk before they are sent, and a replacement leader must repeat a block that may already be approved, so crashes cannot split the chain

Known limits:

- Synced blocks are verified, but that they were approved is taken on the sender's word
- 3 of 4 validators must be online
- Validators listen on localhost only, because messages are signed but not yet encrypted

---

## Phase 7 - Multiple Validator Testing ✅

**Goal:**\
Run multiple validator nodes locally.

Topology: four validator processes, each connected to all others.

Test command (data goes to `stress/`, deleted if the run passes):
```
cargo run --release -- stress 5000          # speed, no failures
cargo run --release -- stress 5000 --kill   # random kills, killed leaders, all four at once
cargo run --release -- stress 2000 --outage 180   # Validator_B offline for 3 minutes
scripts/full_disk_test.sh                   # really full disks (Linux)
cargo test                                  # includes network partitions
```

It checks for lost and duplicate trades and identical chains, and measures recovery time, RAM, disk use and trades per second.

Results (development PC, with the placeholder signatures of that time):

| Run | Lost | Kills (all four at once) | Median / longest recovery | Peak RAM | Disk | Trades/s |
|---|---|---|---|---|---|---|
| 1000 | 0 | - | - | 16 MB | 1.0 MB | 159 |
| 5000 | 0 | - | - | 28 MB | 4.8 MB | 267 |
| 1000 with kills | 0 | 42 (10) | 0.04 s / 0.53 s | 6 MB | 1.0 MB | - |
| 5000 with kills | 0 | 38 (9) | 0.05 s / 0.20 s | 15 MB | 4.8 MB | - |

RAM and disk are per validator. These are not benchmarks: all validators share one disk, and real ML-DSA signatures are much larger.

Reliability tests:

- **Network partition:** a 2-2 split adds no blocks. In a 3-1 split only the majority continues. With randomly failing connections and lost replies the chains never differ. After reconnecting, all trades are committed and all chains are identical.
- **Long outage:** Validator_B was offline for 3 minutes and missed 211 blocks. It caught up in 2.7 seconds and led 27 more blocks. No trades were lost.
- **Full disk:** the validator refuses new trades with the reason, keeps already accepted ones, does not crash or damage files, and catches up once there is space.

---

## Phase 8 - Real ML-DSA Integration ✅

All signatures are real ML-DSA-44 (FIPS 204): trades, proposals, votes and every other message. Only `crypto.rs` knows the algorithm.

- **Library:** `aws-lc-rs` (AWS-LC). Building needs a C compiler; for ARM gateways, a cross compiler.
- **Sizes:** signature 2420 bytes, public key 1312 bytes. The security level can be raised in `crypto.rs` (ML-DSA-65: 3309-byte signatures).
- **Keys:** `keygen` creates `keys/<id>.key` (private, readable by its owner only) and `keys/<id>.pub`. A validator needs its own private key and everyone's public keys. Private keys must never be committed or shared.
- **Startup:** the signatures of all saved trades are verified, not only the hashes.
- **Encoding:** signatures are base64 text in the JSON. Lists of numbers were almost three times as large and slow enough to stall consensus.
- **Timeouts** grow with each failed round (up to 5 times), so slow validators can still agree on a large block.

Development results (all validators on one PC, not a benchmark): 5000 trades at 210 trades/s, 78 MB RAM and 34 MB disk per validator (6.7 KB per trade). All Phase 7 reliability tests pass with real signatures.

---

## Scalability Design

Status: planned, not implemented yet.

A single gateway validator is not expected to sustain 10,000 TPS. However, the overall network can scale toward that level by distributing validation across multiple validators and reducing on-chain transactions through settlement rollups and checkpoint-based pruning.

### 1. Distributed validators

| | |
|---|---|
| One validator | 100 TPS |
| 100 validators, each handling its own 100 TPS | 10,000 TPS for the network |

How it is built: the trades are divided among the validators, so that each handles only its own share. Today every validator checks and stores every trade, so this needs:

- Assigning each gateway to a share of the network (for example by region)
- A small group of validators per share, so that one failure does not stop it. The 100 TPS then counts per group.
- Settlement between shares

### 2. Gateway settlement rollups
```
100 gateways, each up to 100 TPS
        |
        v
Settlement gateway checks and combines the trades
        |
        v
Validators receive about 10 settlements
        |
        v
One settlement block
```

A settlement record holds:

- The energy totals per gateway
- The number of trades and their Merkle root
- The settlement period
- The settlement gateway's ML-DSA signature

How it is built: both gateways still sign every trade. The settlement gateway checks those signatures and keeps the signed trades, so any participant can prove a trade against the Merkle root or challenge a wrong total.

### 3. Checkpoints, Merkle proofs and pruning
```
Blocks
  |
  v
Checkpoint (signed by a majority of validators)
  |
  v
Merkle root
  |
  v
Old blocks pruned
  |
  v
Proof kept
```

- Old trades can still be proven after pruning. Block headers and Merkle roots stay on the chain, and the Merkle path of each trade is saved before its block is pruned.
- Archive nodes keep everything if regulations require it.
- Duplicate protection keeps working after pruning.

### 4. Configurable settlement interval

Energy is measured continuously. The settlement interval is a setting (for example 1 minute, 5 minutes, 15 minutes or 1 hour), never a fixed value.

`on-chain TPS = settlements per interval / interval in seconds`

### Build order

1. Settlement rollups with a configurable interval
2. Checkpoints, Merkle proofs and pruning
3. Distributed validators

---

## Phase 9 - Performance Benchmarking

**Goal:**\
Measure actual requirements, with real signatures.

Benchmark targets:

- One gateway validator: 100 TPS, with 1,000 TPS as the stretch goal
- Whole network: 10,000 TPS (see Scalability Design)

Results state both the on-chain settlements and the trades they represent.

Metrics to measure:

- Transactions per second (TPS)
- Block creation time
- Signature generation time
- Signature verification time
- Consensus latency
- Catch-up time
- CPU usage
- RAM usage
- Disk usage
- Network bandwidth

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

### ML-KEM

Encrypted communication between validators. Needed before they talk over a real network; until then they listen on localhost only.

---

## Future Research Features

Possible additions:

- Dynamic validator selection
- Offline transaction queue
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
- ✅ Rotating leader consensus
- ✅ Validator networking
- ✅ Pending trades saved to disk
- ✅ Multiple validator testing
- ✅ Real ML-DSA signatures

### Next

- ➡️ **Phase 9:** Performance benchmarking

---

## AI / Developer Instructions

> Do not rewrite completed phases. Continue from the current state and follow `PLAN.md` phase by phase to keep the architecture consistent.

