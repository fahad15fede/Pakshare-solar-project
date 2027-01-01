# Electro-Share - Edge Blockchain Plan

## Project Overview

A lightweight, post-quantum-only blockchain written in Rust for a decentralized solar energy trading network.

The goal is not a server blockchain. It is a decentralized network of thousands of lightweight solar inverter validator nodes.

The current design is in [Final Design Baseline v0.1](#architecture---final-design-baseline-v01-). Phases 1 to 8 describe how it was built.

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
├── main.rs          commands
├── node.rs          one node: all parts together
├── local/           RS-485 links to nearby homes
├── energy/          allocation, trades, settlements, own archive
├── validator/       consensus, blocks, voting, chain
├── rollup/          hourly blocks, and days to decades
├── storage/         files, pruning, crash-safe journal
├── testing/         networks of many processes, benchmarks
├── overlay.rs       partial mesh over the internet
├── registry.rs      authorized nodes, groups and cables
├── secure.rs        encrypted sessions (ML-KEM)
├── network.rs       signed messages
├── settlement.rs    settlement records and proofs
├── transaction.rs
├── merkle.rs
└── crypto.rs        ML-DSA
```

### Transaction System ✅

Transaction structure:
```
Transaction
├── id
├── seller_node
├── buyer_node
├── energy_wh
├── price
├── timestamp
├── rollup (settled as part of a settlement, or directly)
├── seller_signature
└── buyer_signature (mandatory)
```

Features:

- Unique transaction IDs
- Energy transaction data
- Timestamp generation
- Serialization support

### Transaction Authorization

The final design uses two-party node confirmation:

- Seller node signs the energy offer.
- Buyer node confirms the purchase.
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
Trade ──► Validator ──► Mempool ──► Block creation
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
├── hourly (hash of the hourly block, if an hour ended)
├── checkpoint (hash of the daily checkpoint, if a day ended)
├── transactions (single trades and settlements)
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
- Rebuild the state (balances, settled trades) on startup, so old transactions stay rejected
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

Transport in this phase: TCP with one JSON message per line. **Since baseline v0.1**, nodes use encrypted connections with CBOR, and the edge node messages below are exchanged over RS-485.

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
- `SETTLEMENT`, `PROOF_REQUEST` / `PROOF_RESPONSE` (from edge nodes)
- `TRADE_OFFER` / `TRADE_ANSWER`, `SETTLEMENT_OFFER` / `SETTLEMENT_ANSWER` (between edge nodes)
- `READING` (from the inverter to its own edge node)
- `LEDGER_REQUEST` / `LEDGER_RESPONSE` (hourly blocks, and checkpoints of days to decades)
- `STATE_REQUEST` / `STATE_RESPONSE`
- `ACK`

Implemented:

- Signed proposals and votes, verified on receipt
- Block synchronization for validators that are behind
- Offline leader: after a timeout (3 seconds), the next validator leads. Leader: `(height + round) % validator_count`
- Votes are saved to disk before they are sent, and a replacement leader must repeat a block that may already be approved, so crashes cannot split the chain

Known limits:

- 3 of 4 validators must be online
- Validators listened on localhost only, until messages were encrypted (baseline v0.1)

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

- **Library:** `aws-lc-rs` (AWS-LC). Building needs a C compiler; for ARM edge nodes, a cross compiler.
- **Sizes:** signature 2420 bytes, public key 1312 bytes. The security level can be raised in `crypto.rs` (ML-DSA-65: 3309-byte signatures).
- **Keys:** `keygen` creates `keys/<id>.key` (private, readable by its owner only) and `keys/<id>.pub`. A validator needs its own private key and everyone's public keys. Private keys must never be committed or shared.
- **Startup:** all hashes and links are verified, and the signed votes for the newest block, which cover everything before it.
- **Encoding:** signatures are base64 text in the JSON. Lists of numbers were almost three times as large and slow enough to stall consensus.
- **Timeouts** grow with each failed round (up to 5 times), so slow validators can still agree on a large block.

Development results (all validators on one PC, not a benchmark): 5000 trades at 210 trades/s, 78 MB RAM and 34 MB disk per validator (6.7 KB per trade). All Phase 7 reliability tests pass with real signatures.

---

## Architecture - Final Design Baseline v0.1 ✅

This replaces the roles described in earlier phases. There are no separate edge nodes and validators any more.

**One node = one solar inverter + full blockchain node + validator.** Target: 2 cores, at most 1 GB RAM, 8 GB storage. The network grows by adding nodes.
```
        Solar inverter
              |
+-------------v--------------+
| Electro-Share node         |
|  RS-485 communication      |---- cable ---- nearby homes (one cable each)
|  Energy allocation         |
|  Blockchain node services  |---- internet -- other nodes (partial mesh)
+----------------------------+
```

### Groups

Nodes joined by cables form a small group, for example of 4. A group validates its own trades, and more than half of it must agree. Groups learn each other's signed daily checkpoints. Because every group works at the same time, capacity grows with the number of nodes instead of every node checking everything.

### Local communication (RS-485)

- Every cable is an independent link between two homes with its own encrypted session. A broken cable affects only that link.
- Neighbours exchange their available energy, trade offers, confirmations and settlements.
- Frames: CBOR, at most 1024 bytes, CRC-32C, 16-byte addresses, timeouts, retries and duplicate detection.
- Full-duplex (4-wire) RS-485 is expected.

To decide for the hardware: number of transceivers and UARTs per node, cable topology (point-to-point), termination and biasing at the ends, isolation, surge protection. **Speed matters:** a trade needs about 5 KB, so 100 trades per second over a single cable need about 5 Mbit/s. Spread over several cables it is less for each.

### Global communication (internet)

- Partial mesh: each node keeps connections to at most 6 nodes of its group and 2 of other groups.
- Transactions, blocks and votes are passed on from node to node, and duplicates are dropped.
- Only nodes in the authorized registry (`network.json`) can connect.
- Today: encrypted TCP connections to the addresses in the registry. **Not built yet:** libp2p, QUIC, bootstrap/rendezvous servers, hole punching and relays. Those servers will not validate or vote.

### Energy allocation

Surplus is reserved before it is offered, so the same energy is never promised to two neighbours. A reservation stays until the neighbour answers. Expiry, priority and settlement rules come later.

### From trade to checkpoint

| Layer | What | When |
|---|---|---|
| Micro transaction | 0.1 kWh, signed by seller and buyer (about 7 KB) | Every trade |
| Settlement | Merkle root of the trades, signed by both | After 10 trades, or 60 seconds (both configurable) |
| Settlement block | Settlements of a group, with votes | At most one per second |
| Hourly block | Hour ID, start and end, totals, sellers and buyers, settlement IDs, Merkle root, balance changes, validator signatures | Every hour |
| Daily checkpoint | Date, energy, balances, 24 hourly roots, state hash, validator signatures | Every day |
| Weekly checkpoint | Totals, balances, state hash, hashes of its days | Monday to Sunday, cut at the end of a month |
| Monthly checkpoint | The same, hashes of its weeks | Every calendar month |
| Yearly checkpoint | The same, hashes of its months | Every calendar year |
| 10-year checkpoint | The same, hashes of its years | Every ten years, from the first year of the chain |

Weeks and everything longer are rolled up with the first daily checkpoint after their end.

Energy is stored in Wh and money in paisa, as whole numbers.

### Pruning

Pruning compresses history. It does not lose what is needed to verify it.

| | Kept |
|---|---|
| Signatures of single settlements | Until their hour is over. After that the votes on the hour prove them (about 10 times smaller) |
| Settlement blocks | 1 day after their hour, and always until the daily checkpoint |
| Hourly blocks | Until the daily checkpoint, and as long as their settlement blocks |
| A node's own trades, with proofs | 1 week, at most 1 GB |
| Daily checkpoints | Until their week is rolled up |
| Weekly, monthly and yearly checkpoints | Until the next longer one replaces them |
| 10-year checkpoints | Forever |

Each daily checkpoint contains the hashes of all longer checkpoints and days that are kept, so the votes for it confirm them too. `week`, `month`, `year` and `decade` show them and check those votes.

`prove` saves a trade with its proof to a file that anyone with the validators' public keys can check. To prove a trade after more than a week, save that file in time.

### Security

- **ML-DSA-44:** identity, trades, settlements, votes and messages. Only `crypto.rs` knows the algorithm.
- **ML-KEM-768:** new session keys, on cables and on the internet.
- **ChaCha20-Poly1305:** encryption. **SHA-256:** hashes and Merkle trees.
- Transport security (`secure.rs`) is separate from blockchain signatures. QUIC and libp2p alone do not guarantee post-quantum security, so they must run underneath this layer and be tested separately.

### Offline operation

- Without internet, trading over RS-485 goes on. Settlements are saved, and are not final until consensus.
- After reconnecting, a node authenticates its peers, downloads and verifies missing blocks or the newest checkpoint, and delivers what is waiting.

### Commands
```
cargo run --release                                    # demo of everything
cargo run --release -- keygen 2 4                      # test network: 2 groups of 4
cargo run --release -- keygen Node_001                 # key of one real device
cargo run --release -- node Node_001
cargo run --release -- reading Node_001 5000 3000      # generated and used Wh
cargo run --release -- status Node_001                 # also: hour, energy, day, week, month, year, decade
cargo run --release -- prove <trade ID>
cargo run --release -- verify proof_<trade ID>.json
cargo run --release -- network 2 4 1000 --kill         # groups, size, trades each
cargo run --release -- bench 1 4 100 20                # groups, size, TPS per node, seconds
cargo run --release -- stress 600 --kill               # or: --outage 15
scripts/full_disk_test.sh
```

Running the program with an unknown command lists all commands and settings (`ELECTRO_SHARE_...`).

### Known limits

- `reading` stands in for the inverter. The driver for a real one is still to be written.
- RS-485 was tested only with simulated cables and ports. No real transceivers or ARM boards yet.
- Homes trade only with neighbours in their own group.
- Nodes may crash or lose their connection, but are trusted not to cheat together (no Byzantine consensus). In a group of 4, 3 must be online.
- A proof needs the settlement block, so a node that is offline for longer than blocks are kept (1 day) cannot get it any more. The settlement still counts.
- Prices are settings of each node. There is no market, and no money is moved.

---

## Phase 9 - Performance Benchmarking (in progress)

`Network TPS = number of nodes x trades per node per second`. The target is 100 nodes x 100 TPS = 10,000 TPS.

Results with real signatures, all nodes on one development PC (12 threads, one disk):

| | Result |
|---|---|
| 1 group of 4, 100 TPS per node wanted | **105 per node**, 12% of one core, 36 MB RAM |
| 1 group of 4, 200 TPS per node wanted | 147 per node, 22% of one core (earlier build) |
| 100 nodes in 25 groups | 1,200 to 1,700 TPS together, 17 to 19 MB RAM per node. The PC is the limit |
| Internet traffic at 100 TPS per node | about 0.5 MB/s (4 Mbit/s) sent per node |
| Storage at nonstop 100 TPS | estimated 10 GB per node, after pruning |

- ✅ 100 TPS per node is reached on the PC.
- ✅ 100 validators run together.
- ❌ **10,000 TPS has not been measured.** It follows from 25 groups x 400 TPS, if every node has its own device. Proving it needs more machines.

Reliability on this version: 116 tests pass. 4,000 trades with about 70 random kills lost no energy and no proof (3 runs). The outage and full-disk tests pass.

Still to measure: hourly and daily rollup time, consensus latency, signature time, and all of the above on the real device.

---

## Phase 10 - Edge Optimization

Target: 2 cores, 1 GB RAM, 8 GB storage, Buildroot Linux on ARM.

Done:

- Streaming instead of loading history into memory
- Batched votes, settlements and disk writes; sequential files
- Small active database, everything else pruned
- Fewer wake-ups while idle (2% of a PC core per node)

Next:

1. Measure on a real ARM board
2. Test real RS-485 transceivers and choose the speed
3. Read a real inverter
4. Internet: discovery, NAT traversal and relays, then QUIC
5. Reservation expiry, priority and settlement rules

---

## Future Research Features

- Trades between groups
- Dynamic validator selection
- Validator reputation
- Byzantine consensus

---

## Current Status

- ✅ **Phases 1-8**
- ✅ **Final design baseline v0.1**, except the internet services and reservation rules listed above
- ➡️ **Phase 9:** benchmarks on real devices and several machines
- **Phase 10:** edge optimization

---

## AI / Developer Instructions

> Do not rewrite completed phases. Continue from the current state and follow `plan.md` phase by phase to keep the architecture consistent. Do not use the word "gateway": every device is a node.
