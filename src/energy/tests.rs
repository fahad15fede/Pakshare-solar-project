use super::*;
use crate::energy::archive::{find_proof, provable_trades};
use crate::local::wire::memory::{Faults, MemoryWire, cable};
use crate::network::{Message, Peers};
use crate::rollup::Periods;
use crate::storage::TestDir;
use crate::validator::blockchain::{ChainConfig, State as ChainState};
use crate::validator::consensus::ValidatorSet;
use crate::validator::server::{ServerConfig, ValidatorServer};
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

fn key(id: &str) -> MLDSA {
    MLDSA::new(id.to_string())
}

fn validators() -> ValidatorSet {
    ValidatorSet::new(vec![key("V")]).unwrap()
}

fn participants() -> Participants {
    ["A", "B", "C"].map(key).to_vec().into()
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

struct Nobody;

impl Peers for Nobody {
    fn ids(&self) -> Vec<String> {
        Vec::new()
    }

    fn broadcast(&self, _: Message, _: Duration) -> Receiver<Message> {
        channel().1
    }

    fn announce(&self, _: Message) {}

    fn ask(&self, _: &str, _: &Message, _: Duration) -> Option<Message> {
        None
    }
}

/// One validator, which is enough to decide alone, for all nodes in the test.
struct Net {
    dir: TestDir,
    validator: ValidatorServer,
    config: EnergyConfig,
}

impl Net {
    fn new() -> Self {
        let dir = TestDir::new();
        let config = ServerConfig {
            chain: ChainConfig {
                periods: Periods {
                    hour: Duration::from_secs(1),
                    hours_per_day: 2,
                },
                keep_blocks_for: Duration::from_secs(3),
                ..ChainConfig::default()
            },
            block_interval: Duration::ZERO,
            log: false,
            ..ServerConfig::default()
        };
        let validator = ValidatorServer::start(
            key("V"),
            validators(),
            participants(),
            None,
            Arc::new(Nobody),
            &dir.0.join("V"),
            config,
        );
        Net {
            validator: validator.unwrap(),
            dir,
            config: EnergyConfig {
                settlement_wait: Duration::from_millis(500),
                retry_after: Duration::from_millis(100),
                ask_interval: Duration::from_millis(100),
                check_interval: Duration::from_millis(100),
                link: LinkConfig {
                    reply_timeout: Duration::from_millis(100),
                    retries: 5,
                },
                log: false,
                ..EnergyConfig::default()
            },
        }
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.dir.0.join(id)
    }

    fn start(&self, id: &str, cables: Vec<(&str, MemoryWire)>) -> Energy {
        let cables = cables.into_iter().map(|(peer, wire)| {
            let wire: Box<dyn Wire> = Box::new(wire);
            (peer.to_string(), wire)
        });
        let handle = self.validator.handle();
        Energy::start(
            key(id),
            participants(),
            handle,
            cables.collect(),
            &self.dir(id),
            self.config.clone(),
        )
        .unwrap()
    }

    fn start_pair(&self) -> (Energy, Energy, Arc<Faults>) {
        let (a, b, faults) = cable();
        (self.start("A", vec![("B", a)]), self.start("B", vec![("A", b)]), faults)
    }

    fn chain(&self) -> ChainState {
        self.validator.handle().read_chain(|chain| chain.state().clone())
    }
}

impl Energy {
    fn now(&self) -> EnergyStatus {
        self.status().unwrap()
    }

    fn reading(&self, generated_wh: u64, used_wh: u64) {
        let time = now_ms().max(self.shared.core().state.last_reading + 1);
        self.add_reading(Reading { time, generated_wh, used_wh }).unwrap();
    }

    fn offer(&self, seller: &str, trades: &[Transaction]) -> Result<OfferAnswer, String> {
        self.shared.on_offer(seller, trades.to_vec())
    }

    fn settle(&self, (settlement, ids): (Settlement, Vec<String>)) -> Result<Vec<u8>, String> {
        self.shared.on_settlement("A", settlement, ids).map(|signature| signature.0)
    }
}

// A trade offered by A to B.
fn offer(energy_wh: u64) -> Transaction {
    Transaction::offer(true, "A".to_string(), "B".to_string(), energy_wh, energy_wh * 2, &key("A"))
}

fn settlement(trades: &[Transaction], sequence: u64) -> (Settlement, Vec<String>) {
    let ids = trades.iter().map(|tx| tx.id.clone()).collect();
    (Settlement::new(trades, "B", sequence, 1000, 2000, &key("A")), ids)
}

#[test]
fn ten_trades_become_a_settlement_that_can_be_proven() {
    let mut net = Net::new();
    // Only the number of trades counts here, however slow the machine is.
    net.config.settlement_wait = Duration::from_secs(3600);
    let (a, b, _faults) = net.start_pair();
    // 10 kWh, and a rest too small to sell.
    b.reading(0, 15_000);
    a.reading(12_050, 2_000);
    wait_until("settled", || net.chain().total_energy_wh == 10_000);
    let state = net.chain();
    assert_eq!(state.balances["A"].sold_wh, 10_000);
    assert_eq!(state.balances["B"].bought_wh, 10_000);
    // 10 kWh at 20 per kWh, counted in hundredths.
    assert_eq!((state.balances["A"].earned, state.balances["B"].paid), (20_000, 20_000));
    assert_eq!((a.now().available_wh, b.now().needed_wh), (50, 5_000));
    assert_eq!(state.next_settlements["A>B"], 10, "100 trades are 10 records");

    // The hour ends without new trades.
    wait_until("proven", || {
        [&a, &b].iter().all(|node| {
            let status = node.now();
            status.waiting_settlements == 0 && status.proven_settlements == 10
        })
    });
    for id in ["A", "B"] {
        let ids = provable_trades(&net.dir(id)).unwrap();
        assert_eq!(ids.len(), 100);
        let proof = find_proof(&net.dir(id), &ids[42]).unwrap().unwrap();
        assert_eq!((proof.trade.energy_wh, &proof.trade.id), (100, &ids[42]));
        assert_eq!(proof.settlement.energy_wh, 1000);
        assert!(proof.verify(&validators()));
    }
    assert!(find_proof(&net.dir("A"), "other").unwrap().is_none());

    // The detailed trades are deleted when they are old or use too much space.
    drop((a, b));
    net.config.max_archive_bytes = 1000;
    let a = net.start("A", vec![]);
    wait_until("deleted", || a.now().proven_settlements == 0);
    net.config.keep_trades_for = Duration::ZERO;
    net.config.max_archive_bytes = u64::MAX;
    let b = net.start("B", vec![]);
    wait_until("deleted", || b.now().proven_settlements == 0);
    assert_eq!(net.chain().balances["A"].sold_wh, 10_000);
}

#[test]
fn a_rest_is_settled_after_some_time() {
    let net = Net::new();
    let (a, b, _faults) = net.start_pair();
    b.reading(0, 1_350);
    a.reading(5_000, 0);
    wait_until("in the chain", || net.chain().total_energy_wh == 1_300);
    assert_eq!(net.chain().next_settlements["A>B"], 2);
    assert_eq!((a.now().available_wh, b.now().needed_wh), (3_700, 50));
    wait_until("told", || a.now().neighbours[0].energy.needed_wh == 50);
    assert!(a.now().neighbours[0].connected);
}

#[test]
fn surplus_is_never_promised_to_two_neighbours() {
    let net = Net::new();
    let ((to_b, b), (to_c, c)) = {
        let (to_b, b, _) = cable();
        let (to_c, c, _) = cable();
        ((to_b, b), (to_c, c))
    };
    let a = net.start("A", vec![("B", to_b), ("C", to_c)]);
    let (b, c) = (net.start("B", vec![("A", b)]), net.start("C", vec![("A", c)]));
    b.reading(0, 5_000);
    c.reading(0, 5_000);
    a.reading(5_000, 0);
    wait_until("in the chain", || net.chain().total_energy_wh >= 5_000);
    thread::sleep(Duration::from_millis(300));
    let balances = net.chain().balances;
    let bought = |id: &str| balances.get(id).map_or(0, |balance| balance.bought_wh);
    assert_eq!((balances["A"].sold_wh, bought("B") + bought("C")), (5_000, 5_000));
    assert_eq!((b.now().needed_wh + c.now().needed_wh, a.now().available_wh), (5_000, 0));
}

#[test]
fn a_bad_cable_loses_no_energy() {
    let net = Net::new();
    let (a, b, faults) = net.start_pair();
    faults.per_million.store(100, Ordering::Relaxed);
    b.reading(0, 10_000);
    for _ in 0..5 {
        a.reading(2_000, 0);
        faults.cut.store(true, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(150));
        faults.cut.store(false, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(150));
    }
    faults.per_million.store(0, Ordering::Relaxed);
    wait_until("in the chain", || net.chain().total_energy_wh == 10_000);
    let status = a.now();
    assert_eq!((status.available_wh, status.reserved_wh, b.now().needed_wh), (0, 0, 0));
}

#[test]
fn nothing_is_set_aside_for_a_missing_neighbour() {
    let net = Net::new();
    let (wire_a, wire_b, _) = cable();
    let a = net.start("A", vec![("B", wire_a)]);
    a.reading(1_000, 0);
    thread::sleep(Duration::from_millis(400));
    assert_eq!((a.now().available_wh, a.now().reserved_wh), (1_000, 0));
    let b = net.start("B", vec![("A", wire_b)]);
    b.reading(0, 1_000);
    wait_until("in the chain", || net.chain().total_energy_wh == 1_000);
}

#[test]
fn buyer_agrees_only_to_what_it_needs() {
    let net = Net::new();
    let b = net.start("B", vec![]);
    b.reading(0, 250);
    let refused = |tx: Transaction, expected: &str| {
        let answer = b.offer("A", &[tx]).unwrap();
        assert!(answer.signatures.is_empty());
        let reason = answer.reason.unwrap();
        assert!(reason.contains(expected), "{reason}");
    };
    refused(offer(300), "less or no energy");
    let mut tx = offer(100);
    tx.energy_wh = 200;
    refused(tx, "invalid seller signature");
    let mut tx = offer(100);
    tx.timestamp = "2020-01-01T00:00:00Z".to_string();
    refused(tx, "too old");
    let direct = Transaction::new("A".to_string(), "B".to_string(), 100, &key("A"));
    refused(direct, "settled directly");
    refused(offer(99), "below 100 Wh");
    let ids = ("A".to_string(), "B".to_string());
    let expensive = Transaction::offer(true, ids.0, ids.1, 100, 201, &key("A"));
    refused(expensive, "price is too high");
    assert!(b.offer("C", &[offer(100)]).is_err());
    assert_eq!(b.now().needed_wh, 250);

    // Only the first two fit. The same offer again gives the same answer and
    // counts once.
    let trades = [offer(100), offer(100), offer(100)];
    let first = b.offer("A", &trades).unwrap();
    let again = b.offer("A", &trades).unwrap();
    assert_eq!((first.signatures.len(), first.needed_wh), (2, 50));
    assert_eq!(first.signatures, again.signatures);
    assert_eq!(b.now().needed_wh, 50);
    let mut changed = trades[0].clone();
    changed.energy_wh = 1;
    assert!(b.offer("A", &[changed]).is_err());

    // A refused trade stays refused, because the seller sells it elsewhere.
    b.reading(0, 1_000);
    refused(trades[2].clone(), "refused before");
    let twice = offer(100);
    b.offer("A", &[twice.clone(), twice]).unwrap();
    assert_eq!(b.now().needed_wh, 950);
}

#[test]
fn buyer_confirms_only_its_own_trades() {
    let net = Net::new();
    let b = net.start("B", vec![]);
    b.reading(0, 1_000);
    let trades = [offer(100), offer(200), offer(300)];
    assert_eq!(b.offer("A", &trades).unwrap().signatures.len(), 3);
    let refused = |offer: (Settlement, Vec<String>), expected: &str| {
        let error = b.settle(offer).unwrap_err();
        assert!(error.contains(expected), "{error}");
    };
    refused(settlement(&[trades[0].clone(), offer(500)], 0), "did not agree");
    refused(settlement(&[trades[0].clone(), trades[0].clone()], 0), "listed twice");
    refused(settlement(&trades, 1), "expected settlement 0");
    refused(settlement(&[], 0), "does not match");
    let mut wrong = settlement(&trades, 0);
    wrong.1.pop();
    refused(wrong, "does not match");
    let mut wrong = settlement(&trades, 0);
    wrong.0.period_end += 1;
    refused(wrong, "invalid seller signature");
    assert_eq!(b.now().waiting_settlements, 0);

    let good = settlement(&trades[..2], 0);
    let first = b.settle(good.clone()).unwrap();
    // Repeated, also after a restart: the same signature.
    drop(b);
    let b = net.start("B", vec![]);
    assert_eq!(b.settle(good).unwrap(), first);
    assert_eq!((b.now().waiting_settlements, b.now().unsettled_bought_wh), (1, 300));
    // A trade cannot be settled again under another number.
    let error = b.settle(settlement(&trades, 1)).unwrap_err();
    assert!(error.contains("did not agree"), "{error}");
}

#[test]
fn saving_a_batch_can_be_interrupted() {
    let net = Net::new();
    let b = net.start("B", vec![]);
    b.reading(0, 1_000);
    let trades = [offer(100), offer(200)];
    b.offer("A", &trades).unwrap();
    let settlement = settlement(&trades, 0);
    let first = b.settle(settlement.clone()).unwrap();
    assert_eq!(b.now().unsettled_bought_wh, 0);
    let journal = net.dir("B").join("journal.json");
    let before = fs::read(&journal).unwrap();
    wait_until("saved as a batch", || b.shared.core().state.outbox.is_empty());
    drop(b);
    // As if the batch was written, but not that it was.
    fs::write(&journal, before).unwrap();
    let b = net.start("B", vec![]);
    assert_eq!(b.settle(settlement.clone()).unwrap(), first);
    wait_until("saved again", || b.shared.core().state.outbox.is_empty());
    assert_eq!(b.settle(settlement).unwrap(), first);
    assert_eq!(b.now().waiting_settlements, 1);
}

#[test]
fn seller_goes_on_if_the_buyer_delivered_the_settlement() {
    let mut net = Net::new();
    net.config.settlement_wait = Duration::ZERO;
    let (wire_a, wire_b, _) = cable();
    let a = net.start("A", vec![("B", wire_a)]);
    // A sold something and proposed a settlement, but never got the answer.
    let mut tx = offer(100);
    tx.buyer_signature = Some(key("B").sign(&tx.signing_data()));
    a.reading(1_000, 0);
    let (proposed, _) = settlement(std::slice::from_ref(&tx), 0);
    let signatures = vec![Signature(tx.buyer_signature.clone().unwrap())];
    let events = vec![
        Event::Offered(vec![tx]),
        Event::Answered { buyer: "B".to_string(), signatures },
        Event::Proposed(Box::new(proposed.clone())),
    ];
    a.shared.core().record(events).unwrap();
    let mut signed = proposed.clone();
    signed.buyer_signature = Some(key("B").sign(&proposed.signing_data()));
    net.validator.handle().submit(signed.into()).unwrap();
    // The next one follows without a gap.
    let mut b = State::default();
    b.partner("A").next_purchase = 1;
    fs::create_dir_all(net.dir("B")).unwrap();
    let mut line = serde_json::to_vec(&Event::State(Box::new(b))).unwrap();
    line.push(b'\n');
    fs::write(net.dir("B").join("journal.json"), line).unwrap();
    let b = net.start("B", vec![("A", wire_b)]);
    wait_until("settled", || a.now().unsettled_sold_wh == 0);
    b.reading(0, 900);
    wait_until("in the chain", || net.chain().total_energy_wh == 1_000);
    wait_until("proven", || a.now().waiting_settlements == 0);
}

#[test]
fn readings_count_once_and_survive_a_restart() {
    let net = Net::new();
    let b = net.start("B", vec![]);
    let mut reading = Reading { time: now_ms(), generated_wh: 300, used_wh: 100 };
    assert!(b.add_reading(reading.clone()).is_ok());
    assert_eq!(b.add_reading(reading.clone()).unwrap_err(), ALREADY_RECORDED);
    assert_eq!((b.now().available_wh, b.now().needed_wh), (200, 0));
    reading.time = now_ms() + 60 * 60 * 1000;
    assert!(b.add_reading(reading).is_err());
    b.reading(0, 900);
    b.offer("A", &[offer(100), offer(200)]).unwrap();
    let before = b.shared.core().state.clone();
    drop(b);
    assert_eq!(net.start("B", vec![]).shared.core().state, before);
}

#[test]
fn a_delayed_settlement_does_not_cost_others_their_proof() {
    let net = Net::new();
    let signed = |sequence: u64| {
        let mut tx = offer(100);
        tx.buyer_signature = Some(key("B").sign(&tx.signing_data()));
        let (mut settlement, _) = settlement(std::slice::from_ref(&tx), sequence);
        settlement.buyer_signature = Some(key("B").sign(&settlement.signing_data()));
        Settled { settlement, trades: vec![tx] }
    };
    // The second one has to wait, because the ones between are missing.
    let batch = [signed(0), signed(5)];
    Archive::open(&net.dir("B")).unwrap().save_batch(0, &batch).unwrap();
    let b = net.start("B", vec![]);
    wait_until("one proven", || b.now().proven_settlements == 1);
    assert_eq!(b.now().waiting_settlements, 1);
    let proof = find_proof(&net.dir("B"), &batch[0].trades[0].id).unwrap().unwrap();
    assert!(proof.verify(&validators()));
    drop(b);
    let b = net.start("B", vec![]);
    assert_eq!((b.now().proven_settlements, b.now().waiting_settlements), (1, 1));
}
