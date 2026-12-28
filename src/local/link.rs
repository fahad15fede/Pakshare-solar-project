//! Requests and replies over one cable.
//!
//! - Every request has a number and is repeated until its reply arrives or the
//!   retries are used up.
//! - The other side answers a repeated request with the saved reply and does not
//!   handle it twice.
//! - Fragments that arrived are kept, so a repeat only has to fill the gaps.
//! - Everything but the handshake is encrypted.
//!
//! After a restart there is a new session, and a request may be handled again.
//! Whatever is sent over a link must therefore be safe to repeat.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::MLDSA;
use crate::local::frame::{Decoder, Frame, Kind, address, split};
use crate::local::wire::Wire;
use crate::secure::{self, Hello, HelloReply, Pending, Purpose, Session, SessionId};

/// Replies kept for repeated requests, and messages put together at a time.
const KEEP_REPLIES: usize = 32;
const MAX_PARTIAL: usize = 16;
/// Most fragments of one message: 4 MB.
const MAX_FRAGMENTS: u16 = 4096;
const REOPEN_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// How long to wait for a reply after sending, or for its next part.
    pub reply_timeout: Duration,
    /// How often to send again before giving up.
    pub retries: u32,
}

impl Default for LinkConfig {
    fn default() -> Self {
        LinkConfig {
            reply_timeout: Duration::from_millis(1500),
            retries: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// The other node does not answer. It may still have got the request.
    NoReply,
    TooLarge,
    Stopped,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReply => write!(f, "no reply over the local link"),
            Self::TooLarge => write!(f, "message is too large for the local link"),
            Self::Stopped => write!(f, "the local link is stopped"),
        }
    }
}

impl std::error::Error for LinkError {}

pub type Handler = Box<dyn Fn(Vec<u8>) -> Vec<u8> + Send + Sync>;

pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("messages always serialize to CBOR");
    bytes
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    ciborium::from_reader(bytes).ok()
}

/// A message of which some fragments are here.
struct Partial {
    parts: Vec<Option<Vec<u8>>>,
    missing: usize,
    started: Instant,
}

#[derive(Default)]
struct State {
    session: Option<Arc<Session>>,
    /// Answered, but the other side has not used it yet.
    candidate: Option<Arc<Session>>,
    /// The last answered `Hello` with the reply, in case that got lost.
    answered: Option<(Vec<u8>, Vec<u8>)>,
    hello: Option<(Pending, Instant)>,
    next_number: u64,
    /// Requests that wait for a reply, which is filled in here.
    waiting: HashMap<u64, Option<Vec<u8>>>,
    partial: HashMap<(Kind, SessionId, u64), Partial>,
    /// Last sign of life within a reply that is on its way.
    last_part: Option<Instant>,
    /// Handled requests with their replies, None while being handled.
    replies: BTreeMap<u64, Option<Vec<u8>>>,
    /// Requests below this number are too old to be answered again.
    oldest: u64,
}

impl State {
    fn start_session(&mut self, session: Arc<Session>) {
        self.session = Some(session);
        self.candidate = None;
        self.next_number = 0;
        self.waiting.clear();
        self.partial.clear();
        self.replies.clear();
        self.oldest = 0;
    }
}

struct Job {
    session: Arc<Session>,
    number: u64,
    data: Vec<u8>,
}

struct Shared {
    key: MLDSA,
    peer: MLDSA,
    wire: Box<dyn Wire>,
    config: LinkConfig,
    state: Mutex<State>,
    changed: Condvar,
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    stop: AtomicBool,
}

/// One end of a cable, running in background threads. Dropping it stops it.
pub struct Link {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Link {
    /// `handler` answers the requests of the other node, one at a time.
    pub fn start(
        key: MLDSA,
        peer: MLDSA,
        wire: Box<dyn Wire>,
        config: LinkConfig,
        handler: Handler,
    ) -> Self {
        let shared = Arc::new(Shared {
            key,
            peer,
            wire,
            config,
            state: Mutex::default(),
            changed: Condvar::new(),
            writer: Mutex::new(None),
            stop: AtomicBool::new(false),
        });
        let (jobs, todo) = channel();
        let (reader, worker) = (shared.clone(), shared.clone());
        let threads = vec![
            thread::spawn(move || reader.read(&jobs)),
            thread::spawn(move || worker.work(&todo, &handler)),
        ];
        Link { shared, threads }
    }

    pub fn peer(&self) -> &str {
        &self.shared.peer.public_key_id
    }

    /// Whether the other node was there the last time.
    pub fn is_connected(&self) -> bool {
        self.shared.state().session.is_some()
    }

    /// Sends a request and waits for the reply.
    pub fn request(&self, data: &[u8]) -> Result<Vec<u8>, LinkError> {
        self.shared.request(data)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.changed.notify_all();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("a link thread crashed")
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    // The node with the lower ID starts sessions, so that never both do.
    fn is_first(&self) -> bool {
        self.key.public_key_id < self.peer.public_key_id
    }

    // ---- Sending ----

    fn frames(&self, kind: Kind, session: SessionId, number: u64, data: &[u8]) -> Option<Vec<Vec<u8>>> {
        let frame = Frame {
            kind,
            from: address(&self.key.public_key_id),
            to: address(&self.peer.public_key_id),
            session,
            number,
            fragment: 0,
            fragments: 1,
            data: Vec::new(),
        };
        split(&frame, data).filter(|frames| frames.len() <= usize::from(MAX_FRAGMENTS))
    }

    // Fails silently, just like a cable. Frames of several messages may mix.
    fn send(&self, frames: &[Vec<u8>]) {
        for frame in frames {
            let mut writer = self.writer.lock().expect("a link thread crashed");
            let Some(port) = writer.as_mut() else { return };
            if port.write_all(frame).and_then(|()| port.flush()).is_err() {
                // The reader notices the same and opens the port again.
                *writer = None;
            }
        }
    }

    fn send_message(&self, kind: Kind, session: SessionId, number: u64, data: &[u8]) {
        self.send(&self.frames(kind, session, number, data).unwrap_or_default());
    }

    // Asks for a session, unless that was just done.
    fn ask_for_session(&self) {
        if !self.is_first() {
            return self.send_message(Kind::NoSession, SessionId::default(), 0, &[]);
        }
        let data = {
            let mut state = self.state();
            let is_new = |time: &Instant| time.elapsed() < self.config.reply_timeout / 2;
            if state.hello.as_ref().is_some_and(|(_, time)| is_new(time)) {
                return;
            }
            // The same one again, since its answer may only be late.
            let pending = match state.hello.take() {
                Some((pending, _)) => pending,
                None => secure::hello(Purpose::LocalLink, &self.key, &self.peer.public_key_id),
            };
            let data = encode(pending.hello());
            state.hello = Some((pending, Instant::now()));
            data
        };
        self.send_message(Kind::Hello, SessionId::default(), 0, &data);
    }

    // Waits on the state until `done` returns something.
    fn wait_for<T>(
        &self,
        timeout: Duration,
        mut done: impl FnMut(&mut State) -> Option<T>,
    ) -> Option<T> {
        let mut deadline = Instant::now() + timeout;
        let mut state = self.state();
        loop {
            if let Some(result) = done(&mut state) {
                return Some(result);
            }
            // Large replies take long, but keep arriving.
            if let Some(time) = state.last_part {
                deadline = deadline.max(time + self.config.reply_timeout);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || self.stopping() {
                return None;
            }
            let waited = self.changed.wait_timeout(state, left);
            state = waited.expect("a link thread crashed").0;
        }
    }

    fn request(&self, data: &[u8]) -> Result<Vec<u8>, LinkError> {
        // The number and frames, for as long as the session is the same.
        let mut sent: Option<(Arc<Session>, u64, Vec<Vec<u8>>)> = None;
        for _ in 0..=self.config.retries {
            if self.stopping() {
                return Err(LinkError::Stopped);
            }
            let current = self.state().session.clone();
            let session = match current {
                Some(session) => session,
                None => {
                    self.ask_for_session();
                    let found = self.wait_for(self.config.reply_timeout, |s| s.session.clone());
                    let Some(session) = found else { continue };
                    session
                }
            };
            let is_same = sent.as_ref().is_some_and(|(used, ..)| Arc::ptr_eq(used, &session));
            if !is_same {
                let number = {
                    let mut state = self.state();
                    if !state.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                        continue;
                    }
                    state.next_number += 1;
                    let number = state.next_number;
                    state.waiting.insert(number, None);
                    number
                };
                let sealed = session.seal(Kind::Request as u8, number, data.to_vec());
                let frames = self.frames(Kind::Request, session.id, number, &sealed);
                let Some(frames) = frames else {
                    self.state().waiting.remove(&number);
                    return Err(LinkError::TooLarge);
                };
                sent = Some((session, number, frames));
            }
            let Some((session, number, frames)) = &sent else { continue };
            self.send(frames);
            let bytes = frames.iter().map(Vec::len).sum();
            let timeout = self.config.reply_timeout + self.wire.sending_time(bytes) * 2;
            // Stops early if there is a new session, to send it again in that.
            let reply = self.wait_for(timeout, |state| {
                if !state.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, session)) {
                    return Some(None);
                }
                state.waiting.get_mut(number).and_then(Option::take).map(Some)
            });
            if let Some(Some(reply)) = reply {
                self.state().waiting.remove(number);
                return Ok(reply);
            }
        }
        if let Some((session, number, _)) = sent {
            let mut state = self.state();
            if state.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                state.waiting.remove(&number);
            }
        }
        Err(if self.stopping() { LinkError::Stopped } else { LinkError::NoReply })
    }

    // ---- Receiving ----

    fn read(&self, jobs: &Sender<Job>) {
        while !self.stopping() {
            let Ok(mut port) = self.wire.open() else {
                thread::sleep(REOPEN_INTERVAL);
                continue;
            };
            *self.writer.lock().expect("a link thread crashed") = Some(port.writer);
            let mut decoder = Decoder::default();
            let mut buffer = [0; 4096];
            while !self.stopping() {
                match port.reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => decoder.add(&buffer[..count]),
                    Err(e) if is_timeout(&e) => {}
                    Err(_) => break,
                }
                while let Some(frame) = decoder.next_frame() {
                    self.receive(frame, jobs);
                }
            }
            *self.writer.lock().expect("a link thread crashed") = None;
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn receive(&self, frame: Frame, jobs: &Sender<Job>) {
        let ids = (address(&self.peer.public_key_id), address(&self.key.public_key_id));
        // Someone else's cable, or our own frames echoed back.
        if (frame.from, frame.to) != ids || frame.fragments > MAX_FRAGMENTS {
            return;
        }
        let (kind, id, number) = (frame.kind, frame.session, frame.number);
        let mut state = self.state();
        let is_encrypted = matches!(kind, Kind::Ready | Kind::Request | Kind::Reply);
        let mut session = None;
        if is_encrypted {
            let known = [&state.session, &state.candidate].into_iter().flatten();
            session = known.into_iter().find(|session| session.id == id).cloned();
            if session.is_none() {
                drop(state);
                // Once per message is enough.
                if frame.fragment + 1 == frame.fragments {
                    self.on_unknown_session(id);
                }
                return;
            }
        }
        if kind == Kind::Request
            && let Some(reply) = state.replies.get(&number)
            && state.session.as_ref().is_some_and(|s| s.id == id)
        {
            // The last fragment stands for the whole repeated request.
            let reply = reply.clone().filter(|_| frame.fragment + 1 == frame.fragments);
            drop(state);
            if let Some(reply) = reply {
                self.send_message(Kind::Reply, id, number, &reply);
            }
            return;
        }
        if kind == Kind::Reply {
            if !state.waiting.contains_key(&number) {
                return;
            }
            state.last_part = Some(Instant::now());
        }
        let Some(data) = state.put_together(frame) else { return };
        let Some(session) = session else {
            drop(state);
            return self.on_handshake(kind, id, &data);
        };
        let Some(data) = session.open(kind as u8, number, data) else { return };
        // The other side has the keys, so a new session can be used.
        if state.candidate.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
            state.start_session(session.clone());
            self.changed.notify_all();
        }
        match kind {
            Kind::Request => {
                if number < state.oldest || state.replies.contains_key(&number) {
                    return;
                }
                state.replies.insert(number, None);
                while state.replies.len() > KEEP_REPLIES {
                    let first = state.replies.pop_first();
                    state.oldest = first.map_or(0, |(number, _)| number + 1);
                }
                let _ = jobs.send(Job { session, number, data });
            }
            Kind::Reply => {
                state.last_part = None;
                if let Some(reply) = state.waiting.get_mut(&number) {
                    *reply = Some(data);
                }
                self.changed.notify_all();
            }
            _ => {}
        }
    }

    fn on_unknown_session(&self, id: SessionId) {
        if self.is_first() {
            self.ask_for_session();
        } else {
            self.send_message(Kind::NoSession, id, 0, &[]);
        }
    }

    fn on_handshake(&self, kind: Kind, id: SessionId, data: &[u8]) {
        match kind {
            Kind::NoSession if self.is_first() => {
                let mut state = self.state();
                // An old message must not end a session that works.
                let current = state.session.as_ref().map(|session| session.id);
                if current == Some(id) || id == SessionId::default() {
                    state.session = None;
                }
                let is_missing = state.session.is_none();
                drop(state);
                if is_missing {
                    self.ask_for_session();
                }
            }
            Kind::Hello if !self.is_first() => {
                let known = self.state().answered.clone();
                if let Some((_, reply)) = known.filter(|(hello, _)| hello == data) {
                    return self.send_message(Kind::HelloReply, SessionId::default(), 0, &reply);
                }
                let Some(hello) = decode::<Hello>(data) else { return };
                let answer = secure::answer(Purpose::LocalLink, &self.key, &self.peer, &hello);
                let Some((reply, session)) = answer else { return };
                let reply = encode(&reply);
                let mut state = self.state();
                state.candidate = Some(Arc::new(session));
                state.answered = Some((data.to_vec(), reply.clone()));
                drop(state);
                self.send_message(Kind::HelloReply, SessionId::default(), 0, &reply);
            }
            Kind::HelloReply if self.is_first() => {
                let Some(reply) = decode::<HelloReply>(data) else { return };
                let mut state = self.state();
                let pending = state.hello.as_ref();
                let session = pending.and_then(|(pending, _)| pending.finish(&self.peer, &reply));
                let Some(session) = session.map(Arc::new) else { return };
                state.hello = None;
                state.start_session(session.clone());
                self.changed.notify_all();
                drop(state);
                let ready = session.seal(Kind::Ready as u8, 0, Vec::new());
                self.send_message(Kind::Ready, session.id, 0, &ready);
            }
            _ => {}
        }
    }

    fn work(&self, jobs: &Receiver<Job>, handler: &Handler) {
        while !self.stopping() {
            let job = match jobs.recv_timeout(Duration::from_millis(200)) {
                Ok(job) => job,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let (session, number) = (job.session, job.number);
            let reply = session.seal(Kind::Reply as u8, number, handler(job.data));
            let mut state = self.state();
            if !state.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                continue;
            }
            if let Some(saved) = state.replies.get_mut(&number) {
                *saved = Some(reply.clone());
            }
            drop(state);
            self.send_message(Kind::Reply, session.id, number, &reply);
        }
    }
}

impl State {
    // Adds a fragment and returns the message once it is complete.
    fn put_together(&mut self, frame: Frame) -> Option<Vec<u8>> {
        if frame.fragments == 1 {
            return Some(frame.data);
        }
        let key = (frame.kind, frame.session, frame.number);
        if !self.partial.contains_key(&key) && self.partial.len() >= MAX_PARTIAL {
            let oldest = self.partial.iter().min_by_key(|(_, partial)| partial.started);
            let oldest = oldest.map(|(key, _)| *key);
            oldest.and_then(|key| self.partial.remove(&key));
        }
        let count = usize::from(frame.fragments);
        let new = || Partial {
            parts: vec![None; count],
            missing: count,
            started: Instant::now(),
        };
        let partial = self.partial.entry(key).or_insert_with(new);
        // Handshakes all have the same number, so this may be a newer one.
        let is_changed = |part: &Option<Vec<u8>>| part.as_ref().is_some_and(|p| *p != frame.data);
        let position = usize::from(frame.fragment);
        if partial.parts.len() != count || is_changed(&partial.parts[position]) {
            *partial = new();
        }
        if partial.parts[position].is_none() {
            partial.parts[position] = Some(frame.data);
            partial.missing -= 1;
        }
        if partial.missing > 0 {
            return None;
        }
        let partial = self.partial.remove(&key)?;
        Some(partial.parts.into_iter().flatten().flatten().collect())
    }
}

fn is_timeout(error: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    matches!(error.kind(), Interrupted | TimedOut | WouldBlock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::wire::SerialWire;
    use crate::local::wire::memory::{MemoryWire, cable};
    use std::sync::atomic::AtomicU64;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    fn config() -> LinkConfig {
        LinkConfig {
            reply_timeout: Duration::from_millis(100),
            retries: 50,
        }
    }

    // Answers with the request backwards and counts requests.
    fn link(id: &str, peer: &str, wire: Box<dyn Wire>, count: &Arc<AtomicU64>) -> Link {
        let count = count.clone();
        let handler = move |mut data: Vec<u8>| {
            count.fetch_add(1, Ordering::Relaxed);
            data.reverse();
            data
        };
        Link::start(key(id), key(peer), wire, config(), Box::new(handler))
    }

    fn check(link: &Link, size: usize, seed: usize) {
        let data: Vec<u8> = (0..size).map(|i| (i * 7 + seed) as u8).collect();
        let reply = link.request(&data).unwrap();
        assert!(reply.iter().rev().eq(&data), "wrong reply to {size} bytes");
    }

    fn memory_pair() -> (Link, Link, Arc<crate::local::wire::memory::Faults>, [Arc<AtomicU64>; 2]) {
        let (a, b, faults): (MemoryWire, MemoryWire, _) = cable();
        let counts = [Arc::default(), Arc::default()];
        let a = link("A", "B", Box::new(a), &counts[0]);
        let b = link("B", "A", Box::new(b), &counts[1]);
        (a, b, faults, counts)
    }

    #[test]
    fn both_sides_can_ask_at_the_same_time() {
        let (a, b, _, counts) = memory_pair();
        thread::scope(|scope| {
            for link in [&a, &b] {
                for seed in 0..2 {
                    scope.spawn(move || {
                        for size in [0, 1, 1000, 1024, 5000, 30_000] {
                            check(link, size, seed);
                        }
                    });
                }
            }
        });
        assert!(a.is_connected() && b.is_connected());
        assert_eq!(counts.map(|count| count.load(Ordering::Relaxed)), [12, 12]);
        assert_eq!(a.request(&vec![0; 5_000_000]), Err(LinkError::TooLarge));
        check(&a, 10, 0);
    }

    #[test]
    fn noise_is_repaired_and_nothing_is_handled_twice() {
        let (a, b, faults, counts) = memory_pair();
        check(&a, 10, 0);
        // About every fourth full frame is damaged.
        faults.per_million.store(250, Ordering::Relaxed);
        thread::scope(|scope| {
            for link in [&a, &b] {
                scope.spawn(move || (0..20).for_each(|seed| check(link, 10_000, seed)));
            }
        });
        assert_eq!(counts.map(|count| count.load(Ordering::Relaxed)), [20, 21]);
    }

    #[test]
    fn starts_in_noise_and_survives_a_cut_cable() {
        let (a, b, faults, counts) = memory_pair();
        faults.per_million.store(100, Ordering::Relaxed);
        check(&b, 2000, 0);
        faults.per_million.store(0, Ordering::Relaxed);
        faults.cut.store(true, Ordering::Relaxed);
        thread::scope(|scope| {
            let late = scope.spawn(|| check(&a, 2000, 1));
            thread::sleep(Duration::from_millis(500));
            faults.cut.store(false, Ordering::Relaxed);
            late.join().unwrap();
        });
        assert_eq!(counts.map(|count| count.load(Ordering::Relaxed)), [1, 1]);
    }

    #[test]
    fn a_restarted_node_gets_a_new_session() {
        for restart_first in [true, false] {
            for (asker_is_first, seed) in [(true, 1), (false, 2)] {
                let (wire_a, wire_b, _) = cable();
                let (wire_a, wire_b) = (Arc::new(wire_a), Arc::new(wire_b));
                let count = Arc::default();
                let start_a = || link("A", "B", Box::new(SharedWire(wire_a.clone())), &count);
                let start_b = || link("B", "A", Box::new(SharedWire(wire_b.clone())), &count);
                let (mut a, mut b) = (start_a(), start_b());
                check(&a, 100, 0);
                check(&b, 100, 0);
                if restart_first {
                    drop(a);
                    a = start_a();
                } else {
                    drop(b);
                    b = start_b();
                }
                check(if asker_is_first { &a } else { &b }, 3000, seed);
                check(if asker_is_first { &b } else { &a }, 3000, seed);
            }
        }
    }

    struct SharedWire(Arc<MemoryWire>);

    impl Wire for SharedWire {
        fn open(&self) -> io::Result<crate::local::wire::Port> {
            self.0.open()
        }
    }

    #[test]
    fn strangers_get_no_answer() {
        let (a, b, _) = cable();
        let count = Arc::default();
        let quick = LinkConfig { retries: 2, ..config() };
        // Calls itself A, but has another key.
        let mut fake = MLDSA::new("X".to_string());
        fake.public_key_id = "A".to_string();
        let fake = Link::start(fake, key("B"), Box::new(a), quick, Box::new(|data| data));
        let _b = link("B", "A", Box::new(b), &count);
        assert_eq!(fake.request(b"hello"), Err(LinkError::NoReply));
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    /// The real serial port code, over a pair of pseudo terminals.
    #[cfg(unix)]
    #[test]
    fn works_over_serial_ports() {
        use serialport::SerialPort;
        let (master, slave) = serialport::TTYPort::pair().unwrap();
        // The other end opens the port by its path, as in real use.
        let path = slave.name().unwrap();
        struct Master(Mutex<serialport::TTYPort>);
        impl Wire for Master {
            fn open(&self) -> io::Result<crate::local::wire::Port> {
                let mut port = self.0.lock().unwrap().try_clone_native()?;
                port.set_timeout(Duration::from_millis(50))?;
                Ok(crate::local::wire::Port {
                    writer: Box::new(port.try_clone_native()?),
                    reader: Box::new(port),
                })
            }
        }
        let count = Arc::default();
        let a = link("A", "B", Box::new(Master(Mutex::new(master))), &count);
        drop(slave);
        let b = link("B", "A", Box::new(SerialWire { path, baud: 115_200 }), &count);
        for size in [0, 100, 3000] {
            check(&a, size, 1);
            check(&b, size, 2);
        }
        let wire = SerialWire { path: String::new(), baud: 1_000_000 };
        assert_eq!(wire.sending_time(100_000), Duration::from_secs(1));
    }
}
