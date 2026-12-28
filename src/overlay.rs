//! The global plane: connections between nodes over the internet.
//!
//! Each node is connected to a few others only (see `Registry::neighbours`) and
//! passes on what it gets, so a message reaches everyone in a few steps. Every
//! message has an ID and is handled and passed on once. Replies go back the way
//! the request came.
//!
//! Connections are encrypted (see `secure`) from neighbour to neighbour. The
//! messages inside are signed by whoever made them, so nodes in between cannot
//! change them. This uses TCP. Only `Connection` and the two loops around it
//! depend on that.

use std::collections::{HashMap, VecDeque};
use std::fmt::Display;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::MLDSA;
use crate::local::link::{decode, encode};
use crate::network::{Message, Peers};
use crate::registry::Registry;
use crate::secure::{self, Hello, HelloReply, Purpose, Session};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
/// A sign of life is sent this often, and the connection ends without one.
const PING_INTERVAL: Duration = Duration::from_secs(3);
const SILENCE_LIMIT: Duration = Duration::from_secs(10);
const REDIAL_AFTER: Duration = Duration::from_millis(200);
const REDIAL_LIMIT: Duration = Duration::from_secs(5);
/// Messages are dropped if a neighbour is this far behind.
const MAX_QUEUED: usize = 512;
const MAX_QUEUED_BYTES: usize = 24 * 1024 * 1024;
/// IDs remembered to notice repeats.
const MAX_SEEN: usize = 20_000;
const WORKERS: usize = 6;
const MAX_JOBS: usize = 1024;
/// More steps than any message needs.
const MAX_HOPS: u8 = 32;

type Id = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum PacketKind {
    /// Wants a reply.
    Request,
    /// Only to be passed on.
    News,
    Reply,
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Packet {
    id: Id,
    kind: PacketKind,
    /// Only for this node, or for everyone.
    to: Option<String>,
    /// Beyond the group of the sender.
    everywhere: bool,
    hops: u8,
    /// Who got it from the last sender as well, so need not get it again.
    covered: Vec<String>,
    message: Option<Message>,
}

/// Handles a message. Replies are only made if wanted.
pub type Handler = Arc<dyn Fn(&Message, bool) -> Option<Message> + Send + Sync>;

struct Connection {
    number: u64,
    stream: TcpStream,
    queue: SyncSender<Arc<Vec<u8>>>,
    queued_bytes: Arc<AtomicUsize>,
}

/// IDs of packets with the neighbour that sent them first.
#[derive(Default)]
struct Seen {
    from: HashMap<Id, Option<String>>,
    order: VecDeque<Id>,
}

impl Seen {
    // Returns false if it was there already.
    fn add(&mut self, id: Id, from: Option<&str>) -> bool {
        if self.from.contains_key(&id) {
            return false;
        }
        self.from.insert(id, from.map(str::to_string));
        self.order.push_back(id);
        if self.order.len() > MAX_SEEN
            && let Some(oldest) = self.order.pop_front()
        {
            self.from.remove(&oldest);
        }
        true
    }
}

/// A request of ours that waits for replies.
struct Waiting {
    replies: Sender<Message>,
    missing: usize,
    deadline: Instant,
}

struct Job {
    id: Id,
    from: String,
    kind: PacketKind,
    message: Message,
}

struct Shared {
    key: MLDSA,
    registry: Arc<Registry>,
    group: u32,
    neighbours: Vec<String>,
    connections: Mutex<HashMap<String, Connection>>,
    next_connection: AtomicU64,
    seen: Mutex<Seen>,
    waiting: Mutex<HashMap<Id, Waiting>>,
    handler: RwLock<Option<Handler>>,
    jobs: SyncSender<Job>,
    /// Bytes sent and received, with encryption.
    traffic: [AtomicU64; 2],
    log: bool,
    stop: AtomicBool,
}

/// The connections of one node, running in background threads. Dropping it
/// stops it.
pub struct Overlay {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Overlay {
    pub fn start(
        key: MLDSA,
        registry: Arc<Registry>,
        listener: TcpListener,
        log: bool,
    ) -> Result<Self, String> {
        let id = key.public_key_id.clone();
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let (jobs, todo) = sync_channel(MAX_JOBS);
        let shared = Arc::new(Shared {
            key,
            group: registry.node(&id)?.group,
            neighbours: registry.neighbours(&id),
            registry,
            connections: Mutex::default(),
            next_connection: AtomicU64::new(0),
            seen: Mutex::default(),
            waiting: Mutex::default(),
            handler: RwLock::new(None),
            jobs,
            traffic: Default::default(),
            log,
            stop: AtomicBool::new(false),
        });
        let mut threads = Vec::new();
        let accepting = shared.clone();
        threads.push(thread::spawn(move || accepting.accept(&listener)));
        let watching = shared.clone();
        threads.push(thread::spawn(move || watching.expire()));
        // The node with the lower ID connects, so that there is one connection.
        for peer in shared.neighbours.iter().filter(|peer| **peer > id) {
            let (dialing, peer) = (shared.clone(), peer.clone());
            threads.push(thread::spawn(move || dialing.dial(&peer)));
        }
        let todo = Arc::new(Mutex::new(todo));
        for _ in 0..WORKERS {
            let (working, todo) = (shared.clone(), todo.clone());
            threads.push(thread::spawn(move || working.work(&todo)));
        }
        Ok(Overlay {
            shared,
            threads: Mutex::new(threads),
        })
    }

    pub fn set_handler(&self, handler: Handler) {
        *self.shared.handler.write().expect("a handler crashed") = Some(handler);
    }

    /// Tells every node of the network. News with the same ID is passed on once,
    /// whoever sends it.
    pub fn tell_everyone(&self, id: Id, message: Message) {
        let mut packet = Packet::new(PacketKind::News, None, Some(message));
        packet.everywhere = true;
        packet.id = id;
        self.shared.send_new(packet);
    }

    pub fn connected(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.shared.connections().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Bytes sent and received so far.
    pub fn traffic(&self) -> (u64, u64) {
        let [sent, received] = &self.shared.traffic;
        (sent.load(Ordering::Relaxed), received.load(Ordering::Relaxed))
    }

    /// Ends all connections. Nothing is handled any more after this returns.
    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for connection in self.shared.connections().values() {
            let _ = connection.stream.shutdown(Shutdown::Both);
        }
        self.shared.waiting.lock().expect("an overlay thread crashed").clear();
        for thread in self.threads.lock().expect("an overlay thread crashed").drain(..) {
            let _ = thread.join();
        }
        *self.shared.handler.write().expect("a handler crashed") = None;
    }
}

impl Drop for Overlay {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Peers for Overlay {
    fn ids(&self) -> Vec<String> {
        let is_ours = |id: &&String| self.shared.is_in_group(id);
        self.shared.neighbours.iter().filter(is_ours).cloned().collect()
    }

    fn broadcast(&self, message: Message, timeout: Duration) -> Receiver<Message> {
        let others = self.shared.registry.group(self.shared.group).len() - 1;
        let packet = Packet::new(PacketKind::Request, None, Some(message));
        self.shared.request(packet, others, timeout)
    }

    fn announce(&self, message: Message) {
        self.shared.send_new(Packet::new(PacketKind::News, None, Some(message)));
    }

    fn ask(&self, id: &str, message: &Message, timeout: Duration) -> Option<Message> {
        let to = Some(id.to_string());
        let packet = Packet::new(PacketKind::Request, to, Some(message.clone()));
        self.shared.request(packet, 1, timeout).recv().ok()
    }
}

impl Packet {
    fn new(kind: PacketKind, to: Option<String>, message: Option<Message>) -> Self {
        Packet {
            id: Uuid::new_v4().into_bytes(),
            kind,
            to,
            everywhere: false,
            hops: 0,
            covered: Vec::new(),
            message,
        }
    }
}

impl Shared {
    fn id(&self) -> &str {
        &self.key.public_key_id
    }

    fn connections(&self) -> MutexGuard<'_, HashMap<String, Connection>> {
        self.connections.lock().expect("an overlay thread crashed")
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn is_in_group(&self, id: &str) -> bool {
        self.registry.node(id).is_ok_and(|node| node.group == self.group)
    }

    fn log(&self, text: impl Display) {
        if self.log {
            // `println!` would crash the node if the log is on a full disk.
            let _ = writeln!(io::stdout(), "[{}] {text}", self.id());
        }
    }

    // ---- Passing on ----

    fn request(&self, packet: Packet, replies: usize, timeout: Duration) -> Receiver<Message> {
        let (sender, receiver) = channel();
        if replies > 0 {
            let waiting = Waiting {
                replies: sender,
                missing: replies,
                deadline: Instant::now() + timeout,
            };
            self.waiting.lock().expect("an overlay thread crashed").insert(packet.id, waiting);
            self.send_new(packet);
        }
        receiver
    }

    fn send_new(&self, packet: Packet) {
        // So that it is ignored if it comes back.
        self.seen.lock().expect("an overlay thread crashed").add(packet.id, None);
        self.pass_on(packet, None);
    }

    fn pass_on(&self, mut packet: Packet, from: Option<&str>) {
        let connected: Vec<String> = self.connections().keys().cloned().collect();
        let to = packet.to.as_ref().filter(|to| connected.contains(to)).cloned();
        let targets: Vec<String> = match to {
            // The shortest way.
            Some(to) => vec![to],
            None => {
                let has_it = |id: &String| Some(id.as_str()) == from || packet.covered.contains(id);
                let is_meant = |id: &String| packet.everywhere || self.is_in_group(id);
                connected.iter().filter(|id| !has_it(id) && is_meant(id)).cloned().collect()
            }
        };
        if targets.is_empty() || packet.hops >= MAX_HOPS {
            return;
        }
        packet.hops += 1;
        packet.covered = targets.clone();
        packet.covered.extend(from.map(str::to_string));
        packet.covered.push(self.id().to_string());
        let bytes = Arc::new(encode(&packet));
        targets.iter().for_each(|target| self.send(target, &bytes));
    }

    fn send(&self, to: &str, bytes: &Arc<Vec<u8>>) {
        let connections = self.connections();
        let Some(connection) = connections.get(to) else { return };
        let waiting = connection.queued_bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        let is_full = waiting > MAX_QUEUED_BYTES;
        if is_full || connection.queue.try_send(bytes.clone()).is_err() {
            connection.queued_bytes.fetch_sub(bytes.len(), Ordering::Relaxed);
        }
    }

    fn receive(&self, from: &str, packet: Packet) {
        match packet.kind {
            PacketKind::Ping => return,
            PacketKind::Reply => return self.on_reply(packet),
            PacketKind::Request | PacketKind::News => {}
        }
        // Nobody from outside may talk to the group.
        if !packet.everywhere && !self.is_in_group(from) {
            return;
        }
        if !self.seen.lock().expect("an overlay thread crashed").add(packet.id, Some(from)) {
            return;
        }
        let is_for_us = packet.to.as_deref().is_none_or(|to| to == self.id());
        if is_for_us && let Some(message) = &packet.message {
            let job = Job {
                id: packet.id,
                from: from.to_string(),
                kind: packet.kind,
                message: message.clone(),
            };
            // If there is too much to do, it is as if the message got lost.
            let _ = self.jobs.try_send(job);
        }
        if packet.to.is_none() || !is_for_us {
            self.pass_on(packet, Some(from));
        }
    }

    fn on_reply(&self, packet: Packet) {
        let mut all = self.waiting.lock().expect("an overlay thread crashed");
        if let Some(waiting) = all.get_mut(&packet.id) {
            if let Some(message) = packet.message {
                let _ = waiting.replies.send(message);
            }
            waiting.missing -= 1;
            if waiting.missing == 0 {
                all.remove(&packet.id);
            }
            return;
        }
        drop(all);
        let seen = self.seen.lock().expect("an overlay thread crashed");
        let back = seen.from.get(&packet.id).cloned().flatten();
        drop(seen);
        if let Some(back) = back {
            self.send(&back, &Arc::new(encode(&packet)));
        }
    }

    fn work(&self, jobs: &Mutex<Receiver<Job>>) {
        while !self.stopping() {
            let job = {
                let jobs = jobs.lock().expect("an overlay thread crashed");
                // The workers take turns here, so stopping must not wait for all of them.
                if self.stopping() {
                    return;
                }
                jobs.recv_timeout(Duration::from_millis(200))
            };
            let job = match job {
                Ok(job) => job,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let handler = self.handler.read().expect("a handler crashed").clone();
            let Some(handler) = handler else { continue };
            let reply = handler(&job.message, job.kind == PacketKind::Request);
            if let Some(reply) = reply {
                let mut packet = Packet::new(PacketKind::Reply, None, Some(reply));
                packet.id = job.id;
                self.send(&job.from, &Arc::new(encode(&packet)));
            }
        }
    }

    // Ends requests that got too few replies, which closes their channels.
    fn expire(&self) {
        while !self.stopping() {
            let now = Instant::now();
            let mut waiting = self.waiting.lock().expect("an overlay thread crashed");
            waiting.retain(|_, waiting| waiting.deadline > now);
            drop(waiting);
            thread::sleep(Duration::from_millis(50));
        }
    }

    // ---- Connections ----

    fn accept(self: &Arc<Self>, listener: &TcpListener) {
        // Limits what strangers can keep busy.
        let handshakes = Arc::new(AtomicUsize::new(0));
        while !self.stopping() {
            let Ok((stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            if handshakes.load(Ordering::Relaxed) >= 16 {
                continue;
            }
            handshakes.fetch_add(1, Ordering::Relaxed);
            let (shared, handshakes) = (self.clone(), handshakes.clone());
            thread::spawn(move || {
                let result = shared.welcome(&stream);
                handshakes.fetch_sub(1, Ordering::Relaxed);
                if let Ok((peer, session)) = result {
                    shared.converse(&peer, stream, session);
                }
            });
        }
    }

    fn welcome(&self, stream: &TcpStream) -> io::Result<(String, Session)> {
        prepare(stream)?;
        let hello = read_block(stream, MAX_HANDSHAKE_BYTES)?;
        let hello: Hello = decode(&hello).ok_or(io::ErrorKind::InvalidData)?;
        if !self.neighbours.contains(&hello.from) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = self.registry.key(&hello.from).map_err(io::Error::other)?;
        let answer = secure::answer(Purpose::Internet, &self.key, &peer, &hello);
        let (reply, session) = answer.ok_or(io::ErrorKind::PermissionDenied)?;
        write_block(stream, &encode(&reply))?;
        // Only the real node can send this, not someone who repeats its hello.
        let first = read_block(stream, MAX_HANDSHAKE_BYTES)?;
        session.open(0, 0, first).ok_or(io::ErrorKind::PermissionDenied)?;
        Ok((hello.from, session))
    }

    fn dial(self: &Arc<Self>, peer: &str) {
        let mut wait = REDIAL_AFTER;
        while !self.stopping() {
            match self.connect(peer) {
                Ok((stream, session)) => {
                    wait = REDIAL_AFTER;
                    self.converse(peer, stream, session);
                }
                Err(_) => wait = (wait * 2).min(REDIAL_LIMIT),
            }
            let end = Instant::now() + wait;
            while Instant::now() < end && !self.stopping() {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn connect(&self, peer: &str) -> io::Result<(TcpStream, Session)> {
        let info = self.registry.node(peer).map_err(io::Error::other)?;
        let key = self.registry.key(peer).map_err(io::Error::other)?;
        let stream = TcpStream::connect_timeout(&info.address, TIMEOUT)?;
        prepare(&stream)?;
        let pending = secure::hello(Purpose::Internet, &self.key, peer);
        write_block(&stream, &encode(pending.hello()))?;
        let reply = read_block(&stream, MAX_HANDSHAKE_BYTES)?;
        let reply: HelloReply = decode(&reply).ok_or(io::ErrorKind::InvalidData)?;
        let session = pending.finish(&key, &reply).ok_or(io::ErrorKind::PermissionDenied)?;
        write_block(&stream, &session.seal(0, 0, Vec::new()))?;
        Ok((stream, session))
    }

    // Reads until the connection fails, while another thread writes.
    fn converse(&self, peer: &str, stream: TcpStream, session: Session) {
        let Ok(copy) = stream.try_clone() else { return };
        let (queue, todo) = sync_channel::<Arc<Vec<u8>>>(MAX_QUEUED);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let number = self.next_connection.fetch_add(1, Ordering::Relaxed);
        let connection = Connection {
            number,
            stream: copy,
            queue,
            queued_bytes: queued_bytes.clone(),
        };
        let old = self.connections().insert(peer.to_string(), connection);
        if let Some(old) = old {
            let _ = old.stream.shutdown(Shutdown::Both);
        }
        if self.stopping() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        self.log(format!("connected to {peer}"));
        thread::scope(|scope| {
            let (stream, session, queued_bytes) = (&stream, &session, &queued_bytes);
            scope.spawn(move || {
                let _ = self.write(stream, session, &todo, queued_bytes);
                let _ = stream.shutdown(Shutdown::Both);
            });
            for number in 1.. {
                let Ok(block) = read_block(stream, MAX_BYTES) else { break };
                self.traffic[1].fetch_add(block.len() as u64 + 4, Ordering::Relaxed);
                let packet = session.open(1, number, block).and_then(|bytes| decode(&bytes));
                let Some(packet) = packet else { break };
                self.receive(peer, packet);
            }
            let _ = stream.shutdown(Shutdown::Both);
            // Also ends the writer, by closing its queue.
            let mut connections = self.connections();
            if connections.get(peer).is_some_and(|current| current.number == number) {
                connections.remove(peer);
            }
        });
        if !self.stopping() {
            self.log(format!("lost the connection to {peer}"));
        }
    }

    fn write(
        &self,
        stream: &TcpStream,
        session: &Session,
        queue: &Receiver<Arc<Vec<u8>>>,
        queued_bytes: &AtomicUsize,
    ) -> io::Result<()> {
        let ping = Arc::new(encode(&Packet::new(PacketKind::Ping, None, None)));
        for number in 1.. {
            let bytes = match queue.recv_timeout(PING_INTERVAL) {
                Ok(bytes) => {
                    queued_bytes.fetch_sub(bytes.len(), Ordering::Relaxed);
                    bytes
                }
                Err(RecvTimeoutError::Timeout) => ping.clone(),
                Err(RecvTimeoutError::Disconnected) => break,
            };
            let block = session.seal(1, number, bytes.to_vec());
            self.traffic[0].fetch_add(block.len() as u64 + 4, Ordering::Relaxed);
            write_block(stream, &block)?;
        }
        Ok(())
    }
}

fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(SILENCE_LIMIT))?;
    stream.set_write_timeout(Some(SILENCE_LIMIT))
}

fn write_block(mut stream: &TcpStream, block: &[u8]) -> io::Result<()> {
    let length = u32::try_from(block.len()).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(block.len() + 4);
    bytes.extend(length.to_be_bytes());
    bytes.extend(block);
    stream.write_all(&bytes)
}

fn read_block(mut stream: &TcpStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Not reserved in advance, because the length is not verified yet.
    let mut block = Vec::new();
    stream.take(length as u64).read_to_end(&mut block)?;
    if block.len() < length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(block)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::network::MessageType;
    use crate::registry::tests::network;

    fn key(id: &str) -> MLDSA {
        MLDSA::new(id.to_string())
    }

    struct Net {
        registry: Arc<Registry>,
        overlays: Vec<Option<Overlay>>,
        /// What each node got.
        received: Vec<Arc<Mutex<Vec<String>>>>,
    }

    impl Net {
        fn start(groups: usize, size: usize) -> Self {
            // Every test gets its own address, see the tests of the server.
            let [a, b, c, ..] = *Uuid::new_v4().as_bytes();
            let ip = std::net::Ipv4Addr::new(127, a, b, c.clamp(1, 254));
            let count = groups * size;
            let registry = network(groups, size, |i| (ip, 20_000 + i as u16).into());
            for node in registry.nodes() {
                registry.add_key(key(&node.id));
            }
            let mut net = Net {
                registry: Arc::new(registry),
                overlays: (0..count).map(|_| None).collect(),
                received: (0..count).map(|_| Arc::default()).collect(),
            };
            (0..count).for_each(|i| net.start_node(i));
            net.wait_until("connected", |net| net.is_connected());
            net
        }

        fn id(&self, i: usize) -> String {
            self.registry.nodes().nth(i).unwrap().id.clone()
        }

        fn start_node(&mut self, i: usize) {
            let id = self.id(i);
            let address = self.registry.node(&id).unwrap().address;
            let listener = TcpListener::bind(address).unwrap();
            let overlay = Overlay::start(key(&id), self.registry.clone(), listener, false).unwrap();
            let received = self.received[i].clone();
            overlay.set_handler(Arc::new(move |message, wants_reply| {
                received.lock().unwrap().push(message.read(MessageType::Ack).unwrap());
                wants_reply.then(|| Message::new(MessageType::Ack, &id, &key(&id)))
            }));
            self.overlays[i] = Some(overlay);
        }

        fn is_connected(&self) -> bool {
            let running = |id: &String| {
                let position = self.registry.nodes().position(|node| node.id == *id).unwrap();
                self.overlays[position].is_some()
            };
            (0..self.overlays.len()).all(|i| {
                let Some(overlay) = &self.overlays[i] else { return true };
                let mut expected = self.registry.neighbours(&self.id(i));
                expected.retain(running);
                overlay.connected() == expected
            })
        }

        fn wait_until(&self, what: &str, done: impl Fn(&Self) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done(self) {
                assert!(Instant::now() < deadline, "timed out: {what}");
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn node(&self, i: usize) -> &Overlay {
            self.overlays[i].as_ref().unwrap()
        }

        fn message(&self, from: usize, text: &str) -> Message {
            Message::new(MessageType::Ack, &text, &key(&self.id(from)))
        }

        fn got(&self, text: &str) -> Vec<usize> {
            let count = |list: &Arc<Mutex<Vec<String>>>| {
                list.lock().unwrap().iter().filter(|got| *got == text).count()
            };
            self.received.iter().map(count).collect()
        }
    }

    #[test]
    fn news_reaches_everyone_once() {
        // Eleven nodes in a group, so not everyone is a neighbour.
        let net = Net::start(3, 11);
        assert!(net.registry.neighbours(&net.id(0)).len() < 10);
        net.node(0).announce(net.message(0, "group"));
        let id = [7; 16];
        // Two nodes with the same news.
        net.node(1).tell_everyone(id, net.message(1, "all"));
        net.node(30).tell_everyone(id, net.message(30, "all"));
        let expected: Vec<usize> = (0..33).map(|i| usize::from((1..11).contains(&i))).collect();
        net.wait_until("group news", |net| net.got("group") == expected);
        net.wait_until("all news", |net| net.got("all").iter().sum::<usize>() >= 31);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(net.got("group"), expected);
        assert!(net.got("all").iter().all(|count| *count <= 1));
    }

    #[test]
    fn replies_find_their_way_back() {
        let mut net = Net::start(1, 11);
        let timeout = Duration::from_secs(5);
        let replies = |net: &Net| {
            let mut ids: Vec<String> = net
                .node(0)
                .broadcast(net.message(0, "question"), Duration::from_millis(1500))
                .iter()
                .map(|reply| reply.sender)
                .collect();
            ids.sort();
            ids
        };
        let everyone: Vec<String> = (1..11).map(|i| net.id(i)).collect();
        assert_eq!(replies(&net), everyone);

        let far = (1..11).find(|i| !net.registry.neighbours(&net.id(0)).contains(&net.id(*i)));
        let far = far.unwrap();
        let reply = net.node(0).ask(&net.id(far), &net.message(0, "you"), timeout).unwrap();
        assert!(reply.verify(&key(&net.id(far))));
        assert_eq!(net.got("you").iter().sum::<usize>(), 1);

        // Others step in for a neighbour that is gone.
        let gone = net.registry.nodes().position(|n| n.id == net.registry.neighbours("00001")[0]);
        net.overlays[gone.unwrap()] = None;
        net.wait_until("noticed", |net| net.is_connected());
        let rest: Vec<String> = everyone.iter().filter(|id| **id != net.id(gone.unwrap())).cloned().collect();
        assert_eq!(replies(&net), rest);
        net.start_node(gone.unwrap());
        net.wait_until("back", |net| net.is_connected());
        assert_eq!(replies(&net), everyone);
    }

    #[test]
    fn strangers_cannot_connect() {
        let net = Net::start(1, 2);
        let address = net.registry.node("00002").unwrap().address;
        let greet = |id: &str, key: &MLDSA| {
            let stream = TcpStream::connect(address).unwrap();
            prepare(&stream).unwrap();
            let mut pending = secure::hello(Purpose::Internet, key, "00002").hello().clone();
            pending.from = id.to_string();
            write_block(&stream, &encode(&pending)).unwrap();
            read_block(&stream, MAX_BYTES).is_ok()
        };
        assert!(greet("00001", &key("00001")));
        assert!(!greet("00001", &key("X")));
        assert!(!greet("X", &key("X")));
        // Repeating a real greeting without its secret does not replace the
        // connection of the real node.
        thread::sleep(Duration::from_millis(100));
        assert!(net.is_connected());
        net.node(0).announce(net.message(0, "still here"));
        net.wait_until("news", |net| net.got("still here") == [0, 1]);
    }
}
