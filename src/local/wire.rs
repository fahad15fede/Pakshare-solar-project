//! What a link runs over: a real serial port, or a stand-in for tests.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

/// Reading gives up after this long, so that a link can be stopped.
const READ_TIMEOUT: Duration = Duration::from_millis(200);

/// Both directions of an open cable. Links send in both at the same time, so
/// an RS-485 cable needs two wire pairs (full duplex).
pub struct Port {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
}

/// A cable that can be opened, again and again if it fails.
pub trait Wire: Send + Sync {
    fn open(&self) -> io::Result<Port>;

    /// About how long this many bytes take.
    fn sending_time(&self, _bytes: usize) -> Duration {
        Duration::ZERO
    }
}

/// Reads the text form used in the network file:
/// a serial port such as `/dev/ttyUSB0`, or for tests on one computer
/// `listen:127.0.0.1:9000` on one side and `connect:127.0.0.1:9000` on the other.
pub fn parse(text: &str, baud: u32) -> Result<Box<dyn Wire>, String> {
    let address = |text: &str| {
        text.parse::<SocketAddr>().map_err(|_| format!("{text} is not a network address"))
    };
    if let Some(text) = text.strip_prefix("listen:") {
        let listener = TcpListener::bind(address(text)?).map_err(|e| format!("{text}: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        return Ok(Box::new(TestListener(Mutex::new(listener))));
    }
    if let Some(text) = text.strip_prefix("connect:") {
        return Ok(Box::new(TestCable(address(text)?)));
    }
    Ok(Box::new(SerialWire {
        path: text.to_string(),
        baud,
    }))
}

/// An RS-485 transceiver at a serial port.
pub struct SerialWire {
    pub path: String,
    pub baud: u32,
}

impl Wire for SerialWire {
    fn open(&self) -> io::Result<Port> {
        let port = serialport::new(&self.path, self.baud).timeout(READ_TIMEOUT).open()?;
        Ok(Port {
            writer: Box::new(Patient(port.try_clone()?)),
            reader: Box::new(port),
        })
    }

    // One start and one stop bit for every byte.
    fn sending_time(&self, bytes: usize) -> Duration {
        Duration::from_secs_f64(bytes as f64 * 10.0 / f64::from(self.baud.max(1)))
    }
}

// The timeout is meant for reading. A write that has to wait for a slow cable
// just goes on, unless nothing moves for a long time.
struct Patient(Box<dyn serialport::SerialPort>);

impl Write for Patient {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        for _ in 0..100 {
            match self.0.write(data) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                result => return result,
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    // The system sends what was written; waiting for it gains nothing.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn tcp_port(stream: TcpStream) -> io::Result<Port> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(Port {
        writer: Box::new(stream.try_clone()?),
        reader: Box::new(stream),
    })
}

/// Stands in for a cable between two programs on one computer.
struct TestCable(SocketAddr);

impl Wire for TestCable {
    fn open(&self) -> io::Result<Port> {
        tcp_port(TcpStream::connect_timeout(&self.0, Duration::from_secs(1))?)
    }
}

struct TestListener(Mutex<TcpListener>);

impl Wire for TestListener {
    fn open(&self) -> io::Result<Port> {
        let listener = self.0.lock().map_err(|_| io::ErrorKind::Other)?;
        tcp_port(listener.accept()?.0)
    }
}

/// A cable within one test that can lose and damage bytes.
#[cfg(test)]
pub mod memory {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};

    /// How much goes wrong on a cable. Can be changed while it is in use.
    #[derive(Default)]
    pub struct Faults {
        /// Out of a million bytes, how many are damaged or lost.
        pub per_million: AtomicU32,
        /// Nothing gets through at all.
        pub cut: std::sync::atomic::AtomicBool,
    }

    type End = (Arc<Mutex<Receiver<Vec<u8>>>>, Sender<Vec<u8>>);

    pub struct MemoryWire {
        end: End,
        faults: Arc<Faults>,
    }

    pub fn cable() -> (MemoryWire, MemoryWire, Arc<Faults>) {
        let faults = Arc::new(Faults::default());
        let ((to_b, from_a), (to_a, from_b)) = (channel(), channel());
        let wire = |receiver, sender| MemoryWire {
            end: (Arc::new(Mutex::new(receiver)), sender),
            faults: faults.clone(),
        };
        (wire(from_b, to_b), wire(from_a, to_a), faults)
    }

    impl Wire for MemoryWire {
        fn open(&self) -> io::Result<Port> {
            let end = MemoryEnd {
                end: (self.end.0.clone(), self.end.1.clone()),
                faults: self.faults.clone(),
                rest: Vec::new(),
            };
            let writer = MemoryEnd {
                end: (self.end.0.clone(), self.end.1.clone()),
                faults: self.faults.clone(),
                rest: Vec::new(),
            };
            Ok(Port {
                reader: Box::new(end),
                writer: Box::new(writer),
            })
        }
    }

    struct MemoryEnd {
        end: End,
        faults: Arc<Faults>,
        rest: Vec<u8>,
    }

    impl Read for MemoryEnd {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.rest.is_empty() {
                match self.end.0.lock().unwrap().recv_timeout(READ_TIMEOUT) {
                    Ok(bytes) => self.rest = bytes,
                    Err(RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                    Err(_) => std::thread::sleep(READ_TIMEOUT),
                }
            }
            let count = self.rest.len().min(buffer.len());
            buffer[..count].copy_from_slice(&self.rest[..count]);
            self.rest.drain(..count);
            if count == 0 { Err(io::ErrorKind::TimedOut.into()) } else { Ok(count) }
        }
    }

    impl Write for MemoryEnd {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let rate = self.faults.per_million.load(Ordering::Relaxed);
            let mut bytes = data.to_vec();
            if rate > 0 {
                bytes.clear();
                for byte in data {
                    let random = uuid::Uuid::new_v4().as_u128();
                    if random % 1_000_000 >= u128::from(rate) {
                        bytes.push(*byte);
                    } else if random >> 127 == 0 {
                        bytes.push(byte ^ (random >> 100) as u8);
                    }
                }
            }
            if !self.faults.cut.load(Ordering::Relaxed) {
                let _ = self.end.1.send(bytes);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
