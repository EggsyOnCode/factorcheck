//! A forwarding TCP proxy in front of the node's API that records one line `"<METHOD> <path>"` per request
//! (D-s4-l4wire-1). The replay talks to the node through it, so the request log is what really crossed the socket.
//! It never records a host, a port, a query string or a header.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

pub(crate) struct Proxy {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn content_length(head: &str) -> usize {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0)
}

/// Reads one whole HTTP request (head and body) from `stream`.
fn read_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(end) = head_end(&bytes) {
            break end;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
    };
    let wanted = end + content_length(&String::from_utf8_lossy(&bytes[..end]));
    while bytes.len() < wanted {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    Some(bytes)
}

fn request_line(request: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&request[..request.len().min(2048)]).to_string();
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let path = target.split('?').next().unwrap_or(target);
    Some(format!("{method} {path}"))
}

fn serve(mut client: TcpStream, target: SocketAddr, log: &Mutex<Vec<String>>) -> Option<()> {
    client
        .set_read_timeout(Some(Duration::from_secs(60)))
        .ok()?;
    let request = read_request(&mut client)?;
    let line = request_line(&request)?;
    let mut node = TcpStream::connect_timeout(&target, Duration::from_secs(5)).ok()?;
    node.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
    node.write_all(&request).ok()?;
    let mut reply = Vec::new();
    node.read_to_end(&mut reply).ok()?;
    log.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(line);
    client.write_all(&reply).ok()
}

impl Proxy {
    /// Starts a proxy on a loopback port that forwards every request to `target`.
    pub(crate) fn start(target: SocketAddr) -> std::io::Result<Proxy> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_log, thread_stop) = (log.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            for connection in listener.incoming() {
                if thread_stop.load(Ordering::SeqCst) {
                    return;
                }
                if let Ok(client) = connection {
                    let _ = serve(client, target, &thread_log);
                }
            }
        });
        Ok(Proxy {
            addr,
            log,
            stop,
            thread: Some(thread),
        })
    }

    /// Where a client sends its requests.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The request lines recorded so far, in order.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the flag.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
