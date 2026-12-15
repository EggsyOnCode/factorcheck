//! Minimal std HTTP/1.1 server core shared by the four mock services (lane L3a). Thread per connection,
//! `Connection: close`, `Content-Length` always set, loopback only. Shared by path from the other crates.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const MAX_HEAD: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// A parsed request head.
pub struct Request {
    /// Method as sent.
    pub method: String,
    /// Request target as sent.
    pub path: String,
    /// Header name and value pairs, names as sent.
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// First header value with the given case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A response to write.
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Content-Type header value.
    pub content_type: &'static str,
    /// Body bytes.
    pub body: Vec<u8>,
    /// Adds `Allow: GET` (405 responses).
    pub allow_get: bool,
}

impl Response {
    /// A response with the given status, type and body.
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            content_type,
            body: body.into(),
            allow_get: false,
        }
    }

    /// 200 `ok\n`.
    pub fn health() -> Response {
        Response::new(200, "text/plain", "ok\n")
    }

    /// 404 with a JSON error body.
    pub fn not_found() -> Response {
        Response::new(404, "application/json", "{\"error\":\"not_found\"}")
    }

    /// 405 with `Allow: GET`.
    pub fn method_not_allowed() -> Response {
        let mut r = Response::new(
            405,
            "application/json",
            "{\"error\":\"method_not_allowed\"}",
        );
        r.allow_get = true;
        r
    }

    /// 400 with a JSON error body.
    pub fn bad_request() -> Response {
        Response::new(400, "application/json", "{\"error\":\"bad_request\"}")
    }

    fn reason(&self) -> &'static str {
        match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            _ => "Method Not Allowed",
        }
    }

    /// Serialised HTTP/1.1 response.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.reason(),
            self.content_type,
            self.body.len()
        );
        if self.allow_get {
            head.push_str("Allow: GET\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

enum ReadError {
    Empty,
    Bad,
}

fn read_head<S: Read>(stream: &mut S) -> Result<Vec<u8>, ReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(ReadError::Bad);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => {
                return Err(if buf.is_empty() {
                    ReadError::Empty
                } else {
                    ReadError::Bad
                })
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn parse_head(raw: &[u8]) -> Option<Request> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let method = parts.next().filter(|m| !m.is_empty())?;
    let path = parts.next().filter(|p| p.starts_with('/'))?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let headers = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(Request {
        method: method.to_string(),
        path: path.to_string(),
        headers,
    })
}

/// Reads one request from `stream`, routes it and writes the response. An empty connection gets no reply.
pub fn handle<S: Read + Write>(stream: &mut S, router: &dyn Fn(&Request) -> Response) {
    let response = match read_head(stream) {
        Err(ReadError::Empty) => return,
        Err(ReadError::Bad) => Response::bad_request(),
        Ok(raw) => match parse_head(&raw) {
            Some(req) => router(&req),
            None => Response::bad_request(),
        },
    };
    let _ = stream.write_all(&response.to_bytes());
    let _ = stream.flush();
}

/// Per-connection function run on its own thread.
pub type ConnFn = Arc<dyn Fn(TcpStream) + Send + Sync>;

static PROBE: AtomicU32 = AtomicU32::new(0);

/// Port 0 probes a pseudo-random port below the kernel's ephemeral range first (D-s3-l3a-6), so a freshly freed
/// kernel-chosen port that a test client still holds is not handed to a second service; it falls back to the
/// kernel's choice. A fixed port binds exactly or fails, after a short retry: a sibling thread that forks a child
/// keeps a just-closed listening socket of this process alive until its exec.
fn bind(port: u16) -> std::io::Result<TcpListener> {
    if port != 0 {
        let mut attempt = 0;
        loop {
            match TcpListener::bind(("127.0.0.1", port)) {
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 20 => {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other,
            }
        }
    }
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for _ in 0..64 {
        let n = PROBE.fetch_add(1, Ordering::SeqCst);
        let candidate = 20_000 + (seed ^ n.wrapping_mul(2_654_435_761)) % 12_000;
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", candidate as u16)) {
            return Ok(listener);
        }
    }
    TcpListener::bind(("127.0.0.1", 0))
}

/// An accept loop on 127.0.0.1. Dropping it stops the loop and closes the port.
pub struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Listener {
    /// Binds 127.0.0.1:`port` (0 picks a free port); `Err` if the port is taken.
    pub fn start(port: u16, conn: ConnFn) -> std::io::Result<Listener> {
        let listener = bind(port)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    let conn = Arc::clone(&conn);
                    std::thread::spawn(move || conn(stream));
                }
            }
        });
        Ok(Listener {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // A sibling thread that forks keeps the closed listening socket alive until its child execs; wait until
        // the port really refuses connections, so that "after shutdown the port refuses" holds on return.
        for _ in 0..200 {
            if TcpStream::connect_timeout(&self.addr, Duration::from_millis(50)).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Listener({})", self.addr)
    }
}

/// Parses `--port <n>` (the only flag; default 0 is not assumed, the flag is required).
pub fn parse_port(args: &[String]) -> Result<u16, String> {
    match args {
        [flag, value] if flag == "--port" => {
            value.parse().map_err(|_| format!("invalid port {value:?}"))
        }
        _ => Err("usage: --port <n>".to_string()),
    }
}

/// Prints `listening <addr>` (flushed) and parks the thread forever, keeping `_keep` alive.
pub fn announce_and_park<T>(addr: SocketAddr, keep: T) -> i32 {
    println!("listening {addr}");
    let _ = std::io::stdout().flush();
    loop {
        std::thread::park();
        let _ = &keep;
    }
}

/// CLI driver of the single-flag services: parse, start, announce. Non-zero on bad arguments or start failure.
pub fn run_cli<T>(
    args: &[String],
    start: impl FnOnce(u16) -> std::io::Result<(SocketAddr, T)>,
) -> i32 {
    let port = match parse_port(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    match start(port) {
        Ok((addr, keep)) => announce_and_park(addr, keep),
        Err(e) => {
            eprintln!("cannot start: {e}");
            1
        }
    }
}
