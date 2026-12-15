//! The thin server loop over `Api::handle` (std `TcpListener`, no framework; D-s4-l4node-4).
//!
//! HTTP/1.1 with `Connection: close`: one request per connection, one thread per connection. The server binds
//! loopback addresses only. [`Server::start_with`] serves any handler, which the node also uses for the
//! operator services.

use crate::{Api, HttpRequest, HttpResponse};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

/// Largest request body the server reads; a larger `Content-Length` is answered 413 without reading it.
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Longest request line or header line accepted.
const MAX_LINE_BYTES: u64 = 16 * 1024;
/// Most header lines accepted.
const MAX_HEADERS: usize = 100;
/// A client that sends nothing for this long is dropped, so a stalled connection cannot pin a thread.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Handles one parsed request.
pub type Handler = Arc<dyn Fn(HttpRequest) -> HttpResponse + Send + Sync>;

/// A running HTTP/1.1 server bound to a loopback address. One thread per connection; every response carries
/// `Content-Length` and `Connection: close`.
pub struct Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: JoinHandle<()>,
    connections: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Server {
    /// Binds `addr` (port 0 picks a free port) and starts serving `api`. A non-loopback address is refused with
    /// `io::ErrorKind::InvalidInput`: the node listens on 127.0.0.1 only.
    pub fn start(api: Arc<Api>, addr: SocketAddr) -> io::Result<Server> {
        Server::start_with(Arc::new(move |request| api.handle(request)), addr)
    }

    /// Like [`Server::start`] for any request handler.
    pub fn start_with(handler: Handler, addr: SocketAddr) -> io::Result<Server> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the server listens on loopback addresses only",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let connections: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let accept = {
            let stop = stop.clone();
            let connections = connections.clone();
            std::thread::spawn(move || accept_loop(&listener, &handler, &stop, &connections))
        };
        Ok(Server {
            addr,
            stop,
            accept,
            connections,
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting, lets in-flight requests finish and joins the threads.
    pub fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocked accept call; the loop sees the flag and ends, dropping the listener.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(2));
        let _ = self.accept.join();
        let handles = std::mem::take(
            &mut *self
                .connections
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for handle in handles {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: &TcpListener,
    handler: &Handler,
    stop: &AtomicBool,
    connections: &Mutex<Vec<JoinHandle<()>>>,
) {
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok((stream, _)) = accepted else {
            continue;
        };
        let handler = handler.clone();
        let handle = std::thread::spawn(move || {
            let _ = serve_connection(stream, &handler);
        });
        let mut all = connections.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|h| !h.is_finished());
        all.push(handle);
    }
}

/// What reading a request can end in besides a request.
enum Rejected {
    /// 400: the request is not valid HTTP/1.x.
    Malformed,
    /// 413: the declared body is too large.
    TooLarge,
    /// The connection failed; nothing to answer.
    Io,
}

fn serve_connection(stream: TcpStream, handler: &Handler) -> io::Result<()> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let response = match read_request(&mut reader) {
        Ok(request) => handler(request),
        Err(Rejected::Malformed) => status_only(400, "Bad Request"),
        Err(Rejected::TooLarge) => status_only(413, "Payload Too Large"),
        Err(Rejected::Io) => return Ok(()),
    };
    let mut stream = stream;
    stream.write_all(&render(&response))?;
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn status_only(status: u16, reason: &str) -> HttpResponse {
    let body = format!(
        "{{\"error\":{{\"code\":\"app.invalid_request\",\"message\":\"{reason}\",\"details\":{{}}}}}}"
    );
    HttpResponse {
        status,
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: body.into_bytes(),
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

fn render(response: &HttpResponse) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    )
    .into_bytes();
    for (name, value) in &response.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            response.body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&response.body);
    out
}

/// Reads one line without its line terminator; `None` at end of input.
fn read_line(reader: &mut BufReader<TcpStream>) -> Result<Option<String>, Rejected> {
    let mut raw = Vec::new();
    let read = reader
        .by_ref()
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', &mut raw)
        .map_err(|_| Rejected::Io)?;
    if read == 0 {
        return Ok(None);
    }
    if raw.last() != Some(&b'\n') {
        return Err(Rejected::Malformed);
    }
    raw.pop();
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|_| Rejected::Malformed)
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Result<HttpRequest, Rejected> {
    let line = read_line(reader)?.ok_or(Rejected::Io)?;
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    let (Some(method), Some(target), Some(version), None) = (method, target, version, parts.next())
    else {
        return Err(Rejected::Malformed);
    };
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !target.starts_with('/')
        || !version.starts_with("HTTP/1.")
    {
        return Err(Rejected::Malformed);
    }
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader)?.ok_or(Rejected::Malformed)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(Rejected::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(Rejected::Malformed)?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let mut request = HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body: Vec::new(),
    };
    if request.header("Transfer-Encoding").is_some() {
        return Err(Rejected::Malformed);
    }
    let length = match request.header("Content-Length") {
        None => 0,
        Some(text) => text.parse::<usize>().map_err(|_| Rejected::Malformed)?,
    };
    if length > MAX_BODY_BYTES {
        return Err(Rejected::TooLarge);
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).map_err(|_| Rejected::Io)?;
    request.body = body;
    Ok(request)
}
