//! The thin server loop over `Api::handle` (std `TcpListener`, no framework; D-s4-l4node-4).
//!
//! TEST-AUTHOR SCAFFOLD: the shape is what the red tests compile against; the bodies are `todo!()` and are
//! the implementer's (lane L4node).

use crate::Api;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

/// Largest request body the server reads; a larger `Content-Length` is answered 413 without reading it.
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// A running HTTP/1.1 server bound to a loopback address. One thread per connection; every response carries
/// `Content-Length` and `Connection: close`.
pub struct Server {
    _private: (),
}

impl Server {
    /// Binds `addr` (port 0 picks a free port) and starts serving `api`. A non-loopback address is refused with
    /// `io::ErrorKind::InvalidInput`: the node listens on 127.0.0.1 only.
    pub fn start(api: Arc<Api>, addr: SocketAddr) -> io::Result<Server> {
        let _ = (api, addr);
        todo!("L4node: bind, accept loop, parse HTTP/1.1, call Api::handle, write the response")
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        todo!("L4node: bound address")
    }

    /// Stops accepting, lets in-flight requests finish and joins the threads.
    pub fn shutdown(self) {
        todo!("L4node: shutdown")
    }
}
