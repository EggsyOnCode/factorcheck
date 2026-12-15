//! Mock cXML network (lane L3a). Serves documents over HTTP on 127.0.0.1. Signature skeleton written by the test
//! author so the red tests compile; bodies are `todo!()` until the lane implementer fills them in.
//! See `tests/support_mock_cxml_network.rs` for the expected behaviour.

use std::net::SocketAddr;

/// One named document the service serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// File name used in the URL (`/documents/<name>`).
    pub name: String,
    /// Exact bytes served.
    pub body: Vec<u8>,
}

/// Service configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// Documents served, listed in name order.
    pub documents: Vec<Document>,
}

impl Config {
    /// Serves the `testdata/cxml` samples under their file names on `port`.
    pub fn sample(_port: u16) -> Config {
        todo!("L3a: sample config")
    }
}

/// A running mock. Dropping it stops the server.
#[derive(Debug)]
pub struct Server {
    _private: (),
}

impl Server {
    /// Binds 127.0.0.1:`config.port` and serves in background threads.
    pub fn start(_config: Config) -> std::io::Result<Server> {
        todo!("L3a: start")
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        todo!("L3a: addr")
    }

    /// Stops accepting and joins the server threads.
    pub fn shutdown(self) {
        todo!("L3a: shutdown")
    }
}
