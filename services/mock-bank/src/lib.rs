//! Mock bank service (lane L3a, FR-SRC-08). Serves the `docs/wire/bank.md` CSV export over HTTP on 127.0.0.1.
//! Signature skeleton written by the test author so the red tests compile; bodies are `todo!()` until the lane
//! implementer fills them in. See `tests/support_mock_bank.rs` for the expected behaviour.

use std::net::SocketAddr;

/// Direction of a bank movement (`in` or `out` in the CSV).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Inflow.
    In,
    /// Outflow.
    Out,
}

/// One movement row of the export (docs/wire/bank.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Movement {
    /// Value date, `YYYY-MM-DD`.
    pub date: String,
    /// Amount in minor units.
    pub amount_minor: u64,
    /// Inflow or outflow.
    pub direction: Direction,
    /// SHA-256 hex (64 chars) of the raw counterparty string.
    pub counterparty_hash: String,
    /// Free reference (no comma, no newline).
    pub reference: String,
}

/// Renders a statement: banner, header, one line per movement, every line ended by `\n`.
pub fn render_statement(_movements: &[Movement]) -> String {
    todo!("L3a: render docs/wire/bank.md CSV")
}

/// Service configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// Exact body served at `GET /statement`.
    pub statement_csv: String,
}

impl Config {
    /// Serves `testdata/bank/statement_v1.csv` on `port`.
    pub fn sample(_port: u16) -> Config {
        todo!("L3a: sample config")
    }
}

/// A running mock bank. Dropping it stops the server.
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
