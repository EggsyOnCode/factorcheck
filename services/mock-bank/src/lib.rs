//! Mock bank service (lane L3a, FR-SRC-08). Serves the `docs/wire/bank.md` CSV export over HTTP on 127.0.0.1.

#[path = "../../mock-portal/src/http.rs"]
pub mod http;

use http::{handle, ConnFn, Listener, Request, Response};
use std::net::SocketAddr;
use std::sync::Arc;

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
pub fn render_statement(movements: &[Movement]) -> String {
    let mut out = String::from(
        "# factorcheck-bank schema_version=1\ndate,amount_minor,direction,counterparty_hash,reference\n",
    );
    for m in movements {
        let direction = match m.direction {
            Direction::In => "in",
            Direction::Out => "out",
        };
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            m.date, m.amount_minor, direction, m.counterparty_hash, m.reference
        ));
    }
    out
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
    pub fn sample(port: u16) -> Config {
        Config {
            port,
            statement_csv: include_str!("../../../testdata/bank/statement_v1.csv").to_string(),
        }
    }
}

fn route(csv: &str, req: &Request) -> Response {
    match req.path.as_str() {
        "/health" | "/statement" if req.method != "GET" => Response::method_not_allowed(),
        "/health" => Response::health(),
        "/statement" => Response::new(200, "text/csv", csv),
        _ => Response::not_found(),
    }
}

/// A running mock bank. Dropping it stops the server.
#[derive(Debug)]
pub struct Server {
    listener: Listener,
}

impl Server {
    /// Binds 127.0.0.1:`config.port` and serves in background threads.
    pub fn start(config: Config) -> std::io::Result<Server> {
        let csv = Arc::new(config.statement_csv);
        let conn: ConnFn = Arc::new(move |mut stream| {
            handle(&mut stream, &|req| route(&csv, req));
        });
        Ok(Server {
            listener: Listener::start(config.port, conn)?,
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.listener.addr()
    }

    /// Stops accepting and joins the server threads.
    pub fn shutdown(self) {
        drop(self);
    }
}

/// Binary entry: `--port <n>`; prints `listening <addr>` and serves the sample statement until killed.
pub fn run(args: &[String]) -> i32 {
    http::run_cli(args, |port| {
        let server = Server::start(Config::sample(port))?;
        Ok((server.addr(), server))
    })
}
