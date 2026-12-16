//! The recording tool behind `scripts/record-presentations.sh` (D-s4-l4wire-3).
//!
//! `init <dir>` makes the test CA, the portal certificate and the notary public key of a recording set.
//! `plan <scenario.yaml>...` prints one tab-separated line per distinct presentation the scenarios need.
//! `record-cxml <dir> <line fields>` is `record` for a cXML network page (D-s4-l4cxml-10); its plan lines start with
//! the word `cxml`.
//! `record <dir> <line fields>` runs the real prover, notary and mock portal once for one such line, at the
//! system time (the script sets it with `faketime`), and writes the resulting source records.

use crate::fixtures::{Live, Page, PortalTls};
use crate::scenario::Scenario;
use factorcheck_domain::shared::Instant;
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_ports::Clock;
use std::path::Path;

struct SystemTime;

impl Clock for SystemTime {
    fn now(&self) -> Instant {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        Instant::from_millis(i64::try_from(now).unwrap_or(i64::MAX))
    }
}

fn fail(message: &str) -> u8 {
    eprintln!("record-presentations: {message}");
    1
}

fn init(dir: &Path) -> Result<(), String> {
    let ca = Ca::generate().map_err(|e| e.0)?;
    let leaf = ca.issue_server(DEFAULT_NAMES).map_err(|e| e.0)?;
    let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
        port: 0,
        signing_seed: crate::fixtures::NOTARY_SEED,
    })
    .map_err(|e| e.to_string())?;
    let key: String = notary
        .public_key()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    notary.shutdown();
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for (name, text) in [
        ("ca.pem", ca.cert_pem()),
        ("portal-cert.pem", leaf.cert_pem),
        ("portal-key.pem", leaf.key_pem),
        ("notary.pub", format!("{key}\n")),
    ] {
        std::fs::write(dir.join(name), text).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn plan(files: &[String]) -> Result<(), String> {
    let mut lines = std::collections::BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        let scenario = Scenario::from_yaml(&text).map_err(|e| format!("{file}: {e}"))?;
        for page in crate::world::pages_of(&scenario).map_err(|e| format!("{file}: {e}"))? {
            lines.insert(format!(
                "{}{}\t{}\t{}\t{}\t{}\t{}",
                if page.network { "cxml\t" } else { "" },
                page.at_secs,
                page.reference,
                page.po,
                page.status,
                page.amount_minor,
                page.paid_date.as_deref().unwrap_or("-")
            ));
        }
    }
    for line in lines {
        println!("{line}");
    }
    Ok(())
}

fn page_of(fields: &[String], network: bool) -> Result<Page, String> {
    let [at, reference, po, status, amount, paid] = fields else {
        return Err("needs: at_secs reference po status amount_minor paid_date|-".into());
    };
    Ok(Page {
        reference: reference.clone(),
        po: po.clone(),
        status: status.clone(),
        amount_minor: amount.parse().map_err(|_| "amount_minor".to_string())?,
        paid_date: (paid != "-").then(|| paid.clone()),
        at_secs: at.parse().map_err(|_| "at_secs".to_string())?,
        network,
    })
}

/// Checks that the system clock reads the instant of `page` (the script sets it with `faketime`).
fn check_clock(page: &Page) -> Result<(), String> {
    let now = SystemTime.now().millis() / 1000;
    if now != page.at_secs {
        return Err(format!(
            "the system clock reads {now}, the presentation is for {}: run under faketime",
            page.at_secs
        ));
    }
    Ok(())
}

fn prepare(dir: &Path) -> Result<std::path::PathBuf, String> {
    let normalization = dir.join("normalization");
    std::fs::create_dir_all(&normalization).map_err(|e| e.to_string())?;
    std::fs::write(
        normalization.join("retailer-a@3.yaml"),
        crate::fixtures::PROFILE,
    )
    .map_err(|e| e.to_string())?;
    Ok(normalization)
}

/// Records one cXML network page (D-s4-l4cxml-10): the real prover against the mock cXML network.
fn record_cxml(dir: &Path, fields: &[String]) -> Result<(), String> {
    let page = page_of(fields, true).map_err(|e| format!("record-cxml {e}"))?;
    check_clock(&page)?;
    let normalization = prepare(dir)?;
    let live = Live::start(dir).map_err(|e| e.code().to_string())?;
    let records = live
        .fetch_network(&page, Box::new(SystemTime), &normalization)
        .map_err(|e| e.code().to_string());
    live.shutdown();
    let text = serde_json::to_string(&records?).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(page.file_name()), text).map_err(|e| e.to_string())
}

fn record(dir: &Path, fields: &[String]) -> Result<(), String> {
    let page = page_of(fields, false).map_err(|e| format!("record {e}"))?;
    check_clock(&page)?;
    let normalization = prepare(dir)?;
    let mut live = Live::start(dir).map_err(|e| e.code().to_string())?;
    live.serve(vec![page.invoice()], PortalTls::Tls12)
        .map_err(|e| e.code().to_string())?;
    let records = live
        .fetch(&page, Box::new(SystemTime), &normalization)
        .map_err(|e| e.code().to_string());
    live.shutdown();
    let text = serde_json::to_string(&records?).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(page.file_name()), text).map_err(|e| e.to_string())
}

/// Runs one invocation; the exit code is 0 on success, 1 on a failure, 2 on bad arguments.
pub fn run(args: &[String]) -> u8 {
    let outcome = match args.first().map(String::as_str) {
        Some("init") if args.len() == 2 => init(Path::new(&args[1])),
        Some("plan") if args.len() > 1 => plan(&args[1..]),
        Some("record") if args.len() > 2 => record(Path::new(&args[1]), &args[2..]),
        Some("record-cxml") if args.len() > 2 => record_cxml(Path::new(&args[1]), &args[2..]),
        _ => {
            eprintln!("usage: record-presentations init <dir> | plan <scenario>... | record <dir> <fields> | record-cxml <dir> <fields>");
            return 2;
        }
    };
    match outcome {
        Ok(()) => 0,
        Err(message) => fail(&message),
    }
}
