//! The scenario and prove delegates of the command line (D-31, D-s4-l4wire-1, D-s4-l4wire-2).

use factorcheck_cli::{CliError, ProveRequest, Prover, ScenarioReport, ScenarioRunner};
use factorcheck_domain::shared::{CustomerInvoiceRef, HexBytes};
use factorcheck_harness::{run_yaml, HarnessError};
use factorcheck_ports::SourceError;
use factorcheck_src_portal::PortalConfig;
use factorcheck_zktls::{ProveRequest as TlsRequest, Prover as TlsProver, ProverConfig};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Replays a scenario on the composed in-process node and prints the report.
pub struct HarnessRunner;

impl ScenarioRunner for HarnessRunner {
    fn run(&self, scenario_yaml: &str) -> Result<ScenarioReport, CliError> {
        match run_yaml(scenario_yaml) {
            Ok(report) => Ok(ScenarioReport {
                json: report.to_json(),
                markdown: report.to_markdown(),
            }),
            Err(HarnessError::Scenario(error)) => {
                Err(CliError::new("scenario.invalid", &error.to_string()))
            }
            Err(HarnessError::Expectation { index, message }) => Err(CliError::new(
                "scenario.expectation_failed",
                &format!("entry {index}: {message}"),
            )),
        }
    }
}

/// Runs a portal adapter's request once against a portal and a notary and prints the notarized presentation.
/// The notary's public key is not an argument, so the supplier-side prover does not verify the presentation it
/// returns: the verifier of the node does (FR-ZK-03).
pub struct PortalProver;

fn usage(message: &str) -> CliError {
    CliError::new("cli.usage", message)
}

fn source_error(error: SourceError) -> CliError {
    CliError::new(error.code(), "the adapter could not produce a presentation")
}

impl Prover for PortalProver {
    fn prove(&self, request: &ProveRequest) -> Result<String, CliError> {
        let arg = |key: &str| {
            request
                .args
                .get(key)
                .map(String::as_str)
                .ok_or_else(|| usage(&format!("missing --arg {key}=<value>")))
        };
        let adapters_dir = PathBuf::from(arg("adapters_dir")?);
        let portal_addr: SocketAddr = arg("portal_addr")?
            .parse()
            .map_err(|_| usage("portal_addr must be a socket address"))?;
        let notary_addr: SocketAddr = arg("notary_addr")?
            .parse()
            .map_err(|_| usage("notary_addr must be a socket address"))?;
        let roots = arg("roots_file")?;
        let reference = CustomerInvoiceRef::new(arg("reference")?)
            .map_err(|_| usage("reference is not a valid invoice reference"))?;
        let credentials = credentials(arg("credentials_env")?)?;

        let config = PortalConfig::load_dir(&adapters_dir)
            .map_err(source_error)?
            .into_iter()
            .find(|c| c.adapter.as_str() == request.adapter)
            .ok_or_else(|| source_error(SourceError::ConfigInvalid))?;
        let trusted_root_pem = std::fs::read_to_string(roots)
            .map_err(|_| CliError::new("source.config_invalid", "roots_file cannot be read"))?;
        let bytes = TlsProver::new(ProverConfig {
            notary_addr,
            trusted_root_pem,
        })
        .prove(&TlsRequest {
            server_name: config.host.clone(),
            server_addr: portal_addr,
            method: config.method.clone(),
            path: config.request_path(&reference),
            credentials,
            fields: config.fields.clone(),
        })
        .map_err(source_error)?;
        Ok(format!(
            "{{\"adapter\":\"{}\",\"presentation\":\"{}\",\"server_name\":\"{}\"}}\n",
            config.adapter.as_str(),
            HexBytes::new(bytes).to_hex(),
            config.host
        ))
    }
}

/// Credential headers from the environment variable `name`: a JSON array of `[header, value]` pairs. Only the
/// variable's name is ever named in an error (FR-ZK-02).
fn credentials(name: &str) -> Result<Vec<(String, String)>, CliError> {
    let text = std::env::var(name).map_err(|_| {
        CliError::new(
            "source.config_invalid",
            &format!("environment variable {name} is not set"),
        )
    })?;
    serde_json::from_str::<Vec<(String, String)>>(&text).map_err(|_| {
        CliError::new(
            "source.config_invalid",
            &format!("environment variable {name} must hold a JSON array of [header, value] pairs"),
        )
    })
}
