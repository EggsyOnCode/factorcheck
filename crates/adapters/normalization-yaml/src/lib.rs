//! Normalization-profile YAML loader (FR-INV-02, D-02, D-49.18). Parses
//! `config/normalization/<customer-slug>@<version>.yaml` (`docs/wire/normalization-profile.md`) and builds the
//! profile through the domain constructor `NormalizationProfile::new`, so an unknown op, unknown key or
//! invalid regex fails at load (provisional D-s1-l1a-2).

use factorcheck_domain::receivables::{
    NormalizationProfile, ProfileVersion, ReceivablesError, Transform, TransformOp,
};
use factorcheck_domain::shared::{CustomerId, CustomerKind};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    customer_id: String,
    version: u32,
    transforms: Vec<TransformFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransformFile {
    op: String,
    #[serde(default)]
    args: Vec<String>,
}

/// Parses profile YAML text and builds the profile through the domain constructor.
pub fn parse_profile(yaml: &str) -> Result<NormalizationProfile, ReceivablesError> {
    let file: ProfileFile =
        serde_saphyr::from_str(yaml).map_err(|_| ReceivablesError::InvalidProfile)?;
    if file.version == 0 {
        return Err(ReceivablesError::InvalidProfile);
    }
    let customer = parse_customer(&file.customer_id)?;
    let transforms = file
        .transforms
        .into_iter()
        .map(|t| {
            TransformOp::parse(&t.op)
                .map(|op| Transform { op, args: t.args })
                .ok_or(ReceivablesError::UnknownTransform)
        })
        .collect::<Result<Vec<_>, _>>()?;
    NormalizationProfile::new(customer, ProfileVersion::new(file.version), transforms)
}

fn parse_customer(text: &str) -> Result<CustomerId, ReceivablesError> {
    let kind = match text.as_bytes().first() {
        Some(b'E') => CustomerKind::Ein,
        Some(b'D') => CustomerKind::Duns,
        _ => return Err(ReceivablesError::InvalidProfile),
    };
    Ok(CustomerId::new(kind, &text[1..])?)
}

/// `<slug>@<version>.yaml` with slug `[a-z0-9-]+` and a positive integer version; returns the version.
fn version_from_file_name(path: &Path) -> Result<u32, ReceivablesError> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ReceivablesError::InvalidProfile)?;
    let stem = name
        .strip_suffix(".yaml")
        .ok_or(ReceivablesError::InvalidProfile)?;
    let (slug, version) = stem
        .split_once('@')
        .ok_or(ReceivablesError::InvalidProfile)?;
    let slug_ok = !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let version: u32 = version
        .parse()
        .map_err(|_| ReceivablesError::InvalidProfile)?;
    if !slug_ok || version == 0 {
        return Err(ReceivablesError::InvalidProfile);
    }
    Ok(version)
}

/// Reads one profile file; the file name must be `<slug>@<version>.yaml` with the version equal to the file's.
pub fn load_profile(path: &Path) -> Result<NormalizationProfile, ReceivablesError> {
    let name_version = version_from_file_name(path)?;
    let text = std::fs::read_to_string(path).map_err(|_| ReceivablesError::InvalidProfile)?;
    let profile = parse_profile(&text)?;
    if profile.version().get() != name_version {
        return Err(ReceivablesError::InvalidProfile);
    }
    Ok(profile)
}

/// Loads every `*.yaml` file of a directory in ascending file-name order; fails on the first invalid file.
pub fn load_dir(dir: &Path) -> Result<Vec<NormalizationProfile>, ReceivablesError> {
    let entries = std::fs::read_dir(dir).map_err(|_| ReceivablesError::InvalidProfile)?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(|_| ReceivablesError::InvalidProfile)?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            paths.push(path);
        }
    }
    paths.sort();
    paths.iter().map(|p| load_profile(p)).collect()
}
