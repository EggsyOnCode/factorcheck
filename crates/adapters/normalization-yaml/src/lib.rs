//! Normalization-profile YAML loader (FR-INV-02, D-02, D-49.18). Lane L1a implements: parse
//! `config/normalization/<customer-slug>@<version>.yaml` (`docs/wire/normalization-profile.md`) and build the
//! profile through the domain constructor `NormalizationProfile::new`, so an unknown op, unknown key or
//! invalid regex fails at load. Adds `factorcheck-domain` and `serde-saphyr` as dependencies (D-38).
