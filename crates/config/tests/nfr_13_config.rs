//! NFR-13 (+ D-11, D-01, D-10, FR-REG-05): one typed config with defaults and startup validation.
//!
//! Expected API of crate `factorcheck-config` (lib `factorcheck_config`), placed in its own crate (D-32,
//! PROVISIONAL) so bin and adapters can use it and app may depend on it without touching adapters:
//!   Config: Debug + Clone + PartialEq + Default; every field below is `pub`
//!     evidence_freshness_secs: u64                    = 86_400 (24h)
//!     remittance_window_business_days: u32            = 5
//!     rate_limit: RateLimit { max_requests: u32 = 1000, window_secs: u64 = 3600 }
//!     anchor: Anchor { period_secs: u64 = 600, max_leaves: u64 = 1000 }
//!     disclosure_buckets_bp: Vec<u16>                 = [500, 2000, 5000]  (inclusive upper bounds; last bucket is >5000)
//!     roll_forward_tolerance: u64                     = 0 (minor units)
//!     min_grade: Grade                                = Grade::A     (enum Grade { A, B, C }, serde "A"|"B"|"C")
//!     intent_expiry_secs: u64                         = 600
//!     concentration_limit: ConcentrationLimit { per_customer_bp: u16 = 2_500 }  (D-32 confirmed)
//!     features: Features { interactive_zktls, nitro, dev_dealer, accept_simulated_enclave: bool, all false }
//!   Config::from_yaml_str(&str) -> Result<Config, ConfigError>   // defaults for absent keys (also nested), then validate
//!   Config::from_path(&Path) -> Result<Config, ConfigError>
//!   Config::to_yaml_string(&self) -> String                      // round-trips through from_yaml_str
//!   Config::validate(&self) -> Result<(), ConfigError>
//!   enum ConfigError { Io(String), Parse(String) /* syntax, unknown key, wrong type; message names the key */,
//!                      Invalid { field: String, reason: String } /* field = dotted path, e.g. "rate_limit.max_requests" */ }
//!   ConfigError: Display + std::error::Error.
//! YAML keys are exactly the field names above (snake_case). Unknown keys are errors at every nesting level.
use factorcheck_config::{Config, ConfigError, Grade};

fn invalid_field(yaml: &str) -> String {
    match Config::from_yaml_str(yaml) {
        Err(ConfigError::Invalid { field, .. }) => field,
        other => panic!("expected Invalid for {yaml:?}, got {other:?}"),
    }
}

#[test]
fn nfr_13_defaults_match_the_stage0_freeze_list() {
    let c = Config::default();
    assert_eq!(c.evidence_freshness_secs, 24 * 3600);
    assert_eq!(c.remittance_window_business_days, 5);
    assert_eq!(c.rate_limit.max_requests, 1000);
    assert_eq!(c.rate_limit.window_secs, 3600);
    assert_eq!(c.anchor.period_secs, 600);
    assert_eq!(c.anchor.max_leaves, 1000);
    assert_eq!(c.disclosure_buckets_bp, vec![500, 2000, 5000]);
    assert_eq!(c.roll_forward_tolerance, 0);
    assert_eq!(c.min_grade, Grade::A);
    assert_eq!(c.intent_expiry_secs, 600);
    assert_eq!(c.concentration_limit.per_customer_bp, 2_500);
    assert!(!c.features.interactive_zktls);
    assert!(!c.features.nitro);
    assert!(!c.features.dev_dealer);
    assert!(!c.features.accept_simulated_enclave);
}

#[test]
fn nfr_13_default_config_passes_validation() {
    Config::default().validate().expect("defaults are valid");
}

#[test]
fn nfr_13_empty_document_yields_defaults() {
    assert_eq!(Config::from_yaml_str("").unwrap(), Config::default());
    assert_eq!(Config::from_yaml_str("{}\n").unwrap(), Config::default());
}

#[test]
fn nfr_13_overrides_apply_and_unmentioned_keys_keep_defaults() {
    let c = Config::from_yaml_str(
        "evidence_freshness_secs: 3600\nmin_grade: B\nrate_limit:\n  max_requests: 5\nfeatures:\n  nitro: true\n",
    )
    .unwrap();
    assert_eq!(c.evidence_freshness_secs, 3600);
    assert_eq!(c.min_grade, Grade::B);
    assert_eq!(c.rate_limit.max_requests, 5);
    assert_eq!(c.rate_limit.window_secs, 3600, "nested default kept");
    assert!(c.features.nitro && !c.features.dev_dealer);
    assert_eq!(c.remittance_window_business_days, 5);
}

#[test]
fn nfr_13_unknown_top_level_key_fails_startup_and_names_the_key() {
    let e = Config::from_yaml_str("freshness_hours: 1\n").unwrap_err();
    assert!(matches!(e, ConfigError::Parse(_)), "{e:?}");
    assert!(e.to_string().contains("freshness_hours"), "{e}");
}

#[test]
fn nfr_13_unknown_nested_key_fails() {
    let e = Config::from_yaml_str("rate_limit:\n  burst: 3\n").unwrap_err();
    assert!(matches!(e, ConfigError::Parse(_)), "{e:?}");
    assert!(e.to_string().contains("burst"), "{e}");
    assert!(Config::from_yaml_str("features:\n  teleport: true\n").is_err());
}

#[test]
fn nfr_13_wrong_types_and_malformed_yaml_fail() {
    assert!(matches!(
        Config::from_yaml_str("evidence_freshness_secs: soon\n"),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        Config::from_yaml_str("min_grade: Z\n"),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        Config::from_yaml_str("rate_limit: [1, 2\n"),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        Config::from_yaml_str("evidence_freshness_secs: -5\n"),
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn nfr_13_invalid_values_fail_validation_with_the_field_path() {
    assert_eq!(
        invalid_field("evidence_freshness_secs: 0\n"),
        "evidence_freshness_secs"
    );
    assert_eq!(
        invalid_field("remittance_window_business_days: 0\n"),
        "remittance_window_business_days"
    );
    assert_eq!(
        invalid_field("rate_limit:\n  max_requests: 0\n"),
        "rate_limit.max_requests"
    );
    assert_eq!(
        invalid_field("rate_limit:\n  window_secs: 0\n"),
        "rate_limit.window_secs"
    );
    assert_eq!(
        invalid_field("anchor:\n  period_secs: 0\n"),
        "anchor.period_secs"
    );
    assert_eq!(
        invalid_field("anchor:\n  max_leaves: 0\n"),
        "anchor.max_leaves"
    );
    assert_eq!(
        invalid_field("intent_expiry_secs: 0\n"),
        "intent_expiry_secs"
    );
    assert_eq!(
        invalid_field("concentration_limit:\n  per_customer_bp: 10001\n"),
        "concentration_limit.per_customer_bp"
    );
}

#[test]
fn nfr_13_intent_expiry_is_capped_at_ten_minutes_per_fr_reg_05() {
    assert!(Config::from_yaml_str("intent_expiry_secs: 600\n").is_ok());
    assert_eq!(
        invalid_field("intent_expiry_secs: 601\n"),
        "intent_expiry_secs"
    );
}

#[test]
fn nfr_13_disclosure_buckets_must_be_strictly_increasing_non_empty_and_within_10000_bp() {
    assert_eq!(
        invalid_field("disclosure_buckets_bp: []\n"),
        "disclosure_buckets_bp"
    );
    assert_eq!(
        invalid_field("disclosure_buckets_bp: [500, 500, 5000]\n"),
        "disclosure_buckets_bp"
    );
    assert_eq!(
        invalid_field("disclosure_buckets_bp: [2000, 500]\n"),
        "disclosure_buckets_bp"
    );
    assert_eq!(
        invalid_field("disclosure_buckets_bp: [500, 20000]\n"),
        "disclosure_buckets_bp"
    );
    assert!(Config::from_yaml_str("disclosure_buckets_bp: [100, 900]\n").is_ok());
}

#[test]
fn nfr_13_to_yaml_round_trips_defaults_and_overrides() {
    let d = Config::default();
    assert_eq!(Config::from_yaml_str(&d.to_yaml_string()).unwrap(), d);
    let mut c = Config {
        min_grade: Grade::C,
        disclosure_buckets_bp: vec![1, 2, 3],
        roll_forward_tolerance: 100,
        ..Config::default()
    };
    c.anchor.max_leaves = 7;
    c.features.dev_dealer = true;
    assert_eq!(Config::from_yaml_str(&c.to_yaml_string()).unwrap(), c);
}

#[test]
fn nfr_13_from_path_reads_a_file_and_reports_missing_files_and_invalid_content() {
    let dir = std::env::temp_dir().join(format!("factorcheck-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("ok.yaml");
    std::fs::write(&ok, "remittance_window_business_days: 3\n").unwrap();
    assert_eq!(
        Config::from_path(&ok)
            .unwrap()
            .remittance_window_business_days,
        3
    );
    assert!(matches!(
        Config::from_path(&dir.join("absent.yaml")),
        Err(ConfigError::Io(_))
    ));
    let bad = dir.join("bad.yaml");
    std::fs::write(&bad, "evidence_freshness_secs: 0\n").unwrap();
    assert!(matches!(
        Config::from_path(&bad),
        Err(ConfigError::Invalid { .. })
    ));
}
