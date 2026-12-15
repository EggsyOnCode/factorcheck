//! FR-REG-01 in the composition: three real operator services on loopback, each holding one Shamir share, with the
//! test-only dealer refused unless the dev flag is set and a loud warning when it is (D-08).

use crate::common::*;
use factorcheck_domain::shared::KeyEpoch;
use factorcheck_node::{HttpOperator, NodeError};
use factorcheck_ports::{OperatorIndex, OprfOperator, PortError};

#[test]
fn fr_reg_01_node_three_operators_listen_on_distinct_loopback_ports_with_distinct_share_keys() {
    let fx = Fixture::start();
    let addrs = fx.node().operator_addrs();
    let mut ports: Vec<u16> = addrs.iter().map(|a| a.port()).collect();
    ports.sort();
    ports.dedup();
    assert_eq!(ports.len(), 3, "{addrs:?}");
    assert!(addrs.iter().all(|a| a.ip().is_loopback()));
    assert!(
        !addrs.contains(&fx.addr),
        "the API and the operators are different listeners"
    );
    let mut keys = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        let health = public_get(*addr, "/v1/health");
        assert_eq!(health.status, 200, "operator {} health", i + 1);
        let published = HttpOperator::new(*addr)
            .share_key(KeyEpoch::new(1))
            .expect("share key over HTTP");
        assert_eq!(
            published.operator,
            OperatorIndex(u8::try_from(i + 1).expect("index"))
        );
        assert_eq!(published.epoch, KeyEpoch::new(1));
        keys.push(published.key);
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 3, "each operator holds a different share");
    // Epoch 2 was never configured.
    let err = HttpOperator::new(addrs[0])
        .share_key(KeyEpoch::new(2))
        .expect_err("epoch");
    assert_eq!(err, PortError::UnknownEpoch);
}

#[test]
fn fr_reg_01_node_no_operator_holds_the_whole_key() {
    let fx = Fixture::start();
    let whole_pk = voprf::VoprfServer::<voprf::Ristretto255>::new_with_key(&whole_key())
        .expect("key")
        .get_public_key()
        .compress()
        .to_bytes();
    for addr in fx.node().operator_addrs() {
        let key = HttpOperator::new(addr)
            .share_key(KeyEpoch::new(1))
            .expect("key")
            .key;
        assert_ne!(key, whole_pk, "an operator serves the whole public key");
    }
}

#[test]
fn fr_reg_01_node_dealer_shares_are_refused_without_the_dev_flag() {
    let mut opts = Opts::new();
    opts.dev_dealer_flag = false;
    let err = Fixture::try_start(&opts).err().expect("must refuse");
    assert_eq!(err, NodeError::DevDealerNotEnabled);
    assert_eq!(err.code(), "node.dev_dealer_not_enabled");
}

#[test]
fn fr_reg_01_node_dealer_shares_with_the_dev_flag_print_the_test_only_warning() {
    let fx = Fixture::start();
    let warnings = fx.warnings.text().to_lowercase();
    assert!(warnings.contains("test-only"), "{warnings}");
    assert!(warnings.contains("dealer"), "{warnings}");
    assert!(fx.node().status().dev_dealer);
}

#[test]
fn fr_reg_01_node_explicit_shares_need_no_dev_flag_and_print_no_dealer_warning() {
    let mut opts = Opts::new();
    opts.dev_dealer_flag = false;
    opts.explicit_shares = true;
    let fx = Fixture::try_start(&opts).expect("explicit shares start without the flag");
    assert!(
        !fx.warnings.text().to_lowercase().contains("dealer"),
        "{}",
        fx.warnings.text()
    );
    assert!(!fx.node().status().dev_dealer);
    let mut keys = Vec::new();
    for addr in fx.node().operator_addrs() {
        keys.push(
            HttpOperator::new(addr)
                .share_key(KeyEpoch::new(1))
                .expect("key")
                .key,
        );
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 3);
}

#[test]
fn fr_reg_01_node_exactly_three_shares_are_required_in_explicit_mode() {
    let mut opts = Opts::new();
    opts.dev_dealer_flag = false;
    opts.explicit_shares = true;
    // Drop the third share from the generated YAML.
    let dir = scratch_dir("two-shares");
    let yaml: String = config_yaml(&opts, &dir)
        .lines()
        .filter(|l| !l.contains("index: 3"))
        .map(|l| format!("{l}\n"))
        .collect();
    let err =
        factorcheck_node::NodeConfig::from_yaml_str(&yaml).expect_err("two shares are not three");
    assert!(
        matches!(err, NodeError::Config(ref m) if m.contains("shares")),
        "{err}"
    );
}

#[test]
fn fr_reg_01_node_operator_metrics_name_no_inputs_after_an_evaluation() {
    let fx = Fixture::world();
    let purchase = fx.offered(&fx.f1);
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "{}", registered.text());
    let mut evaluations = 0;
    for addr in fx.node().operator_addrs() {
        let text = public_get(addr, "/metrics").text();
        assert!(!text.contains(&hex(invoice_key().as_bytes())), "{text}");
        assert!(!text.contains(&hex(&whole_key())), "{text}");
        evaluations += text
            .lines()
            .filter(|l| l.starts_with("factorcheck_operator_evaluations_total"))
            .count();
    }
    assert!(
        evaluations >= 2,
        "at least two operators evaluated: {evaluations}"
    );
}
