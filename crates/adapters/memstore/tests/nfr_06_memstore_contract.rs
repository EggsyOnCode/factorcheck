//! NFR-06, NFR-07, NFR-08 and D-14: the memstore adapter against the reusable `UnitOfWork` contract suite
//! (`tests/contract/mod.rs`). Expected API: `factorcheck_memstore::MemStore::new()`, `Clone` (clones share
//! one database), `UnitOfWork` (D-s4-l4a-5). Red until lane L4a implements `memstore`.

mod contract;

use factorcheck_memstore::MemStore;

fn store() -> MemStore {
    // One shared database per test: the factory is called once per test and clones share the state.
    MemStore::new()
}

fn shared() -> impl Fn() -> MemStore {
    let base = store();
    move || base.clone()
}

#[test]
fn nfr_06_memstore_commits_on_ok_and_rolls_back_everything_on_err() {
    contract::commit_and_rollback(&shared());
}

#[test]
fn nfr_06_memstore_transaction_reads_its_own_writes() {
    contract::read_your_writes(&shared());
}

#[test]
fn nfr_06_memstore_saving_a_new_aggregate_twice_conflicts() {
    contract::new_aggregate_twice_conflicts(&shared());
}

#[test]
fn nfr_06_memstore_load_modify_save_works_in_sequence() {
    contract::load_modify_save_in_sequence(&shared());
}

#[test]
fn nfr_06_memstore_concurrent_writer_between_load_and_save_conflicts() {
    contract::concurrent_writer_conflicts(&shared());
}

#[test]
fn nfr_06_memstore_repositories_round_trip_and_list_in_id_order() {
    contract::repositories_round_trip_and_order(&shared());
}

#[test]
fn nfr_08_memstore_event_store_is_append_only_and_ordered() {
    contract::event_store_is_append_only_and_ordered(&shared());
}

#[test]
fn nfr_08_memstore_outbox_orders_limits_and_marks_delivered() {
    contract::outbox_orders_limits_and_marks(&shared());
}

#[test]
fn nfr_07_memstore_idempotency_store_is_keyed_by_caller_and_key() {
    contract::idempotency_store_contract(&shared());
}

#[test]
fn fr_alr_03_memstore_alert_log_is_append_only_with_latest_delivery_status() {
    contract::alert_log_contract(&shared());
}

#[test]
fn nfr_06_memstore_parallel_commits_from_clones_all_land() {
    contract::parallel_commits_all_land(&shared());
}

#[test]
fn nfr_06_memstore_is_send_sync_and_clone() {
    fn assert_traits<T: Send + Sync + Clone + 'static>() {}
    assert_traits::<MemStore>();
}
