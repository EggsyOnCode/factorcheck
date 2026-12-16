//! The driven ports the composition provides itself: the shared store, the key lookup over it, the nonce
//! cache, the Prometheus metrics, the proof store, the unconfigured anchor and the clock handle.

use factorcheck_domain::events::EventPayload;
use factorcheck_domain::shared::{
    Ed25519PublicKey, FactorPseudonym, HexBytes, Instant, Nonce, ParticipantId, ProgramId, ProofRef,
};
use factorcheck_http::MetricsExposition;
use factorcheck_memstore::MemStore;
use factorcheck_ports::{
    Anchor, AppError, Clock, Metric, MetricKind, MetricsSink, NonceCache, ParticipantKeys,
    PortError, ProofStore, SignedAnchor, Tx, TxRef, UnitOfWork,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The injected clock as a value implementing [`Clock`].
#[derive(Clone)]
pub(crate) struct ClockRef(pub(crate) Arc<dyn Clock + Send + Sync>);

impl Clock for ClockRef {
    fn now(&self) -> Instant {
        self.0.now()
    }
}

/// One in-memory store shared by the application and the key lookup of the operators.
#[derive(Clone)]
pub(crate) struct SharedStore(pub(crate) Arc<MemStore>);

impl UnitOfWork for SharedStore {
    fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError> {
        self.0.run(f)
    }
}

/// How many stored events one scan reads.
const SCAN_BATCH: usize = 256;

/// Public keys of the participants and factor pseudonyms the application stores (NFR-09, FR-REG-05). The
/// operators know no program, so a pseudonym is looked up in every program that has an offer (the pseudonym is
/// derived per program, so it is unique).
#[derive(Clone)]
pub(crate) struct StoredKeys {
    store: SharedStore,
    /// Next event sequence to scan and the programs found so far.
    programs: Arc<Mutex<(u64, BTreeSet<ProgramId>)>>,
}

impl StoredKeys {
    pub(crate) fn new(store: SharedStore) -> StoredKeys {
        StoredKeys {
            store,
            programs: Arc::new(Mutex::new((0, BTreeSet::new()))),
        }
    }

    /// Reads the events stored since the last call and returns every program with an offer.
    fn known_programs(&self) -> Result<Vec<ProgramId>, PortError> {
        let mut state = locked(&self.programs);
        loop {
            let from = state.0;
            let batch = self
                .store
                .run(|tx| Ok(tx.events().scan(from, SCAN_BATCH)?))
                .map_err(|_| PortError::Internal)?;
            let Some(last) = batch.last().map(|(seq, _)| *seq) else {
                break;
            };
            for (_, event) in &batch {
                if let EventPayload::OfferSubmitted(offer) = event.payload() {
                    state.1.insert(offer.program_id);
                }
            }
            state.0 = last + 1;
            if batch.len() < SCAN_BATCH {
                break;
            }
        }
        Ok(state.1.iter().copied().collect())
    }

    fn member_key(
        &self,
        program: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        let found = self
            .store
            .run(|tx| Ok(tx.programs().load(program)?))
            .map_err(|_| PortError::Internal)?;
        Ok(found.and_then(|p| {
            p.members()
                .values()
                .find(|m| m.pseudonym.as_ref() == Some(factor))
                .and_then(|m| m.pseudonym_key)
        }))
    }
}

impl ParticipantKeys for StoredKeys {
    fn signing_key(
        &self,
        participant: &ParticipantId,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        let found = self
            .store
            .run(|tx| Ok(tx.participants().load(participant)?))
            .map_err(|_| PortError::Internal)?;
        Ok(found.map(|p| *p.signing_key()))
    }

    fn pseudonym_key(
        &self,
        program: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        if let Some(key) = self.member_key(program, factor)? {
            return Ok(Some(key));
        }
        for known in self.known_programs()? {
            if let Some(key) = self.member_key(&known, factor)? {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }
}

/// A principal's bytes and a nonce.
type NonceKey = (Vec<u8>, [u8; 16]);

/// Remembers (principal, nonce) pairs until their expiry (NFR-09).
#[derive(Default)]
pub(crate) struct MemNonces {
    seen: Mutex<BTreeMap<NonceKey, Instant>>,
}

impl NonceCache for MemNonces {
    fn insert_if_unseen(
        &self,
        principal: &[u8],
        nonce: &Nonce,
        expires_at: Instant,
        now: Instant,
    ) -> Result<bool, PortError> {
        let mut seen = locked(&self.seen);
        seen.retain(|_, expiry| *expiry > now);
        let key = (principal.to_vec(), *nonce.as_bytes());
        if seen.contains_key(&key) {
            return Ok(false);
        }
        seen.insert(key, expires_at);
        Ok(true)
    }
}

/// Content-addressed raw proof storage (FR-ZK-05).
#[derive(Default)]
pub(crate) struct MemProofs {
    blobs: Mutex<BTreeMap<ProofRef, HexBytes>>,
}

impl ProofStore for MemProofs {
    fn put(&self, bytes: &HexBytes) -> Result<ProofRef, PortError> {
        let reference = ProofRef::from_bytes(Sha256::digest(bytes.as_slice()).into());
        locked(&self.blobs).insert(reference, bytes.clone());
        Ok(reference)
    }
    fn get(&self, proof_ref: &ProofRef) -> Result<Option<HexBytes>, PortError> {
        Ok(locked(&self.blobs).get(proof_ref).cloned())
    }
}

/// No anchor publisher is configured until Stage 5: nothing was published, nothing can be.
pub(crate) struct UnconfiguredAnchor;

impl Anchor for UnconfiguredAnchor {
    fn publish(&self, _anchor: &SignedAnchor) -> Result<TxRef, PortError> {
        Err(PortError::Unavailable)
    }
    fn latest(&self, _program: &ProgramId) -> Result<Option<SignedAnchor>, PortError> {
        Ok(None)
    }
}

/// Upper bounds, in milliseconds, of the run duration histogram buckets (`docs/wire/metrics.md`) and their
/// Prometheus labels in seconds.
const BUCKETS: [(u64, &str); 5] = [
    (10, "0.01"),
    (100, "0.1"),
    (1_000, "1"),
    (10_000, "10"),
    (60_000, "60"),
];

type Labels = Vec<(String, String)>;

#[derive(Default)]
struct Series {
    counters: BTreeMap<(Metric, Labels), u64>,
    gauges: BTreeMap<(Metric, Labels), i64>,
    /// Per series: count per bucket (not cumulative), total count, total milliseconds.
    histograms: BTreeMap<(Metric, Labels), ([u64; 5], u64, u64)>,
}

/// Counters, gauges and histograms in memory, rendered as Prometheus text at `GET /metrics` (NFR-12).
#[derive(Default)]
pub(crate) struct PromMetrics {
    series: Mutex<Series>,
}

fn owned(labels: &[(&str, &str)]) -> Labels {
    labels
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

impl MetricsSink for PromMetrics {
    fn increment(&self, metric: Metric, labels: &[(&str, &str)], by: u64) {
        let mut series = locked(&self.series);
        let slot = series.counters.entry((metric, owned(labels))).or_insert(0);
        *slot = slot.saturating_add(by);
    }

    fn set_gauge(&self, metric: Metric, labels: &[(&str, &str)], value: i64) {
        locked(&self.series)
            .gauges
            .insert((metric, owned(labels)), value);
    }

    fn observe_millis(&self, metric: Metric, labels: &[(&str, &str)], millis: u64) {
        let mut series = locked(&self.series);
        let slot = series
            .histograms
            .entry((metric, owned(labels)))
            .or_insert(([0; 5], 0, 0));
        if let Some(bucket) = BUCKETS.iter().position(|(bound, _)| millis <= *bound) {
            slot.0[bucket] += 1;
        }
        slot.1 += 1;
        slot.2 = slot.2.saturating_add(millis);
    }
}

fn label_text(labels: &Labels, extra: Option<(&str, &str)>) -> String {
    let escape = |v: &str| {
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    let mut parts: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
        .collect();
    if let Some((k, v)) = extra {
        parts.push(format!("{k}=\"{v}\""));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", parts.join(","))
    }
}

/// Unlabelled series that read 0 before their first update, so an alert on the anchor lag or the published
/// anchors never meets a missing series (FR-REG-09).
const ALWAYS_PRESENT: [Metric; 2] = [Metric::AnchorsPublished, Metric::AnchorLagSeconds];

impl MetricsExposition for PromMetrics {
    fn render(&self) -> String {
        let series = locked(&self.series);
        let mut out = String::new();
        for metric in Metric::ALL {
            let name = metric.name();
            let kind = match metric.kind() {
                MetricKind::Counter => "counter",
                MetricKind::Gauge => "gauge",
                MetricKind::Histogram => "histogram",
            };
            out.push_str(&format!("# TYPE {name} {kind}\n"));
            let seen = series.counters.keys().any(|(m, _)| m == metric)
                || series.gauges.keys().any(|(m, _)| m == metric);
            if !seen && ALWAYS_PRESENT.contains(metric) {
                out.push_str(&format!("{name} 0\n"));
            }
            for ((m, labels), value) in &series.counters {
                if m == metric {
                    out.push_str(&format!("{name}{} {value}\n", label_text(labels, None)));
                }
            }
            for ((m, labels), value) in &series.gauges {
                if m == metric {
                    out.push_str(&format!("{name}{} {value}\n", label_text(labels, None)));
                }
            }
            for ((m, labels), (buckets, count, millis)) in &series.histograms {
                if m != metric {
                    continue;
                }
                let mut cumulative = 0;
                for ((_, le), n) in BUCKETS.iter().zip(buckets) {
                    cumulative += n;
                    let text = label_text(labels, Some(("le", le)));
                    out.push_str(&format!("{name}_bucket{text} {cumulative}\n"));
                }
                let inf = label_text(labels, Some(("le", "+Inf")));
                out.push_str(&format!("{name}_bucket{inf} {count}\n"));
                let plain = label_text(labels, None);
                out.push_str(&format!(
                    "{name}_sum{plain} {}.{:03}\n{name}_count{plain} {count}\n",
                    millis / 1000,
                    millis % 1000
                ));
            }
        }
        out
    }
}
