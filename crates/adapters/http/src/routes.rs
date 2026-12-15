//! The route table of `docs/api.md` section 4 and path matching.

/// Every route the API serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteId {
    CreateProgram,
    RegisterParticipant,
    Ingest,
    VerifyEvidence,
    GetEvidence,
    SubmitOffer,
    Status,
    RecordReceipt,
    Close,
    OpenIntent,
    Register,
    LogHead,
    LogLeaves,
    LogInclusion,
    LogConsistency,
    LogAudit,
    LatestAnchor,
    Schedule,
    RunResult,
    SubmitInput,
    Attestation,
    Alerts,
    Consent,
    Health,
    Metrics,
}

/// One row of the route table.
pub(crate) struct RouteDef {
    pub id: RouteId,
    pub method: &'static str,
    /// Path template; `{name}` segments are identifiers.
    pub template: &'static str,
    /// Public routes need no signature headers.
    pub public: bool,
}

const fn route(
    id: RouteId,
    method: &'static str,
    template: &'static str,
    public: bool,
) -> RouteDef {
    RouteDef {
        id,
        method,
        template,
        public,
    }
}

pub(crate) const ROUTES: &[RouteDef] = &[
    route(RouteId::CreateProgram, "POST", "/v1/programs", false),
    route(
        RouteId::RegisterParticipant,
        "POST",
        "/v1/participants",
        false,
    ),
    route(
        RouteId::Ingest,
        "POST",
        "/v1/programs/{program_id}/evidence",
        false,
    ),
    route(
        RouteId::VerifyEvidence,
        "POST",
        "/v1/evidence/{evidence_id}/verify",
        false,
    ),
    route(
        RouteId::GetEvidence,
        "GET",
        "/v1/evidence/{evidence_id}",
        false,
    ),
    route(
        RouteId::SubmitOffer,
        "POST",
        "/v1/programs/{program_id}/offers",
        false,
    ),
    route(RouteId::Status, "GET", "/v1/purchases/{purchase_id}", false),
    route(
        RouteId::RecordReceipt,
        "POST",
        "/v1/purchases/{purchase_id}/receipts",
        false,
    ),
    route(
        RouteId::Close,
        "POST",
        "/v1/purchases/{purchase_id}/close",
        false,
    ),
    route(
        RouteId::OpenIntent,
        "POST",
        "/v1/purchases/{purchase_id}/intents",
        false,
    ),
    route(
        RouteId::Register,
        "POST",
        "/v1/purchases/{purchase_id}/registrations",
        false,
    ),
    route(
        RouteId::LogHead,
        "GET",
        "/v1/programs/{program_id}/log/head",
        true,
    ),
    route(
        RouteId::LogLeaves,
        "GET",
        "/v1/programs/{program_id}/log/leaves",
        true,
    ),
    route(
        RouteId::LogInclusion,
        "GET",
        "/v1/programs/{program_id}/log/inclusion",
        true,
    ),
    route(
        RouteId::LogConsistency,
        "GET",
        "/v1/programs/{program_id}/log/consistency",
        true,
    ),
    route(
        RouteId::LogAudit,
        "GET",
        "/v1/programs/{program_id}/log/audit",
        true,
    ),
    route(
        RouteId::LatestAnchor,
        "GET",
        "/v1/programs/{program_id}/anchors/latest",
        true,
    ),
    route(
        RouteId::Schedule,
        "POST",
        "/v1/programs/{program_id}/runs",
        false,
    ),
    route(RouteId::RunResult, "GET", "/v1/runs/{run_id}", false),
    route(
        RouteId::SubmitInput,
        "POST",
        "/v1/runs/{run_id}/inputs",
        false,
    ),
    route(RouteId::Attestation, "GET", "/v1/enclave/attestation", true),
    route(RouteId::Alerts, "GET", "/v1/alerts", false),
    route(
        RouteId::Consent,
        "POST",
        "/v1/alerts/{alert_id}/consent",
        false,
    ),
    route(RouteId::Health, "GET", "/v1/health", true),
    route(RouteId::Metrics, "GET", "/metrics", true),
];

/// Outcome of matching a request line against the table.
pub(crate) enum Resolution {
    /// Method and path match; the identifier segments in template order.
    Found(&'static RouteDef, Vec<(&'static str, String)>),
    /// The path exists under another method; the identifier segments of that route.
    WrongMethod(Vec<(&'static str, String)>),
    /// No such path.
    NoPath,
}

/// Matches `path` (without the query) against one template.
fn match_template(template: &'static str, path: &str) -> Option<Vec<(&'static str, String)>> {
    let mut params = Vec::new();
    let mut want = template.split('/');
    let mut have = path.split('/');
    loop {
        match (want.next(), have.next()) {
            (None, None) => return Some(params),
            (Some(w), Some(h)) => {
                if let Some(name) = w.strip_prefix('{').and_then(|n| n.strip_suffix('}')) {
                    params.push((name, h.to_string()));
                } else if w != h {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// Finds the route for a method and path.
pub(crate) fn resolve(method: &str, path: &str) -> Resolution {
    let mut other = None;
    for def in ROUTES {
        if let Some(params) = match_template(def.template, path) {
            if def.method == method {
                return Resolution::Found(def, params);
            }
            other.get_or_insert(params);
        }
    }
    match other {
        Some(params) => Resolution::WrongMethod(params),
        None => Resolution::NoPath,
    }
}
