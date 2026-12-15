//! The scheduler tick (D-03, D-14, FR-REG-09, NFR-12): evidence staleness, settlement, run lifecycle,
//! anchoring, outbox redelivery and the lag gauges. One failing item never stops the rest of the tick.

use crate::app::App;
use crate::core::{locked, Spec};
use crate::telemetry::{LogLevel, LogRecord};
use factorcheck_domain::evidence::EvidenceState;
use factorcheck_domain::financing::PurchaseState;
use factorcheck_domain::shared::{EvidenceId, Instant, ProgramId};
use factorcheck_ports::{AppError, Metric, UnitOfWork};

impl<U: UnitOfWork> App<U> {
    pub(crate) fn tick_uc(&self, now: Instant) -> Result<(), AppError> {
        let (programs, runs, evidence) = {
            let index = locked(&self.runtime.index)?;
            (
                index.programs.iter().copied().collect::<Vec<_>>(),
                index.runs.iter().copied().collect::<Vec<_>>(),
                index.evidence.iter().copied().collect::<Vec<_>>(),
            )
        };
        for id in evidence {
            self.keep_going(self.stale_uc(id, now));
        }
        let mut worst_lag = 0;
        for program in programs {
            self.keep_going(self.settle_program(program, now));
            match self.anchor_uc(program, now) {
                Ok(lag) => worst_lag = worst_lag.max(lag),
                Err(error) => self.log_failure("factorcheck.tick", &error),
            }
        }
        for run in runs {
            self.keep_going(self.advance_run_uc(run, now));
        }
        self.deps
            .metrics
            .set_gauge(Metric::AnchorLagSeconds, &[], worst_lag);
        self.dispatch_outbox();
        self.deps.logs.log(LogRecord {
            level: LogLevel::Info,
            event: "factorcheck.tick",
            fields: vec![("count", worst_lag.to_string())],
        });
        Ok(())
    }

    fn keep_going(&self, result: Result<(), AppError>) {
        if let Err(error) = result {
            self.log_failure("factorcheck.tick", &error);
        }
    }

    /// Persists evidence that has aged out of the freshness window (D-03).
    fn stale_uc(&self, id: EvidenceId, now: Instant) -> Result<(), AppError> {
        let limit = self.freshness()?;
        let spec = Spec {
            event: "factorcheck.stale",
            request_id: None,
            program: None,
            batch: false,
        };
        self.transact_at(
            &spec,
            Some(now),
            |tx, fx, at| {
                let Some(mut record) = tx.evidence().load(&id)? else {
                    return Ok(());
                };
                if record.state() == EvidenceState::Verified
                    && record.state_at(at, limit) == EvidenceState::Stale
                {
                    record.mark_stale(at, limit)?;
                    tx.evidence().save(&record, record.version())?;
                    fx.field("aggregate_id", id.to_hex());
                }
                Ok(())
            },
            |_| None,
        )
    }

    /// Settles the Active purchases of a program whose invoice is paid and fully received.
    fn settle_program(&self, program: ProgramId, now: Instant) -> Result<(), AppError> {
        let active = self.uow.run(|tx| {
            Ok(tx
                .purchases()
                .by_program(&program)?
                .iter()
                .filter(|p| p.state() == PurchaseState::Active)
                .map(|p| *p.id())
                .collect::<Vec<_>>())
        })?;
        for id in active {
            self.keep_going(self.settle_uc(program, id, now).map(|_| ()));
        }
        Ok(())
    }
}
