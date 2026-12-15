//! Registry use cases: registrations and releases through the serialized log append, intents, proofs, audit
//! and anchors (FR-REG-04 to FR-REG-10, FR-ALR-01, I3, I4, I6; D-04, D-09, D-30, D-42; D-s4-l4a-7, -8).
//!
//! The duplicate check is the domain's (`TagLog::check_append`, D-30): the application replays the program's
//! `TagLog` from the stored leaves inside the per-program serialized section, asks the domain whether the
//! append is allowed, calls `TagLogStore::append` and then records the result in the domain. A rejected
//! duplicate writes no leaf; its consequences (purchase rejection, event, alerts) commit with the idempotency
//! record, so a replay returns the same rejection and writes nothing.

use crate::app::App;
use crate::codec::request_hash;
use crate::commands::{OpenRegistrationIntent, Register};
use crate::core::{locked, participant, program, Effects, Spec};
use crate::hashing::derive;
use crate::views::AuditReport;
use factorcheck_domain::events::{AggregateId, DuplicateDetected, Event, EventPayload};
use factorcheck_domain::financing::{FinancingError, Purchase, PurchaseState};
use factorcheck_domain::program::Program;
use factorcheck_domain::reconciliation::{Alert, AlertContent};
use factorcheck_domain::registry::{
    audit, verify_consistency, verify_inclusion, RegistryError, TagLog,
};
use factorcheck_domain::shared::{
    AlertId, ConsistencyProof, InclusionProof, Instant, Leaf, LeafIndex, LeafType, MerkleRoot,
    ParticipantId, ParticipantRole, ProgramId, PurchaseId, RegistrationReceipt, RejectReason, Tag,
    TreeSize,
};
use factorcheck_ports::{
    AnchorProposal, AnchorSignature, AppError, IntentToken, Metric, SignedAnchor, Tx, UnitOfWork,
};
use std::cell::Cell;

/// Where a leaf landed in the log.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Appended {
    pub index: LeafIndex,
    pub size: TreeSize,
    pub root: MerkleRoot,
}

/// A rejected duplicate: the winning registration and the size of the log at rejection (D-04).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Duplicate {
    pub winning: LeafIndex,
    pub size: TreeSize,
    pub tag: Tag,
}

/// The first eight hex characters of a tag, the only form of it that is logged (NFR-05).
fn short_tag(tag: &Tag) -> String {
    tag.value()
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl<U: UnitOfWork> App<U> {
    /// The domain `TagLog` of `program` rebuilt from its first `upto` stored leaves.
    fn tag_log_at(&self, program_id: &ProgramId, upto: u64) -> Result<TagLog, AppError> {
        let leaves =
            self.deps
                .tag_log
                .leaves(program_id, LeafIndex::new(0), LeafIndex::new(upto))?;
        Ok(TagLog::replay(*program_id, &leaves)?)
    }

    /// Appends `leaf` to the log of `program_id`: domain check, store append, domain record (D-30, D-49.3).
    /// Must run inside the program's serialized section. `memo` remembers an append that already happened in
    /// an earlier attempt of the same use case, so a retry after a conflicting commit writes no second leaf
    /// (NFR-06, NFR-07). `Ok(Err(duplicate))` is the domain's rejection; nothing was written.
    pub(crate) fn append_leaf(
        &self,
        program_id: &ProgramId,
        leaf: &Leaf,
        purchase: PurchaseId,
        memo: &Cell<Option<Appended>>,
        now: Instant,
    ) -> Result<Result<(Appended, Vec<Event>), Duplicate>, AppError> {
        let known = memo.get();
        let upto = match known {
            Some(appended) => appended.index.get(),
            None => self.deps.tag_log.head(program_id)?.0.get(),
        };
        let mut log = self.tag_log_at(program_id, upto)?;
        let appended = match known {
            Some(appended) => appended,
            None => {
                match log.check_append(leaf) {
                    Ok(_) => {}
                    Err(RegistryError::DuplicateRegistration {
                        winning_leaf_index,
                        tree_size,
                    }) => {
                        return Ok(Err(Duplicate {
                            winning: winning_leaf_index,
                            size: tree_size,
                            tag: *leaf.tag(),
                        }))
                    }
                    Err(other) => return Err(other.into()),
                }
                let (index, size, root) = self.deps.tag_log.append(program_id, *leaf)?;
                let appended = Appended { index, size, root };
                memo.set(Some(appended));
                appended
            }
        };
        let events = log.record_appended(
            leaf,
            appended.index,
            appended.size,
            appended.root,
            Some(purchase),
            now,
        )?;
        Ok(Ok((appended, events)))
    }

    /// Releases the registration of a closed or settled purchase with a signed release leaf (FR-FIN-08, D-42).
    pub(crate) fn release(
        &self,
        fx: &mut Effects,
        memo: &Cell<Option<Appended>>,
        purchase: &Purchase,
        now: Instant,
    ) -> Result<Vec<Event>, AppError> {
        let (Some(tag), Some(reference)) = (purchase.tag().copied(), purchase.registration())
        else {
            return Err(AppError::Financing(FinancingError::InvalidTransition));
        };
        let program_id = purchase.program_id();
        let signer = self
            .deps
            .signers
            .get(purchase.factor())
            .ok_or(AppError::Forbidden)?;
        let signature = signer.sign_leaf(program_id, &tag, LeafType::Release, reference)?;
        let leaf = Leaf::release(tag, reference, signature);
        let (appended, events) = self
            .append_leaf(program_id, &leaf, *purchase.id(), memo, now)?
            .map_err(|duplicate| {
                AppError::Registry(RegistryError::DuplicateRegistration {
                    winning_leaf_index: duplicate.winning,
                    tree_size: duplicate.size,
                })
            })?;
        fx.count(
            Metric::RegistrationsAppended,
            &[("leaf_type", LeafType::Release.as_str())],
        );
        fx.gauge(
            Metric::TagLogSize,
            i64::try_from(appended.size.get()).unwrap_or(i64::MAX),
        );
        Ok(events)
    }

    pub(crate) fn register_uc(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        let spec = Spec {
            event: "factorcheck.register",
            request_id: Some(&cmd.idempotency_key),
            program: self.program_of(&cmd.purchase_id),
            batch: false,
        };
        let hash = request_hash("register", &cmd);
        let memo_key = (
            cmd.actor.to_hex(),
            cmd.idempotency_key.clone(),
            cmd.purchase_id.to_hex(),
        );
        let remembered = locked(&self.runtime.appended)?.get(&memo_key).copied();
        let memo: Cell<Option<Appended>> = Cell::new(remembered);
        let result = self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let mut purchase = tx
                    .purchases()
                    .load(&cmd.purchase_id)?
                    .ok_or(AppError::NotFound)?;
                let program_id = *purchase.program_id();
                fx.field("program_id", program_id.to_hex());
                fx.field("aggregate_id", cmd.purchase_id.to_hex());
                fx.field("tag", short_tag(&cmd.tag));
                if *purchase.factor() != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                if purchase.state() != PurchaseState::Verified {
                    return Err(AppError::Financing(FinancingError::InvalidTransition));
                }
                let joined = program(tx, &program_id)?;
                if cmd.tag.epoch() != joined.key_epoch() {
                    return Err(AppError::Registry(RegistryError::EpochMismatch));
                }
                let signer = self
                    .deps
                    .signers
                    .get(&cmd.actor)
                    .ok_or(AppError::Forbidden)?;
                let signature = signer.sign_leaf(
                    &program_id,
                    &cmd.tag,
                    LeafType::Register,
                    LeafIndex::new(0),
                )?;
                let leaf = Leaf::register(cmd.tag, signature);
                let appended = self.append_leaf(&program_id, &leaf, cmd.purchase_id, &memo, now)?;
                let (appended, mut events) = match appended {
                    Ok(done) => done,
                    Err(duplicate) => {
                        return self.reject_duplicate(tx, fx, &joined, purchase, &duplicate, now);
                    }
                };
                fx.field("tree_size", appended.size.get().to_string());
                let proof =
                    self.deps
                        .tag_log
                        .inclusion(&program_id, appended.index, appended.size)?;
                let receipt = verify_inclusion(&leaf, &proof, &appended.root)?;
                events.extend(purchase.mark_registered(&receipt, now)?);
                fx.count(
                    Metric::RegistrationsAppended,
                    &[("leaf_type", LeafType::Register.as_str())],
                );
                fx.gauge(
                    Metric::TagLogSize,
                    i64::try_from(appended.size.get()).unwrap_or(i64::MAX),
                );
                let activation = self.try_activate(tx, &joined, &mut purchase, &receipt, now)?;
                let outcome = match activation {
                    Ok(activated) => {
                        events.extend(activated);
                        fx.count(Metric::PurchasesActivated, &[]);
                        Ok(receipt)
                    }
                    Err(error) => Err(AppError::Financing(error)),
                };
                tx.purchases().save(&purchase, purchase.version())?;
                self.emit(tx, events)?;
                Ok(outcome)
            },
        );
        if let Some(appended) = memo.get() {
            locked(&self.runtime.appended)?.insert(memo_key, appended);
        }
        result
    }

    /// The consequences of a rejected duplicate (FR-REG-04, FR-ALR-01, D-04): the purchase is Rejected, one
    /// `DuplicateDetected` event and three alerts are recorded, and the rejection is the outcome to store.
    fn reject_duplicate(
        &self,
        tx: &mut dyn Tx,
        fx: &mut Effects,
        joined: &Program,
        mut purchase: Purchase,
        duplicate: &Duplicate,
        now: Instant,
    ) -> Result<Result<RegistrationReceipt, AppError>, AppError> {
        let program_id = *purchase.program_id();
        let mut events = vec![Event::new(
            AggregateId::TagLog(program_id),
            0,
            now,
            EventPayload::DuplicateDetected(DuplicateDetected {
                program_id,
                winning_leaf_index: duplicate.winning,
                tag: duplicate.tag,
                rejected_purchase_id: *purchase.id(),
                attempted_at: now,
                tree_size_at_rejection: duplicate.size,
            }),
        )];
        events.extend(purchase.reject(RejectReason::DuplicateTag, now)?);
        fx.count(Metric::DuplicatesDetected, &[]);
        fx.count(
            Metric::OfferRejections,
            &[("reason", RejectReason::DuplicateTag.as_str())],
        );
        self.raise_duplicate_alerts(tx, fx, joined, &purchase, duplicate, now)?;
        tx.purchases().save(&purchase, purchase.version())?;
        self.emit(tx, events)?;
        Ok(Err(AppError::Registry(
            RegistryError::DuplicateRegistration {
                winning_leaf_index: duplicate.winning,
                tree_size: duplicate.size,
            },
        )))
    }

    /// Three alerts per rejected duplicate, with the disclosure-restricted content of D-29: the rejected
    /// factor (its purchase, the tag, the winning leaf with an inclusion proof), the winning factor (tag, its
    /// leaf, time of the attempt) and the supplier (tag and time only). The two factors' alerts are linked as
    /// counterparties for the consent flow of D-10 (D-s4-l4a-7).
    fn raise_duplicate_alerts(
        &self,
        tx: &mut dyn Tx,
        fx: &mut Effects,
        joined: &Program,
        rejected: &Purchase,
        duplicate: &Duplicate,
        now: Instant,
    ) -> Result<(), AppError> {
        let program_id = *rejected.program_id();
        let winner = tx
            .purchases()
            .by_program(&program_id)?
            .into_iter()
            .find(|p| {
                p.registration() == Some(duplicate.winning) && p.tag() == Some(&duplicate.tag)
            })
            .map(|p| *p.factor());
        let proof: InclusionProof =
            self.deps
                .tag_log
                .inclusion(&program_id, duplicate.winning, duplicate.size)?;
        let alert_id = |recipient: &ParticipantId, role: &[u8]| {
            AlertId::from_bytes(derive::<16>(
                "alert",
                &[
                    program_id.as_bytes(),
                    recipient.as_bytes(),
                    role,
                    rejected.id().as_bytes(),
                    duplicate.tag.value(),
                ],
            ))
        };
        let rejected_id = alert_id(rejected.factor(), b"rejected");
        let winner_id = winner.map(|w| alert_id(&w, b"winner"));
        let mut raised = vec![Alert::raise(
            rejected_id,
            program_id,
            *rejected.factor(),
            AlertContent::DuplicateRejected {
                purchase_id: *rejected.id(),
                tag: duplicate.tag,
                winning_leaf_index: duplicate.winning,
                inclusion_proof: proof,
                no_release_through: duplicate.size,
            },
            winner_id,
            now,
        )];
        if let (Some(winner), Some(id)) = (winner, winner_id) {
            raised.push(Alert::raise(
                id,
                program_id,
                winner,
                AlertContent::DuplicateWinner {
                    tag: duplicate.tag,
                    leaf_index: duplicate.winning,
                    attempted_at: now,
                },
                Some(rejected_id),
                now,
            ));
        }
        for (supplier, member) in joined.members() {
            if member.role == ParticipantRole::Supplier {
                raised.push(Alert::raise(
                    alert_id(supplier, b"supplier"),
                    program_id,
                    *supplier,
                    AlertContent::DuplicateSupplier {
                        tag: duplicate.tag,
                        attempted_at: now,
                    },
                    None,
                    now,
                ));
            }
        }
        for alert in raised {
            tx.alerts().append(&alert)?;
            fx.count(
                Metric::AlertsRaised,
                &[("kind", alert.content().kind().as_str())],
            );
            fx.alerts.push((*alert.recipient(), alert));
        }
        Ok(())
    }

    pub(crate) fn open_intent_uc(
        &self,
        cmd: OpenRegistrationIntent,
    ) -> Result<IntentToken, AppError> {
        let spec = Spec {
            event: "factorcheck.open_intent",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("open_intent", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let purchase = tx
                    .purchases()
                    .load(&cmd.purchase_id)?
                    .ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", cmd.purchase_id.to_hex());
                if *purchase.factor() != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                if purchase.state() != PurchaseState::Verified {
                    return Err(AppError::Financing(FinancingError::InvalidTransition));
                }
                let limit =
                    now.checked_add_millis(self.config.intent_expiry_secs.saturating_mul(1000))?;
                if cmd.expiry <= now || cmd.expiry > limit {
                    return Err(AppError::InvalidRequest);
                }
                let signer = self
                    .deps
                    .signers
                    .get(&cmd.actor)
                    .ok_or(AppError::Forbidden)?;
                let token = signer.sign_intent(
                    purchase.program_id(),
                    cmd.purchase_id,
                    cmd.expiry,
                    cmd.nonce,
                )?;
                Ok(Ok(token))
            },
        )
    }

    pub(crate) fn audit_uc(
        &self,
        program_id: ProgramId,
        at: TreeSize,
    ) -> Result<AuditReport, AppError> {
        let (size, _) = self.deps.tag_log.head(&program_id)?;
        if at > size {
            return Err(AppError::InvalidRequest);
        }
        let leaves =
            self.deps
                .tag_log
                .leaves(&program_id, LeafIndex::new(0), LeafIndex::new(at.get()))?;
        let findings = audit(&leaves)?;
        let events = self.uow.run(|tx| {
            Ok(tx
                .events()
                .load_aggregate(&AggregateId::TagLog(program_id))?)
        })?;
        let mut checked = 0u64;
        let mut consistent = true;
        let mut previous: Option<(TreeSize, MerkleRoot)> = None;
        for event in &events {
            let EventPayload::AnchorPublished(anchor) = event.payload() else {
                continue;
            };
            if anchor.size > at {
                continue;
            }
            checked += 1;
            consistent &= self.deps.tag_log.root_at(&program_id, anchor.size)? == anchor.root;
            if let Some((old_size, old_root)) = previous {
                let proof = self
                    .deps
                    .tag_log
                    .consistency(&program_id, old_size, anchor.size)?;
                consistent &= verify_consistency(&proof, &old_root, &anchor.root).is_ok();
            }
            previous = Some((anchor.size, anchor.root));
        }
        Ok(AuditReport {
            findings,
            anchors_checked: checked,
            anchors_consistent: consistent,
        })
    }

    pub(crate) fn inclusion_uc(
        &self,
        program_id: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        Ok(self.deps.tag_log.inclusion(&program_id, index, size)?)
    }

    pub(crate) fn consistency_uc(
        &self,
        program_id: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        Ok(self.deps.tag_log.consistency(&program_id, old, new)?)
    }

    pub(crate) fn latest_anchor_uc(
        &self,
        program_id: ProgramId,
    ) -> Result<Option<SignedAnchor>, AppError> {
        Ok(self.deps.anchor.latest(&program_id)?)
    }

    /// Anchors the log of `program_id` when the period has passed or enough leaves are waiting (FR-REG-09,
    /// FR-ANC-02, D-09). Returns the anchor lag in seconds after the attempt: now minus the time of the oldest
    /// unanchored leaf, 0 when everything is anchored (D-s4-l4a-8). A lagging operator never fails the tick:
    /// fewer than two signatures publish nothing.
    pub(crate) fn anchor_uc(&self, program_id: ProgramId, at: Instant) -> Result<i64, AppError> {
        let spec = Spec {
            event: "factorcheck.anchor",
            request_id: None,
            program: Some(program_id),
            batch: false,
        };
        self.transact_at(
            &spec,
            Some(at),
            |tx, fx, now| {
                fx.field("program_id", program_id.to_hex());
                let (size, root) = self.deps.tag_log.head(&program_id)?;
                let latest = self.deps.anchor.latest(&program_id)?;
                let anchored = latest.as_ref().map_or(0, |a| a.size.get());
                let nonce = latest.as_ref().map_or(0, |a| a.nonce);
                if size.get() <= anchored {
                    return Ok(0);
                }
                let oldest = tx
                    .events()
                    .load_aggregate(&AggregateId::TagLog(program_id))?
                    .into_iter()
                    .find_map(|e| match e.payload() {
                        EventPayload::RegistrationAppended(a) if a.leaf_index.get() == anchored => {
                            Some(e.occurred_at())
                        }
                        _ => None,
                    })
                    .unwrap_or(now);
                let lag = (now.millis().saturating_sub(oldest.millis()) / 1000).max(0);
                let waiting = size.get() - anchored;
                let period = i64::try_from(self.config.anchor.period_secs).unwrap_or(i64::MAX);
                if waiting < self.config.anchor.max_leaves && lag < period {
                    return Ok(lag);
                }
                let joined = program(tx, &program_id)?;
                let proposal = AnchorProposal {
                    program_id,
                    epoch: joined.key_epoch(),
                    size,
                    root,
                    nonce: nonce.saturating_add(1),
                };
                let mut signatures: Vec<AnchorSignature> = self
                    .deps
                    .cosigners
                    .iter()
                    .filter_map(|c| c.cosign(&proposal).ok())
                    .collect();
                signatures.sort_by_key(|s| s.signer);
                signatures.dedup_by_key(|s| s.signer);
                if signatures.len() < 2 {
                    return Ok(lag);
                }
                let signed = SignedAnchor {
                    program_id,
                    epoch: proposal.epoch,
                    size,
                    root,
                    nonce: proposal.nonce,
                    signatures,
                };
                let Ok(tx_ref) = self.deps.anchor.publish(&signed) else {
                    return Ok(lag);
                };
                let event = Event::new(
                    AggregateId::TagLog(program_id),
                    proposal.nonce,
                    now,
                    EventPayload::AnchorPublished(factorcheck_domain::events::AnchorPublished {
                        program_id,
                        epoch: proposal.epoch,
                        size,
                        root,
                        nonce: proposal.nonce,
                        tx_ref: tx_ref.0,
                    }),
                );
                self.emit(tx, vec![event])?;
                fx.count(Metric::AnchorsPublished, &[]);
                Ok(0)
            },
            |_| None,
        )
    }
}
