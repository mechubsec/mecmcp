//! Every apply intent gets exactly one result, however late the outcome is learned.
//!
//! State is asserted from the file's JSON and the public API only.

#![allow(clippy::unwrap_used)]
// The vendor trait is async; the mock just answers.
#![allow(clippy::unused_async)]

use async_trait::async_trait;
use mecmcp_audit::evidence::{EvidenceRecord, ResultReceipt};
use mecmcp_audit::recorder::{EvidenceRecorder, RecorderConfig, SpoolError};
use mecmcp_audit::{Attribution, Principal};
use mecmcp_changeset::{
    ChangesetCoordinator, CommitOptions, CommitOutcome, DeviceTransaction, LifecycleState,
    OperationLimits, RecoveryDisposition, RollbackOutcome, RollbackRef, UnlockOutcome,
    resolve_persisted_operation,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const POLICY: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn fingerprint() -> String {
    format!("sha256:{}", "1".repeat(64))
}

#[derive(Debug, thiserror::Error)]
#[error("device error")]
struct DeviceError;

/// What the device says to the commit.
#[derive(Clone, Copy)]
enum Answer {
    Succeeded,
    Refused,
    Awaiting,
    Detached,
    Unknown,
    Error,
}

/// The spool behind a recorder, shared so it survives a "restart".
#[derive(Default)]
struct Outbox {
    records: Mutex<Vec<EvidenceRecord>>,
    refusing: AtomicBool,
}

impl Outbox {
    fn receipts(&self) -> Vec<ResultReceipt> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter_map(|record| match record {
                EvidenceRecord::ResultReceipt(receipt) => Some(receipt.clone()),
                _ => None,
            })
            .collect()
    }

    fn recorder(self: &Arc<Self>) -> Arc<EvidenceRecorder> {
        let outbox = Arc::clone(self);
        Arc::new(
            EvidenceRecorder::new(RecorderConfig {
                server_id: "mecmcp-test".to_owned(),
                run_id: "run-001".to_owned(),
                resume_from: None,
                records_per_segment: 64,
            })
            .with_spool(move |segment| {
                if outbox.refusing.load(Ordering::SeqCst) {
                    return Err(SpoolError::new("outbox unwritable"));
                }
                outbox
                    .records
                    .lock()
                    .unwrap()
                    .extend_from_slice(segment.records());
                Ok(())
            }),
        )
    }
}

struct Device {
    answer: Answer,
    /// Makes the outbox refuse from the moment the commit is answered.
    refuse_after: Option<Arc<Outbox>>,
}

#[async_trait]
impl DeviceTransaction for Device {
    type Action = serde_json::Value;
    type Staged = ();
    type Diff = String;
    type Validation = String;
    type Error = DeviceError;

    async fn fingerprint(&self) -> Result<String, Self::Error> {
        Ok(fingerprint())
    }

    async fn stage(&self, _actions: &[Self::Action]) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn diff(&self, _staged: &()) -> Result<String, Self::Error> {
        Ok(String::new())
    }

    async fn validate(&self, _staged: &()) -> Result<String, Self::Error> {
        Ok(String::new())
    }

    async fn commit(
        &self,
        _staged: &(),
        _attribution: &Attribution,
        _options: &CommitOptions,
    ) -> Result<CommitOutcome, Self::Error> {
        if let Some(outbox) = &self.refuse_after {
            outbox.refusing.store(true, Ordering::SeqCst);
        }
        let reconciled = |succeeded, details: &str| CommitOutcome::Reconciled {
            succeeded,
            job_id: None,
            details: Some(details.to_owned()),
        };
        Ok(match self.answer {
            Answer::Succeeded => reconciled(true, "warning: mtu lowered"),
            Answer::Refused => reconciled(false, "commit rejected: syntax"),
            Answer::Awaiting => CommitOutcome::AwaitingConfirmation {
                job_id: None,
                rollback_deadline_unix: 4_102_444_800,
                details: None,
            },
            Answer::Detached => CommitOutcome::Detached { job_id: None },
            Answer::Unknown => CommitOutcome::Indeterminate {
                reason: "no reply".to_owned(),
            },
            Answer::Error => return Err(DeviceError),
        })
    }

    async fn confirm_commit(
        &self,
        _operation_id: &str,
        _attribution: &Attribution,
    ) -> Result<CommitOutcome, Self::Error> {
        Err(DeviceError)
    }

    async fn rollback(&self, _to: RollbackRef) -> Result<RollbackOutcome, Self::Error> {
        Ok(RollbackOutcome {
            succeeded: true,
            details: None,
        })
    }

    async fn unlock(&self) -> Result<UnlockOutcome, Self::Error> {
        Ok(UnlockOutcome::Released)
    }
}

struct Rig {
    directory: tempfile::TempDir,
    outbox: Arc<Outbox>,
}

/// One committed-as-far-as-it-got operation.
struct Applied {
    id: String,
    attribution: Attribution,
}

impl Rig {
    fn new() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
            outbox: Arc::default(),
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("state.json")
    }

    /// Start (or restart) a server without an evidence recorder.
    fn bare(&self, limits: OperationLimits) -> ChangesetCoordinator {
        ChangesetCoordinator::load(Some(&self.path()), limits, Duration::from_secs(900), false)
            .unwrap()
    }

    /// Start (or restart) a server with a fresh recorder on the shared outbox.
    fn start(&self) -> ChangesetCoordinator {
        self.bare(OperationLimits::default())
            .with_evidence(self.outbox.recorder())
    }

    fn file(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.path()).unwrap()).unwrap()
    }

    fn version(&self) -> u64 {
        self.file()["version"].as_u64().unwrap()
    }
}

async fn apply_on(
    coordinator: &ChangesetCoordinator,
    name: &str,
    change_set_id: Option<String>,
    device: &Device,
) -> Applied {
    let cancellation = CancellationToken::new();
    let staged = coordinator
        .stage_operation(
            name,
            "owner",
            &fingerprint(),
            &format!("https://{name}.example.com"),
            device,
            &[serde_json::json!({"op": "set"})],
            "set",
            None,
            POLICY,
            None,
            &cancellation,
        )
        .await
        .unwrap();
    let id = staged.operation_id;
    if change_set_id.is_some() {
        let mut record = coordinator.record(&id, "owner", name).await.unwrap();
        record.change_set_id = change_set_id;
        coordinator.update(record).await.unwrap();
    }
    coordinator
        .validate_operation(
            &id,
            name,
            "owner",
            &fingerprint(),
            device,
            &(),
            &cancellation,
        )
        .await
        .unwrap();
    let attribution = Attribution {
        principal: Principal::Token("user:applier".to_owned()),
        ..Attribution::stdio()
    };
    // An `Err` answer is part of what these tests drive.
    let _ = coordinator
        .commit_operation(
            &id,
            name,
            "owner",
            &fingerprint(),
            POLICY,
            device,
            &(),
            &attribution,
            &CommitOptions::default(),
            &cancellation,
        )
        .await;
    Applied { id, attribution }
}

async fn apply(coordinator: &ChangesetCoordinator, answer: Answer) -> Applied {
    let device = Device {
        answer,
        refuse_after: None,
    };
    apply_on(coordinator, "device-a", None, &device).await
}

/// What a consumer does once it learns the outcome.
async fn settle(coordinator: &ChangesetCoordinator, id: &str, state: LifecycleState) {
    let mut record = coordinator.record(id, "owner", "device-a").await.unwrap();
    record.state = state;
    coordinator.update(record).await.unwrap();
}

async fn discard(coordinator: &ChangesetCoordinator, id: &str) {
    let device = Device {
        answer: Answer::Error,
        refuse_after: None,
    };
    coordinator
        .discard_operation(
            id,
            "device-a",
            "owner",
            &fingerprint(),
            &device,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
}

fn resolve(path: &Path, id: &str, disposition: RecoveryDisposition) {
    let word = match disposition {
        RecoveryDisposition::Committed => "COMMITTED",
        RecoveryDisposition::Discarded => "DISCARDED",
    };
    resolve_persisted_operation(
        path,
        id,
        disposition,
        &format!("RESOLVED {id} AS {word}"),
        OperationLimits::default(),
    )
    .unwrap();
}

#[tokio::test]
async fn a_confirmed_commit_records_success_with_who_applied_and_what() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let planned = coordinator
        .create_change_set(
            "device-a".to_owned(),
            vec![serde_json::json!({"op": "set"})],
            "agent:planner".to_owned(),
            fingerprint(),
            "sig".to_owned(),
            None,
        )
        .await
        .unwrap();
    let device = Device {
        answer: Answer::Awaiting,
        refuse_after: None,
    };
    let change_set = Some(planned.change_set_id.clone());
    let applied = apply_on(&coordinator, "device-a", change_set, &device).await;
    assert!(rig.outbox.receipts().is_empty(), "nothing is known yet");

    settle(&coordinator, &applied.id, LifecycleState::Committed).await;

    let receipts = rig.outbox.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].outcome, "success");
    assert_eq!(receipts[0].error, None);
    assert_eq!(receipts[0].principal, "user:applier");
    assert_eq!(
        receipts[0].request_id,
        applied.attribution.request_id.to_string()
    );
    assert_eq!(receipts[0].changeset_id, planned.change_set_id);
    assert_eq!(receipts[0].device_id, "device-a");
    assert_eq!(receipts[0].diff_hash, planned.digest);
}

#[tokio::test]
async fn an_automatic_rollback_records_one_failure() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let applied = apply(&coordinator, Answer::Awaiting).await;

    settle(&coordinator, &applied.id, LifecycleState::Discarded).await;
    settle(&coordinator, &applied.id, LifecycleState::Discarded).await;

    let receipts = rig.outbox.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].outcome, "failure");
    assert_eq!(
        receipts[0].error.as_deref(),
        Some("the change was not kept on the device")
    );
    assert_eq!(receipts[0].changeset_id, applied.id);
}

#[tokio::test]
async fn a_result_settled_after_a_restart_keeps_the_digest() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let planned = coordinator
        .create_change_set(
            "device-a".to_owned(),
            vec![serde_json::json!({"op": "set"})],
            "agent:planner".to_owned(),
            fingerprint(),
            "sig".to_owned(),
            None,
        )
        .await
        .unwrap();
    let device = Device {
        answer: Answer::Awaiting,
        refuse_after: None,
    };
    let change_set = Some(planned.change_set_id.clone());
    let applied = apply_on(&coordinator, "device-a", change_set, &device).await;
    drop(coordinator);

    let coordinator = rig.start();
    assert!(rig.outbox.receipts().is_empty(), "restart settles nothing");
    settle(&coordinator, &applied.id, LifecycleState::Committed).await;

    let receipts = rig.outbox.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].diff_hash, planned.digest);
    assert_eq!(receipts[0].principal, "user:applier");
}

#[tokio::test]
async fn an_offline_resolution_is_recorded_once_at_the_next_start() {
    for (disposition, outcome) in [
        (RecoveryDisposition::Committed, "success"),
        (RecoveryDisposition::Discarded, "failure"),
    ] {
        let rig = Rig::new();
        let coordinator = rig.start();
        let applied = apply(&coordinator, Answer::Unknown).await;
        drop(coordinator);
        resolve(&rig.path(), &applied.id, disposition);
        assert!(rig.outbox.receipts().is_empty());

        drop(rig.start());
        drop(rig.start());

        let receipts = rig.outbox.receipts();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].outcome, outcome);
        assert_eq!(
            receipts[0].request_id,
            applied.attribution.request_id.to_string()
        );
    }
}

#[tokio::test]
async fn an_unknown_outcome_writes_nothing() {
    for answer in [Answer::Unknown, Answer::Detached, Answer::Awaiting] {
        let rig = Rig::new();
        apply(&rig.start(), answer).await;
        drop(rig.start());
        assert!(rig.outbox.receipts().is_empty());
        assert_eq!(rig.version(), 11, "the result is still owed");
    }
}

#[tokio::test]
async fn a_commit_error_is_not_recorded_as_a_result() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let applied = apply(&coordinator, Answer::Error).await;
    assert!(rig.outbox.receipts().is_empty());

    // Reverting the candidate proves nothing about whether the commit landed.
    discard(&coordinator, &applied.id).await;
    drop(coordinator);
    drop(rig.start());

    assert!(rig.outbox.receipts().is_empty());
    assert!(rig.file()["state"].get("owed_results").is_none());
}

#[tokio::test]
async fn a_commit_error_discarded_without_a_recorder_stays_unrecorded() {
    let rig = Rig::new();
    let applied = apply(&rig.start(), Answer::Error).await;
    discard(&rig.bare(OperationLimits::default()), &applied.id).await;
    drop(rig.start());
    assert!(rig.outbox.receipts().is_empty());
}

#[tokio::test]
async fn a_commit_error_resolved_by_an_operator_is_recorded() {
    let rig = Rig::new();
    let applied = apply(&rig.start(), Answer::Error).await;
    resolve(&rig.path(), &applied.id, RecoveryDisposition::Committed);
    drop(rig.start());
    assert_eq!(rig.outbox.receipts().len(), 1);
    assert_eq!(rig.outbox.receipts()[0].outcome, "success");
}

#[tokio::test]
async fn an_immediate_answer_is_recorded_exactly_once() {
    for (answer, outcome, error) in [
        (Answer::Succeeded, "success", None),
        (Answer::Refused, "failure", Some("commit rejected: syntax")),
    ] {
        let rig = Rig::new();
        let coordinator = rig.start();
        let applied = apply(&coordinator, answer).await;
        if outcome == "failure" {
            // A consumer then cleans up the refused candidate.
            settle(&coordinator, &applied.id, LifecycleState::Discarded).await;
        }
        drop(coordinator);
        drop(rig.start());

        let receipts = rig.outbox.receipts();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].outcome, outcome);
        assert_eq!(receipts[0].error.as_deref(), error);
        assert_eq!(receipts[0].principal, "user:applier");
        assert!(rig.version() < 11, "nothing is owed any more");
    }
}

#[tokio::test]
async fn a_refused_outbox_keeps_the_result_owed_until_the_next_start() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let applied = apply(&coordinator, Answer::Awaiting).await;

    rig.outbox.refusing.store(true, Ordering::SeqCst);
    settle(&coordinator, &applied.id, LifecycleState::Committed).await;
    settle(&coordinator, &applied.id, LifecycleState::Committed).await;
    assert!(rig.outbox.receipts().is_empty());
    assert_eq!(rig.version(), 11);
    // The process dies with the outbox still down, then with it up.
    drop(coordinator);
    drop(rig.start());
    rig.outbox.refusing.store(false, Ordering::SeqCst);
    drop(rig.start());
    drop(rig.start());

    assert_eq!(rig.outbox.receipts().len(), 1);
    assert!(rig.version() < 11);
}

#[tokio::test]
async fn a_refused_immediate_failure_survives_a_restart_with_its_error() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let device = Device {
        answer: Answer::Refused,
        refuse_after: Some(Arc::clone(&rig.outbox)),
    };
    apply_on(&coordinator, "device-a", None, &device).await;
    drop(coordinator);
    rig.outbox.refusing.store(false, Ordering::SeqCst);
    drop(rig.start());

    let receipts = rig.outbox.receipts();
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].error.as_deref(),
        Some("commit rejected: syntax")
    );
}

#[tokio::test]
async fn concurrent_settlement_gives_one_receipt() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let applied = apply(&coordinator, Answer::Awaiting).await;
    tokio::join!(
        settle(&coordinator, &applied.id, LifecycleState::Committed),
        settle(&coordinator, &applied.id, LifecycleState::Committed),
    );
    assert_eq!(rig.outbox.receipts().len(), 1);
}

#[tokio::test]
async fn an_operation_from_before_markers_gets_no_result() {
    let rig = Rig::new();
    let applied = apply(&rig.bare(OperationLimits::default()), Answer::Unknown).await;
    resolve(&rig.path(), &applied.id, RecoveryDisposition::Committed);
    drop(rig.start());
    assert!(rig.outbox.receipts().is_empty());
}

#[tokio::test]
async fn without_a_recorder_the_file_is_unchanged() {
    let rig = Rig::new();
    apply(&rig.bare(OperationLimits::default()), Answer::Awaiting).await;
    assert!(rig.version() < 11);
    assert!(rig.file()["state"].get("owed_results").is_none());
}

#[tokio::test]
async fn removing_an_unsettled_operation_leaves_no_marker() {
    let rig = Rig::new();
    let coordinator = rig.start();
    let applied = apply(&coordinator, Answer::Unknown).await;
    coordinator.remove(&applied.id).await;
    assert!(rig.version() < 11);
    drop(coordinator);
    drop(rig.start());
    assert!(rig.outbox.receipts().is_empty());
}

/// Staging on another device evicts the settled record from a store of one.
async fn stage_elsewhere(coordinator: &ChangesetCoordinator) {
    let device = Device {
        answer: Answer::Succeeded,
        refuse_after: None,
    };
    coordinator
        .stage_operation(
            "device-b",
            "owner",
            &fingerprint(),
            "https://device-b.example.com",
            &device,
            &[serde_json::json!({"op": "set"})],
            "set",
            None,
            POLICY,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
}

const ONE_OPERATION: fn() -> OperationLimits = || OperationLimits {
    max_operations: 1,
    ..OperationLimits::default()
};

#[tokio::test]
async fn a_known_result_survives_removal_and_eviction() {
    for evict in [false, true] {
        let rig = Rig::new();
        let coordinator = rig
            .bare(ONE_OPERATION())
            .with_evidence(rig.outbox.recorder());
        let applied = apply(&coordinator, Answer::Awaiting).await;
        rig.outbox.refusing.store(true, Ordering::SeqCst);
        settle(&coordinator, &applied.id, LifecycleState::Committed).await;

        if evict {
            stage_elsewhere(&coordinator).await;
        } else {
            coordinator.remove(&applied.id).await;
        }
        assert!(rig.file()["state"]["operations"].get(&applied.id).is_none());
        drop(coordinator);
        rig.outbox.refusing.store(false, Ordering::SeqCst);
        drop(rig.start());

        assert_eq!(rig.outbox.receipts().len(), 1, "evict={evict}");
        assert!(rig.version() < 11);
    }
}

#[tokio::test]
async fn an_outcome_no_recorder_saw_survives_removal_and_eviction() {
    for evict in [false, true] {
        let rig = Rig::new();
        let applied = apply(&rig.start(), Answer::Unknown).await;
        resolve(&rig.path(), &applied.id, RecoveryDisposition::Committed);
        let bare = rig.bare(ONE_OPERATION());
        if evict {
            stage_elsewhere(&bare).await;
        } else {
            bare.remove(&applied.id).await;
        }
        drop(bare);
        drop(rig.start());
        assert_eq!(rig.outbox.receipts().len(), 1, "evict={evict}");
    }
}

#[tokio::test]
async fn updates_after_a_refusal_do_not_queue_more_receipts() {
    let rig = Rig::new();
    let recorder = rig.outbox.recorder();
    let coordinator = rig
        .bare(OperationLimits::default())
        .with_evidence(Arc::clone(&recorder));
    let applied = apply(&coordinator, Answer::Awaiting).await;
    rig.outbox.refusing.store(true, Ordering::SeqCst);
    settle(&coordinator, &applied.id, LifecycleState::Committed).await;
    settle(&coordinator, &applied.id, LifecycleState::Committed).await;

    // The recorder kept the refused segment; any later append delivers it.
    rig.outbox.refusing.store(false, Ordering::SeqCst);
    recorder
        .apply_intent("next", "next", "device-a", "user:applier")
        .unwrap();

    assert_eq!(rig.outbox.receipts().len(), 1);
}

#[tokio::test]
async fn a_marker_with_neither_operation_nor_result_is_refused() {
    let rig = Rig::new();
    apply(&rig.start(), Answer::Unknown).await;
    let mut file = rig.file();
    file["state"]["operations"] = serde_json::json!({});
    std::fs::write(rig.path(), serde_json::to_vec(&file).unwrap()).unwrap();

    let error = mecmcp_changeset::read_state(&rig.path(), 1 << 20).unwrap_err();
    assert!(error.to_string().contains("owed result"), "{error}");
}
