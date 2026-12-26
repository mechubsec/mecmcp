//! The claim that starts an apply must check that the approval still counts.
//!
//! Servers that drive their own apply go through `claim_change_set_for_apply`
//! and not through `apply_change_set`. The claim used to look only at the
//! state, so an approval given by lab mode still worked after lab mode was
//! switched off, and an approval past its deadline could still start an apply.
//!
//! The deadline bounds the start only. Settling a change that is already
//! running or applied must never depend on it.

#![allow(clippy::unwrap_used)]

use mecmcp_changeset::digest::compute_waiver_digest_v3;
use mecmcp_changeset::persistence::read_state;
use mecmcp_changeset::{
    ApplyHandle, ApprovalRecord, ApproverIdentity, ChangeSetRecord, ChangeSetState,
    ChangesetCoordinator, OperationLimits, WaiverKind, WaiverRecord, change_set_digest,
};
use std::time::Duration;

const DEVICE: &str = "vsrx-ci";
const OWNER: &str = "alice";
const LONG: Duration = Duration::from_secs(3600);
/// Deadlines are whole seconds, so this leaves at least two to approve and claim.
const SHORT: Duration = Duration::from_secs(3);

fn load(dir: &tempfile::TempDir, ttl: Duration, lab_mode: bool) -> ChangesetCoordinator {
    ChangesetCoordinator::load(
        Some(&dir.path().join("state.json")),
        OperationLimits::default(),
        ttl,
        lab_mode,
    )
    .unwrap()
}

fn state_on_disk(dir: &tempfile::TempDir, id: &str) -> ChangeSetState {
    read_state(&dir.path().join("state.json"), 8 * 1024 * 1024)
        .unwrap()
        .change_sets[id]
        .state
}

/// Plan a change; returns its id and digest.
async fn plan(coordinator: &ChangesetCoordinator) -> (String, String) {
    let created = coordinator
        .create_change_set(
            DEVICE.to_owned(),
            vec![serde_json::json!({"op": "set"})],
            OWNER.to_owned(),
            format!("sha256:{}", "b".repeat(64)),
            "policy".to_owned(),
            None,
        )
        .await
        .unwrap();
    (created.change_set_id, created.digest)
}

/// A change approved by a second person.
async fn approved(coordinator: &ChangesetCoordinator) -> String {
    let (id, digest) = plan(coordinator).await;
    let approver = ApproverIdentity::TokenAsserted {
        principal: "bob".to_owned(),
        actor_type: mecmcp_audit::ActorType::Human,
    };
    coordinator
        .approve_change_set(id.clone(), DEVICE.to_owned(), &approver, digest)
        .await
        .unwrap();
    id
}

/// A change approved by lab mode.
async fn waived(coordinator: &ChangesetCoordinator) -> String {
    let (id, digest) = plan(coordinator).await;
    coordinator
        .waive_approval(id.clone(), DEVICE.to_owned(), OWNER.to_owned(), digest)
        .await
        .unwrap();
    id
}

async fn claim(coordinator: &ChangesetCoordinator, id: &str) -> Result<ChangeSetRecord, String> {
    coordinator
        .claim_change_set_for_apply(id, DEVICE, ApplyHandle::None)
        .await
        .map_err(|error| error.message().to_owned())
}

/// Wait until a [`SHORT`] approval window has closed.
async fn let_the_window_close() {
    tokio::time::sleep(SHORT + Duration::from_millis(1_100)).await;
}

#[tokio::test]
async fn a_lab_mode_approval_does_not_outlive_lab_mode() {
    let dir = tempfile::tempdir().unwrap();
    let id = waived(&load(&dir, LONG, true)).await;

    let without_lab_mode = load(&dir, LONG, false);
    let refusal = claim(&without_lab_mode, &id).await.unwrap_err();
    assert!(refusal.contains("lab mode is not enabled"), "{refusal}");
    assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Approved);
    drop(without_lab_mode);

    // Nothing was spent: the same approval counts again with lab mode on.
    let claimed = claim(&load(&dir, LONG, true), &id).await.unwrap();
    assert_eq!(claimed.state, ChangeSetState::Applying);
}

/// The refused plan must not block its owner from planning again: not every
/// server can cancel one. With lab mode still on it blocks as before.
#[tokio::test]
async fn planning_again_retires_a_lab_mode_approval_once_lab_mode_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let with_lab_mode = load(&dir, LONG, true);
    let id = waived(&with_lab_mode).await;
    let second = with_lab_mode
        .create_change_set(
            DEVICE.to_owned(),
            vec![serde_json::json!({"op": "set"})],
            OWNER.to_owned(),
            format!("sha256:{}", "b".repeat(64)),
            "policy".to_owned(),
            None,
        )
        .await;
    assert!(second.unwrap_err().message().contains("already has"));
    drop(with_lab_mode);

    let without_lab_mode = load(&dir, LONG, false);
    assert!(claim(&without_lab_mode, &id).await.is_err());
    plan(&without_lab_mode).await;
    assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Expired);
}

/// A person's approval keeps its slot whether lab mode is on or off.
#[tokio::test]
async fn planning_again_does_not_retire_a_persons_approval() {
    let dir = tempfile::tempdir().unwrap();
    let id = approved(&load(&dir, LONG, true)).await;
    let coordinator = load(&dir, LONG, false);
    let second = coordinator
        .create_change_set(
            DEVICE.to_owned(),
            vec![serde_json::json!({"op": "set"})],
            OWNER.to_owned(),
            format!("sha256:{}", "b".repeat(64)),
            "policy".to_owned(),
            None,
        )
        .await;
    assert!(second.unwrap_err().message().contains("already has"));
    assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Approved);
}

#[tokio::test]
async fn lab_mode_still_applies_its_own_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let coordinator = load(&dir, LONG, true);
    let id = waived(&coordinator).await;
    assert_eq!(
        claim(&coordinator, &id).await.unwrap().state,
        ChangeSetState::Applying
    );
}

#[tokio::test]
async fn a_persons_approval_works_with_lab_mode_on_or_off() {
    for lab_mode in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let coordinator = load(&dir, LONG, lab_mode);
        let id = approved(&coordinator).await;
        assert!(claim(&coordinator, &id).await.is_ok(), "{lab_mode}");
    }
}

#[tokio::test]
async fn a_persons_expired_approval_is_refused_and_retired() {
    let dir = tempfile::tempdir().unwrap();
    let coordinator = load(&dir, SHORT, false);
    let id = approved(&coordinator).await;
    let_the_window_close().await;

    let refusal = claim(&coordinator, &id).await.unwrap_err();
    assert!(refusal.contains("expired"), "{refusal}");
    assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Expired);

    // It no longer blocks a fresh plan by the same person.
    plan(&coordinator).await;
}

#[tokio::test]
async fn an_expired_lab_mode_approval_is_refused_even_in_lab_mode() {
    let dir = tempfile::tempdir().unwrap();
    let coordinator = load(&dir, SHORT, true);
    let id = waived(&coordinator).await;
    let_the_window_close().await;

    let refusal = claim(&coordinator, &id).await.unwrap_err();
    assert!(refusal.contains("expired"), "{refusal}");
    assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Expired);
}

/// An operator exception does not need lab mode, but its own time limit counts.
#[tokio::test]
async fn an_operator_exception_works_without_lab_mode_until_it_lapses() {
    for (waiver_ends, allowed) in [(Some(u64::MAX), true), (None, true), (Some(1), false)] {
        let dir = tempfile::tempdir().unwrap();
        let coordinator = load(&dir, LONG, false);
        let id = "c".repeat(64);
        let fingerprint = format!("sha256:{}", "b".repeat(64));
        let actions = vec![serde_json::json!({"op": "set"})];
        let digest = change_set_digest(OWNER, DEVICE, &fingerprint, &actions).unwrap();
        let waiver = WaiverRecord {
            kind: WaiverKind::OperatorFile,
            reason: "authorised exception".to_owned(),
            expires_at_unix: waiver_ends,
            ticket: None,
        };
        let approval_digest = compute_waiver_digest_v3(&id, &digest, OWNER, 1, &waiver);
        coordinator
            .seed_change_set_for_test(ChangeSetRecord {
                id: id.clone(),
                device: DEVICE.to_owned(),
                owner: OWNER.to_owned(),
                digest,
                expected_candidate_fingerprint: fingerprint,
                actions,
                state: ChangeSetState::Approved,
                expires_at_unix: u64::MAX,
                operation_id: None,
                approver: None,
                approval: Some(ApprovalRecord {
                    approver: None,
                    waived: Some(waiver),
                    approved_at_unix: 1,
                    digest: approval_digest,
                    digest_version: 4,
                    plan_digest: None,
                    issuer: None,
                    subject: None,
                    mechanism: None,
                }),
                policy_signature: String::new(),
                targets: Vec::new(),
                preview: None,
                task_id: None,
                apply_without_handle: false,
                owner_subject: None,
                owner_verified: false,
            })
            .await
            .unwrap();

        let outcome = claim(&coordinator, &id).await;
        assert_eq!(outcome.is_ok(), allowed, "{waiver_ends:?}: {outcome:?}");
        if let Err(refusal) = outcome {
            assert!(refusal.contains("expired"), "{refusal}");
        }
    }
}

/// Confirming, failing and correcting an apply that started in time.
#[tokio::test]
async fn a_started_apply_can_be_settled_after_its_approval_expired() {
    for lab_mode in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let coordinator = load(&dir, SHORT, lab_mode);
        let id = if lab_mode {
            waived(&coordinator).await
        } else {
            approved(&coordinator).await
        };
        let mut record = claim(&coordinator, &id).await.unwrap();
        let_the_window_close().await;

        // Lab mode switched off in the meantime must not matter either.
        drop(coordinator);
        let coordinator = load(&dir, SHORT, false);
        let status = coordinator
            .change_set_status(id.clone(), DEVICE.to_owned())
            .await
            .unwrap();
        assert_eq!(status.state, ChangeSetState::Applying);

        record.state = ChangeSetState::Applied;
        coordinator
            .update_change_set_from(ChangeSetState::Applying, record.clone())
            .await
            .unwrap();
        record.state = ChangeSetState::Failed;
        coordinator
            .update_change_set_from(ChangeSetState::Applied, record)
            .await
            .unwrap();
        assert_eq!(state_on_disk(&dir, &id), ChangeSetState::Failed);
    }
}
