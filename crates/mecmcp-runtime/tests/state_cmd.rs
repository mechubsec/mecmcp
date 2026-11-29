//! `state resolve`: parsing and execution against real state files.
#![cfg(feature = "state-cmd")]
#![allow(clippy::unwrap_used)]

use clap::Parser;
use mecmcp_changeset::persistence::{read_state_with_key, write_state_for_test};
use mecmcp_changeset::{
    ChangesetCoordinator, LifecycleState, OperationLimits, OperationRecord,
    persistence::ChangesetState,
};
use mecmcp_runtime::cli::{Cli, Command, StateAction, StateDisposition};
use mecmcp_runtime::state_cmd::{StateCommandError, run};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const OP_ID: &str = "c000000000000000000000000000000000000000000000000000000000000645";
const FINGERPRINT: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn confirmation(outcome: &str) -> String {
    format!("RESOLVED {OP_ID} AS {outcome}")
}

fn indeterminate_op() -> OperationRecord {
    OperationRecord {
        id: OP_ID.to_string(),
        owner: "alice".to_string(),
        device: "device-a".to_string(),
        endpoint: "https://device.example.com".to_string(),
        action: serde_json::json!({"action": "set"}),
        xpath: None,
        actions: vec![serde_json::json!({"action": "set"})],
        change_set_id: None,
        current: FINGERPRINT.to_string(),
        state: LifecycleState::Indeterminate,
        job_id: None,
        details: None,
        config_lock_held: true,
        policy_signature: FINGERPRINT.to_string(),
        attribution: None,
        rollback_deadline_unix: None,
        config_authority: None,
    }
}

fn add_indeterminate_op(state: &mut ChangesetState) {
    state
        .operations
        .insert(OP_ID.to_string(), indeterminate_op());
}

fn write_key_file(dir: &Path, key: &[u8]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("digest.key");
    std::fs::write(&path, key).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn resolve_action(state_file: &Path, confirmation: String, key_file: Option<&Path>) -> StateAction {
    StateAction::Resolve {
        state_file: state_file.to_path_buf(),
        operation_id: OP_ID.to_string(),
        disposition: StateDisposition::Committed,
        confirmation,
        approval_digest_key_file: key_file.map(Path::to_path_buf),
    }
}

/// Unkeyed state file holding one Indeterminate operation, mode 0600.
fn unkeyed_state_file() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let mut state = ChangesetState::default();
    add_indeterminate_op(&mut state);
    write_state_for_test(&path, &state, OperationLimits::default().max_state_bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (dir, path)
}

#[test]
fn parses_state_resolve_without_key_file() {
    let cli = Cli::try_parse_from([
        "srv",
        "state",
        "resolve",
        "--state-file",
        "/s.json",
        "--operation-id",
        OP_ID,
        "--disposition",
        "discarded",
        "--confirmation",
        "x",
    ])
    .unwrap();
    let Some(Command::State {
        action:
            StateAction::Resolve {
                disposition,
                approval_digest_key_file,
                ..
            },
    }) = cli.command
    else {
        panic!("expected state resolve");
    };
    assert_eq!(disposition, StateDisposition::Discarded);
    assert!(approval_digest_key_file.is_none());
}

#[test]
fn parses_state_resolve_with_key_file() {
    let cli = Cli::try_parse_from([
        "srv",
        "state",
        "resolve",
        "--state-file",
        "/s.json",
        "--operation-id",
        OP_ID,
        "--disposition",
        "committed",
        "--confirmation",
        "x",
        "--approval-digest-key-file",
        "/k",
    ])
    .unwrap();
    let Some(Command::State {
        action:
            StateAction::Resolve {
                approval_digest_key_file,
                ..
            },
    }) = cli.command
    else {
        panic!("expected state resolve");
    };
    assert_eq!(approval_digest_key_file, Some(PathBuf::from("/k")));
}

#[test]
fn resolves_an_indeterminate_operation() {
    let (_dir, path) = unkeyed_state_file();
    let output = run(
        resolve_action(&path, confirmation("COMMITTED"), None),
        OperationLimits::default(),
    )
    .unwrap();
    assert_eq!(output.state, "committed");
    let state =
        read_state_with_key(&path, OperationLimits::default().max_state_bytes, None).unwrap();
    assert_eq!(state.operations[OP_ID].state, LifecycleState::Committed);
}

#[test]
fn wrong_confirmation_is_refused_and_leaves_the_file_alone() {
    let (_dir, path) = unkeyed_state_file();
    let result = run(
        resolve_action(&path, "RESOLVED nothing".to_string(), None),
        OperationLimits::default(),
    );
    assert!(matches!(result, Err(StateCommandError::Resolve(_))));
    let state =
        read_state_with_key(&path, OperationLimits::default().max_state_bytes, None).unwrap();
    assert_eq!(state.operations[OP_ID].state, LifecycleState::Indeterminate);
}

#[tokio::test]
async fn keyed_state_file_needs_the_key_file() {
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct Action {
        action: String,
    }
    let limits = OperationLimits::default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let mut key_bytes = [0u8; 32];
    getrandom::fill(&mut key_bytes).unwrap();
    let key_file = write_key_file(dir.path(), &key_bytes);
    let key: Arc<[u8]> = Arc::from(key_bytes.as_slice());

    // A keyed coordinator signs a v7 approval digest into the file.
    let coordinator = ChangesetCoordinator::load_with_key(
        Some(&path),
        limits,
        Duration::from_secs(900),
        false,
        Some(Arc::clone(&key).into()),
    )
    .unwrap()
    .with_approval_digest_key(Arc::clone(&key));
    let created = coordinator
        .create_change_set(
            "device-a".to_string(),
            vec![Action {
                action: "set".to_string(),
            }],
            "alice".to_string(),
            FINGERPRINT.to_string(),
            "policy-sig".to_string(),
            None,
        )
        .await
        .unwrap();
    coordinator
        .approve_change_set(
            created.change_set_id.clone(),
            "device-a".to_string(),
            &mecmcp_changeset::ApproverIdentity::TokenAsserted {
                principal: "bob".to_string(),
                actor_type: mecmcp_audit::ActorType::Human,
            },
            created.digest.clone(),
        )
        .await
        .unwrap();
    drop(coordinator);

    let mut state = read_state_with_key(&path, limits.max_state_bytes, Some(&key)).unwrap();
    add_indeterminate_op(&mut state);
    write_state_for_test(&path, &state, limits.max_state_bytes).unwrap();

    let without_key = run(
        resolve_action(&path, confirmation("COMMITTED"), None),
        limits,
    );
    assert!(matches!(without_key, Err(StateCommandError::Resolve(_))));

    let output = run(
        resolve_action(&path, confirmation("COMMITTED"), Some(&key_file)),
        limits,
    )
    .unwrap();
    assert_eq!(output.state, "committed");
}
