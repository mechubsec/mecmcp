//! Plan-cited approval (mecmcp#636): approval digest v8, schema 10, membership checks.

#![allow(clippy::unwrap_used)]

use mecmcp_changeset::{
    ApproverIdentity, ChangeSetState, ChangesetCoordinator, OperationLimits, PlanCitation,
    PlanMember, persistence::read_state_with_key, plan_digest,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const SERVER: &str = "junos-lab";
const FINGERPRINT: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const OTHER: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn limits() -> OperationLimits {
    OperationLimits::default()
}

fn key() -> Vec<u8> {
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).unwrap();
    key.to_vec()
}

struct Rig {
    _dir: tempfile::TempDir,
    path: PathBuf,
    key: Vec<u8>,
    coordinator: ChangesetCoordinator,
}

fn rig(keyed: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let key = key();
    let coordinator = ChangesetCoordinator::load_with_key(
        Some(&path),
        limits(),
        Duration::from_secs(900),
        false,
        keyed.then(|| Arc::<[u8]>::from(key.as_slice()).into()),
    )
    .unwrap();
    let coordinator = if keyed {
        coordinator.with_approval_digest_key(Arc::from(key.as_slice()))
    } else {
        coordinator
    };
    Rig {
        _dir: dir,
        path,
        key,
        coordinator,
    }
}

fn bob() -> ApproverIdentity {
    ApproverIdentity::TokenAsserted {
        principal: "bob".to_owned(),
        actor_type: mecmcp_audit::ActorType::Human,
    }
}

async fn propose(rig: &Rig) -> (String, String) {
    let created = rig
        .coordinator
        .create_change_set(
            "srx1".to_owned(),
            vec![serde_json::json!({"set": "x"})],
            "alice".to_owned(),
            FINGERPRINT.to_owned(),
            "policy-sig".to_owned(),
            None,
        )
        .await
        .unwrap();
    (created.change_set_id, created.digest)
}

/// A two-member plan whose first member is this server's change set.
fn citation(change_set_id: &str, digest: &str) -> PlanCitation {
    let members = vec![
        PlanMember {
            order: 1,
            server_id: SERVER.to_owned(),
            device: "srx1".to_owned(),
            change_set_id: change_set_id.to_owned(),
            digest: digest.to_owned(),
        },
        PlanMember {
            order: 2,
            server_id: "unifi-lab".to_owned(),
            device: "udm1".to_owned(),
            change_set_id: "cs-remote".to_owned(),
            digest: OTHER.to_owned(),
        },
    ];
    PlanCitation {
        plan_digest: plan_digest(&members).unwrap(),
        members,
    }
}

async fn approve(
    rig: &Rig,
    id: &str,
    digest: &str,
    citation: &PlanCitation,
    server: &str,
    approver: &ApproverIdentity,
) -> Result<(), String> {
    rig.coordinator
        .approve_change_set_in_plan(
            id.to_owned(),
            "srx1".to_owned(),
            approver,
            digest.to_owned(),
            citation,
            server,
        )
        .await
        .map(|_| ())
        .map_err(|error| error.message().to_owned())
}

fn state_version(rig: &Rig) -> u64 {
    let text = std::fs::read_to_string(&rig.path).unwrap();
    serde_json::from_str::<serde_json::Value>(&text).unwrap()["version"]
        .as_u64()
        .unwrap()
}

#[tokio::test]
async fn approves_when_member_present_and_records_v8() {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    let cited = citation(&id, &digest);
    approve(&rig, &id, &digest, &cited, SERVER, &bob())
        .await
        .unwrap();

    assert_eq!(state_version(&rig), 10);
    let state = read_state_with_key(&rig.path, limits().max_state_bytes, Some(&rig.key)).unwrap();
    let record = &state.change_sets[&id];
    assert_eq!(record.state, ChangeSetState::Approved);
    let approval = record.approval.as_ref().unwrap();
    assert_eq!(approval.digest_version, 8);
    assert_eq!(
        approval.plan_digest.as_deref(),
        Some(cited.plan_digest.as_str())
    );
    // The key is what verifies it.
    assert!(read_state_with_key(&rig.path, limits().max_state_bytes, None).is_err());
}

#[tokio::test]
async fn refuses_a_plan_that_does_not_cover_this_change_set() {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    let good = citation(&id, &digest);

    let mut wrong_digest = good.clone();
    wrong_digest.plan_digest = format!("sha256:{}", "c".repeat(64));
    let member_mismatch = citation(&id, OTHER);
    let mut wrong_device = good.clone();
    wrong_device.members[0].device = "srx9".to_owned();
    wrong_device.plan_digest = plan_digest(&wrong_device.members).unwrap();

    for (name, cited, server) in [
        (
            "claimed digest is not the members' digest",
            &wrong_digest,
            SERVER,
        ),
        (
            "member digest differs from the record",
            &member_mismatch,
            SERVER,
        ),
        ("own server id is not a member", &good, "other-lab"),
        ("member device differs", &wrong_device, SERVER),
    ] {
        let refused = approve(&rig, &id, &digest, cited, server, &bob()).await;
        assert!(refused.is_err(), "{name}");
    }
    let state = read_state_with_key(&rig.path, limits().max_state_bytes, Some(&rig.key)).unwrap();
    assert_eq!(
        state.change_sets[&id].state,
        ChangeSetState::Planned,
        "nothing was approved"
    );
}

#[tokio::test]
async fn refuses_without_an_approval_key() {
    let rig = rig(false);
    let (id, digest) = propose(&rig).await;
    let refused = approve(&rig, &id, &digest, &citation(&id, &digest), SERVER, &bob()).await;
    assert!(refused.unwrap_err().contains("keyed approval digest"));
}

#[tokio::test]
async fn per_server_gates_still_apply_in_a_plan() {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    let cited = citation(&id, &digest);
    let owner = ApproverIdentity::TokenAsserted {
        principal: "alice".to_owned(),
        actor_type: mecmcp_audit::ActorType::Human,
    };
    let agent = ApproverIdentity::TokenAsserted {
        principal: "bot".to_owned(),
        actor_type: mecmcp_audit::ActorType::Agent,
    };
    assert!(
        approve(&rig, &id, &digest, &cited, SERVER, &owner)
            .await
            .unwrap_err()
            .contains("own plan")
    );
    assert!(
        approve(&rig, &id, &digest, &cited, SERVER, &agent)
            .await
            .unwrap_err()
            .contains("human")
    );
    let wrong_expected = approve(&rig, &id, OTHER, &cited, SERVER, &bob()).await;
    assert!(
        wrong_expected
            .unwrap_err()
            .contains("digest does not match")
    );
}

#[tokio::test]
async fn scope_gate_applies_to_the_in_plan_form() {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    let refused = rig
        .coordinator
        .approve_change_set_in_plan_within(
            id.clone(),
            "srx1".to_owned(),
            &bob(),
            digest.clone(),
            &citation(&id, &digest),
            SERVER,
            &|_| false,
        )
        .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn ordinary_approval_is_unchanged_and_keeps_schema_below_10() {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    rig.coordinator
        .approve_change_set(id.clone(), "srx1".to_owned(), &bob(), digest)
        .await
        .unwrap();
    assert!(state_version(&rig) < 10);
    let state = read_state_with_key(&rig.path, limits().max_state_bytes, Some(&rig.key)).unwrap();
    let approval = state.change_sets[&id].approval.as_ref().unwrap();
    assert_eq!(approval.digest_version, 7);
    assert_eq!(approval.plan_digest, None);
}

/// Edit the saved state's approval, then try to load it.
async fn load_after_edit(edit: impl Fn(&mut serde_json::Value, &str)) -> Result<(), String> {
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    approve(&rig, &id, &digest, &citation(&id, &digest), SERVER, &bob())
        .await
        .unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rig.path).unwrap()).unwrap();
    edit(&mut state["state"]["change_sets"][&id]["approval"], &id);
    std::fs::write(&rig.path, serde_json::to_vec(&state).unwrap()).unwrap();
    read_state_with_key(&rig.path, limits().max_state_bytes, Some(&rig.key))
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[tokio::test]
async fn tampering_with_the_plan_fields_fails_load() {
    let swapped = format!("sha256:{}", "d".repeat(64));
    let tampered =
        load_after_edit(|approval, _| approval["plan_digest"] = swapped.clone().into()).await;
    assert!(tampered.unwrap_err().contains("tampered"));
    let stripped = load_after_edit(|approval, _| {
        approval.as_object_mut().unwrap().remove("plan_digest");
    })
    .await;
    assert!(stripped.unwrap_err().contains("plan_digest"));
    let downgraded = load_after_edit(|approval, _| approval["digest_version"] = 7.into()).await;
    assert!(downgraded.unwrap_err().contains("plan_digest"));
}

#[tokio::test]
async fn a_waiver_cannot_carry_a_plan_binding() {
    // Re-label an ordinary approval as a waiver-shaped record that claims v8 and a plan.
    let rig = rig(true);
    let (id, digest) = propose(&rig).await;
    rig.coordinator
        .approve_change_set(id.clone(), "srx1".to_owned(), &bob(), digest)
        .await
        .unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&rig.path).unwrap()).unwrap();
    let approval = &mut state["state"]["change_sets"][&id]["approval"];
    approval.as_object_mut().unwrap().remove("approver");
    approval["digest_version"] = 8.into();
    approval["plan_digest"] = format!("sha256:{}", "e".repeat(64)).into();
    std::fs::write(&rig.path, serde_json::to_vec(&state).unwrap()).unwrap();
    let loaded = read_state_with_key(&rig.path, limits().max_state_bytes, Some(&rig.key));
    assert!(loaded.is_err());
}
