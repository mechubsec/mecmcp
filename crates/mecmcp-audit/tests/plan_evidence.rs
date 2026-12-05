//! A plan-cited approval carries `plan_digest` in its evidence record (mecmcp#636); one
//! without a plan is byte-identical to what `approval_with_identity` always wrote.

#![allow(clippy::unwrap_used)]

use mecmcp_audit::evidence::EvidenceRecord;
use mecmcp_audit::recorder::{EvidenceRecorder, RecorderConfig};

fn approval_metadata(plan: Option<&str>, identity: bool) -> Option<serde_json::Value> {
    let recorder = EvidenceRecorder::new(RecorderConfig {
        server_id: "mecmcp-test".to_string(),
        run_id: "run-001".to_string(),
        resume_from: None,
        records_per_segment: 8,
    });
    recorder.proposal("req-1", "cs-1", "dev", "agent:test", "sha256:diff");
    recorder.approval_with_plan(
        "req-1",
        "cs-1",
        "user:alice",
        "approved",
        identity.then_some(("token", None)),
        plan,
    );
    let closed = recorder.close_current().unwrap();
    closed.records().iter().find_map(|record| match record {
        EvidenceRecord::Approval(approval) => Some(approval.metadata.clone()),
        _ => None,
    })?
}

#[test]
fn plan_digest_lands_in_metadata_beside_the_identity() {
    let metadata = approval_metadata(Some("sha256:abc"), true).unwrap();
    assert_eq!(metadata["plan_digest"], "sha256:abc");
    assert_eq!(metadata["approver_mechanism"], "token");
}

#[test]
fn plan_digest_alone_still_records() {
    let metadata = approval_metadata(Some("sha256:abc"), false).unwrap();
    assert_eq!(metadata["plan_digest"], "sha256:abc");
}

#[test]
fn no_plan_adds_nothing() {
    assert_eq!(approval_metadata(None, false), None);
    let with_identity = approval_metadata(None, true).unwrap();
    assert!(with_identity.get("plan_digest").is_none());
}
