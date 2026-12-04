//! Cross-server plan digest (mecmcp#636).
#![allow(clippy::unwrap_used)]

use mecmcp_changeset::{MAX_PLAN_MEMBERS, PlanMember, plan_digest, verify_plan_membership};

const A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn member(order: u32, server: &str, device: &str, change_set: &str, digest: &str) -> PlanMember {
    PlanMember {
        order,
        server_id: server.into(),
        device: device.into(),
        change_set_id: change_set.into(),
        digest: digest.into(),
    }
}

fn two() -> Vec<PlanMember> {
    vec![
        member(1, "junos-lab", "srx1", "cs-aaa", A),
        member(2, "unifi-lab", "udm1", "cs-bbb", B),
    ]
}

/// Computed independently of this crate:
/// `python3 -I -c 'import hashlib,json; m=[[1,"junos-lab","srx1","cs-aaa","sha256:"+"a"*64],[2,"unifi-lab","udm1","cs-bbb","sha256:"+"b"*64]]; b=json.dumps(["mecmcp-plan-v1",m],separators=(",",":"),ensure_ascii=False).encode(); print("sha256:"+hashlib.sha256(b).hexdigest())'`
/// and cross-checked with `printf '%s' '<bytes>' | openssl dgst -sha256`.
const GOLDEN: &str = "sha256:c2c991ee74ddc93faae51f3c649dd4415ef52e9f2e329ca913da3719a40f3180";

#[test]
fn golden_vector_matches_independent_computation() {
    assert_eq!(plan_digest(&two()).unwrap(), GOLDEN);
}

#[test]
fn reordering_members_changes_digest() {
    let mut swapped = two();
    swapped.reverse();
    swapped[0].order = 1;
    swapped[1].order = 2;
    assert_ne!(plan_digest(&swapped).unwrap(), GOLDEN);
}

#[test]
fn changing_any_one_field_changes_digest() {
    let tweaks: [fn(&mut PlanMember); 4] = [
        |m| m.server_id = "junos-other".into(),
        |m| m.device = "srx2".into(),
        |m| m.change_set_id = "cs-zzz".into(),
        |m| m.digest = B.into(),
    ];
    for tweak in tweaks {
        let mut members = two();
        tweak(&mut members[0]);
        assert_ne!(plan_digest(&members).unwrap(), GOLDEN);
    }
}

#[test]
fn rejects_malformed_plans() {
    assert!(plan_digest(&[]).is_err(), "empty");
    let too_many: Vec<_> = (1..=33)
        .map(|n| member(n, "s", "d", &format!("cs-{n}"), A))
        .collect();
    assert_eq!(too_many.len(), MAX_PLAN_MEMBERS + 1);
    assert!(plan_digest(&too_many).is_err(), "33 members");
    let bad: [Vec<PlanMember>; 8] = [
        vec![member(1, "a", "d", "c1", A), member(3, "b", "d", "c2", A)],
        vec![member(2, "a", "d", "c1", A), member(1, "b", "d", "c2", A)],
        vec![member(1, "a", "d", "c1", A), member(2, "a", "d", "c1", B)],
        vec![member(1, "a|b", "d", "c1", A)],
        vec![member(1, "a b", "d", "c1", A)],
        vec![member(1, "", "d", "c1", A)],
        vec![member(1, "a", "d", "c1", "sha256:AAAA")],
        vec![member(1, "a", "", "c1", A)],
    ];
    for plan in &bad {
        assert!(plan_digest(plan).is_err(), "{plan:?}");
    }
}

#[test]
fn serde_rejects_unknown_member_field() {
    let json =
        r#"{"order":1,"server_id":"a","device":"d","change_set_id":"c","digest":"x","extra":1}"#;
    assert!(serde_json::from_str::<PlanMember>(json).is_err());
}

fn check(
    members: &[PlanMember],
    claimed: &str,
    server: &str,
    cs: &str,
    device: &str,
    digest: &str,
) -> bool {
    verify_plan_membership(members, claimed, server, cs, device, digest).is_ok()
}

#[test]
fn membership_requires_an_exact_match() {
    let members = two();
    assert!(check(&members, GOLDEN, "unifi-lab", "cs-bbb", "udm1", B));
    assert!(
        !check(&members, GOLDEN, "unifi-lab", "cs-bbb", "udm1", A),
        "own digest differs"
    );
    assert!(
        !check(&members, GOLDEN, "unifi-lab", "cs-bbb", "udm9", B),
        "device differs"
    );
    assert!(
        !check(&members, GOLDEN, "other-lab", "cs-bbb", "udm1", B),
        "server absent"
    );
    assert!(
        !check(&members, GOLDEN, "unifi-lab", "cs-nope", "udm1", B),
        "change set absent"
    );
    assert!(
        !check(&members, A, "unifi-lab", "cs-bbb", "udm1", B),
        "claimed is not recomputed"
    );
    assert!(!check(
        &members,
        "not-a-digest",
        "unifi-lab",
        "cs-bbb",
        "udm1",
        B
    ));
}

/// Approval digest v8, computed independently:
/// `hmac.new(bytes(range(32)), json.dumps(["mecmcp-approval-v8","cs-aaa",
/// "sha256:"+"a"*64, GOLDEN, None,"alice","bob",1700000000,"token",None,None],
/// separators=(",",":")).encode(), hashlib.sha256).hexdigest()`. The v7 line is the same
/// inputs without the plan field under the v7 domain.
#[test]
fn v8_golden_vector_and_domain_separation() {
    use mecmcp_changeset::digest::{
        compute_approval_digest_v7, compute_approval_digest_v8, verify_approval_digest_v8,
    };
    // Bytes 0..32, built at runtime (a committed key literal trips secret scanners).
    let key: Vec<u8> = (0..32).collect();
    let key = key.as_slice();
    let change_set = A;
    let v8 = compute_approval_digest_v8(
        key,
        "cs-aaa",
        change_set,
        GOLDEN,
        None,
        "alice",
        "bob",
        1_700_000_000,
        "token",
        None,
        None,
    );
    assert_eq!(
        v8,
        "sha256:4a09b3d2f3195bedf56c1e1c2b824eeec693dc27fd3ce0aa996a649fac8e02cd"
    );
    let v7 = compute_approval_digest_v7(
        key,
        "cs-aaa",
        change_set,
        None,
        "alice",
        "bob",
        1_700_000_000,
        "token",
        None,
        None,
    );
    assert_eq!(
        v7,
        "sha256:6a82d339175583aef2a6e6411e3923dfc7cfa2506467a7c71d864178e3c12e23"
    );
    assert!(verify_approval_digest_v8(
        key,
        "cs-aaa",
        change_set,
        GOLDEN,
        None,
        "alice",
        "bob",
        1_700_000_000,
        "token",
        None,
        None,
        &v8,
    ));
    assert!(!verify_approval_digest_v8(
        key,
        "cs-aaa",
        change_set,
        B,
        None,
        "alice",
        "bob",
        1_700_000_000,
        "token",
        None,
        None,
        &v8,
    ));
}
