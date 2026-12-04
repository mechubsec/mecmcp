# Cross-server plan approval (mecmcp#636)

Approval is per server: `mecmcp-changeset` binds an approval to one change set inside
one server's coordinator. A change that must land on several devices behind different
family servers (an SRX rule via the Junos server plus a UniFi zone policy via the UniFi
server) could only be approved piecemeal, so an approver never saw or signed the whole
change. A **plan** fixes that: an ordered list of per-server change sets, approved as one
unit by citing one digest.

This is the approval and evidence binding only. Orchestration, scheduling and retries are
out of scope: nothing in mecmcp applies across servers.

## What a plan is

```text
PlanMember { order, server_id, device, change_set_id, digest }   // digest = that change set's digest
plan_digest = sha256( ["mecmcp-plan-v1", [[order, server_id, device, change_set_id, digest], ...]] )
```

Canonical JSON, members as arrays so field order cannot drift, no separators. `order` is
the 1-based position and must be contiguous; `1..=32` members; the same
`(server_id, change_set_id)` twice is refused. Code: `mecmcp_changeset::plan`.

Cross-check a digest with no mecmcp code (`ensure_ascii=False` matches serde's UTF-8):

```sh
python3 -I -c 'import hashlib,json; m=[[1,"junos-lab","srx1","cs-aaa","sha256:"+"a"*64],[2,"unifi-lab","udm1","cs-bbb","sha256:"+"b"*64]]; b=json.dumps(["mecmcp-plan-v1",m],separators=(",",":"),ensure_ascii=False).encode(); print("sha256:"+hashlib.sha256(b).hexdigest())'
# sha256:c2c991ee74ddc93faae51f3c649dd4415ef52e9f2e329ca913da3719a40f3180
```

## How a server approves into a plan

`ChangesetCoordinator::approve_change_set_in_plan_within(.., citation, own_server_id, in_scope)`
(or the unscoped `approve_change_set_in_plan`; a server's handler should use `_within`).
It runs every gate `approve_change_set` runs (self-approval, human approver, strict
verified-approver, state, expiry, digest match, preview), then:

1. requires an approval digest key (v8 is keyed-only);
2. recomputes the plan digest from the cited members and compares it to the claim;
3. finds its own member by `(own_server_id, change_set_id)` and requires the member's
   device and change-set digest to equal what this server holds;
4. signs approval digest **v8**: v7's HMAC fields plus the plan digest.

`own_server_id` is the server's existing evidence `server_id`
(`mecmcp_audit::EvidenceConfig::server_id`, charset `[A-Za-z0-9_-]`), so the plan, the
evidence chain and the audit trail name a server one way.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | `server_id` is the evidence `server_id`. | Already configured, validated, unique per process. A TLS name is invisible behind a terminator; tokens carry no audience. Renaming it strands pending plans, which are short-lived. |
| 2 | Approval digest v8 and state schema **10**, written only once a plan-bound approval exists. | A deployment that never uses plans writes byte-identical files. v4-v7 records are untouched. |
| 3 | No planner field in the plan digest. Each server enforces its own owner != approver and subject checks on its member. | Change-set `owner` is a per-server token name; cross-server identity is only comparable through OIDC subjects (strict mode). |
| 4 | The plan digest travels in the approval's evidence `metadata.plan_digest`, written by `EvidenceRecorder::approval_with_plan`. | No new `EvidenceRecord` variant, so old verifiers and golden fixtures are unaffected. A "plan record" is the set of approval records sharing a `plan_digest`; no cross-server writer exists. |
| 5 | Ordering is bound by the digest and enforced only by an orchestrator. | Out of scope per the issue; "stop on failure, applied members stay applied and are reported" is the orchestrator's contract. |
| 6 | Waived (lab-mode) approvals bind no plan; waiver digest v3 is untouched. | Lab mode behaves as today. The operator approved this on 2026-11-26. |

## Upgrade notes

- **Rollback hazard.** The first plan-bound approval writes schema 10, which a binary
  older than this release cannot read. Rolling back after that needs the pre-upgrade
  state snapshot or a hand-edited file.
- **A key is required.** Plan approval is refused when no approval digest key is
  configured, and a v8 record cannot be loaded without the key.
- **Known limit.** The two-person rule is per server. Outside strict OIDC mode, one person
  holding a token on each server is two "approvers" as far as mecmcp can tell.

## Adoption in a family server

Add optional `plan_digest` and `plan_members` arguments to the approve tool, call
`approve_change_set_in_plan_within` when they are present, and pass `server_id` from the
evidence config. Everything else (apply, status, evidence) is unchanged.
