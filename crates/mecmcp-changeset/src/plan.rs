//! Cross-server plan digest (mecmcp#636): one digest over an ordered list of
//! per-server change sets, so an approver signs the whole change at once.
//!
//! An approval is otherwise per server: it binds one change set inside one
//! coordinator. A plan names every member as `(order, server_id, device,
//! change_set_id, change-set digest)` and hashes the list. Each server's approval
//! cites that plan digest together with the member list; the server recomputes the
//! digest, finds its own member, and checks the member's change-set digest equals the
//! one it holds. See `docs/CROSS-SERVER-PLANS.md`.
//!
//! This module is pure: no state, no I/O. Ordering is **bound** by the digest but
//! only an orchestrator can **enforce** it; mecmcp does not apply anything across
//! servers.

use crate::digest::{bytes_hex, validate_digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Domain tag, first element of the canonical bytes, so a plan digest can never equal
/// a digest of any other kind.
pub const PLAN_DIGEST_DOMAIN: &str = "mecmcp-plan-v1";

/// Most members one plan may carry.
pub const MAX_PLAN_MEMBERS: usize = 32;

/// Longest `device` or `change_set_id` accepted, in bytes.
const MAX_FIELD_BYTES: usize = 256;

/// One server's change set within a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanMember {
    /// 1-based position; must equal the member's index in the list plus one.
    pub order: u32,
    /// The server's evidence `server_id` (`[A-Za-z0-9_-]`).
    pub server_id: String,
    /// The device the change set targets.
    pub device: String,
    /// The change-set id on that server.
    pub change_set_id: String,
    /// That change set's digest, `sha256:<64 lowercase hex>`.
    pub digest: String,
}

/// A plan as an approval cites it: the claimed digest and the members it covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCitation {
    /// The claimed [`plan_digest`] of `members`.
    pub plan_digest: String,
    /// Every member of the plan, in order.
    pub members: Vec<PlanMember>,
}

/// Why a plan, or a membership check against it, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError(String);

impl PlanError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlanError {}

fn validate_text(value: &str, field: &str, position: usize) -> Result<(), PlanError> {
    if value.is_empty() || value.len() > MAX_FIELD_BYTES || value.chars().any(char::is_control) {
        return Err(PlanError::new(format!(
            "member {position}: {field} must be 1..={MAX_FIELD_BYTES} bytes without control characters"
        )));
    }
    Ok(())
}

fn validate_members(members: &[PlanMember]) -> Result<(), PlanError> {
    if members.is_empty() || members.len() > MAX_PLAN_MEMBERS {
        return Err(PlanError::new(format!(
            "a plan has 1..={MAX_PLAN_MEMBERS} members, got {}",
            members.len()
        )));
    }
    for (index, member) in members.iter().enumerate() {
        let position = index + 1;
        if usize::try_from(member.order).ok() != Some(position) {
            return Err(PlanError::new(format!(
                "member {position}: order must be {position}, got {}",
                member.order
            )));
        }
        mecmcp_audit::evidence::validate_server_id(&member.server_id)
            .map_err(|error| PlanError::new(format!("member {position}: {error}")))?;
        validate_text(&member.device, "device", position)?;
        validate_text(&member.change_set_id, "change_set_id", position)?;
        validate_digest(&member.digest, "digest")
            .map_err(|error| PlanError::new(format!("member {position}: {error}")))?;
        let repeated = members[..index].iter().any(|earlier| {
            earlier.server_id == member.server_id && earlier.change_set_id == member.change_set_id
        });
        if repeated {
            return Err(PlanError::new(format!(
                "member {position}: ({}, {}) appears twice",
                member.server_id, member.change_set_id
            )));
        }
    }
    Ok(())
}

/// The digest of an ordered plan: `sha256:<64 lowercase hex>` over the canonical JSON
/// `["mecmcp-plan-v1", [[order, server_id, device, change_set_id, digest], ...]]`.
///
/// Members are arrays, not objects, so field order cannot drift between
/// implementations; reordering the list, or changing any one field, changes the digest.
///
/// # Errors
/// [`PlanError`] when the plan has no members or more than [`MAX_PLAN_MEMBERS`], an
/// `order` is not its 1-based position, a field is malformed, or the same
/// `(server_id, change_set_id)` appears twice.
pub fn plan_digest(members: &[PlanMember]) -> Result<String, PlanError> {
    validate_members(members)?;
    let rows: Vec<_> = members
        .iter()
        .map(|m| {
            (
                m.order,
                &m.server_id,
                &m.device,
                &m.change_set_id,
                &m.digest,
            )
        })
        .collect();
    let canonical = serde_json::to_vec(&(PLAN_DIGEST_DOMAIN, rows))
        .expect("plan members are strings and integers and cannot fail to serialize");
    Ok(format!("sha256:{}", bytes_hex(&Sha256::digest(&canonical))))
}

/// Check that `claimed_plan_digest` is the digest of `members`, and that this server's
/// change set is one of them, with the same device and change-set digest.
///
/// # Errors
/// [`PlanError`] when the plan is malformed (see [`plan_digest`]), the claimed digest is
/// not the recomputed one, this server has no member for `own_change_set_id`, or the
/// member's device or digest differs from what this server holds.
pub fn verify_plan_membership(
    members: &[PlanMember],
    claimed_plan_digest: &str,
    own_server_id: &str,
    own_change_set_id: &str,
    own_device: &str,
    own_change_set_digest: &str,
) -> Result<(), PlanError> {
    validate_digest(claimed_plan_digest, "plan_digest")
        .map_err(|error| PlanError::new(error.to_string()))?;
    let recomputed = plan_digest(members)?;
    if !bool::from(recomputed.as_bytes().ct_eq(claimed_plan_digest.as_bytes())) {
        return Err(PlanError::new(
            "plan_digest does not match the members it cites",
        ));
    }
    let own = members
        .iter()
        .find(|m| m.server_id == own_server_id && m.change_set_id == own_change_set_id)
        .ok_or_else(|| {
            PlanError::new(format!(
                "this server ({own_server_id}) has no member for change set {own_change_set_id} in the plan"
            ))
        })?;
    if own.device != own_device {
        return Err(PlanError::new(
            "the plan's device for this change set differs from the change set's device",
        ));
    }
    if !bool::from(
        own.digest
            .as_bytes()
            .ct_eq(own_change_set_digest.as_bytes()),
    ) {
        return Err(PlanError::new(
            "the plan's digest for this change set differs from the digest this server holds",
        ));
    }
    Ok(())
}
