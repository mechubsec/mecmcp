//! Offline `state resolve` execution, shared by consumer servers.
//!
//! Types live in [`crate::cli`]; this module only runs them. The caller prints
//! the returned output and supplies the [`OperationLimits`] it runs with, so a
//! server with a raised `max_state_bytes` can still open its own file.

use crate::cli::{StateAction, StateDisposition};
use mecmcp_changeset::recovery::{RecoveryDisposition, resolve_persisted_operation_with_key};
use mecmcp_changeset::{
    ApprovalDigestKey, ApprovalDigestKeyError, CoordinatorError, OperationLimits,
    ResolvedOperationOutput,
};
use thiserror::Error;

/// State command execution error.
#[derive(Debug, Error)]
pub enum StateCommandError {
    /// The approval digest key file could not be loaded.
    #[error(transparent)]
    Key(#[from] ApprovalDigestKeyError),

    /// The resolution was refused or failed.
    #[error(transparent)]
    Resolve(#[from] CoordinatorError),
}

/// Run a `state` action against the persisted state file.
///
/// # Errors
///
/// [`StateCommandError::Key`] if `--approval-digest-key-file` cannot be
/// loaded; [`StateCommandError::Resolve`] if the library refuses (wrong
/// confirmation, unknown or terminal operation, keyed file without its key).
pub fn run(
    action: StateAction,
    limits: OperationLimits,
) -> Result<ResolvedOperationOutput, StateCommandError> {
    let StateAction::Resolve {
        state_file,
        operation_id,
        disposition,
        confirmation,
        approval_digest_key_file,
    } = action;
    let key = approval_digest_key_file
        .as_deref()
        .map(ApprovalDigestKey::load_from_file)
        .transpose()?;
    let disposition = match disposition {
        StateDisposition::Committed => RecoveryDisposition::Committed,
        StateDisposition::Discarded => RecoveryDisposition::Discarded,
    };
    Ok(resolve_persisted_operation_with_key(
        &state_file,
        &operation_id,
        disposition,
        &confirmation,
        limits,
        key.as_deref(),
    )?)
}
