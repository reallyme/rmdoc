// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason as Reason, MAX_FUZZ_INPUT_BYTES};
use mdoc_mdl::TrustedDeploymentSnapshot;
use ssi_trust::TrustSourceEvidence;

/// Check deterministic bounded generated provisioning without adopting authority.
/// Accepted bytes are still synthetic trusted-channel inputs, never proof of trust.
/// # Errors
/// Returns a fixed invariant if identical input has inconsistent disposition.
pub fn exercise_deployment(input: &[u8]) -> Result<bool, InvariantError> {
    if input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(false);
    }
    let expected = TrustSourceEvidence {
        source_id: [1; 32],
        snapshot_id: [2; 32],
    };
    let first = TrustedDeploymentSnapshot::decode_from_trusted_source(input, expected);
    let second = TrustedDeploymentSnapshot::decode_from_trusted_source(input, expected);
    match (first, second) {
        (Ok(_), Ok(_)) => Ok(true),
        (Err(first), Err(second)) if first.reason() == second.reason() => Ok(false),
        _ => Err(Reason::RejectionReason.into()),
    }
}
