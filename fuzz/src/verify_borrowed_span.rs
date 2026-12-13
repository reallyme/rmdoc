// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason};

pub(crate) fn check_original_span(owner: &[u8], span: &[u8]) -> Result<(), InvariantError> {
    let start = span
        .as_ptr()
        .addr()
        .checked_sub(owner.as_ptr().addr())
        .ok_or(InvariantReason::BytePreservation)?;
    let end = start
        .checked_add(span.len())
        .ok_or(InvariantReason::BytePreservation)?;
    let original = owner
        .get(start..end)
        .ok_or(InvariantReason::BytePreservation)?;
    if original.as_ptr() != span.as_ptr() || original != span {
        return Err(InvariantReason::BytePreservation.into());
    }
    Ok(())
}
