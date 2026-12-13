// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{BatchAcceptanceErrorReason, MdlErrorReason, ProfileError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// Whole-batch semantic comparison budget, separate from each wire model's caps.
// This is local resource policy, not an ISO limit.
const MAX_BATCH_COMPARISONS: usize = 8_388_608;
pub(crate) struct Work(usize);
impl Work {
    pub(crate) const fn new() -> Self {
        Self(0)
    }
    pub(crate) fn charge(&mut self, count: usize) -> Result<(), ProfileError> {
        self.0 = self
            .0
            .checked_add(count)
            .ok_or(MdlErrorReason::LengthOverflow)?;
        if self.0 > MAX_BATCH_COMPARISONS {
            return Err(BatchAcceptanceErrorReason::ResourceLimit.into());
        }
        Ok(())
    }
}
pub(crate) fn count(value: usize) -> Result<u32, ProfileError> {
    u32::try_from(value).map_err(|_| MdlErrorReason::LengthOverflow.into())
}
pub(crate) fn increment(value: &mut u32) -> Result<(), ProfileError> {
    *value = value.checked_add(1).ok_or(MdlErrorReason::LengthOverflow)?;
    Ok(())
}
pub(crate) fn reserved<T: Zeroize>(count: usize) -> Result<Zeroizing<Vec<T>>, ProfileError> {
    let mut values = Zeroizing::new(Vec::new());
    values
        .try_reserve_exact(count)
        .map_err(|_| MdlErrorReason::AllocationFailed)?;
    Ok(values)
}
// Work accounting copies no claim values or identifiers.
impl Drop for Work {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for Work {}
