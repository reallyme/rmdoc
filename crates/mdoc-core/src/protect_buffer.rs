// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ErrorReason, ReaderError};

/// An owned input with a local byte limit and destruction-time zeroization.
///
/// `MAX_BYTES` bounds the logical input length, not allocator bookkeeping or
/// total process memory. Borrowed views cannot outlive this owner. Copies made
/// by a caller or by a foreign runtime remain that caller's responsibility.
/// Debug formatting deliberately reveals neither contents nor length.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SensitiveBytes<const MAX_BYTES: usize> {
    bytes: Zeroizing<Vec<u8>>,
}

impl<const MAX_BYTES: usize> SensitiveBytes<MAX_BYTES> {
    /// Copy input into protected storage after checking its local byte limit.
    ///
    /// # Errors
    /// Returns [`ErrorReason::InputTooLarge`] before allocation for oversized
    /// input, or [`ErrorReason::AllocationFailed`] if reservation fails.
    pub fn copy_from_slice(input: &[u8]) -> Result<Self, ReaderError> {
        if input.len() > MAX_BYTES {
            return Err(ErrorReason::InputTooLarge.into());
        }

        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| ReaderError::new(ErrorReason::AllocationFailed))?;
        // Reserve while the buffer is empty so extending cannot reallocate and
        // leave an earlier sensitive allocation outside the protected owner.
        bytes.extend_from_slice(input);
        Ok(Self { bytes })
    }

    /// Borrow exact input bytes without parsing or canonicalizing them.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Return the logical input length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return whether the input contains no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Borrow a range using an offset and length checked before slicing.
    ///
    /// # Errors
    /// Returns [`ErrorReason::LengthOverflow`] for unrepresentable endpoints or
    /// [`ErrorReason::InvalidByteRange`] for ranges outside the input.
    pub fn range(&self, offset: usize, length: usize) -> Result<&[u8], ReaderError> {
        let end = offset
            .checked_add(length)
            .ok_or(ErrorReason::LengthOverflow)?;
        self.bytes
            .get(offset..end)
            .ok_or_else(|| ReaderError::new(ErrorReason::InvalidByteRange))
    }

    /// Take an already protected allocation without copying its contents.
    ///
    /// The limit covers logical input length. Excess capacity remains owned and
    /// is cleared with the allocation; callers own their process memory budget.
    ///
    /// # Errors
    /// Returns [`ErrorReason::InputTooLarge`] for oversized input. Rejected
    /// ownership is still zeroized when the input guard is dropped.
    pub fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Result<Self, ReaderError> {
        if bytes.len() > MAX_BYTES {
            return Err(ErrorReason::InputTooLarge.into());
        }
        Ok(Self { bytes })
    }

    /// Transfer the protected allocation without copying or exposing raw ownership.
    #[must_use]
    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        core::mem::take(&mut self.bytes)
    }
}

impl<const MAX_BYTES: usize> fmt::Debug for SensitiveBytes<MAX_BYTES> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitiveBytes(<redacted>)")
    }
}
