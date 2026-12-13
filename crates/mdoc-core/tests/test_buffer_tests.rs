// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ownership, range, redaction, and typed-error boundary regressions.

use mdoc_core::{ErrorReason, ReaderError, SensitiveBytes};
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

assert_impl_all!(SensitiveBytes<64>: Zeroize, ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(SensitiveBytes<64>: Clone, Copy);

#[test]
fn preserves_input_and_accepts_exact_and_empty_limits() -> Result<(), ReaderError> {
    let input = SensitiveBytes::<4>::copy_from_slice(&[0, 255, 1, 2])?;
    assert_eq!(input.as_slice(), &[0, 255, 1, 2]);
    assert_eq!(input.len(), 4);
    assert!(!input.is_empty());

    let empty = SensitiveBytes::<0>::copy_from_slice(&[])?;
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    Ok(())
}

#[test]
fn oversized_input_has_a_stable_reason() {
    for result in [
        SensitiveBytes::<0>::copy_from_slice(&[1]).map(|_| ()),
        SensitiveBytes::<2>::copy_from_slice(&[1, 2, 3]).map(|_| ()),
    ] {
        assert_eq!(
            result.err().map(ReaderError::reason),
            Some(ErrorReason::InputTooLarge)
        );
    }
}

#[test]
fn borrowed_ranges_check_endpoints_before_slicing() -> Result<(), ReaderError> {
    let input = SensitiveBytes::<4>::copy_from_slice(&[10, 20, 30, 40])?;
    assert_eq!(input.range(0, 4)?, input.as_slice());
    assert_eq!(input.range(1, 2)?, &[20, 30]);
    assert!(input.range(0, 0)?.is_empty());
    assert!(input.range(4, 0)?.is_empty());

    for (offset, length, reason) in [
        (4, 1, ErrorReason::InvalidByteRange),
        (5, 0, ErrorReason::InvalidByteRange),
        (2, 3, ErrorReason::InvalidByteRange),
        (usize::MAX, 1, ErrorReason::LengthOverflow),
        (1, usize::MAX, ErrorReason::LengthOverflow),
        (usize::MAX, 0, ErrorReason::InvalidByteRange),
    ] {
        assert_eq!(
            input.range(offset, length).err().map(ReaderError::reason),
            Some(reason)
        );
    }
    Ok(())
}

#[test]
fn clearing_an_owner_removes_its_logical_content() -> Result<(), ReaderError> {
    let mut input = SensitiveBytes::<32>::copy_from_slice(b"synthetic identity")?;
    input.zeroize();
    assert!(input.is_empty());
    assert_eq!(
        input.range(0, 1).err().map(ReaderError::reason),
        Some(ErrorReason::InvalidByteRange)
    );
    Ok(())
}

#[test]
fn debug_output_reveals_neither_input_nor_length() -> Result<(), ReaderError> {
    let input = SensitiveBytes::<32>::copy_from_slice(b"synthetic identity")?;
    let empty = SensitiveBytes::<32>::copy_from_slice(&[])?;
    assert_eq!(format!("{input:?}"), "SensitiveBytes(<redacted>)");
    assert_eq!(format!("{input:?}"), format!("{empty:?}"));
    Ok(())
}

#[test]
fn protected_allocation_transfers_without_copying() -> Result<(), ReaderError> {
    let original = Zeroizing::new(vec![1, 2, 3, 4]);
    let address = original.as_ptr();
    let owner = SensitiveBytes::<4>::from_zeroizing(original)?;
    assert_eq!(owner.as_slice().as_ptr(), address);
    let transferred = owner.into_zeroizing();
    assert_eq!(transferred.as_ptr(), address);
    assert_eq!(transferred.as_slice(), &[1, 2, 3, 4]);
    Ok(())
}

#[test]
fn protected_import_checks_limits_and_permits_empty_ownership() -> Result<(), ReaderError> {
    let oversized = Zeroizing::new(vec![1, 2, 3]);
    assert_eq!(
        SensitiveBytes::<2>::from_zeroizing(oversized)
            .err()
            .map(ReaderError::reason),
        Some(ErrorReason::InputTooLarge)
    );
    let empty = SensitiveBytes::<0>::from_zeroizing(Zeroizing::new(Vec::new()))?;
    assert!(empty.into_zeroizing().is_empty());
    Ok(())
}

#[test]
fn errors_are_stack_values_with_fixed_non_sensitive_messages() {
    assert_eq!(
        core::mem::size_of::<ReaderError>(),
        core::mem::size_of::<ErrorReason>()
    );
    let cases = [
        (
            ErrorReason::InputTooLarge,
            "reader input exceeds its byte limit",
        ),
        (
            ErrorReason::AllocationFailed,
            "reader input allocation failed",
        ),
        (ErrorReason::LengthOverflow, "reader byte length overflow"),
        (ErrorReason::InvalidByteRange, "invalid reader byte range"),
        (
            ErrorReason::InvalidBase64Url,
            "invalid reader base64url input",
        ),
        (ErrorReason::EmptyIdentifier, "empty reader identifier"),
        (
            ErrorReason::IdentifierTooLong,
            "reader identifier exceeds its byte limit",
        ),
    ];
    for (reason, message) in cases {
        let error = ReaderError::new(reason);
        assert_eq!(error.reason(), reason);
        assert_eq!(error.to_string(), message);
    }
}
