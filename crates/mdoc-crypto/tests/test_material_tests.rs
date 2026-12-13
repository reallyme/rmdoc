// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected-key ownership, construction, and error redaction regressions.

use mdoc_crypto::{
    Aes256Key, CryptoError, CryptoErrorReason, GcmNonce, HkdfInput, MAX_HKDF_INPUT_BYTES,
    MAX_SECRET_BYTES, SecretBytes,
};
use secrecy::ExposeSecret;
use static_assertions::{assert_impl_all, assert_not_impl_any};
use zeroize::ZeroizeOnDrop;

const OVER_MAX_SECRET_BYTES: usize = 8161;

assert_impl_all!(SecretBytes<32>: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(Aes256Key: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(HkdfInput: ZeroizeOnDrop, Send, Sync);
assert_impl_all!(GcmNonce: ZeroizeOnDrop, Send, Sync);
assert_not_impl_any!(SecretBytes<32>: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(Aes256Key: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(HkdfInput: Clone, Copy, core::fmt::Debug, core::fmt::Display);
assert_not_impl_any!(GcmNonce: Clone, Copy, core::fmt::Debug, core::fmt::Display);

#[test]
fn key_role_assignment_preserves_the_protected_allocation() -> Result<(), CryptoError> {
    let material = SecretBytes::<32>::from_slice(&[7; 32])?;
    let address = material.expose_secret().as_ptr();
    let key = Aes256Key::from_derived(material);
    assert_eq!(key.expose_secret(), &[7; 32]);
    assert_eq!(key.expose_secret().as_ptr(), address);
    Ok(())
}

#[test]
fn secret_import_rejects_mismatch_empty_and_excessive_lengths() -> Result<(), CryptoError> {
    for error in [
        SecretBytes::<0>::from_slice(&[]).err(),
        SecretBytes::<32>::from_slice(&[1; 31]).err(),
        SecretBytes::<32>::from_slice(&[1; 33]).err(),
        Aes256Key::from_slice(&[]).err(),
    ] {
        assert_eq!(
            error.map(CryptoError::reason),
            Some(CryptoErrorReason::InvalidSecretLength)
        );
    }
    let excessive = MAX_SECRET_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    let input = vec![0; excessive];
    assert_eq!(
        SecretBytes::<OVER_MAX_SECRET_BYTES>::from_slice(&input)
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::InvalidSecretLength)
    );
    Ok(())
}

#[test]
fn input_material_has_an_explicit_nonempty_local_limit() -> Result<(), CryptoError> {
    assert_eq!(
        HkdfInput::from_slice(&[]).err().map(CryptoError::reason),
        Some(CryptoErrorReason::InvalidSecretLength)
    );
    let exact = vec![42; MAX_HKDF_INPUT_BYTES];
    assert_eq!(HkdfInput::from_slice(&exact)?.expose_secret(), exact);
    let excessive = MAX_HKDF_INPUT_BYTES
        .checked_add(1)
        .ok_or(CryptoErrorReason::LengthOverflow)?;
    assert_eq!(
        HkdfInput::from_slice(&vec![42; excessive])
            .err()
            .map(CryptoError::reason),
        Some(CryptoErrorReason::InvalidSecretLength)
    );
    Ok(())
}

#[test]
fn nonce_length_is_checked_without_claiming_uniqueness() -> Result<(), CryptoError> {
    assert_eq!(GcmNonce::from_slice(&[8; 12])?.as_bytes(), &[8; 12]);
    for input in [&[][..], &[0; 11][..], &[0; 13][..]] {
        assert_eq!(
            GcmNonce::from_slice(input).err().map(CryptoError::reason),
            Some(CryptoErrorReason::InvalidNonceLength)
        );
    }
    Ok(())
}

#[test]
fn errors_are_fixed_stack_values_without_dependency_sources() {
    use std::error::Error;

    assert_eq!(
        core::mem::size_of::<CryptoError>(),
        core::mem::size_of::<CryptoErrorReason>()
    );
    let reasons = [
        CryptoErrorReason::InvalidSecretLength,
        CryptoErrorReason::InvalidNonceLength,
        CryptoErrorReason::InvalidOutputLength,
        CryptoErrorReason::InputTooLarge,
        CryptoErrorReason::LengthOverflow,
        CryptoErrorReason::AllocationFailed,
        CryptoErrorReason::InvalidCiphertextLength,
        CryptoErrorReason::KeyDerivationFailed,
        CryptoErrorReason::EncryptionFailed,
        CryptoErrorReason::AuthenticationFailed,
        CryptoErrorReason::InvalidProviderOutput,
        CryptoErrorReason::EntropyUnavailable,
        CryptoErrorReason::KeyGenerationExhausted,
        CryptoErrorReason::KeyGenerationFailed,
        CryptoErrorReason::InvalidPublicKeyEncoding,
        CryptoErrorReason::InvalidPublicKey,
        CryptoErrorReason::KeyAgreementFailed,
        CryptoErrorReason::Mac0(mdoc_crypto::Mac0ErrorReason::AuthenticationFailed),
        CryptoErrorReason::InvalidDigestLength,
        CryptoErrorReason::DigestAlgorithmMismatch,
        CryptoErrorReason::DigestMismatch,
        CryptoErrorReason::DigestFailed,
    ];
    for reason in reasons {
        let error = CryptoError::new(reason);
        assert_eq!(error.reason(), reason);
        assert!(error.source().is_none());
        assert!(!error.to_string().contains("synthetic-secret"));
    }
}
