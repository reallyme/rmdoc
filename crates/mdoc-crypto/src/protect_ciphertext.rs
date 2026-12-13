// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_aes256_gcm::CiphertextWithTag;
use mdoc_core::SensitiveBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, CryptoErrorReason, GCM_TAG_BYTES, MAX_CIPHERTEXT_BYTES};

/// Clears the allocation required by the provider's owned ciphertext API.
pub(crate) struct ProtectedCiphertext {
    inner: Option<CiphertextWithTag>,
}

impl ProtectedCiphertext {
    pub(crate) fn copy_from_slice(input: &[u8]) -> Result<Self, CryptoError> {
        if input.len() < GCM_TAG_BYTES {
            return Err(CryptoErrorReason::InvalidCiphertextLength.into());
        }
        if input.len() > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoErrorReason::InputTooLarge.into());
        }
        let owned = SensitiveBytes::<MAX_CIPHERTEXT_BYTES>::copy_from_slice(input)
            .map_err(|_| CryptoError::new(CryptoErrorReason::AllocationFailed))?;
        let mut protected = owned.into_zeroizing();
        // The pinned container's only rejection is the tag-length check above.
        // Move its allocation into a clearing guard immediately after import.
        let ciphertext = CiphertextWithTag::from_vec(core::mem::take(&mut *protected))
            .map_err(|_| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))?;
        Ok(Self {
            inner: Some(ciphertext),
        })
    }

    pub(crate) fn get(&self) -> Result<&CiphertextWithTag, CryptoError> {
        self.inner
            .as_ref()
            .ok_or_else(|| CryptoError::new(CryptoErrorReason::InvalidProviderOutput))
    }
}

impl Drop for ProtectedCiphertext {
    fn drop(&mut self) {
        if let Some(ciphertext) = self.inner.take() {
            let _cleared_on_drop = Zeroizing::new(ciphertext.into_vec());
        }
    }
}

// The destructor takes back the allocation and wipes it before deallocation on
// both authentication success and failure. No mutable reference escapes it.
impl ZeroizeOnDrop for ProtectedCiphertext {}
