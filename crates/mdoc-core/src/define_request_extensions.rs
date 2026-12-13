// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    ErrorReason, IsoEncodingProfile, ReaderError, RequestInfoErrorReason as Reason,
    validate_iso_value,
};
use codec_cbor::general::Item;
use zeroize::ZeroizeOnDrop;

/// Local count cap per application extension map, not an ISO limit.
pub const MAX_REQUEST_EXTENSIONS: usize = 16;
/// Local extension-key UTF8 budget; empty text keys remain permitted by CDDL.
pub const MAX_REQUEST_EXTENSION_KEY_BYTES: usize = 256;
/// Local complete encoded-value budget, not an ISO limit.
pub const MAX_REQUEST_EXTENSION_VALUE_BYTES: usize = 65_536;
/// Local combined encoded-value budget per extension map.
pub const MAX_REQUEST_EXTENSION_TOTAL_BYTES: usize = 262_144;

/// A validated opaque Ext value borrowed from its actual protected input owner.
/// This is application metadata, never a substitute for a standard semantic field.
pub struct RequestExtension<'a> {
    key: &'a str,
    item: Item<'a>,
    profile: IsoEncodingProfile,
}
impl ZeroizeOnDrop for RequestExtension<'_> {}
impl<'a> RequestExtension<'a> {
    /// Validate through the shared codec and selected ISO rules, preserving bytes.
    /// The caller retains protection/destruction of key and encoded-value storage.
    /// # Errors
    /// Return fixed key, encoding or resource reasons without input data.
    pub fn new(
        key: &'a str,
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if key.len() > MAX_REQUEST_EXTENSION_KEY_BYTES {
            return Err(Reason::ExtensionKeyLength.into());
        }
        let item = validate_iso_value::<MAX_REQUEST_EXTENSION_VALUE_BYTES>(encoded, profile)?;
        Ok(Self { key, item, profile })
    }
    /// Borrow the exact text map key without case folding or normalization.
    #[must_use]
    pub const fn key(&self) -> &'a str {
        self.key
    }
    /// Borrow the entire original encoded Ext value.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.item.frame().received_bytes()
    }
    pub(crate) const fn item(&self) -> &Item<'a> {
        &self.item
    }
}
impl core::fmt::Debug for RequestExtension<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RequestExtension(REDACTED)")
    }
}

/// Bounded unique application extension entries under one explicit wire profile.
/// Empty maps are retained:2021 requestInfo permits them, whereas the draft's
/// enclosing map must independently contain at least one known or extension key.
pub struct RequestExtensions<'a> {
    entries: &'a [RequestExtension<'a>],
    profile: IsoEncodingProfile,
}
impl ZeroizeOnDrop for RequestExtensions<'_> {}
impl<'a> RequestExtensions<'a> {
    /// Bound aggregate work without copying keys/values or accepting duplicate keys.
    /// # Errors
    /// Return fixed duplicate, profile, local-limit or arithmetic reasons.
    pub fn new(
        entries: &'a [RequestExtension<'a>],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        if entries.len() > MAX_REQUEST_EXTENSIONS {
            return Err(Reason::ResourceLimit.into());
        }
        let mut total = 0usize;
        for (index, entry) in entries.iter().enumerate() {
            if entry.profile != profile {
                return Err(Reason::ProfileMismatch.into());
            }
            if entries
                .iter()
                .take(index)
                .any(|previous| previous.key == entry.key)
            {
                return Err(Reason::DuplicateExtensionKey.into());
            }
            total = total
                .checked_add(entry.as_encoded().len())
                .ok_or(ErrorReason::LengthOverflow)?;
            if total > MAX_REQUEST_EXTENSION_TOTAL_BYTES {
                return Err(Reason::ResourceLimit.into());
            }
        }
        Ok(Self { entries, profile })
    }
    /// Borrow validated entries in their original order.
    #[must_use]
    pub const fn entries(&self) -> &'a [RequestExtension<'a>] {
        self.entries
    }
    pub(crate) fn check(
        &self,
        expected: IsoEncodingProfile,
        reserved: &[&str],
    ) -> Result<(), ReaderError> {
        if self.profile != expected {
            return Err(Reason::ProfileMismatch.into());
        }
        if self
            .entries
            .iter()
            .any(|entry| reserved.contains(&entry.key))
        {
            return Err(Reason::ReservedExtensionKey.into());
        }
        Ok(())
    }
}
impl core::fmt::Debug for RequestExtensions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RequestExtensions(REDACTED)")
    }
}
