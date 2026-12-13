// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, ItemChildren, MajorType};
use zeroize::ZeroizeOnDrop;

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    BorrowedNamespace, DigestId, MsoDigestAlgorithm, ReaderError, ValueDigestsErrorReason,
    WireErrorReason,
};

/// Checked MSO digest ID and borrowed fingerprint, without issuer authentication.
///
/// An entry cannot outlive its protected received bytes:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, MsoDigestAlgorithm, MsoDigestEntry, Namespace, ReaderError,
///     SensitiveBytes, ValueDigests, ValueDigestsErrorReason,
/// };
/// fn invalid_entry() -> Result<Option<MsoDigestEntry<'static>>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     let map = ValueDigests::parse::<1024>(
///         owner.as_slice(),
///         MsoDigestAlgorithm::Sha256,
///         IsoEncodingProfile::Iso2021,
///     )?;
///     let ns = map
///         .find_namespace(&Namespace::new("n")?.as_borrowed())?
///         .ok_or(ValueDigestsErrorReason::EmptyNamespaces)?;
///     ns.entries()?.next().transpose()
/// }
/// ```
pub struct MsoDigestEntry<'a> {
    id: DigestId,
    encoded: Item<'a>,
    bytes: &'a [u8],
    algorithm: MsoDigestAlgorithm,
}

// DigestId and the shared scalar receipt metadata clear on drop. Fingerprint
// bytes remain in their original protected owner and are not copied here.
impl ZeroizeOnDrop for MsoDigestEntry<'_> {}

impl<'a> MsoDigestEntry<'a> {
    /// Borrow the protected namespace-local ID.
    #[must_use]
    pub const fn digest_id(&self) -> &DigestId {
        &self.id
    }
    /// Borrow the exact received fingerprint contents.
    #[must_use]
    pub const fn digest_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Borrow the complete original fingerprint byte-string encoding.
    #[must_use]
    pub fn as_encoded_digest(&self) -> &'a [u8] {
        self.encoded.frame().received_bytes()
    }
    /// Return the selected and length-checked wire algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> MsoDigestAlgorithm {
        self.algorithm
    }
}

/// One checked namespace and its original nonempty digest-ID map.
pub struct MsoDigestNamespace<'a> {
    pub(crate) name: BorrowedNamespace<'a>,
    pub(crate) map: Item<'a>,
    pub(crate) count: usize,
    pub(crate) algorithm: MsoDigestAlgorithm,
}

impl<'a> MsoDigestNamespace<'a> {
    /// Borrow the exact namespace text.
    #[must_use]
    pub const fn name(&self) -> &BorrowedNamespace<'a> {
        &self.name
    }
    /// Borrow the complete original digest-ID map encoding.
    #[must_use]
    pub fn as_encoded_digests(&self) -> &'a [u8] {
        self.map.frame().received_bytes()
    }
    /// Return the checked digest count.
    #[must_use]
    pub const fn digest_count(&self) -> usize {
        self.count
    }
    /// Iterate checked entries in received order without copying fingerprints.
    ///
    /// # Errors
    /// Returns fixed provider/schema failures for unavailable receipts.
    pub fn entries(&self) -> Result<MsoDigestEntries<'a>, ReaderError> {
        Ok(MsoDigestEntries {
            fields: self.map.children().map_err(map_codec_error)?,
            algorithm: self.algorithm,
        })
    }
    /// Look up one ISO-range ID within this exact namespace only.
    ///
    /// # Errors
    /// Returns fixed range or provider/schema failures without fingerprint data.
    pub fn find_digest(&self, id: &DigestId) -> Result<Option<MsoDigestEntry<'a>>, ReaderError> {
        id.ensure_iso_range()
            .map_err(|_| ValueDigestsErrorReason::DigestIdOutOfRange)?;
        for entry in self.entries()? {
            let entry = entry?;
            if entry.digest_id().value() == id.value() {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Fallible original-order digest entries borrowing their protected input.
pub struct MsoDigestEntries<'a> {
    fields: ItemChildren<'a>,
    algorithm: MsoDigestAlgorithm,
}

impl<'a> Iterator for MsoDigestEntries<'a> {
    type Item = Result<MsoDigestEntry<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.fields.next().map(|key| {
            let key = key.map_err(map_codec_error)?;
            if key.frame().header().major_type() != MajorType::Unsigned {
                return Err(ValueDigestsErrorReason::InvalidDigestId.into());
            }
            let integer = key.frame().integer().map_err(map_codec_error)?;
            let id = DigestId::from_iso_value(integer.argument())
                .map_err(|_| ValueDigestsErrorReason::DigestIdOutOfRange)?;
            let encoded = self
                .fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let bytes = encoded
                .frame()
                .as_bytes()
                .map_err(|_| ValueDigestsErrorReason::InvalidDigestValue)?;
            if bytes.len() != self.algorithm.output_bytes() {
                return Err(ValueDigestsErrorReason::InvalidDigestLength.into());
            }
            Ok(MsoDigestEntry {
                id,
                encoded,
                bytes,
                algorithm: self.algorithm,
            })
        })
    }
}

/// Fallible original-order digest namespaces borrowing their protected input.
pub struct MsoDigestNamespaces<'a> {
    pub(crate) fields: ItemChildren<'a>,
    pub(crate) algorithm: MsoDigestAlgorithm,
}

impl<'a> Iterator for MsoDigestNamespaces<'a> {
    type Item = Result<MsoDigestNamespace<'a>, ReaderError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.fields.next().map(|key| {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| ValueDigestsErrorReason::ExpectedNamespaceText)?;
            let map = self
                .fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            let header = map.frame().header();
            if header.major_type() != MajorType::Map {
                return Err(ValueDigestsErrorReason::ExpectedDigestMap.into());
            }
            let count =
                usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
                    .map_err(|_| ValueDigestsErrorReason::TooManyDigests)?;
            Ok(MsoDigestNamespace {
                name: BorrowedNamespace::new(name)?,
                map,
                count,
                algorithm: self.algorithm,
            })
        })
    }
}

impl core::fmt::Debug for MsoDigestEntry<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MsoDigestEntry(REDACTED)")
    }
}
impl core::fmt::Debug for MsoDigestNamespace<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MsoDigestNamespace(REDACTED)")
    }
}
