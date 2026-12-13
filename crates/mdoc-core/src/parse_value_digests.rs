// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, MajorType};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BorrowedNamespace, ErrorReason, IsoEncodingProfile, MsoDigestAlgorithm, MsoDigestNamespace,
    MsoDigestNamespaces, ReaderError, ValueDigestsErrorReason, WireErrorReason,
};

/// Local encoded MSO digest-map cap, not an ISO limit.
pub const MAX_VALUE_DIGESTS_ENCODED_BYTES: usize = 65_536;
/// Local namespace count cap, not an ISO limit.
pub const MAX_VALUE_DIGEST_NAMESPACES: usize = 32;
/// Local digest count cap per namespace, not an ISO limit.
pub const MAX_VALUE_DIGESTS_PER_NAMESPACE: usize = 64;
/// Local aggregate digest count cap, not an ISO limit.
pub const MAX_VALUE_DIGESTS: usize = 256;

/// Exact parsed MSO ValueDigests component, without issuer-authentication evidence.
///
/// 2021 9.1.2.4-9.1.2.5 / DIS 12.3.4-12.3.5 identify fingerprints
/// by namespace and ISO-range ID. Every entry uses one selected algorithm.
/// Shared codec receipts validate CBOR; this type adds ISO shape/range/length
/// policy and preserves original order and fingerprint spans without copying.
///
/// The map cannot escape its protected input owner:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, MsoDigestAlgorithm, ReaderError, SensitiveBytes, ValueDigests,
/// };
/// fn invalid_map() -> Result<ValueDigests<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     ValueDigests::parse::<1024>(
///         owner.as_slice(),
///         MsoDigestAlgorithm::Sha256,
///         IsoEncodingProfile::Iso2021,
///     )
/// }
/// ```
pub struct ValueDigests<'a> {
    model: Item<'a>,
    algorithm: MsoDigestAlgorithm,
    profile: IsoEncodingProfile,
    namespace_count: usize,
    digest_count: usize,
}

impl<'a> ValueDigests<'a> {
    /// Check every namespace, ID and fingerprint before exposing lookup.
    ///
    /// Unused MSO entries remain valid; selective disclosure does not require
    /// returning every entry. The caller must bind this component and algorithm
    /// to the same issuer-authenticated MSO before accepting issuer data.
    ///
    /// # Errors
    /// Returns fixed CBOR, shape, range, length, identifier or local-limit reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        algorithm: MsoDigestAlgorithm,
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_VALUE_DIGESTS_ENCODED_BYTES),
        )?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(ValueDigestsErrorReason::ExpectedMap.into());
        }
        let count = usize::try_from(header.argument().ok_or(WireErrorReason::ProviderContract)?)
            .map_err(|_| ValueDigestsErrorReason::TooManyNamespaces)?;
        if count == 0 {
            return Err(ValueDigestsErrorReason::EmptyNamespaces.into());
        }
        if count > MAX_VALUE_DIGEST_NAMESPACES {
            return Err(ValueDigestsErrorReason::TooManyNamespaces.into());
        }
        let mut result = Self {
            model,
            algorithm,
            profile,
            namespace_count: count,
            digest_count: 0,
        };
        for namespace in result.namespaces()? {
            let namespace = namespace?;
            if namespace.digest_count() == 0 {
                return Err(ValueDigestsErrorReason::EmptyDigestMap.into());
            }
            if namespace.digest_count() > MAX_VALUE_DIGESTS_PER_NAMESPACE {
                return Err(ValueDigestsErrorReason::TooManyDigests.into());
            }
            result.digest_count = result
                .digest_count
                .checked_add(namespace.digest_count())
                .ok_or(ErrorReason::LengthOverflow)?;
            if result.digest_count > MAX_VALUE_DIGESTS {
                return Err(ValueDigestsErrorReason::TooManyTotalDigests.into());
            }
            for entry in namespace.entries()? {
                entry?;
            }
        }
        Ok(result)
    }
    /// Borrow the exact original map, including its received key order.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }
    /// Return the selected and length-checked wire algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> MsoDigestAlgorithm {
        self.algorithm
    }
    /// Return the explicitly selected input encoding target.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }
    /// Return the checked namespace count.
    #[must_use]
    pub const fn namespace_count(&self) -> usize {
        self.namespace_count
    }
    /// Return the checked aggregate digest count.
    #[must_use]
    pub const fn digest_count(&self) -> usize {
        self.digest_count
    }
    /// Iterate namespaces in received order without allocating an identity index.
    ///
    /// # Errors
    /// Returns fixed provider/schema reasons for unavailable receipts.
    pub fn namespaces(&self) -> Result<MsoDigestNamespaces<'a>, ReaderError> {
        Ok(MsoDigestNamespaces {
            fields: self.model.children().map_err(map_codec_error)?,
            algorithm: self.algorithm,
        })
    }
    /// Find an exact namespace without copying its identifying text or falling back.
    ///
    /// # Errors
    /// Returns fixed provider/schema reasons without exposing the search key.
    pub fn find_namespace(
        &self,
        name: &BorrowedNamespace<'_>,
    ) -> Result<Option<MsoDigestNamespace<'a>>, ReaderError> {
        for namespace in self.namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == name.as_str() {
                return Ok(Some(namespace));
            }
        }
        Ok(None)
    }
}

impl core::fmt::Debug for ValueDigests<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ValueDigests(REDACTED)")
    }
}
