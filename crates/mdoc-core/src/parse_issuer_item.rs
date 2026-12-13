// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, MajorType};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    BorrowedElementIdentifier, IsoEncodingProfile, IssuerItemErrorReason, ReaderError, Tag24Bytes,
    WireErrorReason,
};

/// Minimum randomizer bytes: 2021 9.1.2.5 and DIS 12.3.5.
pub const MIN_ISSUER_RANDOM_BYTES: usize = 16;
/// Largest ISO digest ID: 2021 9.1.2.4 and DIS 12.3.4 require less than 2^31.
pub const MAX_ISO_DIGEST_ID: u64 = 2_147_483_647;

/// Full wire digest ID, without native-index truncation or implicit duplication.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DigestId {
    value: u64,
}

impl DigestId {
    pub(crate) fn from_iso_value(value: u64) -> Result<Self, ReaderError> {
        let result = Self { value };
        result.ensure_iso_range()?;
        Ok(result)
    }

    /// Explicitly copy the wire integer; the caller owns that scalar copy.
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.value
    }

    /// Check the ISO semantic range separately from lossless wire parsing.
    ///
    /// # Errors
    /// Returns a fixed range reason without truncating or exposing the received ID.
    pub fn ensure_iso_range(&self) -> Result<(), ReaderError> {
        if self.value > MAX_ISO_DIGEST_ID {
            return Err(IssuerItemErrorReason::DigestIdOutOfRange.into());
        }
        Ok(())
    }
}

/// Schema-checked received issuer item, without an authentication or trust claim.
///
/// The complete tag-24 bytes are the hash input specified by 2021 9.1.2.5 and
/// DIS 12.3.5. Every data span borrows its original owner. This view
/// neither re-encodes elementValue nor copies identifiers, randomizers or values.
/// Namespace/MSO digest lookup, entropy/uniqueness, signatures and profile-specific
/// element semantics require separate verification. Random length alone proves
/// none of those properties.
/// This individual schema view retains every uint digest ID. Apply
/// `DigestId::ensure_iso_range` before ISO digest matching; namespace collections
/// additionally enforce that range and namespace-local uniqueness.
///
/// The parsed value cannot escape its protected input:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, IssuerSignedItemBytes, ReaderError, SensitiveBytes};
/// fn invalid_lifetime() -> Result<IssuerSignedItemBytes<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     IssuerSignedItemBytes::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct IssuerSignedItemBytes<'a> {
    wrapper: Tag24Bytes<'a>,
    digest_id: DigestId,
    random: &'a [u8],
    identifier: BorrowedElementIdentifier<'a>,
    value: Item<'a>,
    profile: IsoEncodingProfile,
}

impl<'a> IssuerSignedItemBytes<'a> {
    /// Validate exact wrapper, selected ISO encoding, schema and observable bounds.
    ///
    /// Unknown text fields are RFU only under the DIS 10.3.3 schema;
    /// they remain in the exact encoded bytes and receive generic validation.
    ///
    /// # Errors
    /// Returns fixed wrapper, encoding, schema, identifier or resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let wrapper = Tag24Bytes::parse::<MAX_ENCODED_BYTES>(encoded)?;
        validate_model(encoded, profile, MAX_ENCODED_BYTES)?;
        let model = validate_model(wrapper.as_payload(), profile, MAX_ENCODED_BYTES)?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(IssuerItemErrorReason::ExpectedMap.into());
        }
        let mut digest = None;
        let mut random = None;
        let mut identifier = None;
        let mut value = None;
        let mut children = model.children().map_err(map_codec_error)?;
        while let Some(key) = children.next() {
            let key = key.map_err(map_codec_error)?;
            let name = key
                .frame()
                .as_text()
                .map_err(|_| IssuerItemErrorReason::ExpectedTextKey)?;
            let field = children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match name {
                "digestID" => digest = Some(field),
                "random" => random = Some(field),
                "elementIdentifier" => identifier = Some(field),
                "elementValue" => value = Some(field),
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(IssuerItemErrorReason::UnexpectedField.into()),
            }
        }
        let digest = digest.ok_or(IssuerItemErrorReason::MissingDigestId)?;
        if digest.frame().header().major_type() != MajorType::Unsigned {
            return Err(IssuerItemErrorReason::InvalidDigestId.into());
        }
        let integer = digest.frame().integer().map_err(map_codec_error)?;
        let random = random.ok_or(IssuerItemErrorReason::MissingRandom)?;
        let random = random
            .frame()
            .as_bytes()
            .map_err(|_| IssuerItemErrorReason::InvalidRandom)?;
        if random.len() < MIN_ISSUER_RANDOM_BYTES {
            return Err(IssuerItemErrorReason::RandomTooShort.into());
        }
        let identifier = identifier.ok_or(IssuerItemErrorReason::MissingIdentifier)?;
        let identifier = identifier
            .frame()
            .as_text()
            .map_err(|_| IssuerItemErrorReason::InvalidIdentifier)?;
        Ok(Self {
            wrapper,
            digest_id: DigestId {
                value: integer.argument(),
            },
            random,
            identifier: BorrowedElementIdentifier::new(identifier)?,
            value: value.ok_or(IssuerItemErrorReason::MissingValue)?,
            profile,
        })
    }

    /// Borrow the complete original hash input, including both wrapper headers.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }

    /// Borrow the exact embedded issuer-item map encoding.
    #[must_use]
    pub const fn as_payload(&self) -> &'a [u8] {
        self.wrapper.as_payload()
    }

    /// Borrow the protected full-range digest ID.
    #[must_use]
    pub const fn digest_id(&self) -> &DigestId {
        &self.digest_id
    }

    /// Borrow the received randomizer; length does not prove entropy or uniqueness.
    #[must_use]
    pub const fn random(&self) -> &'a [u8] {
        self.random
    }

    /// Borrow the exact typed element identifier without normalization.
    #[must_use]
    pub const fn element_identifier(&self) -> &BorrowedElementIdentifier<'a> {
        &self.identifier
    }

    /// Borrow the complete element-value item, including any tag and original order.
    #[must_use]
    pub const fn element_value_cbor(&self) -> &'a [u8] {
        self.value.frame().received_bytes()
    }

    /// Return the explicitly checked encoding target, without negotiation claims.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}

impl core::fmt::Debug for IssuerSignedItemBytes<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IssuerSignedItemBytes(REDACTED)")
    }
}
