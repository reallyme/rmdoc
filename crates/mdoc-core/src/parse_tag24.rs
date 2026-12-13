// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{
    CborError, ErrorReason as CodecReason, LengthPolicy, Limits, MAX_BYTES, MajorType, TaggedBytes,
    frame_exact, read_header_prefix,
};

use crate::{ErrorReason, ReaderError, Tag24ErrorReason};

const ENCODED_CBOR_TAG: u64 = 24;
const WRAPPER_NODES: usize = 2;
const WRAPPER_DEPTH: usize = 1;

/// Maximum supported received wrapper bytes, inherited from the shared codec.
///
/// Callers may lower this local resource ceiling; it is not an ISO size limit.
pub const MAX_TAG24_ENCODED_BYTES: usize = MAX_BYTES;

/// A borrowed definite tag-24 byte string preserving its complete received bytes.
///
/// Shared codec receipts provide framing; this adapter selects the ISO wrapper
/// shape. Empty or malformed embedded CBOR is opaque here and requires separate
/// model validation. Framing establishes no authenticity, trust or acceptance.
///
/// ISO/IEC 18013-5:2021 9.1.2.5 and the edition-2 DIS 12.3.5 digest full
/// IssuerSignedItemBytes. The encoded and payload spans therefore borrow the
/// received owner rather than reconstructed bytes. The caller owns protection
/// and destruction; this adapter allocates and copies no identifying data.
///
/// The view cannot outlive its protected owner:
/// ```compile_fail
/// use mdoc_core::{ReaderError, SensitiveBytes, Tag24Bytes};
/// fn invalid_lifetime() -> Result<Tag24Bytes<'static>, ReaderError> {
///     let owner = SensitiveBytes::<16>::copy_from_slice(&[0xd8, 24, 0x41, 0])?;
///     Tag24Bytes::parse::<16>(owner.as_slice())
/// }
/// ```
pub struct Tag24Bytes<'a> {
    bytes: TaggedBytes<'a>,
    preferred_headers: bool,
}

impl<'a> Tag24Bytes<'a> {
    /// Frame one complete wrapper within the caller and codec byte ceilings.
    ///
    /// Definite lengths follow 2021 8.1 and DIS 8.3. Wider valid headers
    /// remain untouched. Call `require_preferred_headers` when the selected
    /// profile requires shortest arguments; that check does not inspect payloads.
    ///
    /// # Errors
    /// Returns fixed resource, framing or provider-contract reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(encoded: &'a [u8]) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_TAG24_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let tag = read_header_prefix(encoded).map_err(map_codec_error)?;
        if tag.major_type() != MajorType::Tag || tag.argument() != Some(ENCODED_CBOR_TAG) {
            return Err(Tag24ErrorReason::UnexpectedTag.into());
        }
        let child = encoded
            .get(tag.received_bytes().len()..)
            .ok_or(Tag24ErrorReason::Truncated)?;
        let bytes = read_header_prefix(child).map_err(map_codec_error)?;
        if bytes.major_type() != MajorType::Bytes {
            return Err(Tag24ErrorReason::ExpectedByteString.into());
        }
        // A tag and one byte string are the entire framing shape. Embedded bytes
        // never consume structural budgets here or become a validity assertion.
        let limits = Limits::default()
            .with_input_bytes(ceiling)
            .and_then(|limits| limits.with_byte_string_bytes(ceiling))
            .and_then(|limits| limits.with_nodes(WRAPPER_NODES))
            .and_then(|limits| limits.with_depth(WRAPPER_DEPTH))
            .and_then(|limits| limits.with_entries(0))
            .map_err(map_codec_error)?;
        let frame =
            frame_exact(encoded, limits, LengthPolicy::DefiniteOnly).map_err(map_codec_error)?;
        Ok(Self {
            bytes: frame.tagged_bytes().map_err(map_codec_error)?,
            preferred_headers: tag.has_preferred_argument() == Some(true)
                && bytes.has_preferred_argument() == Some(true),
        })
    }

    /// Borrow the original complete tag, byte-string header and contents.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.bytes.received_bytes()
    }

    /// Borrow opaque received byte-string contents without decoding or copying.
    #[must_use]
    pub const fn as_payload(&self) -> &'a [u8] {
        self.bytes.payload_bytes()
    }

    /// Require shortest arguments in the two wrapper headers without rewriting.
    ///
    /// DIS 8.3 invokes RFC 8949 4.2.1 preferred serialization. This check
    /// covers neither embedded CBOR, its floats/maps, nor the full ISO profile.
    ///
    /// # Errors
    /// Returns `NonPreferredHeader` if either header uses an unnecessarily wide form.
    pub fn require_preferred_headers(&self) -> Result<(), ReaderError> {
        if !self.preferred_headers {
            return Err(Tag24ErrorReason::NonPreferredHeader.into());
        }
        Ok(())
    }
}

impl core::fmt::Debug for Tag24Bytes<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Tag24Bytes(REDACTED)")
    }
}

fn map_codec_error(error: CborError) -> ReaderError {
    match error.reason() {
        CodecReason::EmptyInput | CodecReason::Truncated => Tag24ErrorReason::Truncated.into(),
        CodecReason::ReservedAdditionalInformation => Tag24ErrorReason::ReservedArgument.into(),
        CodecReason::InvalidSimpleValue | CodecReason::UnexpectedBreak => {
            Tag24ErrorReason::InvalidHeader.into()
        }
        CodecReason::InvalidIndefiniteArgument | CodecReason::IndefiniteNotAllowed => {
            Tag24ErrorReason::IndefiniteLength.into()
        }
        CodecReason::TrailingData => Tag24ErrorReason::TrailingData.into(),
        CodecReason::ArithmeticOverflow => ErrorReason::LengthOverflow.into(),
        CodecReason::InputLimit | CodecReason::ByteStringLimit => ErrorReason::InputTooLarge.into(),
        _ => Tag24ErrorReason::ProviderContract.into(),
    }
}
