// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{IsoEncodingProfile, ReaderError, ResponseErrorReason};
use codec_cbor::general::{Integer, Item, MajorType};
use zeroize::ZeroizeOnDrop;

const MAX_ENCODED_CODE_BYTES: usize = 9;

/// Data-handling code class, distinct from response status and verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataHandlingErrorKind {
    /// The peer reports that data was not returned without giving a reason.
    NotReturned,
    /// Positive integers have no defined meaning in the supported profiles.
    Reserved,
    /// Negative integers may have an application-specific meaning.
    ApplicationSpecific,
}

/// Exact peer-reported data-handling code with a protected full-domain integer.
///
/// 2021 table 9 / DIS table 4 distinguish zero, positive and negative
/// codes. Code zero is not response status zero or proof of successful validation.
/// The shared Integer clears its cached scalar on drop; encoded bytes remain
/// borrowed from their protected owner. No signed-native narrowing is performed.
///
/// The code cannot outlive its protected encoded owner:
/// ```compile_fail
/// use mdoc_core::{DataHandlingErrorCode, IsoEncodingProfile, ReaderError, SensitiveBytes};
/// fn invalid_code() -> Result<DataHandlingErrorCode<'static>, ReaderError> {
///     let owner = SensitiveBytes::<9>::copy_from_slice(&[0])?;
///     DataHandlingErrorCode::parse::<9>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct DataHandlingErrorCode<'a> {
    encoded: &'a [u8],
    integer: Integer,
}
impl<'a> DataHandlingErrorCode<'a> {
    /// Parse one exact integer with an explicit ISO encoding profile.
    ///
    /// # Errors
    /// Returns fixed integer-shape, encoding or local byte-limit failures.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let item = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_ENCODED_CODE_BYTES),
        )?;
        Self::from_item(&item)
    }
    pub(crate) fn from_item(item: &Item<'a>) -> Result<Self, ReaderError> {
        if !matches!(
            item.frame().header().major_type(),
            MajorType::Unsigned | MajorType::Negative
        ) {
            return Err(ResponseErrorReason::ExpectedErrorCodeInteger.into());
        }
        Ok(Self {
            encoded: item.frame().received_bytes(),
            integer: item.frame().integer().map_err(map_codec_error)?,
        })
    }
    /// Borrow the complete original integer encoding without interpreting custom codes.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Classify the code without turning a peer report into a verified outcome.
    #[must_use]
    pub fn kind(&self) -> DataHandlingErrorKind {
        if self.integer.is_negative() {
            DataHandlingErrorKind::ApplicationSpecific
        } else if self.integer.argument() == 0 {
            DataHandlingErrorKind::NotReturned
        } else {
            DataHandlingErrorKind::Reserved
        }
    }
    /// Return the complete CBOR argument, not a truncated signed code.
    ///
    /// For application-specific codes, the mathematical value is `-1-argument`.
    /// The caller owns this scalar copy and its destruction and privacy handling.
    #[must_use]
    pub const fn cbor_argument(&self) -> u64 {
        self.integer.argument()
    }
}
// The only owned code material is the shared zeroizing Integer. The original
// encoded span remains protected by its input owner's lifetime and destruction.
impl ZeroizeOnDrop for DataHandlingErrorCode<'_> {}
impl core::fmt::Debug for DataHandlingErrorCode<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DataHandlingErrorCode(REDACTED)")
    }
}
