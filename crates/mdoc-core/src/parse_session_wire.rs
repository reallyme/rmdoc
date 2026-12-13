// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::MajorType;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{IsoEncodingProfile, ReaderError, WireErrorReason};

const SESSION_ENCRYPTION_ERROR: u64 = 10;
const CBOR_DECODING_ERROR: u64 = 11;
const SESSION_TERMINATION: u64 = 20;

/// Known session control classes from 2021 table 20 and DIS table 15.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionStatusKind {
    /// Session encryption failed; the session must terminate.
    SessionEncryptionError,
    /// CBOR decoding failed; the session must terminate.
    CborDecodingError,
    /// Session termination was requested.
    SessionTermination,
    /// The code has no defined meaning in the selected supported model.
    Unrecognized,
}

/// A full-width received control code; it is not an authentication result.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionStatus {
    code: u64,
}

impl SessionStatus {
    /// Explicitly copy the received wire number without truncation.
    #[must_use]
    pub const fn code(&self) -> u64 {
        self.code
    }

    /// Classify known codes without treating other values as success.
    #[must_use]
    pub const fn kind(&self) -> SessionStatusKind {
        match self.code {
            SESSION_ENCRYPTION_ERROR => SessionStatusKind::SessionEncryptionError,
            CBOR_DECODING_ERROR => SessionStatusKind::CborDecodingError,
            SESSION_TERMINATION => SessionStatusKind::SessionTermination,
            _ => SessionStatusKind::Unrecognized,
        }
    }
}

/// Fixed proximity-session wire failures without ciphertext or diagnostic text.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum SessionWireErrorReason {
    /// SessionData is an untagged map.
    #[error("expected reader session-data map")]
    ExpectedMap,
    /// Map keys must be untagged text strings.
    #[error("expected reader session-data text key")]
    ExpectedTextKey,
    /// The selected closed schema does not define this field.
    #[error("unexpected reader session-data field")]
    UnexpectedField,
    /// Encrypted data must be an untagged byte string when present.
    #[error("invalid reader session-data bytes")]
    InvalidData,
    /// A present status must be an untagged unsigned integer.
    #[error("invalid reader session-data status")]
    InvalidStatus,
    /// Error status 10/11 forbids the presence of data, even an empty string.
    #[error("reader session error status includes data")]
    DataWithErrorStatus,
}

/// Exact received SessionData, without a decrypted or authenticated-content claim.
///
/// 2021 9.1.1.4 and DIS 12.2.4 allow optional data/status. Empty maps,
/// absent data and present empty byte strings remain distinct. The session
/// layer validates ciphertext, counters and transitions, and destroys session
/// keys and closes the channel on terminal status.
///
/// Protected input cannot be destroyed while a received view is retained:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, SessionData};
/// fn invalid_lifetime() -> Result<SessionData<'static>, ReaderError> {
///     let owner = SensitiveBytes::<16>::copy_from_slice(&[0xa0])?;
///     SessionData::parse::<16>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct SessionData<'a> {
    encoded: &'a [u8],
    data: Option<&'a [u8]>,
    status: Option<SessionStatus>,
    profile: IsoEncodingProfile,
}

impl<'a> SessionData<'a> {
    /// Check exact schema, selected encoding, field types and error/data exclusion.
    ///
    /// Draft text-key RFU fields remain generically validated and are ignored.
    /// Input protection/destruction stays with the caller; no data is copied.
    ///
    /// # Errors
    /// Returns fixed model, encoding, resource, schema or field-relationship reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let item = validate_model(encoded, profile, MAX_ENCODED_BYTES)?;
        if item.frame().header().major_type() != MajorType::Map {
            return Err(SessionWireErrorReason::ExpectedMap.into());
        }
        let mut data = None;
        let mut status = None;
        let mut children = item.children().map_err(map_codec_error)?;
        while let Some(key) = children.next() {
            let key = key.map_err(map_codec_error)?;
            let key = key
                .frame()
                .as_text()
                .map_err(|_| SessionWireErrorReason::ExpectedTextKey)?;
            let value = children
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            match key {
                "data" => {
                    data = Some(
                        value
                            .frame()
                            .as_bytes()
                            .map_err(|_| SessionWireErrorReason::InvalidData)?,
                    )
                }
                "status" => {
                    if value.frame().header().major_type() != MajorType::Unsigned {
                        return Err(SessionWireErrorReason::InvalidStatus.into());
                    }
                    status = Some(SessionStatus {
                        code: value.frame().integer().map_err(map_codec_error)?.argument(),
                    });
                }
                _ if profile == IsoEncodingProfile::Edition2Draft => {}
                _ => return Err(SessionWireErrorReason::UnexpectedField.into()),
            }
        }
        // The tables forbid presence, not merely nonempty encrypted contents.
        if data.is_some()
            && status.as_ref().is_some_and(|status| {
                matches!(
                    status.code(),
                    SESSION_ENCRYPTION_ERROR | CBOR_DECODING_ERROR
                )
            })
        {
            return Err(SessionWireErrorReason::DataWithErrorStatus.into());
        }
        Ok(Self {
            encoded,
            data,
            status,
            profile,
        })
    }

    /// Borrow the complete received map including its original field order.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// Borrow encrypted data if present; an empty slice is still present data.
    #[must_use]
    pub const fn encrypted_data(&self) -> Option<&'a [u8]> {
        self.data
    }

    /// Borrow a received status; absence is not synthesized into a success code.
    #[must_use]
    pub const fn status(&self) -> Option<&SessionStatus> {
        self.status.as_ref()
    }

    /// Return the explicit checked encoding target, without negotiation claims.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}

impl core::fmt::Debug for SessionData<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SessionData(REDACTED)")
    }
}

impl core::fmt::Debug for SessionStatus {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SessionStatus(REDACTED)")
    }
}
