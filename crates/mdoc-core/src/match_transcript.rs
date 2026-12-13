// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    EncodedProximityTranscript, ReaderError, SessionSetupErrorReason,
    UnverifiedProximityTranscriptBytes, UnverifiedSessionEstablishment,
};

/// Exact received/local wrapped-transcript association, not authentication.
/// Both actual objects remain borrowed, including local context/key associations.
///
/// A match cannot escape the actual received view:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedProximityTranscript, ProximityTranscriptMatch, ReaderError,
///     UnverifiedProximityTranscriptBytes, match_proximity_transcript,
/// };
/// fn invalid_match<'a>(
///     input: &'a [u8],
///     expected: &'a EncodedProximityTranscript<'a>,
/// ) -> Result<ProximityTranscriptMatch<'a>, ReaderError> {
///     let received = UnverifiedProximityTranscriptBytes::parse::<1024>(
///         input,
///         expected.context().capture().method(),
///         expected.context().engagement().encoding_profile(),
///     )?;
///     match_proximity_transcript(&received, expected)
/// }
/// ```
pub struct ProximityTranscriptMatch<'a> {
    received: &'a UnverifiedProximityTranscriptBytes<'a>,
    expected: &'a EncodedProximityTranscript<'a>,
}
/// Match complete wrapped bytes, including headers, against actual local encoding.
/// Comparing context encodings is not an authenticator or ciphertext verification.
/// Equivalent decoded values cannot substitute for the actual transaction bytes.
///
/// # Errors
/// Returns fixed profile, method or complete-byte mismatch reasons.
pub fn match_proximity_transcript<'a>(
    received: &'a UnverifiedProximityTranscriptBytes<'a>,
    expected: &'a EncodedProximityTranscript<'a>,
) -> Result<ProximityTranscriptMatch<'a>, ReaderError> {
    if received.transcript().encoding_profile()
        != expected.context().engagement().encoding_profile()
    {
        return Err(SessionSetupErrorReason::ProfileMismatch.into());
    }
    if received.transcript().handover().method() != expected.context().capture().method() {
        return Err(SessionSetupErrorReason::MethodMismatch.into());
    }
    if !crypto_constant_time::ct_eq(received.as_encoded(), expected.as_encoded()) {
        return Err(SessionSetupErrorReason::TranscriptMismatch.into());
    }
    Ok(ProximityTranscriptMatch { received, expected })
}
impl<'a> ProximityTranscriptMatch<'a> {
    /// Borrow the actual parsed received transcript wrapper.
    #[must_use]
    pub const fn received(&self) -> &'a UnverifiedProximityTranscriptBytes<'a> {
        self.received
    }
    /// Borrow the actual protected local encoding and its input objects.
    #[must_use]
    pub const fn expected(&self) -> &'a EncodedProximityTranscript<'a> {
        self.expected
    }
}
/// Complete establishment reader-key match to local transcript input.
/// Ciphertext integrity/request binding, key validity/freshness and session
/// establishment remain unverified. This receipt never claims a started session.
/// It cannot escape the actual establishment view:
/// ```compile_fail
/// use mdoc_core::{
///     EncodedProximityTranscript, ReaderError, SessionEstablishmentKeyMatch,
///     UnverifiedSessionEstablishment, match_session_establishment_key,
/// };
/// fn invalid_key_match<'a>(
///     input: &'a [u8],
///     expected: &'a EncodedProximityTranscript<'a>,
/// ) -> Result<SessionEstablishmentKeyMatch<'a>, ReaderError> {
///     let setup = UnverifiedSessionEstablishment::parse::<1024>(
///         input,
///         expected.context().engagement().encoding_profile(),
///     )?;
///     match_session_establishment_key(&setup, expected)
/// }
/// ```
pub struct SessionEstablishmentKeyMatch<'a> {
    setup: &'a UnverifiedSessionEstablishment<'a>,
    expected: &'a EncodedProximityTranscript<'a>,
}
/// Match the complete reader-key wrapper used by the local transcript.
///
/// # Errors
/// Returns fixed profile or original key-wrapper mismatch reasons.
pub fn match_session_establishment_key<'a>(
    setup: &'a UnverifiedSessionEstablishment<'a>,
    expected: &'a EncodedProximityTranscript<'a>,
) -> Result<SessionEstablishmentKeyMatch<'a>, ReaderError> {
    if setup.encoding_profile() != expected.context().engagement().encoding_profile() {
        return Err(SessionSetupErrorReason::ProfileMismatch.into());
    }
    if !crypto_constant_time::ct_eq(
        setup.reader_key().as_encoded(),
        expected.reader_key().as_encoded(),
    ) {
        return Err(SessionSetupErrorReason::ReaderKeyMismatch.into());
    }
    Ok(SessionEstablishmentKeyMatch { setup, expected })
}
impl<'a> SessionEstablishmentKeyMatch<'a> {
    /// Borrow the actual establishment view supplying the matched key bytes.
    #[must_use]
    pub const fn establishment(&self) -> &'a UnverifiedSessionEstablishment<'a> {
        self.setup
    }
    /// Borrow the actual local transcript owner.
    #[must_use]
    pub const fn expected(&self) -> &'a EncodedProximityTranscript<'a> {
        self.expected
    }
}
impl core::fmt::Debug for ProximityTranscriptMatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProximityTranscriptMatch(REDACTED)")
    }
}
impl core::fmt::Debug for SessionEstablishmentKeyMatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionEstablishmentKeyMatch(REDACTED)")
    }
}
