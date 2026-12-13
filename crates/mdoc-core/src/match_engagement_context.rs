// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    EngagementErrorReason, HandoverCapture, MAX_HANDOVER_ENCODED_BYTES, ProximityHandover,
    ProximityHandoverMethod, ReaderError, UnverifiedDeviceEngagement,
};

/// Actual engagement, capture and matching received Handover association.
/// This is not NFC carrier validation, key validity, transcript authentication,
/// session establishment or peer acceptance. Capture provenance stays with the
/// injected acquisition adapter; received fields never choose the method.
///
/// Context cannot escape its actual engagement:
/// ```compile_fail
/// use mdoc_core::{
///     HandoverCapture, IsoEncodingProfile, ProximityEngagementContext, ProximityHandover,
///     ReaderError, UnverifiedDeviceEngagement, match_proximity_engagement,
/// };
/// fn invalid_context<'a>(
///     input: &'a [u8],
///     capture: &'a HandoverCapture<'a>,
///     handover: &'a ProximityHandover<'a>,
/// ) -> Result<ProximityEngagementContext<'a>, ReaderError> {
///     let engagement =
///         UnverifiedDeviceEngagement::parse::<1024>(input, IsoEncodingProfile::Iso2021)?;
///     match_proximity_engagement(&engagement, capture, handover)
/// }
/// ```
pub struct ProximityEngagementContext<'a> {
    engagement: &'a UnverifiedDeviceEngagement<'a>,
    capture: &'a HandoverCapture<'a>,
    handover: &'a ProximityHandover<'a>,
}
pub(crate) fn check_acquisition(
    engagement: &UnverifiedDeviceEngagement<'_>,
    method: ProximityHandoverMethod,
) -> Result<(), ReaderError> {
    engagement.version().ensure_supported_major()?;
    // 2021 8.2.1.1 / DIS 9.1: QR advertises methods here, whereas NFC uses
    // Alternative Carrier Records. Presence is checked against actual capture.
    match (method, engagement.retrieval_methods().is_some()) {
        (ProximityHandoverMethod::Qr, false) => {
            Err(EngagementErrorReason::QrMethodsRequired.into())
        }
        (ProximityHandoverMethod::NfcStatic | ProximityHandoverMethod::NfcNegotiated, true) => {
            Err(EngagementErrorReason::NfcMethodsForbidden.into())
        }
        _ => Ok(()),
    }
}
/// Bind actual proximity inputs and enforce method-specific field presence.
/// No received capability can bypass exact capture comparison or key validation.
///
/// # Errors
/// Returns fixed major/presence, capture mismatch and encoding-profile failures.
pub fn match_proximity_engagement<'a>(
    engagement: &'a UnverifiedDeviceEngagement<'a>,
    capture: &'a HandoverCapture<'a>,
    handover: &'a ProximityHandover<'a>,
) -> Result<ProximityEngagementContext<'a>, ReaderError> {
    check_acquisition(engagement, capture.method())?;
    handover.bind_capture(capture)?;
    // A component originally parsed with weaker 2021 header rules must not
    // bypass the explicit draft profile selected for this whole context.
    ProximityHandover::parse::<MAX_HANDOVER_ENCODED_BYTES>(
        handover.as_encoded(),
        capture.method(),
        engagement.encoding_profile(),
    )?;
    Ok(ProximityEngagementContext {
        engagement,
        capture,
        handover,
    })
}
impl<'a> ProximityEngagementContext<'a> {
    /// Borrow the actual unverified engagement, not a reconstructed projection.
    #[must_use]
    pub const fn engagement(&self) -> &'a UnverifiedDeviceEngagement<'a> {
        self.engagement
    }
    /// Borrow actual acquisition evidence supplied by the adapter.
    #[must_use]
    pub const fn capture(&self) -> &'a HandoverCapture<'a> {
        self.capture
    }
    /// Borrow the exact received handover matched to this capture.
    #[must_use]
    pub const fn handover(&self) -> &'a ProximityHandover<'a> {
        self.handover
    }
}
impl core::fmt::Debug for ProximityEngagementContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProximityEngagementContext(REDACTED)")
    }
}
