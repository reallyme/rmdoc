// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_engagement_context::check_acquisition;
use crate::{
    EngagementErrorReason, IsoEncodingProfile, MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES,
    ProximityHandoverMethod, ReaderError, SensitiveBytes, UnverifiedDeviceEngagement,
    decode_base64url,
};
use zeroize::ZeroizeOnDrop;

const MDOC_SCHEME: &[u8] = b"mdoc:";

/// Protected decoded QR engagement with borrowed exact wire views.
/// The original scanner/camera buffer remains the caller's destruction duty.
/// No camera provenance, key validity or authenticated peer is established.
///
/// The parsed view cannot outlive the decoded owner:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, QrDeviceEngagement, ReaderError, UnverifiedDeviceEngagement,
/// };
/// fn invalid_qr_view(input: &[u8]) -> Result<UnverifiedDeviceEngagement<'static>, ReaderError> {
///     let owner = QrDeviceEngagement::decode(input, IsoEncodingProfile::Iso2021)?;
///     owner.engagement()
/// }
/// ```
pub struct QrDeviceEngagement {
    encoded: SensitiveBytes<MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES>,
    profile: IsoEncodingProfile,
}
// SensitiveBytes is the sole owned data buffer and wipes on every drop path.
impl ZeroizeOnDrop for QrDeviceEngagement {}
impl QrDeviceEngagement {
    /// Decode mdoc URI content through the shared base64url adapter and check
    /// the root and QR-required retrieval methods before returning ownership.
    /// RFC 3986 3.1 permits ASCII scheme case variation. Payload bytes are never
    /// case-folded, percent-decoded or treated as a URL to follow. Padding,
    /// authority/query/fragment suffixes fail the strict payload alphabet.
    ///
    /// # Errors
    /// Returns fixed scheme, base64url, encoding/schema/resource or QR reasons.
    pub fn decode(input: &[u8], profile: IsoEncodingProfile) -> Result<Self, ReaderError> {
        let prefix = input
            .get(..MDOC_SCHEME.len())
            .ok_or(EngagementErrorReason::InvalidQrScheme)?;
        if !prefix.eq_ignore_ascii_case(MDOC_SCHEME) {
            return Err(EngagementErrorReason::InvalidQrScheme.into());
        }
        let payload = input
            .get(MDOC_SCHEME.len()..)
            .ok_or(EngagementErrorReason::InvalidQrScheme)?;
        let encoded = decode_base64url::<MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES>(payload)?;
        {
            let view = UnverifiedDeviceEngagement::parse::<MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES>(
                encoded.as_slice(),
                profile,
            )?;
            check_acquisition(&view, ProximityHandoverMethod::Qr)?;
        }
        Ok(Self { encoded, profile })
    }
    /// Borrow decoded original CBOR, never a re-encoded model.
    #[must_use]
    pub fn as_encoded(&self) -> &[u8] {
        self.encoded.as_slice()
    }
    /// Borrow an unverified view tied to this protected owner.
    ///
    /// # Errors
    /// Returns fixed schema/encoding/provider-contract reasons if validation fails.
    pub fn engagement(&self) -> Result<UnverifiedDeviceEngagement<'_>, ReaderError> {
        UnverifiedDeviceEngagement::parse::<MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES>(
            self.as_encoded(),
            self.profile,
        )
    }
}
impl core::fmt::Debug for QrDeviceEngagement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("QrDeviceEngagement(REDACTED)")
    }
}
