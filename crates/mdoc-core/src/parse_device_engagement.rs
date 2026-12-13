// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::parse_engagement_legacy::validate_legacy_servers;
use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DeviceRetrievalMethods, DraftEngagementCapabilities, EngagementErrorReason, EngagementField,
    ErrorReason, IsoEncodingProfile, ProtocolVersion, ReaderError, UnverifiedEngagementSecurity,
    WireErrorReason,
};
use codec_cbor::general::MajorType;

/// Local root byte cap, not an ISO or QR-code capacity limit.
pub const MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES: usize = 131_072;
/// Local opaque origin count cap, not an ISO limit.
pub const MAX_ENGAGEMENT_ORIGINS: usize = 32;

/// Exact unverified DeviceEngagement under an explicit received encoding profile.
///
/// 2021 8.2.1.1 / DIS 9.1 define different known extension fields.
/// Integer RFU/application extensions remain in the original root. A parsed
/// Security map is not a validated public key, suite capability or peer identity.
/// The caller supplies acquisition context independently of received bytes.
///
/// The view cannot outlive its protected input:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, ReaderError, SensitiveBytes, UnverifiedDeviceEngagement};
/// fn invalid_engagement() -> Result<UnverifiedDeviceEngagement<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     UnverifiedDeviceEngagement::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct UnverifiedDeviceEngagement<'a> {
    encoded: &'a [u8],
    version: ProtocolVersion<'a>,
    security: UnverifiedEngagementSecurity<'a>,
    methods: Option<DeviceRetrievalMethods<'a>>,
    legacy_servers: Option<&'a [u8]>,
    protocol_info: Option<&'a [u8]>,
    origins: Option<&'a [u8]>,
    capabilities: Option<DraftEngagementCapabilities<'a>>,
    profile: IsoEncodingProfile,
}
impl<'a> UnverifiedDeviceEngagement<'a> {
    /// Validate exact known wire fields; ignore and preserve integer extensions.
    /// Unknown major versions and cipher suites remain unverified metadata.
    /// COSE semantics, origin contents, URLs/tokens and transport provenance
    /// are not authenticated or accepted by this boundary.
    ///
    /// # Errors
    /// Returns fixed shape, version/field, nested-model and resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_DEVICE_ENGAGEMENT_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let model = validate_model(encoded, profile, ceiling)?;
        if model.frame().header().major_type() != MajorType::Map {
            return Err(
                EngagementErrorReason::ExpectedMap(EngagementField::DeviceEngagement).into(),
            );
        }
        let mut fields = model.children().map_err(map_codec_error)?;
        let (mut version, mut security, mut methods) = (None, None, None);
        let (mut legacy_servers, mut protocol_info, mut origins, mut capabilities) =
            (None, None, None, None);
        while let Some(key) = fields.next() {
            let key = key.map_err(map_codec_error)?;
            let header = key.frame().header();
            if !matches!(
                header.major_type(),
                MajorType::Unsigned | MajorType::Negative
            ) {
                return Err(EngagementErrorReason::ExpectedIntegerLabel.into());
            }
            let value = fields
                .next()
                .ok_or(WireErrorReason::ProviderContract)?
                .map_err(map_codec_error)?;
            // Negative full-range integers are application extensions, never
            // aliases for known unsigned labels. No i64 conversion is used.
            if header.major_type() == MajorType::Negative {
                continue;
            }
            let bytes = value.frame().received_bytes();
            match header.argument() {
                Some(0) => {
                    version = Some(ProtocolVersion::parse(value.frame().as_text().map_err(
                        |_| EngagementErrorReason::ExpectedText(EngagementField::Version),
                    )?)?)
                }
                Some(1) => {
                    security = Some(UnverifiedEngagementSecurity::from_item(value, profile)?)
                }
                Some(2) => {
                    methods = Some(DeviceRetrievalMethods::parse::<MAX_ENCODED_BYTES>(
                        bytes, profile,
                    )?)
                }
                Some(3) if profile == IsoEncodingProfile::Iso2021 => {
                    validate_legacy_servers(value)?;
                    legacy_servers = Some(bytes);
                }
                Some(4) if profile == IsoEncodingProfile::Iso2021 => protocol_info = Some(bytes),
                Some(5) if profile == IsoEncodingProfile::Edition2Draft => {
                    let header = value.frame().header();
                    if header.major_type() != MajorType::Array {
                        return Err(EngagementErrorReason::ExpectedArray(
                            EngagementField::OriginInfos,
                        )
                        .into());
                    }
                    let count = usize::try_from(
                        header.argument().ok_or(WireErrorReason::ProviderContract)?,
                    )
                    .map_err(|_| EngagementErrorReason::TooManyOrigins)?;
                    if count > MAX_ENGAGEMENT_ORIGINS {
                        return Err(EngagementErrorReason::TooManyOrigins.into());
                    }
                    origins = Some(bytes);
                }
                Some(6) if profile == IsoEncodingProfile::Edition2Draft => {
                    capabilities = Some(DraftEngagementCapabilities::from_item(value)?)
                }
                _ => {}
            }
        }
        let version = version.ok_or(EngagementErrorReason::MissingField(
            EngagementField::Version,
        ))?;
        let security = security.ok_or(EngagementErrorReason::MissingField(
            EngagementField::Security,
        ))?;
        if profile == IsoEncodingProfile::Edition2Draft {
            if capabilities.is_some() && origins.is_none() {
                return Err(EngagementErrorReason::CapabilitiesWithoutOrigins.into());
            }
            let has_fields = origins.is_some() || capabilities.is_some();
            // DIS 9.1's known 1.0/1.1 field rule coexists with 8.3's mandatory
            // unknown-minor compatibility. Do not reject a future minor merely
            // because it does not use today's version-one extension fields.
            if version.major_digits() == "1"
                && matches!(
                    (version.minor_digits(), has_fields),
                    ("0", true) | ("1", false)
                )
            {
                return Err(EngagementErrorReason::VersionFieldsMismatch.into());
            }
        }
        Ok(Self {
            encoded,
            version,
            security,
            methods,
            legacy_servers,
            protocol_info,
            origins,
            capabilities,
            profile,
        })
    }
    /// Borrow the complete root, including ignored RFU/Ext fields.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.encoded
    }
    /// Return exact version text without asserting supported major or a session.
    #[must_use]
    pub const fn version(&self) -> ProtocolVersion<'a> {
        self.version
    }
    /// Borrow the associated unverified suite/key tuple.
    #[must_use]
    pub const fn security(&self) -> &UnverifiedEngagementSecurity<'a> {
        &self.security
    }
    /// Borrow advertised methods, not a selected/available transport.
    #[must_use]
    pub const fn retrieval_methods(&self) -> Option<&DeviceRetrievalMethods<'a>> {
        self.methods.as_ref()
    }
    /// Borrow schema-checked 2021 metadata; no URL/token/remote-flow acceptance.
    /// Draft key 3 is RFU and does not populate this accessor.
    #[must_use]
    pub const fn legacy_server_retrieval_cbor(&self) -> Option<&'a [u8]> {
        self.legacy_servers
    }
    /// Borrow opaque 2021 ProtocolInfo. Draft key 4 remains RFU in the root.
    #[must_use]
    pub const fn protocol_info_cbor(&self) -> Option<&'a [u8]> {
        self.protocol_info
    }
    /// Borrow the draft origin array; its elements are opaque RFU.
    #[must_use]
    pub const fn origin_infos_cbor(&self) -> Option<&'a [u8]> {
        self.origins
    }
    /// Borrow unverified advertised draft capabilities associated with this root.
    #[must_use]
    pub const fn capabilities(&self) -> Option<&DraftEngagementCapabilities<'a>> {
        self.capabilities.as_ref()
    }
    /// Return the explicit received encoding target.
    #[must_use]
    pub const fn encoding_profile(&self) -> IsoEncodingProfile {
        self.profile
    }
}
impl core::fmt::Debug for UnverifiedDeviceEngagement<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnverifiedDeviceEngagement(REDACTED)")
    }
}
