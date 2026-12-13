// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ProtocolVersion, ReaderError, ResponseWireErrorReason, UnverifiedDeviceResponse};

/// Response matched to explicit caller-supplied engagement/request version text.
///
/// This does not authenticate the supplied context or bind a session/request body.
/// The actual response and original context strings must stay alive with it.
///
/// The receipt cannot escape its actual response view:
/// ```compile_fail
/// use mdoc_core::{
///     IsoEncodingProfile, ProtocolVersion, ReaderError, ResponseVersionContext,
///     UnverifiedDeviceResponse, match_response_versions,
/// };
/// fn invalid_response_context<'a>(
///     encoded: &'a [u8],
///     version: ProtocolVersion<'a>,
/// ) -> Result<ResponseVersionContext<'a>, ReaderError> {
///     let response =
///         UnverifiedDeviceResponse::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     match_response_versions(&response, version, version)
/// }
/// ```
pub struct ResponseVersionContext<'a> {
    response: &'a UnverifiedDeviceResponse<'a>,
    engagement: ProtocolVersion<'a>,
    request: ProtocolVersion<'a>,
}
impl<'a> ResponseVersionContext<'a> {
    /// Borrow the actual response whose version was compared.
    #[must_use]
    pub const fn response(&self) -> &'a UnverifiedDeviceResponse<'a> {
        self.response
    }
    /// Borrow original caller-supplied engagement version text.
    #[must_use]
    pub const fn engagement_version(&self) -> ProtocolVersion<'a> {
        self.engagement
    }
    /// Borrow original caller-supplied request version text.
    #[must_use]
    pub const fn request_version(&self) -> ProtocolVersion<'a> {
        self.request
    }
}
/// Enforce both response major ceilings and current major support.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.2 constrain the response by both the
/// communicated engagement and request. Unknown minor versions remain tolerated
/// under 2021 8.1 / DIS 8.3; minor equality is not a transaction binding mechanism.
///
/// # Errors
/// Returns fixed engagement/request ceiling or unsupported-major reasons.
pub fn match_response_versions<'a>(
    response: &'a UnverifiedDeviceResponse<'a>,
    engagement: ProtocolVersion<'a>,
    request: ProtocolVersion<'a>,
) -> Result<ResponseVersionContext<'a>, ReaderError> {
    response
        .version()
        .ensure_major_not_newer_than(engagement)
        .map_err(|_| ResponseWireErrorReason::EngagementMajorExceeded)?;
    response
        .version()
        .ensure_major_not_newer_than(request)
        .map_err(|_| ResponseWireErrorReason::RequestMajorExceeded)?;
    response.version().ensure_supported_major()?;
    engagement.ensure_supported_major()?;
    request.ensure_supported_major()?;
    Ok(ResponseVersionContext {
        response,
        engagement,
        request,
    })
}
impl core::fmt::Debug for ResponseVersionContext<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ResponseVersionContext(REDACTED)")
    }
}
