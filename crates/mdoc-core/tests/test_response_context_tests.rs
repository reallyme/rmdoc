// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual response ownership and explicit caller-supplied version ceilings.

#[path = "support/create_response.rs"]
mod support;
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, ProtocolVersion, ReaderError, ResponseVersionContext,
    ResponseWireErrorReason, UnverifiedDeviceResponse, VersionErrorReason, match_response_versions,
};
use static_assertions::assert_not_impl_any;
use support::{TestError, document, response};
assert_not_impl_any!(ResponseVersionContext<'static>:Clone,Copy,core::fmt::Display);

#[test]
fn receipt_keeps_the_actual_response_and_original_context_text() -> Result<(), TestError> {
    let doc = document("deviceSignature", "doc", None, None)?;
    let input = response("1.77", 0, Some(&[doc.as_bytes()]), None)?;
    let view =
        UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
    let engagement = ProtocolVersion::parse("1.999")?;
    let request = ProtocolVersion::parse("1.0")?;
    let context = match_response_versions(&view, engagement, request)?;
    assert!(core::ptr::eq(context.response(), &view));
    assert_eq!(
        context.engagement_version().as_str().as_ptr(),
        engagement.as_str().as_ptr()
    );
    assert_eq!(
        context.request_version().as_str().as_ptr(),
        request.as_str().as_ptr()
    );
    let doc = view.document_at(0)?.ok_or(TestError::MissingView)?;
    assert!(core::ptr::eq(doc.response(), context.response()));
    assert_eq!(format!("{context:?}"), "ResponseVersionContext(REDACTED)");
    Ok(())
}
#[test]
fn both_major_ceilings_and_support_rules_have_fixed_failures() -> Result<(), TestError> {
    for (version, engagement, request, expected) in [
        ("1.99", "1.0", "1.77", None),
        (
            "1.0",
            "0.0",
            "1.0",
            Some(ErrorReason::ResponseWire(
                ResponseWireErrorReason::EngagementMajorExceeded,
            )),
        ),
        (
            "1.0",
            "1.0",
            "0.0",
            Some(ErrorReason::ResponseWire(
                ResponseWireErrorReason::RequestMajorExceeded,
            )),
        ),
        (
            "0.0",
            "1.0",
            "1.0",
            Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor)),
        ),
        (
            "1.0",
            "2.0",
            "1.0",
            Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor)),
        ),
        (
            "1.0",
            "1.0",
            "2.0",
            Some(ErrorReason::Version(VersionErrorReason::UnsupportedMajor)),
        ),
    ] {
        let input = response(version, 0, None, None)?;
        let view =
            UnverifiedDeviceResponse::parse::<4096>(input.as_bytes(), IsoEncodingProfile::Iso2021)?;
        assert_eq!(
            match_response_versions(
                &view,
                ProtocolVersion::parse(engagement)?,
                ProtocolVersion::parse(request)?
            )
            .err()
            .map(ReaderError::reason),
            expected
        );
    }
    Ok(())
}
