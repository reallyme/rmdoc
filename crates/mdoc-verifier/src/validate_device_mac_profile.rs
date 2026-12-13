// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeviceMacErrorReason as Reason, VerificationError};
use codec_cbor::general::MajorType;
use mdoc_core::{DeviceAuthenticationKind, ResponseDocument, validate_iso_value};
use mdoc_crypto::MAX_MAC0_BYTES;

const DEVICE_MAC_FIELDS: u64 = 4;

/// Private capability produced only from a response's original authentication span.
pub(crate) struct DeviceMacEncoding<'a> {
    encoded: &'a [u8],
    protected: &'a [u8],
    profile: mdoc_core::IsoEncodingProfile,
}

impl<'a> DeviceMacEncoding<'a> {
    pub(crate) const fn profile(&self) -> mdoc_core::IsoEncodingProfile {
        self.profile
    }

    pub(crate) const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    pub(crate) const fn protected(&self) -> &'a [u8] {
        self.protected
    }
}

/// Bind the encoding check to the actual response and return its exact header span.
/// COSE still owns header semantics, null payload, algorithms and MAC verification.
pub(crate) fn validate_device_mac_profile<'a>(
    document: &'a ResponseDocument<'_>,
) -> Result<DeviceMacEncoding<'a>, VerificationError> {
    let profile = document.response().encoding_profile();
    let authentication = document.device_signed().authentication();
    if authentication.kind() != DeviceAuthenticationKind::Mac {
        return Err(Reason::WrongMechanism.into());
    }
    let encoded = authentication.unverified_cose_array();
    let model = validate_iso_value::<MAX_MAC0_BYTES>(encoded, profile)?;
    let header = model.frame().header();
    // ISO/IEC 18013-5:2021 9.1.3.5 and the pinned DIS 12.4.5 select an
    // untagged COSE_Mac0. RFC 9052 6.2 (RFC 8152 6.2 in the 2021 edition)
    // specifies its four-slot envelope.
    if header.major_type() != MajorType::Array || header.argument() != Some(DEVICE_MAC_FIELDS) {
        return Err(Reason::InvalidEnvelope.into());
    }
    let protected = model
        .children()
        .map_err(|_| Reason::ProviderContract)?
        .next()
        .ok_or(Reason::ProviderContract)?
        .map_err(|_| Reason::ProviderContract)?;
    let bytes = protected
        .frame()
        .as_bytes()
        .map_err(|_| Reason::InvalidEnvelope)?;
    // ISO/IEC 18013-5:2021 8.1 and DIS 8.3 also govern this protected CBOR.
    // Outer response validation cannot inspect it. Use the original span for
    // both this policy check and the provider-receipt binding; never normalize it.
    let map = validate_iso_value::<MAX_MAC0_BYTES>(bytes, profile)?;
    if map.frame().header().major_type() != MajorType::Map {
        return Err(Reason::InvalidEnvelope.into());
    }
    Ok(DeviceMacEncoding {
        encoded,
        protected: bytes,
        profile,
    })
}
