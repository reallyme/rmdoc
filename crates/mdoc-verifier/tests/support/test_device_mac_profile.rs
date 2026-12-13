// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Caller profile checks over a genuine MAC and its exact received header bytes.

use super::verify_mac;
use crate::{DeviceMacErrorReason, VerificationError, VerificationErrorReason};
use codec_cbor::general::{CborError, EncodedCbor, Limits, MapEntry, Profile, ValueRef, encode};
use mdoc_core::{
    DeviceAuthenticationKind, ErrorReason, IsoEncodingProfile, ReaderError,
    UnverifiedDeviceResponse, WireErrorReason,
};
use mdoc_crypto::{
    CryptoError, DetachedMac0Provider, MAX_MAC0_BYTES, Mac0ErrorReason, Mac0Evidence, Mac0Request,
    Mac256Key, MacAlgorithm,
};
use std::cell::Cell;
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[path = "test_device_mac_properties.rs"]
mod properties;
#[path = "test_device_mac_vectors.rs"]
mod vectors;

const MAX: usize = 131_072;
const PAYLOAD: &[u8] = b"synthetic scoped MAC payload";
#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("synthetic CBOR failed")]
    Codec(#[from] CborError),
    #[error("synthetic key operation failed")]
    Primitive(#[from] crypto_core::CryptoError),
    #[error("synthetic reader key failed")]
    Crypto(#[from] CryptoError),
    #[error("reader model failed")]
    Reader(#[from] ReaderError),
    #[error("reader verification failed")]
    Verifier(#[from] VerificationError),
    #[error("synthetic document missing")]
    Missing,
}

fn encoded(value: &ValueRef<'_>) -> Result<EncodedCbor, CborError> {
    encode(value, Profile::preferred(), Limits::default())
}
fn field<'a>(name: &'a str, value: ValueRef<'a>) -> MapEntry<'a> {
    MapEntry::new(ValueRef::Text(name), value)
}
fn mac_structure(protected: &[u8], payload: &[u8], aad: &[u8]) -> Result<EncodedCbor, CborError> {
    encoded(&ValueRef::Array(&[
        ValueRef::Text("MAC0"),
        ValueRef::Bytes(protected),
        ValueRef::Bytes(aad),
        ValueRef::Bytes(payload),
    ]))
}
fn response(
    protected: &[u8],
    tag: &[u8],
    mechanism: DeviceAuthenticationKind,
) -> Result<EncodedCbor, CborError> {
    let mac = [
        ValueRef::Bytes(protected),
        ValueRef::Map(&[]),
        ValueRef::Null,
        ValueRef::Bytes(tag),
    ];
    let name = match mechanism {
        DeviceAuthenticationKind::Mac => "deviceMac",
        DeviceAuthenticationKind::Signature => "deviceSignature",
    };
    let auth = [field(name, ValueRef::Array(&mac))];
    let namespaces = ValueRef::Bytes(b"\xa0");
    let device = [
        field("nameSpaces", ValueRef::Tag(24, &namespaces)),
        field("deviceAuth", ValueRef::Map(&auth)),
    ];
    let issuer = [field("issuerAuth", ValueRef::Array(&[]))];
    let document = [
        field("docType", ValueRef::Text("doc")),
        field("issuerSigned", ValueRef::Map(&issuer)),
        field("deviceSigned", ValueRef::Map(&device)),
    ];
    encoded(&ValueRef::Map(&[
        field("version", ValueRef::Text("1.0")),
        field("status", ValueRef::Unsigned(0)),
        field("documents", ValueRef::Array(&[ValueRef::Map(&document)])),
    ]))
}

struct Evidence<'a> {
    request: Mac0Request<'a>,
    protected: &'a [u8],
}
impl ZeroizeOnDrop for Evidence<'_> {}
impl Mac0Evidence for Evidence<'_> {
    fn algorithm(&self) -> MacAlgorithm {
        MacAlgorithm::Hmac256_256
    }
    fn protected_header_bytes(&self) -> &[u8] {
        self.protected
    }
    fn protected_key_id(&self) -> Option<&[u8]> {
        None
    }
    fn encoded_message(&self) -> &[u8] {
        self.request.encoded
    }
    fn detached_payload(&self) -> &[u8] {
        self.request.detached_payload
    }
    fn external_aad(&self) -> &[u8] {
        self.request.external_aad
    }
}
/// This registered fixture backend accepts one exact wire/key pair and verifies
/// its HMAC using Crypto. It supplies no issuer/document-acceptance evidence.
struct Provider<'a> {
    key: &'a Mac256Key,
    hmac: &'a crypto_hmac::HmacKey,
    encoded: &'a [u8],
    protected: &'a [u8],
    tag: &'a [u8],
    reported: &'a [u8],
    calls: Cell<usize>,
}
impl DetachedMac0Provider for Provider<'_> {
    type Key = Mac256Key;
    type Receipt<'a>
        = Evidence<'a>
    where
        Self: 'a;
    fn verify_detached_mac0<'a>(
        &'a self,
        key: &Self::Key,
        request: Mac0Request<'a>,
    ) -> Result<Evidence<'a>, CryptoError> {
        self.calls.set(
            self.calls
                .get()
                .checked_add(1)
                .ok_or(Mac0ErrorReason::BackendFailure)?,
        );
        if !core::ptr::eq(key, self.key)
            || request.encoded != self.encoded
            || !request
                .allowed_algorithms
                .contains(&MacAlgorithm::Hmac256_256)
        {
            return Err(Mac0ErrorReason::BackendFailure.into());
        }
        let structure = mac_structure(
            self.protected,
            request.detached_payload,
            request.external_aad,
        )
        .map_err(|_| Mac0ErrorReason::BackendFailure)?;
        crypto_hmac::verify(
            crypto_core::MacAlgorithm::HmacSha256,
            self.hmac,
            structure.as_bytes(),
            self.tag,
        )
        .map_err(|_| Mac0ErrorReason::AuthenticationFailed)?;
        Ok(Evidence {
            request,
            protected: self.reported,
        })
    }
}

struct Case<'a> {
    protected: &'a [u8],
    known_tag: Option<&'a [u8]>,
    reported: Option<&'a [u8]>,
    profile: IsoEncodingProfile,
    payload: &'a [u8],
    mechanism: DeviceAuthenticationKind,
    failure: Option<VerificationErrorReason>,
    calls: usize,
}
impl<'a> Case<'a> {
    fn valid(protected: &'a [u8], profile: IsoEncodingProfile) -> Self {
        Self {
            protected,
            known_tag: None,
            reported: None,
            profile,
            payload: PAYLOAD,
            mechanism: DeviceAuthenticationKind::Mac,
            failure: None,
            calls: 1,
        }
    }
    fn wire_error(protected: &'a [u8], profile: IsoEncodingProfile, reason: ErrorReason) -> Self {
        Self {
            failure: Some(VerificationErrorReason::Reader(reason.into())),
            calls: 0,
            ..Self::valid(protected, profile)
        }
    }
}
fn exercise(case: Case<'_>) -> Result<(), TestError> {
    let material = Zeroizing::new([0x0b; 32]);
    let key = Mac256Key::from_slice(material.as_slice())?;
    let hmac = crypto_hmac::HmacKey::from_slice(material.as_slice())?;
    let structure = mac_structure(case.protected, PAYLOAD, &[])?;
    let computed = crypto_hmac::authenticate(
        crypto_core::MacAlgorithm::HmacSha256,
        &hmac,
        structure.as_bytes(),
    )?;
    let tag = match case.known_tag {
        Some(independent) => {
            assert_eq!(computed.as_bytes(), independent);
            independent
        }
        None => computed.as_bytes(),
    };
    let wire = response(case.protected, tag, case.mechanism)?;
    let response = UnverifiedDeviceResponse::parse::<MAX>(wire.as_bytes(), case.profile)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let encoded = document
        .device_signed()
        .authentication()
        .unverified_cose_array();
    let provider = Provider {
        key: &key,
        hmac: &hmac,
        encoded,
        protected: case.protected,
        tag,
        reported: case.reported.unwrap_or(case.protected),
        calls: Cell::new(0),
    };
    let result = crate::validate_device_mac_profile::validate_device_mac_profile(&document)
        .and_then(|input| verify_mac(&provider, &key, input, case.payload));
    match case.failure {
        Some(reason) => assert_eq!(result.err().map(VerificationError::reason), Some(reason)),
        None => {
            let receipt = result?;
            assert_eq!(receipt.protected_header_bytes(), case.protected);
            assert_eq!(receipt.encoded_message().as_ptr(), encoded.as_ptr());
            assert_eq!(receipt.detached_payload(), case.payload);
        }
    }
    assert_eq!(provider.calls.get(), case.calls);
    Ok(())
}

#[test]
fn authentic_nonpreferred_protected_header_does_not_bypass_the_draft_profile()
-> Result<(), TestError> {
    for vector in vectors::VECTORS {
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let mut case = if !vector.preferred && profile == IsoEncodingProfile::Edition2Draft {
                Case::wire_error(
                    vector.protected,
                    profile,
                    ErrorReason::Wire(WireErrorReason::EncodingRule),
                )
            } else {
                Case::valid(vector.protected, profile)
            };
            case.known_tag = Some(vector.tag);
            exercise(case)?;
        }
    }
    Ok(())
}

#[test]
fn malformed_embedded_headers_fail_before_any_mac_dispatch() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for (protected, reason) in [
            (
                b"\xa2\x01\x05\x01\x05".as_slice(),
                WireErrorReason::DuplicateKey,
            ),
            (
                b"\xa1\x01\x05\x00".as_slice(),
                WireErrorReason::MalformedCbor,
            ),
            (b"\xa1\x01".as_slice(), WireErrorReason::MalformedCbor),
            (b"".as_slice(), WireErrorReason::MalformedCbor),
            (
                b"\xa1\x01\x18\x05".as_slice(),
                WireErrorReason::EncodingRule,
            ),
            (
                b"\xa2\x01\x05\x61x\x61\xff".as_slice(),
                WireErrorReason::InvalidText,
            ),
        ] {
            exercise(Case::wire_error(
                protected,
                profile,
                ErrorReason::Wire(reason),
            ))?;
        }
        exercise(Case {
            failure: Some(VerificationErrorReason::DeviceMac(
                DeviceMacErrorReason::InvalidEnvelope,
            )),
            calls: 0,
            ..Case::valid(b"\x80", profile)
        })?;
    }
    Ok(())
}

#[test]
fn normalized_or_foreign_provider_header_bytes_are_rejected() -> Result<(), TestError> {
    for vector in vectors::VECTORS {
        exercise(Case {
            known_tag: Some(vector.tag),
            reported: Some(b"\xa1\x01\x04"),
            failure: Some(VerificationErrorReason::DeviceMac(
                DeviceMacErrorReason::ProviderContract,
            )),
            ..Case::valid(vector.protected, IsoEncodingProfile::Iso2021)
        })?;
    }
    Ok(())
}

#[test]
fn changed_payload_still_fails_real_hmac_verification() -> Result<(), TestError> {
    let vector = vectors::VECTORS.first().ok_or(TestError::Missing)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        exercise(Case {
            known_tag: Some(vector.tag),
            payload: b"changed synthetic payload",
            failure: Some(VerificationErrorReason::DeviceMac(
                DeviceMacErrorReason::Crypto(Mac0ErrorReason::AuthenticationFailed.into()),
            )),
            ..Case::valid(vector.protected, profile)
        })?;
    }
    Ok(())
}

#[test]
fn a_signature_field_never_enters_the_mac_provider() -> Result<(), TestError> {
    exercise(Case {
        mechanism: DeviceAuthenticationKind::Signature,
        calls: 0,
        failure: Some(VerificationErrorReason::DeviceMac(
            DeviceMacErrorReason::WrongMechanism,
        )),
        ..Case::valid(b"\xa1\x01\x05", IsoEncodingProfile::Iso2021)
    })
}

#[test]
fn encoded_mac_ceiling_is_checked_before_provider_dispatch() -> Result<(), TestError> {
    let bytes = Zeroizing::new(vec![1; MAX_MAC0_BYTES]);
    let header = encoded(&ValueRef::Map(&[
        MapEntry::new(ValueRef::Unsigned(1), ValueRef::Unsigned(5)),
        MapEntry::new(ValueRef::Unsigned(1000), ValueRef::Bytes(&bytes)),
    ]))?;
    exercise(Case::wire_error(
        header.as_bytes(),
        IsoEncodingProfile::Iso2021,
        ErrorReason::InputTooLarge,
    ))
}

fn native_vector(vector: &vectors::Vector, profile: IsoEncodingProfile) -> Result<(), TestError> {
    let key = Mac256Key::from_slice(&[0x0b; 32])?;
    let wire = response(vector.protected, vector.tag, DeviceAuthenticationKind::Mac)?;
    let response = UnverifiedDeviceResponse::parse::<MAX>(wire.as_bytes(), profile)?;
    let document = response.document_at(0)?.ok_or(TestError::Missing)?;
    let input = crate::validate_device_mac_profile::validate_device_mac_profile(&document)?;
    verify_mac(&mdoc_crypto::ReallyMeCrypto, &key, input, PAYLOAD)?;
    Ok(())
}

#[test]
fn native_preferred_mac_headers_authenticate_under_both_iso_profiles() -> Result<(), TestError> {
    for vector in vectors::VECTORS.iter().filter(|v| {
        v.kind == vectors::HeaderKind::Control || v.kind == vectors::HeaderKind::Unsorted
    }) {
        native_vector(vector, IsoEncodingProfile::Iso2021)?;
        native_vector(vector, IsoEncodingProfile::Edition2Draft)?;
    }
    Ok(())
}

#[test]
fn native_2021_mac_accepts_permitted_original_tag_and_float_widths() -> Result<(), TestError> {
    for vector in vectors::VECTORS
        .iter()
        .filter(|v| v.kind == vectors::HeaderKind::Wide)
    {
        native_vector(vector, IsoEncodingProfile::Iso2021)?;
    }
    Ok(())
}

#[test]
fn native_mac_processes_the_critical_authenticated_algorithm() -> Result<(), TestError> {
    for vector in vectors::VECTORS
        .iter()
        .filter(|v| v.kind == vectors::HeaderKind::Critical)
    {
        native_vector(vector, IsoEncodingProfile::Iso2021)?;
        native_vector(vector, IsoEncodingProfile::Edition2Draft)?;
    }
    Ok(())
}

#[test]
fn native_mac_accepts_noncritical_labels_across_the_complete_cbor_integer_domain()
-> Result<(), TestError> {
    for vector in vectors::VECTORS
        .iter()
        .filter(|v| v.kind == vectors::HeaderKind::Integer)
    {
        native_vector(vector, IsoEncodingProfile::Iso2021)?;
        native_vector(vector, IsoEncodingProfile::Edition2Draft)?;
    }
    Ok(())
}
