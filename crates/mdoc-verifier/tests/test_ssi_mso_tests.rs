// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact authenticated MSO bytes, source ownership and content grant composition.
#[path = "support/create_ssi_mso.rs"]
mod fixture;
#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod trust;
use fixture::{Grant, Mode, TestError, fixture};
use mdoc_core::{
    ErrorReason, IsoEncodingProfile, KeyAuthorizationErrorReason as KeyReason,
    UnverifiedDeviceResponse, WireErrorReason,
};
use mdoc_crypto::ReallyMeCrypto;
use mdoc_trust::{IssuerCertificateScope, SsiCertificateSignatures};
use mdoc_verifier::{
    SsiAuthenticatedMso, SsiAuthenticatedMsoView, SsiMsoContentBindings, VerificationErrorReason,
    authenticate_ssi_issuer_with_trust, bind_ssi_authenticated_mso, prepare_ssi_issuer_input,
    verify_ssi_mso_content_bindings,
};
use zeroize::Zeroizing;
type Protected = Zeroizing<Vec<u8>>;
static_assertions::assert_impl_all!(SsiAuthenticatedMso<'static,Protected>:zeroize::ZeroizeOnDrop,Send,Sync);
static_assertions::assert_not_impl_any!(SsiAuthenticatedMso<'static,Protected>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(SsiAuthenticatedMsoView<'static,Protected>:Clone,Copy,core::fmt::Display);
static_assertions::assert_not_impl_any!(SsiMsoContentBindings<'static,Protected>:Clone,Copy,core::fmt::Display);
#[test]
fn actual_ssi_key_context_and_original_payload_bind_all_components() -> Result<(), TestError> {
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        for grant in [Grant::Namespace, Grant::Element] {
            let fixture = fixture(Mode::Common, grant, Some("device_value"))?;
            let root =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
            let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
            let input = prepare_ssi_issuer_input(&document)?;
            let status = trust::Status::new(None);
            let issuer = authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &status,
            )?;
            assert_eq!(status.calls.get(), 1);
            let raw = bind_ssi_authenticated_mso(&issuer)?;
            assert_eq!(raw.as_encoded(), fixture.mso.as_slice());
            assert!(core::ptr::eq(raw.issuer(), &issuer));
            let view = raw.view()?;
            assert!(core::ptr::eq(view.owner(), &raw));
            assert_eq!(view.mso().as_encoded(), fixture.mso.as_slice());
            assert_eq!(view.mso().document_type().as_str(), fixture::TYPE);
            let bindings = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
            assert!(core::ptr::eq(bindings.authenticated_mso(), &view));
            assert!(core::ptr::eq(
                bindings.issuer_integrity().value_digests(),
                view.mso().value_digests()
            ));
            assert!(core::ptr::eq(
                bindings.device_authorizations().device_namespaces(),
                document.device_signed().namespaces()
            ));
            assert_eq!(bindings.issuer_integrity().matched_item_count(), 1);
            assert_eq!(bindings.device_authorizations().matched_element_count(), 1);
            assert_eq!(status.calls.get(), 1);
            assert_eq!(format!("{raw:?}"), "SsiAuthenticatedMso(REDACTED)");
            assert_eq!(format!("{view:?}"), "SsiAuthenticatedMsoView(REDACTED)");
            assert_eq!(format!("{bindings:?}"), "SsiMsoContentBindings(REDACTED)");
        }
    }
    Ok(())
}
#[test]
fn missing_and_uncovered_device_grants_never_become_authorization() -> Result<(), TestError> {
    for (grant, element, reason) in [
        (
            Grant::Absent,
            "age_over_21",
            KeyReason::MissingAuthorizations,
        ),
        (Grant::Element, "other", KeyReason::ElementNotAuthorized),
    ] {
        let fixture = fixture(Mode::Common, grant, Some(element))?;
        let root = UnverifiedDeviceResponse::parse::<65536>(
            fixture.response.as_bytes(),
            IsoEncodingProfile::Iso2021,
        )?;
        let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        let issuer = authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &trust::Status::new(None),
        )?;
        let raw = bind_ssi_authenticated_mso(&issuer)?;
        let view = raw.view()?;
        assert_eq!(
            verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)
                .err()
                .map(|e| e.reason()),
            Some(VerificationErrorReason::Reader(
                ErrorReason::KeyAuthorization(reason).into()
            ))
        );
    }
    Ok(())
}
#[test]
fn absent_issuer_and_empty_device_data_preserve_zero_counts_without_device_proof()
-> Result<(), TestError> {
    let fixture = fixture(Mode::NoIssuerItems, Grant::Absent, None)?;
    let root = UnverifiedDeviceResponse::parse::<65536>(
        fixture.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        trust::NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        trust::configured,
        &SsiCertificateSignatures,
        &trust::Status::new(None),
    )?;
    let raw = bind_ssi_authenticated_mso(&issuer)?;
    let view = raw.view()?;
    let binding = verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?;
    assert_eq!(binding.issuer_integrity().matched_item_count(), 0);
    assert!(binding.issuer_integrity().issuer_namespaces().is_none());
    assert_eq!(binding.device_authorizations().matched_element_count(), 0);
    Ok(())
}
#[test]
fn wider_signed_mso_tag_is_preserved_in_2021_and_rejected_under_draft_profile()
-> Result<(), TestError> {
    let fixture = fixture(Mode::WideTag, Grant::Absent, None)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let root = UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
        let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        let issuer = authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &trust::Status::new(None),
        );
        if profile == IsoEncodingProfile::Edition2Draft {
            assert_eq!(
                issuer.err().map(|error| error.reason()),
                Some(VerificationErrorReason::IssuerAuthenticationFailed)
            );
            continue;
        }
        let issuer = issuer?;
        assert_eq!(
            bind_ssi_authenticated_mso(&issuer)?.as_encoded(),
            fixture.mso.as_slice()
        );
    }
    Ok(())
}
#[test]
fn invalid_signed_content_and_unsupported_profiles_do_not_produce_mso_receipts()
-> Result<(), TestError> {
    for mode in [
        Mode::BadDigest,
        Mode::BadSignature,
        Mode::ForeignDocument,
        Mode::DuplicateVersion,
        Mode::EmptyGrant,
    ] {
        let fixture = fixture(mode, Grant::Absent, None)?;
        let profile = IsoEncodingProfile::Iso2021;
        let root = UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
        let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        assert_eq!(
            authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &trust::Status::new(None)
            )
            .err()
            .map(|e| e.reason()),
            Some(VerificationErrorReason::IssuerAuthenticationFailed)
        );
    }
    Ok(())
}

#[test]
fn signed_nonpreferred_headers_and_unused_out_of_range_digest_ids_reject() -> Result<(), TestError>
{
    for (mode, expected) in [
        (
            Mode::NonpreferredMap,
            ErrorReason::Wire(WireErrorReason::EncodingRule),
        ),
        (
            Mode::ExtraDigest,
            ErrorReason::ValueDigests(mdoc_core::ValueDigestsErrorReason::DigestIdOutOfRange),
        ),
    ] {
        let fixture = fixture(mode, Grant::Absent, None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let root =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
            let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
            let input = prepare_ssi_issuer_input(&document)?;
            let issuer = match authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &trust::Status::new(None),
            ) {
                Ok(issuer) => issuer,
                Err(error)
                    if error.reason() == VerificationErrorReason::IssuerAuthenticationFailed =>
                {
                    // Shared validation may reject either malformed encoding or
                    // an invalid digest range before the local MSO binder. Both
                    // boundaries must prevent an authenticated model receipt.
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            assert_eq!(
                bind_ssi_authenticated_mso(&issuer)
                    .err()
                    .map(|e| e.reason()),
                Some(VerificationErrorReason::Reader(expected.into()))
            );
        }
    }
    Ok(())
}

#[test]
fn authenticated_device_key_container_does_not_claim_public_key_import() -> Result<(), TestError> {
    let fixture = fixture(Mode::PrivateDeviceKey, Grant::Absent, None)?;
    let root = UnverifiedDeviceResponse::parse::<65536>(
        fixture.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let issuer = authenticate_ssi_issuer_with_trust(
        &input,
        trust::NOW,
        IssuerCertificateScope::MobileDrivingLicence,
        trust::configured,
        &SsiCertificateSignatures,
        &trust::Status::new(None),
    )?;
    let raw = bind_ssi_authenticated_mso(&issuer)?;
    let view = raw.view()?;
    let key = view.mso().device_key_info().unverified_device_key_cbor();
    assert!(key.windows(3).any(|bytes| bytes == b"\x23\x58\x20"));
    assert_eq!(raw.as_encoded(), fixture.mso.as_slice());
    // There is deliberately no usable-key or device-proof type in this result.
    assert_eq!(
        verify_ssi_mso_content_bindings(&ReallyMeCrypto, &view)?
            .device_authorizations()
            .matched_element_count(),
        0
    );
    Ok(())
}

#[test]
fn opaque_resolver_context_cannot_substitute_the_actual_successful_ssi_key() -> Result<(), TestError>
{
    let fixture = fixture(Mode::Common, Grant::Absent, None)?;
    let root = UnverifiedDeviceResponse::parse::<65536>(
        fixture.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let spki = ssi_x509::certificate_subject_public_key_info(trust::LEAF)
        .map_err(|_| TestError::Fixture)?;
    let key = spki.public_key.into_zeroizing();
    let calls = std::cell::Cell::new(0);
    let issuer = mdoc_verifier::authenticate_ssi_issuer_input(
        &input,
        trust::NOW,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        |_, _| {
            calls.set(1);
            Some((
                ssi_mdoc::MdocCertificatePathValidation {
                    public_key: key,
                    not_before_unix: 1_699_999_900,
                    not_after_unix: 1_700_000_100,
                    iaca_not_before_unix: 1_600_000_000,
                    iaca_not_after_unix: 1_900_000_000,
                },
                Zeroizing::new(vec![9; 65]),
            ))
        },
    )?;
    assert_eq!(issuer.context().as_slice(), &[9; 65]);
    assert_eq!(
        bind_ssi_authenticated_mso(&issuer)?.as_encoded(),
        fixture.mso.as_slice()
    );
    assert_eq!(calls.get(), 1);
    Ok(())
}

#[test]
fn oversized_callback_key_rejects_before_shared_transfer_and_destroys_context()
-> Result<(), TestError> {
    struct Context<'a>(&'a std::cell::Cell<bool>);
    impl Drop for Context<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    impl zeroize::ZeroizeOnDrop for Context<'_> {}
    let fixture = fixture(Mode::Common, Grant::Absent, None)?;
    let root = UnverifiedDeviceResponse::parse::<65536>(
        fixture.response.as_bytes(),
        IsoEncodingProfile::Iso2021,
    )?;
    let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
    let input = prepare_ssi_issuer_input(&document)?;
    let dropped = std::cell::Cell::new(false);
    let result = mdoc_verifier::authenticate_ssi_issuer_input(
        &input,
        trust::NOW,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        |_, _| {
            Some((
                ssi_mdoc::MdocCertificatePathValidation {
                    public_key: zeroize::Zeroizing::new(vec![0; 66]),
                    not_before_unix: 1_699_999_900,
                    not_after_unix: 1_700_000_100,
                    iaca_not_before_unix: 1_600_000_000,
                    iaca_not_after_unix: 1_900_000_000,
                },
                Context(&dropped),
            ))
        },
    );
    assert_eq!(
        result.err().map(|e| e.reason()),
        Some(VerificationErrorReason::MsoBinding(
            mdoc_verifier::MsoBindingErrorReason::IssuerKeyLimit
        ))
    );
    assert!(dropped.get());
    Ok(())
}

#[test]
fn existing_ssi_timestamp_rules_reject_fractional_and_numeric_utc_forms() -> Result<(), TestError> {
    for mode in [
        Mode::FractionalSigned,
        Mode::OffsetSigned,
        Mode::FractionalExpectedUpdate,
    ] {
        let fixture = fixture(mode, Grant::Absent, None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let root =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
            let document = root.document_at(0)?.ok_or(TestError::Fixture)?;
            let input = prepare_ssi_issuer_input(&document)?;
            assert_eq!(
                authenticate_ssi_issuer_with_trust(
                    &input,
                    trust::NOW,
                    IssuerCertificateScope::MobileDrivingLicence,
                    trust::configured,
                    &SsiCertificateSignatures,
                    &trust::Status::new(None)
                )
                .err()
                .map(|error| error.reason()),
                Some(VerificationErrorReason::IssuerAuthenticationFailed)
            );
        }
    }
    Ok(())
}

#[test]
fn draft_rfu_is_authenticated_without_stripping_and_2021_rejects_it() -> Result<(), TestError> {
    let fixture = fixture(Mode::DraftExtension, Grant::Absent, None)?;
    for profile in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        let response =
            UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile)?;
        let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
        let input = prepare_ssi_issuer_input(&document)?;
        let result = authenticate_ssi_issuer_with_trust(
            &input,
            trust::NOW,
            IssuerCertificateScope::MobileDrivingLicence,
            trust::configured,
            &SsiCertificateSignatures,
            &trust::Status::new(None),
        );
        if profile == IsoEncodingProfile::Iso2021 {
            assert_eq!(
                result.err().map(|error| error.reason()),
                Some(VerificationErrorReason::IssuerAuthenticationFailed)
            );
        } else {
            let issuer = result?;
            let raw = bind_ssi_authenticated_mso(&issuer)?;
            assert_eq!(raw.as_encoded(), fixture.mso.as_slice());
            assert_eq!(
                raw.as_encoded().as_ptr(),
                issuer.verified_document().signed_mso_cbor().as_ptr()
            );
        }
    }
    Ok(())
}

#[test]
fn exact_issuer_item_headers_and_future_minor_versions_select_the_iso_profile()
-> Result<(), TestError> {
    for mode in [
        Mode::WideItemTag,
        Mode::WideItemBstr,
        Mode::WrongWideItemDigest,
        Mode::FutureMinor,
    ] {
        let fixture = fixture(mode, Grant::Absent, None)?;
        for profile in [
            IsoEncodingProfile::Iso2021,
            IsoEncodingProfile::Edition2Draft,
        ] {
            let parsed =
                UnverifiedDeviceResponse::parse::<65536>(fixture.response.as_bytes(), profile);
            if mode == Mode::WideItemBstr
                || (profile == IsoEncodingProfile::Edition2Draft && mode != Mode::FutureMinor)
            {
                assert_eq!(
                    parsed.err().map(|error| error.reason()),
                    Some(ErrorReason::Wire(WireErrorReason::EncodingRule))
                );
                continue;
            }
            let response = parsed?;
            let document = response.document_at(0)?.ok_or(TestError::Fixture)?;
            let input = prepare_ssi_issuer_input(&document)?;
            let expected = mode != Mode::WrongWideItemDigest
                && (mode != Mode::FutureMinor || profile == IsoEncodingProfile::Edition2Draft);
            let result = authenticate_ssi_issuer_with_trust(
                &input,
                trust::NOW,
                IssuerCertificateScope::MobileDrivingLicence,
                trust::configured,
                &SsiCertificateSignatures,
                &trust::Status::new(None),
            );
            if expected {
                let issuer = result?;
                let raw = bind_ssi_authenticated_mso(&issuer)?;
                assert_eq!(raw.as_encoded(), fixture.mso.as_slice());
            } else {
                assert_eq!(
                    result.err().map(|error| error.reason()),
                    Some(VerificationErrorReason::IssuerAuthenticationFailed)
                );
            }
        }
    }
    Ok(())
}
