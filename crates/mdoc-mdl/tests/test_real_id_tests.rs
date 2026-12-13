// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Current US REAL ID issuer-policy gates over independently signed claims.
#[path = "support/create_profile.rs"]
mod fixture;
mod support;
use codec_cbor::general::{EncodedCbor, ValueRef};
use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};
use mdoc_mdl::{
    AAMVA_NAMESPACE, FederalAcceptanceBasis, ISO_MDL_NAMESPACE, IssuerAuthorization, MdlDocument,
    NoDrivingConstraintRules, ProfileErrorReason as Reason, ProfileKind, ProfilePurpose,
    UtcMdlPolicyClock, verify_mdl_profile,
};
use mdoc_verifier::prepare_ssi_issuer_input;

const EXPIRY: &ValueRef<'static> = &ValueRef::Text("2030-01-01");

fn signed<'a>(
    extra: impl IntoIterator<Item = (&'a str, &'a str, ValueRef<'a>)>,
) -> Result<EncodedCbor, support::TestError> {
    let mut fields = vec![(
        ISO_MDL_NAMESPACE,
        "expiry_date",
        ValueRef::Tag(1004, EXPIRY),
    )];
    fields.extend(extra);
    fixture::signed_response(&fields, "2023-11-15T00:13:20Z", false)
}
fn reason(
    bytes: &[u8],
    encoding: IsoEncodingProfile,
    trust: &fixture::Trust<'_>,
    status: fixture::Status,
) -> Result<Option<Reason>, support::TestError> {
    reason_for(
        bytes,
        encoding,
        trust,
        status,
        ProfileKind::UsRealIdFederalWaiver,
    )
}
fn reason_for(
    bytes: &[u8],
    encoding: IsoEncodingProfile,
    trust: &fixture::Trust<'_>,
    status: fixture::Status,
    kind: ProfileKind,
) -> Result<Option<Reason>, support::TestError> {
    let response = UnverifiedDeviceResponse::parse::<65536>(bytes, encoding)?;
    let doc = response
        .document_at(0)?
        .ok_or(support::TestError::Missing)?;
    let mdl = MdlDocument::parse(&doc)?;
    let input = prepare_ssi_issuer_input(&doc)?;
    let policy = fixture::policy(kind, ProfilePurpose::Identification);
    Ok(verify_mdl_profile(
        &mdl,
        &input,
        &policy,
        &[mdoc_crypto::Sign1Suite::Es256P256],
        &UtcMdlPolicyClock::new(fixture::NOW),
        trust,
        &status,
        &NoDrivingConstraintRules,
    )
    .err()
    .map(|error| error.reason()))
}

#[test]
fn current_federal_profile_requires_tsa_approval_and_iso2021() -> Result<(), support::TestError> {
    let bytes = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))])?;
    let approved = fixture::Trust::default();
    assert_eq!(
        reason(
            bytes.as_bytes(),
            IsoEncodingProfile::Iso2021,
            &approved,
            fixture::Status::Good
        )?,
        None
    );
    let agency = fixture::Trust {
        authorization: IssuerAuthorization::UsRealId {
            basis: FederalAcceptanceBasis::AgencyPolicy,
        },
        ..Default::default()
    };
    assert_eq!(
        reason(
            bytes.as_bytes(),
            IsoEncodingProfile::Iso2021,
            &agency,
            fixture::Status::Good
        )?,
        Some(Reason::WrongAuthorization)
    );
    assert_eq!(
        reason(
            bytes.as_bytes(),
            IsoEncodingProfile::Edition2Draft,
            &approved,
            fixture::Status::Good
        )?,
        Some(Reason::EncodingTargetMismatch)
    );
    Ok(())
}

#[test]
fn missing_f_cannot_be_replaced_by_edl_or_other_namespaces() -> Result<(), support::TestError> {
    for fields in [
        vec![(ISO_MDL_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))],
        vec![(AAMVA_NAMESPACE, "EDL_credential", ValueRef::Unsigned(1))],
        vec![(AAMVA_NAMESPACE, "EDL_credential.v2", ValueRef::Unsigned(1))],
        vec![(AAMVA_NAMESPACE, "dhs_compliance", ValueRef::Text("F"))],
    ] {
        let bytes = signed(fields)?;
        assert_eq!(
            reason(
                bytes.as_bytes(),
                IsoEncodingProfile::Iso2021,
                &fixture::Trust::default(),
                fixture::Status::Good
            )?,
            Some(Reason::MissingDisclosure(
                mdoc_mdl::ProfileField::DhsCompliance
            ))
        );
    }
    Ok(())
}

#[test]
fn temporary_lawful_status_is_not_automatic_noncompliance() -> Result<(), support::TestError> {
    for temporary in [None, Some(ValueRef::Unsigned(1))] {
        let mut fields = vec![(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))];
        if let Some(value) = temporary {
            fields.push((AAMVA_NAMESPACE, "DHS_temporary_lawful_status", value));
        }
        let bytes = signed(fields)?;
        assert_eq!(
            reason(
                bytes.as_bytes(),
                IsoEncodingProfile::Iso2021,
                &fixture::Trust::default(),
                fixture::Status::Good
            )?,
            None
        );
    }
    Ok(())
}

#[test]
fn waiver_effective_dates_expiration_and_freshness_are_independent_of_f()
-> Result<(), support::TestError> {
    let bytes = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))])?;
    for (trust, expected) in [
        (
            fixture::Trust {
                observed: fixture::NOW
                    .checked_sub(60)
                    .ok_or(support::TestError::Missing)?,
                ..Default::default()
            },
            None,
        ),
        (
            fixture::Trust {
                observed: fixture::NOW
                    .checked_sub(61)
                    .ok_or(support::TestError::Missing)?,
                ..Default::default()
            },
            Some(Reason::StaleEvidence),
        ),
        (
            fixture::Trust {
                observed: fixture::NOW
                    .checked_sub(1)
                    .ok_or(support::TestError::Missing)?,
                until: fixture::NOW,
                ..Default::default()
            },
            Some(Reason::StaleEvidence),
        ),
        (
            fixture::Trust {
                not_before: fixture::NOW
                    .checked_add(1)
                    .ok_or(support::TestError::Missing)?,
                ..Default::default()
            },
            Some(Reason::PolicyNotEffective),
        ),
        (
            fixture::Trust {
                authorization: IssuerAuthorization::Aamva1_6,
                ..Default::default()
            },
            Some(Reason::WrongAuthorization),
        ),
    ] {
        assert_eq!(
            reason(
                bytes.as_bytes(),
                IsoEncodingProfile::Iso2021,
                &trust,
                fixture::Status::Good
            )?,
            expected
        );
    }
    Ok(())
}

#[test]
fn issuer_approval_never_substitutes_for_credential_status() -> Result<(), support::TestError> {
    let bytes = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))])?;
    for (status, expected) in [
        (fixture::Status::Revoked, Reason::CredentialRevoked),
        (fixture::Status::Unknown, Reason::CredentialStatusRequired),
        (fixture::Status::Stale, Reason::StaleEvidence),
        (fixture::Status::Future, Reason::FutureEvidence),
    ] {
        assert_eq!(
            reason(
                bytes.as_bytes(),
                IsoEncodingProfile::Iso2021,
                &fixture::Trust::default(),
                status
            )?,
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn signed_compliance_is_exact_text_and_never_a_truthy_value() -> Result<(), support::TestError> {
    for (value, expected) in [
        (
            ValueRef::Bool(true),
            mdoc_mdl::MdlErrorReason::IncorrectType,
        ),
        (
            ValueRef::Unsigned(1),
            mdoc_mdl::MdlErrorReason::IncorrectType,
        ),
        (ValueRef::Text("f"), mdoc_mdl::MdlErrorReason::InvalidCode),
        (ValueRef::Text(" F"), mdoc_mdl::MdlErrorReason::InvalidCode),
    ] {
        let bytes = signed([(AAMVA_NAMESPACE, "DHS_compliance", value)])?;
        assert_eq!(
            reason(
                bytes.as_bytes(),
                IsoEncodingProfile::Iso2021,
                &fixture::Trust::default(),
                fixture::Status::Good
            )?,
            Some(Reason::Mdl(expected.into()))
        );
    }
    Ok(())
}

#[test]
fn general_real_id_verification_does_not_require_a_tsa_program_waiver()
-> Result<(), support::TestError> {
    let bytes = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))])?;
    let issuer = fixture::Trust {
        authorization: IssuerAuthorization::UsRealIdIssuer,
        ..Default::default()
    };
    for encoding in [
        IsoEncodingProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft,
    ] {
        assert_eq!(
            reason_for(
                bytes.as_bytes(),
                encoding,
                &issuer,
                fixture::Status::Good,
                ProfileKind::UsRealId
            )?,
            None
        );
        let expected = if encoding == IsoEncodingProfile::Iso2021 {
            Reason::WrongAuthorization
        } else {
            Reason::EncodingTargetMismatch
        };
        assert_eq!(
            reason_for(
                bytes.as_bytes(),
                encoding,
                &issuer,
                fixture::Status::Good,
                ProfileKind::UsRealIdFederalWaiver
            )?,
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn general_real_id_still_requires_qualified_us_issuance_and_compliant_signed_claims()
-> Result<(), support::TestError> {
    let issuer = fixture::Trust {
        authorization: IssuerAuthorization::UsRealIdIssuer,
        ..Default::default()
    };
    let noncompliant = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("N"))])?;
    assert_eq!(
        reason_for(
            noncompliant.as_bytes(),
            IsoEncodingProfile::Iso2021,
            &issuer,
            fixture::Status::Good,
            ProfileKind::UsRealId
        )?,
        Some(Reason::RealIdNonCompliant)
    );
    let compliant = signed([(AAMVA_NAMESPACE, "DHS_compliance", ValueRef::Text("F"))])?;
    let generic = fixture::Trust {
        authorization: IssuerAuthorization::Aamva1_6,
        ..Default::default()
    };
    assert_eq!(
        reason_for(
            compliant.as_bytes(),
            IsoEncodingProfile::Iso2021,
            &generic,
            fixture::Status::Good,
            ProfileKind::UsRealId
        )?,
        Some(Reason::WrongAuthorization)
    );
    Ok(())
}
