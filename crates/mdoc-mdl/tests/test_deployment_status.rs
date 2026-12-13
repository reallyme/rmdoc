// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed SSI status-list composition and source-binding regressions.

#[path = "../../mdoc-trust/tests/support/mod.rs"]
mod certificate;
#[path = "support/create_status_cwt.rs"]
mod cwt;
#[path = "support/create_deployment.rs"]
mod deployment;
#[path = "support/create_profile.rs"]
mod fixture;
mod support;

use codec_cbor::general::{MapEntry, ValueRef};
use deployment::{
    NOW, SECOND_URI, TestError, Transport, URI, assess, credential, snapshot, with_status,
};
use mdoc_mdl::{ProfileErrorReason, ProfileKind, ProfilePurpose, ProfileTrustErrorReason};
use rmdoc_proto::v1::{DeploymentProfile, DeploymentStatusMechanism as Mechanism};

fn document(
    identifier: bool,
    index: bool,
    anchor: Option<&[u8]>,
) -> Result<codec_cbor::general::EncodedCbor, TestError> {
    let base = credential(&[])?;
    let reference = cwt::references(identifier, index, anchor)?;
    let frame = deployment::frame(reference.as_bytes())?;
    with_status(base.as_bytes(), &ValueRef::Received(&frame))
}
#[test]
fn both_status_mechanisms_use_actual_mso_references_and_real_ssi_verification()
-> Result<(), TestError> {
    for identifier in [false, true] {
        for delegated in [false, true] {
            let document = document(
                identifier,
                !identifier,
                delegated.then_some(deployment::ROOT),
            )?;
            let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
            let uri = if identifier { SECOND_URI } else { URI };
            policy.status_endpoints.push(cwt::endpoint(
                uri,
                if identifier {
                    Mechanism::IdentifierList
                } else {
                    Mechanism::IndexedList
                },
            ));
            let transport = Transport {
                values: vec![(
                    uri,
                    cwt::token(identifier, false, uri, NOW, NOW + 50, true)?,
                )],
                ..Default::default()
            };
            assert!(
                assess(
                    document.as_bytes(),
                    policy,
                    ProfileKind::Edition2Draft,
                    ProfilePurpose::Identification,
                    &transport
                )?
                .is_ok()
            );
            assert_eq!(transport.calls.get(), 1);
        }
    }
    Ok(())
}

#[test]
fn revocation_from_either_advertised_mechanism_dominates_good_or_unavailable()
-> Result<(), TestError> {
    let document = document(true, true, None)?;
    for (first, second) in [
        (Some(false), Some(true)),
        (Some(true), Some(false)),
        (None, Some(true)),
        (Some(true), None),
    ] {
        let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
        policy
            .status_endpoints
            .push(cwt::endpoint(SECOND_URI, Mechanism::IdentifierList));
        policy
            .status_endpoints
            .push(cwt::endpoint(URI, Mechanism::IndexedList));
        let mut transport = Transport::default();
        if let Some(revoked) = first {
            transport.values.push((
                SECOND_URI,
                cwt::token(true, revoked, SECOND_URI, NOW, NOW + 50, true)?,
            ));
        }
        if let Some(revoked) = second {
            transport
                .values
                .push((URI, cwt::token(false, revoked, URI, NOW, NOW + 50, true)?));
        }
        assert_eq!(
            assess(
                document.as_bytes(),
                policy,
                ProfileKind::Edition2Draft,
                ProfilePurpose::Identification,
                &transport
            )?,
            Err(ProfileErrorReason::CredentialRevoked)
        );
        assert_eq!(transport.calls.get(), 2);
    }
    Ok(())
}

#[test]
fn invalid_stale_foreign_and_unprotected_cwts_fail_without_admin_substitution()
-> Result<(), TestError> {
    let document = document(false, true, None)?;
    for case in 0..7 {
        let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
        policy
            .status_endpoints
            .push(cwt::endpoint(URI, Mechanism::IndexedList));
        let uri = if case == 0 { SECOND_URI } else { URI };
        let issued = if case == 1 {
            NOW + 1
        } else if case == 2 {
            NOW - 60
        } else {
            NOW
        };
        let expires = if case == 3 { NOW } else { NOW + 50 };
        let mut token = cwt::token(case == 4, false, uri, issued, expires, case != 5)?;
        if case == 6 {
            *token.last_mut().ok_or(TestError::Missing)? ^= 1;
        }
        let transport = Transport {
            values: vec![(URI, token)],
            ..Default::default()
        };
        assert_eq!(
            assess(
                document.as_bytes(),
                policy,
                ProfileKind::Edition2Draft,
                ProfilePurpose::Identification,
                &transport
            )?,
            Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
        );
    }
    Ok(())
}

#[test]
fn authenticated_uri_is_not_permission_to_contact_an_unapproved_endpoint() -> Result<(), TestError>
{
    let document = document(false, true, None)?;
    let policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
    let transport = Transport::default();
    assert_eq!(
        assess(
            document.as_bytes(),
            policy,
            ProfileKind::Edition2Draft,
            ProfilePurpose::Identification,
            &transport
        )?,
        Err(ProfileErrorReason::Trust(
            ProfileTrustErrorReason::Unavailable
        ))
    );
    assert_eq!(transport.calls.get(), 0);
    Ok(())
}

#[test]
fn selected_status_trust_point_cannot_be_replaced_by_the_presented_chain() -> Result<(), TestError>
{
    let foreign = include_bytes!("../../../vectors/issuer-trust/foreign-root.der");
    let document = document(false, true, Some(foreign))?;
    let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
    policy
        .status_endpoints
        .push(cwt::endpoint(URI, Mechanism::IndexedList));
    let transport = Transport {
        values: vec![(URI, cwt::token(false, false, URI, NOW, NOW + 50, true)?)],
        ..Default::default()
    };
    assert_eq!(
        assess(
            document.as_bytes(),
            policy,
            ProfileKind::Edition2Draft,
            ProfilePurpose::Identification,
            &transport
        )?,
        Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
    );
    Ok(())
}

#[test]
fn future_only_status_mechanisms_do_not_synthesize_a_good_decision() -> Result<(), TestError> {
    let base = credential(&[])?;
    let status = [MapEntry::new(
        ValueRef::Text("future"),
        ValueRef::Bytes(&[1]),
    )];
    let document = with_status(base.as_bytes(), &ValueRef::Map(&status))?;
    let policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
    assert_eq!(
        assess(
            document.as_bytes(),
            policy,
            ProfileKind::Edition2Draft,
            ProfilePurpose::Identification,
            &Transport::default()
        )?,
        Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
    );
    Ok(())
}

#[test]
fn status_signer_suite_and_eku_are_selected_independently_of_document_signing()
-> Result<(), TestError> {
    use mdoc_crypto::Sign1Suite;
    use rmdoc_proto::v1::DeploymentStatusSignature as Signature;
    let document = document(false, true, None)?;
    for (suite, signature, leaf) in [
        (
            Sign1Suite::Es256P256,
            Signature::Es256P256,
            deployment::LEAF,
        ),
        (
            Sign1Suite::Es384P384,
            Signature::Es384P384,
            include_bytes!("../../../vectors/issuer-trust/deployment-leaf-p384.der").as_slice(),
        ),
        (
            Sign1Suite::Es512P521,
            Signature::Es512P521,
            include_bytes!("../../../vectors/issuer-trust/deployment-leaf-p521.der").as_slice(),
        ),
    ] {
        let transport = Transport {
            values: vec![(
                URI,
                cwt::token_for(false, false, URI, NOW, NOW + 50, true, (suite, leaf))?,
            )],
            ..Default::default()
        };
        for case in 0..3 {
            let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
            let mut endpoint = cwt::endpoint(URI, Mechanism::IndexedList);
            endpoint.signature = signature.into();
            if case == 1 {
                endpoint.allowed_extended_key_usage_oids.clear();
            }
            if case == 2 {
                endpoint.signature = if signature == Signature::Es256P256 {
                    Signature::Es384P384
                } else {
                    Signature::Es256P256
                }
                .into();
            }
            policy.status_endpoints.push(endpoint);
            let result = assess(
                document.as_bytes(),
                policy,
                ProfileKind::Edition2Draft,
                ProfilePurpose::Identification,
                &transport,
            )?;
            if case == 0 {
                assert!(result.is_ok(), "{suite:?}");
            } else {
                assert_eq!(
                    result,
                    Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn good_mso_list_cannot_replace_missing_or_suspended_administrative_status() -> Result<(), TestError>
{
    let document = document(false, true, None)?;
    for suspended in [false, true] {
        let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
        policy
            .status_endpoints
            .push(cwt::endpoint(URI, Mechanism::IndexedList));
        if suspended {
            policy
                .administrative_status
                .get_mut(0)
                .ok_or(TestError::Missing)?
                .state = rmdoc_proto::v1::DeploymentCredentialState::Suspended.into();
        } else {
            policy.administrative_status.clear();
        }
        let transport = Transport {
            values: vec![(URI, cwt::token(false, false, URI, NOW, NOW + 50, true)?)],
            ..Default::default()
        };
        assert_eq!(
            assess(
                document.as_bytes(),
                policy,
                ProfileKind::Edition2Draft,
                ProfilePurpose::Identification,
                &transport
            )?,
            Err(if suspended {
                ProfileErrorReason::CredentialSuspended
            } else {
                ProfileErrorReason::Trust(ProfileTrustErrorReason::Unavailable)
            })
        );
    }
    Ok(())
}

#[test]
fn offline_policy_never_downgrades_invalid_evidence_after_an_unavailable_source()
-> Result<(), TestError> {
    use mdoc_mdl::{CredentialFreshnessPolicy, MdlProfilePolicy, StatusAssurance};
    use rmdoc_proto::v1::DeploymentAdministrativePolicy;
    let document = document(true, true, None)?;
    let selected = MdlProfilePolicy::new(
        ProfileKind::Edition2Draft,
        ProfilePurpose::Identification,
        3600,
        CredentialFreshnessPolicy::ShortLivedMso {
            max_duration_seconds: 86_400,
            max_status_age_seconds: 60,
        },
    );
    for invalid in [None, Some(URI), Some(SECOND_URI)] {
        let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
        policy.administrative_policy = DeploymentAdministrativePolicy::AllowProfileUnknown.into();
        policy
            .status_endpoints
            .push(cwt::endpoint(SECOND_URI, Mechanism::IdentifierList));
        policy
            .status_endpoints
            .push(cwt::endpoint(URI, Mechanism::IndexedList));
        let mut transport = Transport::default();
        if let Some(uri) = invalid {
            transport
                .values
                .push((uri, zeroize::Zeroizing::new(vec![0xff])));
        }
        let result = deployment::assess_with_policy(
            document.as_bytes(),
            policy,
            &selected,
            &transport,
            NOW,
            &deployment::TRANSACTION,
        )?;
        if invalid.is_none() {
            assert_eq!(
                result.map(|value| value.1),
                Ok(StatusAssurance::ShortLivedTechnicalWindow)
            );
        } else {
            assert_eq!(
                result,
                Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
            );
        }
        assert_eq!(transport.calls.get(), 2);
    }
    Ok(())
}

struct UnavailableAdministration<'a>(&'a Transport);
impl mdoc_mdl::DeploymentStatusTransport for UnavailableAdministration<'_> {
    fn observe_administration(
        &self,
        _: &mdoc_mdl::AuthenticatedMdlClaims<'_>,
        _: u64,
    ) -> Result<Option<mdoc_mdl::TrustedDeploymentSnapshot>, mdoc_mdl::DeploymentError> {
        Err(mdoc_mdl::DeploymentErrorReason::Unavailable.into())
    }
    fn retrieve(
        &self,
        endpoint: &rmdoc_proto::v1::DeploymentStatusEndpoint,
        now: u64,
    ) -> Result<mdoc_mdl::DeploymentStatusCwt, mdoc_mdl::DeploymentError> {
        mdoc_mdl::DeploymentStatusTransport::retrieve(self.0, endpoint, now)
    }
}
#[test]
fn unavailable_administration_cannot_hide_a_subsequent_invalid_authenticated_list()
-> Result<(), TestError> {
    let document = document(false, true, None)?;
    let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
    policy.administrative_policy =
        rmdoc_proto::v1::DeploymentAdministrativePolicy::AllowProfileUnknown.into();
    policy.administrative_source_id = vec![7; 32].into();
    policy.administrative_status.clear();
    policy
        .status_endpoints
        .push(cwt::endpoint(URI, Mechanism::IndexedList));
    let transport = Transport {
        values: vec![(URI, zeroize::Zeroizing::new(vec![0xff]))],
        ..Default::default()
    };
    let selected = mdoc_mdl::MdlProfilePolicy::new(
        ProfileKind::Edition2Draft,
        ProfilePurpose::Identification,
        3600,
        mdoc_mdl::CredentialFreshnessPolicy::ShortLivedMso {
            max_duration_seconds: 86_400,
            max_status_age_seconds: 60,
        },
    );
    assert_eq!(
        deployment::assess_with_policy(
            document.as_bytes(),
            policy,
            &selected,
            &UnavailableAdministration(&transport),
            NOW,
            &deployment::TRANSACTION
        )?,
        Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract))
    );
    Ok(())
}

#[test]
fn identifier_extensions_are_authenticated_opaque_data_and_metadata_keys_are_typed()
-> Result<(), TestError> {
    let document = document(true, false, None)?;
    for case in 0..9 {
        let metadata_key = match case {
            2 => ValueRef::Bytes(&[1]),
            3 => ValueRef::Array(&[]),
            4 => ValueRef::Map(&[]),
            5 => ValueRef::Bool(true),
            _ => ValueRef::Text("future"),
        };
        let metadata = [
            MapEntry::new(metadata_key, ValueRef::Unsigned(1)),
            MapEntry::new(ValueRef::Unsigned(0), ValueRef::Map(&[])),
            MapEntry::new(ValueRef::Negative(0), ValueRef::Bytes(&[1])),
        ];
        let entries = [MapEntry::new(
            ValueRef::Bytes(&[8]),
            ValueRef::Map(&metadata),
        )];
        let known = if case == 8 {
            ValueRef::Array(&[])
        } else {
            ValueRef::Map(&entries)
        };
        let mut fields = vec![MapEntry::new(ValueRef::Text("identifiers"), known)];
        if case == 0 || case == 6 {
            fields.push(MapEntry::new(
                ValueRef::Text("aggregation_uri"),
                if case == 6 {
                    ValueRef::Unsigned(1)
                } else {
                    ValueRef::Text("https://status.example.test/aggregate")
                },
            ));
            fields.push(MapEntry::new(
                ValueRef::Text("future_extension"),
                ValueRef::Map(&[]),
            ));
        }
        if case == 7 {
            fields.push(MapEntry::new(ValueRef::Unsigned(1), ValueRef::Unsigned(2)));
        }
        let claims = support::encoded(&ValueRef::Map(&[
            MapEntry::new(ValueRef::Unsigned(2), ValueRef::Text(SECOND_URI)),
            MapEntry::new(ValueRef::Unsigned(6), ValueRef::Unsigned(NOW)),
            MapEntry::new(ValueRef::Unsigned(4), ValueRef::Unsigned(NOW + 50)),
            MapEntry::new(ValueRef::Unsigned(65530), ValueRef::Map(&fields)),
        ]))?;
        let bytes = cwt::sign_claims(
            claims.as_bytes(),
            true,
            true,
            (mdoc_crypto::Sign1Suite::Es256P256, deployment::LEAF),
        )?;
        let mut policy = snapshot(document.as_bytes(), DeploymentProfile::Edition2Draft)?;
        policy
            .status_endpoints
            .push(cwt::endpoint(SECOND_URI, Mechanism::IdentifierList));
        let transport = Transport {
            values: vec![(SECOND_URI, bytes)],
            ..Default::default()
        };
        let result = assess(
            document.as_bytes(),
            policy,
            ProfileKind::Edition2Draft,
            ProfilePurpose::Identification,
            &transport,
        )?;
        if case <= 1 {
            assert!(result.is_ok(), "permitted case {case}");
        } else {
            assert_eq!(
                result,
                Err(ProfileErrorReason::Trust(ProfileTrustErrorReason::Contract)),
                "invalid case {case}"
            );
        }
        assert_eq!(
            transport.calls.get(),
            1,
            "aggregation metadata never authorizes another fetch"
        );
    }
    Ok(())
}
