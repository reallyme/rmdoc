// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Retained signed responses exercise accepted and rejected complete batches.
use mdoc_fuzz::{InvariantError, InvariantReason, exercise_batch_acceptance};
#[test]
fn retained_batches_include_success_and_failure() -> Result<(), InvariantError> {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/batch_acceptance");
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for file in std::fs::read_dir(folder).map_err(|_| InvariantReason::InvalidSchema)? {
        let file = file.map_err(|_| InvariantReason::InvalidSchema)?;
        let bytes = zeroize::Zeroizing::new(
            std::fs::read(file.path()).map_err(|_| InvariantReason::InvalidSchema)?,
        );
        if exercise_batch_acceptance(&bytes)? {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(accepted > 0);
    assert!(rejected > 0);
    Ok(())
}

const PROGRAM_PREFIX_BYTES: usize = 3;
const MAX_RESPONSE_BYTES: usize = 4096;

fn response_program(
    flags: u8,
    version: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, InvariantError> {
    use codec_cbor::general::{
        LengthPolicy, Limits, MapEntry, Profile, ValueRef, encode, frame_exact,
    };
    use mdoc_core::{IsoEncodingProfile, UnverifiedDeviceResponse};

    let source = include_bytes!("../seeds/batch_acceptance/positive-1")
        .get(PROGRAM_PREFIX_BYTES..)
        .ok_or(InvariantReason::InvalidSchema)?;
    let response =
        UnverifiedDeviceResponse::parse::<MAX_RESPONSE_BYTES>(source, IsoEncodingProfile::Iso2021)
            .map_err(|_| InvariantReason::InvalidSchema)?;
    let document = response
        .document_at(0)
        .map_err(|_| InvariantReason::InvalidSchema)?
        .ok_or(InvariantReason::InvalidSchema)?;
    let document = frame_exact(
        document.as_encoded(),
        Limits::default(),
        LengthPolicy::DefiniteOnly,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    // Only the unauthenticated outer version varies. Reusing the received
    // document keeps issuer and device signature fixtures independently valid.
    let documents = [ValueRef::Received(&document)];
    let fields = [
        MapEntry::new(ValueRef::Text("version"), ValueRef::Text(version)),
        MapEntry::new(ValueRef::Text("status"), ValueRef::Unsigned(0)),
        MapEntry::new(ValueRef::Text("documents"), ValueRef::Array(&documents)),
    ];
    let encoded = encode(
        &ValueRef::Map(&fields),
        Profile::preferred(),
        Limits::default(),
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let capacity = PROGRAM_PREFIX_BYTES
        .checked_add(encoded.as_bytes().len())
        .ok_or(InvariantReason::InvalidSchema)?;
    let mut program = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    program.extend_from_slice(&[flags, 18, 18]);
    program.extend_from_slice(encoded.as_bytes());
    Ok(program)
}

fn matcher_rejection(
    input: &[u8],
    draft: bool,
) -> Result<Option<mdoc_core::ErrorReason>, InvariantError> {
    use mdoc_core::{
        DeviceRequestPlan, DisclosureRequest, DocumentRequestId, DocumentType, ElementIdentifier,
        IsoEncodingProfile, Namespace, RequestPlanProfile, RequestedElement, RequestedNamespace,
        RetentionIntent, UnverifiedDeviceResponse, encode_device_request,
        match_document_disclosures,
    };

    let wire = input
        .get(PROGRAM_PREFIX_BYTES..)
        .ok_or(InvariantReason::InvalidSchema)?;
    let response = UnverifiedDeviceResponse::parse::<MAX_RESPONSE_BYTES>(
        wire,
        if draft {
            IsoEncodingProfile::Edition2Draft
        } else {
            IsoEncodingProfile::Iso2021
        },
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let kind = DocumentType::new(mdoc_mdl::MDL_DOCUMENT_TYPE)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let ns =
        Namespace::new(mdoc_mdl::ISO_MDL_NAMESPACE).map_err(|_| InvariantReason::InvalidSchema)?;
    let age = ElementIdentifier::new("age_over_18").map_err(|_| InvariantReason::InvalidSchema)?;
    let fields = [RequestedElement::new(
        &age,
        RetentionIntent::TransactionOnly,
    )];
    let namespaces =
        [RequestedNamespace::new(&ns, &fields).map_err(|_| InvariantReason::InvalidSchema)?];
    let documents = [
        DisclosureRequest::new(&kind, &namespaces).map_err(|_| InvariantReason::InvalidSchema)?
    ];
    let plan = DeviceRequestPlan::new(
        if draft {
            RequestPlanProfile::Edition2Draft
        } else {
            RequestPlanProfile::Iso2021
        },
        &documents,
        None,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    let request = encode_device_request::<MAX_RESPONSE_BYTES>(&plan)
        .map_err(|_| InvariantReason::InvalidSchema)?;
    let document = response
        .document_at(0)
        .map_err(|_| InvariantReason::InvalidSchema)?
        .ok_or(InvariantReason::InvalidSchema)?;
    Ok(
        match_document_disclosures(&request, DocumentRequestId::new(0), &document)
            .err()
            .map(|error| error.reason()),
    )
}

#[test]
fn original_unsupported_major_mutation_is_a_normal_rejection() -> Result<(), InvariantError> {
    let input = include_bytes!("../seeds/batch_acceptance/unsupported-response-major");
    assert_eq!(
        matcher_rejection(input, true)?,
        Some(mdoc_core::ErrorReason::ResponseWire(
            mdoc_core::ResponseWireErrorReason::RequestMajorExceeded,
        )),
    );
    assert!(!exercise_batch_acceptance(input)?);
    Ok(())
}

#[test]
fn unsupported_majors_preserve_typed_reader_rejection_for_both_profiles()
-> Result<(), InvariantError> {
    use mdoc_core::{ErrorReason, ResponseWireErrorReason, VersionErrorReason};

    for flags in [0u8, 1u8] {
        for (version, reason) in [
            (
                "0.0",
                ErrorReason::Version(VersionErrorReason::UnsupportedMajor),
            ),
            (
                "00.9",
                ErrorReason::Version(VersionErrorReason::UnsupportedMajor),
            ),
            (
                "2.0",
                ErrorReason::ResponseWire(ResponseWireErrorReason::RequestMajorExceeded),
            ),
            (
                "02.0",
                ErrorReason::ResponseWire(ResponseWireErrorReason::RequestMajorExceeded),
            ),
            (
                "99999999999999999999.0",
                ErrorReason::ResponseWire(ResponseWireErrorReason::RequestMajorExceeded),
            ),
        ] {
            let input = response_program(flags, version)?;
            assert_eq!(matcher_rejection(&input, flags != 0)?, Some(reason));
            assert!(!exercise_batch_acceptance(&input)?);
        }
    }
    Ok(())
}

#[test]
fn supported_majors_keep_unknown_minors_and_original_signed_documents() -> Result<(), InvariantError>
{
    for flags in [0u8, 1u8] {
        for version in ["1.0", "1.99999999999999999999", "01.000999"] {
            let input = response_program(flags, version)?;
            assert_eq!(matcher_rejection(&input, flags != 0)?, None);
            assert!(exercise_batch_acceptance(&input)?);
        }
    }
    Ok(())
}

#[test]
fn malformed_versions_remain_normal_oracle_rejections() -> Result<(), InvariantError> {
    use mdoc_core::{
        ErrorReason, IsoEncodingProfile, UnverifiedDeviceResponse, VersionErrorReason,
    };

    for flags in [0u8, 1u8] {
        for version in ["1", "1.", "1.x", "-1.0"] {
            let input = response_program(flags, version)?;
            let wire = input
                .get(PROGRAM_PREFIX_BYTES..)
                .ok_or(InvariantReason::InvalidSchema)?;
            let result = UnverifiedDeviceResponse::parse::<MAX_RESPONSE_BYTES>(
                wire,
                if flags == 0 {
                    IsoEncodingProfile::Iso2021
                } else {
                    IsoEncodingProfile::Edition2Draft
                },
            );
            assert_eq!(
                result.err().map(|error| error.reason()),
                Some(ErrorReason::Version(VersionErrorReason::InvalidSyntax))
            );
            assert!(!exercise_batch_acceptance(&input)?);
        }
    }
    Ok(())
}
