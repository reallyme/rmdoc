// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{InvariantError, InvariantReason, MAX_FUZZ_INPUT_BYTES};
use mdoc_trust::{
    MAX_READER_OCSP_URI_BYTES, ReaderCaServiceContext, ReaderCaServiceErrorReason,
    ReaderCaServiceProvider, ReaderIssuingAuthorityKind, ReaderOcspAssessment,
    ReaderOcspRequirement, ReaderServicesErrorReason as Reason, SsiCertificateSignatures,
    resolve_ssi_reader_credential, verify_reader_certificate_profile, verify_reader_ocsp_profile,
};
use ssi_x509::{
    AuthorityAccessMethod, ExtendedKeyUsagePurpose, ObjectIdentifier, parse_cert_der,
    projections::GeneralNameValue, validate_certificate_general_name_uri,
};
use std::cell::Cell;
use zeroize::Zeroizing;

const ROOT: &[u8] = include_bytes!("../seeds/reader_credential/root-der");
const NOW: u64 = 1_700_000_200;
const URI: &str = "https://ocsp.example.invalid/reader";
const OCSP_ACCESS_METHOD_OID: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 1];

struct ServicePolicy<'a> {
    leaf: &'a [u8],
    mode: u8,
    endpoint: Zeroizing<String>,
}
impl ReaderCaServiceProvider for ServicePolicy<'_> {
    fn issuing_authority_kind(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderIssuingAuthorityKind, ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != ROOT
            || context.evaluated_at() != NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        Ok(ReaderIssuingAuthorityKind::OtherReaderCa)
    }
    fn ocsp_requirement(
        &self,
        context: ReaderCaServiceContext<'_>,
    ) -> Result<ReaderOcspRequirement<'_>, ReaderCaServiceErrorReason> {
        if context.reader_certificate().der != self.leaf
            || context.issuing_ca().der != ROOT
            || context.evaluated_at() != NOW
        {
            return Err(ReaderCaServiceErrorReason::Rejected);
        }
        match self.mode {
            0 => Ok(ReaderOcspRequirement::Offered {
                endpoint: &self.endpoint,
            }),
            1 => Ok(ReaderOcspRequirement::NotOffered),
            2 => Ok(ReaderOcspRequirement::Unknown),
            _ => Err(ReaderCaServiceErrorReason::Unavailable),
        }
    }
}

/// Exercise actual credential/CA/source binding and conditional service outcomes.
/// Two selector bytes choose trusted policy/endpoint; remaining bytes are DER.
/// The required-status credential gate runs first and uses the retained snapshot.
/// # Errors
/// Returns fixed schema, source/policy/endpoint binding or rejection invariants.
pub fn exercise_reader_services(input: &[u8]) -> Result<(), InvariantError> {
    if input.len() < 2 || input.len() > MAX_FUZZ_INPUT_BYTES {
        return Ok(());
    }
    let mode = input
        .first()
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 4;
    let endpoint_selector = input
        .get(1)
        .copied()
        .ok_or(InvariantReason::InvalidSchema)?
        % 7;
    let bytes = input.get(2..).ok_or(InvariantReason::InvalidSchema)?;
    let endpoint = Zeroizing::new(match endpoint_selector {
        0 => URI.to_owned(),
        1 => "https://other.example.invalid/reader".to_owned(),
        2 => String::new(),
        3 => "https://ocsp.example.invalid/reader\n".to_owned(),
        5 => "relative/ocsp".to_owned(),
        6 => "https://ocsp.example.invalid/%ZZ".to_owned(),
        _ => "a".repeat(
            MAX_READER_OCSP_URI_BYTES
                .checked_add(1)
                .ok_or(InvariantReason::InvalidSchema)?,
        ),
    });
    let mut configuration = crate::exercise_issuer_trust::configuration()?;
    configuration.trust_roots =
        vec![parse_cert_der(ROOT).map_err(|_| InvariantReason::InvalidSchema)?];
    configuration.now = time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(NOW).map_err(|_| InvariantReason::InvalidSchema)?,
    )
    .map_err(|_| InvariantReason::InvalidSchema)?;
    configuration.policy.required_leaf_eku_any_of = vec![ExtendedKeyUsagePurpose::Other(
        ObjectIdentifier::parse("1.0.18013.5.1.6").ok_or(InvariantReason::InvalidSchema)?,
    )];
    configuration.policy.require_positive_leaf_serial = true;
    let checker = crate::exercise_issuer_trust::Status {
        reason: None,
        calls: Cell::new(0),
        time: Cell::new(0),
    };
    let mut leaf = Zeroizing::new(bytes.to_vec());
    let presented = Zeroizing::new(vec![core::mem::take(&mut *leaf)]);
    let Ok(credential) = resolve_ssi_reader_credential(
        &presented,
        configuration,
        NOW,
        &SsiCertificateSignatures,
        &checker,
    ) else {
        return Ok(());
    };
    let provider = ServicePolicy {
        leaf: bytes,
        mode,
        endpoint,
    };
    for edition in [
        mdoc_core::IsoEncodingProfile::Iso2021,
        mdoc_core::IsoEncodingProfile::Edition2Draft,
    ] {
        if let Ok(profile) = verify_reader_certificate_profile(&credential, &provider, edition)
            && (!core::ptr::eq(profile.credential(), &credential)
                || !core::ptr::eq(profile.ocsp().credential(), &credential)
                || profile.profile() != edition)
        {
            return Err(InvariantReason::BytePreservation.into());
        }
    }
    let result = verify_reader_ocsp_profile(&credential, &provider);
    let expected = match mode {
        2 => Some(Reason::Unassessed),
        3 => Some(Reason::Provider(ReaderCaServiceErrorReason::Unavailable)),
        0 if endpoint_selector >= 2 => Some(Reason::ProviderContract),
        _ => None,
    };
    if let Some(expected) = expected {
        if result.err().map(|error| error.reason()) != Some(expected) {
            return Err(InvariantReason::RejectionReason.into());
        }
        return Ok(());
    }
    if let Ok(profile) = result {
        if !core::ptr::eq(profile.credential(), &credential)
            || checker.calls.get() != 1
            || checker.time.get() != NOW
        {
            return Err(InvariantReason::BytePreservation.into());
        }
        let leaf = credential
            .decision()
            .chain()
            .ok_or(InvariantReason::BytePreservation)?
            .certs
            .first()
            .ok_or(InvariantReason::BytePreservation)?;
        if profile.projections().der().as_ptr() != leaf.der.as_ptr() {
            return Err(InvariantReason::BytePreservation.into());
        }
        let descriptors = &leaf.profile.authority_information_access;
        let original = profile
            .projections()
            .authority_information_access()
            .map_or(&[][..], |access| access.access_descriptions());
        match profile.assessment() {
            ReaderOcspAssessment::RequiredEndpointMatched => {
                let matched = profile
                    .endpoint()
                    .ok_or(InvariantReason::BytePreservation)?;
                if mode != 0
                    || matched != provider.endpoint.as_str()
                    || !descriptors.iter().any(|value| {
                        value.method == AuthorityAccessMethod::Ocsp
                            && value.uri.as_ptr() == matched.as_ptr()
                            && value.uri == matched
                    })
                {
                    return Err(InvariantReason::BytePreservation.into());
                }
                let mut original_match = false;
                for description in original {
                    if description.access_method().content() != OCSP_ACCESS_METHOD_OID {
                        continue;
                    }
                    let GeneralNameValue::UniformResourceIdentifier(uri) =
                        description.access_location().value()
                    else {
                        return Err(InvariantReason::RejectionReason.into());
                    };
                    if uri.as_str().is_empty()
                        || validate_certificate_general_name_uri(uri.as_str()).is_err()
                    {
                        return Err(InvariantReason::RejectionReason.into());
                    }
                    original_match |= uri.as_str() == matched;
                }
                if !original_match {
                    return Err(InvariantReason::BytePreservation.into());
                }
            }
            ReaderOcspAssessment::NotOffered => {
                if mode != 1
                    || profile.endpoint().is_some()
                    || original
                        .iter()
                        .any(|value| value.access_method().content() == OCSP_ACCESS_METHOD_OID)
                {
                    return Err(InvariantReason::RejectionReason.into());
                }
            }
        }
    }
    Ok(())
}
