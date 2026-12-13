// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_issuer_subject::{
    ensure_issuer_only_iso_sources, issuer_value, match_disclosed_subject,
};
use crate::parse_document::QualifiedValue;
use crate::{
    AAMVA_NAMESPACE, AamvaAttributeValue, AamvaDocument, AgeConclusion, AuthenticatedMdlClaims,
    CredentialFreshnessPolicy, CredentialState, CredentialStatusEvidence, EuMdlDocument,
    FederalAcceptanceBasis, ISO_MDL_NAMESPACE, IsoAttribute, IsoAttributeValue,
    IssuerAuthorization, MdlDate, MdlDateKind, MdlDocument, MdlPolicyClock, MdlProfilePolicy,
    ParsedAamvaAttribute, ParsedIsoAttribute, ProfileError, ProfileErrorReason, ProfileField,
    ProfileKind, StatusAssurance,
};
use mdoc_core::IsoEncodingProfile;

pub(crate) fn check_models(mdl: &MdlDocument<'_>, kind: ProfileKind) -> Result<(), ProfileError> {
    let encoding = mdl.document().response().encoding_profile();
    match kind {
        // 6 CFR 37.8(b) incorporates ISO/IEC 18013-5:2021 for current federal mDL
        // acceptance. Forward-looking draft support remains a separate profile.
        ProfileKind::Iso2021 | ProfileKind::UsRealIdFederalWaiver
            if encoding != IsoEncodingProfile::Iso2021 =>
        {
            return Err(ProfileErrorReason::EncodingTargetMismatch.into());
        }
        ProfileKind::Edition2Draft if encoding == IsoEncodingProfile::Iso2021 => {
            return Err(ProfileErrorReason::EncodingTargetMismatch.into());
        }
        ProfileKind::Aamva1_6 | ProfileKind::UsRealId | ProfileKind::UsRealIdFederalWaiver => {
            AamvaDocument::parse(mdl)?;
        }
        ProfileKind::European2026 => {
            EuMdlDocument::parse(mdl)?;
        }
        _ => {}
    }
    ensure_issuer_only_iso_sources(mdl)
}

pub(crate) fn issuer_field<'a>(
    claims: &AuthenticatedMdlClaims<'a>,
    namespace: &str,
    name: &str,
) -> Result<Option<QualifiedValue<'a>>, ProfileError> {
    issuer_value(claims.mdl(), namespace, name)
}

pub(crate) fn check_issuer_and_dates(
    claims: &AuthenticatedMdlClaims<'_>,
    policy: &MdlProfilePolicy<'_>,
    clock: &impl MdlPolicyClock,
    now: u64,
) -> Result<(), ProfileError> {
    age_conclusion(claims, 0)?;
    let issuer = claims.issuer_profile();
    issuer.check_authority(now, policy.authority_max_age())?;
    let country = issuer.subject().country()?;
    if let (Some(certificate), Some(effective)) = (
        issuer.subject().certificate_jurisdiction()?,
        issuer.subject().effective_jurisdiction()?,
    ) && certificate != effective
    {
        return Err(ProfileErrorReason::IssuerJurisdictionMismatch.into());
    }
    match policy.kind() {
        ProfileKind::Aamva1_6
            if !matches!(
                issuer.authorization(),
                IssuerAuthorization::Aamva1_6
                    | IssuerAuthorization::UsRealIdIssuer
                    | IssuerAuthorization::UsRealId { .. }
            ) =>
        {
            return Err(ProfileErrorReason::WrongAuthorization.into());
        }
        ProfileKind::UsRealId | ProfileKind::UsRealIdFederalWaiver => {
            // 6 CFR 37.8(a) requires current TSA waiver/list approval. An agency's
            // decision to accept mDLs cannot replace that independent condition.
            if policy.kind() == ProfileKind::UsRealIdFederalWaiver
                && !matches!(
                    issuer.authorization(),
                    IssuerAuthorization::UsRealId {
                        basis: FederalAcceptanceBasis::TsaWaiver,
                    }
                )
            {
                return Err(ProfileErrorReason::WrongAuthorization.into());
            }
            if !matches!(
                issuer.authorization(),
                IssuerAuthorization::UsRealIdIssuer | IssuerAuthorization::UsRealId { .. }
            ) {
                return Err(ProfileErrorReason::WrongAuthorization.into());
            }
            if country != "US" {
                return Err(ProfileErrorReason::WrongCountry.into());
            }
            let jurisdiction = issuer
                .subject()
                .effective_jurisdiction()?
                .ok_or(ProfileErrorReason::WrongAuthorization)?;
            // State assignment and current waiver/agency scope come from the
            // trusted registry. This check only enforces its US subdivision form.
            if jurisdiction.len() != 5
                || !jurisdiction.starts_with("US-")
                || !jurisdiction
                    .get(3..)
                    .is_some_and(|suffix| suffix.bytes().all(|b| b.is_ascii_uppercase()))
            {
                return Err(ProfileErrorReason::WrongAuthorization.into());
            }
            let field = issuer_field(claims, AAMVA_NAMESPACE, "DHS_compliance")?.ok_or(
                ProfileErrorReason::MissingDisclosure(ProfileField::DhsCompliance),
            )?;
            let value =
                ParsedAamvaAttribute::parse(field.identifier, field.encoded, encoding(claims))?;
            if !matches!(value.value(), AamvaAttributeValue::Text(text) if text.as_str() == "F") {
                return Err(ProfileErrorReason::RealIdNonCompliant.into());
            }
        }
        ProfileKind::European2026 => {
            if !matches!(issuer.authorization(), IssuerAuthorization::European { .. }) {
                return Err(ProfileErrorReason::WrongAuthorization.into());
            }
            // Regulation (EU) 2026/2266 covers Union licences; other European national
            // profiles require their own explicit ISO/national acceptance policy.
            if ![
                "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
                "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
            ]
            .contains(&country)
            {
                return Err(ProfileErrorReason::WrongCountry.into());
            }
        }
        _ => {}
    }
    match_disclosed_subject(claims.mdl(), issuer.subject())?;
    let expiry = issuer_field(claims, ISO_MDL_NAMESPACE, "expiry_date")?.ok_or(
        ProfileErrorReason::MissingDisclosure(ProfileField::ExpiryDate),
    )?;
    let expiry = ParsedIsoAttribute::parse(expiry.identifier, expiry.encoded, encoding(claims))?;
    let IsoAttributeValue::Date(expiry) = expiry.value() else {
        return Err(ProfileErrorReason::ProviderContract.into());
    };
    let expiry_order = compare_date(expiry, now, claims, clock)?;
    // Local instant policy is exclusive at timestamp expiry. Full-date instead
    // includes the issuer-calendar day; it is never silently converted to midnight.
    if expiry_order.is_lt() || (expiry.kind() == MdlDateKind::UtcTimestamp && expiry_order.is_eq())
    {
        return Err(ProfileErrorReason::AdministrativelyExpired.into());
    }
    if let Some(field) = issuer_field(claims, ISO_MDL_NAMESPACE, "issue_date")? {
        let issue = ParsedIsoAttribute::parse(field.identifier, field.encoded, encoding(claims))?;
        let IsoAttributeValue::Date(issue) = issue.value() else {
            return Err(ProfileErrorReason::ProviderContract.into());
        };
        // 2021 7.2.1 requires issue_date no later than MSO validFrom. The
        // DIS 13.4.2 removes that relationship; do not import it into the draft.
        if compare_date(issue, now, claims, clock)?.is_gt()
            || (encoding(claims) == IsoEncodingProfile::Iso2021
                && compare_date(
                    issue,
                    claims.authenticated_mso().validity_info.valid_from,
                    claims,
                    clock,
                )?
                .is_gt())
        {
            return Err(ProfileErrorReason::IssueDateInvalid.into());
        }
        if issue.kind() == expiry.kind() && issue.as_str() > expiry.as_str() {
            return Err(ProfileErrorReason::IssueDateInvalid.into());
        }
    }
    Ok(())
}
pub(crate) fn encoding(claims: &AuthenticatedMdlClaims<'_>) -> IsoEncodingProfile {
    claims.mdl().document().response().encoding_profile()
}
pub(crate) fn compare_date(
    date: &MdlDate<'_>,
    at: u64,
    claims: &AuthenticatedMdlClaims<'_>,
    clock: &impl MdlPolicyClock,
) -> Result<core::cmp::Ordering, ProfileError> {
    match date.kind() {
        MdlDateKind::FullDate => Ok(date.as_str().cmp(
            clock
                .issuer_calendar_date(claims.issuer_profile().subject(), at)?
                .as_str()?,
        )),
        MdlDateKind::UtcTimestamp => {
            let at = i64::try_from(at).map_err(|_| ProfileErrorReason::ClockRange)?;
            Ok((*date.unix_seconds()?).cmp(&at))
        }
    }
}
pub(crate) fn check_status(
    claims: &AuthenticatedMdlClaims<'_>,
    policy: &MdlProfilePolicy<'_>,
    evidence: &CredentialStatusEvidence,
    now: u64,
) -> Result<StatusAssurance, ProfileError> {
    let max_age = match policy.freshness() {
        CredentialFreshnessPolicy::RequireStatus { max_age_seconds } => max_age_seconds,
        CredentialFreshnessPolicy::ShortLivedMso {
            max_status_age_seconds,
            ..
        } => max_status_age_seconds,
    };
    match evidence.state()? {
        CredentialState::Revoked => Err(ProfileErrorReason::CredentialRevoked.into()),
        CredentialState::Suspended => Err(ProfileErrorReason::CredentialSuspended.into()),
        CredentialState::Good => {
            evidence.check_good(now, max_age)?;
            Ok(StatusAssurance::FreshCredentialStatus)
        }
        CredentialState::Unknown => {
            let CredentialFreshnessPolicy::ShortLivedMso {
                max_duration_seconds,
                ..
            } = policy.freshness()
            else {
                return Err(ProfileErrorReason::CredentialStatusRequired.into());
            };
            // Regulation (EU) 2026/2266 Article 6 requires revocation for technical
            // validity exceeding one hour. Local policy may choose a shorter cap.
            const EU_SHORT_LIVED_SECONDS: u64 = 3600;
            let cap = if policy.kind() == ProfileKind::European2026 {
                max_duration_seconds.min(EU_SHORT_LIVED_SECONDS)
            } else {
                max_duration_seconds
            };
            let validity = &claims.authenticated_mso().validity_info;
            let duration = validity
                .valid_until
                .checked_sub(validity.valid_from)
                .ok_or(ProfileErrorReason::ProviderContract)?;
            if duration > cap {
                return Err(ProfileErrorReason::CredentialStatusRequired.into());
            }
            Ok(StatusAssurance::ShortLivedTechnicalWindow)
        }
    }
}
pub(crate) fn check_age(
    claims: &AuthenticatedMdlClaims<'_>,
    threshold: u8,
) -> Result<AgeConclusion, ProfileError> {
    let conclusion = age_conclusion(claims, threshold)?;
    if conclusion != AgeConclusion::AtLeastRequested {
        return Err(ProfileErrorReason::AgeNotEstablished.into());
    }
    Ok(conclusion)
}
pub(crate) fn age_conclusion(
    claims: &AuthenticatedMdlClaims<'_>,
    threshold: u8,
) -> Result<AgeConclusion, ProfileError> {
    let mut accumulator = crate::evaluate_age::AgeIntervalAccumulator::new();
    if let Some(namespaces) = claims.mdl().document().issuer_signed().namespaces() {
        for namespace in namespaces.namespaces().map_err(crate::MdlError::from)? {
            let namespace = namespace.map_err(crate::MdlError::from)?;
            if namespace.name().as_str() == ISO_MDL_NAMESPACE {
                for item in namespace.items().map_err(crate::MdlError::from)? {
                    let item = item.map_err(crate::MdlError::from)?;
                    if let Some(IsoAttribute::AgeOver(age)) =
                        IsoAttribute::from_identifier(item.element_identifier().as_str())?
                    {
                        let value = ParsedIsoAttribute::parse(
                            item.element_identifier().as_str(),
                            item.element_value_cbor(),
                            encoding(claims),
                        )?;
                        let IsoAttributeValue::Flag(flag) = value.value() else {
                            return Err(ProfileErrorReason::ProviderContract.into());
                        };
                        accumulator.add(age, flag.value()?)?;
                    }
                }
            }
        }
    }
    Ok(accumulator.conclusion(threshold)?)
}
