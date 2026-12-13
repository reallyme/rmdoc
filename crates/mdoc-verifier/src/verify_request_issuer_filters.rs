// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    AuthenticatedCoverageErrorReason as Reason, IssuerFilterAssessment, SsiMsoContentBindings,
    VerificationError,
};
use mdoc_core::UnverifiedDisclosureMatch;
use mdoc_trust::SsiIssuerTrustContext;

pub(crate) fn verify(
    association: &UnverifiedDisclosureMatch<'_>,
    content: &SsiMsoContentBindings<'_, SsiIssuerTrustContext>,
) -> Result<IssuerFilterAssessment, VerificationError> {
    let filters = association
        .request()
        .information()
        .and_then(|info| {
            info.documents()
                .iter()
                .find(|document| document.document_id() == association.request_id())
        })
        .and_then(|info| info.options().issuer_identifiers);
    let Some(filters) = filters else {
        return Ok(IssuerFilterAssessment::NotRequested);
    };
    let identifier = content
        .authenticated_mso()
        .owner()
        .issuer()
        .context()
        .decision()
        .chain()
        .and_then(|chain| chain.certs.first())
        .and_then(|leaf| leaf.authority_key_identifier.as_ref())
        .filter(|value| !value.is_empty())
        .ok_or(Reason::IssuerIdentifierMissing)?;
    // DIS 10.2.4 compares exact keyIdentifier content. An authenticated
    // subject name, configured root or re-hashed identifier is not a substitute.
    if filters
        .iter()
        .any(|filter| crypto_constant_time::ct_eq(filter.as_bytes(), identifier))
    {
        Ok(IssuerFilterAssessment::Matched)
    } else {
        Err(Reason::IssuerIdentifierRejected.into())
    }
}
