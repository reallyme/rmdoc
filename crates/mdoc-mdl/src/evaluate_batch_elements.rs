// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_batch_work::{Work, count, increment};
use crate::evaluate_age::THRESHOLD_COUNT;
use crate::match_mdl_age::{alternatives, threshold};
use crate::{
    AgeConclusion, MdlAgeBinding, MdlErrorReason, MdlProfileReceipt, ProfileError,
    UnverifiedMdlAgeMatch, bind_mdl_profile_age, bind_session_mdl_age, match_mdl_age_disclosures,
};
use mdoc_core::{
    ElementDisclosureDisposition, MAX_DISCLOSURE_MATCH_FIELDS, UnverifiedDisclosureMatch,
};
use mdoc_verifier::AuthenticatedDocumentAssociation;
use rmdoc_proto::v1::BatchAssociationAcceptance;
use zeroize::Zeroizing;

pub(crate) fn evaluate(
    index: usize,
    association: &AuthenticatedDocumentAssociation<'_>,
    profile: &MdlProfileReceipt<'_>,
    work: &mut Work,
    selected: &mut [bool; MAX_DISCLOSURE_MATCH_FIELDS],
) -> Result<BatchAssociationAcceptance, ProfileError> {
    let source = association.source();
    let ages = if has_age_targets(source, work)? {
        Some(match_mdl_age_disclosures(source, profile.claims().mdl())?)
    } else {
        None
    };
    let selection = source
        .request()
        .plan()
        .document(source.request_id())
        .map_err(crate::MdlError::from)?;
    let mut row = BatchAssociationAcceptance {
        association_index: count(index)?,
        request_id: source.request_id().value(),
        ..Default::default()
    };
    let mut exact = source.elements();
    for (namespace_index, namespace) in selection.namespaces().iter().enumerate() {
        for (element_index, element) in namespace.elements().iter().enumerate() {
            work.charge(1)?;
            let matched = exact.next().ok_or(MdlErrorReason::ProviderContract)?;
            let mut answer = Zeroizing::new([0u32; 3]);
            if let Some(ages) = ages.as_ref()
                && threshold(
                    namespace.namespace().as_str(),
                    element.identifier().as_str(),
                )?
                .is_some()
            {
                charge_age(work)?;
                let binding = ages.requested_age(namespace_index, element_index)?;
                answer = age_answer(&binding, association, profile)?;
                if answer[0] != 0 {
                    select_age(&binding, selected)?;
                }
            } else if matches!(
                matched.disposition(),
                ElementDisclosureDisposition::Direct(_)
            ) {
                answer[0] = 1;
                let position = present(
                    source,
                    namespace.namespace().as_str(),
                    element.identifier().as_str(),
                    work,
                )?
                .ok_or(MdlErrorReason::ProviderContract)?;
                *selected
                    .get_mut(position)
                    .ok_or(MdlErrorReason::ProviderContract)? = true;
            }
            if answer[0] == 0 {
                answer = alternative_answer(
                    source,
                    ages.as_ref(),
                    association,
                    profile,
                    namespace.namespace().as_str(),
                    element.identifier().as_str(),
                    work,
                    selected,
                )?;
            }
            if answer[0] == 0 {
                increment(&mut row.uncovered_element_count)?;
            }
            row.positive_age_target_count = row
                .positive_age_target_count
                .checked_add(answer[2])
                .ok_or(MdlErrorReason::LengthOverflow)?;
            row.age_not_established_count = row
                .age_not_established_count
                .checked_add(answer[1])
                .ok_or(MdlErrorReason::LengthOverflow)?;
        }
    }
    Ok(row)
}

fn has_age_targets(
    source: &UnverifiedDisclosureMatch<'_>,
    work: &mut Work,
) -> Result<bool, ProfileError> {
    for element in source.elements() {
        work.charge(1)?;
        if threshold(
            element.namespace().namespace().as_str(),
            element.selected_element().identifier().as_str(),
        )?
        .is_some()
        {
            return Ok(true);
        }
    }
    if let Some(alternatives) = alternatives(source) {
        for rule in alternatives.rules() {
            for set in rule.alternative_sets() {
                for target in set.elements() {
                    work.charge(1)?;
                    if threshold(target.namespace().as_str(), target.identifier().as_str())?
                        .is_some()
                    {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

fn charge_age(work: &mut Work) -> Result<(), ProfileError> {
    // Charge both candidate passes plus the original-value witness lookup and
    // issuer-profile consistency scan, even for a short list or absent witness.
    let candidates = THRESHOLD_COUNT
        .checked_mul(2)
        .ok_or(MdlErrorReason::LengthOverflow)?;
    let inventories = MAX_DISCLOSURE_MATCH_FIELDS
        .checked_mul(2)
        .ok_or(MdlErrorReason::LengthOverflow)?;
    work.charge(
        candidates
            .checked_add(inventories)
            .ok_or(MdlErrorReason::LengthOverflow)?,
    )
}
fn age_answer(
    binding: &MdlAgeBinding<'_>,
    association: &AuthenticatedDocumentAssociation<'_>,
    profile: &MdlProfileReceipt<'_>,
) -> Result<Zeroizing<[u32; 3]>, ProfileError> {
    let issuer = bind_mdl_profile_age(binding, profile)?;
    let session = bind_session_mdl_age(&issuer, association)?;
    Ok(Zeroizing::new(match session.conclusion()? {
        AgeConclusion::AtLeastRequested => [1, 0, 1],
        AgeConclusion::BelowRequested => [1, 1, 0],
        AgeConclusion::Undetermined => [0, 0, 0],
    }))
}

#[allow(
    clippy::too_many_arguments,
    reason = "original source, exact age/profile evidence and qualified target are distinct boundaries"
)]
fn alternative_answer(
    source: &UnverifiedDisclosureMatch<'_>,
    ages: Option<&UnverifiedMdlAgeMatch<'_>>,
    association: &AuthenticatedDocumentAssociation<'_>,
    profile: &MdlProfileReceipt<'_>,
    namespace: &str,
    identifier: &str,
    work: &mut Work,
    selected: &mut [bool; MAX_DISCLOSURE_MATCH_FIELDS],
) -> Result<Zeroizing<[u32; 3]>, ProfileError> {
    let Some(alternatives) = alternatives(source) else {
        return Ok(Zeroizing::new([0, 0, 0]));
    };
    for (rule_index, rule) in alternatives.rules().iter().enumerate() {
        work.charge(1)?;
        if rule.requested_element().namespace().as_str() != namespace
            || rule.requested_element().identifier().as_str() != identifier
        {
            continue;
        }
        for (set_index, set) in rule.alternative_sets().iter().enumerate() {
            let mut answer = Zeroizing::new([1u32, 0, 0]);
            let mut pending = Zeroizing::new([false; MAX_DISCLOSURE_MATCH_FIELDS]);
            for (member_index, target) in set.elements().iter().enumerate() {
                work.charge(1)?;
                let member =
                    if threshold(target.namespace().as_str(), target.identifier().as_str())?
                        .is_some()
                    {
                        charge_age(work)?;
                        let ages = ages.ok_or(MdlErrorReason::ProviderContract)?;
                        let binding = ages.alternative_age(rule_index, set_index, member_index)?;
                        let answer = age_answer(&binding, association, profile)?;
                        if answer[0] != 0 {
                            select_age(&binding, &mut pending)?;
                        }
                        answer
                    } else {
                        let position = present(
                            source,
                            target.namespace().as_str(),
                            target.identifier().as_str(),
                            work,
                        )?;
                        if let Some(position) = position {
                            *pending
                                .get_mut(position)
                                .ok_or(MdlErrorReason::ProviderContract)? = true;
                        }
                        Zeroizing::new([u32::from(position.is_some()), 0, 0])
                    };
                if member[0] == 0 {
                    answer[0] = 0;
                    break;
                }
                answer[2] = answer[2]
                    .checked_add(member[2])
                    .ok_or(MdlErrorReason::LengthOverflow)?;
                answer[1] = answer[1]
                    .checked_add(member[1])
                    .ok_or(MdlErrorReason::LengthOverflow)?;
            }
            // DIS 10.2.4 uses the first complete declared set. Failed partial
            // sets cannot contribute negative answers or borrowed fields to it.
            if answer[0] != 0 {
                work.charge(MAX_DISCLOSURE_MATCH_FIELDS)?;
                for (selected, pending) in selected.iter_mut().zip(pending.iter()) {
                    *selected |= *pending;
                }
                return Ok(answer);
            }
        }
        break;
    }
    Ok(Zeroizing::new([0, 0, 0]))
}
fn present(
    source: &UnverifiedDisclosureMatch<'_>,
    namespace: &str,
    identifier: &str,
    work: &mut Work,
) -> Result<Option<usize>, ProfileError> {
    for (position, field) in source.disclosures().enumerate() {
        work.charge(1)?;
        if field.namespace() == namespace && field.identifier() == identifier {
            return Ok(Some(position));
        }
    }
    Ok(None)
}

fn select_age(
    binding: &MdlAgeBinding<'_>,
    selected: &mut [bool; MAX_DISCLOSURE_MATCH_FIELDS],
) -> Result<(), ProfileError> {
    if let Some(index) = binding.candidate {
        let candidate = binding
            .owner
            .candidates
            .get(index)
            .ok_or(MdlErrorReason::ProviderContract)?;
        *selected
            .get_mut(candidate.disclosure_position)
            .ok_or(MdlErrorReason::ProviderContract)? = true;
    }
    Ok(())
}
