// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_disclosure_match::{DisclosedField, SelectedFieldMatch};
use crate::{
    DisclosureMatchErrorReason as Reason, DisclosureRequest, DocumentElementAlternatives,
    ElementAlternativeRule, ElementDisclosureDisposition as Disposition, ErrorReason,
    MAX_ALTERNATIVE_SET_ELEMENTS, MAX_DISCLOSURE_MATCH_COMPARISONS, ReaderError, WireErrorReason,
};

pub(crate) struct Work {
    comparisons: usize,
}
impl Work {
    pub(crate) const fn new() -> Self {
        Self { comparisons: 0 }
    }
    pub(crate) fn charge(&mut self) -> Result<(), ReaderError> {
        self.comparisons = self
            .comparisons
            .checked_add(1)
            .ok_or(ErrorReason::LengthOverflow)?;
        if self.comparisons > MAX_DISCLOSURE_MATCH_COMPARISONS {
            return Err(Reason::ResourceLimit.into());
        }
        Ok(())
    }
}
fn find(
    fields: &[DisclosedField<'_>],
    namespace: &str,
    identifier: &str,
    work: &mut Work,
) -> Result<Option<usize>, ReaderError> {
    for (index, field) in fields.iter().enumerate() {
        work.charge()?;
        if field.namespace == namespace && field.identifier == identifier {
            return Ok(Some(index));
        }
    }
    Ok(None)
}
fn mark(fields: &mut [DisclosedField<'_>], index: usize) -> Result<(), ReaderError> {
    fields
        .get_mut(index)
        .ok_or(WireErrorReason::ProviderContract)?
        .used = true;
    Ok(())
}
fn alternative(
    rule: &ElementAlternativeRule<'_>,
    fields: &mut [DisclosedField<'_>],
    work: &mut Work,
) -> Result<Disposition, ReaderError> {
    for (set_index, set) in rule.alternative_sets().iter().enumerate() {
        let mut indices = [0usize; MAX_ALTERNATIVE_SET_ELEMENTS];
        let mut complete = true;
        for (index, target) in set.elements().iter().enumerate() {
            if let Some(found) = find(
                fields,
                target.namespace().as_str(),
                target.identifier().as_str(),
                work,
            )? {
                *indices
                    .get_mut(index)
                    .ok_or(WireErrorReason::ProviderContract)? = found;
            } else {
                complete = false;
                break;
            }
        }
        if complete {
            // Only a whole set covers the source (DIS 10.2.4). Failed earlier
            // preference sets must not mark their partial disclosures as used.
            for index in indices.iter().take(set.elements().len()) {
                mark(fields, *index)?;
            }
            return Ok(Disposition::Alternative { set_index });
        }
    }
    Ok(Disposition::Uncovered)
}

pub(crate) fn evaluate<'a>(
    selection: &'a DisclosureRequest<'a>,
    alternatives: Option<&DocumentElementAlternatives<'_>>,
    fields: &mut [DisclosedField<'_>],
    work: &mut Work,
) -> Result<Vec<SelectedFieldMatch<'a>>, ReaderError> {
    let mut matches = Vec::new();
    matches
        .try_reserve_exact(selection.element_count())
        .map_err(|_| ErrorReason::AllocationFailed)?;
    for namespace in selection.namespaces() {
        for element in namespace.elements() {
            let ns = namespace.namespace().as_str();
            let id = element.identifier().as_str();
            let disposition = if let Some(index) = find(fields, ns, id, work)? {
                let origin = fields
                    .get(index)
                    .ok_or(WireErrorReason::ProviderContract)?
                    .origin;
                mark(fields, index)?;
                Disposition::Direct(origin)
            } else {
                let mut found = None;
                if let Some(alternatives) = alternatives {
                    for rule in alternatives.rules() {
                        work.charge()?;
                        if rule.requested_element().namespace().as_str() == ns
                            && rule.requested_element().identifier().as_str() == id
                        {
                            found = Some(rule);
                            break;
                        }
                    }
                }
                match found {
                    Some(rule) => alternative(rule, fields, work)?,
                    None => Disposition::Uncovered,
                }
            };
            matches.push(SelectedFieldMatch {
                namespace,
                element,
                disposition,
            });
        }
    }
    Ok(matches)
}
