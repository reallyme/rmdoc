// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{
    DisclosureRequest, ElementAlternativeRule, ElementAlternativeSet, ElementIdentifier,
    ElementReference, MAX_ALTERNATIVE_SET_ELEMENTS, MAX_DOCUMENT_ALTERNATIVE_REFERENCES,
    MAX_DOCUMENT_ALTERNATIVE_RULES, MAX_ELEMENT_ALTERNATIVE_SETS, Namespace,
};

use crate::RequestError;
use crate::create_selection::collect_bounded;
use crate::define_request_error::from_core;
use crate::v1::{AlternativeRules, ElementReference as Reference, RequestErrorReason as Reason};

pub(crate) struct ReferenceInput {
    namespace: Namespace,
    identifier: ElementIdentifier,
}

impl ReferenceInput {
    fn copy(reference: &Reference) -> Result<Self, RequestError> {
        Ok(Self {
            namespace: Namespace::new(&reference.namespace).map_err(from_core)?,
            identifier: ElementIdentifier::new(&reference.identifier).map_err(from_core)?,
        })
    }

    fn as_reference(&self) -> ElementReference<'_> {
        ElementReference::new(&self.namespace, &self.identifier)
    }
}

pub(crate) struct RuleInput {
    source: ReferenceInput,
    sets: Vec<Vec<ReferenceInput>>,
}

pub(crate) fn copy_rules(input: &AlternativeRules) -> Result<Vec<RuleInput>, RequestError> {
    let mut references = 0usize;
    collect_bounded(input.rules.iter(), MAX_DOCUMENT_ALTERNATIVE_RULES, |rule| {
        let source = rule.source.as_option().ok_or(Reason::InvalidReference)?;
        let sets = collect_bounded(rule.sets.iter(), MAX_ELEMENT_ALTERNATIVE_SETS, |set| {
            references = references
                .checked_add(set.elements.len())
                .ok_or(Reason::InputLimit)?;
            if references > MAX_DOCUMENT_ALTERNATIVE_REFERENCES {
                return Err(Reason::InputLimit.into());
            }
            collect_bounded(
                set.elements.iter(),
                MAX_ALTERNATIVE_SET_ELEMENTS,
                ReferenceInput::copy,
            )
        })?;
        Ok(RuleInput {
            source: ReferenceInput::copy(source)?,
            sets,
        })
    })
}

pub(crate) struct RuleReferences<'a> {
    source: ElementReference<'a>,
    sets: Vec<Vec<ElementReference<'a>>>,
}

pub(crate) fn borrow_references(
    input: &[RuleInput],
) -> Result<Vec<RuleReferences<'_>>, RequestError> {
    collect_bounded(input.iter(), MAX_DOCUMENT_ALTERNATIVE_RULES, |rule| {
        let sets = collect_bounded(rule.sets.iter(), MAX_ELEMENT_ALTERNATIVE_SETS, |set| {
            collect_bounded(set.iter(), MAX_ALTERNATIVE_SET_ELEMENTS, |element| {
                Ok(element.as_reference())
            })
        })?;
        Ok(RuleReferences {
            source: rule.source.as_reference(),
            sets,
        })
    })
}

pub(crate) fn borrow_alternative_sets<'a>(
    rules: &'a [RuleReferences<'a>],
) -> Result<Vec<Vec<ElementAlternativeSet<'a>>>, RequestError> {
    collect_bounded(rules.iter(), MAX_DOCUMENT_ALTERNATIVE_RULES, |rule| {
        collect_bounded(rule.sets.iter(), MAX_ELEMENT_ALTERNATIVE_SETS, |set| {
            ElementAlternativeSet::new(set).map_err(from_core)
        })
    })
}

pub(crate) fn bind_rules<'a>(
    document: &'a DisclosureRequest<'a>,
    rules: &'a [RuleReferences<'a>],
    sets: &'a [Vec<ElementAlternativeSet<'a>>],
) -> Result<Vec<ElementAlternativeRule<'a>>, RequestError> {
    collect_bounded(
        rules.iter().zip(sets),
        MAX_DOCUMENT_ALTERNATIVE_RULES,
        |(rule, sets)| ElementAlternativeRule::new(document, &rule.source, sets).map_err(from_core),
    )
}
