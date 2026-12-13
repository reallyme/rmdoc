// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::match_mdl_age::{alternatives, threshold};
use crate::{
    AgeBindingErrorReason as Reason, MdlAgeBinding, MdlAgeTargetRoute, MdlError,
    UnverifiedMdlAgeMatch,
};
use mdoc_core::{ElementIdentifier, Namespace, RequestedElement};

impl<'a> UnverifiedMdlAgeMatch<'a> {
    fn bind(
        &'a self,
        namespace: &'a Namespace,
        identifier: &'a ElementIdentifier,
        source: &'a RequestedElement<'a>,
        route: MdlAgeTargetRoute,
    ) -> Result<MdlAgeBinding<'a>, MdlError> {
        let requested =
            threshold(namespace.as_str(), identifier.as_str())?.ok_or(Reason::NotAgeTarget)?;
        // Standards prefer an eligible true witness first, then false. Min/max
        // is over disclosed candidates; it cannot attest to undisclosed inventory.
        let candidate = self
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, v)| v.answer && v.threshold >= requested)
            .min_by_key(|(_, v)| v.threshold)
            .or_else(|| {
                self.candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| !v.answer && v.threshold <= requested)
                    .max_by_key(|(_, v)| v.threshold)
            })
            .map(|(index, _)| index);
        Ok(MdlAgeBinding {
            owner: self,
            source,
            namespace,
            identifier,
            route,
            threshold: requested,
            candidate,
        })
    }
    /// Select one exact original direct age target by its namespace/element positions.
    /// # Errors
    /// Return fixed original-index, wrong-target or age-identifier reasons.
    pub fn requested_age(
        &'a self,
        namespace_index: usize,
        element_index: usize,
    ) -> Result<MdlAgeBinding<'a>, MdlError> {
        let selection = self
            .coverage
            .request()
            .plan()
            .document(self.coverage.request_id())?;
        let namespace = selection
            .namespaces()
            .get(namespace_index)
            .ok_or(Reason::NamespaceIndex)?;
        let source = namespace
            .elements()
            .get(element_index)
            .ok_or(Reason::ElementIndex)?;
        self.bind(
            namespace.namespace(),
            source.identifier(),
            source,
            MdlAgeTargetRoute::Requested {
                namespace_index,
                element_index,
            },
        )
    }
    /// Select one exact declared alternative age member, preserving source retention.
    /// This establishes neither the other members nor the whole alternative set.
    /// # Errors
    /// Return fixed absent/rule/set/member, wrong-target or age-syntax reasons.
    pub fn alternative_age(
        &'a self,
        rule_index: usize,
        set_index: usize,
        member_index: usize,
    ) -> Result<MdlAgeBinding<'a>, MdlError> {
        let alternatives = alternatives(self.coverage).ok_or(Reason::AlternativesAbsent)?;
        let rule = alternatives
            .rules()
            .get(rule_index)
            .ok_or(Reason::RuleIndex)?;
        let set = rule
            .alternative_sets()
            .get(set_index)
            .ok_or(Reason::SetIndex)?;
        let target = set
            .elements()
            .get(member_index)
            .ok_or(Reason::MemberIndex)?;
        self.bind(
            target.namespace(),
            target.identifier(),
            rule.selection(),
            MdlAgeTargetRoute::Alternative {
                rule_index,
                set_index,
                member_index,
            },
        )
    }
}
