// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::validate_iso_cbor::map_codec_error;
use crate::{
    ElementIdentifier, KeyAuthorizationErrorReason, KeyAuthorizations, Namespace, ReaderError,
    WireErrorReason,
};

/// Scope of a parsed policy grant, without authentication or trust evidence.
///
/// This fixed classification contains no identifiers and may be copied safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAuthorizationScope {
    /// The policy grants every element in this exact namespace.
    Namespace,
    /// The policy grants this exact element within its namespace.
    Element,
}

impl KeyAuthorizations<'_> {
    /// Find the parsed grant for an exactly qualified element; absence grants nothing.
    ///
    /// A caller must separately authenticate the MSO and bind this policy to the
    /// verified device key. This is content comparison, not a trust decision.
    ///
    /// # Errors
    /// Returns fixed provider/schema failures without including the search keys.
    pub fn scope_for(
        &self,
        namespace: &Namespace,
        element: &ElementIdentifier,
    ) -> Result<Option<KeyAuthorizationScope>, ReaderError> {
        self.scope_for_exact(namespace.as_str(), element.as_str())
    }

    pub(crate) fn whole_namespace_allows(&self, namespace: &str) -> Result<bool, ReaderError> {
        if let Some(names) = self.whole_namespaces.as_ref() {
            for name in names.children().map_err(map_codec_error)? {
                let name = name.map_err(map_codec_error)?;
                if name
                    .frame()
                    .as_text()
                    .map_err(|_| KeyAuthorizationErrorReason::ExpectedNamespaceText)?
                    == namespace
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(crate) fn scope_for_exact(
        &self,
        namespace: &str,
        element: &str,
    ) -> Result<Option<KeyAuthorizationScope>, ReaderError> {
        if self.whole_namespace_allows(namespace)? {
            return Ok(Some(KeyAuthorizationScope::Namespace));
        }
        // 2021 9.1.2.4 / DIS 12.3.4 permit both disjoint grant forms. Failure
        // to match a whole-namespace entry must still consult individual grants.
        if let Some(map) = self.data_elements.as_ref() {
            let mut fields = map.children().map_err(map_codec_error)?;
            while let Some(key) = fields.next() {
                let key = key.map_err(map_codec_error)?;
                let name = key
                    .frame()
                    .as_text()
                    .map_err(|_| KeyAuthorizationErrorReason::ExpectedNamespaceText)?;
                let identifiers = fields
                    .next()
                    .ok_or(WireErrorReason::ProviderContract)?
                    .map_err(map_codec_error)?;
                if name != namespace {
                    continue;
                }
                for identifier in identifiers.children().map_err(map_codec_error)? {
                    let identifier = identifier.map_err(map_codec_error)?;
                    if identifier
                        .frame()
                        .as_text()
                        .map_err(|_| KeyAuthorizationErrorReason::ExpectedElementText)?
                        == element
                    {
                        return Ok(Some(KeyAuthorizationScope::Element));
                    }
                }
            }
        }
        Ok(None)
    }
}
