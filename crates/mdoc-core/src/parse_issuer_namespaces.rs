// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, MajorType};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    ErrorReason, IsoEncodingProfile, IssuerNamespace, IssuerNamespacesErrorReason,
    IssuerNamespacesIter, Namespace, ReaderError, WireErrorReason,
};

/// Local encoded issuer-namespace map cap, not an ISO limit.
pub const MAX_ISSUER_NAMESPACES_ENCODED_BYTES: usize = 262_144;
/// Local namespace count cap, not an ISO limit.
pub const MAX_ISSUER_NAMESPACES: usize = 32;
/// Local issuer-item count cap per namespace, not an ISO limit.
pub const MAX_ISSUER_ITEMS_PER_NAMESPACE: usize = 64;
/// Local aggregate issuer-item cap per namespace collection, not an ISO limit.
pub const MAX_ISSUER_ITEMS: usize = 256;

/// Schema- and ambiguity-checked issuer namespaces, retaining exact wire inputs.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.3 require nonempty namespace/item
/// collections. 2021 9.1.2.4 / DIS 12.3.4 require namespace-local unique digest
/// IDs below 2^31. This is separate from MSO digest matching, signatures, trust,
/// disclosure completeness, mDL semantics or regional acceptance.
///
/// A collection cannot outlive its protected received bytes:
/// ```compile_fail
/// use mdoc_core::{IsoEncodingProfile, IssuerNameSpaces, ReaderError, SensitiveBytes};
/// fn invalid_lifetime() -> Result<IssuerNameSpaces<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     IssuerNameSpaces::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct IssuerNameSpaces<'a> {
    model: Item<'a>,
    profile: IsoEncodingProfile,
    namespace_count: usize,
    item_count: usize,
}

impl<'a> IssuerNameSpaces<'a> {
    /// Validate all namespaces and embedded items before exposing lookup views.
    ///
    /// Empty maps are rejected; an absent optional nameSpaces container is a
    /// separate caller-visible state. Counts bound eager validation, duplicate
    /// comparison and subsequent original-order iteration without owned PII copies.
    ///
    /// # Errors
    /// Returns fixed encoding, identifier, count, embedded-item or ambiguity reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let model = validate_model(
            encoded,
            profile,
            MAX_ENCODED_BYTES.min(MAX_ISSUER_NAMESPACES_ENCODED_BYTES),
        )?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(IssuerNamespacesErrorReason::ExpectedMap.into());
        }
        let count = header.argument().ok_or(WireErrorReason::ProviderContract)?;
        if count == 0 {
            return Err(IssuerNamespacesErrorReason::EmptyNamespaces.into());
        }
        let namespace_count =
            usize::try_from(count).map_err(|_| IssuerNamespacesErrorReason::TooManyNamespaces)?;
        if namespace_count > MAX_ISSUER_NAMESPACES {
            return Err(IssuerNamespacesErrorReason::TooManyNamespaces.into());
        }
        let mut result = Self {
            model,
            profile,
            namespace_count,
            item_count: 0,
        };
        for namespace in result.namespaces()? {
            let namespace = namespace?;
            if namespace.item_count() == 0 {
                return Err(IssuerNamespacesErrorReason::EmptyItems.into());
            }
            if namespace.item_count() > MAX_ISSUER_ITEMS_PER_NAMESPACE {
                return Err(IssuerNamespacesErrorReason::TooManyItems.into());
            }
            result.item_count = result
                .item_count
                .checked_add(namespace.item_count())
                .ok_or(ErrorReason::LengthOverflow)?;
            if result.item_count > MAX_ISSUER_ITEMS {
                return Err(IssuerNamespacesErrorReason::TooManyTotalItems.into());
            }
            check_items(&namespace)?;
        }
        Ok(result)
    }

    /// Borrow the complete received namespace map in its original order.
    #[must_use]
    pub fn as_encoded(&self) -> &'a [u8] {
        self.model.frame().received_bytes()
    }

    /// Return the bounded namespace count.
    #[must_use]
    pub const fn namespace_count(&self) -> usize {
        self.namespace_count
    }

    /// Return the checked aggregate item count.
    #[must_use]
    pub const fn item_count(&self) -> usize {
        self.item_count
    }

    /// Return the explicitly selected encoding target.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }

    /// Iterate namespaces in received order without sorting, copying or allocation.
    ///
    /// # Errors
    /// Returns a fixed provider-contract failure if a checked receipt is unavailable.
    pub fn namespaces(&self) -> Result<IssuerNamespacesIter<'a>, ReaderError> {
        Ok(IssuerNamespacesIter {
            children: self.model.children().map_err(map_codec_error)?,
            profile: self.profile,
        })
    }

    /// Find one exactly matching namespace; absent data never falls back elsewhere.
    ///
    /// # Errors
    /// Returns fixed provider/schema failures without disclosing the search key.
    pub fn find_namespace(
        &self,
        name: &Namespace,
    ) -> Result<Option<IssuerNamespace<'a>>, ReaderError> {
        for namespace in self.namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == name.as_str() {
                return Ok(Some(namespace));
            }
        }
        Ok(None)
    }
}

// Only scalar metadata is copied; identifier text stays in its original owner.
// Fixed-capacity scratch bounds comparisons and clears copied digest IDs on
// success and early failure, without a heap-owned identity index.
#[derive(Zeroize, ZeroizeOnDrop)]
struct ItemIdentity<'a> {
    digest_id: u64,
    #[zeroize(skip)]
    name: &'a str,
}

fn check_items(namespace: &IssuerNamespace<'_>) -> Result<(), ReaderError> {
    let mut seen: [Option<ItemIdentity<'_>>; MAX_ISSUER_ITEMS_PER_NAMESPACE] =
        core::array::from_fn(|_| None);
    for (index, item) in namespace.items()?.enumerate() {
        let item = item?;
        for previous in seen.iter().flatten() {
            if previous.digest_id == item.digest_id().value() {
                return Err(IssuerNamespacesErrorReason::DuplicateDigestId.into());
            }
            // 2021 8.3.2.1.2.2 forbids repeated identifiers per namespace and
            // document. The DIS omits that prose; retaining rejection
            // there is local ambiguity hardening, not a new draft requirement.
            if previous.name == item.element_identifier().as_str() {
                return Err(IssuerNamespacesErrorReason::DuplicateElementIdentifier.into());
            }
        }
        let slot = seen
            .get_mut(index)
            .ok_or(WireErrorReason::ProviderContract)?;
        *slot = Some(ItemIdentity {
            digest_id: item.digest_id().value(),
            name: item.element_identifier().as_str(),
        });
    }
    Ok(())
}

impl core::fmt::Debug for IssuerNameSpaces<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("IssuerNameSpaces(REDACTED)")
    }
}
