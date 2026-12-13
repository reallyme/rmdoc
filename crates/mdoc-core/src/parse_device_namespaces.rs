// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use codec_cbor::general::{Item, MajorType};

use crate::validate_iso_cbor::{map_codec_error, validate_model};
use crate::{
    DeviceNamespace, DeviceNamespacesErrorReason, DeviceNamespacesIter, ErrorReason,
    IsoEncodingProfile, Namespace, ReaderError, Tag24Bytes, WireErrorReason,
};

/// Local encoded device-namespace wrapper cap, not an ISO limit.
pub const MAX_DEVICE_NAMESPACES_ENCODED_BYTES: usize = 262_144;
/// Local device namespace count cap, not an ISO limit.
pub const MAX_DEVICE_NAMESPACES: usize = 32;
/// Local device element count cap per namespace, not an ISO limit.
pub const MAX_DEVICE_ELEMENTS_PER_NAMESPACE: usize = 64;
/// Local aggregate device element count cap, not an ISO limit.
pub const MAX_DEVICE_ELEMENTS: usize = 256;

/// Exact received device namespace component, without an authentication claim.
///
/// 2021 8.3.2.1.2.2 / DIS 10.3.3 allow an empty outer map, while
/// each present namespace has a nonempty element map. Preserve even the empty
/// component: 2021 9.1.3.4 / DIS 12.4.4 include DeviceNameSpacesBytes in
/// device authentication and require separate MSO key-authorization checks.
/// No element values are copied, normalized or interpreted as mDL claims here.
///
/// The complete view cannot outlive its protected received input:
/// ```compile_fail
/// use mdoc_core::{DeviceNameSpacesBytes, IsoEncodingProfile, ReaderError, SensitiveBytes};
/// fn invalid_lifetime() -> Result<DeviceNameSpacesBytes<'static>, ReaderError> {
///     let owner = SensitiveBytes::<1024>::copy_from_slice(&[])?;
///     DeviceNameSpacesBytes::parse::<1024>(owner.as_slice(), IsoEncodingProfile::Iso2021)
/// }
/// ```
pub struct DeviceNameSpacesBytes<'a> {
    wrapper: Tag24Bytes<'a>,
    model: Item<'a>,
    profile: IsoEncodingProfile,
    namespace_count: usize,
    element_count: usize,
}

impl<'a> DeviceNameSpacesBytes<'a> {
    /// Validate the wrapper, explicit ISO encoding target and every namespace.
    ///
    /// Byte limits precede framing work. Generic CBOR validity and nested key
    /// uniqueness remain in the shared codec; only ISO shape/count policy is here.
    ///
    /// # Errors
    /// Returns fixed wrapper, encoding, shape, identifier or local resource reasons.
    pub fn parse<const MAX_ENCODED_BYTES: usize>(
        encoded: &'a [u8],
        profile: IsoEncodingProfile,
    ) -> Result<Self, ReaderError> {
        let ceiling = MAX_ENCODED_BYTES.min(MAX_DEVICE_NAMESPACES_ENCODED_BYTES);
        if encoded.len() > ceiling {
            return Err(ErrorReason::InputTooLarge.into());
        }
        let wrapper = Tag24Bytes::parse::<MAX_DEVICE_NAMESPACES_ENCODED_BYTES>(encoded)?;
        validate_model(encoded, profile, ceiling)?;
        let model = validate_model(wrapper.as_payload(), profile, ceiling)?;
        let header = model.frame().header();
        if header.major_type() != MajorType::Map {
            return Err(DeviceNamespacesErrorReason::ExpectedMap.into());
        }
        let count = header.argument().ok_or(WireErrorReason::ProviderContract)?;
        let namespace_count =
            usize::try_from(count).map_err(|_| DeviceNamespacesErrorReason::TooManyNamespaces)?;
        if namespace_count > MAX_DEVICE_NAMESPACES {
            return Err(DeviceNamespacesErrorReason::TooManyNamespaces.into());
        }
        let mut result = Self {
            wrapper,
            model,
            profile,
            namespace_count,
            element_count: 0,
        };
        for namespace in result.namespaces()? {
            let namespace = namespace?;
            let count = namespace.element_count();
            if count == 0 {
                return Err(DeviceNamespacesErrorReason::EmptyElements.into());
            }
            if count > MAX_DEVICE_ELEMENTS_PER_NAMESPACE {
                return Err(DeviceNamespacesErrorReason::TooManyElements.into());
            }
            result.element_count = result
                .element_count
                .checked_add(count)
                .ok_or(ErrorReason::LengthOverflow)?;
            if result.element_count > MAX_DEVICE_ELEMENTS {
                return Err(DeviceNamespacesErrorReason::TooManyTotalElements.into());
            }
            // Eagerly check every key before exposing qualified lookup. Generic
            // map uniqueness already covers namespace, element and nested maps.
            for element in namespace.elements()? {
                element?;
            }
        }
        Ok(result)
    }

    /// Borrow the complete original tag-24 component for device authentication.
    #[must_use]
    pub const fn as_encoded(&self) -> &'a [u8] {
        self.wrapper.as_encoded()
    }

    /// Borrow the exact received namespace map without rebuilding it.
    #[must_use]
    pub const fn as_payload(&self) -> &'a [u8] {
        self.wrapper.as_payload()
    }

    /// Return the checked namespace count, including zero for an empty component.
    #[must_use]
    pub const fn namespace_count(&self) -> usize {
        self.namespace_count
    }

    /// Return the checked aggregate element count.
    #[must_use]
    pub const fn element_count(&self) -> usize {
        self.element_count
    }

    /// Return the explicitly checked encoding target, not negotiated capabilities.
    #[must_use]
    pub const fn profile(&self) -> IsoEncodingProfile {
        self.profile
    }

    /// Iterate namespaces in original order without copying or sorting.
    ///
    /// # Errors
    /// Returns a fixed provider-contract failure if a checked receipt is unavailable.
    pub fn namespaces(&self) -> Result<DeviceNamespacesIter<'a>, ReaderError> {
        Ok(DeviceNamespacesIter {
            children: self.model.children().map_err(map_codec_error)?,
        })
    }

    /// Find one exactly matching namespace without cross-namespace fallback.
    ///
    /// # Errors
    /// Returns fixed provider/schema failures without including the search key.
    pub fn find_namespace(
        &self,
        name: &Namespace,
    ) -> Result<Option<DeviceNamespace<'a>>, ReaderError> {
        for namespace in self.namespaces()? {
            let namespace = namespace?;
            if namespace.name().as_str() == name.as_str() {
                return Ok(Some(namespace));
            }
        }
        Ok(None)
    }
}

impl core::fmt::Debug for DeviceNameSpacesBytes<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DeviceNameSpacesBytes(REDACTED)")
    }
}
