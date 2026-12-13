// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeviceNameSpacesBytes, KeyAuthorizationErrorReason, KeyAuthorizations, ReaderError};

/// Coverage comparison tied to exact policy and device views, not authentication.
///
/// This does not prove an authenticated MSO, the policy's association with a
/// device key, a signature/MAC, session binding, issuer trust or mDL acceptance.
/// Callers must establish those relationships through verification.
///
/// The comparison cannot outlive the actual policy view:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceKeyAuthorizationMatch, DeviceNameSpacesBytes, IsoEncodingProfile, KeyAuthorizations,
///     ReaderError, match_device_key_authorizations,
/// };
/// fn invalid_policy_view<'a>(
///     encoded: &'a [u8],
///     device: &'a DeviceNameSpacesBytes<'a>,
/// ) -> Result<DeviceKeyAuthorizationMatch<'a>, ReaderError> {
///     let policy = KeyAuthorizations::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     match_device_key_authorizations(Some(&policy), device)
/// }
/// ```
///
/// The comparison cannot outlive the actual device view either:
/// ```compile_fail
/// use mdoc_core::{
///     DeviceKeyAuthorizationMatch, DeviceNameSpacesBytes, IsoEncodingProfile, KeyAuthorizations,
///     ReaderError, match_device_key_authorizations,
/// };
/// fn invalid_device_view<'a>(
///     policy: &'a KeyAuthorizations<'a>,
///     encoded: &'a [u8],
/// ) -> Result<DeviceKeyAuthorizationMatch<'a>, ReaderError> {
///     let device = DeviceNameSpacesBytes::parse::<1024>(encoded, IsoEncodingProfile::Iso2021)?;
///     match_device_key_authorizations(Some(policy), &device)
/// }
/// ```
pub struct DeviceKeyAuthorizationMatch<'a> {
    policy: Option<&'a KeyAuthorizations<'a>>,
    device: &'a DeviceNameSpacesBytes<'a>,
}

impl<'a> DeviceKeyAuthorizationMatch<'a> {
    /// Borrow the exact policy used for this comparison, including explicit absence.
    #[must_use]
    pub const fn policy(&self) -> Option<&'a KeyAuthorizations<'a>> {
        self.policy
    }

    /// Borrow the exact device namespace view checked by this comparison.
    #[must_use]
    pub const fn device_namespaces(&self) -> &'a DeviceNameSpacesBytes<'a> {
        self.device
    }

    /// Return the checked device-element count; this is not an authenticity claim.
    #[must_use]
    pub const fn matched_element_count(&self) -> usize {
        self.device.element_count()
    }
}

/// Compare every device element with a supplied parsed key-authorization policy.
///
/// 2021 9.1.3.4 / DIS 12.4.4 require authorization for device elements.
/// Missing policy grants no elements. An empty device component needs no element
/// grants, but still requires the independent cryptographic authentication steps.
/// Input encoding profiles stay explicit on their views; this semantic comparison
/// does not forbid older issued policy data in a newer presentation transaction.
///
/// # Errors
/// Returns missing-policy, uncovered-element or fixed provider/schema reasons.
pub fn match_device_key_authorizations<'a>(
    policy: Option<&'a KeyAuthorizations<'a>>,
    device: &'a DeviceNameSpacesBytes<'a>,
) -> Result<DeviceKeyAuthorizationMatch<'a>, ReaderError> {
    if let Some(policy) = policy {
        for namespace in device.namespaces()? {
            let namespace = namespace?;
            for element in namespace.elements()? {
                let element = element?;
                if policy
                    .scope_for_exact(namespace.name().as_str(), element.identifier().as_str())?
                    .is_none()
                {
                    return Err(KeyAuthorizationErrorReason::ElementNotAuthorized.into());
                }
            }
        }
    } else if device.element_count() != 0 {
        return Err(KeyAuthorizationErrorReason::MissingAuthorizations.into());
    }
    Ok(DeviceKeyAuthorizationMatch { policy, device })
}

impl core::fmt::Debug for DeviceKeyAuthorizationMatch<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("DeviceKeyAuthorizationMatch(REDACTED)")
    }
}
