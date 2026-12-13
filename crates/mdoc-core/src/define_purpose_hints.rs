// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{ReaderError, RequestInfoErrorReason as Reason, StandardPurposeHint};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Local purpose-controller map size, not an ISO limit.
pub const MAX_PURPOSE_HINTS: usize = 16;
/// Local controller UTF8 byte budget; reverse DNS is recommended by DIS 10.2.5.
pub const MAX_PURPOSE_CONTROLLER_BYTES: usize = 256;
const ISO_PURPOSE_CONTROLLER: &str = "org.iso.jtc1.sc17";

/// Full CBOR int argument, including unsigned and negative values beyond i64.
/// For a negative argument n the mathematical code is -1-n. No purpose meaning
/// or permission is inferred from an application-defined code.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PurposeCode {
    negative: bool,
    argument: u64,
}
impl PurposeCode {
    /// Preserve an unsigned full-range CBOR code, including zero.
    #[must_use]
    pub const fn unsigned(argument: u64) -> Self {
        Self {
            negative: false,
            argument,
        }
    }
    /// Preserve the full unsigned CBOR argument for negative code -1-argument.
    #[must_use]
    pub const fn negative(argument: u64) -> Self {
        Self {
            negative: true,
            argument,
        }
    }
}

/// A controller-qualified purpose hint with protected scalar storage.
pub struct PurposeHint<'a> {
    controller: &'a str,
    code: PurposeCode,
}
impl ZeroizeOnDrop for PurposeHint<'_> {}
impl<'a> PurposeHint<'a> {
    /// Qualify a full-range custom code without inventing meaning or parsing DNS.
    /// The ISO controller is reserved to the three reviewed standard hints.
    /// # Errors
    /// Return fixed local text-length or reserved-controller reasons.
    pub fn custom(controller: &'a str, code: PurposeCode) -> Result<Self, ReaderError> {
        if controller.is_empty() || controller.len() > MAX_PURPOSE_CONTROLLER_BYTES {
            return Err(Reason::PurposeControllerLength.into());
        }
        if controller == ISO_PURPOSE_CONTROLLER {
            return Err(Reason::ReservedPurposeController.into());
        }
        Ok(Self { controller, code })
    }
    /// Select one reviewed ISO purpose while keeping the same map representation.
    #[must_use]
    pub const fn standard(hint: StandardPurposeHint) -> Self {
        Self {
            controller: ISO_PURPOSE_CONTROLLER,
            code: PurposeCode::unsigned(hint.code()),
        }
    }
    pub(crate) fn view(&self) -> PurposeHintView<'_> {
        PurposeHintView {
            controller: self.controller,
            negative: self.code.negative,
            argument: self.code.argument,
        }
    }
}
impl core::fmt::Debug for PurposeHint<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PurposeHint(REDACTED)")
    }
}
impl core::fmt::Debug for PurposeCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PurposeCode(REDACTED)")
    }
}

/// Borrowed controller plus explicitly projected scalar code for one iterator item.
/// Scalar copies clear on drop; original controller storage stays with its owner.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PurposeHintView<'a> {
    #[zeroize(skip)]
    controller: &'a str,
    negative: bool,
    argument: u64,
}
impl<'a> PurposeHintView<'a> {
    pub(crate) const fn standard(hint: StandardPurposeHint) -> Self {
        Self {
            controller: ISO_PURPOSE_CONTROLLER,
            negative: false,
            argument: hint.code(),
        }
    }
    /// Borrow the unchanged defining-controller identifier.
    #[must_use]
    pub const fn controller(&self) -> &'a str {
        self.controller
    }
    /// Whether the mathematical code is -1-argument rather than unsigned.
    #[must_use]
    pub const fn is_negative(&self) -> bool {
        self.negative
    }
    /// Project the full public wire argument; the caller owns any scalar copy.
    #[must_use]
    pub const fn cbor_argument(&self) -> u64 {
        self.argument
    }
}
impl core::fmt::Debug for PurposeHintView<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PurposeHintView(REDACTED)")
    }
}

pub(crate) fn check_hints(hints: &[PurposeHint<'_>]) -> Result<(), ReaderError> {
    if hints.is_empty() {
        return Err(Reason::EmptyPurposeHints.into());
    }
    if hints.len() > MAX_PURPOSE_HINTS {
        return Err(Reason::ResourceLimit.into());
    }
    for (index, hint) in hints.iter().enumerate() {
        if hints
            .iter()
            .take(index)
            .any(|previous| previous.controller == hint.controller)
        {
            return Err(Reason::DuplicatePurposeController.into());
        }
    }
    Ok(())
}
