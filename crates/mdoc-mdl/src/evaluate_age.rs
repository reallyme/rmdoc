// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{IsoAttribute, IsoAttributeValue, MdlError, MdlErrorReason, ParsedIsoAttribute};
use zeroize::{Zeroize, ZeroizeOnDrop};
pub(crate) const THRESHOLD_COUNT: usize = 100;

/// Borrowed age statement tied to the actual parsed attribute object.
/// It remains unverified until the enclosing document authentication succeeds.
pub struct AgeAttestation<'a> {
    attribute: &'a ParsedIsoAttribute<'a>,
    threshold: u8,
}
impl<'a> AgeAttestation<'a> {
    /// Select a validated age_over_NN boolean attribute, retaining its owner.
    /// # Errors
    /// Returns a fixed wrong-attribute reason for any other field.
    pub fn from_attribute(attribute: &'a ParsedIsoAttribute<'a>) -> Result<Self, MdlError> {
        let IsoAttribute::AgeOver(threshold) = attribute.field() else {
            return Err(MdlErrorReason::InvalidAgeThreshold.into());
        };
        Ok(Self {
            attribute,
            threshold,
        })
    }
    /// Borrow the actual attribute, preserving its original identifier and bytes.
    #[must_use]
    pub const fn attribute(&self) -> &'a ParsedIsoAttribute<'a> {
        self.attribute
    }
}
/// Conservative inference from disclosed statements, not an authentication result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgeConclusion {
    /// A true threshold equal to or higher than the requested one was disclosed.
    AtLeastRequested,
    /// A false threshold equal to or lower than the requested one was disclosed.
    BelowRequested,
    /// No disclosed statement implies the requested age conclusion.
    Undetermined,
}
/// Infer age only in the safe direction specified by 2021 7.2.5 / DIS 13.4.6.
/// Statements refer to their authenticated issuance/validFrom context; freshness
/// and holder/device binding are required separately. Never infer current age by
/// silently aging an issuance-time false statement or treating missing as false.
///
/// # Errors
/// Returns fixed invalid-threshold, duplicate, contradiction or resource reasons.
pub fn evaluate_age_attestations(
    requested: u8,
    statements: &[AgeAttestation<'_>],
) -> Result<AgeConclusion, MdlError> {
    if statements.len() > THRESHOLD_COUNT {
        return Err(MdlErrorReason::ResourceLimit.into());
    }
    let mut accumulator = AgeIntervalAccumulator::new();
    for statement in statements {
        let IsoAttributeValue::Flag(flag) = statement.attribute.value() else {
            return Err(MdlErrorReason::ProviderContract.into());
        };
        accumulator.add(statement.threshold, flag.value()?)?;
    }
    accumulator.conclusion(requested)
}
/// Shared streaming inference avoids retaining copied age data or temporary views.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct AgeIntervalAccumulator {
    seen: [bool; THRESHOLD_COUNT],
    highest_true: Option<u8>,
    lowest_false: Option<u8>,
}
impl AgeIntervalAccumulator {
    pub(crate) const fn new() -> Self {
        Self {
            seen: [false; THRESHOLD_COUNT],
            highest_true: None,
            lowest_false: None,
        }
    }
    pub(crate) fn add(&mut self, threshold: u8, value: bool) -> Result<(), MdlError> {
        let slot = self
            .seen
            .get_mut(usize::from(threshold))
            .ok_or(MdlErrorReason::InvalidAgeThreshold)?;
        if *slot {
            return Err(MdlErrorReason::DuplicateAge.into());
        }
        *slot = true;
        if value {
            self.highest_true = Some(
                self.highest_true
                    .map_or(threshold, |old| old.max(threshold)),
            );
        } else {
            self.lowest_false = Some(
                self.lowest_false
                    .map_or(threshold, |old| old.min(threshold)),
            );
        }
        Ok(())
    }
    pub(crate) fn conclusion(&self, requested: u8) -> Result<AgeConclusion, MdlError> {
        if requested > 99 {
            return Err(MdlErrorReason::InvalidAgeThreshold.into());
        }
        if let (Some(yes), Some(no)) = (self.highest_true, self.lowest_false)
            && yes >= no
        {
            return Err(MdlErrorReason::ContradictoryAge.into());
        }
        if self
            .highest_true
            .is_some_and(|threshold| threshold >= requested)
        {
            return Ok(AgeConclusion::AtLeastRequested);
        }
        if self
            .lowest_false
            .is_some_and(|threshold| threshold <= requested)
        {
            return Ok(AgeConclusion::BelowRequested);
        }
        Ok(AgeConclusion::Undetermined)
    }
}

impl core::fmt::Debug for AgeAttestation<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AgeAttestation(REDACTED)")
    }
}
