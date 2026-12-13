// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{DeliveredReaderResponse, ExchangeError};
use mdoc_mdl::AcceptedMdlBatch;
use mdoc_proximity::{SessionControl, SessionError};
use zeroize::ZeroizeOnDrop;

/// Scoped accepted mDL batch bound to the actual completed reader exchange.
/// Generated summaries cannot construct this capability. Acceptance applies only
/// at the retained trusted evaluation snapshot; delivery does not prove consent,
/// holder liveness, legal acceptance or permission to retain or transmit values.
///
/// This receipt cannot outlive its actual delivered response:
/// ```compile_fail
/// use mdoc_mdl::AcceptedMdlBatch;
/// use mdoc_proximity::SessionControl;
/// use mdoc_reader::{
///     DeliveredMdlBatch, DeliveredReaderResponse, ExchangeError, bind_delivered_mdl_batch,
/// };
/// fn invalid<'a>(
///     delivery: DeliveredReaderResponse<'a>,
///     accepted: AcceptedMdlBatch<'a>,
///     control: &mut dyn SessionControl,
/// ) -> Result<DeliveredMdlBatch<'a>, ExchangeError> {
///     bind_delivered_mdl_batch(&delivery, accepted, control)
/// }
/// ```
/// The actual-source capability has no public constructor:
/// ```compile_fail
/// use mdoc_mdl::AcceptedMdlBatch;
/// use mdoc_reader::{DeliveredMdlBatch, DeliveredReaderResponse};
/// fn forge<'a>(
///     delivery: &'a DeliveredReaderResponse<'a>,
///     accepted: AcceptedMdlBatch<'a>,
/// ) -> DeliveredMdlBatch<'a> {
///     DeliveredMdlBatch { delivery, accepted }
/// }
/// ```
pub struct DeliveredMdlBatch<'a> {
    delivery: &'a DeliveredReaderResponse<'a>,
    accepted: AcceptedMdlBatch<'a>,
}
impl ZeroizeOnDrop for DeliveredMdlBatch<'_> {}
impl<'a> DeliveredMdlBatch<'a> {
    /// Borrow the actual completed exchange's scoped original response.
    #[must_use]
    pub const fn delivery(&self) -> &'a DeliveredReaderResponse<'a> {
        self.delivery
    }
    /// Borrow the original sealed batch acceptance, including schema-owned policy
    /// and result. Encode that result using the existing protected Protobuf adapter.
    #[must_use]
    pub const fn acceptance(&self) -> &AcceptedMdlBatch<'a> {
        &self.accepted
    }
}
impl core::fmt::Debug for DeliveredMdlBatch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeliveredMdlBatch(REDACTED)")
    }
}

/// Bind complete accepted mDL policy to the exact request, outer response and
/// session transcript actually exchanged. Source identity is intentionally stricter
/// than byte equality: reparsing or reconstructing inputs cannot substitute for
/// the scoped actual owner. Existing atomic proof covers all plain/opened groups.
/// # Errors
/// Return a fixed source mismatch or final trusted-control interruption.
pub fn bind_delivered_mdl_batch<'a>(
    delivery: &'a DeliveredReaderResponse<'a>,
    accepted: AcceptedMdlBatch<'a>,
    control: &mut dyn SessionControl,
) -> Result<DeliveredMdlBatch<'a>, ExchangeError> {
    let authentication = accepted.assessment().authentication();
    let coverage = authentication.structural().coverage();
    if !core::ptr::eq(delivery.request(), coverage.request())
        || !core::ptr::eq(delivery.response(), coverage.response())
        || !core::ptr::eq(delivery.transcript(), authentication.transcript())
    {
        return Err(ExchangeError::DeliveryContextMismatch);
    }
    // Authentication/profile work may outlast the receive-time control check.
    // Cancellation/deadline failure must prevent final application delivery.
    control.check().map_err(SessionError::from)?;
    Ok(DeliveredMdlBatch { delivery, accepted })
}
