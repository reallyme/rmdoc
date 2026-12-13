// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::{DeviceRetrievalMethod, ProximityEngagementContext, ProximityHandoverMethod};

pub(crate) fn is_actual_qr_method(
    context: &ProximityEngagementContext<'_>,
    method: &DeviceRetrievalMethod<'_>,
) -> bool {
    context.capture().method() == ProximityHandoverMethod::Qr
        && context
            .engagement()
            .retrieval_methods()
            .is_some_and(|collection| core::ptr::eq(collection, method.collection()))
}
