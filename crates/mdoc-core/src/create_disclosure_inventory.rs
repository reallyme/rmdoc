// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_disclosure_match::DisclosedField;
use crate::evaluate_disclosure_elements::Work;
use crate::{
    DisclosureMatchErrorReason as Reason, DisclosureOrigin, ErrorReason,
    MAX_DISCLOSURE_MATCH_FIELDS, ReaderError, ResponseDocument,
};

pub(crate) fn inventory<'a>(
    document: &'a ResponseDocument<'a>,
    work: &mut Work,
) -> Result<Vec<DisclosedField<'a>>, ReaderError> {
    let issuer = document.issuer_signed().namespaces();
    let device = document.device_signed().namespaces();
    let count = issuer
        .map_or(0, |v| v.item_count())
        .checked_add(device.element_count())
        .ok_or(ErrorReason::LengthOverflow)?;
    if count > MAX_DISCLOSURE_MATCH_FIELDS {
        return Err(Reason::ResourceLimit.into());
    }
    let mut fields = Vec::new();
    fields
        .try_reserve_exact(count)
        .map_err(|_| ErrorReason::AllocationFailed)?;
    if let Some(issuer) = issuer {
        for namespace in issuer.namespaces()? {
            let namespace = namespace?;
            for item in namespace.items()? {
                let item = item?;
                fields.push(DisclosedField {
                    namespace: namespace.name().as_str(),
                    identifier: item.element_identifier().as_str(),
                    value: item.element_value_cbor(),
                    origin: DisclosureOrigin::Issuer,
                    used: false,
                });
            }
        }
    }
    for namespace in device.namespaces()? {
        let namespace = namespace?;
        for element in namespace.elements()? {
            let element = element?;
            fields.push(DisclosedField {
                namespace: namespace.name().as_str(),
                identifier: element.identifier().as_str(),
                value: element.value_cbor(),
                origin: DisclosureOrigin::Device,
                used: false,
            });
        }
    }
    for (index, field) in fields.iter().enumerate() {
        for previous in fields.iter().take(index) {
            work.charge()?;
            if field.namespace == previous.namespace && field.identifier == previous.identifier {
                // DIS 10.3.3 disallows this across signing containers; for 2021
                // this is explicit local matching policy. Never merge origins or
                // choose one value arbitrarily, even if their bytes are equal.
                return Err(Reason::AmbiguousReturnedElement.into());
            }
        }
    }
    Ok(fields)
}
