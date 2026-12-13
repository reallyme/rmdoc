// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::{
    BorrowedElementIdentifier, BorrowedNamespace, ElementErrors, IsoEncodingProfile, ReaderError,
    ResponseWireErrorReason, UnverifiedResponseDeviceSigned, UnverifiedResponseIssuerSigned,
};

pub(crate) fn check_document_consistency(
    issuer: &UnverifiedResponseIssuerSigned<'_>,
    device: &UnverifiedResponseDeviceSigned<'_>,
    errors: Option<&ElementErrors<'_>>,
    profile: IsoEncodingProfile,
) -> Result<(), ReaderError> {
    for namespace in device.namespaces().namespaces()? {
        let namespace = namespace?;
        for element in namespace.elements()? {
            let element = element?;
            reject_returned_report(errors, namespace.name(), element.identifier())?;
        }
    }
    if let Some(issuer) = issuer.namespaces() {
        for namespace in issuer.namespaces()? {
            let namespace = namespace?;
            for item in namespace.items()? {
                let item = item?;
                reject_returned_report(errors, namespace.name(), item.element_identifier())?;
                if profile == IsoEncodingProfile::Edition2Draft {
                    // DIS 10.3.3 extends identity uniqueness across both signed
                    // sources. 2021 content stays separated rather than merged.
                    for device_namespace in device.namespaces().namespaces()? {
                        let device_namespace = device_namespace?;
                        if device_namespace.name().as_str() != namespace.name().as_str() {
                            continue;
                        }
                        for element in device_namespace.elements()? {
                            if element?.identifier().as_str() == item.element_identifier().as_str()
                            {
                                return Err(ResponseWireErrorReason::DuplicateSignedElement.into());
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
fn reject_returned_report(
    errors: Option<&ElementErrors<'_>>,
    namespace: &BorrowedNamespace<'_>,
    identifier: &BorrowedElementIdentifier<'_>,
) -> Result<(), ReaderError> {
    if let Some(errors) = errors {
        for reports in errors.namespaces()? {
            let reports = reports?;
            if reports.name().as_str() != namespace.as_str() {
                continue;
            }
            for report in reports.entries()? {
                // Local ambiguity hardening: contradictory value/error reports
                // cannot become an implicit choice made by a downstream UI.
                if report?.identifier().as_str() == identifier.as_str() {
                    return Err(ResponseWireErrorReason::ReturnedElementReportedError.into());
                }
            }
        }
    }
    Ok(())
}
