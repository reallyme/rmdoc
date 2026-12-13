// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::DeliveredMdlBatch;
use crate::define_batch_error::BatchOperationError as Error;
use crate::verify_batch_delivery::reserved;
use mdoc_core::{DeviceAuthenticationKind, DisclosureOrigin};
use rmdoc_proto_codec::v1::{
    BatchVerifiedAssociation, DeviceProof, DisclosureSource, VerifiedDisclosure,
};
use zeroize::Zeroizing;

// Local owned-output budget before serialization; the encoder separately bounds
// total Protobuf framing. Do not copy unused fields just because they authenticate.
const MAX_PROJECTED_BYTES: usize = 2_097_152;
pub(crate) fn project(
    delivered: &DeliveredMdlBatch<'_>,
) -> Result<Vec<BatchVerifiedAssociation>, Error> {
    let assessment = delivered.acceptance().assessment();
    let authentication = assessment.authentication();
    let mut result = reserved(assessment.outcome().associations.len())?;
    let mut remaining = MAX_PROJECTED_BYTES;
    for (index, association) in authentication.associations().enumerate() {
        let mut row = BatchVerifiedAssociation::default()
            .with_association_index(u32::try_from(index).map_err(|_| Error::Resource)?)
            .with_request_id(association.source().request_id().value())
            .with_device_proof(match association.device_authentication() {
                DeviceAuthenticationKind::Signature => DeviceProof::Signature,
                DeviceAuthenticationKind::Mac => DeviceProof::Mac,
            });
        let mut disclosures = reserved(assessment.disclosures(index)?.count())?;
        for field in assessment.disclosures(index)? {
            let size = field
                .namespace()
                .len()
                .checked_add(field.identifier().len())
                .and_then(|v| v.checked_add(field.value_cbor().len()))
                .ok_or(Error::Resource)?;
            remaining = remaining.checked_sub(size).ok_or(Error::Resource)?;
            let value = VerifiedDisclosure {
                namespace: copy_text(field.namespace())?.into(),
                identifier: copy_text(field.identifier())?.into(),
                source: match field.origin() {
                    DisclosureOrigin::Issuer => DisclosureSource::Issuer,
                    DisclosureOrigin::Device => DisclosureSource::Device,
                }
                .into(),
                value_cbor: copy_bytes(field.value_cbor())?.into(),
            };
            disclosures.push(value);
        }
        row.disclosures = disclosures.into();
        result.push(row);
    }
    Ok(result)
}
fn copy_text(text: &str) -> Result<String, Error> {
    let mut value = Zeroizing::new(String::new());
    value
        .try_reserve_exact(text.len())
        .map_err(|_| Error::Resource)?;
    value.push_str(text);
    Ok(core::mem::take(&mut *value))
}
fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut value = Zeroizing::new(Vec::new());
    value
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::Resource)?;
    value.extend_from_slice(bytes);
    Ok(core::mem::take(&mut *value))
}
