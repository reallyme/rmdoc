// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::define_batch_error::BatchOperationError as Error;
use crate::verify_batch_delivery::reserved;
use mdoc_core::{EncodedDeviceRequest, ResponseDocument};
use rmdoc_proto_codec::v1::{
    BatchEncryptedSource, BatchSourceAssociation, VerifyBatchRequest,
    batch_source_association::Source,
};

pub(crate) fn resolve(
    command: &VerifyBatchRequest,
    request: &EncodedDeviceRequest<'_>,
    documents: &[ResponseDocument<'_>],
) -> Result<Vec<BatchSourceAssociation>, Error> {
    let selected = crate::prepare_batch_command::selected_requests(command, request)
        .map_err(|_| Error::Mapping)?;
    let mut output = reserved(documents.len())?;
    for document in documents {
        let (request_id, source) = if let Some(group) = document.encrypted_group() {
            let id = group.group().request_id();
            let index = usize::try_from(id.value()).map_err(|_| Error::Mapping)?;
            if !selected.get(index).copied().ok_or(Error::Mapping)? {
                return Err(Error::Mapping);
            }
            (
                id.value(),
                Source::Encrypted(
                    BatchEncryptedSource::default()
                        .with_group_index(
                            u32::try_from(group.position()).map_err(|_| Error::Resource)?,
                        )
                        .with_document_index(
                            u32::try_from(document.position()).map_err(|_| Error::Resource)?,
                        ),
                ),
            )
        } else {
            let mut candidates =
                request
                    .plan()
                    .documents()
                    .iter()
                    .enumerate()
                    .filter(|(index, candidate)| {
                        selected.get(*index).copied().unwrap_or(false)
                            && candidate.document_type().as_str()
                                == document.document_type().as_str()
                    });
            let (index, _) = candidates.next().ok_or(Error::Mapping)?;
            // Type equality can route an unambiguous source, never authenticate
            // it. Do not shop disclosed fields, age answers or issuer metadata to
            // guess among same-type requests. Explicit associations handle those.
            if candidates.next().is_some() {
                return Err(Error::AmbiguousMapping);
            }
            (
                u64::try_from(index).map_err(|_| Error::Resource)?,
                Source::PlainDocumentIndex(
                    u32::try_from(document.position()).map_err(|_| Error::Resource)?,
                ),
            )
        };
        output.push(
            BatchSourceAssociation::default()
                .with_request_id(request_id)
                .with_source(source),
        );
    }
    Ok(output)
}
