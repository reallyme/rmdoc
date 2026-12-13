// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use mdoc_core::IsoEncodingProfile;
use rmdoc_proto_codec::v1::{
    DocumentSelection, ElementSelection, EncodeRequest, NamespaceSelection, RequestProfile,
    RetentionIntent,
};
/// Application selections originate in generated messages; core encoding is unchanged.
pub fn command(profile: IsoEncodingProfile, count: usize) -> EncodeRequest {
    let mut request = EncodeRequest::default().with_profile(match profile {
        IsoEncodingProfile::Iso2021 => RequestProfile::Iso2021,
        IsoEncodingProfile::Edition2Draft => RequestProfile::Edition2Draft,
    });
    for _ in 0..count {
        let mut ns =
            NamespaceSelection::default().with_namespace(mdoc_mdl::ISO_MDL_NAMESPACE.to_owned());
        ns.elements.push(
            ElementSelection::default()
                .with_identifier("age_over_18".to_owned())
                .with_retention(RetentionIntent::TransactionOnly),
        );
        let mut doc =
            DocumentSelection::default().with_document_type(mdoc_mdl::MDL_DOCUMENT_TYPE.to_owned());
        doc.namespaces.push(ns);
        request.documents.push(doc);
    }
    request
}
