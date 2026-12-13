// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use thiserror::Error;

/// Fixed metadata-generation failures without names, filter bytes or values.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestInfoErrorReason {
    /// Metadata belongs to another actual plan or document index.
    #[error("reader request metadata context mismatch")]
    ContextMismatch,
    /// Two metadata entries target the same request-array position.
    #[error("duplicate reader document metadata")]
    DuplicateDocument,
    /// A draft-only metadata field was supplied under 2021.
    #[error("reader request metadata requires draft profile")]
    DraftProfileRequired,
    /// A present draft document-info map has no entries.
    #[error("empty draft document request information")]
    EmptyDocumentInfo,
    /// A present device-info map has no entries.
    #[error("empty device request information")]
    EmptyDeviceInfo,
    /// A declared issuer filter has no members.
    #[error("empty reader issuer filter")]
    EmptyIssuerIdentifiers,
    /// Local generation requires nonempty bounded issuer key identifiers.
    #[error("reader issuer identifier length rejected")]
    IssuerIdentifierLength,
    /// Local generation excludes repeated identical filter entries.
    #[error("duplicate reader issuer identifier")]
    DuplicateIssuerIdentifier,
    /// A custom application key shadows a supported or reserved standard field.
    #[error("reserved reader request extension key")]
    ReservedExtensionKey,
    /// An extension key exceeds the local UTF8 byte budget.
    #[error("reader request extension key length rejected")]
    ExtensionKeyLength,
    /// An extension map contains the same exact key twice.
    #[error("duplicate reader request extension key")]
    DuplicateExtensionKey,
    /// Opaque metadata was validated for a different wire target.
    #[error("reader request metadata profile mismatch")]
    ProfileMismatch,
    /// A present purpose map is empty.
    #[error("empty reader purpose hint map")]
    EmptyPurposeHints,
    /// The local controller identifier representation is invalid.
    #[error("reader purpose controller length rejected")]
    PurposeControllerLength,
    /// The same controller was supplied more than once.
    #[error("duplicate reader purpose controller")]
    DuplicatePurposeController,
    /// An application attempts to define a purpose under ISO's controller.
    #[error("reserved reader purpose controller")]
    ReservedPurposeController,
    /// A local count, byte or work budget was exceeded.
    #[error("reader request metadata resource limit exceeded")]
    ResourceLimit,
}
