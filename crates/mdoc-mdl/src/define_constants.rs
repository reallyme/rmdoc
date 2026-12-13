// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

/// ISO mDL document type, distinct from its data namespaces.
pub const MDL_DOCUMENT_TYPE: &str = "org.iso.18013.5.1.mDL";
/// ISO mDL data namespace for both supported ISO editions.
pub const ISO_MDL_NAMESPACE: &str = "org.iso.18013.5.1";
/// AAMVA extension namespace; US and Canadian issuer policy remains distinct.
pub const AAMVA_NAMESPACE: &str = "org.iso.18013.5.1.aamva";
/// European mDL namespace in Regulation (EU) 2026/2266 Annex I.
pub const EU_MDL_NAMESPACE: &str = "org.iso.18013.5.1.EU";
/// Local bound for one attribute's complete CBOR representation.
pub const MAX_MDL_VALUE_BYTES: usize = 1_048_576;
