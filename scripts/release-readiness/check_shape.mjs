// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

export const REQUEST_SCHEMA = "crates/proto/schema/reallyme/mdoc/v1/request_encoding.proto";
export const DEPLOYMENT_SCHEMA = "crates/proto/schema/reallyme/mdoc/v1/deployment_trust.proto";
export const BATCH_SCHEMA = "crates/proto/schema/reallyme/mdoc/v1/batch_acceptance.proto";
export const TRANSPORT_SCHEMA = "crates/proto/schema/reallyme/mdoc/v1/native_transport.proto";
export const NATIVE_LAYOUT_SCHEMA = "crates/proto/schema/reallyme/mdoc/native/v1/native_layout.proto";

export function checkShape(context) {
  context.assertRepositoryShapePolicy({
    archetype: "protocol-engine",
    requiredLanes: ["crates", "contracts", "conformance", "docs", "scripts", ".github"],
    optionalLanes: ["vectors", "fuzz"],
    crates: [
      { path: "crates/mdoc-core", role: "domain" },
      { path: "crates/mdoc-crypto", role: "provider" },
      { path: "crates/mdoc-verifier", role: "domain" },
      { path: "crates/mdoc-trust", role: "adapter" },
      { path: "crates/mdoc-mdl", role: "domain" },
      { path: "crates/mdoc-proximity", role: "transport" },
      { path: "crates/mdoc-reader", role: "facade" },
      { path: "crates/mdoc-ffi", role: "adapter" },
      { path: "crates/proto", role: "proto" },
      { path: "crates/proto-codec", role: "proto-codec" },
    ],
  });
  // The conformance lane publishes only its validation guide; retained
  // fixtures live in vectors/ and fuzz/.
  for (const path of context.loadTrackedFiles()) {
    if (path.startsWith("conformance/") && path !== "conformance/README.md") {
      context.fail("unexpected_conformance_file");
    }
    if (path.endsWith(".proto") && ![REQUEST_SCHEMA, BATCH_SCHEMA, DEPLOYMENT_SCHEMA, TRANSPORT_SCHEMA, NATIVE_LAYOUT_SCHEMA].includes(path)) context.fail("unexpected_owned_protobuf_contract");
  }
}
