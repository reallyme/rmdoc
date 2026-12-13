#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { readFileSync } from "node:fs";

import { checkSources } from "./release-readiness/check_sources.mjs";
import { REQUEST_SCHEMA, checkShape } from "./release-readiness/check_shape.mjs";
import { RELEASE_READINESS_VERSION, checkRustRelease, checkWorkflows } from "./release-readiness/check_workflows.mjs";

const coreUrl = process.env.RELEASE_READINESS_CORE_URL;
if (typeof coreUrl !== "string" || coreUrl.length === 0) {
  console.error("release_readiness_core_unavailable");
  process.exit(1);
}
const { createReleaseReadinessContext, RELEASE_READINESS_VERSION: runnerVersion } = await import(coreUrl);
const context = createReleaseReadinessContext({ scriptUrl: import.meta.url, requireTrackedFiles: true });
if (runnerVersion !== RELEASE_READINESS_VERSION) context.fail("release_readiness_version_mismatch");
context.assertReallyMeReleasePackagePolicy({ version: RELEASE_READINESS_VERSION });
checkSources(context);
checkShape(context);
checkWorkflows(context, REQUEST_SCHEMA);
context.requireTracked("contracts/request_encoding_v1.binpb");
context.requireTracked("contracts/mdoc_v1.binpb");
context.requireTracked("scripts/check_protobuf.py");
context.requireTracked("scripts/check_protobuf_compatibility.py");
context.requireTracked("scripts/create_native_transport.py");
checkRustRelease(context);
context.assertCargoWorkspacePolicy();
context.runCommands([["python3", ["scripts/check_release_dependencies.py"]]]);
// Exact approved requirements and registry/default-feature contracts are
// reviewed with their consumers; dependency upgrades need a separate acceptance.
context.assertCargoMetadataPolicy(JSON.parse(readFileSync(
  new URL("./release-readiness/dependencies.json", import.meta.url), "utf8",
)));
context.assertCargoMetadataPolicy(JSON.parse(readFileSync(
  new URL("./release-readiness/dependencies_fuzz.json", import.meta.url), "utf8",
)));
context.assertSpdxHeaders({
  copyright: "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited",
  license: "SPDX-License-Identifier: MIT OR Apache-2.0",
  requireExclusionReasons: true,
  requireExclusionsMatched: true,
});
context.assertTextPolicy({ files: [
  { path: "Cargo.toml", required: ['rust-version = "1.100.1"', 'resolver = "3"', "overflow-checks = true"], forbidden: ["[patch.crates-io]"] },
  { path: "rust-toolchain.toml", required: ['channel = "1.100.1"'] },
  { path: "LICENSE-APACHE", required: ["Apache License", "Version 2.0"] },
] });
context.runCommands([
  ["node", ["--test", "scripts/tests/test_release_policy.test.mjs"]],
]);
