// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { BATCH_SCHEMA, DEPLOYMENT_SCHEMA, TRANSPORT_SCHEMA, NATIVE_LAYOUT_SCHEMA } from "./check_shape.mjs";

export const RELEASE_READINESS_VERSION = "0.9.18";
export const RELEASE_READINESS_COMMIT = "edded9c6625f9fca72dd523fa900989e261f8a5d";

const CHECKS_WORKFLOW = ".github/workflows/checks.yml";

const POLICY_WORKFLOW = ".github/workflows/release-readiness.yml";
const PROTOBUF_WORKFLOW = ".github/workflows/protobuf-ci.yml";
const FUZZ_WORKFLOW = ".github/workflows/fuzz.yml";
const SCHEDULED_FUZZ = ".github/workflows/fuzz-scheduled.yml";
const PROTOBUF_VERIFICATION = Object.freeze({
  workflow: PROTOBUF_WORKFLOW,
  job: "protobuf",
  step: "Verify protobuf request contract",
  run: "python3 scripts/check_protobuf.py",
});

export function checkWorkflows(context, requestSchema) {
  context.assertProtobufFirstPolicy({
    contractPath: "contracts/README.md",
    schemaPaths: [requestSchema, BATCH_SCHEMA, DEPLOYMENT_SCHEMA, TRANSPORT_SCHEMA, NATIVE_LAYOUT_SCHEMA],
    verification: PROTOBUF_VERIFICATION,
  });
  context.assertWorkflowActionsPinned();
  context.assertNodeWorkflowJobsPinNode({ nodeVersion: "26" });
  for (const path of [CHECKS_WORKFLOW, POLICY_WORKFLOW, PROTOBUF_WORKFLOW, FUZZ_WORKFLOW, SCHEDULED_FUZZ]) {
    context.assertWorkflowPermissionsPolicy({ path, workflow: { contents: "read" } });
  }
  context.assertWorkflowPolicy({
    path: CHECKS_WORKFLOW,
    jobs: { rust: {}, "native-batch": {}, "stack-cleanup": {} },
    required: ["persist-credentials: false"],
    runSteps: [
      { job: "stack-cleanup", name: "Qualify consumer graph and release profile", run: "python3 scripts/check_release_dependencies.py" },
      { job: "rust", name: "Verify reader workspace", run: "python3 scripts/check_workspace.py" },
      { job: "native-batch", name: "Verify C, Swift and Kotlin aggregate bindings", run: "python3 scripts/check_native_batch.py --profile release" },
    ],
    usesSteps: [
      { job: "rust", name: "Setup Buf for script tests", action: "bufbuild/buf-action" },
    ],
  });
  context.assertWorkflowPolicy({
    path: POLICY_WORKFLOW,
    jobs: { policy: {} },
    required: ["ref: " + RELEASE_READINESS_COMMIT, "persist-credentials: false"],
    runSteps: [
      { job: "policy", name: "Run release readiness checks", run: "node .release-readiness/scripts/run-consumer-check.mjs" },
    ],
    usesSteps: [
      { job: "policy", name: "Checkout", action: "actions/checkout" },
      { job: "policy", name: "Setup Node", action: "actions/setup-node" },
    ],
  });
  context.assertWorkflowPolicy({
    path: PROTOBUF_WORKFLOW,
    jobs: { protobuf: {} },
    runSteps: [
      { job: "protobuf", name: "Install ReallyMe Buffa generator", run: 'cargo install reallyme-protoc-gen-buffa --version "=$BUFFA_VERSION" --locked' },
      { job: PROTOBUF_VERIFICATION.job, name: PROTOBUF_VERIFICATION.step, run: PROTOBUF_VERIFICATION.run },
    ],
    usesSteps: [
      { job: "protobuf", name: "Setup Buf", action: "bufbuild/buf-action" },
    ],
  });
  context.assertWorkflowPolicy({
    path: FUZZ_WORKFLOW,
    jobs: { fuzz: {} },
    runSteps: [
      { job: "fuzz", name: "Verify retained fuzz oracles", run: "python3 scripts/check_workspace.py --fuzz" },
      { job: "fuzz", name: "Check fuzz dependency licenses", run: "cargo +1.100.1 deny --manifest-path fuzz/Cargo.toml --locked --all-features --config fuzz/deny.toml check licenses sources" },
    ],
  });
  for (const [path, job] of [[FUZZ_WORKFLOW, "fuzz"], [SCHEDULED_FUZZ, "scheduled"]]) {
    context.assertFuzzLockfileWorkflow(path, job);
    context.assertCargoFuzzWorkflowPolicy({
      workflow: path,
      versionFromWorkflowEnv: true,
      minimumInstallations: 1,
      requiredInstallSteps: [{ name: "Install cargo-fuzz", job }],
    });
  }
}

export function checkRustRelease(context) {
  context.assertRustReleasePolicy({
    release: { workflow: CHECKS_WORKFLOW, job: "rust", step: "Test on the release toolchain" },
    msrv: [
      "reallyme-mdoc-reader",
      ...["core", "crypto", "ffi", "mdl", "proximity", "proto", "proto-codec", "trust", "verifier"]
        .map((role) => `reallyme-mdoc-reader-${role}`),
    ].map((name) => ({ package: name, workflow: CHECKS_WORKFLOW, job: "msrv", step: `Test ${name} at its MSRV` })),
    dependencyReview: { workflow: CHECKS_WORKFLOW, job: "rust", step: "Check locked dependencies" },
  });
}
