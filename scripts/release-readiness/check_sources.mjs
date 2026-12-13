// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { basename } from "node:path";

const GENERATED_PROTO_PATH = "crates/proto/src/generated";

// The shared core owns Rust syntax, error-surface and size checks. The action
// vocabulary below is this reader's additional file-ownership convention.
export function checkSources(context) {
  context.assertRustSourcePolicy({
    roots: ["."],
    generatedPrefixes: [GENERATED_PROTO_PATH],
    productionTargetLines: 500,
    productionHardLines: 500,
    testTargetLines: 800,
    testHardLines: 800,
    // The core facade explicitly exports the wire models. Its declarations
    // need more space than a small crate, while implementations remain banned.
    moduleHardLines: 300,
  });
  const action = /^(?:advance|agree|assemble|assess|authenticate|bind|check|compare|complete|configure|connect|create|decode|define|derive|encode|evaluate|exercise|find|manage|match|open|parse|prepare|protect|provide|request|resolve|select|sign|stage|test|validate|verify)(?:_|[.]rs$)/u;
  for (const path of context.loadTrackedFiles()) {
    if (!path.endsWith(".rs") || path.startsWith(GENERATED_PROTO_PATH + "/")) continue;
    const name = basename(path);
    if (["lib.rs", "main.rs", "mod.rs"].includes(name)) continue;
    if (!action.test(name)) context.fail("rust_file_requires_action_name");
  }
  checkNativeSources(context);
}

export function checkNativeSources(context) {
  const verification = (language, formatRoles, executionRoles) => [
    { roles: formatRoles, command: "python3", args: ["scripts/check_native_sources.py", "--language", language] },
    { roles: executionRoles, command: "python3", args: ["scripts/check_native_batch.py", "--language", language, "--profile", "release"] },
  ];
  context.assertSwiftSourcePolicy({
    roots: ["crates/mdoc-ffi/bindings/swift"],
    productionHardLines: 500,
    testHardLines: 800,
    configuration: {
      files: [
        { path: ".swift-format", required: ['"lineLength": 120'] },
        { path: "scripts/check_native_batch.py", required: ['"-swift-version", "6"', '"-strict-concurrency=complete"', '"-warnings-as-errors"'] },
      ],
    },
    verification: verification("swift", ["format", "lint"], ["build", "test"]),
  });
  context.assertKotlinSourcePolicy({
    roots: ["crates/mdoc-ffi/bindings/android"],
    productionHardLines: 500,
    testHardLines: 800,
    configuration: {
      files: [
        { path: ".editorconfig", required: ["ktlint_code_style = ktlint_official"] },
        { path: "scripts/check_native_batch.py", required: ['"-Xexplicit-api=strict"', '"-Werror"', '"-jvm-target", "21"'] },
        { path: ".github/native-tools.json", required: ['"sha256"', '"ktlint"', '"kotlin"'] },
      ],
    },
    verification: verification("kotlin", ["format", "static-analysis"], ["compile", "test"]),
  });
}
