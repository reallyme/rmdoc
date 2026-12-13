// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { publishOrder, verifyArchive } from "../publish_crates_in_order.mjs";
import { publishWithRetries } from "../retry_crates_publish.mjs";
import { BATCH_SCHEMA, DEPLOYMENT_SCHEMA, REQUEST_SCHEMA, TRANSPORT_SCHEMA, NATIVE_LAYOUT_SCHEMA, checkShape } from "../release-readiness/check_shape.mjs";
import { checkSources } from "../release-readiness/check_sources.mjs";

class PolicyFailure extends Error {
  constructor() {
    super("policy_rejected");
  }
}
function context(files) {
  return {
    assertRepositoryShapePolicy(policy) { assert.equal(policy.archetype, "protocol-engine"); },
    assertRustSourcePolicy(policy) {
      assert.equal(policy.productionHardLines, 500);
      assert.equal(policy.testHardLines, 800);
      assert.deepEqual(policy.roots, ["."]);
    },
    assertSwiftSourcePolicy(policy) {
      assert.deepEqual(policy.roots, ["crates/mdoc-ffi/bindings/swift"]);
      assertNativeVerification(policy, ["format", "lint", "build", "test"]);
    },
    assertKotlinSourcePolicy(policy) {
      assert.deepEqual(policy.roots, ["crates/mdoc-ffi/bindings/android"]);
      assertNativeVerification(policy, ["format", "static-analysis", "compile", "test"]);
    },
    loadTrackedFiles() { return files; },
    fail() { throw new PolicyFailure(); },
  };
}

function assertNativeVerification(policy, roles) {
  assert.equal(policy.productionHardLines, 500);
  assert.equal(policy.testHardLines, 800);
  assert.deepEqual(policy.verification.flatMap((entry) => entry.roles), roles);
  assert.ok(policy.configuration.files.length >= 2);
  for (const entry of policy.verification) {
    assert.equal(entry.command, "python3");
    assert.equal(entry.args[1], "--language");
    assert.match(entry.args[0], /^scripts\/check_native_(sources|batch)[.]py$/u);
    assert.deepEqual(entry.args.slice(3), entry.args[0].endsWith("check_native_batch.py") ? ["--profile", "release"] : []);
  }
}

test("conformance validation guide is accepted", () => {
  checkShape(context(["conformance/README.md", REQUEST_SCHEMA, BATCH_SCHEMA, DEPLOYMENT_SCHEMA, TRANSPORT_SCHEMA, NATIVE_LAYOUT_SCHEMA, "crates/mdoc-core/src/parse_item.rs"]));
});
test("unexpected conformance files and schema inputs are rejected", () => {
  for (const path of ["conformance/Cargo.toml", "conformance/example.rs", "crates/proto/schema.proto"]) {
    assert.throws(() => checkShape(context([path])), PolicyFailure);
  }
});
test("bare and qualified action names and declaration facades are accepted", () => {
  checkSources(context(["crates/x/src/create.rs", "crates/x/src/parse_item.rs", "crates/x/src/assemble_request.rs", "crates/x/src/assess_batch.rs", "crates/x/src/stage_issuer_documents.rs", "crates/x/src/complete_exchange.rs", "crates/x/src/open_response.rs", "crates/x/src/sign_payload.rs", "crates/x/src/request_document.rs", "crates/x/src/lib.rs", "crates/x/tests/support/mod.rs"]));
});
test("noun implementation names are rejected without exemptions", () => {
  assert.throws(() => checkSources(context(["crates/x/src/item.rs"])), PolicyFailure);
});

function releasePackage(role, dependencies = []) {
  const name = `reallyme-mdoc-reader-${role}`;
  return {
    name, id: role, version: "0.1.0", publish: null, license: "MIT OR Apache-2.0",
    manifest_path: `/workspace/crates/${role}/Cargo.toml`, dependencies,
  };
}

function releaseDependency(role, kind = null) {
  return { name: `reallyme-mdoc-reader-${role}`, kind, path: `/workspace/crates/${role}`, req: "^0.1.0" };
}

test("workspace crates are ordered before their consumers regardless of manifest order", () => {
  const core = releasePackage("core", [releaseDependency("ffi", "dev")]);
  const ffi = releasePackage("ffi", [releaseDependency("core"), { name: "external", source: "registry" }]);
  const metadata = { packages: [ffi, core], workspace_members: ["ffi", "core"] };
  assert.deepEqual(publishOrder(metadata, "0.1.0"), [core, ffi]);
});

test("release ordering rejects stale versions, unavailable providers, and dependency cycles", () => {
  const core = releasePackage("core", [releaseDependency("ffi")]);
  const ffi = releasePackage("ffi", [releaseDependency("core")]);
  const metadata = { packages: [core, ffi], workspace_members: ["core", "ffi"] };
  assert.throws(() => publishOrder(metadata, "0.1.0"), /Cyclic/);
  assert.throws(() => publishOrder(metadata, "0.2.0"), /Unexpected release metadata/);
  metadata.workspace_members = ["core"];
  assert.throws(() => publishOrder(metadata, "0.1.0"), /Invalid intra-workspace dependency/);
});

test("crate publication waits past the crates.io retry timestamp before resuming", async () => {
  const delays = [];
  const results = [
    { status: 1, stderr: "status 429 Too Many Requests: Please try again after Sun, 13 Dec 2026 12:22:39 GMT." },
    { status: 0 },
  ];
  const status = await publishWithRetries({
    publish: () => results.shift(),
    sleep: async (delay) => delays.push(delay),
    now: () => Date.UTC(2026, 11, 13, 12, 20),
  });
  assert.equal(status, 0);
  assert.deepEqual(delays, [169_000]);
  assert.equal(results.length, 0);
});

test("duplicate uploads are rechecked and checksum mismatches halt publication", async () => {
  const delays = [];
  const results = [
    { status: 1, stderr: "status 400 Bad Request: this crate version is already uploaded" },
    { status: 1, stderr: "Registry checksum differs for reallyme-mdoc-reader" },
  ];
  const status = await publishWithRetries({
    publish: () => results.shift(),
    sleep: async (delay) => delays.push(delay),
  });
  assert.equal(status, 1);
  assert.deepEqual(delays, [15_000]);
  assert.equal(results.length, 0);
});

test("untimed crates.io rate limits use the default wait and a bounded number of attempts", async () => {
  let attempts = 0;
  const delays = [];
  const status = await publishWithRetries({
    publish: () => {
      attempts += 1;
      return { status: 101, stderr: "HTTP 429 Too Many Requests" };
    },
    sleep: async (delay) => delays.push(delay),
  });
  assert.equal(status, 101);
  assert.equal(attempts, 12);
  assert.deepEqual(delays, Array(11).fill(60_000));
});

test("crate archive validation rejects Android and Swift test directories", (t) => {
  const temporary = mkdtempSync(join(tmpdir(), "rmdoc-archive-test-"));
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const pkg = releasePackage("ffi");
  const packageDirectory = `${pkg.name}-${pkg.version}`;
  const source = join(temporary, packageDirectory);
  mkdirSync(source);
  for (const legal of ["LICENSE-MIT", "LICENSE-APACHE", "NOTICE"]) {
    copyFileSync(new URL(`../../${legal}`, import.meta.url), join(source, legal));
  }
  const archive = join(temporary, "package.crate");
  const androidBinding = join(source, "bindings/android/ReaderRequestEncoder.kt");
  mkdirSync(dirname(androidBinding), { recursive: true });
  writeFileSync(androidBinding, "");
  const pack = () => execFileSync("tar", ["-czf", archive, "-C", temporary, packageDirectory]);
  pack();
  assert.doesNotThrow(() => verifyArchive(archive, pkg));

  for (const path of ["bindings/android/src/test/Test.kt", "bindings/swift/Tests/Test.swift"]) {
    const fixture = join(source, path);
    mkdirSync(dirname(fixture), { recursive: true });
    writeFileSync(fixture, "");
    pack();
    assert.throws(() => verifyArchive(archive, pkg), /Unexpected archive contents/);
    rmSync(dirname(fixture), { recursive: true });
  }
  pack();
  assert.doesNotThrow(() => verifyArchive(archive, pkg));
});
