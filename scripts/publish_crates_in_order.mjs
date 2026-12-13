// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, writeFileSync, closeSync, openSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const legalFiles = ["LICENSE-APACHE", "LICENSE-MIT", "NOTICE"];
const manifestName = "release-manifest.json";
const hashPattern = /^[0-9a-f]{64}$/u;
const versionPattern = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u;
const namePattern = /^reallyme-mdoc-reader(?:-[a-z]+(?:-[a-z]+)*)?$/u;
const sourceEnvironment = { ...process.env };
delete sourceEnvironment.CARGO_REGISTRY_TOKEN;
delete sourceEnvironment.CARGO_REGISTRIES_CRATES_IO_TOKEN;

function run(command, args, { cwd = root, env = sourceEnvironment, capture = false, stdout } = {}) {
  const result = spawnSync(command, args, {
    cwd, env, encoding: "utf8", maxBuffer: 16 * 1024 * 1024,
    stdio: ["ignore", stdout ?? (capture ? "pipe" : "inherit"), "inherit"],
  });
  if (result.status !== 0) throw new Error(`${command} ${args[0]} failed`);
  return result.stdout;
}

export function publishOrder(metadata, version) {
  if (!versionPattern.test(version)) throw new Error("Expected an exact release version");
  const byId = new Map(metadata.packages.map((pkg) => [pkg.id, pkg]));
  const members = metadata.workspace_members.map((id) => byId.get(id));
  if (members.some((pkg) => !pkg) || members.length === 0) throw new Error("Invalid workspace membership");
  const names = new Map(members.map((pkg) => [pkg.name, pkg]));
  if (names.size !== members.length) throw new Error("Duplicate workspace package name");
  const active = new Set();
  const complete = new Set();
  const order = [];
  function visit(pkg) {
    if (complete.has(pkg.name)) return;
    if (active.has(pkg.name)) throw new Error("Cyclic package dependency");
    if (!namePattern.test(pkg.name) || pkg.version !== version || pkg.publish !== null ||
        pkg.license !== "MIT OR Apache-2.0") throw new Error(`Unexpected release metadata for ${pkg.name}`);
    active.add(pkg.name);
    for (const dependency of pkg.dependencies) {
      if (dependency.kind === "dev" || typeof dependency.path !== "string") continue;
      const target = names.get(dependency.name);
      if (!target || dirname(target.manifest_path) !== dependency.path ||
          dependency.req !== `^${version}`) throw new Error(`Invalid intra-workspace dependency of ${pkg.name}`);
      visit(target);
    }
    active.delete(pkg.name);
    complete.add(pkg.name);
    order.push(pkg);
  }
  for (const pkg of members) visit(pkg);
  return order;
}

const archiveName = (pkg) => `${pkg.name}-${pkg.version}.crate`;
const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

export function verifyArchive(file, pkg) {
  const entries = run("tar", ["-tzf", file], { capture: true }).trim().split("\n");
  const name = `${pkg.name}-${pkg.version}/`;
  if (entries.some((entry) => !entry.startsWith(name) || /(?:^|\/)\.\.(?:\/|$)/u.test(entry) ||
      /(?:^|\/)(?:tests?|docs|files|conformance|fuzz)(?:\/|$)/iu.test(entry))) {
    throw new Error(`Unexpected archive contents for ${pkg.name}`);
  }
  for (const legal of legalFiles) {
    const packaged = run("tar", ["-xOzf", file, name + legal], { capture: true });
    if (packaged !== readFileSync(join(root, legal), "utf8")) throw new Error(`License file mismatch for ${pkg.name}`);
  }
}

function sourceWorkspace(temp, sha, packages) {
  const source = join(temp, "source");
  const archive = join(temp, "source.tar");
  mkdirSync(source);
  const out = openSync(archive, "wx");
  try {
    run("git", ["archive", "--format=tar", sha], { stdout: out });
  } finally {
    closeSync(out);
  }
  run("tar", ["-xf", archive, "-C", source]);
  for (const pkg of packages) {
    const member = relative(root, dirname(pkg.manifest_path));
    if (!member.startsWith(`crates${sep}`) || member.split(sep).length !== 2) {
      throw new Error(`Invalid package directory for ${pkg.name}`);
    }
    for (const legal of legalFiles) {
      copyFileSync(join(source, legal), join(source, member, legal));
    }
  }
  return source;
}

function verifyPackedWorkspace(packages, source, env) {
  const verification = join(dirname(source), "verification");
  mkdirSync(verification);
  const members = [];
  const patches = [];
  for (const pkg of packages) {
    const file = join(env.CARGO_TARGET_DIR, "package", archiveName(pkg));
    verifyArchive(file, pkg);
    run("tar", ["-xzf", file, "-C", verification]);
    const member = `${pkg.name}-${pkg.version}`;
    members.push(member);
    patches.push(`${pkg.name} = { path = ${JSON.stringify(member)} }`);
  }
  // The staged archives supply the workspace crate sources so this build
  // also works before they are published. Cargo verifies the locked registry
  // dependencies.
  writeFileSync(
    join(verification, "Cargo.toml"),
    `[workspace]\nresolver = "3"\nmembers = ${JSON.stringify(members)}\n\n[patch.crates-io]\n${patches.join("\n")}\n`,
    { flag: "wx" },
  );
  copyFileSync(join(source, "Cargo.lock"), join(verification, "Cargo.lock"));
  copyFileSync(join(source, "rust-toolchain.toml"), join(verification, "rust-toolchain.toml"));
  run("cargo", ["build", "--workspace", "--all-features", "--locked"], { cwd: verification, env });
}

function stage(packages, source, env, output, sha, version) {
  run("cargo", ["package", "--workspace", "--all-features", "--locked", "--no-verify", "--registry", "crates-io"], { cwd: source, env });
  verifyPackedWorkspace(packages, source, env);
  mkdirSync(output);
  const digests = {};
  for (const pkg of packages) {
    const name = archiveName(pkg);
    const file = join(env.CARGO_TARGET_DIR, "package", name);
    copyFileSync(file, join(output, name));
    digests[name] = sha256(file);
  }
  writeFileSync(join(output, manifestName), JSON.stringify({ sha, version, digests }, null, 2) + "\n", { flag: "wx" });
}

function verifyStaged(packages, output, sha, version) {
  const files = readdirSync(output).sort();
  const required = [manifestName, ...packages.map(archiveName)].sort();
  if (JSON.stringify(files) !== JSON.stringify(required) || files.some((file) => !lstatSync(join(output, file)).isFile())) {
    throw new Error("Unexpected preflight artifact inventory");
  }
  const artifact = JSON.parse(readFileSync(join(output, manifestName), "utf8"));
  if (artifact.sha !== sha || artifact.version !== version || Object.keys(artifact.digests).length !== packages.length) {
    throw new Error("Preflight artifact does not match the release");
  }
  for (const pkg of packages) {
    const name = archiveName(pkg);
    const file = join(output, name);
    if (!hashPattern.test(artifact.digests[name] ?? "") || sha256(file) !== artifact.digests[name]) {
      throw new Error(`Preflight archive digest mismatch for ${pkg.name}`);
    }
    verifyArchive(file, pkg);
  }
  return artifact.digests;
}

async function registryChecksum(pkg) {
  const name = pkg.name;
  const response = await fetch(`https://index.crates.io/${name.slice(0, 2)}/${name.slice(2, 4)}/${name}`, {
    signal: AbortSignal.timeout(15_000), redirect: "error", headers: { "Cache-Control": "no-cache" },
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Could not check crates.io for ${name}`);
  const entries = (await response.text()).trim().split("\n").map((row) => JSON.parse(row));
  const entry = entries.find((item) => item.vers === pkg.version);
  if (!entry) return null;
  if (entry.yanked || !hashPattern.test(entry.cksum)) throw new Error(`Invalid registry entry for ${name}`);
  return entry.cksum;
}

async function confirmPublication(pkg, checksum) {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    const observed = await registryChecksum(pkg);
    if (observed === checksum) return;
    if (observed !== null) throw new Error(`Registry checksum differs for ${pkg.name}`);
    await new Promise((resolve) => setTimeout(resolve, 5_000));
  }
  throw new Error(`crates.io did not confirm ${pkg.name}`);
}

async function publish(packages, source, env, output, sha, version) {
  const digests = verifyStaged(packages, output, sha, version);
  const token = process.env.CARGO_REGISTRY_TOKEN;
  if (!token) throw new Error("CARGO_REGISTRY_TOKEN is required");
  for (const pkg of packages) {
    const name = archiveName(pkg);
    const expected = digests[name];
    const observed = await registryChecksum(pkg);
    if (observed !== null) {
      if (observed !== expected) throw new Error(`Registry checksum differs for ${pkg.name}`);
      continue;
    }
    const selectors = ["-p", pkg.name, "--all-features", "--locked", "--no-verify", "--registry", "crates-io"];
    run("cargo", ["package", ...selectors], { cwd: source, env });
    if (sha256(join(env.CARGO_TARGET_DIR, "package", name)) !== expected) {
      throw new Error(`Repack differs from preflight for ${pkg.name}`);
    }
    // Cargo uses the same package inputs and flags as the verified repack.
    // Resume an interrupted run only after the registry confirms exact bytes.
    run("cargo", ["publish", ...selectors], { cwd: source, env: { ...env, CARGO_REGISTRY_TOKEN: token } });
    await confirmPublication(pkg, expected);
  }
}

async function main() {
  const [mode] = process.argv.slice(2);
  const { RELEASE_VERSION: version = "", SOURCE_SHA: sha = "", CRATE_ARCHIVE_DIR: output = "" } = process.env;
  if (process.argv.length !== 3 || !["order", "stage", "publish"].includes(mode)) {
    throw new Error("Use order, stage, or publish with RELEASE_VERSION");
  }
  const metadata = JSON.parse(run("cargo", ["metadata", "--no-deps", "--format-version", "1", "--locked"], { capture: true }));
  const packages = publishOrder(metadata, version);
  if (mode === "order") {
    console.log(packages.map((pkg) => pkg.name).join("\n"));
    return;
  }
  if (mode === "publish" && (process.env.GITHUB_ACTIONS !== "true" ||
      process.env.GITHUB_REPOSITORY !== "reallyme/rmdoc" ||
      process.env.GITHUB_WORKFLOW_REF !== "reallyme/rmdoc/.github/workflows/crates-release.yml@refs/heads/main")) {
    throw new Error("Publication requires the rMdoc release workflow on main");
  }
  if (!/^[0-9a-f]{40}$/u.test(sha) || !isAbsolute(output) || basename(output) === "" ||
      run("git", ["rev-parse", "--verify", "HEAD"], { capture: true }).trim() !== sha ||
      run("git", ["status", "--porcelain", "--untracked-files=normal"], { capture: true }).trim()) {
    throw new Error("Package operation requires a clean checkout of SOURCE_SHA and an absolute CRATE_ARCHIVE_DIR");
  }
  const temp = mkdtempSync(join(tmpdir(), "rmdoc-crate-release-"));
  const env = { ...sourceEnvironment, CARGO_TARGET_DIR: join(temp, "target"), CARGO_BUILD_JOBS: "2" };
  try {
    const source = sourceWorkspace(temp, sha, packages);
    if (mode === "stage") stage(packages, source, env, output, sha, version);
    else await publish(packages, source, env, output, sha, version);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
