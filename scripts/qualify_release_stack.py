# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Qualify published field cleanup using the consumer's features and release profile."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
from load_release_stack_tools import CRYPTO_VERSION, REVISION, ToolError, shared_tools

MAX_METADATA_BYTES = 32 * 1024 * 1024
PROFILE = {"lto": True, "codegen-units": 1, "panic": "unwind", "overflow-checks": True}
ALIASES = {"crypto-core": "reallyme-crypto-core", "primefield": "primefield",
           "crypto-p256": "reallyme-crypto-p256", "crypto-p384": "reallyme-crypto-p384",
           "crypto-p521": "reallyme-crypto-p521", "reallyme-crypto": "reallyme-crypto"}
HPKE_FEATURES = frozenset({"backend-native", "backend-wasm", "base-p256-aes128gcm",
                         "aead-aes128-gcm", "kdf-hkdf-sha256", "kem-dh-p256"})
BASE_ROOTS = frozenset({"probe_base_import", "probe_base_generate", "probe_base_seal", "probe_base_open"})

def require(value: bool, reason: str) -> None:
    if not value:
        raise ToolError(reason)

def selected_packages(metadata: dict) -> dict:
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    selected = {}
    for name in set(ALIASES.values()) | {"reallyme-crypto-hpke"}:
        packages = [p for p in metadata["packages"] if p["name"] == name]
        require(len(packages) == 1, "RELEASE_STACK_PACKAGE_AMBIGUOUS")
        package = packages[0]
        selected[name] = (package, nodes[package["id"]]["features"])
        if name.startswith("reallyme-crypto"):
            require(package["version"] == CRYPTO_VERSION, "RELEASE_STACK_PACKAGE_UNQUALIFIED")
            provenance = Path(package["manifest_path"]).parent / ".cargo_vcs_info.json"
            require(json.loads(provenance.read_text())["git"]["sha1"] == REVISION,
                    "RELEASE_STACK_PROVENANCE_CHANGED")
    hpke = set(selected["reallyme-crypto-hpke"][1])
    require(hpke <= HPKE_FEATURES, "RELEASE_STACK_OPERATION_INVENTORY_CHANGED")
    features = set(selected["reallyme-crypto"][1])
    require({"prime-groups", "ecdsa-explicit", "p256", "p384", "p521"} <= features
            and "hkdf" not in features, "RELEASE_STACK_OPERATION_INVENTORY_CHANGED")
    return selected

def validate_consumer_boundaries(metadata: dict) -> None:
    # A consumer must not add an unprotected raw field path while retaining
    # an unchanged set of shared public operation probes.
    raw_backends = {"primefield", "primeorder", "elliptic-curve", "p192", "p224",
                    "p256", "p384", "p521", "bp256", "bp384"}
    members = set(metadata["workspace_members"])
    for package in metadata["packages"]:
        if package["id"] in members:
            require(not any(dep["name"] in raw_backends and dep.get("kind") != "dev"
                            for dep in package["dependencies"]), "RELEASE_STACK_DIRECT_BACKEND_DEPENDENCY")

def operation_source(source: Path, hpke: bool) -> str:
    fixture = (source / "scripts/fixtures/sensitive_stack_paths.rs").read_text()
    # The immutable supplier fixture includes unrelated HKDF and HPKE suites.
    # Retain every field-sensitive public operation enabled by these consumers.
    start = fixture.index('#[unsafe(no_mangle)]\npub fn probe_hkdf_sha512')
    end = fixture.index('binary_probe!(probe_agree_p256')
    fixture = fixture[:start] + fixture[end:]
    end = fixture.index('// A separate export for each operation AND KEM')
    fixture = fixture[:end]
    if not hpke:
        fixture = fixture[:fixture.index('#[unsafe(no_mangle)]\npub fn probe_base_import')]
    return fixture

def dependencies(selected: dict, hpke: bool) -> str:
    aliases = dict(ALIASES)
    if hpke:
        aliases["crypto-hpke"] = "reallyme-crypto-hpke"
    result = []
    for alias, name in aliases.items():
        package, features = selected[name]
        result.append(f'{alias}={{package={json.dumps(name)},version="={package["version"]}",'
                      f'default-features=false,features={json.dumps(features)}}}')
    return "\n".join(result) + "\n"

def probe_manifest(deps: str) -> str:
    profile = "\n".join(f"{key}={json.dumps(value)}" for key, value in PROFILE.items())
    return ('[package]\nname="sensitive-stack-probe"\nversion="0.0.0"\nedition="2024"\npublish=false\n'
            '[workspace]\n[lib]\ncrate-type=["staticlib"]\n[dependencies]\n'
            + deps + '[profile.release]\n' + profile + "\n")

def target_metadata(directory: Path, target: str) -> dict:
    result = subprocess.run(["cargo", "+1.100.1", "metadata", "--locked", "--offline", "--format-version", "1",
                             "--filter-platform", target, "--manifest-path", str(directory / "Cargo.toml")],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=120)
    require(len(result.stdout) <= MAX_METADATA_BYTES, "RELEASE_STACK_METADATA_INVALID")
    return json.loads(result.stdout)

def verify_probe_graph(directory: Path, production: dict) -> dict:
    from check_sensitive_stack import registry_identities
    actual = tomllib.loads((directory / "Cargo.lock").read_text())
    expected = registry_identities(production)
    found = registry_identities(actual)
    require(bool(found) and all(expected.get(key) == value for key, value in found.items()),
            "RELEASE_STACK_PROBE_GRAPH_CHANGED")
    local = [p["name"] for p in actual["package"] if p.get("source") is None]
    require(local == ["sensitive-stack-probe"], "RELEASE_STACK_PROBE_SOURCE_CHANGED")
    return actual

def runtime_check(directory: Path, source: Path, target: str, fields: str,
                  deps: str, production: dict, selected: dict) -> None:
    from check_sensitive_stack_runtime import run, apple_clang_arch
    # The supplier runtime harness owns its thread stacks, scans all twelve
    # field encodings, and checks cleanup after normal return and unwinding.
    runtime = directory / "runtime"
    (runtime / "src").mkdir(parents=True)
    deps = "\n".join(line for line in deps.splitlines()
                     if line.startswith(("crypto-core=", "primefield="))) + "\n"
    for alias, package_name, prefix in (("zeroize", "zeroize", ""), ("hybrid-array", "hybrid-array", "0.4.")):
        values = [p["version"] for p in production["package"]
                  if p["name"] == package_name and p["version"].startswith(prefix)]
        require(len(values) == 1, "RELEASE_STACK_RUNTIME_VERSION_AMBIGUOUS")
        features = ',features=["zeroize"]' if alias == "hybrid-array" else ''
        deps += f'{alias}={{version="={values[0]}",default-features=false{features}}}\n'
    (runtime / "Cargo.toml").write_text(probe_manifest(deps))
    (runtime / "Cargo.lock").write_text(directory.joinpath("Cargo.lock").read_text())
    (runtime / "src/lib.rs").write_text(fields + (source / "scripts/fixtures/sensitive_stack_runtime.rs").read_text())
    environment = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(directory / "target"))
    environment.pop("RUSTFLAGS", None)
    environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    run(["cargo", "+1.100.1", "build", "--offline", "--release", "--target", target],
        runtime, environment, runtime / "build.log")
    executable = runtime / "runtime-check"
    archive = directory / "target" / target / "release/libsensitive_stack_probe.a"
    command = ["cc", "-std=c11", "-D_POSIX_C_SOURCE=200112L", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
               "-DENABLE_UNWIND=1", str(source / "scripts/fixtures/sensitive_stack_runtime.c"), str(archive),
               "-pthread", "-o", str(executable)]
    command += (["-arch", apple_clang_arch(target), "-framework", "Security", "-framework", "CoreFoundation"]
                if "apple" in target else ["-ldl", "-lm", "-lrt", "-lutil"])
    run(command, runtime, environment, runtime / "link.log")
    result = run([str(executable)], runtime, environment, runtime / "runtime.log")
    verify_probe_graph(runtime, production)
    require("STACK_RUNTIME_VALID" in result, "RELEASE_STACK_RUNTIME_RESULT_MISSING")
    print("\n".join(line for line in result.splitlines() if line.startswith("STACK_")))

def qualify(root: Path, metadata: dict, production: dict) -> None:
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    require(manifest.get("profile", {}).get("release") == PROFILE, "RELEASE_STACK_PROFILE_CHANGED")
    validate_consumer_boundaries(metadata)
    selected = selected_packages(metadata)
    compiler = subprocess.check_output(["rustup", "which", "--toolchain", "1.100.1", "rustc"], text=True).strip()
    version = subprocess.check_output([compiler, "-vV"], text=True)
    host = re.search(r"^host: ([-\w]+)$", version, re.M)
    require(host is not None, "RELEASE_STACK_COMPILER_INVALID")
    target = os.environ.get("CARGO_BUILD_TARGET", host[1])
    with shared_tools(root) as source, tempfile.TemporaryDirectory(prefix="release-stack-probe-") as temporary:
        from check_sensitive_stack import build, check_build_environment, check_inherited_configuration
        import inspect_sensitive_stack_boundary as boundary
        from sensitive_stack_inventory import OPERATION_ROOTS
        from collect_sensitive_operation_artifacts import operation_artifacts
        from inspect_sensitive_stack_depth import elf_stack_sizes, inspect_depth, wasm_compiler_helpers
        from verify_sensitive_backend_sources import reviewed_backend_sources, bind_table_symbols, verify_archive_sources
        from verify_sensitive_toolchain import reviewed_toolchain
        check_build_environment(dict(os.environ))
        check_inherited_configuration(root, dict(os.environ))
        toolchain = reviewed_toolchain(compiler, target)
        # Check the compiled registry Crypto sources too, not merely their VCS label.
        checksums = {(p["name"], p["version"]): p.get("checksum") for p in production["package"]}
        for name, (package, _) in selected.items():
            if not name.startswith("reallyme-crypto"):
                continue
            path = Path(package["manifest_path"]).parent
            archive = path.parent.parent.parent / "cache" / path.parent.name / (path.name + ".crate")
            verify_archive_sources(archive, path, checksums[(name, package["version"])], path.name)
        directory = Path(temporary)
        (directory / "src").mkdir()
        hpke = "base-p256-aes128gcm" in selected["reallyme-crypto-hpke"][1]
        deps = dependencies(selected, hpke)
        (directory / "Cargo.toml").write_text(probe_manifest(deps))
        (directory / "Cargo.lock").write_bytes((root / "Cargo.lock").read_bytes())
        raw_fields = (source / "crates/crypto/core/tests/field_stack.rs").read_text()
        fields = raw_fields.replace("mod $module {", "pub mod $module {").replace("type Element =", "pub type Element =")
        exported = fields.replace("fn encode(value:", '#[unsafe(export_name = stringify!($module))] pub fn encode(value:')
        exported += '\n#[unsafe(no_mangle)]\npub fn kem_stack_probe(value: &[u8;72])->[u8;72] {\n'
        exported += 'crypto_core::with_sensitive_large_stack(|| core::hint::black_box(*value))\n}\n'
        probe_source = exported + operation_source(source, hpke)
        (directory / "src/lib.rs").write_text(probe_source)
        # Cache only build intermediates. Every invocation recompiles its probe
        # and re-runs the proof; no stored success receipt can approve a build.
        cache_key = hashlib.sha256((root / "Cargo.lock").read_bytes() + deps.encode()
                                   + probe_source.encode() + target.encode()
                                   + json.dumps(PROFILE, sort_keys=True).encode()).hexdigest()
        cache = root / "target/release-stack" / cache_key
        require(cache.resolve().is_relative_to(root.resolve()), "RELEASE_STACK_CACHE_INVALID")
        cache.mkdir(parents=True, exist_ok=True)
        (directory / "target").symlink_to(cache, target_is_directory=True)
        for suffix in ("*.ll", "*.s"):
            for artifact in (cache / target / "release").rglob(suffix):
                artifact.unlink()
        build(directory, target, "release", directory / "operations.log", emit=True, depth=True)
        verify_probe_graph(directory, production)
        probe_metadata = target_metadata(directory, target)
        nodes = {n["id"]: n for n in probe_metadata["resolve"]["nodes"]}
        for package in probe_metadata["packages"]:
            if package["name"] in ALIASES.values() or package["name"] == "reallyme-crypto-hpke" and hpke:
                require(set(nodes[package["id"]]["features"]) == set(selected[package["name"]][1]),
                        "RELEASE_STACK_PROBE_FEATURES_CHANGED")
        output = directory / "target" / target / "release"
        artifacts = operation_artifacts(output, target, "release", compiler, directory)
        # Only the operation inventory is consumer-specific. Every boundary,
        # unwind, machine-frame, backend-source and toolchain proof is shared.
        roots = OPERATION_ROOTS - {"probe_hkdf_sha512"} - {r for r in OPERATION_ROOTS if r.startswith("probe_hpke_")}
        if not hpke:
            roots -= BASE_ROOTS
        original = boundary.OPERATION_ROOTS
        boundary.OPERATION_ROOTS = roots
        try:
            budgets = boundary.inspect_ir(artifacts.ir, curve_bytes=max(boundary.CLEARING_BYTES) if target.startswith("wasm32-") else min(boundary.CLEARING_BYTES),
                                          field_probe=False, target=target)
        finally:
            boundary.OPERATION_ROOTS = original
        sources = bind_table_symbols(reviewed_backend_sources(production, probe_metadata), output, compiler, target)
        archive = output / "libsensitive_stack_probe.a"
        sizes, helpers, wasm = None, None, None
        if target.startswith("wasm32-"):
            from inspect_wasm_machine_frames import read_machine_report
            wasm = read_machine_report((directory / "operations.log").read_text())
            helpers = wasm_compiler_helpers(archive, compiler)
        elif "apple" not in target and "windows" not in target:
            sizes = elf_stack_sizes(archive, compiler)
        if target == "aarch64-unknown-linux-gnu":
            from inspect_sensitive_atomic_helpers import compiler_atomic_helpers
            sysroot = Path(subprocess.check_output([compiler, "--print", "sysroot"], text=True).strip())
            helpers = compiler_atomic_helpers(artifacts.assembly, target, sysroot / "lib/rustlib" / host[1] / "bin", directory)
        count, maximum = inspect_depth(artifacts.ir, artifacts.assembly, target, budgets, elf_sizes=sizes, helpers=helpers,
                wasm_frames=wasm.frames if wasm else None, wasm_calls=wasm.calls if wasm else None,
                wasm_indirect=wasm.indirect if wasm else frozenset(), reviewed_sources=sources,
                synthetic_frames=artifacts.synthetic_frames, reviewed_toolchain=toolchain)
        print("RELEASE_STACK_CODEGEN_VALID", target, "release", "paths", count, "maximum_bytes", maximum, flush=True)
        if target == host[1] and target.endswith(("apple-darwin", "unknown-linux-gnu")):
            runtime_check(directory, source, target, fields, deps, production, selected)
