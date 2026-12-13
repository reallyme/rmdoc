# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Execute C, Swift and Kotlin consumers inside a disposable native test build.

Only the copied FFI crate receives test registration hooks. Its production source
bytes are checked before and after compilation; reader/crypto/trust dependencies
are the actual workspace crates. The shipping library has no fixture exports.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FFI = ROOT / "crates/mdoc-ffi"


def run(command, *, cwd=ROOT, env=None):
    subprocess.run(command, cwd=cwd, env=env, check=True)


def cargo_profiles(source):
    """Retain the shipping workspace's build policy in the fixture workspace."""
    sections = []
    selected = False
    for line in source.splitlines(keepends=True):
        if re.match(r"^\s*\[[^[]", line):
            selected = line.lstrip().startswith("[profile.")
        if selected:
            sections.append(line)
    result = "".join(sections)
    if tomllib.loads(result).get("profile", {}) != tomllib.loads(source).get("profile", {}):
        raise SystemExit("native_fixture_profile_mismatch")
    return result


def manifest(scratch):
    original = (FFI / "Cargo.toml").read_text()
    original = original.replace('name = "reallyme-mdoc-reader-ffi"', 'name = "rmdoc-native-batch-fixture"', 1)
    original = original.replace('publish = true', 'publish = false', 1)
    original = original.replace('name = "reallyme_mdoc_reader_ffi"', 'name = "rmdoc_batch_fixture"', 1)
    original = original.replace('crate-type = ["rlib", "staticlib", "cdylib"]', 'crate-type = ["cdylib"]')
    # Test fixtures use existing dev dependencies. Promote them only in the
    # disposable manifest, preserving every shipping dependency declaration.
    dev = original.split("[dev-dependencies]\n", 1)[1]
    original = original.split("[dev-dependencies]\n", 1)[0]
    position = original.index("\n[lints]")
    original = original[:position] + "\n" + dev + original[position:]
    for name in ("mdoc-reader", "mdoc-mdl", "mdoc-proximity", "mdoc-verifier", "proto-codec"):
        original = original.replace(f'path = "../{name}"', f'path = "{ROOT / "crates" / name}"')
    shared = (ROOT / "Cargo.toml").read_text()
    dependencies = shared.split("[workspace.dependencies]\n", 1)[1].split("[workspace.lints.rust]", 1)[0]
    selected = {key for key, value in tomllib.loads(original)["dependencies"].items()
                if isinstance(value, dict) and value.get("workspace")}
    # The workspace's dependency declarations are single-line inline tables.
    # Keep the actual inherited entries, avoiding unused fixture-only declarations.
    dependencies = "\n".join(line for line in dependencies.splitlines()
                             if line.split(" = ", 1)[0] in selected) + "\n"
    dependencies = dependencies.replace('path = "crates/', f'path = "{ROOT}/crates/')
    rules = shared.split("[workspace.lints.rust]", 1)[1].split("[profile.release]", 1)[0]
    original += '\n[workspace]\nresolver = "3"\n[workspace.package]\nedition = "2024"\nrust-version = "1.100.1"\nlicense = "MIT OR Apache-2.0"\nrepository = "https://github.com/reallyme/rmdoc"\n'
    original += "\n[workspace.dependencies]\n" + dependencies
    original += "\n[workspace.lints.rust]" + rules
    # Dependency workspace profiles do not propagate to this fixture. Keeping
    # the actual profile prevents a release run from using different overflow,
    # optimization or panic settings than the library being qualified.
    original += "\n" + cargo_profiles(shared)
    # Parse before invoking Cargo so a malformed fixture cannot alter resolution.
    tomllib.loads(original)
    (scratch / "Cargo.toml").write_text(original)


def prepare(scratch):
    shutil.copytree(FFI / "src", scratch / "src")
    original = (FFI / "src/lib.rs").read_bytes()
    modules = {
        "exchange": "crates/mdoc-reader/tests/support/create_exchange.rs",
        "certificate": "crates/mdoc-trust/tests/support/mod.rs",
        "holder": "crates/mdoc-mdl/tests/support/create_batch_issuers.rs",
        "create_profile": "crates/mdoc-ffi/tests/support/create_batch_policy.rs",
        "native": "crates/mdoc-ffi/tests/support/create_batch_native.rs",
        "invocation": "crates/mdoc-ffi/tests/support/create_batch_invocation.rs",
        "language_harness": "crates/mdoc-ffi/tests/support/create_batch_language_harness.rs",
    }
    extra = "\nextern crate self as reallyme_mdoc_reader_ffi;\nuse certificate as trust;\n"
    for name, path in modules.items():
        extra += f'#[allow(unsafe_code, dead_code, reason="owned synthetic native-language fixtures")]\n#[path="{ROOT / path}"]\nmod {name};\n'
    (scratch / "src/lib.rs").write_bytes(original + extra.encode())
    manifest(scratch)
    config = ROOT / ".cargo/config.toml"
    if config.exists():
        (scratch / ".cargo").mkdir()
        shutil.copyfile(config, scratch / ".cargo/config.toml")
    shutil.copyfile(ROOT / "rust-toolchain.toml", scratch / "rust-toolchain.toml")
    shutil.copyfile(ROOT / "Cargo.lock", scratch / "Cargo.lock")
    return extra.encode()


def check_sources(scratch, extra):
    for source in (FFI / "src").glob("*.rs"):
        expected = source.read_bytes() + (extra if source.name == "lib.rs" else b"")
        if (scratch / "src" / source.name).read_bytes() != expected:
            raise SystemExit("native fixture source differs from the shipping implementation")


def workspace_inputs():
    """Pin owned source, schema and fixture inputs."""
    files = [ROOT / name for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "buf.yaml", "buf.gen.yaml", ".cargo/config.toml")]
    # The holder fixture embeds these seeds outside the crate and vector trees.
    files.extend(ROOT / name for name in (
        "scripts/check_native_batch.py",
        "fuzz/seeds/session_setup/public-raw",
        "fuzz/seeds/device_response/normal-empty",
        "fuzz/seeds/device_response/signature-document",
    ))
    for path in (ROOT / "crates").rglob("*"):
        if path.is_file() and path.suffix in {".rs", ".toml", ".proto", ".c", ".h", ".swift", ".kt"}:
            files.append(path)
    files += [path for path in (ROOT / "vectors").rglob("*") if path.is_file() and path.name != ".DS_Store"]
    return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in files if path.is_file()}


def kotlin_classpath():
    configured = os.environ.get("RMDOC_KOTLIN_HOME")
    if not configured:
        raise SystemExit("native_kotlin_home_required")
    home = Path(configured).resolve()
    jars = sorted((home / "lib").glob("*.jar"))
    if not (home / "lib/kotlin-compiler.jar").is_file() or not jars:
        raise SystemExit("native_kotlin_compiler_missing")
    return os.pathsep.join(str(path) for path in jars)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", action="append", choices=("c", "swift", "kotlin"))
    parser.add_argument("--offline", action="store_true", help="use only already cached dependency packages")
    parser.add_argument("--profile", choices=("dev", "release"), default="dev",
                        help="use this Cargo profile for both fixture and shipping libraries")
    parser.add_argument("--output", type=Path, help="write the native execution evidence summary in this directory")
    args = parser.parse_args()
    languages = args.language or ["c", "swift", "kotlin"]
    cargo_profile = ["--profile", args.profile]
    library_directory = "debug" if args.profile == "dev" else args.profile
    parent = args.output
    if parent:
        parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rmdoc-native-batch-", dir=parent) as directory:
        scratch = Path(directory)
        inputs = workspace_inputs()
        extra = prepare(scratch)
        env = dict(os.environ, CARGO_BUILD_JOBS="2")
        target = Path(env.get("CARGO_TARGET_DIR", str(scratch / "target"))).resolve()
        env["CARGO_TARGET_DIR"] = str(target)
        check_sources(scratch, extra)
        network = ["--offline"] if args.offline else []
        subprocess.run(["cargo", "metadata", "--format-version", "1", *network], cwd=scratch,
                       env=env, check=True, stdout=subprocess.DEVNULL)
        run(["cargo", "build", "--lib", "--features", "native-batch,jni", "--locked", *cargo_profile, *network], cwd=scratch, env=env)
        check_sources(scratch, extra)
        library = target / library_directory / "librmdoc_batch_fixture.dylib"
        if not library.is_file():
            raise SystemExit("this native language runner currently requires a macOS host")
        native = scratch / "native"
        native.mkdir()
        request = ROOT / "vectors/sdk_request/common.binpb"
        expected = scratch / "request-response.binpb"
        # Frozen schema-owned EncodeResponse envelope for the existing ISO vector.
        expected.write_bytes(bytes([0x0a, 97, 0x0a, 95]) + (ROOT / "vectors/requests/common.cbor").read_bytes())
        shutil.copyfile(library, native / "libreallyme_mdoc_reader_ffi.dylib")
        shutil.copyfile(library, native / library.name)
        if "c" in languages:
            executable = scratch / "c-batch"
            run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(FFI / "include"),
                 str(FFI / "tests/c/test_native_batch.c"), "-L", str(native), "-lrmdoc_batch_fixture",
                 f"-Wl,-rpath,{native}", "-o", str(executable)])
            run([str(executable)])
        if "swift" in languages:
            executable = scratch / "swift-batch"
            run(["swiftc", "-swift-version", "6", "-strict-concurrency=complete", "-warnings-as-errors", "-module-cache-path", str(scratch / "swift-cache"),
                 "-I", str(FFI / "include"), "-L", str(native), "-lrmdoc_batch_fixture",
                 "-Xlinker", "-rpath", "-Xlinker", str(native),
                 str(FFI / "bindings/swift/ReaderRequestEncoder.swift"), str(FFI / "bindings/swift/ReaderVerifier.swift"),
                 str(FFI / "bindings/swift/VerifyBatch.swift"), str(FFI / "bindings/swift/Tests/test_native_batch.swift"), "-o", str(executable)])
            run([str(executable)])
        if "kotlin" in languages:
            java = os.environ.get("RMDOC_JAVA_BIN", "java")
            classpath = kotlin_classpath()
            bindings = scratch / "kotlin-bindings.jar"
            compiler = [java, "-cp", classpath, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
                        "-Werror", "-no-stdlib", "-no-reflect", "-jvm-target", "21"]
            run([*compiler, "-Xexplicit-api=strict", "-classpath", classpath, "-d", str(bindings),
                 str(FFI / "bindings/android/ReaderRequestEncoder.kt")])
            classpath = os.pathsep.join([str(bindings), classpath])
            output = scratch / "kotlin-batch.jar"
            run([*compiler, "-classpath", classpath, "-d", str(output),
                 str(FFI / "bindings/android/src/test/kotlin/TestNativeBatch.kt"),
                 str(FFI / "bindings/android/src/test/kotlin/TestNativeRequest.kt")])
            run([java, f"-Djava.library.path={native}", "-cp", os.pathsep.join([str(output), classpath]),
                 "com.reallyme.mdoc.TestNativeBatchKt"])
            run([java, "-Xcheck:jni", f"-Djava.library.path={native}", "-cp", os.pathsep.join([str(output), classpath]),
                 "com.reallyme.mdoc.TestNativeRequestKt", str(request), str(expected)])
        if "swift" in languages:
            # Compile the existing verifier against a library without the new
            # feature. Batch additions must not add a link dependency to users
            # who retain their single-document build configuration.
            run(["cargo", "build", "-p", "reallyme-mdoc-reader-ffi", "--features", "native-verification,jni",
                 "--locked", *cargo_profile, *network], env=env)
            baseline = scratch / "single-document"
            baseline.mkdir()
            shutil.copyfile(target / library_directory / "libreallyme_mdoc_reader_ffi.dylib",
                            baseline / "libreallyme_mdoc_reader_ffi.dylib")
            executable = scratch / "swift-verification-link"
            run(["swiftc", "-swift-version", "6", "-strict-concurrency=complete", "-warnings-as-errors", "-module-cache-path", str(scratch / "swift-cache"),
                 "-I", str(FFI / "include"), "-L", str(baseline), "-lreallyme_mdoc_reader_ffi",
                 "-Xlinker", "-rpath", "-Xlinker", str(baseline),
                 str(FFI / "bindings/swift/ReaderRequestEncoder.swift"), str(FFI / "bindings/swift/ReaderVerifier.swift"),
                 str(FFI / "bindings/swift/Tests/test_verify_link.swift"), "-o", str(executable)])
            run([str(executable)])
            executable = scratch / "swift-request"
            run(["swiftc", "-swift-version", "6", "-strict-concurrency=complete", "-warnings-as-errors",
                 "-module-cache-path", str(scratch / "swift-cache"), "-I", str(FFI / "include"),
                 "-L", str(baseline), "-lreallyme_mdoc_reader_ffi", "-Xlinker", "-rpath", "-Xlinker", str(baseline),
                 str(FFI / "bindings/swift/ReaderRequestEncoder.swift"),
                 str(FFI / "bindings/swift/Tests/test_native_request.swift"), "-o", str(executable)])
            run([str(executable), str(request), str(expected)])
        if inputs != workspace_inputs():
            raise SystemExit("native fixture inputs changed during validation")
        if parent:
            result = {"languages": languages, "production_source_equivalence": True,
                      "cargo_profile": args.profile,
                      "single_document_swift_link": "swift" in languages,
                      "schema": "reallyme.mdoc.v1.VerifyBatchRequest/VerifyBatchResponse",
                      "workspace_input_sha256": inputs,
                      "ffi_source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (FFI / "src").glob("*.rs")}}
            (parent / "native-batch-result.json").write_text(json.dumps(result, indent=2) + "\n")
        print("Native aggregate language checks passed; disposable fixture hooks were not added to the library.")


if __name__ == "__main__":
    main()
