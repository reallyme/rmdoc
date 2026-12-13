# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check the SDK contract, generated bindings, and independent command fixtures."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from create_native_errors import check_native_errors
from create_native_transport import check_native_transport
from check_sdk_boundaries import check_sdk_boundaries
from check_protobuf_compatibility import BASELINE, check_compatibility, require_frozen_baselines

ROOT = Path(__file__).resolve().parents[1]
GENERATED = Path("crates/proto/src/generated")
FIXTURES = Path("vectors/sdk_request")
BUF_VERSION = "1.76.0"
GENERATOR_VERSION = "protoc-gen-reallyme-buffa 0.1.3"
RUST_NOTICE = (
    b"// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n"
    b"// SPDX-License-Identifier: MIT OR Apache-2.0\n\n"
)


def run(*command: str) -> None:
    subprocess.run(command, cwd=ROOT, check=True)


def require_version(command: str, expected: str) -> None:
    version = subprocess.check_output([command, "--version"], cwd=ROOT, text=True)
    if version.strip() != expected:
        raise SystemExit(f"{command} must report {expected}")


def check_generated(scratch: Path, write: bool) -> None:
    run("buf", "generate", "--output", str(scratch))
    expected = ROOT / GENERATED
    actual = scratch / GENERATED
    expected_files = {path.relative_to(expected) for path in expected.rglob("*") if path.is_file()}
    actual_files = {path.relative_to(actual) for path in actual.rglob("*") if path.is_file()}
    if write:
        for stale in sorted(expected_files - actual_files):
            if stale.suffix != ".rs":
                raise SystemExit(f"unexpected file in the generated Rust directory: {stale}")
            (expected / stale).unlink()
        for path in sorted(actual_files):
            target = expected / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(RUST_NOTICE + (actual / path).read_bytes())
        return
    if expected_files != actual_files:
        raise SystemExit("generated protobuf file inventory diverged")
    for path in sorted(actual_files):
        if (expected / path).read_bytes() != RUST_NOTICE + (actual / path).read_bytes():
            raise SystemExit(f"generated protobuf bytes diverged in {path}")


def compare_fixtures(scratch: Path) -> None:
    text_files = sorted((ROOT / FIXTURES).glob("*.txtpb"))
    binary_files = {(path.stem) for path in (ROOT / FIXTURES).glob("*.binpb")}
    if not binary_files or {path.stem for path in text_files} != binary_files:
        raise SystemExit("SDK command fixture inventory diverged")
    for source in text_files:
        binary = scratch / source.with_suffix(".binpb").name
        run(
            "buf", "convert", ".", "--type", "reallyme.mdoc.v1.EncodeRequest",
            "--from", str(source), "--to", str(binary),
        )
        if binary.read_bytes() != source.with_suffix(".binpb").read_bytes():
            raise SystemExit(f"SDK command fixture bytes diverged in {source.name}")


def compare_batch_fixtures(scratch: Path) -> None:
    directory = ROOT / "vectors/sdk_batch"
    sources = sorted(directory.glob("*.txtpb"))
    if not sources or {p.stem for p in sources} != {p.stem for p in directory.glob("*.binpb")}:
        raise SystemExit("SDK batch fixture inventory diverged")
    for source in sources:
        types = {"policy-": "BatchAcceptancePolicy", "outcome-": "BatchAcceptanceOutcome",
                 "request-": "VerifyBatchRequest", "response-": "VerifyBatchResponse"}
        kind = next((value for prefix, value in types.items() if source.stem.startswith(prefix)), None)
        if kind is None:
            raise SystemExit("unsupported SDK batch fixture type")
        binary = scratch / source.with_suffix(".binpb").name
        run("buf", "convert", ".", "--type", "reallyme.mdoc.v1." + kind,
            "--from", str(source), "--to", str(binary))
        if binary.read_bytes() != source.with_suffix(".binpb").read_bytes():
            raise SystemExit("SDK batch fixture bytes diverged")


def compare_deployment_fixture(scratch: Path) -> None:
    source = ROOT / "vectors/sdk_deployment/provisioning.txtpb"
    binary = scratch / "deployment-provisioning.binpb"
    run("buf", "convert", ".", "--type", "reallyme.mdoc.v1.DeploymentTrustSnapshot",
        "--from", str(source), "--to", str(binary))
    if binary.read_bytes() != source.with_suffix(".binpb").read_bytes():
        raise SystemExit("SDK deployment fixture bytes diverged")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-generated", action="store_true", help="refresh generated Rust")
    write = parser.parse_args().write_generated
    require_version("buf", BUF_VERSION)
    require_version("protoc-gen-reallyme-buffa", GENERATOR_VERSION)
    require_frozen_baselines()
    check_sdk_boundaries()
    run("buf", "format", "--diff", "--exit-code")
    run("buf", "lint")
    with tempfile.TemporaryDirectory(prefix="rmdoc-protobuf-") as temporary:
        scratch = Path(temporary)
        check_compatibility(scratch)
        check_generated(scratch, write)
        check_native_errors(scratch, write)
        check_native_transport(scratch, write, ROOT / BASELINE)
        if write:
            return
        compare_fixtures(scratch)
        compare_batch_fixtures(scratch)
        compare_deployment_fixture(scratch)
    run(
        "cargo", "nextest", "run", "-p", "reallyme-mdoc-reader-proto-codec",
        "--locked", "--test-threads", "4",
    )


if __name__ == "__main__":
    main()
