# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Keep native test hooks outside shipping sources and preserve source equivalence."""
import hashlib
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_native_batch import FFI, ROOT, check_sources, prepare, workspace_inputs


class NativeBatchRunnerTests(unittest.TestCase):
    def test_evidence_binds_executed_language_fixtures_and_embedded_holder_inputs(self):
        inputs = workspace_inputs()
        for path in (
            "crates/mdoc-ffi/tests/c/test_native_batch.c",
            "crates/mdoc-ffi/bindings/swift/Tests/test_native_batch.swift",
            "crates/mdoc-ffi/bindings/android/src/test/kotlin/TestNativeBatch.kt",
            "fuzz/seeds/session_setup/public-raw",
            "fuzz/seeds/device_response/normal-empty",
            "fuzz/seeds/device_response/signature-document",
            "scripts/check_native_batch.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(inputs[path], hashlib.sha256((ROOT / path).read_bytes()).hexdigest())

    def test_disposable_build_keeps_sources_exact_and_rejects_tampering(self):
        before = {p.name: p.read_bytes() for p in (FFI / "src").glob("*.rs")}
        with tempfile.TemporaryDirectory(prefix="rmdoc-native-source-") as directory:
            scratch = Path(directory)
            extra = prepare(scratch)
            check_sources(scratch, extra)
            source = scratch / "src/manage_verification.rs"
            source.write_bytes(source.read_bytes() + b"\n// changed fixture\n")
            with self.assertRaises(SystemExit):
                check_sources(scratch, extra)
            self.assertEqual(before, {p.name: p.read_bytes() for p in (FFI / "src").glob("*.rs")})

    def test_only_scratch_build_receives_hooks_and_actual_workspace_dependencies(self):
        with tempfile.TemporaryDirectory(prefix="rmdoc-native-manifest-") as directory:
            scratch = Path(directory)
            extra = prepare(scratch)
            self.assertNotIn(b"language_harness", (FFI / "src/lib.rs").read_bytes())
            self.assertIn(b"language_harness", extra)
            manifest = tomllib.loads((scratch / "Cargo.toml").read_text())
            self.assertEqual(manifest["lib"]["crate-type"], ["cdylib"])
            self.assertEqual(manifest["dependencies"]["mdoc-reader"]["path"], str(ROOT / "crates/mdoc-reader"))
            used = {key for key, value in manifest["dependencies"].items()
                    if isinstance(value, dict) and value.get("workspace")}
            self.assertEqual(set(manifest["workspace"]["dependencies"]), used)
            self.assertEqual(manifest.get("profile", {}),
                             tomllib.loads((ROOT / "Cargo.toml").read_text()).get("profile", {}))
            self.assertEqual((scratch / "Cargo.lock").read_bytes(), (ROOT / "Cargo.lock").read_bytes())
