# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Independent breaking-change cases cover every current SDK contract family."""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_protobuf_compatibility as checks


class ProtobufCompatibilityTests(unittest.TestCase):
    def test_all_current_contracts_reject_removal_of_an_existing_field(self):
        cases = [
            ("request_encoding.proto", "  RequestProfile profile = 1;\n"),
            ("request_encoding.proto", "    VerificationErrorReason failure = 3;\n"),
            ("batch_acceptance.proto", "  BatchAgeRequirement age_requirement = 1;\n"),
            ("deployment_trust.proto", "  bytes source_id = 1;\n"),
            ("native_transport.proto", "  NativeBleRole role = 1;\n"),
        ]
        for name, field in cases:
            with self.subTest(name=name, field=field), tempfile.TemporaryDirectory(prefix="mdoc-breaking-") as directory:
                root = Path(directory)
                shutil.copy2(checks.ROOT / "buf.yaml", root / "buf.yaml")
                shutil.copytree(checks.ROOT / "crates/proto/schema", root / "crates/proto/schema")
                source = root / "crates/proto/schema/reallyme/mdoc/v1" / name
                text = source.read_text()
                self.assertEqual(text.count(field), 1)
                source.write_text(text.replace(field, ""))
                result = subprocess.run(
                    ["buf", "breaking", "--against", str(checks.ROOT / checks.BASELINE)],
                    cwd=root, capture_output=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"deleted", result.stdout + result.stderr)

    def test_base_revision_requires_a_complete_commit_identifier(self):
        for value in ("HEAD", "--all", "a" * 39, "a" * 41, "g" * 40, "../main"):
            with patch.dict(os.environ, {"PROTOBUF_BASE_REF": value}), self.assertRaises(checks.CompatibilityError) as error:
                checks.base_revision()
            self.assertIs(error.exception.reason, checks.CompatibilityErrorReason.INVALID_REVISION)
        with patch.dict(os.environ, {"PROTOBUF_BASE_REF": "0" * 40}):
            self.assertIsNone(checks.base_revision())

    def test_previously_reviewed_schema_tree_is_checked_without_mutating_git(self):
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=checks.ROOT, text=True,
            capture_output=True, check=False,
        )
        if result.returncode != 0:
            self.skipTest("The checkout has no committed comparison base")
        base = result.stdout.strip()
        with tempfile.TemporaryDirectory(prefix="mdoc-reviewed-schema-") as directory:
            target = checks.materialize_previous_schema(base, Path(directory))
            self.assertIsNotNone(target)
            expected = subprocess.check_output(
                ["git", "show", f"{base}:crates/proto/schema/reallyme/mdoc/v1/request_encoding.proto"], cwd=checks.ROOT,
            )
            self.assertEqual((target / "crates/proto/schema/reallyme/mdoc/v1/request_encoding.proto").read_bytes(), expected)
            subprocess.run(["buf", "breaking", "--against", str(target)], cwd=checks.ROOT, check=True)

    def test_frozen_descriptor_cannot_be_rebased_silently(self):
        with patch.dict(os.environ, {"PROTOBUF_BASE_REF": "a" * 40}), patch.object(
            checks.subprocess, "check_output", side_effect=[b"baseline\n", b"changed"]
        ), self.assertRaises(checks.CompatibilityError) as error:
            checks.require_frozen_baselines()
        self.assertIs(error.exception.reason, checks.CompatibilityErrorReason.BASELINE_CHANGED)

    def test_previous_tree_protects_additions_after_the_frozen_release(self):
        with tempfile.TemporaryDirectory(prefix="mdoc-newer-contract-") as directory:
            parent = Path(directory)
            current, previous = parent / "current", parent / "previous"
            for target in (current, previous):
                target.mkdir()
                shutil.copy2(checks.ROOT / "buf.yaml", target / "buf.yaml")
                shutil.copytree(checks.ROOT / "crates/proto/schema", target / "crates/proto/schema")
            (current / "contracts").mkdir()
            for baseline in (checks.LEGACY_BASELINE, checks.BASELINE):
                shutil.copy2(checks.ROOT / baseline, current / baseline)
            source = previous / "crates/proto/schema/reallyme/mdoc/v1/batch_acceptance.proto"
            source.write_text(source.read_text().replace(
                "message BatchAcceptancePolicy {", "message BatchAcceptancePolicy {\n  bool added_policy = 99;", 1,
            ))
            # Both frozen release images still pass. Only comparison with the
            # complete previously reviewed tree can detect this missing field.
            for baseline in (checks.LEGACY_BASELINE, checks.BASELINE):
                subprocess.run(["buf", "breaking", "--against", str(baseline)], cwd=current, check=True)
            with patch.object(checks, "ROOT", current), patch.object(checks, "base_revision", return_value="a" * 40), patch.object(
                checks, "materialize_previous_schema", return_value=previous
            ), self.assertRaises(subprocess.CalledProcessError):
                checks.check_compatibility(parent)
