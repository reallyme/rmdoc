# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Consumer qualification rejects graph, provenance, feature and profile drift."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from load_release_stack_tools import CRYPTO_VERSION, REVISION, ToolError, authenticate_archive, git_environment
import qualify_release_stack as qualification

class ReleaseStackTests(unittest.TestCase):
    def fixture(self, root):
        packages, nodes = [], []
        for name in set(qualification.ALIASES.values()) | {"reallyme-crypto-hpke"}:
            source = root / name
            source.mkdir()
            (source / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": REVISION}}))
            packages.append({"id": name, "name": name, "version": CRYPTO_VERSION if name.startswith("reallyme") else "0.14.0",
                             "manifest_path": str(source / "Cargo.toml")})
            features = []
            if name == "reallyme-crypto":
                features = ["prime-groups", "ecdsa-explicit", "p256", "p384", "p521"]
            nodes.append({"id": name, "features": features})
        return {"packages": packages, "resolve": {"nodes": nodes}}

    def test_supplier_archive_is_authenticated_before_import(self):
        for value in (b"", b"untrusted tool source"):
            with self.subTest(value=value), self.assertRaises(ToolError):
                authenticate_archive(value)
        with patch("load_release_stack_tools.MAX_ARCHIVE_BYTES", 2), self.assertRaises(ToolError):
            authenticate_archive(b"long")

    def test_probe_uses_explicit_shipping_profile_and_registry_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            selected = qualification.selected_packages(self.fixture(Path(directory)))
            manifest = tomllib.loads(qualification.probe_manifest(qualification.dependencies(selected, False)))
        self.assertEqual(manifest["profile"]["release"], qualification.PROFILE)
        self.assertEqual(manifest["lib"]["crate-type"], ["staticlib"])
        for dependency in manifest["dependencies"].values():
            self.assertFalse(dependency["default-features"])
            self.assertNotIn("path", dependency)
            self.assertNotIn("git", dependency)
            self.assertTrue(dependency["version"].startswith("="))
        self.assertNotIn("crypto-hpke", manifest["dependencies"])

    def test_base_hpke_is_probed_only_when_enabled_by_the_consumer(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.fixture(Path(directory))
            node = next(n for n in metadata["resolve"]["nodes"] if n["id"] == "reallyme-crypto-hpke")
            node["features"] = ["backend-native", "base-p256-aes128gcm"]
            selected = qualification.selected_packages(metadata)
            manifest = tomllib.loads(qualification.probe_manifest(qualification.dependencies(selected, True)))
        self.assertEqual(manifest["dependencies"]["crypto-hpke"]["features"], node["features"])

    def test_new_field_sensitive_operation_features_require_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.fixture(Path(directory))
            for name, feature in (("reallyme-crypto-hpke", "kem-dh-p384"), ("reallyme-crypto", "hkdf")):
                changed = copy.deepcopy(metadata)
                node = next(n for n in changed["resolve"]["nodes"] if n["id"] == name)
                node["features"].append(feature)
                with self.subTest(feature=feature), self.assertRaises(ToolError):
                    qualification.selected_packages(changed)

    def test_missing_and_ambiguous_crypto_packages_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.fixture(Path(directory))
            for packages in (metadata["packages"][:-1], metadata["packages"] + [metadata["packages"][0]]):
                with self.subTest(count=len(packages)), self.assertRaises(ToolError):
                    qualification.selected_packages(dict(metadata, packages=packages))

    def test_version_and_published_revision_cannot_reuse_this_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = self.fixture(Path(directory))
            changed = copy.deepcopy(metadata)
            package = next(p for p in changed["packages"] if p["name"] == "reallyme-crypto-core")
            package["version"] = "0.5.3"
            with self.assertRaises(ToolError):
                qualification.selected_packages(changed)
            source = Path(package["manifest_path"]).parent
            (source / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": "0" * 40}}))
            with self.assertRaises(ToolError):
                qualification.selected_packages(metadata)

    def test_changed_optimization_policy_is_rejected_before_tool_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text('[profile.release]\nlto="thin"\n')
            with self.assertRaises(ToolError):
                qualification.qualify(root, {}, {})

    def test_fixture_selection_preserves_enabled_operations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "scripts/fixtures/sensitive_stack_paths.rs"
            fixture.parent.mkdir(parents=True)
            fixture.write_text('before\n#[unsafe(no_mangle)]\npub fn probe_hkdf_sha512 discard\n'
                               'binary_probe!(probe_agree_p256 retained\n'
                               '#[unsafe(no_mangle)]\npub fn probe_base_import base\n'
                               '// A separate export for each operation AND KEM unrelated')
            self.assertEqual(qualification.operation_source(root, False),
                             'before\nbinary_probe!(probe_agree_p256 retained\n')
            selected = qualification.operation_source(root, True)
            self.assertIn('probe_base_import', selected)
            self.assertNotIn('probe_hkdf_sha512', selected)
            self.assertNotIn('unrelated', selected)

    def test_production_callers_cannot_bypass_shared_field_apis(self):
        for kind in (None, "build"):
            metadata = {"workspace_members": ["reader"], "packages": [
                {"id": "reader", "dependencies": [{"name": "primefield", "kind": kind}]}]}
            with self.subTest(kind=kind), self.assertRaises(ToolError):
                qualification.validate_consumer_boundaries(metadata)
        metadata["packages"][0]["dependencies"][0]["kind"] = "dev"
        qualification.validate_consumer_boundaries(metadata)
        metadata["packages"][0]["dependencies"] = [{"name": "reallyme-crypto", "kind": None}]
        qualification.validate_consumer_boundaries(metadata)

    def test_consumer_git_review_environment_cannot_redirect_shared_tool_objects(self):
        environment = {"PATH": "/synthetic/bin", "GIT_INDEX_FILE": "/consumer/index",
                       "GIT_OBJECT_DIRECTORY": "/consumer/objects",
                       "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/consumer/alternates",
                       "GIT_DIR": "/consumer/git", "GIT_CONFIG_COUNT": "1"}
        with patch.dict("load_release_stack_tools.os.environ", environment, clear=True):
            self.assertEqual(git_environment(), {"PATH": "/synthetic/bin"})
            self.assertEqual(dict(qualification.os.environ), environment)
