# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject unauthenticated or escaping native build-tool archives."""

import hashlib
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from install_native_tools import ToolError, ToolReason, check_digest, configuration, extract


class NativeToolTests(unittest.TestCase):
    def test_pinned_official_assets_and_authenticated_content(self):
        self.assertEqual(configuration()["swift_language_version"], "6")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "artifact"
            path.write_bytes(b"authenticated artifact")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            check_digest(path, digest)
            path.write_bytes(b"modified artifact")
            with self.assertRaises(ToolError) as error:
                check_digest(path, digest)
            self.assertEqual(error.exception.reason, ToolReason.CHECKSUM)

    def test_archive_checks_precede_any_extraction(self):
        for name, mode in [("../escape", 0), ("/absolute", 0), ("kotlinc/../../escape", 0),
                           ("kotlinc/link", stat.S_IFLNK | 0o777), ("other/entry", 0),
                           ("kotlinc\\escape", 0)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "compiler.zip"
                with zipfile.ZipFile(archive, "w") as output:
                    output.writestr("kotlinc/lib/kotlin-compiler.jar", b"compiler")
                    entry = zipfile.ZipInfo(name)
                    entry.external_attr = mode << 16
                    output.writestr(entry, b"invalid")
                destination = root / "destination"
                with self.assertRaises(ToolError) as error:
                    extract(archive, destination)
                self.assertEqual(error.exception.reason, ToolReason.ARCHIVE)
                self.assertFalse(destination.exists())

    def test_valid_archive_is_extracted_without_rewriting_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "compiler.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.writestr("kotlinc/lib/kotlin-compiler.jar", b"compiler")
            extract(archive, root / "destination")
            self.assertEqual((root / "destination/kotlinc/lib/kotlin-compiler.jar").read_bytes(), b"compiler")
