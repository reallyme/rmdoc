# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject incompatible generation tools before generated outputs can change."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_protobuf import GENERATOR_VERSION, require_version


class ProtobufVersionTests(unittest.TestCase):
    def test_exact_published_executable_and_version_are_required(self):
        with patch("check_protobuf.subprocess.check_output", return_value=GENERATOR_VERSION + "\n") as command:
            require_version("protoc-gen-reallyme-buffa", GENERATOR_VERSION)
            self.assertEqual(command.call_args.args[0], ["protoc-gen-reallyme-buffa", "--version"])

    def test_upstream_and_other_fork_versions_are_rejected(self):
        for output in ("protoc-gen-buffa 0.9.2", "protoc-gen-reallyme-buffa 0.1.2",
                       "protoc-gen-reallyme-buffa 0.1.30", "protoc-gen-reallyme-buffa 0.1.3 extra"):
            with self.subTest(output=output), patch("check_protobuf.subprocess.check_output", return_value=output):
                with self.assertRaises(SystemExit):
                    require_version("protoc-gen-reallyme-buffa", GENERATOR_VERSION)
