# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Failure propagation and independent runtime/documentation verification gates."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("check_workspace", Path(__file__).parents[1] / "check_workspace.py")
CHECKS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKS)


class WorkspaceCheckTests(unittest.TestCase):
    """A later passing tool must not hide an earlier failed or unavailable gate."""

    def test_standalone_consumers_cannot_borrow_workspace_features(self):
        commands = CHECKS.commands(False)
        isolated = [command for command in commands
                    if command[:4] == ["cargo", "check", "-p", "reallyme-mdoc-reader"]]
        self.assertEqual({command[command.index("--features") + 1] for command in isolated},
                         {"sdk", "native,sdk", "mdl,sdk"})
        for command in isolated:
            self.assertIn("--lib", command)
            self.assertIn("--no-default-features", command)
            self.assertNotIn("--workspace", command)
            self.assertNotIn("--all-features", command)

    def test_both_lanes_have_nextest_and_separate_locked_doctests(self):
        for fuzz in [False, True]:
            commands = CHECKS.commands(fuzz)
            self.assertTrue(any(command[:3] == ["cargo", "nextest", "run"] for command in commands))
            self.assertTrue(any(command[:2] == ["cargo", "test"] and "--doc" in command for command in commands))
            for command in commands:
                if command[:2] in [["cargo", "check"], ["cargo", "clippy"], ["cargo", "test"]] or command[:3] == ["cargo", "nextest", "run"]:
                    self.assertIn("--locked", command)
                if fuzz:
                    self.assertIn("fuzz/Cargo.toml", command)

    def test_failed_gate_stops_before_later_commands(self):
        with patch.object(CHECKS.subprocess, "run", side_effect=[
            subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 7)
        ]) as run:
            self.assertIs(CHECKS.run_checks(False), CHECKS.CheckExit.CHECK_FAILED)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.kwargs["env"]["RUSTFLAGS"], "-Dwarnings")

    def test_unavailable_tool_returns_fixed_status(self):
        with patch.object(CHECKS.subprocess, "run", side_effect=OSError) as run:
            self.assertIs(CHECKS.run_checks(True), CHECKS.CheckExit.TOOL_UNAVAILABLE)
            self.assertEqual(run.call_count, 1)

    def test_success_requires_every_gate(self):
        for fuzz in [False, True]:
            with patch.object(CHECKS.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
                self.assertIs(CHECKS.run_checks(fuzz), CHECKS.CheckExit.PASSED)
                self.assertEqual(run.call_count, len(CHECKS.commands(fuzz)))
