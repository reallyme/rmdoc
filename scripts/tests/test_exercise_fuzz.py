# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Sanitizer failures stop execution and retained seeds are only read inputs."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).parents[1] / "exercise_fuzz.py"
SPEC = importlib.util.spec_from_file_location("exercise_fuzz", SCRIPT)
FUZZ = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FUZZ)


class FuzzRunnerTests(unittest.TestCase):
    """The runner must keep instrumentation and immutable corpus roles explicit."""

    def test_nonzero_fuzzer_exit_cannot_become_success(self):
        with patch.object(FUZZ.Path, "mkdir"), patch.object(FUZZ.subprocess, "run", return_value=subprocess.CompletedProcess([], 77)) as run:
            self.assertIs(FUZZ.exercise(1000), FUZZ.ExerciseExit.FAILED)
            self.assertEqual(run.call_count, 1)

    def test_missing_tools_and_unwritable_output_fail_with_fixed_status(self):
        with patch.object(FUZZ.Path, "mkdir", side_effect=OSError):
            self.assertIs(FUZZ.exercise(1000), FUZZ.ExerciseExit.UNAVAILABLE)
        with patch.object(FUZZ.Path, "mkdir"), patch.object(FUZZ.subprocess, "run", side_effect=OSError):
            self.assertIs(FUZZ.exercise(1000), FUZZ.ExerciseExit.UNAVAILABLE)

    def test_each_campaign_keeps_a_mutable_output_corpus_before_retained_seeds(self):
        with patch.object(FUZZ.Path, "mkdir"), patch.object(FUZZ.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertIs(FUZZ.exercise(1000), FUZZ.ExerciseExit.PASSED)
            self.assertEqual(run.call_count, len(FUZZ.TARGETS))
            for call, target in zip(run.call_args_list, FUZZ.TARGETS):
                command = call.args[0]
                self.assertEqual(command[5:7], ["fuzz/corpus/" + target, "fuzz/seeds/" + target])
                self.assertIn("--no-cfg-fuzzing", command)
                self.assertIn("address", command)
                self.assertIn("-runs=1000", command)

    def test_out_of_range_counts_reject_before_any_campaign(self):
        for count in ["0", "-1", "1000001"]:
            result = subprocess.run([sys.executable, str(SCRIPT), "--runs", count], capture_output=True, check=False)
            self.assertEqual(result.returncode, FUZZ.ExerciseExit.INVALID_RUN_COUNT)
            self.assertEqual(result.stdout, b"")
