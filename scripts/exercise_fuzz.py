# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise selected reader boundaries without mutating retained seeds."""
import argparse
from enum import IntEnum
from pathlib import Path
import subprocess

NIGHTLY = "nightly-2026-11-10"
TARGETS = ("bounded_bytes", "device_response", "ssi_mso", "reader_credential", "batch_acceptance", "sdk_batch", "deployment_trust")


class ExerciseExit(IntEnum):
    """Fixed runner dispositions; compiler diagnostics remain with their tool."""

    PASSED = 0
    FAILED = 1
    UNAVAILABLE = 2
    INVALID_RUN_COUNT = 3


def exercise(runs: int) -> ExerciseExit:
    """Keep mutable corpora and instrumented output outside release inputs."""
    root = Path(__file__).resolve().parents[1]
    for target in TARGETS:
        corpus = root / "fuzz/corpus" / target
        try:
            corpus.mkdir(parents=True, exist_ok=True)
            result = subprocess.run([
                "cargo", "+" + NIGHTLY, "fuzz", "run", target,
                "fuzz/corpus/" + target, "fuzz/seeds/" + target,
                "--no-cfg-fuzzing", "--sanitizer", "address",
                "--target-dir", "fuzz/target/instrumented", "--",
                "-runs=" + str(runs), "-max_len=4096", "-timeout=10", "-rss_limit_mb=1024",
            ], cwd=root, check=False)
        except OSError:
            return ExerciseExit.UNAVAILABLE
        if result.returncode != 0:
            return ExerciseExit.FAILED
    return ExerciseExit.PASSED


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=1000, metavar="COUNT")
    arguments = parser.parse_args()
    if not 1 <= arguments.runs <= 1_000_000:
        raise SystemExit(ExerciseExit.INVALID_RUN_COUNT)
    raise SystemExit(exercise(arguments.runs))
