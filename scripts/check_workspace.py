# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run self-contained reader or retained-oracle validation using nextest."""
import argparse
from enum import IntEnum
import os
from pathlib import Path
import subprocess


class CheckExit(IntEnum):
    """Deterministic runner status independent of dependency diagnostic text."""

    PASSED = 0
    CHECK_FAILED = 1
    TOOL_UNAVAILABLE = 2


def commands(fuzz: bool) -> list[list[str]]:
    """Keep product and oracle suites independently runnable in public CI."""
    cargo = ["cargo"]
    workspace = []
    if fuzz:
        cargo += ["--manifest-path", "fuzz/Cargo.toml"]
    else:
        workspace = ["--workspace"]
    # Cargo's manifest argument belongs to each subcommand, not before it.
    manifest = cargo[1:]
    checks = [
        ["cargo", "fmt", *manifest, "--all", "--check"],
        ["cargo", "check", *manifest, *workspace, "--all-targets", "--all-features", "--locked"],
        ["cargo", "clippy", *manifest, *workspace, "--all-targets", "--all-features", "--locked", "--", "-D", "warnings"],
        ["cargo", "nextest", "run", *manifest, *workspace, "--all-features", "--locked", "--test-threads", "4"],
        ["cargo", "test", *manifest, *workspace, "--all-features", "--doc", "--locked"],
    ]
    if not fuzz:
        # Workspace members unify optional dependencies. Check standalone library
        # consumers first so an unrelated mDL member cannot mask a missing gate.
        checks[1:1] = [
            ["cargo", "check", "-p", "reallyme-mdoc-reader", "--lib",
             "--no-default-features", "--features", features, "--locked"]
            for features in ("sdk", "native,sdk", "mdl,sdk")
        ]
        checks += [
            ["cargo", "clippy", "--workspace", "--all-targets", "--no-default-features", "--locked", "--", "-D", "warnings"],
            ["python3", "-m", "unittest", "discover", "-s", "scripts/tests", "-p", "test_*.py"],
        ]
    return checks


def run_checks(fuzz: bool) -> CheckExit:
    """A failed gate stops subsequent gates without hiding its exit status."""
    root = Path(__file__).resolve().parents[1]
    environment = dict(os.environ)
    environment["RUSTFLAGS"] = "-Dwarnings"
    for command in commands(fuzz):
        try:
            completed = subprocess.run(command, cwd=root, env=environment, check=False)
        except OSError:
            return CheckExit.TOOL_UNAVAILABLE
        if completed.returncode != 0:
            return CheckExit.CHECK_FAILED
    return CheckExit.PASSED


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz", action="store_true", help="validate retained fuzz oracles")
    args = parser.parse_args()
    raise SystemExit(run_checks(args.fuzz))
