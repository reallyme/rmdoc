# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run the native source formatter and lint rules without rewriting inputs."""

import argparse
import os
from pathlib import Path
import subprocess

from install_native_tools import ROOT, check_digest, configuration


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("swift", "kotlin"), required=True)
    args = parser.parse_args()
    if args.language == "swift":
        sources = sorted((ROOT / "crates/mdoc-ffi/bindings/swift").rglob("*.swift"))
        command = ["xcrun", "swift-format", "lint", "--strict", "--configuration", str(ROOT / ".swift-format")]
    else:
        sources = sorted((ROOT / "crates/mdoc-ffi/bindings/android").rglob("*.kt"))
        linter = Path(os.environ.get("RMDOC_KTLINT_BIN", ""))
        if not linter.is_file():
            raise SystemExit("native_ktlint_required")
        check_digest(linter, configuration()["ktlint"]["sha256"])
        command = [str(linter.resolve()), "--editorconfig=" + str(ROOT / ".editorconfig")]
    if not sources:
        raise SystemExit("native_sources_missing")
    subprocess.run([*command, *(str(path) for path in sources)], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
