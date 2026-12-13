# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Install checksum-pinned native build tools outside the source checkout."""

import argparse
from enum import Enum
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MAX_DOWNLOAD_BYTES = 256 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_FILES = 2048


class ToolReason(Enum):
    CONFIGURATION = "native_tool_configuration_rejected"
    DOWNLOAD = "native_tool_download_failed"
    SIZE = "native_tool_size_rejected"
    CHECKSUM = "native_tool_checksum_rejected"
    ARCHIVE = "native_tool_archive_rejected"
    DESTINATION = "native_tool_destination_rejected"


class ToolError(Exception):
    def __init__(self, reason: ToolReason):
        self.reason = reason
        super().__init__(reason.value)


def configuration():
    value = json.loads((ROOT / ".github/native-tools.json").read_text())
    if not isinstance(value, dict) or value.get("schema") != 1:
        raise ToolError(ToolReason.CONFIGURATION)
    for name, project in (("kotlin", "JetBrains/kotlin"), ("ktlint", "ktlint/ktlint")):
        item = value.get(name)
        if not isinstance(item, dict):
            raise ToolError(ToolReason.CONFIGURATION)
        version, digest, url = (item.get(key) for key in ("version", "sha256", "url"))
        if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise ToolError(ToolReason.CONFIGURATION)
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ToolError(ToolReason.CONFIGURATION)
        asset = f"kotlin-compiler-{version}.zip" if name == "kotlin" else "ktlint"
        tag = "v" + version if name == "kotlin" else version
        if url != f"https://github.com/{project}/releases/download/{tag}/{asset}":
            raise ToolError(ToolReason.CONFIGURATION)
    return value


def check_digest(path: Path, expected: str):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise ToolError(ToolReason.CHECKSUM)


def download(item, target: Path):
    try:
        with urllib.request.urlopen(item["url"], timeout=60) as response, target.open("xb") as output:
            count = 0
            while chunk := response.read(64 * 1024):
                count += len(chunk)
                if count > MAX_DOWNLOAD_BYTES:
                    raise ToolError(ToolReason.SIZE)
                output.write(chunk)
    except (urllib.error.URLError, OSError) as error:
        raise ToolError(ToolReason.DOWNLOAD) from error
    check_digest(target, item["sha256"])


def extract(archive: Path, destination: Path):
    """Reject escapes, symlinks and expansion bombs before extracting any file."""
    try:
        with zipfile.ZipFile(archive) as source:
            entries = source.infolist()
            if not entries or len(entries) > MAX_ARCHIVE_FILES:
                raise ToolError(ToolReason.ARCHIVE)
            total = 0
            names = set()
            for entry in entries:
                name = PurePosixPath(entry.filename)
                mode = entry.external_attr >> 16
                total += entry.file_size
                if (name.is_absolute() or ".." in name.parts or "\\" in entry.filename
                        or not name.parts or name.parts[0] != "kotlinc"
                        or stat.S_ISLNK(mode) or entry.filename in names
                        or total > MAX_EXPANDED_BYTES):
                    raise ToolError(ToolReason.ARCHIVE)
                names.add(entry.filename)
            source.extractall(destination)
    except (zipfile.BadZipFile, OSError) as error:
        raise ToolError(ToolReason.ARCHIVE) from error
    if not (destination / "kotlinc/lib/kotlin-compiler.jar").is_file():
        raise ToolError(ToolReason.ARCHIVE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--github-env", type=Path)
    args = parser.parse_args()
    destination = args.directory.resolve()
    if destination.is_relative_to(ROOT) or destination.exists() or "\n" in str(destination):
        raise ToolError(ToolReason.DESTINATION)
    config = configuration()
    # Download and authenticate both artifacts before making the install visible.
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-tools-", dir=destination.parent) as directory:
        staging = Path(directory)
        archive, linter = staging / "compiler.zip", staging / "ktlint"
        download(config["kotlin"], archive)
        download(config["ktlint"], linter)
        extract(archive, staging / "install")
        linter.rename(staging / "install/ktlint")
        (staging / "install/ktlint").chmod(0o755)
        (staging / "install").rename(destination)
    if args.github_env:
        with args.github_env.open("a") as output:
            output.write(f"RMDOC_KOTLIN_HOME={destination / 'kotlinc'}\n")
            output.write(f"RMDOC_KTLINT_BIN={destination / 'ktlint'}\n")


if __name__ == "__main__":
    try:
        main()
    except ToolError as error:
        raise SystemExit(error.reason.value) from None
