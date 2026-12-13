# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check every SDK contract against frozen and previously reviewed schemas."""

from enum import Enum
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LEGACY_BASELINE = Path("contracts/request_encoding_v1.binpb")
BASELINE = Path("contracts/mdoc_v1.binpb")
SCHEMA_ROOT = "crates/proto/schema/"
MAX_SCHEMA_BYTES = 4 * 1024 * 1024
MAX_SCHEMA_FILES = 256


class CompatibilityErrorReason(Enum):
    INVALID_REVISION = "protobuf_base_revision_rejected"
    BASELINE_CHANGED = "frozen_protobuf_baseline_changed"
    INVALID_SCHEMA_TREE = "protobuf_base_schema_tree_rejected"


class CompatibilityError(Exception):
    def __init__(self, reason: CompatibilityErrorReason):
        self.reason = reason
        super().__init__(reason.value)


def base_revision() -> str | None:
    value = os.environ.get("PROTOBUF_BASE_REF")
    if not value or value == "0" * 40:
        return None
    if re.fullmatch(r"[a-fA-F0-9]{40}", value) is None:
        raise CompatibilityError(CompatibilityErrorReason.INVALID_REVISION)
    return value


def require_frozen_baselines() -> None:
    base = base_revision()
    if base is None:
        return
    for baseline in (LEGACY_BASELINE, BASELINE):
        files = subprocess.check_output(
            ["git", "ls-tree", "--name-only", base, "--", str(baseline)], cwd=ROOT,
        )
        if files.strip():
            reviewed = subprocess.check_output(["git", "show", f"{base}:{baseline}"], cwd=ROOT)
            if reviewed != (ROOT / baseline).read_bytes():
                raise CompatibilityError(CompatibilityErrorReason.BASELINE_CHANGED)


def materialize_previous_schema(base: str, scratch: Path) -> Path | None:
    entries = subprocess.check_output(
        ["git", "ls-tree", "-r", "-z", base, "--", SCHEMA_ROOT], cwd=ROOT,
    ).split(b"\0")
    entries = [entry for entry in entries if entry]
    if not entries:
        return None
    if len(entries) > MAX_SCHEMA_FILES:
        raise CompatibilityError(CompatibilityErrorReason.INVALID_SCHEMA_TREE)
    target = scratch / "previous-contract"
    target.mkdir()
    # Use the repository's reviewed module boundary, without acquiring remote
    # dependencies or checking out unrelated or private base-branch files.
    (target / "buf.yaml").write_bytes((ROOT / "buf.yaml").read_bytes())
    total = 0
    for entry in entries:
        metadata, separator, encoded = entry.partition(b"\t")
        if not separator or not metadata.startswith(b"100644 blob "):
            raise CompatibilityError(CompatibilityErrorReason.INVALID_SCHEMA_TREE)
        try:
            name = encoded.decode("utf-8")
        except UnicodeError as error:
            raise CompatibilityError(CompatibilityErrorReason.INVALID_SCHEMA_TREE) from error
        parts = PurePosixPath(name).parts
        if not name.startswith(SCHEMA_ROOT) or ".." in parts or "\\" in name or not name.endswith(".proto"):
            raise CompatibilityError(CompatibilityErrorReason.INVALID_SCHEMA_TREE)
        content = subprocess.check_output(["git", "show", f"{base}:{name}"], cwd=ROOT)
        total += len(content)
        if total > MAX_SCHEMA_BYTES:
            raise CompatibilityError(CompatibilityErrorReason.INVALID_SCHEMA_TREE)
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return target


def check_compatibility(scratch: Path) -> None:
    for baseline in (LEGACY_BASELINE, BASELINE):
        subprocess.run(["buf", "breaking", "--against", str(baseline)], cwd=ROOT, check=True)
    base = base_revision()
    if base is not None:
        previous = materialize_previous_schema(base, scratch)
        if previous is not None:
            # An initial request image cannot protect later messages. Check the
            # full reviewed tree, including additions since the release snapshot.
            subprocess.run(["buf", "breaking", "--against", str(previous)], cwd=ROOT, check=True)
