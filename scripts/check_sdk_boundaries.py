# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reject runtime JSON adapters in the owned Rust/mobile implementation."""

from enum import Enum
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
# The ISO CBOR/COSE domain and native capability/ownership shims intentionally
# retain their specified formats. Compiler descriptors and scope JSON are build
# metadata, outside these runtime roots. Dependencies are governed separately.
RUNTIME_ROOTS = ("crates",)
RUNTIME_JSON = {
    ".rs": re.compile(r"\b(?:serde_json|serde_json_core|simd_json)\b|\bjson\s*!"),
    ".swift": re.compile(r"\b(?:JSONSerialization|JSONEncoder|JSONDecoder)\b"),
    ".kt": re.compile(r"\b(?:JSONObject|JSONArray|Gson)\b|(?:kotlinx\.serialization\.json|com\.fasterxml\.jackson)"),
}


class BoundaryErrorReason(Enum):
    """Fixed findings independent of source names, text and received messages."""

    RUNTIME_JSON = "runtime_json_adapter_rejected"
    SOURCE_UNAVAILABLE = "runtime_source_unavailable"


class BoundaryError(Exception):
    """Deterministic policy diagnostic without copying source text."""

    def __init__(self, reason: BoundaryErrorReason):
        self.reason = reason
        super().__init__(reason.value)


def check_runtime_source(suffix: str, source: str) -> None:
    """Supplement schema/freshness review with a ban on known JSON adapters."""
    pattern = RUNTIME_JSON.get(suffix)
    if pattern is not None and pattern.search(source):
        raise BoundaryError(BoundaryErrorReason.RUNTIME_JSON)


def check_sdk_boundaries(root: Path = ROOT) -> None:
    """Check runtime sources; tests and build metadata are separate contracts."""
    try:
        for relative in RUNTIME_ROOTS:
            for path in (root / relative).rglob("*"):
                if path.suffix not in RUNTIME_JSON or not path.is_file():
                    continue
                parts = path.relative_to(root).parts
                if "tests" in parts or "examples" in parts:
                    continue
                check_runtime_source(path.suffix, path.read_text())
    except (OSError, UnicodeError) as error:
        raise BoundaryError(BoundaryErrorReason.SOURCE_UNAVAILABLE) from error
