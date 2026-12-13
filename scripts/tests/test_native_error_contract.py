# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Schema-owned native ABI compatibility and generator trust-boundary regressions."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_sdk_boundaries import (BoundaryError, BoundaryErrorReason, check_runtime_source)
from create_native_errors import (
    BEGIN, END, ROOT, TARGETS, ContractError, ContractErrorReason,
    declarations, reasons, replace_region,
)

# Existing ABI values are an independent compatibility baseline. Changing the
# schema must not silently renumber them in every generated consumer together.
LEGACY_ABI = [
    ("INVALID_BUFFER", -1), ("SIZE_LIMIT", -2), ("INVALID_HANDLE", -3),
    ("BUFFER_TOO_SMALL", -4), ("RESOURCE_EXHAUSTED", -5),
    ("RESPONSE_ENCODING", -6), ("INTERNAL_FAILURE", -7), ("PLATFORM_FAILURE", -8),
]


class NativeErrorContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="rmdoc-schema-") as directory:
            output = Path(directory) / "descriptor.json"
            subprocess.run(["buf", "build", "--as-file-descriptor-set", "-o", str(output)], cwd=ROOT, check=True)
            cls.descriptor = json.loads(output.read_text())

    def test_compiled_schema_preserves_all_existing_abi_discriminants(self):
        self.assertEqual(reasons(self.descriptor), LEGACY_ABI)

    def test_generated_regions_are_fresh_and_surrounding_code_is_preserved(self):
        for language, relative in TARGETS.items():
            original = (ROOT / relative).read_text()
            expected = replace_region(original, declarations(language, LEGACY_ABI))
            self.assertEqual(original, expected)
            self.assertEqual(original.split(BEGIN)[0], expected.split(BEGIN)[0])
            self.assertEqual(original.split(END)[1], expected.split(END)[1])

    def test_unknown_positive_duplicate_and_injectable_reason_metadata_is_rejected(self):
        values = [
            {"name": "NATIVE_ERROR_REASON_UNSPECIFIED", "number": 0},
            {"name": "NATIVE_ERROR_REASON_INVALID_BUFFER", "number": -1},
        ]
        def descriptor(items):
            return {"file": [{"package": "reallyme.mdoc.v1", "enumType": [
                {"name": "NativeErrorReason", "value": items}
            ]}]}
        invalid = [
            [], values[:1], [values[1], values[0]],
            [values[0], {"name": "NATIVE_ERROR_REASON_BAD", "number": True}],
            [values[0], {"name": "NATIVE_ERROR_REASON_BAD", "number": 0}],
            [values[0], {"name": "NATIVE_ERROR_REASON_BAD", "number": 1}],
            [values[0], {"name": "NATIVE_ERROR_REASON_BAD", "number": -(2**31)-1}],
            [values[0], {"name": "NATIVE_ERROR_REASON_X;injected", "number": -1}],
            values + [values[1]],
            values + [{"name": "NATIVE_ERROR_REASON_ANOTHER", "number": -1}],
            values + [{"name": "NATIVE_ERROR_REASON_INVALID_BUFFER", "number": -2}],
        ]
        for case in invalid:
            with self.subTest(case=case), self.assertRaises(ContractError) as error:
                reasons(descriptor(case))
            self.assertEqual(error.exception.reason, ContractErrorReason.REASONS)
        ambiguous = descriptor(values)
        ambiguous["file"].append(copy.deepcopy(ambiguous["file"][0]))
        for case in [None, {}, {"file": []}, ambiguous]:
            with self.assertRaises(ContractError) as error:
                reasons(case)
            self.assertEqual(error.exception.reason, ContractErrorReason.DESCRIPTOR)

    def test_runtime_json_implementations_are_rejected_across_sdk_languages(self):
        for suffix, source in [(".rs", "use serde_json::Value;"), (".rs", "json!({})"),
                               (".swift", "let encoder = JSONEncoder()"),
                               (".kt", "import kotlinx.serialization.json.Json")]:
            with self.assertRaises(BoundaryError) as error:
                check_runtime_source(suffix, source)
            self.assertEqual(error.exception.reason, BoundaryErrorReason.RUNTIME_JSON)
        for suffix, source in [(".rs", "use rmdoc_proto::v1::VerifyResponse;"),
                               (".swift", "func read(_ request: [UInt8]) {}"),
                               (".kt", "fun read(request: ByteArray) {}")]:
            check_runtime_source(suffix, source)

    def test_missing_duplicated_or_reversed_generation_regions_fail_closed(self):
        for original in ["", BEGIN, END, END + BEGIN, BEGIN + BEGIN + END, BEGIN + END + END]:
            with self.assertRaises(ContractError) as error:
                replace_region(original, "generated\n")
            self.assertEqual(error.exception.reason, ContractErrorReason.REGION)


if __name__ == "__main__":
    unittest.main()
