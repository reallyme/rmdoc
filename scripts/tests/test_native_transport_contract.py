# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Native ABI projections retain schema ownership, fixed widths and fail-closed generation."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from create_native_errors import ContractError, ContractErrorReason, ROOT
from create_native_transport import (
    HEADER, RUST, WIDTH_OPTION, abi_signature, c_declarations, check_header_inventory, replace,
    check_native_transport, rust_enums, rust_plans, transport_contract,
)


class NativeTransportContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="mdoc-native-schema-") as directory:
            out = Path(directory) / "descriptor.json"
            subprocess.run(["buf", "build", "--as-file-descriptor-set", "-o", str(out)], cwd=ROOT, check=True)
            cls.descriptor = json.loads(out.read_text())

    def native(self, descriptor):
        return next(f for f in descriptor["file"] if f["name"].endswith("/native_transport.proto"))

    def test_all_transport_outcomes_and_fixed_native_layout_are_preserved(self):
        contract = transport_contract(self.descriptor)
        self.assertEqual(contract.enums[0].values, (
            ("UNSPECIFIED", 0), ("OK", 1), ("PEER_END", 2), ("UNAVAILABLE", -1), ("DISCONNECTED", -2),
            ("DELIVERY_UNKNOWN", -3), ("CANCELLED", -4), ("TIMED_OUT", -5),
            ("INVALID_MESSAGE", -6), ("CLOSE_FAILED", -7),
        ))
        self.assertEqual([f.name for f in contract.plans[0].fields],
                         ["role", "service", "state", "outgoing", "incoming", "ident_characteristic", "ident"])
        self.assertEqual([f.width for f in contract.plans[0].fields], [0, 16, 16, 16, 16, 16, 16])
        self.assertEqual([f.name for f in contract.plans[1].fields],
                         ["command_data_bytes", "response_data_bytes", "extended_length"])
        self.assertEqual(contract.plans[1].fields[-1].kind, "TYPE_BOOL")

    def test_generated_regions_are_fresh_without_replacing_ownership_callbacks(self):
        contract = transport_contract(self.descriptor)
        for path, region, generated in (
            (RUST, "transport enum declarations", rust_enums(contract)),
            (RUST, "transport plan declarations", rust_plans(contract)),
            (HEADER, "transport declarations", c_declarations(contract)),
        ):
            original = (ROOT / path).read_text()
            self.assertEqual(replace(original, region, generated), original)

    def test_source_order_cannot_reorder_native_layout(self):
        changed = copy.deepcopy(self.descriptor)
        for message in self.native(changed)["messageType"]:
            message["field"].reverse()
        self.assertEqual(transport_contract(changed), transport_contract(self.descriptor))

    def test_enum_text_order_does_not_change_native_identity(self):
        changed = copy.deepcopy(self.descriptor)
        values = self.native(changed)["enumType"][0]["value"]
        values[1:] = reversed(values[1:])
        self.assertEqual(abi_signature(transport_contract(changed)), abi_signature(transport_contract(self.descriptor)))

    def test_schema_comments_reach_native_docs_without_changing_abi(self):
        changed = copy.deepcopy(self.descriptor)
        location = next(item for item in self.native(changed)["sourceCodeInfo"]["location"]
                        if item.get("path") == [4, 0, 2, 6])
        location["leadingComments"] = "Clear every native copy.\nRetain no routing identifier.\n"
        contract = transport_contract(changed)
        self.assertEqual(abi_signature(contract), abi_signature(transport_contract(self.descriptor)))
        self.assertIn("    /// Clear every native copy.\n    /// Retain no routing identifier.", rust_plans(contract))
        location["leadingComments"] = ["invalid metadata"]
        with self.assertRaises(ContractError):
            transport_contract(changed)

    def test_unsupported_field_shapes_and_unbounded_bytes_are_rejected(self):
        cases = [
            lambda f: f.pop("options"),
            lambda f: f["options"].update({WIDTH_OPTION: 0}),
            lambda f: f["options"].update({WIDTH_OPTION: 257}),
            lambda f: f["options"].update({WIDTH_OPTION: True}),
            lambda f: f.update(type="TYPE_STRING"),
            lambda f: f.update(label="LABEL_REPEATED"),
            lambda f: f.update(oneofIndex=0),
            lambda f: f.update(proto3Optional=True),
            lambda f: f.update(number=1),
            lambda f: f.update(name="x; injected"),
        ]
        for mutate in cases:
            changed = copy.deepcopy(self.descriptor)
            mutate(self.native(changed)["messageType"][0]["field"][1])
            with self.subTest(mutate=mutate), self.assertRaises(ContractError):
                transport_contract(changed)

    def test_duplicate_and_out_of_range_enum_values_are_rejected(self):
        for value in (0, True, 2**31, -(2**31)-1):
            changed = copy.deepcopy(self.descriptor)
            self.native(changed)["enumType"][0]["value"][1]["number"] = value
            with self.subTest(value=value), self.assertRaises(ContractError):
                transport_contract(changed)
        changed = copy.deepcopy(self.descriptor)
        self.native(changed)["messageType"][0]["field"][0]["typeName"] = ".reallyme.mdoc.v1.NativeTransportStatus"
        with self.assertRaises(ContractError):
            transport_contract(changed)

    def test_zero_must_remain_unspecified_for_status_and_close(self):
        for name in ("NativeTransportStatus", "NativeCloseDisposition"):
            changed = copy.deepcopy(self.descriptor)
            enum = next(value for value in self.native(changed)["enumType"] if value["name"] == name)
            enum["value"][0]["name"] = enum["value"][0]["name"].replace("UNSPECIFIED", "IMPLICIT_SUCCESS")
            with self.subTest(enum=enum["name"]), self.assertRaises(ContractError):
                transport_contract(changed)

    def test_fixed_width_change_is_an_abi_change_even_when_protobuf_compatible(self):
        changed = copy.deepcopy(self.descriptor)
        self.native(changed)["messageType"][0]["field"][1]["options"][WIDTH_OPTION] = 32
        with tempfile.TemporaryDirectory(prefix="mdoc-layout-change-") as directory:
            scratch = Path(directory)
            (scratch / "native-descriptor.json").write_text(json.dumps(changed))
            before = {(ROOT / p): (ROOT / p).read_bytes() for p in (RUST, HEADER)}
            with self.assertRaises(ContractError) as error:
                check_native_transport(scratch, False, ROOT / "contracts/mdoc_v1.binpb")
            self.assertIs(error.exception.reason, ContractErrorReason.ABI)
            self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_missing_duplicate_or_reversed_regions_are_rejected(self):
        begin, end = "// Begin schema-owned transport declarations.\n", "// End schema-owned transport declarations."
        for text in ("", begin, end, end + begin, begin + begin + end):
            with self.assertRaises(ContractError):
                replace(text, "transport declarations", "data\n")

    def test_an_unregistered_native_data_contract_cannot_bypass_the_schema(self):
        source = (ROOT / HEADER).read_text()
        check_header_inventory(source)
        for extra in ("typedef struct other_plan { uint32_t value; } other_plan;",
                      "struct other_plan { uint32_t value; };",
                      "typedef struct { uint32_t value; } other_plan;",
                      "struct /* layout */ other_plan { uint32_t value; };",
                      "typedef union other_plan { uint32_t value; } other_plan;",
                      "typedef enum { OTHER_STATUS_OK = 0 } other_status;",
                      "enum other_status { OTHER_STATUS_OK = 0 };",
                      "typedef struct reallyme_mdoc_ble_plan_v1 { uint32_t changed; } duplicate;"):
            with self.assertRaises(ContractError):
                check_header_inventory(source + "\n" + extra)
