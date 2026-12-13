# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Project schema-owned transport data into the existing fixed-width native ABI."""

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import subprocess

from create_native_errors import ContractError, ContractErrorReason, MAX_DESCRIPTOR_BYTES, ROOT

SCHEMA = "reallyme/mdoc/v1/native_transport.proto"
PACKAGE = "reallyme.mdoc.v1"
WIDTH_OPTION = "[reallyme.mdoc.native.v1.fixed_bytes]"
RUST = Path("crates/mdoc-ffi/src/define_native_transport.rs")
HEADER = Path("crates/mdoc-ffi/include/reallyme_mdoc_reader.h")
ENUMS = {
    "NativeTransportStatus": ("NATIVE_TRANSPORT_STATUS_", "transport_status", "TRANSPORT_", "i32"),
    "NativeBleRole": ("NATIVE_BLE_ROLE_", "ble_role", "BLE_", "u32"),
    "NativeCloseDisposition": ("NATIVE_CLOSE_DISPOSITION_", "close_disposition", "CLOSE_", "u32"),
}
PLANS = {"NativeBlePlan": "ble_plan", "NativeNfcPlan": "nfc_plan"}


def require(condition: bool) -> None:
    if not condition:
        raise ContractError(ContractErrorReason.TRANSPORT)


@dataclass(frozen=True)
class NativeEnum:
    name: str
    values: tuple[tuple[str, int], ...]
    documentation: str = field(default="", compare=False)
    value_documentation: tuple[str, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class NativeField:
    name: str
    number: int
    kind: str
    width: int
    enum_type: str
    documentation: str = field(default="", compare=False)


@dataclass(frozen=True)
class NativePlan:
    name: str
    fields: tuple[NativeField, ...]
    documentation: str = field(default="", compare=False)


@dataclass(frozen=True)
class NativeContract:
    enums: tuple[NativeEnum, ...]
    plans: tuple[NativePlan, ...]


def documentation(source: dict, path: list[int]) -> str:
    """Carry schema comments into native API documentation, not ABI identity."""
    info = source.get("sourceCodeInfo", {})
    require(isinstance(info, dict) and isinstance(info.get("location", []), list))
    matches = [item for item in info.get("location", []) if isinstance(item, dict) and item.get("path") == path]
    require(len(matches) <= 1)
    comment = matches[0].get("leadingComments", "") if matches else ""
    require(isinstance(comment, str) and len(comment) <= 8192)
    return "\n".join(line.strip() for line in comment.splitlines() if not line.strip().startswith("buf:lint:"))


def transport_contract(descriptor: object) -> NativeContract:
    """Accept only the reviewed flat fixed-width projection vocabulary."""
    require(isinstance(descriptor, dict) and isinstance(descriptor.get("file"), list))
    files = [f for f in descriptor["file"] if isinstance(f, dict) and f.get("name") == SCHEMA]
    require(len(files) == 1 and files[0].get("package") == PACKAGE)
    source = files[0]
    enums = source.get("enumType", [])
    messages = source.get("messageType", [])
    require(isinstance(enums, list) and isinstance(messages, list))
    require(len(enums) == len(ENUMS) and len(messages) == len(PLANS))
    require({e.get("name") for e in enums if isinstance(e, dict)} == set(ENUMS))
    require({m.get("name") for m in messages if isinstance(m, dict)} == set(PLANS))
    parsed_enums = []
    for name, (prefix, _c_name, _c_prefix, representation) in ENUMS.items():
        index = next(i for i, e in enumerate(enums) if e["name"] == name)
        entries = enums[index].get("value")
        require(isinstance(entries, list) and 1 <= len(entries) <= 128)
        values, names, numbers = [], set(), set()
        for entry in entries:
            require(isinstance(entry, dict))
            label, number = entry.get("name"), entry.get("number")
            require(isinstance(label, str) and label.startswith(prefix))
            suffix = label.removeprefix(prefix)
            require(re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z][A-Z0-9]*)*", suffix) is not None)
            require(type(number) is int and -(2**31) <= number < 2**31)
            require(representation == "i32" or number >= 0)
            require(suffix not in names and number not in numbers)
            names.add(suffix)
            numbers.add(number)
            values.append((suffix, number))
        require(values[0] == ("UNSPECIFIED", 0))
        parsed_enums.append(NativeEnum(name, tuple(values), documentation(source, [5, index]),
                                      tuple(documentation(source, [5, index, 2, i]) for i in range(len(values)))))
    plans = []
    for name in PLANS:
        index = next(i for i, m in enumerate(messages) if m["name"] == name)
        message = messages[index]
        require(not any(message.get(k) for k in ("oneofDecl", "nestedType", "enumType", "extension")))
        entries = message.get("field")
        require(isinstance(entries, list) and 1 <= len(entries) <= 32)
        fields, names, numbers = [], set(), set()
        for field_index, entry in enumerate(entries):
            require(isinstance(entry, dict))
            label, number, kind = entry.get("name"), entry.get("number"), entry.get("type")
            require(isinstance(label, str) and re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)*", label) is not None)
            require(type(number) is int and 0 < number < 536_870_912 and not 19_000 <= number <= 19_999)
            require(label not in names and number not in numbers)
            require(entry.get("label") == "LABEL_OPTIONAL" and "oneofIndex" not in entry and not entry.get("proto3Optional"))
            options = entry.get("options", {})
            require(isinstance(options, dict))
            width, enum_type = 0, ""
            if kind == "TYPE_BYTES":
                require(set(options) == {WIDTH_OPTION})
                width = options[WIDTH_OPTION]
                require(type(width) is int and 1 <= width <= 256)
            else:
                require(not options and kind in ("TYPE_UINT32", "TYPE_BOOL", "TYPE_ENUM"))
                if kind == "TYPE_ENUM":
                    target = entry.get("typeName", "")
                    require(isinstance(target, str) and target.startswith("." + PACKAGE + "."))
                    enum_type = target.removeprefix("." + PACKAGE + ".")
                    require(enum_type in ENUMS and ENUMS[enum_type][3] == "u32")
            names.add(label)
            numbers.add(number)
            fields.append(NativeField(label, number, kind, width, enum_type,
                                      documentation(source, [4, index, 2, field_index])))
        # Schema numbers determine layout; textual reordering cannot reorder ABI fields.
        plans.append(NativePlan(name, tuple(sorted(fields, key=lambda f: f.number)), documentation(source, [4, index])))
    return NativeContract(tuple(parsed_enums), tuple(plans))


def variant(suffix: str) -> str:
    return "".join(part.title() for part in suffix.lower().split("_"))


def rust_documentation(comment: str, fallback: str, indent: str = "") -> list[str]:
    return [indent + "///" + (" " + line if line else "") for line in (comment or fallback).splitlines()]


def rust_enums(contract: NativeContract) -> str:
    lines = []
    for item in contract.enums:
        representation = ENUMS[item.name][3]
        lines.extend(rust_documentation(item.documentation, f"Schema-owned {item.name} native ABI projection."))
        lines.extend(("#[derive(Clone, Copy, Debug, Eq, PartialEq)]", f"#[repr({representation})]",
                      f"pub enum {item.name} {{"))
        for index, (suffix, _number) in enumerate(item.values):
            case = variant(suffix)
            lines.extend(rust_documentation(item.value_documentation[index], f"Schema-defined {suffix.lower().replace('_', ' ')} value.", "    "))
            lines.append(f"    {case} = rmdoc_proto_codec::v1::{item.name}::{case} as {representation},")
        lines.extend(("}", ""))
    return "\n".join(lines)


def rust_plans(contract: NativeContract) -> str:
    lines = []
    for plan in contract.plans:
        lines.extend(rust_documentation(plan.documentation, f"Schema-owned {plan.name} fixed-width ABI projection."))
        lines.extend(("#[repr(C)]", "#[derive(ZeroizeOnDrop)]", f"pub struct {plan.name}V1 {{"))
        for field in plan.fields:
            kind = f"[u8; {field.width}]" if field.width else "u32"
            lines.extend(rust_documentation(field.documentation, f"Schema-defined {field.name.replace('_', ' ')} field.", "    "))
            lines.append(f"    pub {field.name}: {kind},")
        lines.extend(("}", ""))
    return "\n".join(lines)


def c_declarations(contract: NativeContract) -> str:
    lines = []
    for item in contract.enums:
        _prefix, name, prefix, _representation = ENUMS[item.name]
        lines.append(f"enum reallyme_mdoc_{name} {{")
        lines.append(",\n".join(f"    REALLYME_MDOC_{prefix}{suffix} = {value}" for suffix, value in item.values))
        lines.extend(("};", ""))
    for plan in contract.plans:
        name = "reallyme_mdoc_" + PLANS[plan.name] + "_v1"
        lines.append(f"typedef struct {name} {{")
        for field in plan.fields:
            lines.append(f"    uint8_t {field.name}[{field.width}];" if field.width else f"    uint32_t {field.name};")
        lines.extend((f"}} {name};", ""))
    return "\n".join(lines)


def replace(original: str, region: str, generated: str) -> str:
    begin, end = f"// Begin schema-owned {region}.\n", f"// End schema-owned {region}."
    require(original.count(begin) == 1 and original.count(end) == 1)
    start, stop = original.index(begin) + len(begin), original.index(end)
    require(start <= stop)
    return original[:start] + generated + original[stop:]


def read_descriptor(path: Path) -> object:
    require(path.stat().st_size <= MAX_DESCRIPTOR_BYTES)
    try:
        return json.loads(path.read_text())
    except (ValueError, UnicodeError) as error:
        raise ContractError(ContractErrorReason.DESCRIPTOR) from error


def abi_signature(contract: NativeContract) -> tuple:
    """Declaration ordering does not change enum identities or field-number layout."""
    return tuple((e.name, frozenset(e.values)) for e in contract.enums), contract.plans


def check_header_inventory(source: str) -> None:
    """Only pointers/control tables remain outside schema-generated native data."""
    # Ignore comments, but reject anonymous definitions and unions as well as
    # named declarations. Requiring typedef would miss ordinary C structs.
    declarations = re.sub(r"/\*[\s\S]*?\*/|//[^\n]*", " ", source)
    aggregates = re.findall(r"\b(struct|enum|union)\s*(?:([A-Za-z_]\w*)\s*)?\{", declarations)
    require(all(name and kind != "union" for kind, name in aggregates))
    enums = [name for kind, name in aggregates if kind == "enum"]
    structs = [name for kind, name in aggregates if kind == "struct"]
    expected_enums = {"reallyme_mdoc_reader_native_error"} | {
        "reallyme_mdoc_" + item[1] for item in ENUMS.values()
    }
    expected_structs = {"reallyme_mdoc_operation_control_v1", "reallyme_mdoc_transport_callbacks_v1"} | {
        "reallyme_mdoc_" + name + "_v1" for name in PLANS.values()
    }
    require(len(enums) == len(expected_enums) and set(enums) == expected_enums)
    require(len(structs) == len(expected_structs) and set(structs) == expected_structs)


def check_native_transport(scratch: Path, write: bool, baseline: Path) -> None:
    """Generate projections, and reject ABI drift even for Protobuf-compatible edits."""
    descriptor = scratch / "native-descriptor.json"
    contract = transport_contract(read_descriptor(descriptor))
    old = scratch / "native-baseline.json"
    subprocess.run(["buf", "build", str(baseline), "--as-file-descriptor-set", "-o", str(old)], cwd=ROOT, check=True)
    if abi_signature(transport_contract(read_descriptor(old))) != abi_signature(contract):
        raise ContractError(ContractErrorReason.ABI)
    outputs = ((RUST, "transport enum declarations", rust_enums(contract)),
               (RUST, "transport plan declarations", rust_plans(contract)),
               (HEADER, "transport declarations", c_declarations(contract)))
    for relative, region, generated in outputs:
        path = ROOT / relative
        original = path.read_text()
        expected = replace(original, region, generated)
        if write:
            path.write_text(expected)
        elif original != expected:
            raise ContractError(ContractErrorReason.DRIFT)
    check_header_inventory((ROOT / HEADER).read_text())
