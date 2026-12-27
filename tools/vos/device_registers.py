# SPDX-License-Identifier: Apache-2.0
"""Checked register layouts and pure accessors for the modeled MMIO surface.

The declaration owns fields, not physical placement or authority. Sail bindings
are checked against its existing bundle reader and against current source bytes.
The reviewed function fingerprints close the enumeration: adding a read, even to
an existing dispatch function, refuses until the declaration is reviewed again.
Fingerprints are review records, not a proof that Sail implements a HAL contract.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from vos import device_regs, jsonc, sailbundle, socmap
from vos.jsonc import Json
from vos.jsonutil import unique_object
from vos.schema import validate

DECLARATION = "interfaces/device-registers.json"
SCHEMA = "interfaces/device-registers.schema.json"
PROOF_ARTIFACT = "proofs/DeviceRegisters.v"
RTL_ARTIFACT = "rtl/generated/device_registers_pkg.sv"
BLOCK_CONTRACT = "interfaces/block-device-contract.md"
PLATFORM = "model/model/sys/platform.sail"
UART = "model/model/sys/uart.sail"
MODEL_SOURCES = (PLATFORM, "model/model/sys/rot.sail", device_regs.BLOCK_MODEL, UART, device_regs.UART_MODEL)
ARTIFACTS = (PROOF_ARTIFACT, RTL_ARTIFACT, BLOCK_CONTRACT)
BLOCK_TABLE_BEGIN = "<!-- block-register-layout:start -->"
BLOCK_TABLE_END = "<!-- block-register-layout:end -->"
_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)


class RegisterError(ValueError):
    """A layout, coverage record, or model binding cannot be established."""


def normalized(source: str) -> str:
    """Ignore comments and whitespace but retain string literals and tokens."""
    source = _COMMENT.sub(lambda match: match[0] if match[0].startswith('"') else "", source)
    tokens = re.finditer(r'"(?:\\.|[^"\\])*"|[A-Za-z_][A-Za-z_0-9]*|[0-9]+|[^\s]', source)
    return " ".join(token[0] for token in tokens)


def fingerprint(source: str) -> str:
    return hashlib.sha256(normalized(source).encode("utf-8")).hexdigest()


def coverage_fingerprint(platform: Json, harness: Json) -> str:
    """Bind the reviewed declaration to the function review, as a co-read record.

    Recomputing this value is a semantic review act, never an emitter repair.
    It prevents deleting a field while retaining the old source-review evidence.
    """
    encoded = json.dumps([platform, harness], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _object(value: Json, where: str) -> dict[str, Json]:
    if not isinstance(value, dict):
        raise RegisterError(f"{where}: expected an object")
    return value


def _pairs(pairs: list[tuple[str, Json]]) -> dict[str, Json]:
    return unique_object(pairs, duplicate_error=lambda key: RegisterError(f"duplicate declaration key {key}"))


@dataclass(frozen=True)
class Field:
    name: str
    lsb: int
    width: int

    @property
    def mask(self) -> int:
        return (1 << self.width) - 1


@dataclass(frozen=True)
class Register:
    name: str
    offset: int
    access: str
    repeat: str
    fields: tuple[Field, ...]
    views: tuple[Field, ...]


@dataclass(frozen=True)
class Device:
    name: str
    kind: str
    rationale: str
    registers: tuple[Register, ...]


@dataclass(frozen=True)
class Layout:
    devices: tuple[Device, ...]

    @property
    def fields(self) -> tuple[tuple[str, Field], ...]:
        return tuple((f"{device.name}_{reg.name}_{field.name}", field)
                     for device in self.devices for reg in device.registers
                     for field in (*reg.fields, *reg.views))


def _function(bundle: sailbundle.Bundle, name: str) -> str:
    clauses = bundle.function_bodies(name)
    if not clauses:
        constructors = bundle.constructor_bodies(name)
        if len(constructors) == 1:
            return next(iter(constructors.values()))
    if len(clauses) != 1:
        raise RegisterError(f"{name}: expected one modeled function body")
    return clauses[0][1]


def _binding(binding: dict[str, Any], bundle: sailbundle.Bundle,
             substitutions: dict[str, str], where: str) -> None:
    symbol = binding["symbol"]
    kind = binding["kind"]
    if kind == "function":
        source = _function(bundle, symbol)
    elif kind == "let":
        source = bundle.let_text(symbol)
    else:  # The schema admits exactly function, let and type bindings.
        source = bundle.type_text(symbol)
    template = binding["contains"]
    for key, value in substitutions.items():
        template = template.replace("${" + key + "}", value)
    if "${" in template:
        raise RegisterError(f"{where}: unresolved layout substitution")
    needle = normalized(template)
    if not needle:
        raise RegisterError(f"{where}: model binding contains no source tokens")
    pattern = (r"(?<![A-Za-z0-9_])" if needle[0].isalnum() or needle[0] == "_" else "")
    pattern += re.escape(needle)
    pattern += r"(?![A-Za-z0-9_])" if needle[-1].isalnum() or needle[-1] == "_" else ""
    if re.search(pattern, normalized(source)) is None:
        raise RegisterError(f"{where}: declared layout does not match {symbol}: {template}")


def _fields(raw: list[dict[str, Any]], bundle: sailbundle.Bundle,
            where: str, *, views: bool) -> tuple[Field, ...]:
    result: list[Field] = []
    occupied = 0
    for node in raw:
        field = Field(node["name"], node["lsb"], node["width"])
        if field.lsb + field.width > 64:
            raise RegisterError(f"{where}.{field.name}: field outside the 64-bit word")
        if any(previous.name == field.name for previous in result):
            raise RegisterError(f"{where}.{field.name}: field declared twice")
        mask = field.mask << field.lsb
        if not views and mask & occupied:
            raise RegisterError(f"{where}.{field.name}: overlapping fields; use an explicit view")
        occupied |= mask
        substitutions = {"lsb": str(field.lsb), "width": str(field.width),
                         "high": str(field.lsb + field.width - 1),
                         "mask64": f"0x{mask:016x}"}
        bindings = node["bindings"]
        templates = " ".join(binding["contains"] for binding in bindings)
        if "${lsb}" not in templates and "${mask64}" not in templates and field.lsb != 0:
            raise RegisterError(f"{where}.{field.name}: an unshifted source field must start at bit zero")
        if not any(marker in templates for marker in ("${width}", "${high}", "${mask64}")) and field.width != 1:
            raise RegisterError(f"{where}.{field.name}: a single-bit source binding must have width one")
        for binding in bindings:
            _binding(binding, bundle, substitutions, f"{where}.{field.name}")
        result.append(field)
    return tuple(result)


def read(root: Path, bundle: sailbundle.Bundle | None = None) -> Layout:
    """Read the declaration and refuse missing devices, coverage, or correspondence."""
    try:
        raw: object = json.loads((root / DECLARATION).read_text(encoding="utf-8"),
                                 object_pairs_hook=_pairs)
        try:
            validate(root / SCHEMA, raw)
        except ValueError as error:
            raise RegisterError(str(error)) from error
        top = cast(dict[str, Any], raw)
        if bundle is None:
            bundle = sailbundle.load(root)
        if bundle is None:
            raise RegisterError("no model bundle")
        owners = bundle.owners()
        for path in MODEL_SOURCES:
            current = hashlib.md5((root / path).read_bytes(), usedforsecurity=False).hexdigest()
            if owners.get(path) != current:
                raise RegisterError(f"{path}: model bundle is stale; regenerate before checking layouts")
        review = top["reviewed_functions"]
        platform = (root / PLATFORM).read_text(encoding="utf-8")
        # Names are not reparsed as Sail definitions: this scan closes the reviewed
        # function roster; their bodies come only from the established bundle reader.
        required = set(re.findall(r"\bfunction\s+(\w+(?:_load|_store)|mmio_read|mmio_write)\b", platform))
        required |= {"blkdev_load", "blkdev_store", "uart_load", "uart_store", "uart_edge",
                     "otp_fuse_index", "monotonic_door_index",
                     "revocation_word_index"}
        if set(review) != required:
            raise RegisterError(f"reviewed function coverage differs: missing {sorted(required - set(review))}; "
                                f"extra {sorted(set(review) - required)}")
        for name, digest in review.items():
            if fingerprint(_function(bundle, name)) != digest:
                raise RegisterError(f"{name}: MMIO body changed; review its complete field coverage")
        composition = _object(jsonc.load(root / socmap.COMPOSITION), socmap.COMPOSITION)
        composed = _object(composition.get("platform"), "composition.platform")
        apertures = {key for key, node in composed.items() if isinstance(node, dict)
                     and isinstance(node.get("supported"), bool) and type(node.get("base")) is int}
        declarations = top["platform"]
        if set(declarations) != apertures:
            raise RegisterError(f"device coverage differs: missing {sorted(apertures - set(declarations))}; "
                                f"extra {sorted(set(declarations) - apertures)}")
        harness = top["harness"]
        if top["reviewed_layout_sha256"] != coverage_fingerprint(declarations, harness):
            raise RegisterError("declaration changed: review complete field coverage against the modeled readers")
        result: list[Device] = []
        for key, node in (*declarations.items(), *harness.items()):
            kind = node["kind"]
            registers: list[Register] = []
            for reg in node["registers"]:
                name, offset, access = reg["name"], reg["offset"], reg["access"]
                if any(old.name == name or old.offset == offset for old in registers):
                    raise RegisterError(f"{key}.{name}: duplicate register name or offset")
                bindings = reg["bindings"]
                templates = " ".join(binding["contains"] for binding in bindings)
                if "${offset" not in templates and offset != 0:
                    raise RegisterError(f"{key}.{name}: a base-relative source binding must have offset zero")
                for binding in bindings:
                    _binding(binding, bundle, {"offset": str(offset), "offset_hex": f"0x{offset:05x}",
                                               "offset_hex3": f"0x{offset:03x}"}, name)
                fields = _fields(reg["fields"], bundle, f"{key}.{name}", views=False)
                views = _fields(reg["views"], bundle, f"{key}.{name}.views", views=True)
                if key == "uart" and any(f.lsb + f.width > 32 for f in (*fields, *views)):
                    raise RegisterError(f"uart.{name}: field outside the 32-bit word")
                declared_mask = sum(field.mask << field.lsb for field in fields)
                if any((view.mask << view.lsb) & ~declared_mask for view in views):
                    raise RegisterError(f"{key}.{name}: view extends outside declared fields")
                if {field.name for field in fields} & {field.name for field in views}:
                    raise RegisterError(f"{key}.{name}: field and view names collide")
                registers.append(Register(name, offset, access, reg["repeat"], fields, views))
            result.append(Device(key, kind, node["rationale"], tuple(registers)))
        layout = Layout(tuple(result))
        names = [name for name, _field in layout.fields]
        if not names or len(set(names)) != len(names):
            raise RegisterError("empty layout or generated identifier collision")
    except (OSError, sailbundle.BundleError) as error:
        raise RegisterError(str(error)) from error
    else:
        return layout


def _render_gallina(layout: Layout) -> str:
    lines = ["(* SPDX-License-Identifier: Apache-2.0 *)",
             "(* GENERATED by python tools/run.py device-registers emit; K-88 checks it.",
             f"   Owner: {DECLARATION}. R-05-083: pure field access, no MMIO authority.",
             "   R-05-138 and R-15-002b: offsets alone never construct a capability.",
             "   These theorems check layouts, not device behavior or HAL refinement. *)",
             "From Stdlib Require Import NArith.", "Open Scope N_scope.", "",
             "Definition declared_extract (word shift width : N) : N :=",
             "  (word / 2 ^ shift) mod 2 ^ width.", "",
             "Lemma shift_mask_correct : forall word shift width : N,",
             "  N.land (N.shiftr word shift) (N.ones width) = declared_extract word shift width.",
             "Proof. intros; rewrite N.land_ones, N.shiftr_div_pow2; reflexivity. Qed.", ""]
    for device in layout.devices:
        lines.append(f"(* {device.name}: {device.kind}. *)")
        lines.extend(f"Definition {device.name}_{reg.name}_offset : N := {reg.offset}."
                     for reg in device.registers)
    for name, field in layout.fields:
        lines += ["", f"Definition {name}_shift : N := {field.lsb}.",
                  f"Definition {name}_width : N := {field.width}.",
                  f"Definition {name}_get (word : N) : N :=",
                  f"  N.land (N.shiftr word {field.lsb}) {field.mask}.",
                  f"Theorem {name}_correct : forall word : N,",
                  f"  {name}_get word = declared_extract word {name}_shift {name}_width.",
                  f"Proof. exact (fun word => shift_mask_correct word {name}_shift {name}_width). Qed."]
    lines.append("")
    return "\n".join(lines)


def _render_systemverilog(layout: Layout) -> str:
    lines = ["// SPDX-License-Identifier: Apache-2.0",
             "// GENERATED by python tools/run.py device-registers emit; K-88 checks it.",
             f"// Owner: {DECLARATION}. Relative offsets confer no device authority.",
             "package device_registers_pkg;"]
    for device in layout.devices:
        lines.append(f"  // {device.name}: {device.kind}.")
        lines.extend(f"  localparam logic [63:0] {device.name.upper()}_{reg.name.upper()}_OFFSET = 64'h{reg.offset:016x};"
                     for reg in device.registers)
    for name, field in layout.fields:
        prefix = name.upper()
        lines += [f"  localparam int unsigned {prefix}_SHIFT = {field.lsb};",
                  f"  localparam int unsigned {prefix}_WIDTH = {field.width};",
                  f"  localparam logic [63:0] {prefix}_MASK = 64'h{field.mask:016x};"]
    lines += ["endpackage : device_registers_pkg", ""]
    return "\n".join(lines)


def _render_block_contract(root: Path, layout: Layout) -> str:
    """Regenerate only the block register table; effects remain authored prose."""
    block = next((device for device in layout.devices if device.name == "blkdev"), None)
    if block is None or not block.registers:
        raise RegisterError("block contract requires the modeled register layout")
    lines = ["| Offset | Name | Access |", "| --- | --- | --- |"]
    for register in block.registers:
        name = register.name.upper()
        offset = f"`0x{register.offset:02x}`"
        if register.repeat != "single word":
            width = register.fields[0].width if register.fields else 0
            word_bytes = width // 8
            if (register.name != "data" or not word_bytes or width % 8 or
                    register.repeat != f"word index in [0, platform.blkdev.block_bytes/{word_bytes}), stride {word_bytes}"):
                raise RegisterError(f"blkdev.{register.name}: unsupported block register repetition")
            name += "[i]"
            offset = f"`0x{register.offset:02x} + {word_bytes}*i`, `0 <= i < B/{word_bytes}`"
        lines.append(f"| {offset} | `{name}` | {register.access.upper()} |")
    try:
        raw = (root / BLOCK_CONTRACT).read_bytes().decode("utf-8")
    except OSError as error:
        raise RegisterError(f"{BLOCK_CONTRACT} cannot be read: {error}") from error
    if (raw.count(BLOCK_TABLE_BEGIN) != 1 or raw.count(BLOCK_TABLE_END) != 1
            or raw.index(BLOCK_TABLE_BEGIN) > raw.index(BLOCK_TABLE_END)):
        raise RegisterError(f"{BLOCK_CONTRACT} requires one ordered block register table region")
    before, _, remainder = raw.partition(BLOCK_TABLE_BEGIN)
    _, _, after = remainder.partition(BLOCK_TABLE_END)
    newline = "\r\n" if remainder.startswith("\r\n") else "\n"
    return before + newline.join([BLOCK_TABLE_BEGIN, *lines, BLOCK_TABLE_END]) + after


def render(root: Path, relative: str, layout: Layout) -> str:
    """Render one projection of the checked register layout."""
    if relative == PROOF_ARTIFACT:
        return _render_gallina(layout)
    if relative == RTL_ARTIFACT:
        return _render_systemverilog(layout)
    if relative == BLOCK_CONTRACT:
        return _render_block_contract(root, layout)
    raise ValueError(f"unknown device register artifact: {relative}")


def generated(root: Path) -> dict[str, str]:
    layout = read(root)
    return {relative: render(root, relative, layout) for relative in ARTIFACTS}


def check(root: Path) -> list[str]:
    """Byte comparison used by the CLI and mutation tests; no writes."""
    return [f"{path}: differs from declared layouts" for path, expected in generated(root).items()
            if not (root / path).is_file() or (root / path).read_bytes() != expected.encode("utf-8")]
