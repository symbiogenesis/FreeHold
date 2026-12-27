# SPDX-License-Identifier: Apache-2.0
"""Compare [standard RV64 encodings](../../docs/assurance/encoding-validation.md#standard-rv64-controls)
with the data in a pinned UnifiedDB wheel, without importing its code.
"""

from io import BytesIO
from typing import TYPE_CHECKING
from zipfile import ZipFile

from vos import dialect, receipts, yamlutil

if TYPE_CHECKING:
    from pathlib import Path

WHEEL_SHA256 = "a73600b09970a506855d796e666ba884e2761312210b40fcf26d5b6226623af8"
INSTRUCTIONS = {
    "I": ("addi",),
    "M": ("div", "divw", "rem", "remw", "remuw"),
    "Zicond": ("czero.eqz", "czero.nez"),
}


def _fields(node: yamlutil.Node) -> dict[str, yamlutil.Node]:
    if not isinstance(node, yamlutil.MappingNode):
        raise ValueError("expected a UDB mapping")
    return yamlutil.fields(node)


def compare(name: str, text: str, row: dialect.Row) -> None:
    """Check fixed bits, operand order, field positions and sign extension."""
    data = _fields(yamlutil.read(text))
    encoding = _fields(data["encoding"])
    pattern = "".join(str((row.word >> bit) & 1) if row.mask & (1 << bit) else "-"
                      for bit in reversed(range(32)))
    if data["name"].value != name or encoding["match"].value != pattern:
        raise ValueError(f"{name}: UDB instruction name or fixed bits disagree")
    variables = encoding["variables"]
    if not isinstance(variables, yamlutil.SequenceNode):
        raise ValueError(f"{name}: expected a UDB variable sequence")
    actual = {}
    for node in variables.value:
        variable = _fields(node)
        signed = variable.get("sign_extend")
        actual[variable["name"].value] = (variable["location"].value,
                                          signed.value if signed else "false")
    names = {"rd": "xd", "rs1": "xs1", "rs2": "xs2", "imm": "imm"}
    expected = {}
    for slot in row.slots:
        ((hi, lo, src_hi, src_lo),) = slot.pieces
        if slot.align != 1 or (src_hi, src_lo) != (hi - lo, 0) or slot.width != hi - lo + 1:
            raise ValueError(f"{name}: expected one contiguous field per operand")
        expected[names[slot.name]] = (f"{hi}-{lo}", str(slot.signed).lower())
    if (actual != expected or len(variables.value) != len(row.slots)
            or data["assembly"].value != ", ".join(expected)):
        raise ValueError(f"{name}: UDB operand fields disagree")


def check_wheel(path: Path) -> int:
    data = path.read_bytes()
    if receipts.digest_bytes(data) != WHEEL_SHA256:
        raise ValueError("expected the pinned riscv-udb 0.1.0a0 wheel digest")
    checked = 0
    with ZipFile(BytesIO(data)) as wheel:
        for extension, names in INSTRUCTIONS.items():
            for name in names:
                member = f"riscv_udb/_data/spec/std/isa/inst/{extension}/{name}.yaml"
                compare(name, wheel.read(member).decode("utf-8"), dialect.TABLE[name])
                checked += 1
    return checked
