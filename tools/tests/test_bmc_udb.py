# SPDX-License-Identifier: Apache-2.0
"""[RV64 register and immediate controls](../../docs/assurance/encoding-validation.md#standard-rv64-controls)."""

from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import bmc_udb, dialect, encoding_sites
from vos.cli import testrig

_PC = 0x800018E0


def _registers() -> None:
    # Cross distinct registers, simultaneous aliases and zero at every position.
    words = bytearray()
    expected = {}
    for name, base in (("div", 0x02004033), ("divw", 0x0200403B), ("rem", 0x02006033),
                       ("remw", 0x0200603B), ("remuw", 0x0200703B),
                       ("czero.eqz", 0x0E005033), ("czero.nez", 0x0E007033)):
        for rd, rs1, rs2 in product((0, 5, 31), repeat=3):
            expected[_PC + len(words)] = (name, (rd, rs1, rs2))
            words.extend((base | rd << 7 | rs1 << 15 | rs2 << 20).to_bytes(4, "little"))
    for imm in (-2048, -1, 0, 8, 2047):
        expected[_PC + len(words)] = ("addi", (14, 0, imm))
        words.extend((0x713 | (imm & 0xfff) << 20).to_bytes(4, "little"))
    actual = encoding_sites.inspect_text(bytes(words), _PC, expected)
    ensure(actual == expected, "standard forms recover each operand at every site")


def _changed_fields() -> None:
    for name, operands, changed in (
        ("addi", (14, 0, 8), 0x00900713),
        ("remw", (12, 5, 29), 0x03D2F63B),
        ("czero.eqz", (12, 5, 29), 0x0FD2F633),
        ("div", (12, 5, 29), 0x025EC633),
    ):
        try:
            encoding_sites.inspect_text(changed.to_bytes(4, "little"), _PC, {_PC: (name, operands)})
        except ValueError as exc:
            ensure("expected (" in str(exc), f"changed {name} must decode but disagree: {exc}")
        else:
            raise AssertionError(f"accepted changed {name}")


def _wheel() -> None:
    with TemporaryDirectory() as tmp:
        wrong = Path(tmp) / "changed.whl"
        wrong.write_bytes(b"changed")
        try:
            bmc_udb.check_wheel(wrong)
        except ValueError as exc:
            ensure("digest" in str(exc), "check data before reading any member")
        else:
            raise AssertionError("accepted a changed wheel")


def _fields() -> None:
    fixture = """name: addi
assembly: xd, xs1, imm
encoding:
  match: -----------------000-----0010011
  variables:
    - {name: xd, location: 11-7}
    - {name: xs1, location: 19-15}
    - {name: imm, location: 31-20, sign_extend: true}
"""
    row = dialect.TABLE["addi"]
    bmc_udb.compare("addi", fixture, row)
    for invalid in ("[]", fixture.partition("  variables:")[0] + "  variables: {}"):
        with TestCase().assertRaisesRegex(TypeError, "expected a UDB"):
            bmc_udb.compare("addi", invalid, row)
    for old, new in (("0010011", "0011011"), ("19-15", "18-14"),
                     ("true", "false"), ("xd, xs1", "xs1, xd")):
        try:
            bmc_udb.compare("addi", fixture.replace(old, new), row)
        except ValueError as exc:
            ensure("disagree" in str(exc), str(exc))
        else:
            raise AssertionError(f"accepted changed field {new}")


def _reject_unreviewed_frontend() -> None:
    with (TemporaryDirectory() as tmp, patch.object(testrig.env, "load") as load,
          patch("subprocess.run", side_effect=AssertionError("unreviewed executable ran"))):
        load.return_value.root = Path(tmp)
        executable = Path(tmp) / "yosys"
        executable.write_bytes(b"wrong executable")
        ensure(testrig.main(["bmc-frontend", "--yosys", str(executable)]) == 1,
               "formal fixture accepted a changed executable")


def cases() -> list[Case]:
    return [
        Case("standard register aliases, zero and signed immediate edges", _registers),
        Case("reject a changed operand or operation even on valid encodings", _changed_fields),
        Case("reject a changed database before opening the archive", _wheel),
        Case("distinguish changed fixed bits, fields, signs and order", _fields),
        Case("reject a changed formal front end before launch", _reject_unreviewed_frontend),
    ]
