# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for [tal_copy_checker.py](../vos/tal_copy_checker.py)."""

from tests.harness import TOOLS, Case, ensure
from vos import asm, dialect, tal_copy_checker
from vos.tal_copy_checker import TalCheckError

_ROOT = TOOLS.parent


def _expect_refusal(text: bytes, base: int, entries: dict[str, int], fragment: str) -> None:
    try:
        tal_copy_checker.check_installed_bytes(text, base, entries)
    except TalCheckError as error:
        ensure(fragment in str(error), f"expected {fragment!r}, got: {error}")
        return
    raise AssertionError(f"expected TalCheckError containing {fragment!r}")


def _qualified_copy_service() -> None:
    for placement in ("lower", "upper"):
        report = tal_copy_checker.check_copy_service(_ROOT, placement)
        ensure(report["production_admission"] is False, "production_admission must stay false")
        ensure(report["tal_metatheory_proved"] is False, "tal_metatheory_proved must stay false")
        ensure(report["word_count"] > 50, f"expected full copy-service code, got {report['word_count']} words")
        ensure(report["reachable_words"] > 50, "expected reachable copy-service words")
        ensure("_start" in report["entries"], "missing _start entry")
        ensure(len(report["unique_mnemonics"]) >= 10, "expected full RV64+CHERI instruction census")
        ensure("cjalr" in report["branch_ops"], "expected return instruction in census")
        ensure(not (set(report["unique_mnemonics"]) & tal_copy_checker.FORBIDDEN_CONTAINED_OPS),
               "copy-service must contain no privileged/CSR instructions")


def _refusal_controls() -> None:
    base = 0x80000000

    good_asm = ".text\n_start:\naddi x5, x10, 1\naddi x10, x5, 0\ncjalr c0, c1, 0\n"
    (text_good, _), _, _ = asm.Assembler(good_asm, "good", text_base=base).assemble()
    ok = tal_copy_checker.check_installed_bytes(bytes(text_good.data), base, {"_start": base})
    ensure(ok["word_count"] == 3 and ok["reachable_words"] == 3, f"baseline failed: {ok}")

    priv_asm = ".text\n_start:\ncspecialrw c5, mtdc, c0\ncjalr c0, c1, 0\n"
    (text_priv, _), _, _ = asm.Assembler(priv_asm, "priv", text_base=base).assemble()
    _expect_refusal(bytes(text_priv.data), base, {"_start": base}, "forbidden privileged/system")

    uninit_asm = ".text\n_start:\naddi x10, x6, 1\ncjalr c0, c1, 0\n"
    (text_uninit, _), _, _ = asm.Assembler(uninit_asm, "uninit", text_base=base).assemble()
    _expect_refusal(bytes(text_uninit.data), base, {"_start": base}, "uninitialized register")

    half_init_asm = (
        ".text\n_start:\n"
        "beq x10, x0, join\n"
        "addi x6, x10, 7\n"
        "join:\n"
        "addi x10, x6, 1\n"
        "cjalr c0, c1, 0\n"
    )
    (text_half, _), _, _ = asm.Assembler(half_init_asm, "half", text_base=base).assemble()
    _expect_refusal(bytes(text_half.data), base, {"_start": base}, "uninitialized register")

    oob_word = dialect.encode("beq", [10, 0, base + 0x100], base).to_bytes(4, "little")
    ret_word = dialect.encode("cjalr", [0, 1, 0], base + 4).to_bytes(4, "little")
    _expect_refusal(oob_word + ret_word, base, {"_start": base}, "escapes installed text")

    corrupt = bytearray(bytes(text_good.data))
    corrupt[0] ^= 0xFF
    corrupt[1] ^= 0xFF
    _expect_refusal(bytes(corrupt), base, {"_start": base}, "independent decode failed")

    ebreak_asm = ".text\n_start:\nebreak\n"
    (text_ebreak, _), _, _ = asm.Assembler(ebreak_asm, "eb", text_base=base).assemble()
    _expect_refusal(bytes(text_ebreak.data), base, {"_start": base}, "reachable `ebreak`")


def _control_flow() -> None:
    base = 0x80000000

    def assemble(body: str) -> bytes:
        program = asm.Assembler(".text\n_start:\n" + body + "\n", "copy", text_base=base)
        (text, _), _, _ = program.assemble()
        return bytes(text.data)

    ret = "cjalr c0, c1, 0"
    for body, reason in (
        ("addi x10, x0, 1", "escapes installed text"),
        (ret + "\naddi x10, x0, 1", "escapes installed text"),
        ("cjalr c0, c1, 4", "unsupported indirect"),
        ("cjalr c0, c10, 0", "unsupported indirect"),
        ("cjalr c1, c10, 0\n" + ret, "unsupported indirect"),
        (ret + "\ncjalr c0, c10, 0", "unsupported indirect"),
        ("cjal c1, tail\ntail:\n" + ret, "distinct continuation"),
        ("cjal c5, tail\n" + ret + "\ntail:\n" + ret, "requires c1"),
    ):
        _expect_refusal(assemble(body), base, {"_start": base}, reason)
    # A return to the entry does not recreate caller-clobbered arguments.
    loop = "addi x10, x12, 0\ncall helper\nj _start\nhelper:\n" + ret
    _expect_refusal(assemble(loop), base, {"_start": base}, "uninitialized register(s) [12]")
    fixed = loop.replace("j _start", "addi x12, x10, 0\nj _start")
    tal_copy_checker.check_installed_bytes(assemble(fixed), base, {"_start": base})


def cases() -> list[Case]:
    return [
        Case("tal_copy_service_census_and_checks", _qualified_copy_service),
        Case("tal_copy_checker_refusals", _refusal_controls),
        Case("tal_copy_checker_complete_control_flow", _control_flow),
    ]
