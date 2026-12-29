# SPDX-License-Identifier: Apache-2.0
"""Exercise the [stack argument trial](../admission/README.md#copy-stack-arguments)."""

from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_certificate import _BASE
from vos import (
    asm,
    copy_activation,
    copy_replay,
    dialect,
    tal_copy_checker,
    tal_copy_decode,
    tal_copy_stack,
)


def _frame(body: str) -> str:
    return ("cmove c30, c2\ncincoffsetimm c2, c2, -32\nsc c30, 0(c2)\nsc c1, 8(c2)\n"
            + body + "\nlc c1, 8(c2)\nlc c2, 0(c2)\ncjalr c0, c1, 0")


def _run(source: str) -> tal_copy_stack.Coverage:
    program = asm.Assembler(".text\n_start:\n" + source + "\n", "frames", text_base=_BASE)
    (text, _), symbols, _ = program.assemble()
    entries = {name: symbols[name][1] for name in ("_start", "parent") if name in symbols}
    return tal_copy_stack.check(tal_copy_decode.extent(bytes(text.data), _BASE), entries, 64)


def _bytes() -> None:
    _run(_frame("sw x0, 16(c2)\nsw x0, 20(c2)\nld x5, 16(c2)"))
    _run(_frame("sw x0, 16(c2)\ncincoffsetimm c10, c2, 16\nlw x5, 0(c10)"))
    for body, reason in (
        ("sw x0, 16(c2)\nld x5, 16(c2)", "uninitialized stack"),
        ("beq x10, x0, join\nsd x11, 16(c2)\njoin:\nld x5, 16(c2)", "uninitialized stack"),
        ("cincoffsetimm c11, c2, 16\nld x5, -8(c11)", "out-of-frame"),
        ("cincoffsetimm c11, c2, 16\nsw x5, 2(c11)", "out-of-frame"),
        ("cincoffsetimm c11, c2, 16\ncincoffset c11, c11, x12", "unresolved"),
        ("cincoffsetimm c11, c2, 16\nsc c11, 0(c10)", "stack authority"),
        ("cincoffsetimm c11, c2, 16\namoswap.w.aqrl x12, x13, (c11)", "stack atomic"),
        ("cincoffsetimm c11, c2, 16\nbeq x10, x0, join\ncmove c11, c12\njoin:\nsw x0, 0(c11)",
         "unresolved"),
    ):
        _refused(partial(_run, _frame(body)), reason)


def _nested() -> None:
    def trial(store: str, consumer: str, continuation: str) -> tal_copy_stack.Coverage:
        child = _frame("sc c11, 16(c2)\nlc c12, 16(c2)\n" + consumer)
        parent = _frame(store + "\ncincoffsetimm c11, c2, 16\ncall child\n" + continuation)
        return _run("j parent\nchild:\n" + child + "\nparent:\n" + parent)

    checked = trial("sd x0, 16(c2)", "ld x13, 0(c12)\nsd x13, 8(c12)", "ld x5, 24(c2)")
    ensure(checked.indirect_sites == 2 and checked.stack_bytes == 64, "missing indirect access or child")
    _refused(partial(trial, "sw x0, 16(c2)", "ld x13, 0(c12)", "addi x5, x0, 0"), "uninitialized stack")
    _refused(partial(trial, "sd x0, 16(c2)", "ld x13, -8(c12)", "addi x5, x0, 0"), "out-of-frame")
    _refused(partial(trial, "sd x0, 16(c2)", "cincoffsetimm c12, c2, 16", "sw x5, 0(c12)"), "unresolved")
    # The next frame must initialize its own storage, even at the same address.
    earlier = _frame("sd x0, 16(c2)")
    later = _frame("ld x5, 16(c2)")
    source = ("j parent\nfirst:\n" + earlier + "\nsecond:\n" + later
              + "\nparent:\n" + _frame("call first\ncall second"))
    _refused(partial(_run, source), "uninitialized stack")


def _installed() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    results: list[tal_copy_stack.Coverage] = []
    for layout in product.record["layouts"].values():
        base = layout["loads"][2]["base"]
        entries = layout["public_abi_addresses"]
        words = tal_copy_decode.extent(product.body, base)
        result = tal_copy_stack.check(words, entries, copy_activation.STACK_BYTES)
        ensure(result.sites == len(words) and result.contexts > result.sites and result.indirect_sites > 0,
               "missing private words, calls or stack arguments")
        results.append(result)
        _refused(partial(tal_copy_stack.check, words, entries, result.stack_bytes - 1), "stack bound")
        pc = next(pc for pc, w in words.items()
                  if w.op == "cincoffsetimm" and w.args[1:] == (2, 32))
        args = [words[pc].dest, 2, 36]
        shifted = tal_copy_decode.decode(pc, dialect.encode("cincoffsetimm", args, pc))
        _refused(partial(tal_copy_stack.check, {**words, pc: shifted}, entries, copy_activation.STACK_BYTES),
                 "uninitialized stack")
        _refused(partial(tal_copy_checker.check_member, product.body, base, entries), "distinct exports")
    ensure(len(results) == 2 and results[0] == results[1], "placement changed stack evidence")


def cases() -> list[Case]:
    return [
        Case("stack byte initialization and address bounds", _bytes),
        Case("nested frame argument lifetimes and effects", _nested),
        Case("both installed copy bodies and changed stack arguments", _installed),
    ]
