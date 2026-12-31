# SPDX-License-Identifier: Apache-2.0
"""Exercise the [stack argument trial](../admission/README.md#copy-stack-arguments)."""

from functools import partial
from itertools import product
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_certificate import _BASE, _EXPORTS, _assemble
from vos import (
    asm,
    copy_activation,
    copy_replay,
    dialect,
    tal_copy_checker,
    tal_copy_cost,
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


def _projections() -> None:
    """Compare every pair of small distinct byte, register and spill states with the inference meet."""
    pointer = tal_copy_stack._Pointer(-16, -16, 0)
    unknown = tal_copy_stack._UNKNOWN
    states = []
    for mask, register, cell in product(range(4), (None, 0, 4, pointer, unknown), (None, pointer, unknown)):
        initialized = frozenset(i - 16 for i in range(2) if mask & (1 << i))
        values: dict[int, tal_copy_stack._Value] = {0: 0}
        if register is not None:
            values[11] = register
        if cell is not None:
            values[-16] = cell
        states.append(tal_copy_stack._State(initialized, values))
    for left, right in product(states, repeat=2):
        joint = tal_copy_stack._meet(left, right)
        ensure(tal_copy_stack._covers(left, right) == (joint == right), "alias order differs from meet")
        changes = tal_copy_stack._changes(left, joint)
        recovered = tal_copy_stack._project(left, -32, changes)
        ensure(recovered == joint and tal_copy_stack._covers(right, recovered), "inconsistent stack projection")

    state = tal_copy_stack._State(frozenset({-16}), {0: 0, -16: pointer, 10: unknown, 11: 4})
    for changes, reason in (
        ((4 * 47 + 1,), "only an integer"),
        ((4 * 10 + 1,), "only an integer"),
        ((4 * 10 + 2,), "redundant"),
        ((4 * 11 + 1, 4 * 11 + 2), "unordered"),
        ((4 * 48 + 2,), "invalid"),
        ((4 * 71 + 2,), "invalid"),
        ((4 * 46,), "unknown initialized"),
    ):
        _refused(partial(tal_copy_stack._project, state, -32, changes), reason)


def _joins() -> None:
    """Check both kinds of weakening, including a stack pointer absent on the first edge."""
    text = _assemble(_frame("beq x11, x0, alt\nsd x0, 16(c2)\nj join\nalt:\n"
                            "cincoffsetimm c12, c2, 16\njoin:\naddi x10, x0, 0"))
    proof = tal_copy_checker.produce(text, _BASE, _EXPORTS)
    check = partial(tal_copy_stack.check, tal_copy_decode.extent(text, _BASE), _EXPORTS, 32, blocks=proof.blocks)
    records: list[tuple[int, ...]] = []
    coverage = check(write=records.append)
    changes, = (row for row in records if row)
    ensure(changes == (4 * 12 + 2, *(4 * n for n in range(40, 48))), "missing alias or byte changes")

    def replay(replacement: tuple[int, ...]) -> tal_copy_stack.Coverage:
        stream = iter(replacement if row else () for row in records)
        with patch.object(tal_copy_stack, "_meet", side_effect=AssertionError):
            return check(read=lambda _limit: next(stream))

    ensure(replay(changes) == coverage, "join replay changed")
    for i in range(len(changes)):
        _refused(partial(replay, changes[:i] + changes[i + 1:]), "unjustified stack state")


def _detached() -> None:
    installed = copy_replay._load(TOOLS.parent, {})
    visits = tuple(tal_copy_cost.premises(installed.config).values())
    comparisons = []
    for layout in installed.record["layouts"].values():
        base, entries = layout["loads"][2]["base"], layout["public_abi_addresses"]
        proof = tal_copy_checker.produce(installed.body, base, entries)
        plan = tal_copy_cost.propose(proof, visits)
        check = partial(tal_copy_cost.check, installed.body, base, entries, proof, plan, visits,
                        copy_activation.STACK_BYTES)
        records: list[tuple[int, ...]] = []
        coverage = check(write_stack=records.append).aliases
        stream = iter(records)
        with (patch.object(tal_copy_stack, "_meet", side_effect=AssertionError),
              patch.object(tal_copy_stack, "_changes", side_effect=AssertionError)):
            ensure(check(read_stack=lambda _limit, data=stream: next(data)).aliases == coverage,
                   "detached stack analysis differs from producer")
            _refused(partial(check, read_stack=lambda _limit: ()), "unjustified stack state")
        ensure(coverage is not None and len(records) == coverage.blocks and coverage.sites * 4 == len(installed.body)
               and coverage.contexts > coverage.sites and next(stream, None) is None, "incomplete stack analysis")
        comparisons.append((records, coverage))
    ensure(len(comparisons) == 2 and comparisons[0] == comparisons[1], "translated stack records changed")


def cases() -> list[Case]:
    return [
        Case("stack byte initialization and address bounds", _bytes),
        Case("nested frame argument lifetimes and effects", _nested),
        Case("both installed copy bodies and changed stack arguments", _installed),
        Case("stack refinements agree with the finite inference oracle", _projections),
        Case("all incoming edges justify byte and alias claims", _joins),
        Case("detached stack replay at both installed placements", _detached),
    ]
