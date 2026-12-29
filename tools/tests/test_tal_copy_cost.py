# SPDX-License-Identifier: Apache-2.0
"""Exercise the [two copy cost weights](../admission/README.md#copy-loop-and-frame-costs)."""

from dataclasses import replace
from functools import partial
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_certificate import _BASE, _EXPORTS, _assemble
from tests.test_tal_copy_stack import _frame
from vos import copy_activation, copy_replay, copy_returns, dialect, encoding_sites
from vos import tal_copy_checker as producer
from vos import tal_copy_cost as cost


def _nested() -> None:
    # Both loops keep the same frame. The final, shorter iteration is charged in full.
    source = _frame("outer:\naddi x10, x10, 1\ninner:\naddi x11, x11, 1\nbne x11, x0, inner\nbne x10, x0, outer")
    text = _assemble(source)
    proof = producer.produce(text, _BASE, _EXPORTS)
    visits = (3, 5)
    plan = cost.propose(proof, visits)
    run = partial(cost.check, text, _BASE, _EXPORTS, proof, visits=visits, stack_limit=32)
    ensure(run(plan).bounds[_BASE] == cost.Cost(4 + (1 + 2 * 3 + 1) * 5 + 3, 32), "wrong nested cost weights")
    first, second = plan.loops
    for loops, reason in (
        ((first,), "count"),
        ((replace(first, visits=4), second), "trip obligation"),
        ((first, replace(second, header=first.header)), "interval"),
        ((replace(first, latch=second.latch), second), "interval"),
    ):
        _refused(partial(run, replace(plan, loops=loops)), reason)
    _refused(partial(run, plan, stack_limit=31), "exceeds stack")
    _refused(partial(run, replace(plan, order=plan.order[::-1])), "out of order")
    _refused(partial(run, replace(plan, order=plan.order[1:])), "cost order")
    _refused(partial(run, cost.Plan((), plan.order), visits=()), "back edge")
    huge = (1 << 63, 5)
    _refused(partial(run, cost.propose(proof, huge), visits=huge), "overflow")


def _edges() -> None:
    body = "beq x10, x0, middle\nhead:\naddi x10, x10, 1\nmiddle:\nbne x10, x0, head\nret"
    text = _assemble(body)
    proof = producer.produce(text, _BASE, _EXPORTS)
    _refused(partial(cost.check, text, _BASE, _EXPORTS, proof, cost.propose(proof, (5,)), (5,), 0), "bypass")
    recursive = _assemble(_frame("call _start"))
    cycle = producer.produce(recursive, _BASE, _EXPORTS)
    _refused(partial(cost.propose, cycle, ()), "recursive")
    order = tuple(reversed([b.start for b in cycle.blocks]))
    _refused(partial(cost.check, recursive, _BASE, _EXPORTS, cycle, cost.Plan((), order), (), 100), "call order")
    # A larger stack on one arm and a longer path on the other must both survive.
    alternative = _assemble("beq x10, x0, short\n" + "addi x10, x10, 1\n" * 10 + "ret\nshort:\n" + _frame("fence rw, rw"))
    choice = producer.produce(alternative, _BASE, _EXPORTS)
    checked = cost.check(alternative, _BASE, _EXPORTS, choice, cost.propose(choice, ()), (), 32)
    ensure(checked.bounds[_BASE] == cost.Cost(12, 32), "the two maxima can come from different branches")


def _counted() -> None:
    template = ("addiw x5, x0, 0\nhead:\naddi x14, x5, 0\naddiw x31, x0, 7\nbgeu x14, x31, done\n"
                "addi x12, x12, 1\naddi x14, x5, 0\naddiw x5, x14, 1\nj head\ndone:\nret")

    def check(source: str, bound: int) -> cost.Cost:
        text = _assemble(source)
        proof = producer.produce(text, _BASE, _EXPORTS)
        plan = cost.propose(proof, (bound,))
        checked = cost.check(text, _BASE, _EXPORTS, proof, plan, (bound,), 0)
        ensure(checked.header_visits == {_BASE + 4: 8}, "wrong decoded header visit limit")
        return checked.bounds[_BASE]

    ensure(check(template, 0) == cost.Cost(1 + 8 * 7 + 1, 0), "missing exit test")
    _refused(partial(check, template, 8), "unexpected premise")
    for changed in ("addi x5, x0, 0", "addi x5, x5, -1"):
        _refused(partial(check, template.replace("addi x12, x12, 1", changed), 0), "structural bound")


def _installed() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    visits = tuple(cost.premises(product.config).values())
    results = []
    for layout in product.record["layouts"].values():
        base, entries = layout["loads"][2]["base"], layout["public_abi_addresses"]
        text = product.body
        proof = producer.produce(text, base, entries)
        plan = cost.propose(proof, visits)
        with (patch.object(encoding_sites, "inspect_text", side_effect=AssertionError),
              patch.object(dialect, "TABLE", {}), patch.object(cost, "propose", side_effect=AssertionError)):
            checked = cost.check(text, base, entries, proof, plan, visits, copy_activation.STACK_BYTES).bounds
        separate = copy_returns._analyze(encoding_sites.inspect_text(text, base, {}), entries, copy_activation.STACK_BYTES)
        ensure({key: checked[pc].stack_bytes for key, pc in entries.items()} == separate.bounds,
               "cost stack differs from direct return analysis")
        ensure(set(separate.private_roots) <= checked.keys(), "absent private cost")
        results.append({pc - base: weight for pc, weight in checked.items()})
        caller = next(b for b in proof.blocks if b.kind == "call")
        moved = (caller.start, *(pc for pc in plan.order if pc != caller.start))
        _refused(partial(cost.check, text, base, entries, proof, replace(plan, order=moved),
                         visits, copy_activation.STACK_BYTES), "call order")
    ensure(len(results) == 2 and results[0] == results[1], "translated cost changed")


def cases() -> list[Case]:
    return [Case("nested visit charges and saturation", _nested),
            Case("inferred register induction and counter clobbers", _counted),
            Case("header entry, rank and independent maxima", _edges),
            Case("both compiled placements with private routine costs", _installed)]
