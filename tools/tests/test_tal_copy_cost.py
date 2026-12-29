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
            report = cost.check(text, base, entries, proof, plan, visits, copy_activation.STACK_BYTES)
            checked = report.bounds
        config = product.config
        ensure([report.header_visits[loop.header] for loop in plan.loops] == [
            config.batch + 1, config.maximum + 1, 6, config.capacity + 1, config.span, config.batch + 1],
            "expected both batches, staging premise, activation, initialization and conservative scan")
        ensure([i for i, n in enumerate(visits) if n] == [1], "only staging retains a source obligation")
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


def _induction() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    layout = product.record["layouts"]["upper"]
    base, entries = layout["loads"][2]["base"], layout["public_abi_addresses"]
    text = product.body
    visits = tuple(cost.premises(product.config).values())
    proof = producer.produce(text, base, entries)
    plan = cost.propose(proof, visits)
    blocks = {b.start: b for b in proof.blocks}
    batch, _, activation, _, scan, adapter = plan.loops
    source = encoding_sites.inspect_text(text, base, {})

    def changed(pc: int, op: str, args: list[int]) -> cost.Checked:
        offset = pc - base
        replacement = dialect.encode(op, args, pc).to_bytes(4, "little")
        body = text[:offset] + replacement + text[offset + 4:]
        new = producer.produce(body, base, entries)
        return cost.check(body, base, entries, new, cost.propose(new, visits), visits, copy_activation.STACK_BYTES)

    for loop in (batch, activation, scan, adapter):
        update = blocks[loop.latch].end - 12
        op, args = source[update]
        for step in (0, 2):
            _refused(partial(changed, update, op, [*args[:2], step]), "structural bound")
        supplied = tuple(3 if loop.header == item.header else item.visits for item in plan.loops)
        _refused(partial(cost.check, text, base, entries, proof, cost.propose(proof, supplied),
                         supplied, copy_activation.STACK_BYTES), "unexpected premise")

    adapter_entry = entries["vos_copy_submit_batch"]
    store, = (pc for pc, w in source.items() if adapter.header < pc < adapter.latch and w == ("sw", (0, 64, 2)))
    for target in (36, 56):
        _refused(partial(changed, store, "sw", [0, target, 2]), "direct write")
    # A signal write in the nested call must preserve the private cells.
    for target in (32, 60):
        _refused(partial(changed, store + 4, "cincoffsetimm", [17, 2, target]), "indirect write")
    refusal = source[adapter_entry + 4][1][-1]
    _refused(partial(changed, adapter_entry + 4, "bne", [0, 0, refusal]), "structural bound")
    extra = {**entries, "unguarded": adapter_entry + 8}
    exposed = producer.produce(text, base, extra)
    _refused(partial(cost.check, text, base, extra, exposed, cost.propose(exposed, visits),
                     visits, copy_activation.STACK_BYTES), "structural bound")
    test = blocks[activation.header].end - 4
    _refused(partial(changed, test, "bgeu", list(source[test][1])), "structural bound")
    gate = batch.header - 20
    _refused(partial(changed, gate, "bne", list(source[gate][1])), "structural bound")
    helper = blocks[scan.header].targets[0]
    mask = blocks[helper].end - 16
    _refused(partial(changed, mask, "addi", [10, 6, 255]), "structural bound")
    ensure(changed(mask, "andi", [10, 6, 127]).header_visits[scan.header] == 128,
           "scan limit must follow the decoded result mask")
    ensure(changed(adapter_entry, "addiw", [5, 0, 3]).header_visits[adapter.header] == 4,
           "adapter limit must follow its guard")


def _coincident_edges() -> None:
    """A guard's two outcomes must not collapse to a single predecessor of the loop."""
    source = _frame("""sd x12, 32(c2)
beq x11, x0, invalid
ld x13, 32(c2)
addi x14, x13, 0
addi x31, x0, 8
sltu x10, x31, x14
j gate
invalid:
addiw x10, x0, 1
gate:
addi x15, x10, 0
beq x15, x0, init
j done
init:
addi x10, x0, 0
sd x10, 16(c2)
head:
ld x10, 16(c2)
addi x10, x10, 0
ld x12, 32(c2)
addi x13, x12, 0
bgeu x10, x13, done
ld x10, 16(c2)
addi x10, x10, 1
sd x10, 16(c2)
j head
done:""").replace("-32", "-48")

    def checked(body: str) -> cost.Checked:
        text = _assemble(body)
        proof = producer.produce(text, _BASE, _EXPORTS)
        return cost.check(text, _BASE, _EXPORTS, proof, cost.propose(proof, (0,)), (0,), 48)

    ensure(list(checked(source).header_visits.values()) == [9], "guarded count not inferred")
    _refused(partial(checked, source.replace("j done\n", "")), "structural bound")


def cases() -> list[Case]:
    return [Case("nested visit charges and saturation", _nested),
            Case("inferred register induction and counter clobbers", _counted),
            Case("header entry, rank and independent maxima", _edges),
            Case("both compiled placements with private routine costs", _installed),
            Case("batch guard with both edges entering the loop", _coincident_edges),
            Case("decoded frame induction, entry guards and active parent cells", _induction)]
