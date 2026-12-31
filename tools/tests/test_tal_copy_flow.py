# SPDX-License-Identifier: Apache-2.0
"""Exercise [payload flow](../admission/README.md#payload-flow-on-installed-calls) without trusting an instruction listing."""

import gzip
from dataclasses import asdict, replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import (
    copy_activation,
    copy_replay,
    copy_service,
    dialect,
    tal_copy_checker,
    tal_copy_cost,
    tal_copy_decode,
    trace,
)
from vos import tal_copy_flow as flow

_INIT, _SUBMIT, _TAKE = copy_activation.CALLS


def _inputs(product: copy_replay._Product, placement: str, body: bytes) -> tuple[
    flow.Machine, dict[str, int], dict[str, dict[str, int]]
]:
    layout = product.record["layouts"][placement]
    base = layout["loads"][2]["base"]
    entries = dict[str, int](layout["public_abi_addresses"])
    config = product.config
    grants = flow.data_grants(layout["slots"])
    proof = tal_copy_checker.produce(body, base, entries)
    visits = tuple(tal_copy_cost.premises(config).values())
    plan = tal_copy_cost.propose(proof, visits)
    bound = tal_copy_cost.check(body, base, entries, proof, plan, visits, grants["service_stack"].size)
    machine = flow.Machine(tal_copy_decode.extent(body, base), grants, config.maximum, config.capacity)
    return machine, entries, {name: asdict(bound.bounds[pc]) for name, pc in entries.items()}


def _placement() -> None:
    """Check both Sail paths and every non-stack memory access, even unreported metadata reads."""
    product = copy_replay._load(TOOLS.parent, {})
    paths = []
    for placement in ("lower", "upper"):
        machine, entries, bounds = _inputs(product, placement, product.body)
        base = min(machine.code)
        runs = flow.normal(machine, entries, bounds, product.config)
        expected = [pc for run in runs.values() for pc in run.path]
        actual = []
        effects = []
        stack = machine.grants["service_stack"]
        logs = TOOLS.parent / "docs/implementation/retained-evidence/m71a-current-copy-replay-20261221"
        lines = gzip.decompress((logs / f"{placement}.log.gz").read_bytes()).decode().splitlines()
        for group in trace.instruction_groups(trace.iter_commit(lines)):
            _, address, word = group[0].split()
            pc = int(address, 16)
            if not base <= pc < base + product.record["layouts"][placement]["loads"][2]["bytes"]:
                continue
            actual.append(pc)
            offset = pc - base
            ensure(product.body[offset:offset + 4] == int(word, 16).to_bytes(4, "little"), "wrong Sail word")
            for line in group[1:]:
                if line.startswith(("R ", "W ")):
                    kind, location, width, tag, value = line.split()
                    addr = int(location, 16)
                    if not stack.base <= addr < stack.base + stack.size:
                        ensure(tag == "0", "capability crossed the service boundary")
                        effects.append((kind, addr, int(width), int(value, 16)))
        ensure(actual == expected, f"{placement} path differs from Sail")
        ensure(effects == [(kind, addr, width, 123 if isinstance(v, flow.Byte) else v)
                           for run in runs.values() for kind, addr, width, v in run.effects],
               f"{placement} external memory effects differ from Sail")
        paths.append([pc - base for pc in actual])
    ensure(paths[0] == paths[1], "placement changed the path")


def _history() -> None:
    """Fill and drain repeatedly through a complete cursor wrap, labeling bytes by submission."""
    product = copy_replay._load(TOOLS.parent, {})
    machine, entries, bounds = _inputs(product, "lower", product.body)
    config = product.config
    cells = machine.cells
    grants = machine.grants

    def call(name: str, scalars: dict[int, int], expected: int) -> None:
        limit = bounds[name]
        run = machine.call(name, entries[name], scalars, limit["instructions"], limit["stack_bytes"])
        ensure(run.result == expected, f"{name} returned {run.result}")
        if not expected:
            ensure(all(kind != "W" for kind, *_ in run.effects), "external write during refusal")

    def submit(request: int, expected: int) -> None:
        call(_SUBMIT, {11: config.generation, 12: request, 13: 0, 15: 1, 16: 1}, expected)

    call(_INIT, {11: 0}, 0)
    call(_INIT, {11: config.generation}, 1)
    for start in range(0, config.span, config.capacity):
        call(_TAKE, {12: 1}, 0)
        for index in range(config.capacity):
            cells[grants["payload"].base] = 1, flow.Byte(start + index)
            if index:
                submit(index - 1, 0)
            submit(index, 1)
        submit(config.capacity, 0)
        for index in range(config.capacity):
            call(_TAKE, {12: 0}, 0)
            call(_TAKE, {12: 1}, 1)
            ensure(cells[grants["destination"].base] == (1, flow.Byte(start + index))
                   and cells[grants["request"].base] == (4, index)
                   and cells[grants["length"].base] == (8, 1), "wrong payload, length or request")
    ensure(all(cells[grants["ring"].base + i] == (1, 0) for i in (0, 1)), "cursor failed to wrap")


def _wrapped_window() -> None:
    """Compare every possible match position in a maximal non-full window crossing zero."""
    product = copy_replay._load(TOOLS.parent, {})
    for placement in ("lower", "upper"):
        _window_at(product, placement)


def _window_at(product: copy_replay._Product, placement: str) -> None:
    config = product.config
    machine, entries, bounds = _inputs(product, placement, product.body)
    cells = machine.cells
    ring = machine.grants["ring"].base
    tail = config.span - config.capacity // 2

    def call(name: str, request: int = 0, *, generation: int = config.generation) -> flow.Run:
        args = {_INIT: {11: generation}, _SUBMIT: {11: generation, 12: request, 13: 0, 15: 1, 16: 1},
                _TAKE: {12: 1}}[name]
        bound = bounds[name]
        return machine.call(name, entries[name], args, bound["instructions"], bound["stack_bytes"])

    ensure(call(_INIT).result == 1, "failed to initialize the window")
    # A synthetic empty state starts at a high cursor. Every slot
    # and every subsequent change comes from the compiled calls.
    cells[ring] = cells[ring + 1] = (1, tail)
    identities = [0x80000000 + i for i in range(config.capacity)]
    reads: list[flow.Effect] = []
    for index, ident in enumerate(identities):
        cells[machine.grants["payload"].base] = 1, flow.Byte(index)
        submitted = call(_SUBMIT, ident)
        slot = ring + 16 + ((tail + index) % config.capacity) * (24 + config.maximum)
        ensure(submitted.result == 1 and cells[slot + 12] == (4, ident), "wrong producer slot")
        reads.append(("R", slot + 12, 4, ident))
    head = (tail + config.capacity) % config.span
    header: list[flow.Effect] = [("R", ring, 1, head), ("R", ring + 1, 1, tail),
                                 ("R", ring + 8, 4, config.generation)]
    full = call(_SUBMIT, 0)
    ensure(full.result == 0 and full.effects == header, "full queue entered the scan")
    ensure(call(_TAKE).result == 1 and cells[machine.grants["request"].base] == (4, identities[0]),
           "failed to remove the old request")
    header[1] = ("R", ring + 1, 1, (tail + 1) % config.span)
    stale = call(_SUBMIT, identities[0], generation=config.generation ^ 1)
    ensure(stale.result == 0 and stale.effects == header, "stale generation entered the scan")
    for index, ident in enumerate(identities[1:], start=1):
        duplicate = call(_SUBMIT, ident)
        ensure(duplicate.result == 0 and duplicate.effects == header + reads[1:index + 1],
               f"{placement} did not stop at live request {index}")
    # The consumed slot still contains the old ID. It must be
    # ignored by the scan and selected for this fresh publication.
    reused = call(_SUBMIT, identities[0])
    expected = header + reads[1:]
    ensure(reused.result == 1 and reused.effects[:len(expected)] == expected
           and cells[ring] == (1, (head + 1) % config.span)
           and ("W", *reads[0][1:]) in reused.effects, "consumed ID was not reusable")
    flow._ordering(_SUBMIT, reused, ring)


def _slot_cases() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    for placement in ("lower", "upper"):
        machine, entries, bounds = _inputs(product, placement, product.body)
        counts = flow.lifecycle(machine, entries, bounds, product.config)
        population = 2 * (len(copy_service.STATES) + 1) * 2**3
        ensure(counts == {
            _SUBMIT: {"accepted": 16, "refused": population - 16},
            _TAKE: {"accepted": 4, "refused": population - 4},
        } and not machine.cells, "lost a lifecycle decision or changed the original state")

    # Mutate compiled state transitions and signal output independently
    # of the static adapter checks. Regenerate instruction bounds each time.
    base = min(machine.code)
    for op, before, after, reason in (
        ("xori", (10, 10, 5), (10, 10, 4), "submit"),
        ("addiw", (15, 0, 3), (15, 0, 2), "take"),
        ("sw", (6, 0, 5), (0, 0, 5), "submit"),
    ):
        pc, = (pc for pc, word in machine.code.items() if (word.op, word.args) == (op, before)
               and pc < entries["vos_copy_take"])
        data = bytearray(product.body)
        data[pc - base:pc - base + 4] = dialect.encode(op, list(after), pc).to_bytes(4, "little")
        changed = _inputs(product, "upper", bytes(data))
        _refused(partial(flow.lifecycle, *changed, product.config), f"wrong vos_copy_{reason} lifecycle")


def _payload_limits() -> None:
    """Separate synthetic grants expose the full payload and every operation's exact bound."""
    product = copy_replay._load(TOOLS.parent, {})
    template, entries, bounds = _inputs(product, "upper", product.body)
    config = product.config
    grants = template.grants.copy()
    for number, name in enumerate(("payload", "destination"), start=1):
        base = number << 20
        grants[name] = replace(grants[name], cursor=base, base=base, size=config.maximum + 1)
    for operation, limit in enumerate(config.payloads):
        machine = replace(template, grants=grants, cells={})
        for i in range(limit):
            machine.cells[grants["payload"].base + i] = 1, flow.Byte(i)

        def execute(name: str, args: dict[int, int], machine: flow.Machine = machine) -> flow.Run:
            bound = bounds[name]
            return machine.call(name, entries[name], args, bound["instructions"], bound["stack_bytes"])

        execute(_INIT, {11: config.generation})
        for n, expected in ((limit + 1, 0), (limit, 1)):
            submitted = execute(_SUBMIT, {11: config.generation, 12: operation, 13: operation, 15: n, 16: n})
            ensure(submitted.result == expected, "operation limit differs")
            if not expected:
                ensure(all(kind != "W" for kind, *_ in submitted.effects), "over-limit submission wrote data")
        taken = execute(_TAKE, {12: limit})
        ensure(taken.result == 1 and machine.cells[grants["length"].base] == (8, limit),
               "wrong delivered length")
        ensure([v for k, a, _, v in taken.effects if k == "W" and grants["destination"].base <= a
                < grants["destination"].base + grants["destination"].size] == [flow.Byte(i) for i in range(limit)],
               "wrong symbolic byte order")
        ensure(all(machine.cells[grants["destination"].base + i] == (1, flow.Byte(i)) for i in range(limit)),
               "wrong delivered bytes")


def _controls() -> None:
    """Reissue valid certificates over altered words so the behavioral check must decide."""
    product = copy_replay._load(TOOLS.parent, {})
    machine, entries, bounds = _inputs(product, "lower", product.body)
    base = min(machine.code)
    runs = flow.normal(machine, entries, bounds, product.config)
    run = runs[_SUBMIT]
    byte_load, = (pc for pc in run.path if machine.code[pc].op == "lbu" and machine.code[pc].args == (15, 0, 15))
    reload_pc = next(pc for pc in run.path if machine.code[pc].op == "lc" and machine.code[pc].args == (5, 16, 2))
    for pc, op, args, reason in (
            (byte_load, "lbu", [15, 1, 15], "out-of-bounds"),
            (byte_load + 4, "beq", [15, 0, byte_load + 8], "public scalar for branch"),
            (byte_load + 4, "cincoffset", [13, 13, 15], "public scalar for address"),
            (byte_load + 4, "mul", [11, 15, 15], "public scalar for mul"),
            (byte_load + 4, "addi", [11, 0, 123], "payload source"),
            (byte_load + 8, "sb", [11, 1, 13], "unexpected public effects"),
            (reload_pc, "lc", [5, 80, 2], "uninitialized"),
    ):
        body = bytearray(product.body)
        body[pc - base:pc - base + 4] = dialect.encode(op, args, pc).to_bytes(4, "little")
        if pc == reload_pc:
            # Frame inference now rejects the load before the dynamic check.
            # Exercise both readers independently on the same changed word.
            _refused(partial(_inputs, product, "lower", bytes(body)), "uninitialized stack load")
            decoded = tal_copy_decode.extent(bytes(body), base)
            replay = replace(machine, code=decoded, cells={})
            _refused(partial(flow.normal, replay, entries, bounds, product.config), reason)
            continue
        changed = _inputs(product, "lower", bytes(body))
        _refused(partial(flow.normal, *changed, product.config), reason)
    for key, n, reason in (("instructions", len(run.path), "instruction budget"),
                           ("stack_bytes", run.peak, "stack budget")):
        for delta in (-1, 0, 1):
            limits = {**bounds, _SUBMIT: {**bounds[_SUBMIT], key: n + delta}}
            attempt = partial(flow.normal, replace(machine, cells={}), entries, limits, product.config)
            if delta < 0:
                _refused(attempt, reason)
            else:
                attempt()
    for role, grant in (("payload", replace(machine.grants["payload"], permissions=2)),
                        ("signal", machine.grants["request"])):
        _refused(partial(replace, machine, grants={**machine.grants, role: grant}), "invalid or overlapping")


def cases() -> list[Case]:
    return [Case("both Sail instruction paths and all external effects", _placement),
            Case("live duplicates, consumption, full ring and cursor wrap", _history),
            Case("every live duplicate position and stale ID reuse across wrap", _wrapped_window),
            Case("cursor wrap, lifecycle guards, transitions and signal effects", _slot_cases),
            Case("symbolic transfer at each operation limit", _payload_limits),
            Case("coherently changed code, grants and budgets", _controls)]
