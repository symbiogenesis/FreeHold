# SPDX-License-Identifier: Apache-2.0
"""Check [argument origins](../../docs/implementation/contracts/production-admission.md#copy-arguments-across-branches)
including public paths absent from the signed execution.
"""

import itertools
from functools import partial
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import (
    copy_activation,
    copy_envelope,
    copy_notification,
    copy_replay,
    dialect,
    encoding_sites,
    tal_copy_checker,
    tal_copy_cost,
    tal_copy_decode,
    tal_copy_induction,
    tal_copy_origins,
    tal_copy_window,
)


class _Trial:
    def __init__(self, product: copy_replay._Product, placement: str) -> None:
        layout = product.record["layouts"][placement]
        self.base: int = layout["loads"][2]["base"]
        self.entries: dict[str, int] = layout["public_abi_addresses"]
        self.body = product.body
        self.config = product.config
        self.identities = copy_notification.layout(TOOLS.parent)[2]
        self.words = tal_copy_decode.extent(self.body, self.base)

    def site(self, op: str, args: tuple[int, ...], *, after: str | None = None) -> int:
        floor = self.base if after is None else self.entries[after]
        pc, = (pc for pc, w in self.words.items() if pc >= floor and (w.op, w.args) == (op, args))
        return pc

    def check(self, *changes: tuple[int, str, list[int]], visit_delta: int = 0, charge_delta: int = 0
              ) -> tuple[dict[str, dict[str, int | str]], tal_copy_induction.AffineBound]:
        data = bytearray(self.body)
        for pc, op, args in changes:
            index = pc - self.base
            data[index:index + 4] = dialect.encode(op, args, pc).to_bytes(4, "little")
        body = bytes(data)
        proof = tal_copy_checker.produce(body, self.base, self.entries)
        obligations = tal_copy_cost.premises(self.config)
        obligations["vos_copy_stage"] += visit_delta
        visits = tuple(obligations.values())
        plan = tal_copy_cost.propose(proof, visits)
        with patch.object(encoding_sites, "inspect_text", side_effect=AssertionError), patch.object(dialect, "TABLE", {}):
            costs = tal_copy_cost.check(body, self.base, self.entries, proof, plan, visits,
                                        copy_activation.STACK_BYTES, require_aliases=True)
            if charge_delta:
                # Keep the decoded loop and certificate intact. Only the
                # cost reader's reported staging charge changes.
                costs.header_visits[plan.loops[1].header] += charge_delta
            result = tal_copy_origins.check(costs, proof, plan, self.config)
            tal_copy_window.interrupts(costs.code, proof, self.identities)
            return result


def _affine() -> None:
    infer = tal_copy_induction.affine
    for bits in range(1, 6):
        domain = range(1 << bits)
        for start, step, limit in itertools.product(domain, domain[1:], domain):
            # Execute the unsigned recurrence up to the first wrap or exit.
            current = start
            indices = []
            while current < limit:
                indices.append(current)
                current = (current + step) % len(domain)
                if current < indices[-1]:
                    _refused(partial(infer, bits, start, step, limit), "wraps")
                    break
            else:
                bound = infer(bits, start, step, limit)
                ensure((bound.body_iterations, bound.header_visits, bound.last_index) ==
                       (len(indices), len(indices) + 1, indices[-1] if indices else None), str(bound))
    maximum = (1 << 64) - 1
    ensure(infer(64, 1, 1, maximum).header_visits == maximum, "lost largest visit count")
    _refused(partial(infer, 64, 0, 1, maximum), "visit overflow")
    _refused(partial(infer, 64, 0, 2, maximum), "wraps")
    for width in (0, 65, True):
        _refused(partial(infer, width, 0, 1, 1), "counter width")
    for operands in ((-1, 1, 0), (0, 0, 0), (0, 256, 0), (0, 1, 256), (0, True, 1)):
        _refused(partial(infer, 8, *operands), "unsigned affine operand")


def _coverage() -> None:
    product = copy_replay._load(TOOLS.parent, {})
    lower, upper = (_Trial(product, placement) for placement in ("lower", "upper"))
    report, induction = lower.check()
    ensure((report, induction) == upper.check() and report.keys() == set(copy_envelope.PUBLIC_ENTRIES),
           "inconsistent coverage of the public entries")
    n = product.config.maximum
    ensure(induction == tal_copy_induction.AffineBound(64, 0, 1, n, n, n + 1, n - 1),
           "staging induction differs from the byte range")
    # Compare with the independent assembler-side reachability walk.
    reference = tal_copy_checker.check_installed_bytes(lower.body, lower.base, lower.entries)
    for name, row in report.items():
        ensure(row["sites"] == reference["entries"][name]["reachable_instructions"],
               f"missing code in {name}")


def _adapters() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "lower")
    batch = "vos_copy_submit_batch"
    request = trial.site("lc", (14, 16, 5), after=batch)
    write = trial.site("sw", (10, 0, 5), after=batch)
    step = trial.site("cincoffsetimm", (5, 5, 40), after=batch)
    notify = trial.site("sd", (11, 0, 10), after="vos_copy_notify")
    for pc, op, args, reason in (
        (request, "lc", [14, 8, 5], "inputs field"),
        (request, "ld", [14, 16, 5], "inputs field"),
        (write, "sc", [5, 0, 5], "unexpected sc"),
        (write, "sw", [5, 0, 5], "external store"),
        (write, "sw", [10, 4, 5], "results field"),
        (step, "cincoffsetimm", [5, 5, 32], "wrong batch stride"),
        (write - 4, "ld", [5, 40, 2], "reload changes spill type"),
        (notify, "ld", [11, 0, 10], "send field"),
        (notify, "sd", [10, 0, 10], "external store"),
        (notify + 16, "cmove", [10, 10], "invalid public return"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _decisions() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "upper")
    batch = trial.entries["vos_copy_submit_batch"]
    init = trial.entries["vos_copy_init"]
    arm = trial.entries["vos_copy_prepare_sleep"]
    notify = trial.entries["vos_copy_notify"]
    poll = trial.entries["vos_copy_poll"]
    for pc, op, args, reason in (
        (init, "addiw", [11, 0, 0], "default generation"),
        (init + 4, "bne", list(trial.words[init + 4].args), "zero-generation refusal"),
        (init + 32, "sw", [11, 4, 10], "cursor reset"),
        (batch, "addiw", [5, 0, trial.config.batch + 1], "batch limit"),
        (batch + 108, "sw", [0, 0, 5], "batch outcomes"),
        (batch + 128, "sw", [10, 0, 5], "batch outcomes"),
        (batch + 168, "addiw", [10, 0, 0], "batch outcomes"),
        (batch + 184, "addiw", [10, 0, 1], "batch outcomes"),
        (arm, "addiw", [5, 0, 0], "wrong arm"),
        (arm + 12, "fence", [3, 1], "wrong arm"),
        (arm + 28, "sub", [10, 5, 5], "empty recheck"),
        (notify + 4, "addiw", [5, 0, trial.identities - 1], "identity guard"),
        (notify + 12, "addiw", [5, 0, 2], "notification decision"),
        (notify + 24, "fence", [3, 3], "notification decision"),
        (notify + 28, "sd", [12, 0, 10], "notification decision"),
        (poll + 24, "srl", [5, 5, 0], "pending read"),
        (poll + 36, "addiw", [10, 0, 0], "pending read"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _staging() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "upper")
    load = trial.site("lbu", (15, 0, 15))
    for delta in (-1, 1):
        _refused(partial(trial.check, visit_delta=delta), "staging visit charge")
        _refused(partial(trial.check, charge_delta=delta), "staging visit charge")
    guard = load - 28
    ensure(trial.words[guard].op == "bgeu", "missing staging index comparison")
    for pc, op, args, reason in (
        (guard - 12, "addi", [5, 0, 1], "staging index induction"),
        (guard, "bltu", list(trial.words[guard].args), "byte index guard"),
        (load, "lbu", [15, 1, 15], "payload_byte field"),
        (load + 4, "bne", [15, 0, load + 8], "operand to bne"),
        (load + 4, "mul", [11, 15, 15], "operand to mul"),
        (load + 4, "cincoffset", [13, 13, 15], "nonpublic staged offset"),
        (load + 4, "addi", [11, 0, 123], "external store"),
        (load + 8, "sb", [11, 1, 13], "staged field"),
        (load + 16, "addi", [5, 15, 0], "staging index induction"),
        (load + 16, "addi", [5, 15, 2], "staging index induction"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)
    masks = [pc for pc, word in trial.words.items() if word.op == "andi" and word.args[2] == trial.config.capacity - 1]
    ensure(bool(masks), "missing masked slot selection")
    for pc in masks:
        _refused(partial(trial.check, (pc, "andi", [*trial.words[pc].args[:2], trial.config.capacity])),
                 "unbounded or nonpublic ring offset")


def _lengths() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "lower")
    proof = tal_copy_checker.produce(trial.body, trial.base, trial.entries)
    visits = tuple(tal_copy_cost.premises(trial.config).values())
    _, stage, _, init, scan, _ = tal_copy_cost.propose(proof, visits).loops
    calls = [(pc, w.args[1]) for pc, w in trial.words.items() if w.op == "cjal" and w.dest == 1]
    gate = scan.header - 20
    compare, helper = next(row for row in calls if row[0] == gate - 40)
    end = next(pc for pc, w in trial.words.items() if pc > helper and w.op == "cjalr")
    # Every arm of the compiled operation selector must justify the maximum.
    for pc in range(helper, end, 4):
        if trial.words[pc].dest == 10:
            _refused(partial(trial.check, (pc, "lui", [10, 2])), "unbounded copy limit")
            within = int(trial.words[pc].args[-1] == 0)
            _refused(partial(trial.check, (pc, "addiw", [10, 0, within])), "copy selector result")
    for pc, op, args in (
        (helper + 20, "beq", list(trial.words[helper + 20].args)),
        (helper + 76, "addiw", [31, 0, 2]),
    ):
        _refused(partial(trial.check, (pc, op, args)), "copy selector result")
    _refused(partial(trial.check, (helper + 96, "addiw", [31, 0, len(trial.config.payloads)])),
             "unknown selector class")
    for pc, op, args in (
        (compare - 8, "lw", [12, 20, 2]),
        (compare + 24, "sltu", [12, 13, 12]),
        (compare + 4, "ld", [11, 56, 2]),
        (gate - 8, "addiw", [12, 0, 0]),
        (gate, "beq", [0, 0, trial.words[gate].args[-1]]),
    ):
        _refused(partial(trial.check, (pc, op, args)), "copy length guard")

    enter = max(pc for pc, w in trial.words.items()
                if pc < stage.header and w.op == "cmove" and w.args[1] == 2)
    submit, take = (pc for pc, target in calls if target == enter)
    for pc, op, args in (
        (submit - 12, "ld", [11, 56, 2]),
        (take - 4, "ld", [14, 32, 2]),
    ):
        _refused(partial(trial.check, (pc, op, args)), "unbounded staging length")
    exit_pc = next(b.end for b in proof.blocks if b.start == init.latch)
    init_length, = (pc for pc, w in trial.words.items()
                    if init.header < pc < exit_pc and w.op == "sd" and w.args == (13, 0, 11))
    for pc, op, args in (
        (init_length - 4, "lui", [13, 2]),
        (submit + 20, "ld", [12, 56, 2]),
        (submit + 8, "sd", [10, 32, 2]),
    ):
        _refused(partial(trial.check, (pc, op, args)), "unbounded slot length store")


def _requests() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "upper")
    batch = "vos_copy_submit_batch"
    # Substitute every other initialized scalar of the same width.
    for op, reg, offset, choices, reason in (
        ("lwu", 12, 4, (0, 8), "slot request identity"),
        ("lwu", 13, 8, (0, 4), "original request operation"),
        ("ld", 15, 24, (32,), "original request extent"),
        ("ld", 16, 32, (24,), "original request length"),
    ):
        pc = trial.site(op, (reg, offset, 5), after=batch)
        for wrong in choices:
            _refused(partial(trial.check, (pc, op, [reg, wrong, 5])), reason)

    submit = "vos_copy_submit"
    compare = trial.site("sltu", (10, 15, 14))
    request = trial.site("sw", (15, 0, 14))
    limit = compare - 44
    publish = request + 144
    ensure(trial.words[limit].args == (31, 0, len(trial.config.payloads))
           and trial.words[publish].args == (11, 0, 10), "expected the submit guard and length store")
    for pc, op, args, reason in (
        (trial.site("sw", (12, 36, 2), after=submit), "sw", [13, 36, 2], "slot request identity"),
        (trial.site("sw", (13, 40, 2), after=submit), "sw", [12, 40, 2], "original request operation"),
        (trial.site("sd", (15, 56, 2), after=submit), "sd", [16, 56, 2], "original request extent"),
        (trial.site("sd", (16, 64, 2), after=submit), "sd", [15, 64, 2], "original request length"),
        (compare, "sltu", [10, 14, 15], "incorrect copy request guard"),
        (compare + 16, "beq", list(trial.words[compare + 16].args), "bypassed copy request guard"),
        (limit, "addiw", [31, 0, len(trial.config.payloads) + 1], "incorrect copy request guard"),
        (request, "sw", [0, 0, 14], "slot request identity"),
        (publish - 4, "addi", [11, 0, 0], "slot length differs"),
        (publish - 48, "ld", [14, 32, 2], "staging extent differs"),
        (publish, "addi", [0, 0, 0], "missing request or length store"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _window() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "lower")
    submit = trial.entries["vos_copy_submit"]
    config = trial.config
    proof = tal_copy_checker.produce(trial.body, trial.base, trial.entries)
    scan = tal_copy_cost.propose(proof, tuple(tal_copy_cost.premises(config).values())).loops[4]
    blocks = {block.start: block for block in proof.blocks}
    count = blocks[scan.header].targets[0]
    match = scan.latch - 12
    producer = blocks[scan.latch].end
    compare = trial.site("xor", (11, 14, 10))
    full = trial.site("sltu", (13, 12, 31))
    # All substitutions stay inside the ring or use another initialized
    # argument. The ordinary bounds and stack tests alone cannot decide.
    for pc, op, args, reason in (
        (submit + 52, "lbu", [5, 1, 10], "cursor snapshot"),
        (submit + 56, "lbu", [6, 0, 10], "cursor snapshot"),
        (submit + 24, "sw", [12, 32, 2], "cursor snapshot"),
        (submit + 84, "bne", list(trial.words[submit + 84].args), "submit refusal"),
        (submit + 92, "lwu", [6, 76, 2], "publication adapter"),
        (submit + 112, "amoswap.w.aqrl", [6, 6, 5], "publication adapter"),
        (trial.site("lwu", (11, 0, 5), after="vos_copy_submit_batch"), "lwu", [11, 4, 5], "batch submission"),
        (count + 48, "subw", [6, 12, 11], "modular copy occupancy"),
        (count + 56, "andi", [10, 6, config.capacity - 1], "modular copy occupancy"),
        (compare - 28, "lw", [15, 48, 2], "generation guard"),
        (compare, "xor", [11, 14, 14], "generation guard"),
        (full - 4, "addiw", [31, 0, config.capacity + 1], "full ring guard"),
        (full, "sltu", [13, 31, 12], "full ring guard"),
        (match - 80, "addi", [11, 0, 0], "live request scan"),
        (match - 60, "addw", [15, 12, 0], "live request scan"),
        (match - 56, "andi", [11, 15, config.capacity // 2 - 1], "live request scan"),
        (match - 20, "addi", [14, 0, 8], "live request scan"),
        (match - 8, "lw", [12, 20, 2], "live request scan"),
        (match, "beq", [13, 14, scan.latch], "live request scan"),
        (match + 4, "addiw", [10, 0, 1], "live request refusal"),
        (producer + 28, "addi", [15, 0, 4], "producer slot selection"),
        (producer + 40, "andi", [13, 11, config.capacity // 2 - 1], "producer slot selection"),
    ):
        original = trial.words[pc]
        ensure(original.op == op or {original.op, op} == {"bne", "beq"}, "wrong window mutation")
        _refused(partial(trial.check, (pc, op, args)), reason)


def _cursor_updates() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "upper")
    take = trial.entries["vos_copy_take"]
    updates = [pc for pc, word in trial.words.items()
               if (word.op, word.args) == ("andi", (14, 15, trial.config.span - 1))]
    ensure(len(updates) == 2, "expected both cursor helpers")
    for mask in updates:
        for pc in (mask - 32, mask - 16):
            word = trial.words[pc]
            ensure(word.op == "addi" and word.args[2] in (0, 4), "expected cursor member offset")
            _refused(partial(trial.check, (pc, word.op, [*word.args[:2], 4 - word.args[2]])),
                     "cursor field, step or wrap")
        for op, pc, args in (
                ("addiw", mask - 4, [15, 14, 2]),
                ("andi", mask, [14, 15, trial.config.capacity - 1]),
                ("sw", mask + 4, [15, 0, 13])):
            _refused(partial(trial.check, (pc, op, args)), "cursor field, step or wrap")
    for pc, op, args, reason in (
        (updates[0] - 76, "addiw", [31, 0, trial.config.capacity + 1], "advancement guard"),
        (updates[1] - 68, "sltiu", [11, 10, 2], "advancement guard"),
        (take + 52, "bne", list(trial.words[take + 52].args), "consumption adapter"),
        (take + 60, "lwu", [6, 24, 2], "consumption adapter"),
        (take + 72, "fence", [3, 1], "consumption adapter"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _delivery() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "lower")
    load = trial.site("lbu", (15, 0, 15))
    enter = max(pc for pc, w in trial.words.items() if pc < load and w.op == "cmove" and w.args[1] == 2)
    _, take = (pc for pc, w in trial.words.items() if w.op == "cjal" and w.args == (1, enter))
    # A different bounded byte index still satisfies the range check.
    # The loop must transfer the byte at the current index on both sides.
    for offset, reg in ((-20, 15), (-8, 11)):
        _refused(partial(trial.check, (load + offset, "andi", [reg, 5, 7])), "staging byte transfer")
    for pc, op, args, reason in (
        (enter + 24, "bltu", [15, 13, trial.words[enter + 24].args[-1]], "staging checks"),
        (enter + 36, "sltu", [11, 13, 11], "staging checks"),
        (enter + 56, "addiw", [10, 0, 1], "refusal result"),
        (load + 8, "addi", [0, 0, 0], "staging byte transfer"),
        (load + 24, "addiw", [10, 0, 0], "success result"),
        (take - 68, "addi", [11, 0, 16], "delivery staging arguments"),
        (take - 24, "ld", [13, 32, 2], "delivery staging arguments"),
        (take + 32, "sd", [0, 0, 11], "delivery length origin"),
        (take + 60, "addi", [trial.words[take + 60].args[0], 0, 8], "delivery request origin"),
        (take + 72, "sw", [0, 0, 12], "delivery request origin"),
        (take + 72, "addi", [0, 0, 0], "missing delivery metadata"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _take_guard() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "upper")
    take = trial.entries["vos_copy_take"]
    stage = trial.site("lbu", (15, 0, 15))
    enter = max(pc for pc, w in trial.words.items() if pc < stage and w.op == "cmove" and w.args[1] == 2)
    _, call = (pc for pc, w in trial.words.items() if w.op == "cjal" and w.args == (1, enter))
    mask, = (pc for pc, w in trial.words.items() if call - 512 < pc < call and w.op == "andi"
             and w.args[-1] == trial.config.capacity - 1)
    compared, = (pc for pc, w in trial.words.items() if mask < pc < call and w.op == "sltu"
                 and w.args == (14, 15, 13))
    gate = compared + 16
    for pc, op, args, reason in (
        (take + 28, "lbu", [6, 0, 10], "acquired tail"),
        (take + 24, "lbu", [5, 1, 10], "one initial tail"),
        (take + 40, "sw", [5, 28, 2], "acquired tail"),
        (mask - 12, "addi", [10, 0, 0], "acquired tail"),
        (mask, "andi", [10, 12, trial.config.capacity // 2 - 1], "acquired tail"),
        (mask + 16, "addi", [11, 11, 16], "ring offset"),
        (compared - 8, "addi", [14, 0, 128], "capacity comparison operands"),
        (compared, "sltu", [14, 13, 15], "take capacity guard"),
        (compared + 8, "addiw", [14, 0, 0], "take capacity guard"),
        (gate, "beq", [0, 0, trial.words[gate].args[-1]], "take capacity guard"),
    ):
        _refused(partial(trial.check, (pc, op, args)), reason)


def _spills() -> None:
    trial = _Trial(copy_replay._load(TOOLS.parent, {}), "lower")
    atomics = [(pc, word) for pc, word in trial.words.items() if word.op == "amoswap.w.aqrl"]
    ensure(bool(atomics), "missing ring activation swap")
    for pc, word in atomics:
        dest, _, pointer = word.args
        _refused(partial(trial.check, (pc, word.op, [dest, pointer, pointer])), "external store")
    start = trial.entries["vos_copy_submit"]
    signal = trial.site("sc", (17, 24, 2), after="vos_copy_submit")
    reload = next(pc for pc, w in trial.words.items() if pc > start and (w.op, w.args) == ("lc", (5, 24, 2)))
    # Even on the success edge, all eight stored bytes have to belong
    # to the same tag-bearing spill and the correct output role.
    ensure(trial.words[reload - 4].op == "fence", "unexpected signal reload")
    for offset in (24, 28):
        _refused(partial(trial.check, (reload - 4, "sw", [0, offset, 2])), "missing or incompatible value")
    _refused(partial(trial.check, (reload, "lc", [5, 48, 2])), "unexpected sw on payload")
    _refused(partial(trial.check, (signal, "sd", [17, 24, 2])), "nonpublic scalar spill")


def cases() -> list[Case]:
    return [Case("affine index and visit bounds against finite-width execution", _affine),
            Case("all public copy branches at both placements", _coverage),
            Case("submission and batch request identity through guards and writes", _requests),
            Case("generation, live window, duplicate refusal and producer index", _window),
            Case("cursor advancement helpers and consumption ordering", _cursor_updates),
            Case("byte transfer, guard directions and delivery metadata", _delivery),
            Case("acquired take cursor and caller capacity guard", _take_guard),
            Case("helper limits, submit guards, staged lengths and every slot writer", _lengths),
            Case("rebound batch, device and return operands", _adapters),
            Case("rebound initialization, batch decisions, arm and interrupt effects", _decisions),
            Case("changed private signal origin and overlapping writes", _spills),
            Case("rebound staging, payload and slot selection", _staging)]
