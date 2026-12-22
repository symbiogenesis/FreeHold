# SPDX-License-Identifier: Apache-2.0
"""Hold the installed instruction population and executed stack evidence to separate controls."""

import gzip
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import copy_activation, copy_replay, copy_returns, dialect, encoding_sites


def _static() -> None:
    selected = copy_replay._load(TOOLS.parent, {})
    layout = selected.record["layouts"]["lower"]
    base = layout["loads"][2]["base"]
    code = copy_activation.padded(selected.body, base)
    inventory = selected.record["service_words"]
    sites = copy_returns._decode(code, base, inventory)
    check = partial(copy_returns._analyze, entries=layout["public_abi_addresses"], limit=copy_activation.STACK_BYTES)
    trial = check(sites)
    ensure(bool(trial.private_roots) and len(sites) * 4 == len(selected.body) and len(sites) > len(trial.reachable),
           "private code must be classified independently of public reachability")
    limit = max(trial.bounds.values())
    ensure(check(sites, limit=limit).bounds == trial.bounds, "exact frame limit must fit")
    _refused(partial(check, sites, limit=limit - 1), "stack bound")
    _refused(partial(copy_returns._decode, code[:-4], base, inventory), "opcode inventory")
    _refused(partial(check, {**sites, base + len(code): ("addi", (3, 3, 0))}), "incomplete")
    _refused(partial(check, {**sites, base + 4: ("cincoffsetimm", (2, 2, -8))}), "aligned stack")

    def change(pc: int, op: str, operands: list[int]) -> None:
        # Encode a valid replacement and recover it from the changed artifact before checking the context.
        replacement = dialect.encode(op, operands, pc).to_bytes(4, "little")
        check({**sites, **encoding_sites.inspect_text(replacement, pc, {})})

    saved = next(pc for pc, inst in sites.items() if inst == ("sc", (1, 8, 2)))
    reload = next(pc for pc, inst in sites.items() if inst == ("lc", (1, 8, 2)))
    for target, op, args, reason in (
            (saved + 4, "sc", [1, 8, 2], "duplicate live"),
            (saved + 4, "sb", [5, 15, 2], "overlaps saved"),
            (saved + 4, "cmove", [5, 1], "undeclared use"),
            (reload + 4, "beq", [5, 0, reload], "unequal predecessor"),
            (reload, "lc", [1, 0, 2], "lacks the live"),
            (reload + 4, "lc", [2, 8, 2], "parent stack"),
            (saved + 4, "cjal", [1, base], "earlier checked"),
            (saved + 4, "cjal", [0, base + len(code)], "outside the copy")):
        _refused(partial(change, target, op, args), reason)


def _executed() -> None:
    root = TOOLS.parent
    selected = copy_replay._load(root, {})
    layout = selected.record["layouts"]["lower"]
    base = layout["loads"][2]["base"]
    code = copy_activation.padded(selected.body, base)
    sites = copy_returns._decode(code, base, selected.record["service_words"])
    analysis = copy_returns._analyze(sites, layout["public_abi_addresses"], copy_activation.STACK_BYTES)
    calls = layout["raw_replay"]["observed"]["calls"]
    run = partial(copy_returns._observe, analysis, base, code, {**layout, "calls": calls})
    path = root / "docs/implementation/retained-evidence/m71a-current-copy-replay-20261221/lower.log.gz"
    raw = gzip.decompress(path.read_bytes())
    result = run(raw)
    ensure(result["peak_live_rights"] > 1 and result["link_spills"] == result["link_reloads"]
           and result["executed_sites"] < len(analysis.reachable), "distinguish nested use and untaken paths")
    link = calls[0]["link"]["packed"]
    for marker, reason in ((b"W", "tagged spill"), (b"R", "tagged reload")):
        effect = next(line for line in raw.splitlines() if line.startswith(marker + b" ")
                      and line.endswith(f" 8 1 {link:016X}".encode()))
        _refused(partial(run, raw.replace(effect, effect.replace(b" 8 1 ", b" 8 0 "), 1)), reason)
        _refused(partial(run, raw.replace(effect, effect[:-1] + b"F", 1)), reason)
    resume = calls[0]["link"]["cursor"]
    control = raw.replace(f" {resume:016X} ".encode(), f" {resume + 4:016X} ".encode(), 1)
    _refused(partial(run, control), "continuation")
    _refused(partial(run, raw[:len(raw) // 2]), "incomplete")


def cases() -> list[Case]:
    return [Case("copy direct call graph, linear transfer, joins and exact frame limits", _static),
            Case("copy live tagged return rights through nested calls", _executed)]
