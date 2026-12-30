# SPDX-License-Identifier: Apache-2.0
"""Inspect the [contained supervisor](../vos/roster_supervisor.py#export) in the signed snapshot."""

from copy import deepcopy
from dataclasses import replace
from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import (
    asm,
    authenticated_kernel_boot,
    boot_handoff,
    composition,
    dialect,
    encoding_sites,
    kernel_target,
    lifecycle_target,
    roster_rebuild,
    roster_supervisor,
    roster_target,
    scalar_wiring,
    supervisor_context,
    supervisor_manifest,
)


def _guards() -> None:
    root = TOOLS.parent
    report, payload = roster_rebuild.retained(root, {})
    layout = authenticated_kernel_boot._decode(payload)
    kernel, text, _, _ = layout.sections[:4]
    # Obtain the fixed data and adapter labels without needing the guest compiler.
    # The full rebuild checks every call target against the actual lowered functions.
    successor = roster_target._STORAGE_BASE
    source = roster_target._adapter("", "", boot_handoff.timer_windows(root),
        kernel_target.revocation_window(root, lifecycle_target.DATA_BASE),
        report["timer_account"]["padded_boundary_steps"], successor, layout.tohost)
    externals = {item.args[0]: kernel.addr for item in asm.Assembler(source).items if item.text == "call"}
    externals[supervisor_manifest.SYMBOL] = layout.manifest.addr
    program = asm.Assembler(source, text_base=kernel.addr, data_base=lifecycle_target.DATA_BASE,
                            externals=externals)
    (code, data), _, _ = program.assemble(record_sites=True)
    grant_sites = scalar_wiring.roster_sites(root, program, bytes(code.data), bytes(data.data), successor,
                                            boundary=report["timer_account"]["padded_boundary_steps"],
                                            tohost=layout.tohost)
    grants = [row for row in grant_sites if row["phase"] == "supervisor"]
    end = program.symbols["supervisor_failed"] + 8
    words = encoding_sites.inspect_text(text.data[:end - text.addr], text.addr, {})
    (reaction,) = (args[1] for op, args in words.values() if op == "cjal" and args[0] == 1)
    symbols = program.symbols | {"s_vos_join_react": reaction}
    ensure(roster_supervisor._adapter(text, symbols, grants) == end, "incorrect reaction boundary")
    # Every installed instruction in the adapter participates in the decision.
    for pc in words:
        offset = pc - text.addr
        altered = bytearray(text.data)
        altered[offset:offset + 4] = dialect.encode("ebreak", [], pc).to_bytes(4, "little")
        changed = replace(text, data=bytes(altered))
        _refuse(partial(roster_supervisor._adapter, changed, symbols, grants), "expected")
    _refuse(partial(roster_supervisor._adapter, text, symbols, grants[:-1]), "grant population")
    _refuse(partial(roster_supervisor._adapter, text, symbols, grants + grants[:1]), "grant population")
    for i, site in enumerate(grants):
        for field in ("base", "cursor", "length", "mask", "sealed"):
            corrupted = deepcopy(grants)
            corrupted[i][field] = not site[field] if field == "sealed" else int(site[field]) + 1
            reason = "sealing" if field == "sealed" else field
            if field == "cursor" and site["slot"] == "mepcc":
                reason = "first guard"
            _refuse(partial(roster_supervisor._adapter, text, symbols, corrupted), reason)
    redirected = symbols | {"s_vos_join_react": reaction + 4}
    _refuse(partial(roster_supervisor._adapter, text, redirected, grants), "cjal")


def _history() -> None:
    root = TOOLS.parent
    report, _ = roster_rebuild.retained(root, {})
    life = report["observations"]["lifecycle"]
    manifest = composition._manifest(composition.load(root))
    layout = supervisor_context.layout(root)
    poll = life["traps"][0]["pc"]
    bound = max(life["reaction_steps"])
    check = partial(roster_supervisor._observations, manifest=manifest, layout=layout, poll=poll, bound=bound)
    check(life)
    for field, reason in (("requests", "request differs"), ("acknowledgments", "acknowledgment")):
        for index, row in enumerate(life[field]):
            for column in range(len(row["words"])):
                if field == "acknowledgments" and column == layout["ACK_NOW"]:
                    continue
                changed = deepcopy(life)
                changed[field][index]["words"][column] ^= 1
                _refuse(partial(check, changed), reason)
    for name, reason in (("budget", "over-budget"), ("late", "idle loop"),
                         ("missing", "incomplete supervisor"), ("clock", "early restart")):
        changed = deepcopy(life)
        if name == "budget":
            changed["reaction_steps"][0] = bound + 1
        elif name == "late":
            changed["traps"][0]["pc"] += 8
        elif name == "missing":
            del changed["facts"]["supervisor_stores_confined"]
        else:
            changed["acknowledgments"][3]["words"][layout["ACK_NOW"]] = 0
        _refuse(partial(check, changed), reason)
    check(life)


def cases() -> list[Case]:
    return [Case("installed supervisor guards, grant operands and publication", _guards),
            Case("complete request and acknowledgment slots through the fresh restart", _history)]
