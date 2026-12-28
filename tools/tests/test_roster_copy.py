# SPDX-License-Identifier: Apache-2.0
"""Check the [installed copy grants](../vos/roster_copy.py#inspect) below the payload digest."""

from copy import deepcopy
from dataclasses import replace
from functools import partial
from typing import Any

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import authenticated_kernel_boot as handoff
from vos import (
    copy_activation,
    copy_service,
    dialect,
    encoding_sites,
    image,
    roster_copy,
    roster_rebuild,
)


def _grants() -> None:
    root = TOOLS.parent
    report, blob = roster_rebuild.retained(root, {})
    layout = handoff._decode(blob)
    homes = {s.name: s for s in layout.sections}
    switch, user, data = (homes[name] for name in (".copy.switcher", ".copy.client", ".copy.data"))
    observations = report["observations"]["copy"]
    exports = {name.removeprefix("copy-service."): pc for name, (section, pc) in layout.symbols.items()
               if section == ".text.copy-service"}
    config = copy_service.configuration(root)

    def check(changed: image.FixedSection, *, observed: dict[str, Any] = observations,
              entries: dict[str, int] = exports) -> dict[str, Any]:
        sections = tuple(changed if s.name == changed.name else s for s in layout.sections)
        return roster_copy.inspect(sections, entries, layout.tohost, config, observed)

    def mutate(section: image.FixedSection, pc: int, op: str, *args: int) -> image.FixedSection:
        offset = pc - section.addr
        ensure(0 <= offset <= len(section.data) - 4, "mutation outside section")
        code = bytearray(section.data)
        code[offset:offset + 4] = dialect.encode(op, list(args), pc).to_bytes(4, "little")
        ensure(code != section.data, "unchanged copy control")
        return replace(section, data=bytes(code))

    result = check(switch)
    grants = result["grants"]
    ensure(len({s["pc"] for s in grants}) == len(grants), "ambiguous grant sites")
    ensure([s["role"] for s in grants if s["slot"].startswith("client+")] == [
        "ring", "payload", "destination", "signal", "length", "request", "done", "edge_0", "edge_1", "edge_2"],
        "unexpected client authority")
    # Every sealed target and every data mask, including authority unused on success.
    for site in grants:
        pc = site["pc"]
        if site["mask"] in (0x102, 0x9cb) and site["role"] != "client":
            damaged = mutate(switch, pc, "cmove", 7, 7)
            reason = "csealentry"
        else:
            damaged = mutate(switch, pc, "candperm", 7, 4, 5)
            reason = "candperm"
        _refused(partial(check, damaged), reason)

    words = encoding_sites.inspect_text(switch.data, switch.addr, {})
    payload = next(s for s in grants if s["role"] == "payload")
    widened = mutate(switch, payload["pc"] - 4, "addiw", 5, 0, 6)
    _refused(partial(check, widened), "payload mask")
    for index, edge in enumerate(result["edges"]):
        ensure(edge["entry"] == copy_activation.CALLS[index], "incorrect call order")
        pc = edge["call"]
        # A skipped return check or extra surviving register must fail even on a normal run.
        _refused(partial(check, mutate(switch, pc, "cjalr", 1, 2, 0)), "cjalr")
        _refused(partial(check, mutate(switch, pc - 4, "cclear", 1, 0)), "cclear")
        _refused(partial(check, mutate(switch, pc + 8, "ld", 7, 8, 31)), "expected ('ld'")
        _refused(partial(check, mutate(user, edge["client_resume"] - 4, "cjalr", 0, 5, 0)), "cjalr")
        changed = deepcopy(observations)
        changed["calls"][index]["entry_state"]["roots"]["c2"]["bounds"][1] += 8
        _refused(partial(check, switch, observed=changed), "entry_state")
        changed = deepcopy(observations)
        changed["calls"][index]["public_effects"].pop()
        _refused(partial(check, switch, observed=changed), "public_effects")
    for name in copy_activation.CALLS[1:]:
        _refused(partial(check, switch, entries=exports | {name: exports[name] + 4}), "cursor")
    _refused(partial(check, mutate(switch, result["trap"], "addiw", 10, 0, 0)), "trap expected")
    for pc, (op, args) in words.items():
        if op == "sc" and args[0] == 0:
            _refused(partial(check, mutate(switch, pc, "sc", 1, *args[1:])), "expected ('sc'")
    _refused(partial(check, replace(data, data=data.data[:-1] + b"\x01")), "initializer")
    _refused(partial(check, replace(data, writable=False)), "regions")
    _refused(partial(check, replace(switch, data=switch.data + bytes.fromhex("73001000"))), "extent")
    ensure(check(switch) == result, "grant result changed across refusal controls")


def cases() -> list[Case]:
    return [Case("signed copy grants, import checks, entry authority and terminal cleanup", _grants)]
