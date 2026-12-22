# SPDX-License-Identifier: Apache-2.0
"""Hold the call and graph fixed while changing one register, transfer or effect."""

import gzip
import json
from contextlib import redirect_stdout
from functools import partial
from io import StringIO
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos import composition_copy_handoff as handoff
from vos import copy_activation, copy_authority, copy_service, image
from vos.cli.capability_reachability import main


def _campaign() -> None:
    output = StringIO()
    with redirect_stdout(output):
        status = main(["--copy"])
    ensure(status == 0, output.getvalue()[:300])
    report = json.loads(output.getvalue())
    ensure(not report["production_admission"] and not report["machine_snapshot"], "wrong evidence boundary")
    calls = report["cases"]["success"]["calls"]
    ensure(tuple(call["entry"] for call in calls) == copy_activation.CALLS, "all three service calls")
    for call in calls:
        entry, peak = call["entry_state"], call["peak_state"]
        ensure(entry["tagged_slots"] == 0 and peak["tagged_slots"] > 0 and peak["paths"],
               "clean stack becomes a transitive authority source")
        ensure(entry["roots"]["c1"]["seal_state"] == "sentry" and call["outcome"] == "return"
               and entry["roots"]["c1"]["cursor"] == call["resume_pc"], "sealed return")
        ensure(call["capability_stores"] and call["capability_loads"], "executed spill and reload")
        ensure(0 < call["stack_displacement_bytes"] <= copy_activation.STACK_BYTES, "measured stack displacement")
    ensure("c17" in calls[1]["entry_state"]["roots"] and "c17" not in calls[2]["entry_state"]["roots"],
           "the submit signal must not survive into take")
    aborted, = report["cases"]["aborted"]["calls"]
    ensure(aborted["outcome"] == "trap" and aborted["stack_displacement_bytes"] is None and not aborted["public_effects"]
           and aborted["peak_state"]["tagged_slots"] == 1, "fault leaves only the trapped link spill")


def _controls() -> None:
    root = TOOLS.parent
    owner = root / handoff._CLEANUP
    cleanup, _ = product._retained_report(root, {}, handoff._CLEANUP, handoff._CLEANUP_SHA256)
    loads = image.read_fixed_loads(gzip.decompress(owner.with_name("success.elf.gz").read_bytes()))
    lines = gzip.decompress(owner.with_name("success.log.gz").read_bytes()).decode().splitlines()
    config = copy_service.configuration(root)
    check = partial(copy_authority._calls, loads, cleanup["public_entry_offsets"], config, fault=None)
    # Exercise semantic diagnostics below the independent receipt, caller and RAM checks.
    spill = "W 0000000080280FF0 8 1 6968007080000288"
    publish = "W 0000000080200000 1 0 01"
    load = "R 0000000080280FE8 8 1 51600150804012F8"
    for before, after, reason in (
            (spill, spill.replace("8 1 ", "8 0 "), "source register"),
            (load, load[:-1] + "C", "destination register"),
            (publish, "W 0000000080200001 1 0 01", "authorized access"),
            (publish, "", "memory effect"),
            (spill, spill + "\nX 30 1 107E414080281090", "outside the active")):
        index = lines.index(before)
        altered = [*lines[:index], *after.splitlines(), *lines[index + 1:]]
        _refused(partial(check, altered), reason)
    _, grants = activation._private_grants(loads.segments[1], loads.segments[2], cleanup["public_entry_offsets"])
    # The ring is a valid argument. It cannot replace the stack register.
    index = lines.index(spill)
    wrong_stack = [*lines[:index], f"X 2 1 {grants['ring'].bits():016X}", *lines[index:]]
    _refused(partial(check, wrong_stack), "left the granted stack")
    expected = copy_authority._expected(grants, config)
    submit = expected["vos_copy_submit"]
    submit[8], submit[9] = submit[9], submit[8]
    with patch.object(copy_authority, "_expected", return_value=expected):
        _refused(partial(check, lines), "sealed call effects")


def cases() -> list[Case]:
    return [Case("copy authority across private calls, nested spills and abort", _campaign),
            Case("copy effects, argument substitution and publication order", _controls)]
