# SPDX-License-Identifier: Apache-2.0
"""Negative and positive controls for [signed copy replay](../admission/README.md#signed-copy-certificate-replay)."""

import tempfile
from dataclasses import replace
from functools import partial
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_tal_copy_adapters import coverage as batch_coverage
from tests.test_tal_copy_certificate import _BASE, _assemble
from tests.test_tal_copy_schedule import coverage, partial_coverage, restart_coverage
from vos import (
    copy_notification,
    copy_service,
    dialect,
    encoding_sites,
    roster_rebuild,
    tal_copy_checker,
    tal_copy_cost,
    tal_copy_origins,
    tal_copy_stack,
)
from vos import tal_copy_wire as wire


def _small() -> wire.Installation:
    code = _assemble("addi x10, x10, 1\nbne x10, x0, _start\nret")
    return wire.Installation(code, _BASE, (("_start", _BASE),), (("bump", 4),), 128,
                             "01" * 32, "02" * 32, "03" * 32, "04" * 32, "05" * 32, "06" * 32)


def _canonical() -> None:
    home = _small()
    raw = wire.produce(home)
    proof, plan = wire.decode(home, raw)
    ensure(wire.encode(home, proof, plan) == raw, "noncanonical round trip")
    result = wire.check(home, raw)
    ensure(result["entry_bounds"]["_start"]["instructions"] == 9, "lost loop cost")
    for end in range(len(raw)):
        _refused(partial(wire.check, home, raw[:end]), "")
    prefix = home.prefix()
    body = raw[len(prefix):]
    for replacement, reason in (
        (b"\x82\x00" + body[1:], "non-minimal"),
        (b"\x80" * 10 + body, "overflow"),
        (b"\xff" * 9 + b"\x02", "limit"),
        (b"\x01\x00" + body, "length"),
        (b"\x01\x01\x01\x01\xff", "unknown copy block"),
        (b"\x01\x01" + wire._number(1 << 32) + body, "limit"),
        (wire._number(wire._BLOCKS + 1), "limit"),
        (body + bytes(1), "trailing"),
        (bytes(wire.MAX_BYTES + 1), "byte limit"),
    ):
        _refused(partial(wire.check, home, prefix + replacement), reason)
    for n in (0, 1, 127, 128, 16383, 16384, (1 << 64) - 1):
        ensure(wire._Reader(wire._number(n), 0).number(n) == n, "numeral boundary")
    for bad in (-1, 1 << 64, True):
        _refused(partial(wire._number, bad), "unsigned")


def _claims() -> None:
    home = _small()
    raw = wire.produce(home)
    proof, plan = wire.decode(home, raw)
    first, last = proof.blocks
    for changed, reason in (
        (replace(first, incoming=first.incoming | {31}), "overclaimed"),
        (replace(first, outgoing=first.outgoing | {31}), "incorrect register"),
        (replace(first, targets=first.targets[::-1]), "wrong branch"),
    ):
        data = wire.encode(home, replace(proof, blocks=(changed, last)), plan)
        _refused(partial(wire.check, home, data), reason)
    bad = replace(plan, loops=(replace(plan.loops[0], visits=1),))
    _refused(partial(wire.check, home, wire.encode(home, proof, bad)), "obligation")
    # Even after rebinding a valid branch to different code, the checked
    # successor list must match the words at the new installation.
    changed_home = replace(home, text=_assemble("addi x10, x10, 1\nbne x10, x0, done\ndone:\nret"))
    coherent = changed_home.prefix() + raw[len(home.prefix()):]
    _refused(partial(wire.check, changed_home, coherent), "wrong branch")


def _signed() -> None:
    root = TOOLS.parent
    record = roster_rebuild.export_copy(root)
    result = wire.replay(root, record, None)
    raw = bytes.fromhex(result.pop("certificate_hex"))
    home = wire.installation(root, record)
    ensure(not result["production_admission"] and not result["qualified_wcet"]
           and not result["tal_metatheory_proved"], "trial scope changed")
    ensure(set(result["entry_bounds"]) == set(record["entries"])
           and result["routines_and_entries"] > len(record["entries"]), "missing routine bounds")
    ensure(result["entry_bounds"]["_start"]["instructions"] ==
           result["entry_bounds"]["vos_copy_init_generation"]["instructions"] + 1,
           "entry prefix omitted")
    flow = result["payload_flow"]
    coverage(result["synthetic_sc_schedules"])
    batch_coverage(result["synthetic_batch_schedules"])
    config = copy_service.configuration(root)
    stage, = (row for row in result["loops"] if row["routine"] == "vos_copy_stage")
    ensure(result["staging_induction"] == {
        "bits": 64, "start": 0, "step": 1, "limit": config.maximum,
        "body_iterations": config.maximum, "header_visits": stage["header_visit_limit"],
        "last_index": config.maximum - 1,
    } and stage["header_visit_limit"] == config.maximum + 1, "staging cost and byte bound disagree")
    partial_coverage(result["synthetic_partial_windows"], config.capacity)
    device = copy_notification.layout(root)
    ensure(result["adapter_limits"] == {"batch": config.batch, "generation": config.generation,
                                         "interrupt_identities": device[2]}, "unbound adapter limits")
    restart_coverage(result["synthetic_restart_cuts"], result["synthetic_take_cuts"])
    origins = result["argument_origins"]
    aliases = result["stack_aliases"]
    ensure(aliases["blocks"] < result["stack_alias_bytes"]
           and aliases["edges"] >= aliases["blocks"] and aliases["indirect_sites"] > 0
           and aliases["contexts"] > aliases["sites"] > 0
           and aliases["stack_bytes"] <= result["stack_grant_bytes"], "missing stack alias check")
    states = sum(row["blocks"] for row in origins.values())
    ensure(states < result["argument_bytes"] < len(raw) == result["certificate_bytes"] <= wire.MAX_BYTES,
           "missing argument states or incorrect wire size")
    ensure(all(row["edges"] >= row["blocks"] - 1 and row["contexts"] >= row["sites"]
               for row in origins.values()), "incomplete contextual paths")
    ensure(origins.keys() == record["entries"].keys() and
           origins["_start"]["sites"] == origins["vos_copy_init_generation"]["sites"] + 1,
           "argument analysis omitted entries or the installed prefix")
    ensure(origins["vos_copy_submit_batch"]["branches"] > origins["vos_copy_submit"]["branches"] > 0,
           "expected both the batch and nested submission paths")
    ensure({key for key, row in origins.items() if row["bounded_staging_contexts"]} ==
           {"vos_copy_submit", "vos_copy_take", "vos_copy_submit_batch"}, "missing staging length checks")
    ensure(not flow["all_paths_checked"] and list(flow["calls"]) == [
        row["entry"] for row in record["observed_calls"]], "incomplete or overstated payload trial")
    slots = flow["synthetic_slot_cases"]
    ensure(set(slots) == {"vos_copy_submit", "vos_copy_take"}
           and all(row["accepted"] and row["refused"] for row in slots.values()),
           "missing synthetic slot acceptance or refusal")
    for row in record["observed_calls"]:
        observed = flow["calls"][row["entry"]]
        entry = "_start" if row["entry"] == "vos_copy_init_generation" else row["entry"]
        ensure(0 < observed["instructions"] <= result["entry_bounds"][entry]["instructions"]
               and observed["stack_bytes"] == row["stack_displacement_bytes"]
               and observed["external_writes"] > 0, "missing or unbounded replay")
        ensure(result["entry_bounds"][row["entry"]]["stack_bytes"] >= row["stack_displacement_bytes"],
               "observed displacement exceeds conditional stack bound")
    tables = raw[:-result["argument_bytes"]]
    structural = tables[:-result["stack_alias_bytes"]]
    ensure("staging_induction" not in wire.check(home, structural),
           "structural certificate alone discharged the public length invariant")
    proof, plan = wire.decode(home, structural)
    loops = tuple(replace(loop, visits=loop.visits - 1) if loop.header == stage["header"] else loop
                  for loop in plan.loops)
    short = wire.encode(home, proof, replace(plan, loops=loops)) + raw[len(structural):]
    with tempfile.TemporaryDirectory(prefix="copy-wire-") as work:
        saved = Path(work) / "proof"
        saved.write_bytes(raw)
        with patch.object(copy_notification, "layout", return_value=(device[0] + 8, *device[1:])):
            _refused(partial(wire.replay, root, record, saved), "installation binding")
        with (patch.object(tal_copy_checker, "produce", side_effect=AssertionError),
              patch.object(tal_copy_cost, "propose", side_effect=AssertionError),
              patch.object(tal_copy_origins, "_join", side_effect=AssertionError),
              patch.object(tal_copy_origins, "_changes", side_effect=AssertionError),
              patch.object(tal_copy_stack, "_meet", side_effect=AssertionError),
              patch.object(tal_copy_stack, "_changes", side_effect=AssertionError),
              patch.object(encoding_sites, "inspect_text", side_effect=AssertionError),
              patch.object(dialect, "TABLE", {})):
            with (patch.object(tal_copy_origins, "_step", wraps=tal_copy_origins._step) as step,
                  patch.object(tal_copy_stack, "_step", wraps=tal_copy_stack._step) as stack_step):
                ensure(wire.replay(root, record, saved) == result, "replay differs from producer verdict")
                ensure(step.call_count == sum(row["contexts"] for row in origins.values()),
                       "detached reader revisited a block")
                ensure(stack_step.call_count == aliases["contexts"], "detached reader revisited a stack context")
            structure = record["installed_copy_structure"]
            changed = {**record, "installed_copy_structure": {**structure, "entries": {}}}
            _refused(partial(wire.replay, root, changed, saved), "argument coverage")
            for key in ("capability_loads", "capability_stores", "stack_displacement_bytes"):
                first, *rest = record["observed_calls"]
                changed = {**record, "observed_calls": [{**first, key: first[key] + 1}, *rest]}
                _refused(partial(wire.replay, root, changed, saved), "symbolic replay disagrees")
            ensure(raw[len(tables)] == 0, "unexpected projection at installed entry jump")
            remaining = raw[len(tables) + 1:]
            for data, reason in (
                (short, "trip obligation"),
                (raw[:7] + b"\x01" + raw[8:], "version"),
                (raw[:7] + b"\x02" + raw[8:], "version"),
                (structural, "truncated"),
                (structural + b"\x01\x0f", "invalid or unordered stack change"),
                (structural + b"\x02\x0e\x0e", "invalid or unordered stack change"),
                (structural + b"\x01\x0d", "only an integer"),
                (structural + b"\x01\x0c", "unknown initialized stack byte"),
                (structural + b"\x01\x80\x00", "non-minimal"),
                (structural + bytes(aliases["blocks"]), ": unjustified stack state"),
                (raw[:-1], "truncated"),
                (tables, "truncated"),
                (raw + b"\x00", "trailing copy argument"),
                (tables + b"\x80\x00", "non-minimal"),
                (tables + b"\x01\x05", "invalid argument widening"),
                (tables + b"\x02\x02\x02", "unordered argument location"),
                (tables + b"\x01\x3e", "unknown or unordered"),
                (tables + b"\x01\x02" + remaining, "missing or incompatible"),
                # Keep every first incoming fact, even at the next loop iteration.
                (tables + bytes(states), ": unjustified argument state"),
            ):
                saved.write_bytes(data)
                _refused(partial(wire.replay, root, record, saved), reason)
        saved.write_bytes(bytes(wire.MAX_BYTES + 8))
        _refused(partial(wire.replay, root, record, saved), "byte limit")
    for alternate in (
        replace(home, text=home.text[:-4]), replace(home, base=home.base + 4),
        replace(home, entries=home.entries[:-1]), replace(home, initializer="00" * 32),
        replace(home, tables="00" * 32), replace(home, wiring="00" * 32),
        replace(home, decoder="00" * 32), replace(home, profile="00" * 32),
        replace(home, stack_limit=home.stack_limit + 1), replace(home, obligations=home.obligations[:-1]),
    ):
        _refused(partial(wire.check, alternate, raw), "binding")
    _refused(partial(wire.check, home, b"!" + raw[1:]), "version")


def cases() -> list[Case]:
    return [Case("canonical numerals, all truncations and size limits", _canonical),
            Case("rebound branches, registers and trip substitutions", _claims),
            Case("signed installed copy, detached replay and all eight binding categories", _signed)]
