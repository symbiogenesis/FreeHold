# SPDX-License-Identifier: Apache-2.0
"""Exercise the bounded Q49b walk and its incomplete-state controls."""

import json
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from itertools import permutations, product
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, cast

from tests.harness import Case, ensure
from vos.capability_reachability import Excess, Holding, Interval, Witness, compare, query_range
from vos.cli.capability_reachability import main

if TYPE_CHECKING:
    from vos.capability_reachability import Comparison
    from vos.jsonc import Json

COMPOSITION = Path(__file__).parent / "fixtures" / "capability-reachability" / "composition.json"
SNAPSHOT = COMPOSITION.with_name("snapshot.json")
LOAD: list[Json] = ["read", "load-capability"]


def _document(path: Path) -> dict[str, Json]:
    return cast("dict[str, Json]", json.loads(path.read_bytes()))


def _obj(value: Json) -> dict[str, Json]:
    if isinstance(value, dict):
        return value
    raise TypeError("fixture does not contain an object here")


def _arr(value: Json) -> list[Json]:
    if isinstance(value, list):
        return value
    raise TypeError("fixture does not contain an array here")


def _encode(obj: dict[str, Json]) -> bytes:
    return (json.dumps(obj, indent=2) + "\n").encode()


def _bound(plan: dict[str, Json], snapshot: dict[str, Json]) -> tuple[bytes, bytes]:
    composition = _encode(plan)
    snapshot["composition_sha256"] = sha256(composition).hexdigest()
    return composition, _encode(snapshot)


def _compare(plan: dict[str, Json], snapshot: dict[str, Json]) -> Comparison:
    return compare(*_bound(plan, snapshot))


def _refused(plan: dict[str, Json], snapshot: dict[str, Json], reason: str) -> None:
    try:
        _compare(plan, snapshot)
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason!r}, got {exc}")
        return
    raise AssertionError(f"unexpectedly accepted input missing {reason}")


def _bounded_fixture() -> None:
    composition = COMPOSITION.read_bytes()
    snapshot = SNAPSHOT.read_bytes()
    result = compare(composition, snapshot)
    ensure(result.composition_sha256 == sha256(composition).hexdigest(), "wrong composition identity")
    ensure(result.snapshot_sha256 == sha256(snapshot).hexdigest(), "wrong snapshot identity")
    ensure(result.facts == "synthetic", "missing evidence scope")
    ensure(result.root_roster == ("arg", "device", "integer", "read-only", "sentry"), "root roster")
    ensure(result.excess == (Excess((128, 136), "write", ("arg", 64)),), "missing exact write path")
    ensure(Interval((136, 144), ("read", "write")) in result.observed, "authority interval was lost")
    ensure(result.surviving_holders == (), "filtered saved root or noninterfering device blocked handoff")
    views = [item for item in result.reachable if item.capability.bounds == (128, 144)]
    ensure(len(views) == 2, "lost a distinct effective reading of the same cell")
    ensure(views[0].path == ("arg", 64) and views[1].path == ("read-only", 64),
           "did not preserve each originating root")
    ensure("global" in views[0].capability.permissions and "global" not in views[1].capability.permissions,
           "load-global attenuation did not affect the effective state")
    ensure("store-capability" in views[0].capability.permissions
           and "store-capability" not in views[1].capability.permissions, "store authority leaked")
    ensure(len(result.reachable) == 6, "cycle grew the state set or dead capabilities became roots")
    ensure(tuple(item.path for item in result.sentries) == (("sentry",),), "lost opaque callable endpoint")
    ensure(result.opaque_device_intervals == ((512, 520),), "device interval was not kept opaque")
    ensure(not any(row.bounds[0] in {192, 256, 1024} for row in result.observed),
           "revoked, sealed or untagged value contributed authority")


def _attenuation_and_shortest_witness() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    roots = _obj(snap["roots"])
    _obj(roots["arg"])["permissions"] = LOAD
    ensure(not _compare(plan, snap).excess, "read-only root leaked descendant store authority")
    _obj(roots["arg"])["permissions"] = ["read"]
    ensure(not _compare(plan, snap).excess, "data-only read produced a capability")
    _obj(roots["arg"])["permissions"] = ["read", "load-mutable", "load-global", "load-capability"]
    _arr(plan["roots"]).append("direct")
    roots["direct"] = {"bounds": [128, 144], "cursor": 136, "tag": True,
                       "permissions": ["read", "write"], "seal_state": "unsealed"}
    ensure(_compare(plan, snap).excess == (Excess((128, 136), "write", ("direct",)),),
           "shortest witness did not select the direct root")
    _obj(roots["arg"])["bounds"] = [65, 80]
    del roots["direct"]
    _arr(plan["roots"]).remove("direct")
    ensure(not _compare(plan, snap).excess, "a partial leading granule was followed")


def _revocation_uses_loaded_base() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    bits = _arr(snap["revoked"])
    _obj(bits[1])["value"] = True
    result = _compare(plan, snap)
    ensure(not result.excess, "revoked loaded base retained write authority")
    ensure(Interval((64, 80), ("read",)) in result.observed, "resident roots were revalidated")
    _obj(bits[1])["value"] = False
    _obj(bits[0])["value"] = True
    ensure(_compare(plan, snap).excess == (Excess((128, 136), "write", ("arg", 64)),),
           "used the storage address instead of the loaded base")


def _competing_indirect_paths() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    cells = _arr(snap["granules"])
    _obj(cells[1])["value"] = _obj(cells[0])["value"]
    _obj(cells[0])["value"] = {
        "bounds": [72, 80], "cursor": 72, "tag": True, "seal_state": "unsealed",
        "permissions": [*LOAD, "load-global", "load-mutable"],
    }
    _arr(snap["revoked"]).append({"address": 72, "value": False})
    roots = _obj(snap["roots"])
    _obj(roots["read-only"])["tag"] = False
    ensure(_compare(plan, snap).excess == (Excess((128, 136), "write", ("arg", 72)),),
           "earlier alias hid the shorter indirect witness")
    _obj(roots["arg"])["bounds"] = [64, 72]
    ensure(_compare(plan, snap).excess == (Excess((128, 136), "write", ("arg", 64, 72)),),
           "narrowing the root did not expose the longer remaining route")


def _effective_rights() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    _obj(_arr(plan["allowed"])[0])["permissions"] = LOAD
    _refused(plan, snap, "unknown or duplicate permission")
    plan["schema"] = "q49b-synthetic-composition-v2"
    plan["allowed"] = [
        {"bounds": [64, 80], "permissions": [*LOAD, "global", "load-global", "load-mutable"]},
        {"bounds": [128, 144], "permissions": [*LOAD, "global", "write"]},
        {"bounds": [512, 520], "permissions": LOAD},
    ]
    child = _obj(_obj(_arr(snap["granules"])[0])["value"])
    _arr(child["permissions"]).remove("store-capability")
    baseline = _compare(plan, snap)
    ensure(not baseline.excess, "allowed data store was refused")
    _arr(child["permissions"]).append("store-capability")
    result = _compare(plan, snap)
    ensure(result.excess == (Excess((128, 144), "store-capability", ("arg", 64)),),
           "the same writable bytes hid a capability store")
    ensure(tuple(Interval(row.bounds, tuple(p for p in row.permissions if p != "store-capability"))
                 for row in result.observed) == baseline.observed, "other observed rights changed")
    _obj(_obj(snap["roots"])["arg"])["permissions"] = LOAD
    ensure(not _compare(plan, snap).excess, "attenuated store authority counted as reachable")


def _incomplete_states() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    _refused({**plan, "schema": "other"}, snap, "composition schema")
    _refused(plan, {**snap, "schema": "other"}, "snapshot schema")
    roots = _obj(snap["roots"])
    root = roots.pop("arg")
    _refused(plan, snap, "root roster")
    roots["arg"] = root
    cells = _arr(snap["granules"])
    cell = cells.pop()
    _refused(plan, snap, "captured granules")
    cells.append(cell)
    _obj(roots["arg"])["bounds"] = [64, 88]
    _refused(plan, snap, "missing readable granule")
    _obj(roots["arg"])["bounds"] = [64, 80]
    _arr(snap["revoked"]).pop(1)
    _refused(plan, snap, "missing revocation value")
    plan["ram"] = [[1024, 1024 + 65 * 8]]
    _refused(plan, snap, "readable RAM exceeds")
    plan["roots"] = [f"r{index}" for index in range(9)]
    _refused(plan, snap, "root roster must contain at most 8")
    try:
        compare(COMPOSITION.read_bytes() + b" ", SNAPSHOT.read_bytes())
    except ValueError as exc:
        ensure("does not bind" in str(exc), "changed composition lost identity refusal")
    else:
        raise AssertionError("snapshot accepted against changed composition bytes")


def _handoff_controls() -> None:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    holders = _obj(snap["handoff"])
    cpu = _obj(_obj(holders["cpu"])["authority"])
    irq = _obj(holders["irq-save"])
    dma = _obj(holders["dma"])
    cpu["tag"] = True
    ensure(_compare(plan, snap).surviving_holders == ("cpu",),
           "bitmap publication revalidated a surviving live CPU root")
    cpu["tag"] = False
    irq["filtered_restore"] = False
    ensure(_compare(plan, snap).surviving_holders == ("irq-save",), "raw interrupt restore was ignored")
    irq["filtered_restore"] = True
    dma["in_flight"] = [192, 200]
    ensure(_compare(plan, snap).surviving_holders == ("dma",), "accepted device write was ignored")
    dma["in_flight"] = None
    dma["authority"] = {**cpu, "tag": True}
    ensure(_compare(plan, snap).surviving_holders == ("dma",), "usable device window was ignored")
    dma["in_flight"] = True
    _refused(plan, snap, "interval")
    del holders["irq-save"]
    _refused(plan, snap, "incomplete handoff holder roster")


def _roster() -> tuple[dict[str, Json], dict[str, Json]]:
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    plan["schema"] = "q49b-synthetic-roster-v1"
    snap["schema"] = "q49b-synthetic-stop-v1"
    del plan["principal"], plan["roots"], plan["allowed"], snap["principal"]
    roots = _obj(snap["roots"])
    plan["principals"] = {
        "reader": {"roots": ["arg", "sentry"], "allowed": [
            {"bounds": [128, 144], "permissions": LOAD},
            {"bounds": [136, 144], "permissions": ["write"]},
        ]},
        "next": {"roots": ["local"], "allowed": [
            {"bounds": [132, 140], "permissions": ["read", "write"]},
        ]},
    }
    snap["roots"] = {
        "reader": {"arg": roots["arg"], "sentry": roots["sentry"]},
        "next": {"local": {"bounds": [132, 140], "cursor": 132, "tag": True,
                           "permissions": ["read"], "seal_state": "unsealed"}},
    }
    return plan, snap


def _range_query() -> None:
    plan, snap = _roster()
    result = query_range(*_bound(plan, snap), (130, 145))
    ensure([row.bounds for row in result.intervals] == [
        (130, 132), (132, 136), (136, 140), (140, 144), (144, 145),
    ], "failed to partition on either principal, policy, or end of authority")
    ensure(not result.intervals[-1].holdings, "half-open range included the last byte")
    for start, excess in ((1, True), (2, False)):
        rows = result.intervals[start].holdings
        ensure(Holding("next", "read", "held", Witness(("local",), False), None) in rows,
               "missing overlapping holder")
        ensure(Holding("reader", "write", "held", Witness(("arg", 64), excess), None) in rows,
               "wrong witness or authorization across policy boundary")
    ensure(not query_range(*_bound(plan, snap), (256, 264)).intervals[0].holdings,
           "callable sentry counted as direct access")
    _obj(_obj(_obj(snap["roots"])["reader"])["sentry"]).update({
        "bounds": [128, 144], "cursor": 128, "seal_state": "unsealed", "permissions": ["read"],
    })
    first = query_range(*_bound(plan, snap), (128, 129)).intervals[0]
    ensure(Holding("reader", "read", "held", Witness(("sentry",), False), None) in first.holdings,
           "longer path won over a direct allowed root")


def _range_changes() -> None:
    plan, snap = _roster()
    before = _bound(plan, snap)
    roots = _obj(snap["roots"])
    _obj(_obj(roots["reader"])["arg"])["permissions"] = LOAD
    _obj(_obj(roots["next"])["local"])["permissions"] = ["read", "write"]
    after = _bound(plan, snap)
    result = query_range(*before, (136, 140), after=after)
    held = result.intervals[0].holdings
    ensure(Holding("next", "write", "gained", None, Witness(("local",), False)) in held,
           "reassignment of write on the same bytes hidden by the union of holders")
    ensure(Holding("reader", "write", "lost", Witness(("arg", 64), False), None) in held,
           "attenuation did not expose write loss")
    ensure(Holding("reader", "store-capability", "lost", Witness(("arg", 64), True), None) in held,
           "lost store-capability absent from the diff")
    ensure(result.excess and result.after is not None and
           result.after.snapshot_sha256 == sha256(after[1]).hexdigest(), "missing prior excess or second identity")
    _obj(_arr(snap["revoked"])[1])["value"] = True
    held = query_range(*after, (136, 140), after=_bound(plan, snap)).intervals[0].holdings
    ensure({(h.principal, h.permission, h.change) for h in held} == {
        ("reader", "read", "lost"), ("reader", "load-capability", "lost"),
        ("next", "read", "retained"), ("next", "write", "retained"),
    }, "loaded-base revocation crossed into a resident root")


def _range_partition_oracle() -> None:
    # Independently enumerate the byte effects of changing one resident root.
    plan, snap = _roster()
    _obj(_arr(snap["revoked"])[1])["value"] = True
    local = _obj(_obj(_obj(snap["roots"])["next"])["local"])
    before = _bound(plan, snap)
    for low, length, writable in product(range(130, 143, 3), range(0, 12, 2), (True, False)):
        local.update({"bounds": [low, low + length], "permissions": ["write"] if writable else ["read"]})
        changed = query_range(*before, (131, 143), after=_bound(plan, snap))
        seen = []
        for row in changed.intervals:
            for byte in range(*row.bounds):
                seen.append(byte)
                old = {"read"} if 132 <= byte < 140 else set()
                new = {"write" if writable else "read"} if low <= byte < low + length else set()
                expected = {(p, "retained" if p in old & new else "lost" if p in old else "gained")
                            for p in old | new}
                ensure({(h.permission, h.change) for h in row.holdings} == expected,
                       f"wrong permission transition on byte {byte}")
                ensure(all(h.after is None or h.after.excess == (byte not in range(132, 140))
                           for h in row.holdings), "wrong classification on changed interval")
        ensure(seen == list(range(131, 143)), "overlapping or missing intervals")


def _range_refusals() -> None:
    plan, snap = _roster()
    before = _bound(plan, snap)

    def refused(reason: str, bounds: tuple[int, int] = (128, 144)) -> None:
        try:
            query_range(*before, bounds, after=_bound(plan, snap))
        except ValueError as exc:
            ensure(reason in str(exc), f"expected {reason!r}, got {exc}")
            return
        raise AssertionError(f"unexpectedly accepted {reason}")

    refused("interval end", (128, 128))
    plan["address_bits"] = 35
    refused("address width")
    plan["address_bits"] = 36
    cells = _arr(snap["granules"])
    cells.append({"address": 64, "value": _obj(cells[2])["value"]})
    refused("duplicate captured granule")
    cells.pop()
    bits = _arr(snap["revoked"])
    bits.append({"address": 128, "value": True})
    refused("duplicate revocation bit")
    bits.pop()
    roots = _obj(snap["roots"])
    del _obj(roots["next"])["local"]
    refused("root roster")
    del roots["next"]
    refused("principal roster")
    del _obj(plan["principals"])["next"]
    refused("rosters differ")


def _run(composition: Path, snapshot: Path, *args: str) -> tuple[int, dict[str, Json]]:
    output = StringIO()
    with redirect_stdout(output):
        status = main([str(composition), str(snapshot), *args])
    return status, cast("dict[str, Json]", json.loads(output.getvalue()))


def _range_cli() -> None:
    status, report = _run(COMPOSITION, SNAPSHOT, "--range", "0x88", "144")
    ensure(status == 0 and report["bounds"] == [136, 144] and
           report["checked_permissions"] == ["execute", "read", "write"], "v1 query leaked other excess")
    plan, snap = _roster()
    with TemporaryDirectory(prefix="q49b-range-") as temp_dir:
        first = Path(temp_dir) / "roster.json"
        second = first.with_name("stop.json")
        composition, snapshot = _bound(plan, snap)
        first.write_bytes(composition)
        second.write_bytes(snapshot)
        args = ("--range", "128", "144", "--after", str(first), str(second))
        status, report = _run(first, second, *args)
        ensure(status == 1 and report["verdict"] == "excess-authority", "missed range excess")
        del _obj(snap["roots"])["reader"]
        incomplete = first.with_name("missing.json")
        incomplete.write_bytes(_encode(snap))
        status, report = _run(first, second, *args[:-1], str(incomplete))
        ensure(status == 1 and report["verdict"] == "incomplete" and "intervals" not in report,
               "omitted principal was treated as a loss")


def _slots() -> tuple[dict[str, Json], dict[str, Json]]:
    plan, snap = _roster()
    first: dict[str, Json] = {"bounds": [128, 144], "cursor": 128, "tag": True,
                              "permissions": ["read"], "seal_state": "unsealed"}
    second: dict[str, Json] = first | {"cursor": 136}
    table: dict[str, Json] = first | {"bounds": [64, 80], "cursor": 64, "permissions": LOAD}
    slot_roots: dict[str, Json] = {"reader": {"table": table},
                                   "next": {"left": first, "right": second, "spare": None}}
    cells: list[Json] = [{"address": 64, "value": first}, {"address": 72, "value": second}]
    plan["schema"] = "q49b-synthetic-roster-v2"
    plan["ram"] = [[64, 80]]
    plan["principals"] = {
        "reader": {"roots": ["table"], "allowed": [{"bounds": [64, 80], "permissions": LOAD},
                                                     {"bounds": [128, 144], "permissions": ["read"]}]},
        "next": {"roots": ["left", "right", "spare"], "allowed": [
            {"bounds": [128, 144], "permissions": ["read"]}]},
    }
    plan["slots"] = {"roots": slot_roots, "granules": cells}
    snap["roots"] = deepcopy(slot_roots)
    _obj(_obj(snap["roots"])["next"])["spare"] = first | {"tag": False}
    snap["granules"] = deepcopy(cells)
    return plan, snap


def _slot_permutations() -> None:
    plan, snap = _slots()
    before = _bound(plan, snap)
    registers = _obj(_obj(snap["roots"])["next"])
    cells = _arr(snap["granules"])
    names = tuple(registers)
    values = tuple(registers.values())
    # Each permutation preserves the union of rights on every byte.
    for roots, ram in product(permutations(range(3)), permutations(range(2))):
        for name, source in zip(names, roots, strict=True):
            registers[name] = values[source]
        for cell, source in zip(cells, ram, strict=True):
            _obj(cell)["value"] = values[source]
        report = query_range(*before, (128, 144), after=_bound(plan, snap))
        ensure(not report.excess and {(h.principal, h.permission, h.change) for h in report.intervals[0].holdings}
               == {("next", "read", "retained"), ("reader", "read", "retained")},
               "permuting equivalent slots changed the union")
        if report.before.slots is None or report.after is None or report.after.slots is None:
            raise AssertionError("missing slot coverage")
        ensure(not report.before.slots.mismatches, "initial slot mismatch")
        expected: set[tuple[str | None, str | int]] = {
            ("next", names[i]) for i, source in enumerate(roots) if i != source}
        expected.update((None, 64 + 8 * i) for i, source in enumerate(ram) if i != source)
        found = report.after.slots.mismatches
        ensure({(m.principal, m.slot) for m in found} == expected and len(found) == len(expected),
               f"lost a slot permutation: {roots}, {ram}")


def _slot_retirement() -> None:
    plan, snap = _slots()
    before = _bound(plan, snap)
    # A revoked memory cell still stores a tag. The reader cannot hide a
    # raw grant change behind the effective load filter or another alias.
    _obj(_arr(snap["revoked"])[1])["value"] = True
    grant = _obj(_obj(_arr(snap["granules"])[0])["value"])
    original = grant.copy()
    changes: list[dict[str, Json]] = [{"tag": False}, {"cursor": 129}, {"bounds": [128, 145]},
                                      {"permissions": ["read", "write"]}, {"seal_state": "sentry"}]
    for change in changes:
        grant.update(original)
        grant.update(change)
        report = query_range(*before, (128, 144), after=_bound(plan, snap))
        if report.after is None or report.after.slots is None:
            raise AssertionError("missing second slot check")
        mismatch, = report.after.slots.mismatches
        ensure(mismatch.principal is None and mismatch.slot == 64 and mismatch.expected is not None
               and (mismatch.observed is None) == ("tag" in change), "incorrect memory slot discrepancy")
        ensure(not report.excess and {(h.principal, h.change) for h in report.intervals[0].holdings}
               == {("reader", "lost"), ("next", "retained")}, "filter changed unrelated holdings")
    grant.update(original)
    _obj(_obj(_obj(snap["roots"])["next"])["left"])["tag"] = False
    _obj(_obj(_obj(plan["slots"])["roots"])["next"])["left"] = None
    report = query_range(*before, (128, 144), after=_bound(plan, snap))
    ensure(report.after is not None and report.after.slots is not None and not report.after.slots.mismatches,
           "properly retired root failed the second policy")


def _slot_refusals() -> None:
    plan, snap = _slots()
    before = _bound(plan, snap)

    def refused(reason: str) -> None:
        try:
            query_range(*before, (128, 144), after=_bound(plan, snap))
        except ValueError as exc:
            ensure(reason in str(exc), f"expected {reason!r}, got {exc}")
            return
        raise AssertionError(f"unexpectedly accepted {reason}")

    required = _obj(plan["slots"])
    cells = _arr(required["granules"])
    cells.append(cells[0])
    refused("duplicate expected slot")
    cells.pop()
    cell = cells.pop()
    refused("slot expectations")
    cells.append(cell)
    expected = _obj(_obj(required["roots"])["next"])
    expected["spare"] = _obj(_obj(snap["roots"])["next"])["spare"]
    refused("vacant slot")
    del expected["spare"]
    refused("exactly these fields")
    del _obj(_obj(snap["roots"])["next"])["spare"]
    _arr(_obj(_obj(plan["principals"])["next"])["roots"]).remove("spare")
    refused("coverage differs")
    plan, snap = _slots()
    plan["handoff"] = snap["handoff"] = None
    refused("coverage differs")
    plan, snap = _slots()
    plan["device"] = []
    refused("coverage differs")
    plan, snap = _slots()
    del plan["slots"]
    plan["schema"] = "q49b-synthetic-roster-v1"
    refused("coverage differs")


def _slot_cli() -> None:
    plan, snap = _slots()
    first, second = _bound(plan, snap)
    with TemporaryDirectory(prefix="q49b-slots-") as temp_dir:
        path = Path(temp_dir) / "roster.json"
        old, new = path.with_name("old.json"), path.with_name("new.json")
        path.write_bytes(first)
        old.write_bytes(second)
        new.write_bytes(second)
        args = ("--range", "128", "144", "--after", str(path))
        status, report = _run(path, old, *args, str(new))
        ensure(status == 0 and report["verdict"] == "within-expected-authority", "authorized slots refused")
        spare = _obj(_obj(_obj(snap["roots"])["next"])["spare"])
        spare["tag"] = True
        new.write_bytes(_encode(snap))
        for (left, right), bounds in product(((old, new), (new, old)), (("128", "144"), ("0", "1"))):
            status, report = _run(path, left, "--range", *bounds, "--after", str(path), str(right))
            ensure(status == 1 and report["verdict"] == "slot-mismatch", "duplicate grant hidden by its alias")
            stop = _obj(report["before" if left == new else "after"])
            mismatch, = _arr(_obj(stop["slots"])["mismatches"])
            ensure(_obj(mismatch)["slot"] == "spare" and _obj(mismatch)["expected"] is None,
                   "missing identity for excess grant")


def _cli_verdicts() -> None:

    status, report = _run(COMPOSITION, SNAPSHOT)
    ensure(status == 1 and report["verdict"] == "excess-authority", "excess exit/report")
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    _obj(_obj(snap["roots"])["arg"])["permissions"] = LOAD
    with TemporaryDirectory(prefix="q49b-verdicts-") as temp_dir:
        plan_path = Path(temp_dir) / "composition.json"
        snap_path = plan_path.with_name("snapshot.json")
        composition, snapshot = _bound(plan, snap)
        plan_path.write_bytes(composition)
        snap_path.write_bytes(snapshot)
        status, report = _run(plan_path, snap_path)
        ensure(status == 0 and report["verdict"] == "within-expected-authority", "accepted comparison")
        dma = _obj(_obj(snap["handoff"])["dma"])
        dma["in_flight"] = [192, 200]
        snap_path.write_bytes(_encode(snap))
        status, report = _run(plan_path, snap_path)
        ensure(status == 1 and report["handoff"] == "pending", "surviving holder accepted")
        del _obj(snap["roots"])["arg"]
        snap_path.write_bytes(_encode(snap))
        status, report = _run(plan_path, snap_path)
        ensure(status == 1 and report["verdict"] == "incomplete" and "observed" not in report,
               "incomplete case published observations")


def cases() -> list[Case]:
    return [
        Case("bounded opaque argument, cycle and exact authority", _bounded_fixture),
        Case("weaker load, data-only read, shortest path and whole granule", _attenuation_and_shortest_witness),
        Case("shorter indirect witness and longer alias", _competing_indirect_paths),
        Case("effective permission increase on unchanged writable bytes", _effective_rights),
        Case("revocation keyed by loaded base", _revocation_uses_loaded_base),
        Case("incomplete or oversized observations and changed composition", _incomplete_states),
        Case("live CPU, raw restore and device handoff controls", _handoff_controls),
        Case("CLI status, handoff and incomplete verdict", _cli_verdicts),
        Case("inverse holdings, policy boundaries and shortest allowed paths", _range_query),
        Case("range reuse, effective rights and revoked loads", _range_changes),
        Case("generated range differences against per-byte replay", _range_partition_oracle),
        Case("inconsistent or incomplete stops", _range_refusals),
        Case("range CLI, permission vocabulary and incomplete output", _range_cli),
        Case("identical rights under all root and RAM grant permutations", _slot_permutations),
        Case("raw slots, revocation and expected retirement", _slot_retirement),
        Case("incomplete or inconsistent slot coverage", _slot_refusals),
        Case("slot identity on either side of the range CLI", _slot_cli),
    ]
