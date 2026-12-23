# SPDX-License-Identifier: Apache-2.0
"""Exercise the bounded Q49b walk and its incomplete-state controls."""

import json
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, cast

from tests.harness import Case, ensure
from vos.capability_reachability import Excess, Interval, compare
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


def _cli_verdicts() -> None:
    def run(composition: Path, snapshot: Path) -> tuple[int, dict[str, Json]]:
        output = StringIO()
        with redirect_stdout(output):
            status = main([str(composition), str(snapshot)])
        return status, cast("dict[str, Json]", json.loads(output.getvalue()))

    status, report = run(COMPOSITION, SNAPSHOT)
    ensure(status == 1 and report["verdict"] == "excess-authority", "excess exit/report")
    plan, snap = _document(COMPOSITION), _document(SNAPSHOT)
    _obj(_obj(snap["roots"])["arg"])["permissions"] = LOAD
    with TemporaryDirectory(prefix="q49b-verdicts-") as temp_dir:
        plan_path = Path(temp_dir) / "composition.json"
        snap_path = plan_path.with_name("snapshot.json")
        composition, snapshot = _bound(plan, snap)
        plan_path.write_bytes(composition)
        snap_path.write_bytes(snapshot)
        status, report = run(plan_path, snap_path)
        ensure(status == 0 and report["verdict"] == "within-expected-authority", "accepted comparison")
        dma = _obj(_obj(snap["handoff"])["dma"])
        dma["in_flight"] = [192, 200]
        snap_path.write_bytes(_encode(snap))
        status, report = run(plan_path, snap_path)
        ensure(status == 1 and report["handoff"] == "pending", "surviving holder accepted")
        del _obj(snap["roots"])["arg"]
        snap_path.write_bytes(_encode(snap))
        status, report = run(plan_path, snap_path)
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
    ]
