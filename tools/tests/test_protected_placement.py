# SPDX-License-Identifier: Apache-2.0
"""Placement and observation controls over the composed scalar regions."""

import json
from dataclasses import replace
from pathlib import Path

from tests.harness import Case, ensure, sandbox_tree
from vos import jsonc, receipts, socmap
from vos import memory_planner as planner
from vos import protected_placement as pp

ROOT = Path(__file__).resolve().parents[2]
type TestInputs = tuple[pp.Inventory, planner.Placement, pp.Observation]


def _inputs() -> TestInputs:
    raw = (ROOT / socmap.COMPOSITION).read_bytes()
    _, _, regions = socmap.composition(raw)
    bases = {"local": next(r.base for r in regions if r.first_class),
             "bulk": next(r.base for r in regions if not r.io and not r.first_class)}
    # A single-line visual projection. The view is an alias and the replica
    # reuses scratch after release. Public metadata alone may occupy bulk.
    rows = (
        ("doc", "document", 0, 64),
        ("video", "media", 64, 64),
        ("context", "saved", 128, 64),
        ("frame", "frame", 192, 64),
        ("line", "line", 256, 64),
        ("scratch", "arena", 320, 24),
        ("view", "buffer", 328, 8),
        ("staging", "dma", 344, 8),
        ("replica", "buffer", 320, 8),
        ("metadata", "public", 0, 32),
    )
    buffers = []
    sites = []
    extents = []
    baseline = []
    for name, role, offset, size in rows:
        pool = "bulk" if name == "metadata" else "local"
        interval = {"scratch": (0, 6), "view": (1, 4), "replica": (6, 8)}.get(name, (0, 8))
        buffers.append(planner.Buffer(name, size, 8, (interval,), ("local", "bulk"),
                                      alias_of="scratch" if name == "view" else None,
                                      alias_offset=8 if name == "view" else 0))
        site = pp.Site(name, role)
        sites.append(site)
        extents.append(pp.Extent(site, bases[pool] + offset, size))
        baseline.append({"id": name, "pool": pool, "offset": offset})
    instance = planner.Instance("private-visual", (planner.Pool("local", 512), planner.Pool("bulk", 512)),
                                tuple(buffers))
    placement = planner.plan(instance, baseline)["placement"]
    ensure(placement is not None, "fixture needs an accepted planner baseline")
    transfers = (pp.Transfer("doc", "context", "save", 0),
                 pp.Transfer("doc", "scratch", "encode", 1),
                 pp.Transfer("view", "staging", "share", 2),
                 pp.Transfer("doc", "frame", "project", 3, "preview"),
                 pp.Transfer("video", "frame", "project", 3, "preview"),
                 pp.Transfer("frame", "line", "line", 4, "preview"),
                 pp.Transfer("context", "staging", "restore", 6))
    scan = pp.Scan("line", "preview", "panel", "session-one", "holder", 5, 8)
    inventory = pp.Inventory(receipts.digest_bytes(raw), instance, bases, tuple(sites),
                             transfers, scan, 8, 256)
    return inventory, placement, pp.Observation(tuple(extents), transfers, (scan,))


def _refuse(reason: str, inventory: pp.Inventory, placement: planner.Placement,
            graph: pp.Observation, root: Path = ROOT) -> None:
    try:
        pp.check(root, inventory, placement, graph)
    except ValueError as exc:
        ensure(reason in str(exc), f"expected {reason}, got {exc}")
    else:
        raise AssertionError(f"accepted {reason}")


def _accepted() -> None:
    inventory, placement, graph = _inputs()
    trial = pp.check(ROOT, inventory, placement, graph)
    ensure(trial.protected == tuple(sorted(s.name for s in inventory.sites if s.role != "public")),
           "propagation lost a view, stale copy or transfer")
    ensure(trial.reserved_bytes == 352, "aliases and reuse must not inflate physical capacity")
    # Each edge charges the full read and write plus a scan per live tick.
    ensure(trial.transfer_bytes == 128 + 88 + 16 + 256 + 128 + 72 + 3 * 64
           and trial.peak_bytes_per_tick == 256 and trial.finish_tick == 8, "wrong demand")
    ensure(pp.check(ROOT, inventory, placement, graph) == trial, "nondeterministic replay")
    changed = pp.check(ROOT, replace(inventory, bytes_per_tick=257), placement, graph)
    ensure(trial.inputs_sha256 != changed.inputs_sha256, "different budgets shared a trial")


def _inventory() -> None:
    inventory, placement, graph = _inputs()
    for i, site in enumerate(graph.copies):
        rest = graph.copies[:i] + graph.copies[i + 1:]
        _refuse("copy inventory", inventory, placement, replace(graph, copies=rest))
        for wrong in (replace(site, address=site.address + 8), replace(site, size=site.size - 1)):
            _refuse("physical extent", inventory, placement, replace(graph, copies=(*rest, wrong)))
        forged = replace(site, site=replace(site.site, role="buffer" if site.site.role != "buffer" else "public"))
        _refuse("copy identity", inventory, placement, replace(graph, copies=(*rest, forged)))
    _refuse("copy inventory", inventory, placement, replace(graph, copies=(*graph.copies, graph.copies[0])))
    for i in range(len(graph.transfers)):
        remaining = graph.transfers[:i] + graph.transfers[i + 1:]
        _refuse("transfer inventory", inventory, placement, replace(graph, transfers=remaining))
    _refuse("transfer inventory", inventory, placement, replace(graph, transfers=graph.transfers * 2))
    missing = graph.transfers[1:]
    _refuse("missing save", replace(inventory, transfers=missing), placement, replace(graph, transfers=missing))
    _refuse("planner refused", inventory, placement[:-1], graph)


def _map() -> None:
    inventory, placement, graph = _inputs()
    local = inventory.pool_bases["local"]
    raw = (ROOT / socmap.COMPOSITION).read_bytes()
    _, _, regions = socmap.composition(raw)
    first = next(r for r in regions if r.first_class)
    device = next(r.base for r in regions if r.io and r.writable)
    for base in (device, first.base + first.size - 504, local + (1 << 63), local + 1):
        mapped = replace(inventory, pool_bases={**inventory.pool_bases, "local": base})
        _refuse("pool" if base > (1 << 63) or base % 8 else "main memory", mapped, placement, graph)
    clash = replace(inventory, pool_bases={**inventory.pool_bases, "bulk": local + 8})
    _refuse("overlapping", clash, placement, graph)
    # Change the class without changing a single address. Even a refreshed
    # configuration digest cannot turn a bulk pool into local placement.
    for key, value, reason in (("memory_class", {"Some": "SecondClass"}, "refreshed bulk"),
                               ("readable", False, "main memory"), ("writable", False, "main memory")):
        cfg = json.loads(jsonc.strip_comments(raw.decode()))
        cfg["memory"]["regions"][regions.index(first)]["attributes"][key] = value
        changed = json.dumps(cfg)
        with sandbox_tree({socmap.COMPOSITION: changed}) as root:
            _refuse("configuration identity", inventory, placement, graph, root)
            digest = receipts.digest_bytes(changed.encode())
            _refuse(reason, replace(inventory, configuration_sha256=digest), placement, graph, root)
    for victim in ("doc", "context", "frame", "line", "staging"):
        moved = [{**row, "pool": "bulk", "offset": 128} if row["id"] == victim else row for row in placement]
        extents = tuple(replace(c, address=inventory.pool_bases["bulk"] + 128)
                        if c.site.name == victim else c for c in graph.copies)
        _refuse("refreshed bulk", inventory, moved, replace(graph, copies=extents))


def _paths() -> None:
    inventory, placement, graph = _inputs()
    for source in ("doc", "context", "staging", "view", "replica"):
        for kind in ("dma", "share", "encode"):
            transfers = (*graph.transfers, pp.Transfer(source, "metadata", kind, 6 if source == "replica" else 2))
            _refuse("refreshed bulk", replace(inventory, transfers=transfers), placement,
                    replace(graph, transfers=transfers))
    for blocked in ("capture", "diagnostic", "test", "backup", "public"):
        sites = tuple(replace(s, role=blocked) if s.name == "replica" else s for s in inventory.sites)
        copies = tuple(replace(c, site=s) for c, s in zip(graph.copies, sites, strict=True))
        _refuse("unintended readout", replace(inventory, sites=sites), placement, replace(graph, copies=copies))
    # An authorized display range cannot double as a separately named alias.
    buffers = tuple(replace(b, alias_of="frame") if b.id == "view" else b for b in inventory.instance.buffers)
    changed = replace(inventory, instance=replace(inventory.instance, buffers=buffers))
    aliased = [{**r, "offset": 200} if r["id"] == "view" else r for r in placement]
    copies = tuple(replace(c, address=inventory.pool_bases["local"] + 200)
                   if c.site.name == "view" else c for c in graph.copies)
    _refuse("shared pixel storage", changed, aliased, replace(graph, copies=copies))
    # A private alias cannot hide a second readout behind an apparent projection.
    edges = (*graph.transfers, pp.Transfer("view", "line", "restore", 5))
    _refuse("unintended pixel", replace(inventory, transfers=edges), placement, replace(graph, transfers=edges))


def _partial_granule() -> None:
    inventory, placement, graph = _inputs()
    # Peer occupies different bytes of the same tag granule as the DMA copy.
    peer = pp.Site("peer", "diagnostic")
    buffers = tuple(replace(b, size=4) if b.id == "staging" else b for b in inventory.instance.buffers)
    extra = planner.Buffer(peer.name, 4, 4, ((0, 8),), ("local",))
    changed = replace(inventory, sites=(*inventory.sites, peer),
                      instance=replace(inventory.instance, buffers=(*buffers, extra)))
    copies = tuple(replace(c, size=4) if c.site.name == "staging" else c for c in graph.copies)
    for offset in (348, 352):
        moved = [*placement, {"id": peer.name, "pool": "local", "offset": offset}]
        extent = pp.Extent(peer, inventory.pool_bases["local"] + offset, 4)
        candidate = replace(graph, copies=(*copies, extent))
        if offset == 348:
            _refuse("unintended readout", changed, moved, candidate)
        else:
            ensure(peer.name not in pp.check(ROOT, changed, moved, candidate).protected,
                   "disjoint diagnostic granule became protected")


def _scan() -> None:
    inventory, placement, graph = _inputs()
    scan = inventory.authorized
    for altered in (replace(scan, source="doc"), replace(scan, projection="uncropped"),
                    replace(scan, display="mirror"), replace(scan, session="old"),
                    replace(scan, observer="recorder"), replace(scan, start=4), replace(scan, end=9)):
        _refuse("unauthorized scan", inventory, placement, replace(graph, scans=(altered,)))
    for scans in ((), (scan, scan)):
        _refuse("only the authorized scan", inventory, placement, replace(graph, scans=scans))
    for edge, reason in ((replace(graph.transfers[3], projection="different"), "wrong projection"),
                         (replace(graph.transfers[3], tick=4), "late pixel")):
        changed = (*graph.transfers[:3], edge, *graph.transfers[4:])
        _refuse(reason, replace(inventory, transfers=changed), placement, replace(graph, transfers=changed))


def _resources() -> None:
    inventory, placement, graph = _inputs()
    _refuse("deadline", replace(inventory, deadline=7), placement, graph)
    _refuse("bandwidth", replace(inventory, bytes_per_tick=255), placement, graph)
    _refuse("invalid budget", replace(inventory, bytes_per_tick=True), placement, graph)
    # Additional independent reads during a scan exceed a previously adequate grant.
    edges = (*graph.transfers, pp.Transfer("video", "context", "copy", 6))
    _refuse("bandwidth", replace(inventory, transfers=edges), placement, replace(graph, transfers=edges))
    # The scan must remain live even between declared transfer events.
    buffers = tuple(replace(b, intervals=((4, 6), (7, 8))) if b.id == "line" else b
                    for b in inventory.instance.buffers)
    _refuse("pixel lifetime", replace(inventory, instance=replace(inventory.instance, buffers=buffers)),
            placement, graph)
    for tick in (0, 9):
        wrong = (*graph.transfers[:-1], replace(graph.transfers[-1], tick=tick))
        _refuse("saved-state lifetime", replace(inventory, transfers=wrong), placement,
                replace(graph, transfers=wrong))
    wrong = (*graph.transfers, pp.Transfer("replica", "staging", "copy", 5))
    _refuse("outside lifetime", replace(inventory, transfers=wrong), placement, replace(graph, transfers=wrong))


def cases() -> list[Case]:
    return [Case("planner-checked-private-visual-projection", _accepted),
            Case("independent-copy-and-route-inventory", _inventory),
            Case("physical-classes-and-whole-ranges", _map),
            Case("indirect-copy-alias-and-reuse", _paths),
            Case("partial-granule-diagnostic-alias", _partial_granule),
            Case("display-observer-session-and-projection", _scan),
            Case("simultaneous-transfer-bounds", _resources)]
