# SPDX-License-Identifier: Apache-2.0
"""Controls for the [signed replay observer](../vos/roster_grants.py#Observer)."""

import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from functools import partial
from itertools import pairwise
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import (
    boot,
    composer,
    composition_copy,
    dialect,
    holdfast_packet_caller,
    receipts,
    roster_grants,
    roster_rebuild,
    shared_simulator,
    simulator_build,
    supervisor_context,
)
from vos import capability_reachability_retirement as retirement
from vos.roster_grants import Observer, Site


def _stream(plan: list[Site]) -> Iterator[str]:
    order = 0
    for site in plan:
        order = max(order, site.after) + 1
        yield f"I {order} {site.pc:016X} 00000001"
        bits = f"{site.bits:016X}"
        if site.address is None:
            yield f"X {site.direct_register} 1 {bits}"
            continue
        address = f"{site.address:016X}"
        if site.load_register is None:
            yield f"W {address} 8 {int(not site.clear)} {bits}"
        else:
            yield f"R {address} 8 1 {bits}"
            yield f"X {site.load_register} {int(not site.revoked)} {bits}"


def _read(plan: list[Site], lines: Iterable[str]) -> list[dict[str, object]]:
    observer = Observer(plan)
    for line in lines:
        observer.feed(line)
    return observer.finish()


def _image() -> None:
    root = TOOLS.parent.resolve()
    inputs = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    capture = retirement.read_grants(root, inputs, replay, plan)
    composition_copy._stable(inputs)
    recorded = capture["observations"]
    observed = replay.report["observations"]
    life = observed["lifecycle"]
    lifecycle_entries = life["entries"]
    context = supervisor_context.layout(root)
    manifest = replay.layout.manifest
    read_only = roster_grants._CODES[3]
    expected_reads = {
        10: holdfast_packet_caller._data_capability(manifest.addr, len(manifest.data), read_only),
        11: holdfast_packet_caller._data_capability(lifecycle.symbols["acknowledgment"], context["ACK_BYTES"], read_only),
    }
    acknowledgments = life["acknowledgments"]
    ensure([ack["words"][context["ACK_SEQUENCE"]] for ack in acknowledgments] == [0, 1, 2, 2, 3],
           "missing supervisor publication across restart")
    early, ready = (ack["words"] for ack in acknowledgments[2:4])
    deadline = early[context["ACK_DEADLINE"]]
    ensure(early[context["ACK_NOW"]] < deadline == ready[context["ACK_DEADLINE"]] <= ready[context["ACK_NOW"]],
           "retirement acknowledgments do not bracket the restart deadline")
    ensure(len(lifecycle_entries) == len(life["traps"]) == len(acknowledgments) + 1,
           "unexpected supervisor dispatch count")
    slots = inventory["installed_slots"]
    installed = [site for site in plan if site.address is not None and site.load_register is None and not site.clear]
    direct = {(s.holder, s.role) for s in plan if s.direct_register is not None}
    expected_direct = ({(g["issuer"], g["role"]) for g in inventory["grants"]}
                       - {(s["issuer"], s["role"]) for s in slots})
    ensure(direct == expected_direct, "missing direct register grants")
    no_registers = [g for g in inventory["grants"] if (g["issuer"], g["role"]) not in direct]
    _refuse(partial(roster_grants._plan, replay.report, inventory | {"grants": no_registers}, lifecycle.symbols),
            "grant population")
    ensure(len({s.address for s in installed}) == len(slots), "omitted recipient or alias")
    for slot in slots:
        same = [s for s in installed if s.address == slot["address"]]
        expected = len(lifecycle_entries) if slot["holder"] == "supervisor restore" else 1
        ensure(len(same) == expected and all(s.role == slot["role"] and s.pc == slot["store_pc"] for s in same),
               f"unexpected installation window: {same}")
        clears = [s for s in plan if s.clear and s.address == slot["address"]]
        expected_clears = {"kernel": 0, "supervisor restore": len(lifecycle_entries) + 1}
        ensure(len(clears) == expected_clears.get(slot["holder"], 1), "missing recipient slot clear")
        offset = slot["store_payload_offset"]
        operands = [slot["source_register"], slot["displacement"], slot["base_register"]]
        ensure(replay.payload[offset:offset + 4] == dialect.encode("sc", operands, slot["store_pc"]).to_bytes(4, "little"),
               "incorrect installed store PC")
    for call in observed["copy"]["calls"]:
        sentry = next(s for s in installed if s.role == call["entry"])
        ensure(sentry.bits == call["sentry"]["packed"], "unmatched captured copy entry")
    for index, entry in enumerate(lifecycle_entries):
        loads = [s for s in plan if s.load_register is not None and s.before == entry]
        ensure([s.load_register for s in loads] == [30, 2, 10, 11, 12], "partial or unordered supervisor restore")
        restored = [row for row in recorded if row["holder"] == "supervisor restore" and row["before"] == entry
                    and row["load_register"] in expected_reads]
        ensure([(row["load_register"], row["bits"]) for row in restored if not row["revoked"]]
               == list(expected_reads.items()), "incorrect read-only grants at supervisor entry")
        if index:
            publication = acknowledgments[index - 1]["order"]
            ensure(life["traps"][index - 1]["order"] < publication < restored[0]["order"],
                   "acknowledgment outside the kernel interval before restore")
        for load in loads:
            store = next(s for s in installed if s.address == load.address and s.before == entry)
            ensure(store.bits == load.bits, "restore differs from the installed grant")
    roots = [s for s in plan if s.holder == "kernel" and s.load_register is not None]
    ensure([s.revoked for s in roots] == [False, True, False] and roots[0].bits == roots[1].bits != roots[2].bits,
           "revoked and fresh roots conflated")
    result = retirement._project(capture, lifecycle.symbols, life["facts"])
    before, filtered, fresh, cleared = result["stages"]
    ensure(before["held"] == filtered["held"] == {"old root 0": ("c17",)} and not filtered["lost"],
           "revocation of a load erased resident c17")
    ensure(fresh["held"] == {"old root 0": ("c17",), "fresh root 0": ("c16",)}
           and fresh["gained"] == ["fresh root 0"] and not fresh["lost"], "fresh load erased resident c17")
    ensure(cleared["held"] == {"fresh root 0": ("c16",)} and cleared["lost"] == ["old root 0"]
           and cleared["order"] is None, "incorrect resident-clear projection")
    for key in ("resident_old_root_cleared", "bitmap_and_fresh_roots"):
        _refuse(partial(retirement._project, capture, lifecycle.symbols, life["facts"] | {key: False}),
                "incomplete old")
    index = plan.index(roots[1])
    for change in ({"revoked": False}, {"address": roots[2].address}, {"load_register": 17}, {"clear": 0},
                   {"order": recorded[index - 1]["order"]}):
        altered = recorded.copy()
        altered[index] = recorded[index] | change
        changed = capture | {"observations": altered,
                             "observations_sha256": receipts.digest_bytes(composer.canonical_bytes(altered))}
        _refuse(partial(retirement._verify, replay, plan, changed),
                "grant window" if "order" in change else "recorded grant differs")
    _refuse(partial(retirement._verify, replay, plan, capture | {"simulator_sha256": "different"}),
            "signed replay")
    records = _read(plan, _stream(plan))
    ensure(len(records) == len(plan), "missing grant observations")
    for first, second in pairwise(plan):
        if first.holder == "resident 0" and second.holder == "resident 1":
            _refuse(partial(_read, [first, second], _stream([second, first])), "unexpected grant instruction")
            break
    else:
        raise AssertionError("missing second resident dispatch")
    for site in plan:
        lines = list(_stream([site]))
        _refuse(partial(_read, [site], lines[:-1]), "incomplete")
        if site.clear:
            _refuse(partial(_read, [site], [*lines, lines[-1]]), "extra grant instruction")
            for index, replacement in ((2, "4"), (3, "1"), (4, "0000000000000001")):
                fields = lines[1].split()
                fields[index] = replacement
                _refuse(partial(_read, [site], [lines[0], " ".join(fields)]), "unexpected write")
            continue
        _refuse(partial(_read, [site], [*lines, lines[-1]]), "wrong grant effect")
        _refuse(partial(_read, [site], [*lines, *lines]), "extra grant instruction")
        for bit in (0, 36, 42, 50, 55, 59):
            changed = replace(site, bits=site.bits ^ (1 << bit))
            _refuse(partial(_read, [site], _stream([changed])), "wrong grant effect")
        if site.address is None:
            _refuse(partial(_read, [site], _stream([replace(site, direct_register=0)])), "wrong grant effect")
            _refuse(partial(_read, [site], [lines[0], lines[1].replace(" 1 ", " 0 ")]), "wrong grant effect")
            continue
        for index, replacement in ((1, f"{site.address + 8:016X}"), (2, "4"), (3, "0")):
            fields = lines[1].split()
            fields[index] = replacement
            _refuse(partial(_read, [site], [lines[0], " ".join(fields), *lines[2:]]), "wrong grant effect")
        if site.load_register is not None:
            for change in (replace(site, load_register=0), replace(site, revoked=not site.revoked)):
                _refuse(partial(_read, [site], _stream([change])), "wrong grant effect")


def _order() -> None:
    site = Site("resident 0", "edge_digest", 0x100, 0x400, 0x5678, 100, 200)
    peer = replace(site, holder="resident 1", address=0x500, after=200, before=300)
    first, second = list(_stream([site])), list(_stream([peer]))
    _read([site, peer], first + second)
    _refuse(partial(_read, [site, peer], first + first), "unexpected grant instruction")
    _refuse(partial(_read, [site, peer], [first[0], *second]), "missing grant effect")
    _refuse(partial(_read, [site, peer], first + list(_stream([replace(peer, address=site.address)]))),
            "wrong grant effect")
    _refuse(partial(_read, [site], [*first, "I 102 0000000000000050 00000001", first[1]]), "unexpected write")
    _refuse(partial(_read, [site], [*first, "I 102 0000000000000050 00000001", "W 0403 1 0 00"]),
            "unexpected write")
    clear = replace(site, pc=0x600, bits=0, clear=True)
    peer_clear = replace(peer, pc=0x600, bits=0, clear=True)
    _refuse(partial(_read, [clear, peer_clear], _stream([replace(clear, address=peer.address)])),
            "wrong grant slot clear")
    for order in (site.after, site.before):
        _refuse(partial(_read, [site], [first[0].replace("101", str(order)), first[1]]),
                "unexpected grant instruction")


def _packing() -> None:
    stack = {"base": 0x1000, "bytes": 256, "cursor": 0x1100, "mask": 0xfe, "sealed": False}
    word = roster_grants._packed(stack)
    ensure(word >> 59 == 9 and word % (1 << 36) == 0x1100, "wrong one-past stack cursor")
    for change in ({"mask": 6}, {"mask": 0xfd}, {"cursor": 0x1101}, {"sealed": True}, {"bytes": 256.0}):
        _refuse(partial(roster_grants._packed, stack | change), "unexpected installed grant")
    for change in ({"base": 0x1001}, {"bytes": 257}):
        _refuse(partial(roster_grants._packed, stack | change), "exact")


def _replay() -> None:
    """Exercise the runner's refusal paths without requiring a host simulator."""
    root = TOOLS.parent.resolve()
    inputs = {}
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    expected = replay.report["expected"]
    events = replay.report["observations"]["events"]

    def run(work: Path, mode: str) -> dict[str, object]:
        def simulate(command: list[str], _console: Path, entries: dict[int, str], tohost: int,
                     _timeout: float, *, line_observer: Callable[[str], None], strict_trace: bool,
                     image_word: Callable[[int], int | None], cwd: Path) -> boot.Observation:
            ensure(cwd.parent == work and "--trace-commit" in command and strict_trace, "missing strict boot trace")
            ensure(tohost == replay.layout.tohost and all(image_word(pc) for pc in entries), "wrong installed image")
            image = Path(command[-1])
            ensure(image.parent == cwd and image.read_bytes() == replay.traced, "wrong replay wrapper")
            if mode == "image":
                image.write_bytes(b"changed")
            for line in _stream(plan[:-1] if mode == "missing" else plan):
                line_observer(line)
            digest = "changed" if mode == "trace" else expected["trace_digest"]
            projection = boot.Projection(events, 0, expected["retired"], digest, "SUCCESS",
                                         int(mode == "htif"), b"", [], None)
            return boot.Observation(projection, b"", int(mode == "process"), False, 0)

        with (patch.object(shared_simulator, "read", side_effect=[{}, {"changed": True} if mode == "build" else {}]),
              patch.object(receipts, "inputs", side_effect=[{}, {"changed": "yes"} if mode == "sources" else {}]),
              patch.object(roster_rebuild, "_replay", return_value=replay),
              patch.object(roster_grants, "_lifecycle", return_value=lifecycle),
              patch.object(roster_grants, "_inventory", return_value=inventory),
              patch.object(boot, "boot_image", side_effect=simulate)):
            return roster_grants.run(root, work, work, None)

    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary).resolve()
        simulator = work / "build" / simulator_build.ARTIFACT
        simulator.parent.mkdir(parents=True)
        simulator.write_bytes(b"test simulator")
        (work / "simulator-build.json").write_bytes(b"{}")
        result = run(work, "ok")
        ensure(result["boot"] == expected and result["observations"] == _read(plan, _stream(plan)),
               "accepted report does not match the inspected execution")
        for mode, reason in (("image", "staged roster"), ("trace", "differs from retained boot"),
                             ("htif", "HTIF exit 1"), ("process", "exited 1"), ("missing", "incomplete"),
                             ("build", "inputs changed"), ("sources", "inputs changed")):
            _refuse(partial(run, work, mode), reason)


def cases() -> list[Case]:
    return [Case("installed slots, bounds and supervisor restore effects on the retained signed image", _image),
            Case("repeated switcher sites must install the right bank within each window", _order),
            Case("exact grant bounds, rights and one-past stack cursor", _packing),
            Case("grant observation must share the clean boot and stable inputs", _replay)]
