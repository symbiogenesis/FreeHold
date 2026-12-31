# SPDX-License-Identifier: Apache-2.0
"""Check [installed grant effects](../composer/README.md#observing-installed-grants-through-restart)
on a new execution of the retained development image.
"""

import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from vos import (
    asm,
    authenticated_kernel_boot,
    boot,
    boot_handoff,
    composer,
    composition_copy,
    composition_roster_image,
    copy_service,
    encoding_sites,
    holdfast_packet_caller,
    jsonc,
    kernel_target,
    lifecycle_target,
    receipts,
    roster_copy,
    roster_inventory,
    roster_kernel,
    roster_loads,
    roster_rebuild,
    roster_stops,
    roster_storage,
    roster_target,
    scalar_wiring,
    shared_simulator,
    simulator_build,
    supervisor_manifest,
    trace,
)


def _lifecycle(root: Path, replay: roster_rebuild.Replay) -> roster_target.Lifecycle:
    """Recover adapter labels without recompiling or substituting the captured C bodies."""
    layout = replay.layout
    kernel, _, data, _ = layout.sections[:4]
    windows = boot_handoff.timer_windows(root)
    bitmap = kernel_target.revocation_window(root, lifecycle_target.DATA_BASE)
    account = replay.report["timer_account"]
    boundary = account["padded_boundary_steps"]
    successor = roster_target._STORAGE_BASE
    source = roster_target._adapter("", "", windows, bitmap, boundary, successor, layout.tohost)
    # Only label addresses come from this assembly. Read the actual instructions
    # from the payload, resolving the missing C labels at their direct call sites.
    externals = {item.args[0]: kernel.addr for item in asm.Assembler(source).items if item.text == "call"}
    externals[supervisor_manifest.SYMBOL] = layout.manifest.addr
    program = asm.Assembler(source, text_base=kernel.addr, data_base=data.addr, externals=externals)
    program.assemble(record_sites=True)
    end = program.symbols["lifecycle_halt"] + 4
    sites = encoding_sites.inspect_text(kernel.data[:end - kernel.addr], kernel.addr, {})
    calls = [args[1] for op, args in sites.values() if op == "cjal" and args[0] == 1]
    functions = dict(zip(roster_kernel._CALLS, calls, strict=True))
    if (len(set(calls)) != len(calls) or any(not end <= pc < kernel.addr + len(kernel.data) or pc % 4 for pc in calls)
            or kernel_target.revocation_window(root, program.symbols["grant_slots"]) != bitmap):
        raise ValueError("unexpected consumer targets or revocation window")
    program.externals.update({"k_" + name: pc for name, pc in functions.items()})
    grants = scalar_wiring.roster_sites(root, program, kernel.data, data.data, successor,
                                       boundary=boundary, tohost=layout.tohost)
    return roster_target.Lifecycle(layout.sections[:4], program.symbols, windows, bitmap, account,
                                   layout.manifest.data, grants, "", "")


def _inventory(root: Path, inputs: dict[Path, bytes], replay: roster_rebuild.Replay,
               lifecycle: roster_target.Lifecycle) -> dict[str, Any]:
    layout, report = replay.layout, replay.report
    exports = {name.removeprefix("copy-service."): pc for name, (section, pc) in layout.symbols.items()
               if section == ".text.copy-service"}
    wiring = roster_copy.inspect(layout.sections, exports, layout.tohost, copy_service.configuration(root),
                                 report["observations"]["copy"])
    resident = roster_storage.inspect(root, inputs, report, layout, replay.storage_grants)
    inventory = roster_inventory.export(root, layout, report, lifecycle, resident, {"wiring": wiring})
    # The [switcher loops](roster_wiring.py#_scrub) clear the caller stacks
    # before the switcher itself. Resolve the terminal stores in physical code.
    terminal = {}
    for section, holders in ((".storage.switch", ("resident 0", "resident 1", "storage switcher")),
                             (".copy.switcher", ("copy client", "copy switcher"))):
        code = next(s for s in layout.sections if s.name == section)
        end = (len(code.data.rstrip(b"\0")) + 3) & ~3
        words = encoding_sites.inspect_text(code.data[:end], code.addr, {})
        sites = [(pc, args[2]) for pc, (op, args) in words.items() if op == "sc" and args[:2] == (0, 0)]
        final = sites[-len(holders):]
        if [reg for _, reg in final] != [2] * (len(holders) - 1) + [31]:
            raise ValueError(f"unexpected terminal clearing order in {section}")
        terminal.update(zip(holders, (pc for pc, _ in final), strict=True))
    return inventory | {"terminal_clears": terminal}


# Exact [expanded permissions](../../model/model/core/cap_common.sail#perms_expand)
# used in the bounded stores. A new mask requires a new recipient decision.
_CODES: Final = {2: 1, 3: 17, 6: 2, 7: 18, 0xfe: 9, 0x102: 10, 0x1cb: 28, 0x9cb: 29, 0x9ca: 13}

# Destination register, mask and distance from the inventory site. The
# kernel mtcc row names the special-register write immediately after csetaddr.
_DIRECT: Final = {
    (".text.kernel", "c31"): (31, 0xfe, 0),
    (".text.kernel", "mtcc"): (20, 0x9cb, -4),
    (".text.kernel", "manifest c11"): (11, 3, 0),
    (".text.kernel", "init c17"): (17, 7, 0),
    (".storage.switch", "private"): (31, 0xfe, 0),
    (".copy.switcher", "private"): (31, 0xfe, 0),
    (".copy.switcher", "trap"): (7, 0x9ca, 0),
    (".copy.switcher", "client"): (7, 0x102, 0),
}


def _packed(grant: dict[str, Any], *, direct: bool = False) -> int:
    base, size, cursor = grant["base"], grant["bytes"], grant["cursor"]
    mask, sealed = grant["mask"], grant["sealed"]
    if (type(base) is not int or type(size) is not int or type(cursor) is not int or type(mask) is not int
            or mask not in _CODES or sealed is not (bool(mask & 0x100) and not direct)
            or not base <= cursor <= base + size or cursor >= 1 << 36
            or (cursor == base + size and mask != 0xfe)):
        raise ValueError(f"unexpected installed grant: {grant}")
    # A stack may start one byte beyond its last addressable byte.
    word = holdfast_packet_caller._data_capability(base, size, _CODES[mask]) + cursor - base
    return word | (holdfast_packet_caller._FORWARD if sealed else 0)


@dataclass(frozen=True)
class Site:
    holder: str
    role: str
    pc: int
    address: int | None
    bits: int
    after: int
    before: int
    load_register: int | None = None
    revoked: bool = False
    clear: bool = False
    direct_register: int | None = None

    def effects(self) -> tuple[tuple[str, tuple[int, ...]], ...]:
        if self.address is None:
            if self.direct_register is None:
                raise ValueError("missing direct register")
            return (("X", (self.direct_register, 1, self.bits)),)
        memory = self.address, 8, int(not self.clear), self.bits
        if self.load_register is None:
            return (("W", memory),)
        # [Revocation](../../model/model/extensions/CHERI/cheri_mem.sail#cap_load)
        # changes the loaded register tag, leaving the tagged memory operand intact.
        return ("R", memory), ("X", (self.load_register, int(not self.revoked), self.bits))


def _plan(report: dict[str, Any], inventory: dict[str, Any], symbols: dict[str, int]) -> list[Site]:
    """Schedule each physical grant in its own issuer and recipient window."""
    observations = report["observations"]
    kernel, storage, copy = (order for _, order in observations["transfers"])
    lifecycle = observations["lifecycle"]
    grants = {(g["issuer"], g["role"]): g for g in inventory["grants"]}
    recipients = inventory["installed_slots"]
    context = {s["role"]: s for s in inventory["supervisor_context"]["slots"] if s["source"] == "grant"}
    stores = {(s["holder"], s["role"]): s for s in recipients}
    memory = {(s["issuer"], s["role"]) for s in recipients}
    if len(grants) != len(inventory["grants"]) or memory & _DIRECT.keys() or memory | _DIRECT.keys() != grants.keys():
        raise ValueError("unexpected memory or register grant population")
    if (not stores or len(stores) != len(recipients)
            or set(context) != {role for holder, role in stores if holder == "supervisor restore"}):
        raise ValueError("missing or duplicate installed recipients")
    result: list[Site] = []

    def install(holders: tuple[str, ...], after: int, before: int, direct_issuer: str | None = None) -> None:
        selected = [s for s in recipients if s["holder"] in holders]
        sites = []
        for s in selected:
            grant = grants[s["issuer"], s["role"]]
            sites.append(Site(s["holder"], s["role"], s["store_pc"], s["address"], _packed(grant), after, before))
        for key, (register, mask, delta) in _DIRECT.items():
            issuer, role = key
            if issuer == direct_issuer:
                grant = grants[key]
                if grant["mask"] != mask:
                    raise ValueError(f"unexpected register grant mask for {key}")
                sites.append(Site(issuer, role, grant["pc"] + delta, None, _packed(grant, direct=True),
                                  after, before, direct_register=register))
        result.extend(sorted(sites, key=lambda site: site.pc))

    def load(holder: str, role: str, pc: int, register: int, after: int, before: int, *, revoked: bool = False) -> None:
        s = stores[holder, role]
        result.append(Site(holder, role, pc, s["address"], _packed(grants[s["issuer"], role]),
                           after, before, register, revoked))

    def clear(holder: str, after: int, before: int, loop: int | None = None) -> None:
        targets = [s for s in recipients if s["holder"] == holder]
        for s in sorted(targets, key=lambda row: row["address"]):
            pc = loop if loop is not None else context[s["role"]]["clear_pc"]
            result.append(Site(holder, s["role"], pc, s["address"], 0, after, before, clear=True))

    install(("kernel",), kernel, lifecycle["entries"][0], ".text.kernel")
    after = kernel
    retirement = lifecycle["retire_order"]
    for entry, trap in zip(lifecycle["entries"], lifecycle["traps"], strict=True):
        if after < retirement < entry:
            load("kernel", "old root 0", symbols["lifecycle_bitmap_publish"] - 4, 17, after, retirement)
            load("kernel", "old root 0", symbols["lifecycle_old_root_reload"], 16, after, retirement, revoked=True)
            load("kernel", "fresh root 0", symbols["lifecycle_fresh_root_tag"] - 4, 16, after, retirement)
            clear("supervisor restore", after, retirement, symbols["lifecycle_retire_restore_context"])
            after = retirement
        clear("supervisor restore", after, entry)
        install(("supervisor restore",), after, entry)
        for role, row in sorted(context.items(), key=lambda pair: pair[1]["load_pc"]):
            load("supervisor restore", role, row["load_pc"], 30 if role == "mepcc" else int(role[1:]), after, entry)
        after = trap["order"]
    windows = observations["resident"]["windows"]
    install(("storage switcher",), storage, windows[0]["open_order"], ".storage.switch")
    after = storage
    for window in windows:
        install((f"resident {window['slot']}",), after, window["open_order"])
        after = window["close_order"]
    terminal = inventory["terminal_clears"]
    for holder in ("resident 0", "resident 1", "storage switcher"):
        clear(holder, after, copy, terminal[holder])
    exit_order = report["expected"]["retired"]
    install(("copy switcher", "copy client"), copy, exit_order, ".copy.switcher")
    for holder in ("copy client", "copy switcher"):
        clear(holder, copy, exit_order, terminal[holder])
    if ({(site.holder, site.role) for site in result if site.load_register is None and not site.clear}
            != stores.keys() | _DIRECT.keys()
            or sum(site.revoked for site in result) != 1):
        raise ValueError("incomplete recipient or retirement coverage")
    return result


class Observer:
    """Read the selected effects alongside the ordinary strict boot projection."""

    def __init__(self, plan: list[Site], stops: roster_stops.Observer | None = None) -> None:
        self.plan = plan
        self.stops = stops
        self.watched = {s.pc for s in plan if not s.clear}
        self.addresses = {s.address for s in plan if s.address is not None}
        self.pc = -1
        self.order = -1
        self.orders: list[int] = []
        self.expected: tuple[tuple[str, tuple[int, ...]], ...] = ()
        self.active = False

    def _next(self) -> Site:
        if len(self.orders) == len(self.plan):
            raise ValueError(f"extra grant instruction at {self.pc:#x}")
        site = self.plan[len(self.orders)]
        if (site.pc != self.pc or not site.after < self.order < site.before
                or (self.orders and self.order <= self.orders[-1])):
            raise ValueError(f"unexpected grant instruction {self.pc:#x} at {self.order}, expected {site}")
        self.orders.append(self.order)
        return site

    def feed(self, line: str) -> None:
        if not self.active and not line.startswith(("I ", "W ")) and not (
                self.stops and line.startswith(("X ", "S "))):
            return
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            return
        kind, order, fields, _ = parsed
        if self.stops:
            self.stops.feed(kind, order, fields)
        if kind == "I":
            if self.expected:
                raise ValueError(f"missing grant effect at {self.plan[len(self.orders) - 1]}")
            self.pc = fields[0] if fields[1] != 0 else -1
            self.order = order if order is not None else -1
            self.active = self.pc in self.watched
            if self.active:
                self.expected = self._next().effects()
        elif self.active:
            if not self.expected or (kind, fields) != self.expected[0]:
                raise ValueError(f"wrong grant effect {kind} {fields} at {self.plan[len(self.orders) - 1]}")
            self.expected = self.expected[1:]
        elif kind == "W":
            address, width, tag, value = fields
            if width not in (1, 2, 4, 8) or address % width:
                raise ValueError("unexpected storage width or alignment")
            if (address & ~7) in self.addresses:
                if tag or value or width != 8 or address % 8:
                    raise ValueError(f"unexpected write to a grant slot at {address:#x}")
                # Scrub loops also visit other words. Only count the named slots here.
                site = self._next()
                if not site.clear or site.address != address:
                    raise ValueError(f"wrong grant slot clear at {address:#x}")

    def finish(self) -> list[dict[str, object]]:
        if self.expected or not self.plan or len(self.orders) != len(self.plan):
            raise ValueError("incomplete installed grant execution")
        return [asdict(site) | {"order": order} for site, order in zip(self.plan, self.orders, strict=True)]


def run(root: Path, lane: Path, build: Path, build_source: Path | None, *,
        load_refusals: bool = False, authority_stops: bool = False) -> dict[str, object]:
    """Replay the exact traced wrapper. The target signature verdict stays with its separate run."""
    root = root.resolve()
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    identity = shared_simulator.read(root, simulator, receipt, build_source)
    inputs: dict[Path, bytes] = {}
    sources = receipts.inputs(root, *roster_target._INPUTS)
    build_sha = receipts.digest_bytes(composition_copy._capture(inputs, receipt))
    simulator_sha = receipts.digest(simulator)
    replay = roster_rebuild._replay(root, inputs)
    report, layout = replay.report, replay.layout
    lifecycle = _lifecycle(root, replay)
    inventory = _inventory(root, inputs, replay, lifecycle)
    plan = _plan(report, inventory, lifecycle.symbols)
    comparison = authenticated_kernel_boot.ComparisonObserver(replay.payload) if load_refusals else None

    def feed(line: str) -> None:
        if comparison is not None:
            comparison.feed(line)
        observer.feed(line)

    entries = {report["entries"][name]: name for name in composition_roster_image.ROSTER_MEMBERS}
    executable = roster_target._inventory(replay.traced, layout.sections, entries, layout.tohost)
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(profile, dict) or not isinstance(platform := profile.get("platform"), dict):
        raise TypeError("missing model platform")
    platform["instructions_per_tick"] = 1
    config = composer.canonical_bytes(profile)
    if receipts.digest_bytes(config) != report["configuration_sha256"]:
        raise ValueError("current simulator profile differs from retained roster")
    stops = None
    if authority_stops:
        from vos import capability_reachability_retirement as retirement

        prior = retirement.read_grants(root, inputs, replay, plan)
        plane = platform["revocation"]
        if not isinstance(plane, dict):
            raise ValueError("missing revocation plane")
        stops = roster_stops.Observer(roster_stops.Schedule(report, lifecycle, prior["observations"], plane))
    observer = Observer(plan, stops)
    controls: dict[str, object] = {}
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="roster-grants-", dir=lane) as temporary:
        work = Path(temporary)
        configuration, image, console = work / "profile.json", work / "roster.elf", work / "console.log"
        configuration.write_bytes(config)
        image.write_bytes(replay.traced)

        def check() -> None:
            if configuration.read_bytes() != config or image.read_bytes() != replay.traced:
                raise ValueError("staged roster inputs changed")

        check()
        command = [str(simulator), "--config", str(configuration), "--trace-commit",
                   "--terminal-log", str(console), "--inst-limit", "24000000",
                   *(stops.arguments(work) if stops else ()), str(image)]
        observation = boot.boot_image(command, console, entries, layout.tohost, 900, cwd=work,
                                      image_word=executable.word, strict_trace=True,
                                      line_observer=feed if load_refusals else observer.feed)
        check()
        if stops:
            controls["authority_stops"] = stops.finish(work)
    findings = boot.run_findings(observation, {"members": [{"id": name} for name in entries.values()]})
    observed = boot.expected_block(observation, receipts.digest_bytes(replay.traced))
    if findings or observed != report["expected"]:
        raise ValueError(f"grant replay differs from retained boot: {findings}, {observed}")
    rows = observer.finish()
    if comparison is not None:
        measured = comparison.finish()
        if measured != report["observations"]["comparison"]:
            raise ValueError("fresh load comparison differs from the retained boot")
        controls["load_refusals"] = {"successful_comparison": measured,
                                     **roster_loads.run(root, lane, simulator, config, replay)}
    composition_copy._stable(inputs)
    if sources != receipts.inputs(root, *roster_target._INPUTS) or identity != shared_simulator.read(
            root, simulator, receipt, build_source):
        raise ValueError("grant replay inputs changed")
    return {**controls, "schema_version": 1, "scope": "bounded grant installation in the traced development image",
            "capture_manifest_sha256": roster_rebuild._CAPTURE_MANIFEST,
            "target_manifest_sha256": roster_rebuild._TARGET_MANIFEST,
            "payload_sha256": receipts.digest_bytes(replay.payload), "configuration_sha256": report["configuration_sha256"],
            "inputs_sha256": receipts.digest_bytes(composer.canonical_bytes(sources)),
            "simulator_build_sha256": build_sha, "simulator_sha256": simulator_sha,
            "boot": observed, "htif_exit": observation.projection.htif_exit,
            "physical_slots": len(observer.addresses),
            "stores": sum(s.address is not None and s.load_register is None and not s.clear for s in plan),
            "direct_registers": sum(s.direct_register is not None for s in plan),
            "slot_clears": sum(s.clear for s in plan),
            "loads": sum(s.load_register is not None for s in plan),
            "supervisor_dispatches": len(report["observations"]["lifecycle"]["entries"]),
            "retirement": report["observations"]["lifecycle"]["retire_order"],
            "observations_sha256": receipts.digest_bytes(composer.canonical_bytes(rows)), "observations": rows,
            "complete_authority": False, "compiled_symbol_comparison": False, "production_admission": False,
            "rot_release": False, "full_roster": False, "final_target_acceptance": False}
