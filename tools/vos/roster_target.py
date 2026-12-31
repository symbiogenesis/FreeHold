# SPDX-License-Identifier: Apache-2.0
"""Run the [scalar handoff](../../docs/implementation/contracts/boot-roster.md#2a-scalar-integration-and-producer-joins)
in one address space and one commit stream. Development evidence only.
"""

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from vos import (
    asm,
    assembly_sources,
    authenticated_kernel_boot,
    boot,
    boot_handoff,
    compiler_diff,
    compiler_provenance,
    composer,
    composition_copy,
    composition_copy_member,
    composition_copy_probe,
    composition_roster_image,
    copy_service,
    copy_switch_trace,
    fixed_composition,
    image,
    jsonc,
    kernel_target,
    lifecycle_target,
    package_artifacts,
    receipts,
    roster_cleanup,
    roster_copy,
    roster_wiring,
    scalar_wiring,
    shared_simulator,
    simulator_build,
    storage_resident_join,
    storage_target_join,
    supervisor_manifest,
    tal_copy_checker,
    trace,
)
from vos.atomic import atomic_path
from vos.receipts import digest_bytes

_STORAGE_BASE: Final = 0x80600000
_GRAPH_BASE: Final = 0x80500000
_INPUTS: Final = (
    "tools/vos", *assembly_sources.PACKAGE, "tools/generated", "tools/composer", "tools/uv.lock", "tools/pyproject.toml",
    "firmware", "kernel", "components/storage", "components/supervisor", "components/copy-service",
    boot.CONTRACT, boot_handoff.MAIN_CONFIG, compiler_provenance.Q39_LOCK, "interfaces",
    "model/model/sys/platform.sail", "model/model/core/cap_format.sail",
    storage_target_join.EXCHANGE, storage_target_join.PLACEMENT,
)


@dataclass(frozen=True)
class Lifecycle:
    sections: tuple[image.FixedSection, ...]
    symbols: dict[str, int]
    windows: tuple[int, int]
    bitmap: tuple[int, int]
    bound: dict[str, object]
    manifest: bytes
    grants: list[dict[str, int | str | bool]]
    supervisor_stream: str
    kernel_stream: str


def _adapter(kernel_stream: str, supervisor_stream: str, windows: tuple[int, int],
             bitmap: tuple[int, int], boundary: int, successor: int, tohost: int) -> str:
    """Keep the development handoff's broad reset grants in the privileged continuation."""
    setup = f"""
    auipcc c20, 0
    li x5, {successor}
    csetaddr c20, c20, x5
    csealentry c20, c20
    sc c20, 96(c31)"""
    transfer = """
    lc c20, 96(c31)
    sc cnull, 96(c31)
    lc c1, 0(c31)
    sc cnull, 0(c31)
    cmove c5, cnull
    cspecialrw cnull, mtdc, c5
    cclear 0, 0xfffd
    cclear 1, 0xffef
roster_enter_storage:
    cjr c20"""
    terminal = """
    li x5, 8
    csetbounds c20, c20, x5
    li x5, 6
    candperm c20, c20, x5
    sc cnull, 96(c31)
    sc cnull, 0(c31)
    cmove c5, cnull
    cspecialrw cnull, mtdc, c5
    cclear 0, 0xffbf
    cclear 1, 0xffef"""
    source = lifecycle_target.source(
        kernel_stream, supervisor_stream, windows, bitmap, boundary, initial_empty=True,
        image_manifest=True, init_extra=setup, dispatch_handler=transfer, before_report=terminal)
    return kernel_target.replace_once(source, "li x5, tohost", f"li x5, {tohost}")


def _lifecycle(root: Path, work: Path, compiler: Path, successor: int, tohost: int,
               policy: bytes) -> Lifecycle:
    """Run the timer consumer through dispatchability before entering the storage switcher."""
    unit, snapshot, manifest = lifecycle_target.manifest_unit(root, work)
    if manifest.ljust(supervisor_manifest.SLOT, b"\0") != policy:
        raise ValueError("compiled and installed manifest inputs differ")
    unit_bytes = unit.read_bytes()
    args = [str(compiler), "-Werror", "-fverifiedos-typed",
            f"-I{root / 'components/supervisor/include'}", f"-I{root / 'kernel/include'}"]
    kernel = compiler_diff.compile_c([*args, "-DVOS_JOIN_IMAGE_MANIFEST", "-DVOS_JOIN_KERNEL"],
                                     unit, work / "kernel", timeout=180)
    supervisor = compiler_diff.compile_c(args, root / "components/supervisor/test/context_join.c",
                                         work / "supervisor", timeout=180)
    lifecycle_target.manifest_unchanged(root, work, snapshot)
    if unit.read_bytes() != unit_bytes or kernel.stream is None or supervisor.stream is None:
        raise ValueError(f"lifecycle compilation refused or inputs changed: {kernel.diagnostics} {supervisor.diagnostics}")
    kernel_stream, supervisor_stream = kernel.stream, supervisor.stream
    bound = lifecycle_target.longest_path(lifecycle_target.instruction_counts(kernel_stream))
    steps = bound["padded_boundary_steps"]
    if type(steps) is not int or steps <= 0:
        raise ValueError("no finite timer boundary")
    windows = boot_handoff.timer_windows(root)
    imports = {supervisor_manifest.SYMBOL: lifecycle_target.IMAGE_MANIFEST_BASE}

    def assemble(bitmap: tuple[int, int], boundary: int) -> asm.Assembler:
        source = _adapter(kernel_stream, supervisor_stream, windows, bitmap, boundary, successor, tohost)
        return asm.Assembler(source, "lifecycle", text_base=lifecycle_target.TEXT_BASE,
                             data_base=lifecycle_target.DATA_BASE, externals=imports)

    probe = assemble((0, 1), steps)
    probe.assemble()
    bitmap = kernel_target.revocation_window(root, probe.symbols["grant_slots"])
    program = assemble(bitmap, steps)
    (code, data), _, entry = program.assemble(record_sites=True)
    symbols = program.symbols | imports
    if (entry != code.addr or entry != symbols["kernel_text_base"]
            or bitmap != kernel_target.revocation_window(root, symbols["grant_slots"])
            or symbols["supervisor_entry"] != symbols["kernel_text_end"]
            or symbols["supervisor_text_end"] != entry + len(code.data)):
        raise ValueError("lifecycle entry, extent or revocation window changed")
    split = symbols["supervisor_entry"] - entry
    sections = (
        image.FixedSection(".text.kernel", entry, bytes(code.data[:split]), executable=True),
        image.FixedSection(".text.supervisor", entry + split, bytes(code.data[split:]), executable=True),
        image.FixedSection(".data.kernel", data.addr, bytes(data.data), writable=True),
        image.FixedSection(supervisor_manifest.SECTION, lifecycle_target.IMAGE_MANIFEST_BASE, policy),
    )
    grants = scalar_wiring.roster_sites(root, program, sections[0].data, sections[2].data, successor,
                                       boundary=steps, tohost=tohost)
    return Lifecycle(sections, symbols, windows, bitmap, bound, manifest, grants, supervisor_stream, kernel_stream)


def _inventory(blob: bytes, sections: tuple[image.FixedSection, ...],
               entries: dict[int, str], tohost: int) -> image.ExecutableImage:
    """Match all payload loads, including the bytes, permissions, and symbol of each entry."""
    loads = image.read_fixed_loads(blob)
    if (tuple(entries.values()) != composition_roster_image.ROSTER_MEMBERS
            or loads.entry != next(iter(entries))):
        raise ValueError("initial PC or image member ranks differ")
    by_address = {s.address: s for s in loads.segments}
    for section in sections:
        if by_address.get(section.addr) != image.LoadSegment(section.addr, section.p_flags, section.data):
            raise ValueError(f"installed {section.name} differs from its producer")
    executable = image.ExecutableImage(tuple((s.address, s.data) for s in loads.segments if s.flags & image.PF_X))
    _, _, symbols = package_artifacts._elf_symbols(blob)
    for address, name in entries.items():
        if executable.word(address) is None:
            raise ValueError(f"missing aligned executable entry for {name}")
        if name != "mmode-firmware":
            starts = [value for label, _, _, value in symbols if label == f"{name}._start".encode()]
            if starts != [address]:
                raise ValueError(f"missing or substituted entry for {name}")
    htif = [s for s in loads.segments if s.address <= tohost and tohost + 8 <= s.address + len(s.data)]
    if tohost % 8 or len(htif) != 1 or htif[0].flags != image.PF_R | image.PF_W:
        raise ValueError("invalid HTIF placement")
    if [value for label, _, _, value in symbols if label == b"tohost"] != [tohost]:
        raise ValueError("substituted HTIF symbol")
    if any(htif[0].data[tohost - htif[0].address:tohost - htif[0].address + 8]):
        raise ValueError("nonzero HTIF initializer")
    return executable


def _payload(lifecycle: Lifecycle, storage: storage_resident_join.Product, probe: composition_copy_probe._Case,
             member: composition_copy_member._Member, graph: bytes,
             ) -> tuple[bytes, tuple[image.FixedSection, ...], dict[int, str]]:
    kernel, supervisor = lifecycle.sections[:2]
    switcher, data, client, service = probe.loads.segments
    sections = (
        *lifecycle.sections,
        image.FixedSection(".handler_graph", _GRAPH_BASE, graph),
        *storage.sections,
        image.FixedSection(".copy.switcher", switcher.address, switcher.data, executable=True),
        image.FixedSection(".copy.data", data.address, data.data, writable=True),
        image.FixedSection(".copy.client", client.address, client.data, executable=True),
        image.FixedSection(".text.copy-service", service.address, service.data, executable=True),
    )
    if len({s.name for s in sections}) != len(sections):
        raise ValueError("ambiguous payload section names")
    entries = {kernel.addr: "kernel", supervisor.addr: "supervisor", storage.crypto_entry: "crypto-core",
               storage.storage_entry: "storage", service.address: "copy-service"}
    symbols = {"tohost": (".copy.data", probe.tohost),
               supervisor_manifest.SYMBOL: (supervisor_manifest.SECTION, lifecycle_target.IMAGE_MANIFEST_BASE)}
    for address, name in entries.items():
        homes = [s.name for s in sections if s.executable and s.addr <= address < s.addr + len(s.data)]
        if len(homes) != 1:
            raise ValueError(f"ambiguous or missing code for {name}")
        symbols[f"{name}._start"] = (homes[0], address)
    for name, address in member.details["public_abi_addresses"].items():
        symbols[f"copy-service.{name}"] = (".text.copy-service", address)
    payload = image.elf_bytes(sections, symbols, kernel.addr)
    image.read_fixed_loads(payload)
    return payload, sections, entries


def _execute(directory: Path, simulator: Path, profile: bytes, blob: bytes, payload: bytes,
             executable: image.ExecutableImage, entries: dict[int, str], storage: storage_resident_join.Product,
             lifecycle: Lifecycle, probe: composition_copy_probe._Case,
             member: composition_copy_member._Member, config: copy_service.Config) -> dict[str, object]:
    """Dispatch each stage's records from the same stream. Keep only the bounded copy tail in RAM."""
    compare = authenticated_kernel_boot.ComparisonObserver(payload)
    resident = storage_resident_join.Observer(storage)
    private = next(s.addr for s in storage.sections if s.name == ".storage.private")
    slots = roster_cleanup.Observer(private, lifecycle.symbols["kernel_private"])
    copy_lines: list[str] = []
    lifecycle_log = directory / "lifecycle.log"
    stage = "boot"
    starts = {lifecycle.sections[0].addr: "kernel", storage.entry: "storage", probe.loads.entry: "copy"}
    transfers: list[tuple[str, int]] = []
    profile_path = directory / "profile.json"
    elf_path = directory / "roster.elf"
    profile_path.write_bytes(profile)
    elf_path.write_bytes(blob)

    def check_inputs() -> None:
        if elf_path.read_bytes() != blob or profile_path.read_bytes() != profile:
            raise ValueError("staged image or profile changed")

    check_inputs()
    with lifecycle_log.open("w", encoding="utf-8", newline="\n", buffering=1024 * 1024) as stream:
        def feed(line: str) -> None:
            nonlocal stage
            if stage == "boot":
                compare.feed(line)
            parsed = trace.parse_commit_line(line)
            if parsed is None:
                return
            kind, order, fields, _ = parsed
            if kind == "I" and fields[0] in starts and fields[1] != 0 and order is not None:
                stage = starts[fields[0]]
                transfers.append((stage, order))
            if stage != "boot":
                slots.feed(kind, order, fields)
            if stage == "kernel":
                stream.write(line)
            elif stage == "storage":
                resident.feed(kind, order, fields)
            elif stage == "copy":
                if len(copy_lines) >= 500000:
                    raise ValueError("copy execution exceeded the protected probe trace limit")
                copy_lines.append(line)
            if kind == "T" and (stage != "kernel" or fields != (1, 7)):
                raise ValueError(f"unexpected {stage} trap: {fields}")

        console = directory / "console.log"
        command = [str(simulator), "--config", str(profile_path), "--trace-commit",
                   "--terminal-log", str(console), "--inst-limit", "24000000", str(elf_path)]
        observation = boot.boot_image(command, console, entries, probe.tohost, 900, cwd=directory,
                                      image_word=executable.word, strict_trace=True, line_observer=feed)
    check_inputs()
    findings = boot.run_findings(observation, {"members": [{"id": name} for name in entries.values()]})
    if findings or observation.console or [stage for stage, _ in transfers] != ["kernel", "storage", "copy"]:
        raise ValueError(f"joined boot refused: {findings}, transfers {transfers}")
    effects = lifecycle_target.observations(
        lifecycle_log, lifecycle.symbols, lifecycle.windows, lifecycle.bitmap, lifecycle.bound,
        expected_manifest=lifecycle.manifest, loaded_manifest=lifecycle.manifest)
    if not effects["ok"]:
        raise ValueError(f"lifecycle observation failed: {effects['facts']}")
    copy = copy_switch_trace.observe(probe.loads, probe.offsets, member.text, config, copy_lines, None,
                                     service_prefix=member.details["entry_bytes"])
    if copy["calls"][0]["sentry"] != member.details["required_start_sentry"]:
        raise ValueError("copy startup sentry differs from installed producer")
    return {"expected": boot.expected_block(observation, digest_bytes(blob)),
            "events": observation.projection.events, "htif_exit": observation.projection.htif_exit,
            "transfers": transfers, "comparison": compare.finish(), "lifecycle": effects,
            "resident": resident.finish(), "copy": copy, "privileged_slots": slots.finish()}


def run(root: Path, lane: Path, build: Path, compiler: Path, output: str, *,
        build_source: Path | None = None, openssl_root: Path | None = None) -> dict[str, object]:
    """Capture and replay the same installed ELF on one source-bound simulator."""
    root = root.resolve()
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("roster probe requires a fresh output directory")
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    simulator_inputs = shared_simulator.read(root, simulator, receipt, build_source)
    inputs: dict[Path, bytes] = {}
    sources = receipts.inputs(root, *_INPUTS)
    lock = compiler_provenance.q39_lock(root)
    provenance, provenance_files = compiler_provenance.read(compiler, lock)
    policy, graph, tables = composition_roster_image.load_checked_tables(root)
    member = composition_copy_member._assemble(*composition_copy_member._recover(root, inputs), "upper")
    build_sha = digest_bytes(composition_copy._capture(inputs, receipt))
    if member.details["compiler_sha256"] != provenance["compiler_sha256"]:
        raise ValueError("copy product and selected compiler differ")
    config = copy_service.configuration(root)
    probe = composition_copy_probe._case(member, config, guard=False)
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(profile, dict) or not isinstance(platform := profile.get("platform"), dict):
        raise TypeError("profile lacks a platform")
    platform["instructions_per_tick"] = 1
    profile_bytes = composer.canonical_bytes(profile)
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="roster-", dir=lane) as temporary:
        work = Path(temporary)
        print("Preparing scalar lifecycle and protected services", flush=True)
        storage = storage_resident_join._build(root, work / "storage", compiler, lock=lock, base=_STORAGE_BASE,
                                               successor=probe.loads.entry, tohost=probe.tohost)
        if storage.compiler_sha256 != provenance["compiler_sha256"]:
            raise ValueError("storage compiler differs from the copy product")
        lifecycle = _lifecycle(root, work / "lifecycle", compiler, storage.entry, probe.tohost, policy)
        payload, sections, payload_entries = _payload(lifecycle, storage, probe, member, graph)
        storage_grants = roster_wiring.storage_sites(
            sections, tohost=probe.tohost, binding=storage.crypto_entry, symbols=storage.symbols)
        installed = authenticated_kernel_boot.install(root, work / "signed", payload, openssl_root=openssl_root)
        blob = installed.image
        entries = {installed.entry: "mmode-firmware", **payload_entries}
        executable = _inventory(blob, sections, entries, probe.tohost)
        copy_entry = member.details["entry"]
        copy_bytes = next(s.data for s in image.read_fixed_loads(blob).segments if s.address == copy_entry)
        structural = tal_copy_checker.check_member(
            copy_bytes, copy_entry, {"_start": copy_entry, **member.details["public_abi_addresses"]})
        print("Checking storage refusal with an empty provisioning fixture", flush=True)
        refusal = roster_cleanup.refusal(work, simulator, profile_bytes, storage, sections, probe.tohost)
        print(f"Capturing {len(entries)} first entries from {len(blob):,} ELF bytes", flush=True)
        observed = _execute(work, simulator, profile_bytes, blob, payload, executable, entries,
                            storage, lifecycle, probe, member, config)
        wiring = roster_copy.inspect(sections, {"_start": copy_entry, **member.details["public_abi_addresses"]},
                                     probe.tohost, config, observed["copy"])
        print(f"Replaying {observed['expected']}", flush=True)
        replay, drift = boot.observe_staged_image(
            simulator, work, profile_bytes, blob, entries, probe.tohost, inst_limit=24000000, timeout=900,
            executable=executable, keep_trace=False, strict_trace=True, staging_label="roster inputs",
            temporary_prefix="roster-replay-")
        findings = boot.run_findings(replay, {"members": [{"id": name} for name in entries.values()]})
        if drift or findings or boot.expected_block(replay, digest_bytes(blob)) != observed["expected"]:
            raise ValueError(f"boot replay differs: {drift + findings}")
    summary = {
        "schema_version": 1, "scope": "single-image scalar development replay",
        "full_roster": False, "production_admission": False, "final_target_acceptance": False,
        "rot_release": False, "full_model_acceptance": "pending",
        "simulator_build_sha256": build_sha, "simulator_sha256": receipts.digest(simulator),
        "configuration_sha256": digest_bytes(profile_bytes), "compiler_sha256": provenance["compiler_sha256"],
        "entries": {name: addr for addr, name in entries.items()}, "tohost": probe.tohost,
        "capture_replayed": True, "expected": observed["expected"], "htif_exit": observed["htif_exit"],
    }
    record = {
        **summary, "compiler": provenance, "tables": tables, "inputs": sources,
        "copy_sources": member.producer, "installed_copy_structure": structural,
        "copy_wiring": wiring,
        "storage_source_sha256": storage.source_sha256, "installation": installed.report,
        "observations": observed, "storage_refusal": refusal, "timer_account": lifecycle.bound,
        "kernel_grants": lifecycle.grants, "storage_grants": storage_grants,
        "payload": [{"section": s.name, "base": s.addr, "bytes": len(s.data), "flags": s.p_flags,
                     "sha256": digest_bytes(s.data)} for s in sections],
    }
    roster_wiring.stages(record, lifecycle.sections[1])
    report = composer.canonical_bytes(record)
    composition_copy._stable(inputs)
    if (sources != receipts.inputs(root, *_INPUTS)
            or compiler_provenance.read(compiler, lock) != (provenance, provenance_files)
            or simulator_inputs != shared_simulator.read(root, simulator, receipt, build_source)
            or (policy, graph, tables) != composition_roster_image.load_checked_tables(root)):
        raise ValueError("roster inputs changed during execution")
    destination.mkdir(parents=True)
    files = {"roster.elf": blob, "profile.json": profile_bytes, "report.json": report}
    for name, data in files.items():
        with atomic_path(destination / name) as pending:
            pending.write_bytes(data)
            if pending.read_bytes() != data or any(
                    (destination / other).read_bytes() != raw for other, raw in files.items()
                    if name == "report.json" and other != name):
                raise ValueError("incomplete roster publication")
    return {**summary, "report_sha256": digest_bytes(report)}
