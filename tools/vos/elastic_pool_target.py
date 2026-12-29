# SPDX-License-Identifier: Apache-2.0
"""Exercise the [bounded pool history](../../components/pool/README.md#purecap-pool-acceptance)."""

import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from vos import (
    assembly_sources,
    compiler_diff,
    compiler_provenance,
    fixed_composition,
    image,
    memplan,
    python_dependencies,
    receipts,
    shared_simulator,
    simulator_build,
    storage_resident_join,
    trace,
)
from vos.atomic import atomic_path
from vos.copy_activation import Controller
from vos.holdfast_packet_caller import _BACKWARD, _FORWARD, _data_capability
from vos.storage_target_join import PLACEMENT, PROFILE

_UNIT = "components/pool/test/target_pool.c"
_INCLUDES = ("components/pool/include", "kernel/include", "components/supervisor/include")
_START = 0x80000000
_CODE = _START + 0x10000
_STACK = _START + 0x20000
_POOL = _START + 0x30000
_ARENA = _START + 0x40000
_GRANTS = _START + 0x41000
_HISTORY = _START + 0x42000
_HTIF = _START + 0x43000
_REGIONS = {
    2: (".stack", _STACK, 16384, 9),
    10: (".pool", _POOL, 16384, 9),
    11: (".arena", _ARENA, 256, 2),
    12: (".grants", _GRANTS, 96, 2),
    13: (".history", _HISTORY, 432, 2),
}
_IMPORTS = ("vos_kernel_retirement_mask", "vos_kernel_publication", "vos_kernel_retire", "vos_semantic_completion")


def _expected() -> tuple[tuple[int, ...], bytes, bytes]:
    granule = memplan.representable_granule(256)
    length = (129 + granule - 1) // granule * granule
    history = (
        0, 10, 0, length, 1, 1, 16, 0, 0, 2,  # allocation, narrowed access and release
        18, 0, 0, 18, 0, 0, 18, 11, 21, 0,  # each holder independently blocks the barrier
        0, 3, 11, 0, 4, 11, 0, 0, 0, length,  # both quarantine phases and reuse
        2, 2, 0, 0, 0, 14, 14, 14, 0, 0xa6, 1, 1, 0,  # stale attempts and intact fresh slot
        14, 14, 14, 14, 14, 14, 14, 0, 0xa6, 1, 1,  # each changed grant field alone
    )
    grants = b"".join(struct.pack("<II5Q", 7, 0, 4096, length, i, i, 19) for i in (1, 2))
    return history, grants, bytes(131) + b"\xa6" + bytes(124)


def _native(root: Path, work: Path, includes: list[str]) -> dict[str, str]:
    compiler = shutil.which("cc")
    if compiler is None:
        raise ValueError("pool probe requires a native C compiler")
    exe = work / "native"
    subprocess.run([compiler, "-std=c17", "-pedantic", "-Wall", "-Werror", "-Wstrict-prototypes",
                    "-DVOS_HOST_MODEL", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    *includes, root / _UNIT, "-o", exe], cwd=work, timeout=120, check=True)
    actual = subprocess.run([exe], cwd=work, timeout=30, check=True, stdout=subprocess.PIPE).stdout
    history, grants, arena = _expected()
    if actual != struct.pack(f"<{len(history)}Q", *history) + grants + arena:
        raise ValueError("native pool history, grant or backing mismatch")
    return {"compiler": receipts.digest(Path(compiler)), "executable": receipts.digest(exe),
            "output": receipts.digest_bytes(actual)}


def _switch(service: Controller) -> Controller:
    lines = [".text", "_start:", "cmove c4, c1"]
    for reg, (_, address, size, perm) in {**_REGIONS, 31: (".report", _HTIF, 8, 2)}.items():
        lines += [f"li x5, {address}", f"csetaddr c{reg}, c4, x5", f"li x5, {size}",
                  f"csetbounds c{reg}, c{reg}, x5", f"li x5, {254 if perm == 9 else 6}",
                  f"candperm c{reg}, c{reg}, x5"]
    lines += ["cspecialrw cnull, mtdc, c31", "li x5, 0", "cspecialrw cnull, mepcc, c5",
              "li x5, 16384", "cincoffset c2, c2, x5", "auipcc c1, 0", f"li x5, {_CODE}",
              "csetaddr c1, c1, x5", f"li x5, {len(service.text)}", "csetbounds c1, c1, x5",
              "li x5, 0x102", "candperm c1, c1, x5", "csealentry c1, c1",
              "auipcc c7, 0", f"li x5, {_START}", "csetaddr c7, c7, x5", "li x5, 4096",
              "csetbounds c7, c7, x5", "li x5, local_entry", "csetaddr c7, c7, x5",
              "li x5, 0x9ca", "candperm c7, c7, x5", "cjr c7", "local_entry:",
              "cclear 0, 0xc3f9", "cclear 1, 0xffff", "call:", "cjalr c1, c1, 0", "returned:",
              "li x5, 0", "cspecialrw c7, mtdc, c5", "slli x10, x10, 1", "ori x10, x10, 1",
              "sd x10, 0(c7)", "halt:", "j halt"]
    return storage_resident_join._assemble("\n".join(lines) + "\n", _START, reservation=4096)


def _elf(work: Path, service: Controller, switch: Controller) -> Path:
    elf = work / "pool.elf"
    regions = [image.FixedSection(name, base, bytes([0xad if reg == 11 else 0]) * size, writable=True)
               for reg, (name, base, size, _) in _REGIONS.items()]
    sections = [image.FixedSection(".switch", _START, switch.text.ljust(4096, b"\0"), executable=True),
                image.FixedSection(".service", _CODE, service.text, executable=True), *regions,
                image.FixedSection(".report", _HTIF, bytes(8), writable=True)]
    image.write_elf(elf, sections, {"tohost": (".report", _HTIF)}, _START)
    return elf


def _entry(registers: dict[int, tuple[int, int]], size: int) -> None:
    expected = dict.fromkeys(range(1, 32), (0, 0))
    expected[1] = (1, _data_capability(_CODE, size, 10) | _FORWARD)
    for reg, (_, base, length, perm) in _REGIONS.items():
        expected[reg] = (1, _data_capability(base, length, perm) + (length if reg == 2 else 0))
    for index, value in expected.items():
        if registers.get(index) != value:
            raise ValueError(f"pool sentry x{index}: expected {value}, saw {registers.get(index)}")


def _observations(stores: list[tuple[int, int, int, int]]) -> list[int]:
    history, grants, arena = _expected()
    observed = []
    records = bytearray(96)
    written: set[int] = set()
    backing = bytearray([0xad] * 256)
    changes = []
    for address, width, tag, value in stores:
        if width not in (1, 2, 4, 8) or tag or value >= 1 << (8 * width):
            raise ValueError("unexpected public pool store")
        if _ARENA <= address < _ARENA + 256 and width == 1:
            offset = address - _ARENA
            changes.append((len(observed), offset, value))
            backing[offset] = value
        elif _GRANTS <= address < address + width <= _GRANTS + 96:
            start = address - _GRANTS
            if ((len(observed), len(changes)) != ((2, 256) if start < 48 else (28, 513))
                    or any(i in written for i in range(start, start + width))):
                raise ValueError("unexpected grant publication")
            records[start:start + width] = value.to_bytes(width, "little")
            written.update(range(start, start + width))
        elif address == _HISTORY + len(observed) * 8 and width == 8:
            observed.append(value)
        else:
            raise ValueError(f"unexpected pool output at {address:#x}")
    if tuple(observed) != history:
        raise ValueError(f"pool status history differs: {observed}")
    if len(written) != 96 or records != grants:
        raise ValueError("pool grant fields differ")
    expected = [event for step, write, value in ((2, 7, 0x52), (28, 34, 0xa6))
                for event in [*((step, i, 0) for i in range(256)), (write, 131, value)]]
    if changes != expected or backing != arena:
        raise ValueError("pool zeroing or write history differs")
    return observed


def _observe(log: Path, service: Controller, switch: Controller) -> dict[str, Any]:
    words = {base + i * 4: word for base, program in ((_START, switch), (_CODE, service))
             for i, (word,) in enumerate(struct.iter_unpack("<I", program.text))}
    call, returned = (switch.symbols[s][1] for s in ("call", "returned"))
    forbidden = {service.symbols[name][1] for name in _IMPORTS}
    labels = {address: label for label, (_, address) in service.symbols.items() if label.startswith("vos_pool_")}
    registers: dict[int, tuple[int, int]] = {0: (0, 0)}
    digest = trace.CommitDigest()
    count = pc = 0
    order = None
    state = "init"
    calls = []
    stores = []
    pending = None
    with log.open(encoding="utf-8") as lines:
        for line in lines:
            event = trace.parse_commit_line(line)
            if event is None:
                if line[:2] in ("I ", "T ", "R ", "W ", "X ", "C ", "S "):
                    raise ValueError("malformed pool trace")
                continue
            kind, ordinal, fields, normalized = event
            digest.add(normalized)
            if state == "done" or kind == "T" or (not count and kind != "I"):
                raise ValueError(f"unexpected pool record {normalized} after {pc:#x}")
            if kind == "I":
                pc, word = fields
                if (ordinal is None or (order is not None and ordinal != order + 1) or words.get(pc) != word
                        or (not count and pc != _START) or pending is not None):
                    raise ValueError(f"pool word, order or missing store at {pc:#x}")
                order = ordinal
                count += 1
                if state == "init" and pc == call:
                    _entry(registers, len(service.text))
                    state = "transfer"
                elif state == "transfer":
                    link = (_data_capability(_START, 4096, 13) + returned - _START) | _BACKWARD
                    if pc != _CODE or registers[1] != (1, link):
                        raise ValueError("wrong pool entry or return authority")
                    state = "active"
                elif state == "active" and pc == returned:
                    if registers[10] != (0, 0):
                        raise ValueError("pool history returned failure")
                    state = "return"
                if (pc >= _CODE) != (state == "active") or pc in forbidden:
                    raise ValueError(f"unexpected pool domain or kernel import at {pc:#x}")
                if pc in labels:
                    calls.append(labels[pc])
                if state == "active" and (store := storage_resident_join._store(word)) is not None:
                    source, offset, base, width, cap = store
                    tag, value = registers[source]
                    if not registers[base][0]:
                        raise ValueError("untagged pool store address")
                    address = (registers[base][1] & ((1 << 36) - 1)) + offset
                    pending = address, width, tag if cap else 0, value % (1 << (8 * width))
            elif kind == "X":
                reg, tag, value = fields
                registers[reg] = (tag, value)
            elif state == "active":
                if kind not in ("R", "W"):
                    raise ValueError("privileged pool effect")
                address, width, tag, value = fields
                if not any(base <= address < address + width <= base + size for _, base, size, _ in _REGIONS.values()):
                    raise ValueError("pool access outside grants")
                if kind == "W":
                    if fields != pending:
                        raise ValueError("pool store differs from instruction")
                    pending = None
                    if address >= _ARENA:
                        stores.append((address, width, tag, value))
            elif kind in ("R", "W"):
                if state != "return" or kind != "W" or fields != (_HTIF, 8, 0, 1):
                    raise ValueError("unexpected controller access")
                state = "done"
    if state != "done":
        raise ValueError(f"missing pool HTIF after {pc:#x}")
    if calls.count("vos_pool_release") != 9 or calls.count("vos_pool_barrier") != 4:
        raise ValueError("missing pool release or barrier")
    return {"history": _observations(stores), "calls": calls, "retired": count, "trace_digest": digest.hexdigest()}


def _inputs(root: Path) -> dict[str, str]:
    names = [*assembly_sources.INPUTS, PLACEMENT, PROFILE, "tools/vos/cli/copy_service.py", _UNIT,
             "components/pool/src/elastic_pool.c", compiler_provenance.Q39_LOCK,
             *python_dependencies.sources(root, ("tools/vos/elastic_pool_target.py",))]
    files = [*(root / name for name in names), *(p for d in _INCLUDES for p in (root / d).glob("*.h"))]
    return {path.relative_to(root).as_posix(): receipts.digest(path) for path in files}


def run(root: Path, lane: Path, compiler: Path, build: Path, producer: Path | None, output: str) -> dict[str, Any]:
    destination = fixed_composition.store_path(root, output)
    if destination.exists():
        raise ValueError("pool probe requires fresh output")
    lock = compiler_provenance.q39_lock(root)
    tool = compiler_provenance.read(compiler, lock)
    if tool[0]["compiler_sha256"] != compiler_provenance.Q39_COMPILER_SHA256:
        raise ValueError("pool probe requires the retained Q39 compiler")
    inputs = _inputs(root)
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    shared_simulator.read(root, simulator, receipt, producer)
    hashes = receipts.digest(simulator), receipts.digest(receipt)
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pool-", dir=lane) as temp:
        work = Path(temp)
        includes = [f"-I{root / d}" for d in _INCLUDES]
        native = _native(root, work, includes)
        flags = [str(compiler), "-Werror", "-fverifiedos-typed", *includes,
                 "-fverifiedos-profile", str(root / PROFILE), "-fverifiedos-composition", str(root / PLACEMENT)]
        result = compiler_diff.compile_c(flags, root / _UNIT, work / "compiled", timeout=180)
        if result.stream is None:
            raise ValueError(f"pool service compilation: {result.diagnostics}")
        source = ".text\n_start:\n j pool_history\n" + compiler_diff.normalize(result.stream)
        service = storage_resident_join._assemble(source, _CODE)
        header = (root / _INCLUDES[0] / "vos_elastic_pool.h").read_text(encoding="utf-8")
        api = set(re.findall(r"\b(vos_(?:pool|domain)_\w+)\s*\(", header))
        if not api or api != {name for name in service.symbols if name.startswith(("vos_pool_", "vos_domain_"))}:
            raise ValueError("pool target exports differ from the public interface")
        switch = _switch(service)
        elf = _elf(work, service, switch)
        identity = receipts.digest(elf)
        log = work / "trace.log"
        with log.open("wb") as stream:
            run = subprocess.run([simulator, "--config", root / PROFILE, "--inst-limit", "1000000",
                                  "--trace-commit", elf], cwd=work, timeout=120, check=False,
                                 stdout=stream, stderr=subprocess.STDOUT)
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 1024))
            tail = stream.read().decode()
        report = _observe(log, service, switch)
        if run.returncode or compiler_diff.htif_verdict(tail, run.returncode)[:2] != ("pass", 0):
            raise ValueError(f"pool probe result: {tail}")
        if (receipts.digest(elf) != identity or _inputs(root) != inputs or compiler_provenance.read(compiler, lock) != tool
                or hashes != (receipts.digest(simulator), receipts.digest(receipt))):
            raise ValueError("pool probe inputs changed")
    report.update(compiler=tool[0], inputs=inputs, native=native, simulator_sha256=hashes[0],
                  receipt_sha256=hashes[1], elf_sha256=identity, assembly_sha256=receipts.digest_bytes(result.stream.encode()),
                  text_sha256=receipts.digest_bytes(service.text), text_bytes=len(service.text), htif_exit=0,
                  symbols=sorted(api),
                  live_kernel_effects=False, installed_authority=False)
    destination.mkdir(parents=True)
    path = destination / "report.json"
    with atomic_path(path) as pending:
        pending.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"report": output, "report_sha256": receipts.digest(path), "retired": report["retired"]}
