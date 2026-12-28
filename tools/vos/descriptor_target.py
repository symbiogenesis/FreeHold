# SPDX-License-Identifier: Apache-2.0
"""Replay the staged descriptor on the scalar target with a byte-pointer adapter."""

import re
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from vos import (
    asm,
    boot,
    compiler_diff,
    compiler_provenance,
    descriptor_trial,
    env,
    holdfast_stage,
    image,
    receipts,
    shared_simulator,
    trace,
)
from vos.descriptor_trial import Profile, Trial

_SIGNATURE = "uintptr_t descriptor_check(uintptr_t bs, uintptr_t len)"
_OFFSET = re.compile(re.escape("_br2_load((uintptr_t)(((char*)(bs))+(((uintptr_t)1ULL)*((uintptr_t)")
                     + r"([0-9]+)" + re.escape("ULL))), 1)"))
_CALLER = """
unsigned long staged(unsigned char *bank, unsigned long a, unsigned long b,
                     unsigned long extent, unsigned long capacity, unsigned long count) {
    struct holdfast_span_byte src = { .cursor=a, .base=a, .length=extent,
        .tag=1, .perm_read=1, .perm_write=0 };
    struct holdfast_span_byte dst = { .cursor=b, .base=b, .length=capacity,
        .tag=1, .perm_read=1, .perm_write=1 };
    if (!StageInto(bank, &dst, &src, count)) {
        return 0UL;
    }
    return 1UL + descriptor_check(bank + b, count);
}
"""


def _adapt(stage: str, header: str) -> str:
    """Select the used lowering definitions and specialize only constant byte loads."""
    if header.count(_SIGNATURE) != 1:
        raise ValueError("ambiguous generated header entry")
    body = header[header.index(_SIGNATURE):].replace(_SIGNATURE, _SIGNATURE.replace("uintptr_t bs",
                                                                                     "const unsigned char *bs"))
    body, loads = _OFFSET.subn(r"bs[\1]", body)
    if not loads or "_br2_" in body or len(re.findall(r"\bbs\b", body)) != loads + 1 or "#include" in body:
        raise ValueError("unrecognized generated descriptor operation")

    def definition(start: str, end: str) -> str:
        if stage.count(start) != 1:
            raise ValueError(f"ambiguous staging definition {start}")
        first = stage.index(start)
        return stage[first:stage.index(end, first) + len(end)]

    span = definition("struct holdfast_span_byte {", "\n};")
    read = definition("static inline unsigned char holdfast_span_read(", "\n}")
    function = stage[stage.rindex("static inline int StageInto("):]
    return "\n".join(("typedef unsigned long uintptr_t;", span, read, function, body, _CALLER))


def _selection(profile: Profile) -> list[Trial]:
    """Retain both orders for each layout and deadline form, plus boundary refusals."""
    selected: dict[tuple[int, ...], Trial] = {}
    for item in descriptor_trial.trials(profile):
        tag = item.bank[item.src]
        if tag >= len(profile.layouts):
            key = (-1,)
        else:
            layout = profile.layouts[tag]
            present = item.bank[item.src + layout.tail] if layout.deadline else 0
            if item.count == item.extent == item.capacity:
                key = (tag, present, int(item.src < item.dst))
            elif tag == 0 and item.count > min(item.capacity, item.extent):
                key = (tag, -1, item.extent, item.capacity, item.count)
            elif tag == 0 and item.count in (layout.minimum - 1, layout.minimum, layout.minimum + 1):
                events: list[str] = []
                status = profile.check(item.bank[item.src:item.src + item.count], item.dst, events)
                if status != profile.invalid:
                    continue
                key = (tag, -2, item.count, len(events))
            else:
                continue
        selected.setdefault(key, item)
    return list(selected.values())


def _harness(stream: str, inputs: list[Trial]) -> str:
    setup, end = compiler_diff.PROLOGUE.split("        call    main\n")
    data = []
    for i, item in enumerate(inputs):
        size = len(item.bank)
        setup += f"""        li t0, bank_{i}
        csetaddr c10, c4, t0
        csetboundsimm c10, c10, {size}
        li a1, {item.src}
        li a2, {item.dst}
        li a3, {item.extent}
        li a4, {item.capacity}
        li a5, {-1 if item.count == 2**64 - 1 else item.count}
        call staged
        li t0, result
        csetaddr c31, c4, t0
        sd a0, 0(c31)
"""
        data.append(f"        .align 8\nbank_{i}:\n        .byte " + ", ".join(map(str, item.bank)))
    return (compiler_diff.compose(stream, setup + "        li a0, 0\n" + end)
            + "        .align 3\nresult:\n        .dword 0\n" + "\n".join(data) + "\n")


type Effect = tuple[str, int, int, int, int]
type Symbols = dict[str, tuple[str, int]]


def _effects(profile: Profile, item: Trial, base: int, result: int, arm: str) -> list[Effect]:
    events, fits, status, final = item.outcome(profile, arm)
    bank = bytearray(item.bank)
    effects: list[Effect] = []
    for event in events:
        offset = int(event[1:])
        write = event.startswith("W")
        if write:
            bank[offset] = 0 if arm != "skip_fill" and len(effects) < item.capacity else final[offset]
        effects.append(("W" if write else "R", base + offset, 1, 0, bank[offset]))
    effects.append(("W", result, 8, 0, 1 + status if fits else 0))
    return effects


def _observe(lines: Iterable[str], symbols: Symbols, expected: list[Effect]) -> None:
    """Require every non-stack effect in order, including byte values, result stores and HTIF."""
    lo, hi = symbols["__vos_stack"][1], symbols["__vos_stack_top"][1]
    count = 0
    for line in lines:
        if not line.startswith(("R ", "W ", "T ")):
            continue
        record = trace.parse_commit_line(line)
        if record is None or record[0] == "T":
            raise ValueError(f"invalid staged descriptor trace: {line.rstrip()}")
        kind, _, (address, width, tag, value), _ = record
        if lo <= address and 0 < width <= hi - address:
            continue
        actual = kind, address, width, tag, value
        if count >= len(expected) or actual != expected[count]:
            raise ValueError(f"descriptor effect {count}: got {actual}, expected {expected[count:count + 1]}")
        count += 1
    if count != len(expected):
        raise ValueError(f"incomplete descriptor trace: {count} of {len(expected)} effects")


def _replay(work: Path, source: str, profile: Profile, inputs: list[Trial], compiler: Path,
            simulator: Path, configuration: bytes, arm: str) -> dict[str, Any]:
    work.mkdir()
    path = work / "staged.c"
    path.write_text(source, encoding="utf-8")
    compiled = compiler_diff.compile_c([str(compiler), "-Werror", "-fverifiedos-typed"], path, work / "compile")
    if compiled.stream is None:
        raise ValueError(f"{arm}: compiler refused the adapted descriptor: {compiled.diagnostics}")
    assembly = _harness(compiled.stream, inputs)
    sections, symbols, entry = asm.Assembler(assembly, "staged.s").assemble()
    executable = image.ExecutableImage(tuple((s.addr, bytes(s.data)) for s in sections if s.executable))
    blob = image.elf_bytes(sections, symbols, entry)
    tohost = symbols["tohost"][1]
    expected: list[Effect] = []
    distinguish = False
    for i, item in enumerate(inputs):
        base, result = symbols[f"bank_{i}"][1], symbols["result"][1]
        effects = _effects(profile, item, base, result, arm)
        if arm != "trace" and effects != _effects(profile, item, base, result, "trace"):
            distinguish = True
        expected.extend(effects)
    expected.append(("W", tohost, 8, 0, 1))
    observed, findings = boot.observe_staged_image(
        simulator, work, configuration, blob, {entry: "staged"}, tohost, inst_limit=1_000_000, timeout=90,
        executable=executable, keep_trace=True, strict_trace=True, staging_label="descriptor inputs",
        temporary_prefix="staged-descriptor-")
    findings.extend(boot.run_findings(observed, {"members": [{"id": "staged"}]}))
    if findings:
        raise ValueError(f"{arm}: {findings[:3]}")
    with (work / "trace.log").open(encoding="utf-8") as lines:
        _observe(lines, symbols, expected)
    if arm != "trace" and not distinguish:
        raise ValueError(f"{arm}: compiled control survived")
    return {"source_sha256": receipts.digest(path), "assembly_sha256": receipts.digest_bytes(assembly.encode()),
            "elf_sha256": receipts.digest_bytes(blob), "trace_digest": observed.projection.trace_digest,
            "instructions": observed.projection.retired, "nonstack_effects": len(expected),
            "text_bytes": sum(len(s.data) for s in sections if s.executable)}


def _controls(code: str) -> dict[str, str]:
    invoke = "descriptor_check(bank + b, count)"
    sites = {
        "external_header": (invoke, "descriptor_check(bank + a, count)"),
        "use_capacity": (invoke, "descriptor_check(bank + b, capacity)"),
        "skip_fill": (holdfast_stage._FILL, "(void)octet;"),
        "wrong_byte": (holdfast_stage._COPY, f"(*item) = {holdfast_stage._READ} ^ 1U;"),
        "repeat_read": ("return 1UL + " + invoke,
                        "if (count) { (void)holdfast_span_read(bank, &src, 0UL); }\n    return 1UL + " + invoke),
    }
    if any(code.count(site) != 1 for site, _ in sites.values()):
        raise ValueError("ambiguous target control site")
    return {arm: code.replace(site, change) for arm, (site, change) in sites.items()}


def run(root: Path, header: bytes, stage: bytes, receipt: bytes, compiler: Path, simulator: Path,
        build_receipt: Path, *, build_source: Path | None = None) -> dict[str, Any]:
    code = _adapt(*descriptor_trial.checked_sources(root, header, stage, receipt))
    profile = Profile.load(root)
    inputs = _selection(profile)
    configuration = (root / "model/config/verifiedos.json").read_bytes()
    lock = compiler_provenance.q39_lock(root)
    producer = compiler_provenance.read(compiler, lock)
    if producer[0]["compiler_sha256"] != compiler_provenance.Q39_COMPILER_SHA256:
        raise ValueError("descriptor comparison requires the exact retained Q39 compiler")
    lane = env.load().lane_root
    checked = shared_simulator.read(root, simulator, build_receipt, build_source)
    lane.mkdir(parents=True, exist_ok=True)
    results = {}
    with tempfile.TemporaryDirectory(dir=lane) as work:
        controls = _controls(code)
        for arm, candidate in {"trace": code, **controls}.items():
            results[arm] = _replay(Path(work) / arm, candidate, profile, inputs,
                                   compiler, simulator, configuration, arm)
    if (producer != compiler_provenance.read(compiler, lock)
            or checked != shared_simulator.read(root, simulator, build_receipt, build_source)
            or configuration != (root / "model/config/verifiedos.json").read_bytes()):
        raise ValueError("target inputs changed during descriptor replay")
    return {"scope": "adapted-purecap-descriptor", "cases": len(inputs), "runs": results,
            "descriptor_sha256": receipts.digest_bytes(header), "stage_sha256": receipts.digest_bytes(stage),
            "receipt_sha256": receipts.digest_bytes(receipt), "compiler_sha256": producer[0]["compiler_sha256"],
            "simulator_sha256": receipts.digest(simulator), "profile_sha256": receipts.digest_bytes(configuration),
            "killed": list(controls)}
