# SPDX-License-Identifier: Apache-2.0
"""Run and validate HoldFast's purecap Q25bb copy client against frozen 498127d6 copy-service."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import deque
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Final, cast

_TOOLS = Path(__file__).resolve().parents[1]
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))

from vos import (  # noqa: E402
    asm,
    compiler_diff,
    compiler_provenance,
    copy_envelope,
    copy_package,
    copy_service,
    copy_target,
    corpus,
    holdfast_handoff_census,
    image,
    retained_evidence,
    trace,
)

FROZEN_SOURCE_REVISION: Final = "498127d6be3d1a70581ba4a9cc025c2d923e66f7"
HOLDFAST_CLIENT_C: Final = "tools/tests/fixtures/q25bb-copy-client.c"
HOLDFAST_CLIENT_H: Final = "tools/tests/fixtures/q25bb-copy-client.h"
FROZEN_PREPARED_OUTPUTS: Final[dict[str, str]] = {
    "include/copy_service_config.h": "6ac893cc25b83485f2efb22e83c0f65d863cb4de7a5a37c50ff134ed48b64d77",
    "include/vos_copy_atomic.h": "25d1e540f344f87a45132f2b781b181c3de458588c9ca5bd626414e99ca024fd",
    "include/vos_copy_notification.h": "d921b9ef8352d4dbdd2289c2c71388fdeb5642643523d0ec18283288f198ee57",
    "include/vos_copy_service.h": "2f7b774dc6c3caacba7988cf0db86d734ca2874bd9e6d22e5df6571bf0b5575f",
    "src/atomic_target.s": "876a29600dd43509389014df505276afa297c0076453781da16a10f9ff237449",
    "src/copy_service.c": "2997ffebcfa67f0bdb10f37470464bbb06750e2a66d3a5b764620132cbb9d85d",
    "src/notification_target.s": "949d971b8ad42f750d76367f1bc235912433d6ddc6cb28a71986efc427711e49",
    "src/package_unit.c": "bcc7bbbeb66c80940a2a659ef3361583951778151146bbfe1fd097eb5ab86af4",
    "src/target_layout.c": "5624fc53c6a53c23bd0620a9067585819dadf19ef16f5eef96cb81bc08880cc1",
}
FROZEN_MEMBERS: Final[dict[str, tuple[int, str]]] = {
    "compiled C": (4808, "a4d9ebf4439c5237ef4aaf8e8030f589b030bcad488701a036b7d2aacb91ee3a"),
    "src/atomic_target.s": (532, "80411cc51436678d7d3c514effc3230b82f247c92a1b74ec26388a100327e46e"),
    "src/notification_target.s": (
        96,
        "702fa545fd8ef32131913841d6ad19455dec63a406ae8cec8406b6890802d322",
    ),
}
COMPILER_SHA256: Final = "3dae6ac7bd5a074053130fdcaaab84c42030bdc24be9fff6a4b244db272252f8"
# [Q39's primary qualified compiler](../../docs/implementation/contained-compiler-port-decisions.md#qualification-and-reuse-verdict)
Q39_COMPILER_SHA256: Final = "72f7895dafb721732fbc31c8cd48fd0ac9d900dadc4f704405a5bd5d133cce7a"
COMPCERT_INI_SHA256: Final = "e0efcb8f02d749b406ed243e21408307f2189af136ae562a48b0d2044581550f"
RING_BYTES: Final = copy_target.RING_BYTES
DATA_BASE: Final = 0x80200000

TRIAL_PASS: Final = 0
TRIAL_EMPTY: Final = 2
TRIAL_STALE: Final = 3
TRIAL_DUPLICATE: Final = 5
TRIAL_TOO_SMALL: Final = 6
TRIAL_SNAPSHOT: Final = 7
TRIAL_SUFFIX: Final = 8
TRIAL_FRAME: Final = 9
TRIAL_FULL: Final = 11
TRIAL_PAYLOAD_LIMIT: Final = 14
CHERI_CAP_CAUSE: Final = 28
CHERI_CAP_TRAP_CODE: Final = compiler_diff.TRAP_BASE + CHERI_CAP_CAUSE
CHERI_CAP_BOUNDS_TRAP_CODE: Final = CHERI_CAP_TRAP_CODE
CHERI_CAP_BOUNDS_CAUSE: Final = CHERI_CAP_CAUSE

NEGATIVE_CONTROL_SPECS: Final[dict[str, tuple[str, tuple[int, ...], str]]] = {
    "mutated-payload-limit": ("fail", (TRIAL_PAYLOAD_LIMIT,), "c-mutation"),
    "mutated-snapshot-byte": ("fail", (TRIAL_SNAPSHOT,), "c-mutation"),
    "mutated-suffix-clobber": ("fail", (TRIAL_SUFFIX,), "c-mutation"),
    "mutated-refusal-output": ("fail", (TRIAL_EMPTY, TRIAL_TOO_SMALL), "c-mutation"),
    "mutated-stale-generation": ("fail", (TRIAL_STALE,), "c-mutation"),
    "mutated-duplicate-request": ("fail", (TRIAL_DUPLICATE,), "c-mutation"),
    "mutated-full-ring": ("fail", (TRIAL_FULL,), "c-mutation"),
    "mutated-too-small-dst": ("fail", (TRIAL_TOO_SMALL,), "c-mutation"),
    "mutated-overlapping-views": ("fail", (TRIAL_FRAME,), "client-mutation"),
    "mutated-narrow-arena-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "capability-bounds-narrowing",
    ),
    "mutated-read-only-arena-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "capability-permission-narrowing",
    ),
    "mutated-untagged-arena-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "capability-tag-clearing",
    ),
    "mutated-narrow-ring-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "ring-bounds-narrowing",
    ),
    "mutated-read-only-ring-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "ring-permission-narrowing",
    ),
    "mutated-untagged-ring-cap": (
        "trap",
        (CHERI_CAP_TRAP_CODE,),
        "ring-tag-clearing",
    ),
}

PARITY_CASE_MAP: Final[tuple[tuple[str, str], ...]] = (
    ("baseline", "baseline"),
    ("tightened_payload_limit", "mutated-payload-limit"),
    ("changed_staged_prefix", "mutated-snapshot-byte"),
    ("changed_suffix", "mutated-suffix-clobber"),
    ("changed_refusal_output", "mutated-refusal-output"),
)

_WRAPPER_MUTATION_KWARGS: Final[dict[str, dict[str, Any]]] = {
    "capability-bounds-narrowing": {"narrow_arena_by": 1},
    "capability-permission-narrowing": {"read_only_arena": True},
    "capability-tag-clearing": {"untagged_arena": True},
    "ring-bounds-narrowing": {"narrow_ring": True},
    "ring-permission-narrowing": {"read_only_ring": True},
    "ring-tag-clearing": {"untagged_ring": True},
}

NON_ACCEPTANCE_FLAGS: Final[dict[str, object]] = {
    "qualified_producer": False,
    "installed_entry": None,
    "production_admission": False,
    "trial_acceptance": False,
}

_STUB_SYMBOLS: Final = frozenset({
    "vos_copy_init_generation",
    "vos_copy_submit",
    "vos_copy_take",
})
_LOCAL_LABEL_RE: Final = re.compile(r"(?<![A-Za-z0-9_.$])\.L(\d+)\b")
_PAYLOAD_LIMIT_SYM_RE: Final = re.compile(r"\bvos_copy_payload_limit\b")
_GIT_REVISION_RE: Final = re.compile(r"[0-9a-f]{40}")
_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def arena_bytes_for(max_payload: int) -> int:
    """Return `HOLDFAST_COPY_TRIAL_ARENA_BYTES` for `VOS_COPY_MAX_PAYLOAD = max_payload`."""
    _require(max_payload > 0, "max_payload must be positive")
    view_bytes = max_payload + 1
    return 2 * view_bytes + 3


def power_of_two_ceil(size: int) -> int:
    """Return the smallest exact power of two >= `size`."""
    _require(size > 0, "size must be positive")
    return 1 << (size - 1).bit_length()


def entry_wrapper(
    arena_bytes: int,
    *,
    narrow_arena_by: int = 0,
    read_only_arena: bool = False,
    untagged_arena: bool = False,
    narrow_ring: bool = False,
    read_only_ring: bool = False,
    untagged_ring: bool = False,
) -> str:
    """Emit the purecap `main` entry wrapper constructing ring and arena capabilities."""
    _require(0 <= narrow_arena_by < arena_bytes, "invalid arena narrowing offset")
    _require(
        sum((
            narrow_arena_by > 0,
            read_only_arena,
            untagged_arena,
            narrow_ring,
            read_only_ring,
            untagged_ring,
        ))
        <= 1,
        "at most one capability mutation may be selected across arena and ring",
    )
    arena_extent = power_of_two_ceil(arena_bytes)
    lines = [
        ".text",
        "main:",
        "    cmove c5, c2",
        "    cincoffsetimm c2, c2, -16",
        "    sc c1, 0(c2)",
        "    sc c5, 8(c2)",
        "    call vos_copy_target_layout",
        "    li x5, 1",
        "    bne x10, x5, q25bb_layout_fail",
        "    li x31, q25bb_ring",
        "    csetaddr c10, c4, x31",
        f"    li x31, {RING_BYTES}",
        "    csetbounds c10, c10, x31",
        "    li x31, q25bb_arena",
        "    csetaddr c11, c4, x31",
        f"    li x31, {arena_extent}",
        "    csetbounds c11, c11, x31",
    ]
    if narrow_arena_by > 0:
        # Advance the cursor inside the exact power-of-two capability so the accessible
        # tail equals `arena_bytes - narrow_arena_by` bytes and faults at the upper edge.
        narrow_offset = arena_extent - (arena_bytes - narrow_arena_by)
        _require(0 < narrow_offset < arena_extent, "narrowing does not fit inside arena extent")
        lines.extend([
            f"    li x31, q25bb_arena + {narrow_offset}",
            "    csetaddr c11, c11, x31",
        ])
    elif read_only_arena:
        # Clear bit 2 (permit-store) via candperm so the arena capability becomes read-only.
        lines.extend([
            "    cgetperm x31, c11",
            "    andi x31, x31, -5",
            "    candperm c11, c11, x31",
        ])
    elif untagged_arena:
        # ccleartag is absent in the frozen dialect; under merged registers, an integer
        # write to x11 clears c11's validity tag while keeping its address.
        lines.append("    cgetaddr x11, c11")
    elif narrow_ring:
        # Advance c10 cursor inside q25bb_ring by RING_BYTES - 4096 so
        # vos_copy_init_generation faults at c10's upper bound with CHERI cause 28.
        ring_offset = RING_BYTES - 4096
        _require(0 < ring_offset < RING_BYTES, "ring narrowing offset must fit inside RING_BYTES")
        lines.extend([
            f"    li x31, q25bb_ring + {ring_offset}",
            "    csetaddr c10, c10, x31",
        ])
    elif read_only_ring:
        # Clear bit 2 (permit-store) via candperm so the ring capability becomes read-only.
        lines.extend([
            "    cgetperm x31, c10",
            "    andi x31, x31, -5",
            "    candperm c10, c10, x31",
        ])
    elif untagged_ring:
        # Under merged registers, writing x10 clears c10's validity tag while keeping its address.
        lines.append("    cgetaddr x10, c10")
    lines.extend([
        "    call holdfast_copy_trial",
        "    j q25bb_return",
        "q25bb_layout_fail:",
        "    li x10, 1",
        "q25bb_return:",
        "    lc c1, 0(c2)",
        "    lc c2, 8(c2)",
        "    ret",
        ".data",
        f"    .balign {RING_BYTES}",
        "q25bb_ring:",
        f"    .space {RING_BYTES}",
        f"    .balign {arena_extent}",
        "q25bb_arena:",
        f"    .space {arena_extent}",
    ])
    return "\n".join(lines) + "\n"


def _client_unit_source() -> str:
    """Closed-TU C wrapper supplying ABI declarations for external atomic entries."""
    return (
        '#define VOS_COPY_TARGET\n'
        '#include "q25bb-copy-client.h"\n'
        '#include "q25bb-copy-client.c"\n'
        "int vos_copy_init_generation(vos_copy_ring *ring, uint32_t generation)\n"
        "{\n"
        "    (void)ring;\n"
        "    (void)generation;\n"
        "    return 0;\n"
        "}\n"
        "int vos_copy_submit(vos_copy_ring *ring, uint32_t generation, uint32_t request,\n"
        "                    uint32_t operation, const uint8_t *source,\n"
        "                    size_t extent, size_t length, uint32_t *signal)\n"
        "{\n"
        "    (void)ring;\n"
        "    (void)generation;\n"
        "    (void)request;\n"
        "    (void)operation;\n"
        "    (void)source;\n"
        "    (void)extent;\n"
        "    (void)length;\n"
        "    (void)signal;\n"
        "    return 0;\n"
        "}\n"
        "int vos_copy_take(vos_copy_ring *ring, uint8_t *destination, size_t capacity,\n"
        "                  size_t *length, uint32_t *request)\n"
        "{\n"
        "    (void)ring;\n"
        "    (void)destination;\n"
        "    (void)capacity;\n"
        "    (void)length;\n"
        "    (void)request;\n"
        "    return 0;\n"
        "}\n"
    )


def prepare_client_assembly(raw_client_s: str) -> str:
    """Strip external ABI stub bodies and scope local labels/helpers in compiled client assembly."""
    normalized = compiler_diff.normalize(raw_client_s)
    lines = normalized.splitlines()
    blocks: list[tuple[str | None, list[str]]] = []
    current_sym: str | None = None
    current_lines: list[str] = []

    idx = 0
    while idx < len(lines):
        if (
            lines[idx].strip() == ".text"
            and idx + 2 < len(lines)
            and lines[idx + 1].strip().startswith(".globl ")
            and lines[idx + 2].strip().endswith(":")
        ):
            sym = lines[idx + 1].strip().split(None, 1)[1]
            label = lines[idx + 2].strip()[:-1]
            _require(sym == label, f"mismatched function block header: {sym} vs {label}")
            if current_lines or current_sym is not None:
                blocks.append((current_sym, current_lines))
            current_sym = sym
            current_lines = [lines[idx], lines[idx + 1], lines[idx + 2]]
            idx += 3
            continue
        current_lines.append(lines[idx])
        idx += 1
    if current_lines or current_sym is not None:
        blocks.append((current_sym, current_lines))

    seen_stubs: set[str] = set()
    kept_blocks: list[str] = []
    seen_entry = False
    for sym, block_lines in blocks:
        if sym in _STUB_SYMBOLS:
            seen_stubs.add(sym)
            continue
        if sym == "holdfast_copy_trial":
            seen_entry = True
        kept_blocks.append("\n".join(block_lines))

    _require(seen_stubs == _STUB_SYMBOLS, f"missing expected ABI stubs in client stream: {seen_stubs}")
    _require(seen_entry, "client stream missing holdfast_copy_trial")

    scoped = "\n".join(kept_blocks)
    if not scoped.endswith("\n"):
        scoped += "\n"
    scoped = _PAYLOAD_LIMIT_SYM_RE.sub("__q25bb_client_vos_copy_payload_limit", scoped)
    return _LOCAL_LABEL_RE.sub(r".L__q25bb_client_\1", scoped)


def _compile_package_unit(
    compiler: Path, config_path: Path, prepared: Path, recipe: Mapping[str, object], out_s: Path
) -> str:
    compiler_args = cast(list[str], recipe["compiler_arguments"])
    include_dirs = cast(list[str], recipe["include_directories"])
    translation_unit = cast(str, recipe["translation_unit"])
    argv = [
        str(compiler),
        "-conf",
        str(config_path),
        *compiler_args,
        *["-I" + d for d in include_dirs],
        translation_unit,
        "-o",
        str(out_s),
    ]
    done = subprocess.run(argv, cwd=prepared, capture_output=True, text=True, timeout=180, check=False)
    _require(
        done.returncode == 0 and out_s.is_file(),
        f"package_unit.c compilation failed: {(done.stderr + done.stdout).strip()}",
    )
    return compiler_diff.normalize(out_s.read_text(encoding="utf-8"))


def _compile_client_unit(
    compiler: Path,
    config_path: Path,
    prepared: Path,
    recipe: Mapping[str, object],
    client_c: Path,
    client_h: Path,
    scratch: Path,
    *,
    overlap_views: bool = False,
) -> str:
    scratch.mkdir(parents=True, exist_ok=True)
    staged_c = scratch / "q25bb-copy-client.c"
    staged_h = scratch / "q25bb-copy-client.h"
    if overlap_views:
        client_src = client_c.read_text(encoding="utf-8")
        target = "arena + HOLDFAST_COPY_TRIAL_DESTINATION_OFFSET"
        replacement = "arena + HOLDFAST_COPY_TRIAL_OVERLAPPING_OFFSET"
        _require(
            client_src.count(target) == 1,
            "cannot locate destination offset in q25bb-copy-client.c",
        )
        staged_c.write_text(client_src.replace(target, replacement, 1), encoding="utf-8")
    else:
        staged_c.write_bytes(client_c.read_bytes())
    staged_h.write_bytes(client_h.read_bytes())
    unit_c = scratch / "client_unit.c"
    unit_c.write_text(_client_unit_source(), encoding="utf-8")
    out_s = scratch / "client_unit.s"
    compiler_args = cast(list[str], recipe["compiler_arguments"])
    include_dirs = cast(list[str], recipe["include_directories"])
    argv = [
        str(compiler),
        "-conf",
        str(config_path),
        *compiler_args,
        "-DVOS_COPY_TARGET",
        f"-I{scratch}",
        *[f"-I{prepared / d}" for d in include_dirs],
        unit_c.name,
        "-o",
        str(out_s),
    ]
    done = subprocess.run(argv, cwd=scratch, capture_output=True, text=True, timeout=180, check=False)
    _require(
        done.returncode == 0 and out_s.is_file(),
        f"q25bb-copy-client.c compilation failed: {(done.stderr + done.stdout).strip()}",
    )
    return prepare_client_assembly(out_s.read_text(encoding="utf-8"))


def _assemble_and_check_extents(
    package_s: str,
    atomic_s: str,
    notification_s: str,
    client_s: str,
    wrapper_s: str,
    name: str,
    elf_path: Path,
    *,
    verify_frozen_extents: bool,
) -> tuple[bytes, dict[str, object]]:
    parts = [
        ("compiled C", package_s),
        ("src/atomic_target.s", atomic_s),
        ("src/notification_target.s", notification_s),
        ("client", client_s),
        ("wrapper", wrapper_s),
    ]
    stream = "".join(body for _, body in parts)
    refusals = compiler_diff.refusals(stream)
    _require(not refusals, f"{name}: assembly dialect refusals: {refusals[:5]}")
    assembler = asm.Assembler(compiler_diff.compose(stream), name, data_base=DATA_BASE)
    sections, symbols, entry = assembler.assemble()
    image.write_elf(elf_path, sections, symbols, entry)

    text_sec = next(sec for sec in sections if sec.name == ".text")
    members: dict[str, object] = {}
    cursor = compiler_diff.PROLOGUE.count("\n") + 1
    for label, body in parts:
        next_cursor = cursor + body.count("\n")
        if label in copy_envelope.MEMBER_GROUPS:
            sites = [site for site in assembler.sites if cursor <= site.source < next_cursor]
            _require(
                bool(sites) and all(site.section == ".text" for site in sites),
                f"{label} has no .text sites",
            )
            start, end = sites[0].address, sites[-1].address + 4
            _require(
                [site.address for site in sites] == list(range(start, end, 4)),
                f"{label} assembled instructions are noncontiguous",
            )
            raw_slice = bytes(text_sec.data[start - text_sec.addr : end - text_sec.addr])
            digest = _sha256(raw_slice)
            if verify_frozen_extents:
                exp_bytes, exp_sha = FROZEN_MEMBERS[label]
                _require(
                    len(raw_slice) == exp_bytes and digest == exp_sha,
                    f"{label} extent differs from frozen 498127d6 build: {len(raw_slice)} {digest}",
                )
            members[label] = {
                "start": hex(start),
                "end_exclusive": hex(end),
                "bytes": len(raw_slice),
                "sha256": digest,
                "vos_copy_symbols": {
                    sym: hex(addr)
                    for sym, (sec_name, addr) in sorted(symbols.items())
                    if sec_name == ".text" and start <= addr < end and sym.startswith("vos_copy_")
                },
            }
        cursor = next_cursor
    return elf_path.read_bytes(), members


def _apply_c_mutation(prepared_copy: Path, control_name: str) -> None:
    if control_name == "mutated-payload-limit":
        config_h = prepared_copy / "include/copy_service_config.h"
        original = config_h.read_text(encoding="utf-8")
        target = "if (operation == 0u) return 4096u;"
        replacement = "if (operation == 0u) return 4095u;"
        _require(original.count(target) == 1, "cannot locate operation 0 limit in copy_service_config.h")
        config_h.write_text(original.replace(target, replacement, 1), encoding="utf-8")
        return

    service_c = prepared_copy / "src/copy_service.c"
    original = service_c.read_text(encoding="utf-8")
    if control_name == "mutated-snapshot-byte":
        target = "(void)vos_copy_stage(slot->bytes, VOS_COPY_MAX_PAYLOAD, source, extent, length);"
        replacement = target + "\n    slot->bytes[0] = (uint8_t)(slot->bytes[0] + 1u);"
    elif control_name == "mutated-suffix-clobber":
        target = "(void)vos_copy_stage(destination, capacity, slot->bytes, slot->length, slot->length);"
        replacement = target + "\n    if (capacity > slot->length) destination[slot->length] = 0u;"
    elif control_name == "mutated-refusal-output":
        target = (
            "    if (!vos_copy_view_valid(view) || vos_copy_occupancy(view) == 0)\n"
            "        return 0;\n"
            "    vos_copy_payload *const slot = &ring->slots[view->consumed % VOS_COPY_CAPACITY];"
        )
        replacement = (
            "    if (!vos_copy_view_valid(view) || vos_copy_occupancy(view) == 0) {\n"
            "        *length = 0u;\n"
            "        return 0;\n"
            "    }\n"
            "    vos_copy_payload *const slot = &ring->slots[view->consumed % VOS_COPY_CAPACITY];"
        )
    elif control_name == "mutated-stale-generation":
        target = "generation != ring->generation"
        replacement = "0"
    elif control_name == "mutated-duplicate-request":
        target = (
            "if (ring->slots[(view->consumed + i) % VOS_COPY_CAPACITY].life.request == request)\n"
            "            return 0;"
        )
        replacement = "(void)i;"
    elif control_name == "mutated-full-ring":
        target = "vos_copy_occupancy(view) >= VOS_COPY_CAPACITY"
        replacement = "vos_copy_occupancy(view) > VOS_COPY_CAPACITY"
        _require(original.count(target) == 2, f"cannot apply {control_name} occupancy mutation uniquely")
        mutated = original.replace(target, replacement, 2)
        state_guard = (
            "if ((slot->life.state != VOS_COPY_FREE && slot->life.state != VOS_COPY_RECLAIMED)\n"
            "        || slot->life.readers != 0) return 0;"
        )
        _require(mutated.count(state_guard) == 1, f"cannot apply {control_name} slot-state bypass uniquely")
        service_c.write_text(mutated.replace(state_guard, "if (slot->life.readers != 0) return 0;", 1), encoding="utf-8")
        return
    elif control_name == "mutated-too-small-dst":
        target = "|| slot->length > capacity) return 0;"
        replacement = "|| slot->length > capacity) { *length = 0u; return 0; }"
    else:
        raise ValueError(f"unsupported C control mutation: {control_name}")

    _require(original.count(target) == 1, f"cannot apply {control_name} mutation uniquely")
    service_c.write_text(original.replace(target, replacement, 1), encoding="utf-8")


def _trace_details(raw_log: bytes) -> tuple[int, str, list[int]]:
    digest = trace.CommitDigest()
    trap_causes = []
    for record in trace.iter_commit(raw_log.decode("utf-8").splitlines()):
        digest.add(record)
        if record.startswith("T "):
            trap_causes.append(int(record.split()[2]))
    _require(digest.records > 0, "trace contains zero commit records")
    return digest.records, digest.hexdigest(), trap_causes


def _git_common_dir(root: Path) -> Path:
    done = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--git-common-dir"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    raw = Path(done.stdout.strip())
    return raw if raw.is_absolute() else (root / raw).resolve()


def run_native_parity(
    root: Path,
    holdfast_repo: Path,
    prepared_header: Path,
    *,
    holdfast_rev: str,
    cc: str = "cc",
    timeout: int = 120,
) -> dict[str, object]:
    """Run HoldFast's `holdfast-copy-trial` native parity replay and return its JSON report."""
    git_dir = _git_common_dir(root)
    argv = [
        sys.executable,
        "-I",
        "-c",
        (
            "import sys; "
            "sys.path.insert(0, sys.argv.pop(1)); "
            "from toolchain.cli.holdfast_copy_trial import main; "
            "raise SystemExit(main(sys.argv[1:]))"
        ),
        str(holdfast_repo / "tools"),
        f"--{holdfast_handoff_census.handoff_project(holdfast_rev)}-git-dir",
        str(git_dir),
        "--prepared-header",
        str(prepared_header),
        "--cc",
        cc,
    ]
    done = subprocess.run(
        argv,
        cwd=holdfast_repo,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    _require(
        done.returncode == 0,
        f"holdfast-copy-trial native parity failed: {(done.stderr + done.stdout).strip()}",
    )
    parsed = json.loads(done.stdout)
    _require(isinstance(parsed, dict), "holdfast-copy-trial output must be a JSON object")
    return cast(dict[str, object], parsed)


def _check_native_baseline(report: Mapping[str, object]) -> None:
    schema = report.get("schema")
    if schema == "holdfast-copy-trial-native/2":
        field = "freehold_revision"
    elif schema == "holdfast-copy-trial-native/1":
        field = "verifiedos_revision"
    else:
        raise ValueError(f"unexpected native parity schema: {schema!r}")
    _require(report.keys() & {"freehold_revision", "verifiedos_revision"} == {field}
             and report.get(field) == FROZEN_SOURCE_REVISION, f"native parity {field} mismatch")


def build_native_parity_report(
    holdfast_rev: str,
    native_report: Mapping[str, object],
    target_code: int,
    controls: Mapping[str, object],
) -> dict[str, object]:
    """Compare HoldFast host-native exit codes against purecap target exit codes."""
    _check_native_baseline(native_report)
    _require(
        native_report.get("target_declarations_syntax_exit") == 0,
        "native parity target declaration syntax check failed",
    )
    native_cases = native_report.get("native_cases")
    _require(isinstance(native_cases, Mapping), "native_report missing native_cases")
    native_map = cast(Mapping[str, object], native_cases)

    parity_checks: dict[str, object] = {}
    for native_name, target_name in PARITY_CASE_MAP:
        native_entry = native_map.get(native_name)
        _require(isinstance(native_entry, Mapping), f"native_cases missing {native_name}")
        native_exit = cast(Mapping[str, object], native_entry).get("exit")
        _require(type(native_exit) is int, f"native_cases.{native_name}.exit must be an int")
        if target_name == "baseline":
            actual_verdict = "pass"
            actual_code = target_code
        else:
            ctrl_entry = controls.get(target_name)
            _require(isinstance(ctrl_entry, Mapping), f"controls missing parity target {target_name}")
            ctrl_map = cast(Mapping[str, object], ctrl_entry)
            actual_verdict = str(ctrl_map.get("verdict"))
            raw_code = ctrl_map.get("code")
            _require(type(raw_code) is int, f"controls.{target_name}.code must be an int")
            actual_code = raw_code
        _require(
            native_exit == actual_code,
            f"host-native vs purecap-target exit mismatch for {native_name}/{target_name}: "
            f"native={native_exit} vs target={actual_code}",
        )
        parity_checks[native_name] = {
            "native_case": native_name,
            "target_case": target_name,
            "native_exit": native_exit,
            "target_verdict": actual_verdict,
            "target_code": actual_code,
            "parity_matched": True,
        }

    return {
        "scope": "Q25bb host-native vs purecap-target exit-code parity against frozen 498127d6 copy-service",
        "frozen_source_revision": FROZEN_SOURCE_REVISION,
        "holdfast_revision": holdfast_rev,
        "native_report": dict(native_report),
        "parity_checks": parity_checks,
        "all_parity_matched": True,
        **NON_ACCEPTANCE_FLAGS,
    }


def _holdfast_snapshot(repo: Path, destination: Path, expected_revision: str | None) -> str:
    git = ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", str(repo)]
    head = subprocess.run([*git, "rev-parse", "--verify", "HEAD^{commit}"],
                          capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    _require(bool(_GIT_REVISION_RE.fullmatch(head)), "HoldFast HEAD must be a full Git revision")
    if expected_revision is not None:
        _require(head == expected_revision, f"HoldFast HEAD {head} differs from requested pin {expected_revision}")
    tree = subprocess.run(
        [*git, "ls-tree", "-rz", "--full-tree", head, "--", "tools/toolchain", HOLDFAST_CLIENT_C, HOLDFAST_CLIENT_H],
        capture_output=True, check=True, timeout=30,
    )
    files: dict[str, bytes] = {}
    for entry in tree.stdout.split(b"\0")[:-1]:
        details, _, raw_path = entry.partition(b"\t")
        mode, kind, oid = details.split()
        relative = raw_path.decode("utf-8")
        path = destination / relative
        _require(kind == b"blob" and mode in {b"100644", b"100755"}
                 and "\\" not in relative and path.resolve().is_relative_to(destination.resolve()),
                 f"HoldFast input must be a regular file in the snapshot: {relative}")
        files[relative] = oid
    _require({HOLDFAST_CLIENT_C, HOLDFAST_CLIENT_H}.issubset(files), "missing HoldFast copy client inputs")
    data = subprocess.run([*git, "cat-file", "--batch", "-Z"],
                          input=b"\0".join(files.values()) + b"\0", capture_output=True, check=True, timeout=30)
    # Raw Git blobs preserve the committed bytes across checkout filters and export attributes.
    for relative, raw in corpus._batch_blobs(data.stdout, files).items():
        if raw is None:
            raise ValueError(f"missing HoldFast blob: {relative}")
        blob_id = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
        _require(blob_id.encode() == files[relative], f"corrupt HoldFast blob: {relative}")
        path = destination / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return head


def run(
    root: Path,
    holdfast_repo: Path,
    compiler: Path,
    simulator: Path,
    output: Path,
    *,
    cc: str = "cc",
    timeout: int = 300,
    expected_revision: str | None = None,
) -> dict[str, object]:
    """Replay the purecap Q25bb client using only the selected HoldFast commit's source bytes."""
    root, holdfast_repo, compiler, simulator, output = (
        p.resolve() for p in (root, holdfast_repo, compiler, simulator, output)
    )
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="holdfast-source-", dir=output) as temporary:
        snapshot = Path(temporary)
        revision = _holdfast_snapshot(holdfast_repo, snapshot, expected_revision)
        return _replay(root, snapshot, revision, compiler, simulator, output, cc=cc, timeout=timeout)


def _replay(
    root: Path,
    holdfast_sources: Path,
    holdfast_rev: str,
    compiler: Path,
    simulator: Path,
    output: Path,
    *,
    cc: str,
    timeout: int,
) -> dict[str, object]:
    prepared = output / "prepared"
    copy_package.prepare(root, prepared)
    record = copy_package.check(root, prepared)
    _require(
        record.get("outputs") == FROZEN_PREPARED_OUTPUTS,
        "prepared outputs differ from frozen 498127d6 snapshot",
    )
    prepared_source_sha256 = _sha256((prepared / copy_package.RECORD).read_bytes())

    config_path = compiler.with_name("compcert.ini")
    compiler_sha = _sha256(compiler.read_bytes())
    _require(compiler_sha in (COMPILER_SHA256, Q39_COMPILER_SHA256), "retained compiler binary differs")
    _require(_sha256(config_path.read_bytes()) == COMPCERT_INI_SHA256, "retained compcert.ini differs")
    lock = root / compiler_provenance.LOCK
    producer_files: dict[str, str] = {}
    producer_evidence: dict[str, object]
    if compiler_sha == Q39_COMPILER_SHA256:
        provenance, producer_files = compiler_provenance.read(compiler, lock=lock)
        producer_evidence = {"compiler_provenance": provenance}
    else:
        try:
            compiler_provenance.read(compiler, lock=lock)
        except ValueError as err:
            producer_evidence = {"qualified_target_entry_producer_refusal": str(err)}
        else:
            raise ValueError("expected retained compiler provenance refusal")

    client_c = holdfast_sources / HOLDFAST_CLIENT_C
    client_h = holdfast_sources / HOLDFAST_CLIENT_H
    _require(client_c.is_file() and client_h.is_file(), "missing HoldFast q25bb-copy-client fixtures")

    cfg = copy_service.configuration(root)
    arena_bytes = arena_bytes_for(cfg.maximum)
    recipe = cast(Mapping[str, object], record["recipe"])
    atomic_s = (prepared / "src/atomic_target.s").read_text(encoding="utf-8")
    notification_s = (prepared / "src/notification_target.s").read_text(encoding="utf-8")

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_pkg = pool.submit(
            _compile_package_unit, compiler, config_path, prepared, recipe, output / "package_unit.s",
        )
        f_client = pool.submit(
            _compile_client_unit, compiler, config_path, prepared, recipe, client_c, client_h, output / "client-build",
        )
        f_native = pool.submit(
            run_native_parity,
            root,
            holdfast_sources,
            prepared / "include/copy_service_config.h",
            holdfast_rev=holdfast_rev,
            cc=cc,
            timeout=timeout,
        )
        positive_package_s = f_pkg.result()
        positive_client_s = f_client.result()

    profile = root / "model/config/verifiedos.json"
    controls_dir = output / "controls"
    controls_dir.mkdir(parents=True, exist_ok=True)
    positive_wrapper_s = entry_wrapper(arena_bytes)

    def _run_positive() -> tuple[dict[str, object], int]:
        positive_elf = output / "q25bb-client.elf"
        positive_elf_bytes, members = _assemble_and_check_extents(
            positive_package_s,
            atomic_s,
            notification_s,
            positive_client_s,
            positive_wrapper_s,
            "q25bb-client",
            positive_elf,
            verify_frozen_extents=True,
        )
        sim_rc, sim_log, _ = copy_target.run_simulator(simulator, profile, positive_elf, timeout=timeout)
        tail: deque[str] = deque(maxlen=64)
        env_doc = copy_envelope.observe_file(
            positive_elf_bytes, sim_log, members, non_commit_tail=tail,
        )
        verdict, code, detail = compiler_diff.htif_verdict("\n".join(tail), sim_rc)
        _require(
            verdict == "pass" and code == TRIAL_PASS,
            f"purecap HoldFast client failed on Sail: {verdict} ({code}): {detail}",
        )
        env_doc.update({
            "scope": "Q25bb purecap HoldFast client execution envelope against frozen 498127d6 copy-service",
            "frozen_source_revision": FROZEN_SOURCE_REVISION,
            "prepared_source_sha256": prepared_source_sha256,
            "runtime_verdict": verdict,
            "runtime_code": code,
            **NON_ACCEPTANCE_FLAGS,
        })
        return env_doc, cast(int, code)

    def _run_control_item(
        control_name: str, exp_verdict: str, exp_codes: tuple[int, ...], kind: str,
    ) -> tuple[str, dict[str, object]]:
        if kind == "c-mutation":
            with tempfile.TemporaryDirectory(prefix=f"{control_name}-", dir=controls_dir) as td:
                scratch = Path(td)
                mutated_prepared = scratch / "prepared"
                shutil.copytree(prepared, mutated_prepared)
                _apply_c_mutation(mutated_prepared, control_name)
                ctrl_package_s = _compile_package_unit(
                    compiler, config_path, mutated_prepared, recipe, scratch / "package_unit.s",
                )
            ctrl_client_s = positive_client_s
            ctrl_wrapper_s = positive_wrapper_s
        elif kind == "client-mutation":
            with tempfile.TemporaryDirectory(prefix=f"{control_name}-", dir=controls_dir) as td:
                ctrl_client_s = _compile_client_unit(
                    compiler,
                    config_path,
                    prepared,
                    recipe,
                    client_c,
                    client_h,
                    Path(td),
                    overlap_views=True,
                )
            ctrl_package_s = positive_package_s
            ctrl_wrapper_s = positive_wrapper_s
        elif kind in _WRAPPER_MUTATION_KWARGS:
            ctrl_package_s = positive_package_s
            ctrl_client_s = positive_client_s
            ctrl_wrapper_s = entry_wrapper(arena_bytes, **_WRAPPER_MUTATION_KWARGS[kind])
        else:
            raise ValueError(f"unsupported negative control kind: {kind}")

        ctrl_elf = controls_dir / f"{control_name}.elf"
        ctrl_elf_bytes, _ = _assemble_and_check_extents(
            ctrl_package_s,
            atomic_s,
            notification_s,
            ctrl_client_s,
            ctrl_wrapper_s,
            control_name,
            ctrl_elf,
            verify_frozen_extents=(kind != "c-mutation"),
        )
        ctrl_run = copy_target.execute_with_details(simulator, profile, ctrl_elf, timeout=timeout)
        ctrl_records = cast(int, ctrl_run["records"])
        _require(ctrl_records > 0, "trace contains zero commit records")
        ctrl_trace_sha = cast(str, ctrl_run["trace_sha256"])
        raw_log_sha = cast(str, ctrl_run["raw_log_sha256"])
        trap_causes = cast(list[int], ctrl_run["trap_causes"])
        verdict = str(ctrl_run["verdict"])
        code = ctrl_run["code"]
        _require(
            verdict == exp_verdict and isinstance(code, int) and code in exp_codes,
            f"negative control {control_name} unexpected verdict: {ctrl_run}",
        )
        if exp_verdict == "trap":
            _require(
                CHERI_CAP_CAUSE in trap_causes,
                f"negative control {control_name} missing CHERI cause {CHERI_CAP_CAUSE}: {trap_causes}",
            )
        return control_name, {
            "name": control_name,
            "kind": kind,
            "expected_verdict": exp_verdict,
            "expected_codes": list(exp_codes),
            "verdict": verdict,
            "code": code,
            "detail": ctrl_run["detail"],
            "elf_sha256": _sha256(ctrl_elf_bytes),
            "records": ctrl_records,
            "trace_sha256": ctrl_trace_sha,
            "raw_log_sha256": raw_log_sha,
            "trap_cause": trap_causes[-1] if trap_causes else None,
            "passed": True,
        }

    # Schedule longest-running Sail simulations first so tail latency is minimized.
    heavy_order = ("mutated-payload-limit", "mutated-full-ring", "mutated-overlapping-views")
    ordered_specs = [
        *((name, NEGATIVE_CONTROL_SPECS[name]) for name in heavy_order if name in NEGATIVE_CONTROL_SPECS),
        *((name, spec) for name, spec in NEGATIVE_CONTROL_SPECS.items() if name not in heavy_order),
    ]
    workers = min(16, os.cpu_count() or 4)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        f_positive = pool.submit(_run_positive)
        control_futures = {
            name: pool.submit(_run_control_item, name, exp_verdict, exp_codes, kind)
            for name, (exp_verdict, exp_codes, kind) in ordered_specs
        }
        envelope, positive_code = f_positive.result()
        raw_controls = {name: fut.result()[1] for name, fut in control_futures.items()}
    controls_out: dict[str, object] = {name: raw_controls[name] for name in NEGATIVE_CONTROL_SPECS}

    controls_doc: dict[str, object] = {
        "scope": "Q25bb purecap HoldFast client target-side negative controls",
        "controls": controls_out,
        "all_controls_passed": True,
        **NON_ACCEPTANCE_FLAGS,
    }

    native_report = f_native.result()
    native_parity_doc = build_native_parity_report(
        holdfast_rev,
        native_report,
        positive_code,
        controls_out,
    )
    _require(
        _sha256(compiler.read_bytes()) == compiler_sha
        and _sha256(config_path.read_bytes()) == COMPCERT_INI_SHA256
        and compiler_provenance.unchanged(producer_files),
        "compiler inputs changed during the Q25bb replay",
    )

    envelope_bytes = (json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
    controls_bytes = (json.dumps(controls_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    native_parity_bytes = (json.dumps(native_parity_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (output / "envelope.json").write_bytes(envelope_bytes)
    (output / "controls.json").write_bytes(controls_bytes)
    (output / "native-parity.json").write_bytes(native_parity_bytes)

    trace_summary = cast(Mapping[str, object], envelope["trace_summary"])
    report: dict[str, object] = {
        "scope": "Q25bb purecap HoldFast client end-to-end target execution against frozen 498127d6 copy-service",
        "frozen_source_revision": FROZEN_SOURCE_REVISION,
        "prepared_source_sha256": prepared_source_sha256,
        "holdfast_revision": holdfast_rev,
        "holdfast_client_c_sha256": _sha256(client_c.read_bytes()),
        "holdfast_client_h_sha256": _sha256(client_h.read_bytes()),
        "compiler_sha256": compiler_sha,
        "compcert_ini_sha256": COMPCERT_INI_SHA256,
        **producer_evidence,
        "simulator_sha256": _sha256(simulator.read_bytes()),
        "profile_sha256": _sha256(profile.read_bytes()),
        "frozen_members_matched": True,
        "frozen_members": {
            label: {"bytes": size, "sha256": digest}
            for label, (size, digest) in FROZEN_MEMBERS.items()
        },
        "elf_sha256": envelope["elf_sha256"],
        "verdict": "pass",
        "code": positive_code,
        "trace_records": trace_summary["records"],
        "trace_sha256": trace_summary["trace_sha256"],
        "raw_log_sha256": envelope["raw_log_sha256"],
        "envelope_sha256": _sha256(envelope_bytes),
        "controls_sha256": _sha256(controls_bytes),
        "native_parity_sha256": _sha256(native_parity_bytes),
        "negative_controls_passed": True,
        "native_parity_matched": True,
        **NON_ACCEPTANCE_FLAGS,
    }
    validate_bundle(report, envelope, controls_doc, native_parity_doc, compiler_lock=lock)
    report_bytes = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (output / "report.json").write_bytes(report_bytes)
    return report


def _check_non_acceptance(doc: Mapping[str, object], label: str) -> None:
    for key, expected in NON_ACCEPTANCE_FLAGS.items():
        _require(
            key in doc and doc[key] is expected,
            f"{label}: {key} must be {expected!r}, got {doc.get(key)!r}",
        )


def _check_frozen_members_map(members: object, label: str) -> None:
    _require(isinstance(members, Mapping), f"{label}: missing frozen members map")
    member_map = cast(Mapping[str, object], members)
    _require(
        set(member_map.keys()) == set(FROZEN_MEMBERS.keys()),
        f"{label}: member keys mismatch: {sorted(member_map.keys())}",
    )
    for name, (exp_bytes, exp_sha) in FROZEN_MEMBERS.items():
        entry = member_map[name]
        _require(isinstance(entry, Mapping), f"{label}: {name} entry must be an object")
        entry_map = cast(Mapping[str, object], entry)
        _require(
            entry_map.get("bytes") == exp_bytes and entry_map.get("sha256") == exp_sha,
            f"{label}: {name} extent differs from frozen 498127d6 build: {entry_map}",
        )


def _check_operation_observations(operations: object) -> None:
    if not isinstance(operations, Mapping) or set(operations) != set(copy_envelope.PUBLIC_ENTRIES):
        raise ValueError("envelope: operations must cover all public entries")
    exercised = {"vos_copy_init_generation", "vos_copy_submit", "vos_copy_take"}
    for name in copy_envelope.PUBLIC_ENTRIES:
        operation = operations[name]
        _require(isinstance(operation, Mapping), f"envelope: {name} must be an object")
        operation_map = cast(Mapping[str, object], operation)
        calls = operation_map.get("call_count")
        if type(calls) is not int or calls < (1 if name in exercised else 0):
            raise ValueError(f"envelope: {name} invalid call_count")
        for metric, minimum in (("retired_instructions", 1), ("memory_writes", 0), ("stack_frame_bytes", 0)):
            reading = operation_map.get(metric)
            label = f"envelope: {name}.{metric}"
            _require(isinstance(reading, Mapping), f"{label} must be an object")
            reading_map = cast(Mapping[str, object], reading)
            per_call = reading_map.get("per_call")
            if not isinstance(per_call, list) or len(per_call) != calls:
                raise ValueError(f"{label}.per_call must cover every call")
            if any(type(value) is not int or value < minimum for value in per_call):
                raise ValueError(f"{label}.per_call contains an invalid or missing observation")
            peak = max(per_call, default=None)
            expected = (
                {"peak": peak} if metric == "stack_frame_bytes" else
                {"min": min(per_call, default=None), "max": peak, "total": sum(per_call)}
            )
            for field, value in expected.items():
                actual = reading_map.get(field)
                if field not in reading_map or type(actual) is not type(value) or actual != value:
                    raise ValueError(f"{label}.{field} disagrees with per-call evidence")


def _validate_native_parity(
    native_parity: Mapping[str, object],
    report: Mapping[str, object],
    ctrl_map: Mapping[str, object],
) -> None:
    _check_non_acceptance(native_parity, "native_parity")
    _require(
        native_parity.get("frozen_source_revision") == FROZEN_SOURCE_REVISION,
        "native_parity: frozen_source_revision mismatch",
    )
    _require(native_parity.get("holdfast_revision") == report.get("holdfast_revision"),
             "native_parity: HoldFast revision disagrees with target report")
    _require(
        native_parity.get("all_parity_matched") is True,
        "native_parity: all_parity_matched must be True",
    )
    native_report = native_parity.get("native_report")
    _require(isinstance(native_report, Mapping), "native_parity: missing native_report")
    nr_map = cast(Mapping[str, object], native_report)
    _check_native_baseline(nr_map)
    _require(
        nr_map.get("target_declarations_syntax_exit") == 0,
        "native_parity: target_declarations_syntax_exit must be 0",
    )
    input_hashes = nr_map.get("inputs_sha256")
    _require(isinstance(input_hashes, Mapping), "native_parity: missing input digests")
    inputs = cast(Mapping[str, object], input_hashes)
    _require(
        inputs.get(Path(HOLDFAST_CLIENT_C).name) == report.get("holdfast_client_c_sha256")
        and inputs.get(Path(HOLDFAST_CLIENT_H).name) == report.get("holdfast_client_h_sha256"),
        "native_parity: HoldFast caller digests disagree with target report",
    )
    _require(inputs.get("copy_service_config.h") == FROZEN_PREPARED_OUTPUTS["include/copy_service_config.h"],
             "native_parity: prepared header digest differs from frozen copy-service input")
    native_cases = nr_map.get("native_cases")
    _require(isinstance(native_cases, Mapping), "native_parity: missing native_cases")
    nc_map = cast(Mapping[str, object], native_cases)

    parity_checks = native_parity.get("parity_checks")
    _require(isinstance(parity_checks, Mapping), "native_parity: missing parity_checks")
    pc_map = cast(Mapping[str, object], parity_checks)
    expected_keys = {native_name for native_name, _ in PARITY_CASE_MAP}
    _require(
        set(pc_map.keys()) == expected_keys,
        f"native_parity: parity_checks keys mismatch: {sorted(pc_map.keys())}",
    )
    for native_name, target_name in PARITY_CASE_MAP:
        raw_check = pc_map[native_name]
        _require(isinstance(raw_check, Mapping), f"native_parity.{native_name}: must be an object")
        check_map = cast(Mapping[str, object], raw_check)
        _require(check_map.get("parity_matched") is True, f"native_parity.{native_name}: parity_matched must be True")
        _require(check_map.get("target_case") == target_name, f"native_parity.{native_name}: target_case mismatch")
        native_exit = check_map.get("native_exit")
        target_code = check_map.get("target_code")
        _require(
            type(native_exit) is int and type(target_code) is int and native_exit == target_code,
            f"native_parity.{native_name}: native/target exit mismatch: {native_exit!r} vs {target_code!r}",
        )
        raw_nc = nc_map.get(native_name)
        _require(
            isinstance(raw_nc, Mapping) and cast(Mapping[str, object], raw_nc).get("exit") == native_exit,
            f"native_parity.{native_name}: native_cases exit disagrees with parity_checks",
        )
        if target_name == "baseline":
            _require(target_code == report.get("code"), "native_parity.baseline: disagrees with report.code")
        else:
            raw_ctrl = ctrl_map.get(target_name)
            _require(
                isinstance(raw_ctrl, Mapping) and cast(Mapping[str, object], raw_ctrl).get("code") == target_code,
                f"native_parity.{native_name}: disagrees with controls.{target_name}.code",
            )


def validate_bundle(
    report: Mapping[str, object],
    envelope: Mapping[str, object],
    controls: Mapping[str, object],
    native_parity: Mapping[str, object] | None = None,
    *,
    expected_controls: Mapping[str, tuple[str, tuple[int, ...], str]] = NEGATIVE_CONTROL_SPECS,
    require_native_parity: bool = True,
    expected_revision: str | None = None,
    compiler_lock: Path | None = None,
) -> None:
    """Validate `report.json`, `envelope.json`, `controls.json`, and `native-parity.json` invariants."""
    _check_non_acceptance(report, "report")
    _check_non_acceptance(envelope, "envelope")
    _check_non_acceptance(controls, "controls")
    for label, document in (("report", report), ("envelope", envelope)):
        _require(document.get("frozen_source_revision") == FROZEN_SOURCE_REVISION,
                 f"{label}: frozen_source_revision differs from the baseline")

    revision = report.get("holdfast_revision")
    _require(isinstance(revision, str) and bool(_GIT_REVISION_RE.fullmatch(revision)),
             "report: HoldFast revision must be a full Git revision")
    if expected_revision is not None:
        _require(revision == expected_revision, "report: HoldFast revision differs from requested pin")
    for key in ("holdfast_client_c_sha256", "holdfast_client_h_sha256"):
        value = report.get(key)
        _require(isinstance(value, str) and bool(_SHA256_RE.fullmatch(value)), f"report: invalid {key}")

    prepared_sha = report.get("prepared_source_sha256")
    _require(
        isinstance(prepared_sha, str) and bool(_SHA256_RE.fullmatch(prepared_sha)),
        "report: invalid prepared_source_sha256",
    )
    _require(
        envelope.get("prepared_source_sha256") == prepared_sha,
        "report: prepared_source_sha256 disagrees with envelope",
    )
    compiler_sha = report.get("compiler_sha256")
    _require(compiler_sha in (COMPILER_SHA256, Q39_COMPILER_SHA256), "report: compiler_sha256 mismatch")
    _require(
        report.get("compcert_ini_sha256") == COMPCERT_INI_SHA256,
        "report: compcert_ini_sha256 mismatch",
    )
    if compiler_sha == Q39_COMPILER_SHA256:
        _require("qualified_target_entry_producer_refusal" not in report,
                 "report: qualified compiler includes a producer refusal")
        producer = compiler_provenance.portable(
            report.get("compiler_provenance"), compiler_lock or corpus.find_root() / compiler_provenance.LOCK,
        )
        _require(producer["compiler_sha256"] == compiler_sha, "report: compiler provenance digest mismatch")
    else:
        _require("compiler_provenance" not in report, "report: historical compiler includes qualified provenance")
        refusal = report.get("qualified_target_entry_producer_refusal")
        _require(
            isinstance(refusal, str) and bool(refusal.strip()),
            "report: missing qualified_target_entry_producer_refusal",
        )
    _require(report.get("frozen_members_matched") is True, "report: frozen_members_matched must be True")
    _check_frozen_members_map(report.get("frozen_members"), "report.frozen_members")
    _require(
        report.get("verdict") == "pass" and report.get("code") == TRIAL_PASS,
        f"report: expected passing verdict, got {report.get('verdict')} ({report.get('code')})",
    )
    _require(report.get("negative_controls_passed") is True, "report: negative_controls_passed must be True")

    static_fp = envelope.get("static_footprint")
    _require(isinstance(static_fp, Mapping), "envelope: missing static_footprint")
    fp_map = cast(Mapping[str, object], static_fp)
    _check_frozen_members_map(fp_map.get("members"), "envelope.static_footprint.members")
    _require(
        fp_map.get("service_text_bytes") == sum(size for size, _ in FROZEN_MEMBERS.values()),
        "envelope: unexpected service_text_bytes",
    )
    _require(
        envelope.get("runtime_verdict") == "pass" and envelope.get("runtime_code") == TRIAL_PASS,
        "envelope: expected passing runtime verdict",
    )
    trace_summary = envelope.get("trace_summary")
    _require(isinstance(trace_summary, Mapping), "envelope: missing trace_summary")
    ts_map = cast(Mapping[str, object], trace_summary)
    records = ts_map.get("records")
    trace_sha = ts_map.get("trace_sha256")
    raw_log_sha = envelope.get("raw_log_sha256")
    _require(type(records) is int and records > 0, "envelope: trace_summary.records must be positive")
    _require(isinstance(trace_sha, str) and bool(_SHA256_RE.fullmatch(trace_sha)), "envelope: invalid trace_sha256")
    _require(isinstance(raw_log_sha, str) and bool(_SHA256_RE.fullmatch(raw_log_sha)), "envelope: invalid raw_log_sha256")
    _require(report.get("trace_records") == records, "report: trace_records disagrees with envelope")
    _require(report.get("trace_sha256") == trace_sha, "report: trace_sha256 disagrees with envelope")
    _require(report.get("raw_log_sha256") == raw_log_sha, "report: raw_log_sha256 disagrees with envelope")
    _require(report.get("elf_sha256") == envelope.get("elf_sha256"), "report: elf_sha256 disagrees with envelope")

    _check_operation_observations(envelope.get("operations"))

    _require(controls.get("all_controls_passed") is True, "controls: all_controls_passed must be True")
    ctrl_entries = controls.get("controls")
    _require(isinstance(ctrl_entries, Mapping), "controls: missing controls map")
    ctrl_map = cast(Mapping[str, object], ctrl_entries)
    _require(
        set(ctrl_map.keys()) == set(expected_controls.keys()),
        f"controls: expected all {len(expected_controls)} negative controls, got {sorted(ctrl_map.keys())}",
    )
    for name, (exp_verdict, exp_codes, _) in expected_controls.items():
        raw_entry = ctrl_map[name]
        _require(isinstance(raw_entry, Mapping), f"controls.{name}: must be an object")
        entry = cast(Mapping[str, object], raw_entry)
        _require(entry.get("passed") is True, f"controls.{name}: passed must be True")
        _require(
            entry.get("verdict") == exp_verdict,
            f"controls.{name}: expected verdict {exp_verdict!r}, got {entry.get('verdict')!r}",
        )
        code = entry.get("code")
        _require(
            type(code) is int and code in exp_codes,
            f"controls.{name}: expected code in {exp_codes}, got {code!r}",
        )
        ctrl_sha = entry.get("trace_sha256")
        _require(
            isinstance(ctrl_sha, str) and bool(_SHA256_RE.fullmatch(ctrl_sha)),
            f"controls.{name}: invalid trace_sha256",
        )
        if exp_verdict == "trap":
            _require(
                entry.get("trap_cause") == CHERI_CAP_CAUSE,
                f"controls.{name}: expected CHERI trap cause {CHERI_CAP_CAUSE}",
            )

    if require_native_parity:
        _require(
            report.get("native_parity_matched") is True,
            "report: native_parity_matched must be True",
        )
        _require(native_parity is not None, "native_parity: missing native-parity.json")
        _validate_native_parity(cast(Mapping[str, object], native_parity), report, ctrl_map)


def validate_bundle_dir(
    bundle_dir: Path,
    *,
    expected_controls: Mapping[str, tuple[str, tuple[int, ...], str]] = NEGATIVE_CONTROL_SPECS,
    require_native_parity: bool = True,
    expected_revision: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Read, hash-verify, and validate `report.json`, `envelope.json`, `controls.json`, and `native-parity.json`."""
    report_bytes = retained_evidence.read_record(bundle_dir / "report.json")
    envelope_bytes = retained_evidence.read_record(bundle_dir / "envelope.json")
    controls_bytes = retained_evidence.read_record(bundle_dir / "controls.json")
    report = json.loads(report_bytes.decode("utf-8"))
    envelope = json.loads(envelope_bytes.decode("utf-8"))
    controls = json.loads(controls_bytes.decode("utf-8"))
    _require(
        isinstance(report, dict) and isinstance(envelope, dict) and isinstance(controls, dict),
        "bundle JSON artifacts must be objects",
    )
    _require(
        report.get("envelope_sha256") == _sha256(envelope_bytes),
        "report: envelope_sha256 disagrees with envelope.json bytes",
    )
    _require(
        report.get("controls_sha256") == _sha256(controls_bytes),
        "report: controls_sha256 disagrees with controls.json bytes",
    )
    native_parity: dict[str, Any] | None = None
    if require_native_parity:
        parity_path = bundle_dir / "native-parity.json"
        _require(retained_evidence.record_exists(parity_path), "bundle missing native-parity.json")
        parity_bytes = retained_evidence.read_record(parity_path)
        native_parity = json.loads(parity_bytes.decode("utf-8"))
        _require(isinstance(native_parity, dict), "native-parity.json must be an object")
        _require(
            report.get("native_parity_sha256") == _sha256(parity_bytes),
            "report: native_parity_sha256 disagrees with native-parity.json bytes",
        )
    validate_bundle(
        report,
        envelope,
        controls,
        native_parity,
        expected_controls=expected_controls,
        require_native_parity=require_native_parity,
        expected_revision=expected_revision,
    )
    return report, envelope, controls


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for building and executing the Q25bb purecap HoldFast client."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--holdfast-repo", type=Path, required=True)
    parser.add_argument("--holdfast-revision", help="require this exact HoldFast checkout revision")
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--simulator", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    report = run(
        args.checkout,
        args.holdfast_repo,
        args.compiler,
        args.simulator,
        args.output,
        cc=args.cc,
        timeout=args.timeout,
        expected_revision=args.holdfast_revision,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
