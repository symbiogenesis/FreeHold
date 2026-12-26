# SPDX-License-Identifier: Apache-2.0
"""R3 ELF-to-RTL loader readback verifier and Sail-vs-RTL boot digest comparator.

Implements the offline adjudication half of R3 under
[PLAN.md#routine-boot-handoff-to-rtl](../../PLAN.md#routine-boot-handoff-to-rtl)
using [boot.py](boot.py)'s exact digest schema (`image_sha256`, `console_sha256`,
`event_sha256`, `events`, `trace_digest`, `retired`).
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vos import image, rtl_r2_r3_cosim


class R3CompareError(ValueError):
    """Raised when RTL boot readback or Sail-vs-RTL digests disagree."""


@dataclass(frozen=True)
class BootDigest:
    image_sha256: str
    console_sha256: str
    event_sha256: str
    events: int
    trace_digest: str
    retired: int
    htif_exit: int


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_elf_readback(elf_bytes: bytes, readback_segments: dict[int, bytes]) -> str:
    """Verify loaded physical RTL memory matches every ELF load segment byte for byte."""
    loads = image.read_fixed_loads(elf_bytes, allow_empty_loads=True)
    for seg in loads.segments:
        actual = readback_segments.get(seg.address)
        if actual is None:
            raise R3CompareError(f"missing RTL readback for segment at {seg.address:#x}")
        if actual != seg.data:
            raise R3CompareError(f"RTL readback mismatch for segment at {seg.address:#x}")
    return sha256_hex(elf_bytes)


def digest_from_ext_frame(elf_bytes: bytes, frame_text: str,
                          entry_map: dict[int, str]) -> BootDigest:
    """Compute a `BootDigest` from an extended v2 RVFI frame stream."""
    parsed = rtl_r2_r3_cosim.parse_ext_frame(frame_text)
    if not parsed["htif"]:
        raise R3CompareError("RTL boot frame ended without an HTIF tohost exit")
    htif_raw = parsed["htif"][-1]
    htif_exit = htif_raw >> 1
    events: list[str] = []
    seen_entries: set[str] = set()
    trace_hash = hashlib.sha256()
    for ret in parsed["retirements"]:
        pc = ret["pc"]
        if pc in entry_map:
            name = entry_map[pc]
            if name not in seen_entries:
                seen_entries.add(name)
                events.append(f"enter:{name}:{pc:#x}")
        if ret["trap"]:
            events.append(f"trap:{pc:#x}:{ret['next_pc']:#x}")
        trace_hash.update(f"{ret['order']}:{pc:#x}:{ret['insn']:#010x}:{ret['trap']};".encode())
    event_bytes = ("\n".join(events) + ("\n" if events else "")).encode("utf-8")
    return BootDigest(
        image_sha256=sha256_hex(elf_bytes),
        console_sha256=sha256_hex(parsed["console"]),
        event_sha256=sha256_hex(event_bytes),
        events=len(events),
        trace_digest=trace_hash.hexdigest()[:16],
        retired=len(parsed["retirements"]),
        htif_exit=htif_exit,
    )


def compare_with_expected(observed: BootDigest, expected: dict[str, Any]) -> dict[str, Any]:
    """Compare observed RTL boot digests against an independent Sail expectation."""
    mismatches: list[str] = []
    for key in ("image_sha256", "console_sha256", "event_sha256", "events", "trace_digest", "retired"):
        if key not in expected:
            raise R3CompareError(f"expected digest block missing {key!r}")
        if getattr(observed, key) != expected[key]:
            mismatches.append(f"{key}: observed={getattr(observed, key)!r} expected={expected[key]!r}")
    if observed.htif_exit != expected.get("htif_exit", 0):
        mismatches.append(f"htif_exit: observed={observed.htif_exit} expected={expected.get('htif_exit', 0)}")
    if mismatches:
        raise R3CompareError("Sail-vs-RTL boot digest mismatch: " + "; ".join(mismatches))
    return {
        "matched": True,
        "image_sha256": observed.image_sha256,
        "console_sha256": observed.console_sha256,
        "event_sha256": observed.event_sha256,
        "events": observed.events,
        "trace_digest": observed.trace_digest,
        "retired": observed.retired,
        "htif_exit": observed.htif_exit,
        "curated_core_attached": False,
    }


def load_fixture_expected(root: Path) -> dict[str, Any]:
    recipe = json.loads((root / "tools/boot/fixture-recipe.json").read_text(encoding="utf-8"))
    return dict(recipe["expected"])
