# SPDX-License-Identifier: Apache-2.0
"""Check the retained Q25ap adversarial observations against the development guard."""

import hashlib
import json
from collections.abc import Mapping
from typing import Any, Final

from vos import asm
from vos import composition_packet as packet

_TAG: Final = "guard_refuses_untagged_or_sealed"
_BASE: Final = "guard_refuses_shifted_or_misaligned"
_LENGTH: Final = "guard_refuses_truncated_packet_or_result"
_PERM: Final = "guard_refuses_writable_packet_descriptor"
_ORDER: Final = "guard_refuses_overlapping_arguments"
_ENTER: Final = "valid_short_or_overlap_reaches_raw"
_THEOREMS: Final = [
    "sealed_sentry_excludes_raw_entry", "exported_raw_symbol_allows_bypass",
    _TAG, _BASE, _LENGTH, _PERM, _ORDER, _ENTER, "cold_branch_out_of_profile_detected",
]
# Fault, theorem, affected capability and the guard operation whose branch must refuse.
_REFUSALS: Final = {
    "untagged_arena": ("tag = 0", _TAG, 10, "cgettag"),
    "sealed_packet": ("sealed <> 0", _TAG, 13, "cgetsealed"),
    "shifted_cursor": ("addr <> base", _BASE, 13, "cgetaddr"),
    "misaligned_base": ("base mod 8 <> 0", _BASE, 13, "andi"),
    "truncated_packet": ("len <> 40", _LENGTH, 13, "cgetlen"),
    "truncated_result": ("len <> 56", _LENGTH, 11, "cgetlen"),
    "writable_packet_perm": ("perm <> LOAD", _PERM, 13, "cgetperm"),
    "overlapping_arg_objects": ("base_{i+1} < base_i + size_i", _ORDER, 13, "bltu"),
}
# The reviewed compiler-backed audit at ad7cbdb and 6bd3175 has the same named
# ELF and normalized trace digests. The audit does not retain all ten payloads.
_IDENTITIES: Final = "9f91fdba05cb89d7facf39650512fc874e71ecc8c9ccd69df9a8fe4c14bd8bdd"


def _equal(actual: object, expected: object, label: str) -> None:
    if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True, allow_nan=False):
        raise ValueError(f"{label} differs")


def _guard_stops(symbols: Mapping[str, int]) -> dict[tuple[int, str], int]:
    """Index the first refusing branch for each getter, alignment and order test."""
    guard = packet.guard_program(symbols[packet.CHECKED_ENTRY_SYMBOL], symbols[packet.BOUND_CHECK_SYMBOL],
                                 symbols[packet.REFUSAL_SYMBOL], symbols[packet.RAW_ENTRY_SYMBOL])
    stops: dict[tuple[int, str], int] = {}
    reg, tested = 0, ""
    for count, (op, operands) in enumerate(guard, 1):
        if op.startswith("cget"):
            reg, tested = operands[1], op
        elif op == "andi":
            tested = op
        elif op in ("beq", "bne", "bltu") and operands[-1] == symbols[packet.REFUSAL_SYMBOL]:
            stops[reg, op if op == "bltu" else tested] = count
    return stops


def verify(audit: Mapping[str, Any], protected: Mapping[str, Any], summary: Mapping[str, Any],
           digest: str) -> dict[str, int]:
    """Bind all cases to reviewed identities and join the three shared caller observations."""
    _equal([audit["schema"], audit["item"], audit["related_items"]], [1, "Q25ap", ["Q25ap", "Q25aq"]], "audit scope")
    _equal(audit["theorems"], _THEOREMS, "entry exclusion theorems")
    _equal(audit["raw_entry_exclusion"], {
        "guard_binding": "STB_GLOBAL", "raw_binding": "STB_LOCAL",
        "negative_control": {
            "refused": True,
            "reason": f"raw_entry_exported: {packet.RAW_ENTRY_SYMBOL} has binding 1 (STB_GLOBAL), expected STB_LOCAL",
        },
    }, "raw export refusal")
    shared = protected["cases"]
    short = shared["short"]["symbols"]
    stops = _guard_stops(short)
    cold_pc = short[packet.REFUSAL_SYMBOL]
    word = packet.SCALAR_COLD_BRANCH_WORD
    _equal(audit["cold_branch_control"], {
        "pc": cold_pc, "pc_hex": f"{cold_pc:#x}", "word": word, "word_hex": f"{word:#010x}",
        "scanner_refused": True, "sail_passing_trace_matches": True,
        "scanner_error": f"protected-entry instruction {word:#010x} at PC {cold_pc:#x} is outside the scalar instruction profile",
    }, "cold-branch control")
    cases = audit["cases"]
    if not isinstance(cases, dict) or set(cases) != {"short", "overlap", *_REFUSALS}:
        raise ValueError("adversarial case inventory differs")
    identities: list[str] = []
    refused_at: dict[str, int] = {}
    for name, case in sorted(cases.items()):
        enters = name not in _REFUSALS
        reference = shared[name if enters else "truncated"]
        # The untagged fixture replaces five derivation words by one null move.
        # Sealing and cursor displacement each add one instruction.
        delta = {"untagged_arena": -16, "sealed_packet": 4, "shifted_cursor": 4}.get(name, 0)
        guard, resume = reference["guard_pc"] + delta, reference["resume_pc"] + delta
        raw = guard + short[packet.RAW_ENTRY_SYMBOL] - short[packet.CHECKED_ENTRY_SYMBOL]
        refused = guard + cold_pc - short[packet.CHECKED_ENTRY_SYMBOL]
        observed: dict[str, object] = {"guard_pc": guard, "resume_pc": resume, "guard_memory_events": 0}
        fault, theorem = "none", _ENTER
        if enters:
            observed.update(body_pc=raw, refusal_pc=None, packet_capability_length=40,
                            result_address=reference["result_address"], outcome="FramingShort")
        else:
            fault, theorem, register, op = _REFUSALS[name]
            refused_at[name] = stops[register, op]
            observed.update(raw_reached=False, return_code=1, refusal_pc=refused, guard_steps_executed=refused_at[name],
                            frame_address=reference["result_address"] - packet._GUARD_SPECS[0][2])
        elf, trace = case["elf_sha256"], case["sail"]["trace_digest"]
        if not isinstance(elf, str) or len(elf) != 64 or not isinstance(trace, str) or len(trace) != 16:
            raise ValueError(f"{name} malformed ELF or Sail trace identity")
        if enters or name == "truncated_packet":
            _equal([trace, raw, refused], [reference["normalized_trace_digest"], reference["symbols"][packet.RAW_ENTRY_SYMBOL],
                                          reference["symbols"][packet.REFUSAL_SYMBOL]], f"{name} protected replay")
        identities.append(f"{name} {elf} {trace}")
        # The final raw wrapper has four save words, four moves, a call and three return words.
        _equal(case, {
            "expect_raw": enters, "expected_return": int(not enters), "guard_verified": True,
            "fault_kind": fault, "theorem_ref": theorem, "elf_sha256": elf,
            "scalar_profile_words": (raw - asm.TEXT_BASE) // 4 + 12,
            "symtab": {"guard_symbol": packet.CHECKED_ENTRY_SYMBOL, "guard_bind": "STB_GLOBAL", "guard_pc": guard,
                       "raw_symbol": packet.RAW_ENTRY_SYMBOL, "raw_bind": "STB_LOCAL", "raw_pc": raw},
            "sail": {"returncode": 0, "observed": observed, "trace_digest": trace},
        }, f"{name} guard or caller evidence")
    if hashlib.sha256("\n".join(identities).encode()).hexdigest() != _IDENTITIES:
        raise ValueError("adversarial ELF or Sail trace identity differs")
    _equal(summary, {
        "report": "packet-entry-audit.json", "sha256": digest, "cases": len(cases), "theorems": len(_THEOREMS),
        "ccomp_used": True, "axioms": [], "production_admission": False,
    }, "entry audit comparison")
    return refused_at
