# SPDX-License-Identifier: Apache-2.0
"""The Q25bb development caller workload and its retained observation checks."""

import hashlib
import re
from collections.abc import Mapping
from typing import Any, Final

PRIOR_ADAPTER_PIN: Final = "f65ac6a68a285860348d764c4d5be7198b7bccea"

HARNESS: Final = """\
#include "adapter.h"

int copy_footprint(vos_copy_ring *ring, uint8_t *arena)
{
    uint8_t *const source = arena;
    uint8_t *const destination = arena + 8;
    uint32_t signal = 17u;
    uint32_t request = 19u;
    size_t length = 23u;
    for (size_t i = 0u; i < 4u; ++i) {
        source[i] = (uint8_t)(i + 1u);
        destination[i] = (uint8_t)(i + 5u);
    }
    if (vos_copy_init_generation(ring, 1u) != 1) return 1;
    if (vos_copy_take(ring, destination, 4u, &length, &request) != 0) return 2;
    if (vos_copy_submit(ring, 2u, 7u, 0u, source, 4u, 3u, &signal) != 0) return 3;
    if (vos_copy_submit(ring, 1u, 7u, 0u, source, 2u, 3u, &signal) != 0) return 4;
    if (vos_copy_submit(ring, 1u, 7u, 2u, source, 4u, 3u, &signal) != 0) return 5;
    if (signal != 17u || length != 23u || request != 19u) return 6;
    if (vos_copy_submit(ring, 1u, 7u, 0u, source, 4u, 3u, &signal) != 1) return 7;
    if (vos_copy_submit(ring, 1u, 7u, 0u, source, 4u, 3u, &signal) != 0) return 8;
    if (vos_copy_take(ring, destination, 2u, &length, &request) != 0) return 9;
    if (length != 23u || request != 19u) return 10;
    for (size_t i = 0u; i < 4u; ++i) {
        if (destination[i] != (uint8_t)(i + 5u)) return 11;
    }
    if (vos_copy_take(ring, destination, 4u, &length, &request) != 1) return 12;
    if (length != 3u || request != 7u) return 13;
    for (size_t i = 0u; i < 3u; ++i) {
        if (destination[i] != source[i]) return 14;
    }
    if (destination[3] != 8u) return 15;
    return 0;
}
"""
OPERATIONS: Final[tuple[tuple[str, str, list[list[object]]], ...]] = (
    ("empty-take", "vos_copy_take", []),
    ("stale-submit", "vos_copy_submit", []),
    ("short-source-submit", "vos_copy_submit", []),
    ("invalid-operation-submit", "vos_copy_submit", []),
    ("accepted-submit", "vos_copy_submit", [["R", i, 1] for i in range(3)]),
    ("duplicate-submit", "vos_copy_submit", []),
    ("short-destination-take", "vos_copy_take", []),
    ("accepted-take", "vos_copy_take", [["W", i, 1] for i in range(8, 11)]),
)


def _expected(variant: str, case: str, baseline: list[list[object]]) -> list[list[object]]:
    if variant == "previous-adapter":
        # The old adapter read the entire supplied span even on refusals.
        start = 8 if case.endswith("-take") else 0
        extent = 2 if case.startswith("short-") else 4
        reads: list[list[object]] = [["R", i, 1] for i in range(start, start + extent)]
        if case == "accepted-take":
            reads.extend(["W", i, 1] for i in range(start, start + extent))
        return reads
    if variant == "read-source-extent" and case == "accepted-submit":
        return [*baseline, ["R", 3, 1]]
    return baseline


def verify_observations(footprint: Mapping[str, Any]) -> None:
    """Reconstruct all caller access lists, including the HTIF-passing overread."""
    observations = footprint.get("observations")
    if (footprint.get("schema") != "verifiedos-holdfast-copy-adapter-footprint/1"
            or footprint.get("harness_sha256") != hashlib.sha256(HARNESS.encode()).hexdigest()
            or footprint.get("previous_holdfast_revision") != PRIOR_ADAPTER_PIN
            or not isinstance(observations, dict)
            or observations.keys() != {"baseline", "previous-adapter", "read-source-extent"}):
        raise ValueError("Q25bb footprint harness or variant inventory differs")
    for variant, reading in observations.items():
        if not isinstance(reading, dict) or not reading:
            raise ValueError(f"Q25bb footprint lacks the {variant} observation")
        operations = reading.get("operations")
        if (type(reading.get("htif_code")) is not int or reading["htif_code"] != 0
                or any(type(reading.get(key)) is not int or reading[key] <= 0 for key in ("text_bytes", "retired"))
                or not isinstance(operations, list) or len(operations) != len(OPERATIONS)):
            raise ValueError(f"Q25bb footprint {variant} exit, measures or operation count differs")
        differences = []
        retired = 0
        for operation, (case, entry, baseline) in zip(operations, OPERATIONS, strict=True):
            if (not isinstance(operation, dict) or operation.get("case") != case or operation.get("entry") != entry
                    or type(operation.get("retired")) is not int or operation["retired"] <= 0):
                raise ValueError(f"Q25bb footprint {variant} operation differs at {case}")
            expected = _expected(variant, case, baseline)
            accesses = operation.get("caller_arena_accesses")
            if (not isinstance(accesses, list) or accesses != expected
                    or any(type(offset) is not int or type(width) is not int for _, offset, width in accesses)):
                raise ValueError(f"Q25bb footprint {variant} caller accesses differ at {case}")
            if expected != baseline:
                differences.append(case)
            retired += operation["retired"]
        if retired >= reading["retired"] or reading.get("caller_footprint_differences") != differences:
            raise ValueError(f"Q25bb footprint {variant} totals or differences disagree with operations")
    for field in ("adapter_sha256", "assembly_sha256", "elf_sha256", "normalized_trace_sha256", "raw_trace_sha256"):
        digests = [obs.get(field) for obs in observations.values()]
        if (any(not isinstance(d, str) or re.fullmatch(r"[0-9a-f]{64}", d) is None for d in digests)
                or len(set(digests)) != len(digests)):
            raise ValueError(f"Q25bb footprint variants need distinct {field} values")
