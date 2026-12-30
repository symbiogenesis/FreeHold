# SPDX-License-Identifier: Apache-2.0
"""Independent value, byte conservation, malformed lifetime and cost checks."""

import copy
from dataclasses import replace
from typing import Any

from tests.harness import Case, ensure
from vos import static_memory as sm
from vos import static_memory_transform as t


def bounded_equivalence_and_receipt_are_replayable() -> None:
    first, second = t.transformation_report("test"), t.transformation_report("test")
    ensure(first == second, "receipt depends on hidden randomness or time")
    ensure(not first["errors"], "bounded service variants disagree")
    ensure(first["equivalence"]["checked_executions"] > 1000,
           "bounded and generated comparisons did not run")
    ensure(not first["service_contract"]["product_admission_evidence"], "target claim entered receipt")
    ensure(all(value is None for value in first["unknown"].values()), "unknown target cost invented")
    storage = first["intermediate_storage"]
    ensure({row["length"] for row in storage} == {4, 13, 16, 64}, "storage comparison lost a case")
    for length in (4, 13, 16, 64):
        rows = [row for row in storage if row["length"] == length]
        ensure(not t.intermediate_storage_findings(rows), "incomplete or unequal comparison")
        programs = {row["program_sha256"] for row in rows}
        ensure(len(programs) == (2 if length <= 8 else 3), "wrong program identities")
        for row in rows:
            _check_traffic(row)
        if length == 13:
            _check_storage_mutants(rows)


def _check_traffic(row: dict[str, Any]) -> None:
    """Predict bytes directly from the two-pass service and its simultaneous extents."""
    n, arm = row["length"], row["arm"]
    staged = arm != "fused"
    tile = n if arm == "full" else min(n, 8)
    variant = "tiled-rematerialized" if staged else "fused-rematerialized"
    program = t.emit_program(variant, n, tile)
    ensure(row["variant"] == variant and row["tile"] == tile, "wrong storage specialization")
    ensure(row["placement_sha256"] == t.layout(program)["contract_sha256"], "wrong placement")
    ensure(row["output_equivalent"] and row["all_released_and_zero"], "value or erasure failed")
    ensure(row["map_evaluations"] == 2 * n and row["arithmetic_operations"] == 11 * n,
           "storage comparison changed the arithmetic")

    def extent(size: int) -> int:
        return size + (-size % t.ALIGNMENT) + t.DESCRIPTOR_BYTES

    span = t.WORKSPACE_BYTES + 2 * extent(n) + (extent(tile) if staged else 0)
    # Two input passes and egress read payload. Ingress and the XOR pass write it.
    handoff = 2 * n if staged else 0
    traffic = {"staging_reads": handoff, "staging_writes": handoff,
               "other_payload_reads": 3 * n, "other_payload_writes": 2 * n,
               "ingress_reads": n, "egress_writes": n, "control_reads": 2 * n,
               "control_writes": n, "zeroization_writes": 2 * span,
               "descriptor_reads": (5 * n + 2 * handoff) * t.DESCRIPTOR_ACCESS_BYTES,
               "descriptor_writes": (3 if staged else 2) * t.DESCRIPTOR_BYTES}
    ensure(row["reserved_span"] == span, "unaccounted storage or padding")
    ensure(row["traffic_bytes"] == traffic, "incorrect traffic breakdown")
    ensure(row["memory_traffic_bytes"] == sum(traffic.values()), "incorrect traffic total")
    ensure(row["bytes_without_descriptor_reads"] == sum(traffic.values()) - traffic["descriptor_reads"],
           "descriptor sensitivity changed more than reads")


def _check_storage_mutants(rows: list[dict[str, Any]]) -> None:
    mutated = copy.deepcopy(rows)
    bounded = next(row for row in mutated if row["arm"] == "bounded")
    traffic = bounded["traffic_bytes"]
    traffic["staging_reads"] -= 1
    ensure(any("disjoint traffic" in error for error in t.intermediate_storage_findings(mutated)),
           "a missing traffic charge survived despite correct output")
    traffic["other_payload_reads"] += 1
    ensure(any("staging traffic" in error for error in t.intermediate_storage_findings(mutated)),
           "a misclassified charge survived because total bytes still matched")
    for key in ("map_evaluations", "arithmetic_operations", "all_released_and_zero",
                "output_equivalent", "bytes_without_descriptor_reads"):
        mutated = copy.deepcopy(rows)
        mutated[0][key] = 0
        ensure(bool(t.intermediate_storage_findings(mutated)), f"mutated {key} survived")


def tiled_passes_produce_each_chunk_before_consumption() -> None:
    for length, tile in ((4, 8), (13, 8), (16, 8), (16, 16), (63, 1)):
        program = t.emit_program("tiled-rematerialized", length, tile)
        actual = [ins for ins in program.instructions if ins.op in {"map", "sum", "xor"}]
        expected: list[t.Instruction] = []
        for consumer in ("sum", "xor"):
            for start in range(0, length, tile):
                chunk = range(start, min(start + tile, length))
                expected.extend(t.Instruction("map", "input", i, "tile", i - start) for i in chunk)
                if consumer == "sum":
                    expected.extend(t.Instruction("sum", "tile", i - start) for i in chunk)
                else:
                    expected.extend(t.Instruction("xor", "tile", i - start, "result", i) for i in chunk)
        ensure(actual == expected, "a pass consumed a partially produced tile or stale tail")


def every_byte_has_exactly_one_charge() -> None:
    for variant in t.VARIANTS:
        plan = t.layout(t.emit_program(variant, 13, 5))
        case = sm.parse_case(plan["case"])
        ensure(not sm.check_placement(case, sm.standing_placement(case)), "invalid plan")
        for snapshot in plan["snapshots"]:
            tick = snapshot["tick"]
            charged = 0
            for address in range(plan["reserved_span"]):
                occupants = [obj for obj in case.objects if obj.start <= tick < obj.reuse
                             and obj.base <= address < obj.base + obj.size]
                ensure(len(occupants) <= 1, "a byte belongs to simultaneous objects")
                charged += bool(occupants)
            ensure(sum(snapshot["charges"].values()) == plan["reserved_span"],
                   "ledger double charges or hides physical backing")
            ensure(charged == plan["reserved_span"] - snapshot["charges"]["idle"],
                   "ledger occupancy disagrees with byte enumeration")
        for resource in plan["resources"]:
            ensure(resource["size"] == resource["payload"] + resource["padding"]
                   + resource["descriptor"], "descriptor or tail padding omitted")
        ensure(plan["charged_peak"] == max(plan["reserved_span"] - s["charges"]["idle"]
                                           for s in plan["snapshots"]), "load bound mismatch")


def partial_tail_and_boundary_frames_match_the_independent_reference() -> None:
    for length, tile in ((1, 64), (3, 1), (13, 5), (63, 8), (64, 5), (64, 64)):
        frames = [bytes(length), bytes([255] * length),
                  bytes((17 * index + 251) & 255 for index in range(length))]
        for variant in t.VARIANTS:
            program = t.emit_program(variant, length, tile)
            ensure(not t.equivalence_findings(program, frames),
                   f"{variant}/{length}/{tile}: boundary or partial tail changes output or erasure")


def counters_and_addresses_do_not_depend_on_frame_values() -> None:
    for variant in t.VARIANTS:
        program = t.emit_program(variant, 13, 5)
        first = t.execute(program, bytes(13))
        second = t.execute(program, bytes([255] * 13))
        ensure(first["counts"] == second["counts"], "secret data changes modeled schedule")
        ensure(first["all_released_and_zero"] and second["all_released_and_zero"],
               "zeroization missed data, padding or descriptors")
        resources = t.layout(program)["resources"]
        expected = 2 * (t.WORKSPACE_BYTES + sum(row["size"] for row in resources))
        ensure(first["counts"]["zeroization_writes"] == expected,
               "entry or retirement erasure is uncharged")
        ensure(first["counts"]["descriptor_writes"] == len(resources) * t.DESCRIPTOR_BYTES,
               "descriptor binding writes omitted")
        ensure(first["counts"]["control_reads"] == 2 * program.length
               and first["counts"]["control_writes"] == program.length,
               "persistent checksum accesses are not charged")


def omitted_control_scrub_leaves_observable_modeled_state() -> None:
    original = t.emit_program("phased-cache", 3)
    mutant = replace(original, instructions=tuple(ins for ins in original.instructions
                                                 if ins.op != "control-exit"))
    frame = bytes([0, 1, 255])  # The mapped values leave checksum 3, not zero.
    intact, broken = t.execute(original, frame), t.execute(mutant, frame)
    ensure(intact["all_released_and_zero"] and intact["control_nonzero_bytes"] == 0,
           "the emitted exit instruction did not erase control backing")
    ensure(broken["output"] == t.reference(frame), "mutant changes the value contract")
    ensure(broken["control_nonzero_bytes"] == 1 and not broken["all_released_and_zero"],
           "un-erased modeled checksum was hidden in an initially zero reserve")
    ensure(intact["counts"]["zeroization_writes"] - broken["counts"]["zeroization_writes"]
           == t.WORKSPACE_BYTES, "omitted scrub was still charged")
    ensure(any("backing survives" in finding for finding in t.equivalence_findings(mutant, [frame])),
           "erasure oracle accepted a value-correct control-scrub mutant")


def independent_reference_detects_a_functional_mutant() -> None:
    original = t.emit_program("phased-cache", 3)
    mutant = replace(original, instructions=tuple(
        replace(ins, op="copy") if ins.op == "xor" else ins for ins in original.instructions))
    findings = t.equivalence_findings(mutant, [bytes([0, 1, 255])])
    ensure(any("output differs" in finding for finding in findings), "value mutant survived")


def inactive_alias_and_narrowing_mutants_are_rejected() -> None:
    original = t.emit_program("phased-cache", 3)
    code = list(original.instructions)
    first_map = next(index for index, ins in enumerate(code) if ins.op == "map")
    mutants = [replace(original, instructions=(
        *code[:first_map], t.Instruction("retire", "input"), *code[first_map:])),
        replace(original, instructions=tuple(
            replace(ins, index=3) if index == first_map else ins for index, ins in enumerate(code)))]
    for mutant in mutants:
        try:
            t.execute(mutant, bytes(3))
        except ValueError:
            pass
        else:
            raise AssertionError("inactive alias or out-of-bounds view accepted")


def independent_placement_checker_rejects_early_reuse() -> None:
    raw = copy.deepcopy(t.layout(t.emit_program("lexical-cache", 16))["case"])
    raw["objects"][1]["base"] = raw["objects"][0]["base"]
    case = sm.parse_case(raw)
    ensure(any("overlap" in finding for finding in
               sm.check_placement(case, sm.standing_placement(case))), "collision was accepted")


def ingress_source_bounds_refuse_even_when_values_would_match() -> None:
    original = t.emit_program("phased-cache", 3)
    first_ingress = next(index for index, ins in enumerate(original.instructions)
                         if ins.op == "ingress")
    for source_index in (-1, original.length):
        mutant = replace(original, instructions=tuple(
            replace(ins, other_index=source_index) if index == first_ingress else ins
            for index, ins in enumerate(original.instructions)))
        try:
            t.execute(mutant, bytes(original.length))
        except ValueError:
            pass
        else:
            raise AssertionError("ingress read outside the declared input view was accepted")


def negative_results_and_tradeoffs_remain_visible() -> None:
    rows = {variant: (t.layout(t.emit_program(variant, 64)),
                     t.execute(t.emit_program(variant, 64), bytes(64))["counts"])
            for variant in t.VARIANTS}
    ensure(rows["phased-cache"][0]["reserved_span"] < rows["lexical-cache"][0]["reserved_span"],
           "phase retention comparison disappeared")
    ensure(rows["chunked-cache"][0]["reserved_span"] > rows["phased-cache"][0]["reserved_span"],
           "chunk descriptors or sink staging were discounted")
    ensure(rows["early-input-release"][0]["reserved_span"] > rows["phased-cache"][0]["reserved_span"],
           "earlier release was declared universally better")
    ensure(rows["fused-rematerialized"][1]["arithmetic_operations"]
           > rows["in-place-phased"][1]["arithmetic_operations"], "recomputation work disappeared")
    ensure(rows["fused-rematerialized"][1]["memory_traffic_bytes"]
           < rows["in-place-phased"][1]["memory_traffic_bytes"], "traffic ablation disappeared")
    ensure(rows["chunked-cache"][1]["staging_copies"] == 64, "contiguous sink copies omitted")


def malformed_bounds_refuse_without_silent_specialization() -> None:
    for length in (0, 65, True):
        try:
            t.emit_program("phased-cache", length)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid bound accepted")
    program = t.emit_program("in-place-phased", 3)
    try:
        t.execute(program, bytes(4))
    except ValueError:
        pass
    else:
        raise AssertionError("oversize frame entered the service")


def cases() -> list[Case]:
    return [Case(fn.__name__, fn) for fn in (
        bounded_equivalence_and_receipt_are_replayable,
        tiled_passes_produce_each_chunk_before_consumption,
        every_byte_has_exactly_one_charge,
        partial_tail_and_boundary_frames_match_the_independent_reference,
        counters_and_addresses_do_not_depend_on_frame_values,
        omitted_control_scrub_leaves_observable_modeled_state,
        independent_reference_detects_a_functional_mutant,
        inactive_alias_and_narrowing_mutants_are_rejected,
        independent_placement_checker_rejects_early_reuse,
        ingress_source_bounds_refuse_even_when_values_would_match,
        negative_results_and_tradeoffs_remain_visible,
        malformed_bounds_refuse_without_silent_specialization,
    )]
