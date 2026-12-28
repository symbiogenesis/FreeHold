# SPDX-License-Identifier: Apache-2.0
"""Export the [contained publisher](../../docs/implementation/contracts/production-admission.md#contained-supervisor-and-trusted-lifecycle-split)
from a byte-identical reconstruction of the signed development roster.
"""

from typing import TYPE_CHECKING, Any

from vos import (
    asm,
    authenticated_kernel_boot,
    composition,
    dialect,
    encoding_sites,
    lifecycle_target,
    receipts,
    scalar_wiring,
    supervisor_context,
    supervisor_manifest,
    tal_copy_checker,
)

if TYPE_CHECKING:
    from pathlib import Path

    from vos import image, roster_target


def _adapter(text: image.FixedSection, symbols: dict[str, int],
             grants: list[dict[str, int | str | bool]]) -> int:
    """Check both ends of every installed grant through publication and the idle loop."""
    start = text.addr
    fail, poll = symbols["supervisor_failed"], symbols["supervisor_poll_return"]
    end = fail + 8
    if (start != symbols["supervisor_entry"] or not start < poll < fail
            or not end <= symbols["s_vos_join_react"] < start + len(text.data)):
        raise ValueError("supervisor entry or reaction outside its installed region")
    sites = encoding_sites.inspect_text(text.data[:end - start], start, {})
    reader = scalar_wiring.GrantReader(start, sites)
    for reg in (1, 4):
        reader.expect("cgettag", 5, reg)
        reader.expect("bne", 5, 0, fail)
        reader.expect("cgetaddr", 5, reg)
        reader.expect("bne", 5, 0, fail)
    reader.expect("cspecialrw", 20, dialect.SCRS["pcc"], 0)
    slots = {"mepcc": 20, "c2": 2, "c10": 10, "c11": 11, "c12": 12}
    by_slot = {row["slot"]: row for row in grants}
    if len(grants) != len(slots) or set(by_slot) != set(slots):
        raise ValueError("unexpected supervisor grant population")
    for slot, reg in slots.items():
        row = by_slot[slot]
        if row["sealed"] is not (slot == "mepcc"):
            raise ValueError("unexpected supervisor entry sealing")
        reader.expect("cgettag", 5, reg)
        reader.expect("beq", 5, 0, fail)
        reader.expect("cgetsealed", 5, reg)
        reader.expect("bne", 5, 0, fail)
        for name, op in (("base", "cgetbase"), ("length", "cgetlen"),
                         ("mask", "cgetperm"), ("cursor", "cgetaddr")):
            if reg == 20 and name == "cursor":
                if row[name] != start:
                    raise ValueError("supervisor sentry does not point to the first guard")
                continue
            reader.expect(op, 5, reg)
            reader.literal(6, int(row[name]), f"{slot} {name}")
            reader.expect("bne", 5, 6, fail)
    reader.expect("cincoffsetimm", 2, 2, -16)
    reader.expect("sc", 12, 0, 2)
    reader.expect("sc", 11, 8, 2)
    reader.expect("sd", 0, 0, 12)
    reader.expect("cjal", 1, symbols["s_vos_join_react"])
    reader.expect("lc", 12, 0, 2)
    reader.expect("lc", 11, 8, 2)
    reader.expect("cincoffsetimm", 2, 2, 16)
    reader.literal(5, asm.MASK64, "rejected reaction")
    reader.expect("beq", 10, 5, fail)
    reader.expect("beq", 10, 0, poll)
    reader.expect("ld", 5, supervisor_context.ACK.index("NOW") * 8, 11)
    reader.expect("beq", 5, 0, poll)
    if reader.pc != symbols["supervisor_publish"]:
        raise ValueError("misplaced supervisor publication")
    reader.expect("fence", 3, 3)
    reader.expect("sd", 10, 0, 12)
    if reader.pc != poll:
        raise ValueError("supervisor idle loop bypasses publication boundary")
    reader.expect("wfi")
    reader.expect("cjal", 0, poll)
    reader.expect("ld", 5, 0, 0)
    reader.expect("cjal", 0, fail)
    if reader.pc != end:
        raise ValueError("unexpected supervisor failure path")
    return end


def _compiled(stream: str, text: image.FixedSection, first: int, symbols: dict[str, int],
              backoff_count: int) -> dict[str, Any]:
    """Assemble the publisher alone. The kernel and synchronous comparison seam supply no symbols."""
    isolated = asm.Assembler(lifecycle_target.namespace(stream, "s_"), text_base=first)
    (code, data), _, _ = isolated.assemble()
    body = bytes(code.data)
    installed = text.data[first - text.addr:]
    if data.data or code.addr != first or not installed.startswith(body):
        raise ValueError("standalone supervisor body differs from the installed publisher")
    padding = installed[len(body):]
    nop = dialect.encode("addi", [0, 0, 0], 0).to_bytes(4, "little")
    if padding != nop * (len(padding) // 4):
        raise ValueError("non-NOP bytes in supervisor executable alignment")
    counts = lifecycle_target.instruction_counts(stream)
    functions = {name: isolated.symbols["s_" + name] for name in counts}
    if any(address != symbols["s_" + name] for name, address in functions.items()):
        raise ValueError("supervisor function placement differs")
    sites = encoding_sites.inspect_text(body, first, {})
    for pc, (op, operands) in sites.items():
        if op in tal_copy_checker.FORBIDDEN_CONTAINED_OPS:
            raise ValueError(f"unexpected system operation in compiled supervisor at {pc:#x}")
        if any(target not in sites for target in tal_copy_checker._successors(pc, op, operands)):
            raise ValueError(f"compiled supervisor control transfer outside its body at {pc:#x}")
    account = lifecycle_target.reaction_path(counts, backoff_count=backoff_count)
    overhead = account["entry_publication_steps"]
    if type(overhead) is not int or first - text.addr > 4 * overhead:
        raise ValueError("supervisor entry exceeds the reaction account")
    return {"stream_sha256": receipts.digest_bytes(stream.encode("utf-8")),
            "address": first, "bytes": len(body), "sha256": receipts.digest_bytes(body),
            "padding_bytes": len(padding), "functions": functions, "reaction_account": account}


def _observations(life: dict[str, Any], manifest: dict[str, Any], layout: dict[str, int],
                  poll: int, bound: int) -> None:
    """Reconstruct every context word for this bounded start, retire, backoff and restart."""
    required = ("actual_fresh_bounded_entry", "all_capability_checks_observed",
                "supervisor_stores_confined", "no_ecall", "sequence_last_fences",
                "actual_supervisor_manifest_reads", "no_writes_to_image_manifest")
    if any(life["facts"].get(key) is not True for key in required):
        raise ValueError("incomplete supervisor observations")
    if any(trap["pc"] not in (poll, poll + 4) for trap in life["traps"]):
        raise ValueError("timer interrupted supervisor outside its idle loop")
    if (len(life["reaction_steps"]) != len(life["entries"])
            or any(type(n) is not int or not 0 < n <= bound for n in life["reaction_steps"])):
        raise ValueError("missing or over-budget supervisor reaction")
    policy = manifest["policy"]
    order, edges = manifest["order"], manifest["edges"]
    members = (1 << len(order)) - 1
    if members != policy["restart_members"]:
        raise ValueError("expected the complete restart group")
    delay = policy["backoff"][0] if policy["backoff"] else policy["ceiling"]
    initial = 0x100000001
    deadline = 0
    previous = -1
    for seq, ack in zip((0, 1, 2, 2, 3), life["acknowledgments"], strict=True):
        words = ack["words"]
        if len(words) != layout["ACK_WORDS"] or any(type(x) is not int or not 0 <= x <= asm.MASK64 for x in words):
            raise ValueError("invalid acknowledgment size or word")
        now = words[layout["ACK_NOW"]]
        if now <= previous or (seq == 3 and previous < deadline):
            raise ValueError("invalid acknowledgment clock or early restart")
        if seq == 2 and not deadline:
            deadline = now + delay
        previous = now
        running = seq in (1, 3)
        operation = ("NONE", "START", "RETIRE", "START")[seq]
        phase = ("INITIAL", "RUNNING", "RETIRED", "RUNNING")[seq]
        expected = [seq, layout["STATUS_OK"], layout["OP_" + operation], initial + int(seq >= 2),
                    layout["PHASE_" + phase], members if seq else 0, members if running else 0,
                    len(order) if running else 0, len(order), int(seq >= 2), now, deadline]
        expected.extend([0] * (layout["ACK_WORDS"] - len(expected)))
        if words != expected:
            raise ValueError("acknowledgment differs from installed supervisor policy")
    for seq, request in zip((1, 2, 3), life["requests"], strict=True):
        start = seq != 2
        expected = [seq, layout["OP_START" if start else "OP_RETIRE"], initial + int(seq == 3),
                    members, len(order) if start else 0, int(seq == 3)]
        if start:
            for unit in order:
                expected.extend((unit, edges[unit]))
        expected.extend([0] * (layout["REQ_WORDS"] - len(expected)))
        if (request["words"] != expected or any(type(x) is not int for x in request["words"])
                or request["prior_ack"] != life["acknowledgments"][(0, 1, 3)[seq - 1]]["words"]):
            raise ValueError("request differs from installed order, grants or acknowledged snapshot")


def export(root: Path, payload: bytes, report: dict[str, Any], lifecycle: roster_target.Lifecycle,
           tables: dict[str, str]) -> dict[str, Any]:
    """Bind the publisher to its trusted consumer, source package and historical execution."""
    layout = authenticated_kernel_boot._decode(payload)
    kernel, text, data, policy = lifecycle.sections
    symbols = lifecycle.symbols
    if (layout.sections[:4] != lifecycle.sections or receipts.digest_bytes(payload) != report["installation"]["payload_sha256"]
            or layout.symbols["supervisor._start"] != (text.name, text.addr)
            or report["entries"]["supervisor"] != text.addr
            or policy != layout.manifest or receipts.digest_bytes(policy.data) != tables["manifest_bin_sha256"]):
        raise ValueError("supervisor export differs from the installed payload")
    raw = composition.load(root)
    member, = (m for m in raw["members"] if m["id"] == "supervisor")
    package = composition._package(root, member)
    unit = composition.reference(root, "components/supervisor/test/context_join.c")
    if (package is None or report["inputs"][member["descriptor"]["path"]] != member["descriptor"]["sha256"]
            or any(report["inputs"][source["path"]] != source["sha256"] for source in [*package["sources"], unit])):
        raise ValueError("supervisor publisher sources differ from capture")
    manifest = composition._manifest(raw)
    if supervisor_manifest.slot_bytes(manifest) != policy.data:
        raise ValueError("supervisor policy differs from the physical load")
    grants = [row for row in lifecycle.grants if row["phase"] == "supervisor"]
    first = _adapter(text, symbols, grants)
    compiled = _compiled(lifecycle.supervisor_stream, text, first, symbols,
                         len(raw["supervisor"]["policy"]["backoff"]))
    life = report["observations"]["lifecycle"]
    _observations(life, manifest, supervisor_context.layout(root), symbols["supervisor_poll_return"],
                  compiled["reaction_account"]["longest_path_steps"])
    regions = {}
    for index, section in enumerate((kernel, text, data, policy)):
        regions[section.name] = {"payload_offset": layout.offsets[index], "address": section.addr,
                                 "bytes": len(section.data), "flags": section.p_flags, "sha256": receipts.digest_bytes(section.data)}
    buffers = {}
    for grant in grants:
        slot = str(grant["slot"])
        if slot not in ("c2", "c11", "c12"):
            continue
        offset = int(grant["base"]) - data.addr
        length = int(grant["length"])
        initial = data.data[offset:offset + length]
        if offset < 0 or len(initial) != length or any(initial):
            raise ValueError("invalid supervisor context initializer")
        buffers[slot] = {"payload_offset": layout.offsets[2] + offset, "bytes": length,
                         "initializer_sha256": receipts.digest_bytes(initial)}
    return {
        "schema_version": 1, "scope": "installed non-ASR supervisor in the signed scalar development image",
        "member": "supervisor", "kernel_consumer": "kernel", "descriptor": member["descriptor"],
        "publisher_unit": unit, "sources": package["sources"], "compiler": report["compiler"],
        "payload_sha256": receipts.digest_bytes(payload), "image_sha256": report["expected"]["image_sha256"],
        "profile_sha256": report["configuration_sha256"], "capture_tables": report["tables"],
        "current_tables": tables, "entry": text.addr, "regions": regions, "text_hex": text.data.hex(),
        "manifest_hex": policy.data.hex(), "context_buffers": buffers, "installed_grants": grants,
        "publish_pc": symbols["supervisor_publish"], "idle_pc": symbols["supervisor_poll_return"],
        "compiled": compiled, "observations": life, "current_execution": False, "full_roster": False,
        "production_admission": False, "rot_release": False, "final_target_acceptance": False,
    }
