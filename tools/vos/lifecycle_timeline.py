# SPDX-License-Identifier: Apache-2.0
"""Compare [lifecycle decisions](../../docs/implementation/contracts/roster-measurement.md#comparing-supervisor-decisions-across-images)
while preserving each execution's own clock, epochs and request positions.
"""

import gzip
import json
from typing import TYPE_CHECKING, Any, Final

from vos import (
    boot_handoff,
    composition_copy,
    copy_installed_measurement,
    copy_recovery_measurement,
    dialect,
    encoding_sites,
    image,
    ipc_timeline,
    kernel_restore,
    lifecycle_target,
    python_dependencies,
    ring,
    roster_inventory,
    roster_rebuild,
    roster_supervisor,
    supervisor,
    supervisor_context,
    supervisor_manifest,
    supervisor_manifest_join,
)
from vos.jsonutil import unique_object
from vos.package_artifacts import canonical
from vos.receipts import digest_bytes, file_digests

if TYPE_CHECKING:
    from pathlib import Path

# Both target callers use the [same C sources and headers](supervisor_manifest_join.py)
# with the [target adapter](../../components/supervisor/test/context_join.c).
_SHARED: Final = (
    *(name for name in supervisor_manifest_join.INPUTS if "/src/" in name or "/include/" in name),
    "components/supervisor/test/context_join.c", ring.DECLARATION,
)


def _grants(sections: dict[str, image.FixedSection], scheduled: list[dict[str, Any]],
            installed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare the common roles, checking the installed sites against the [recipient ABI](roster_slots.py#resolve)."""
    homes = {"c2": ".data.kernel", "c10": supervisor_manifest.SECTION, "c11": ".data.kernel",
             "c12": ".data.kernel", "mepcc": ".text.supervisor", "private+88": ".text.supervisor",
             "manifest c11": supervisor_manifest.SECTION}
    stores: dict[str, encoding_sites.Instruction] = {
        "private+88": ("sc", (20, 88, 31)), "manifest c11": ("candperm", (11, 11, 5)),
        "mepcc": ("sc", (20, kernel_restore.ENTRY_OFFSET, 19))}
    for register in (2, 10, 11, 12):
        stores[f"c{register}"] = ("sc", (20, kernel_restore.SLOT_BYTES * register, 19))
    for generation in ("old", "fresh"):
        for index in range(lifecycle_target.GRANTS_PER_GENERATION):
            slot = f"{generation} root {index}"
            homes[slot] = ".data.kernel"
            stores[slot] = ("sc", (20, index * kernel_restore.SLOT_BYTES, 21))

    def roles(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        selected = []
        for row in rows:
            phase, slot = row["phase"], row["slot"]
            if not isinstance(slot, str):
                raise TypeError("invalid lifecycle grant slot")
            reset = slot in ("private+88", "manifest c11") or slot.startswith(("old root ", "fresh root "))
            if phase == "supervisor" or (phase == "reset" and reset):
                fields = ("base", "cursor", "length", "mask", "pc", "line")
                if (reset != (phase == "reset") or set(row) != {"phase", "slot", "sealed", *fields}
                        or any(type(row[key]) is not int for key in fields) or type(row["sealed"]) is not bool):
                    raise ValueError(f"inconsistent lifecycle grant at {slot}")
                selected.append(row)
        grants = roster_inventory._ranges(sections, ".text.kernel", selected, homes, {})
        return {row["role"]: row for row in grants}

    expected, observed = roles(scheduled), roles(installed)
    kernel = sections[".text.kernel"]
    result = []
    for name, instruction in stores.items():
        prior, current = expected[name], observed[name]
        original, pc = prior.pop("pc"), current.pop("pc")
        if canonical(prior) != canonical(current):
            raise ValueError(f"lifecycle grant differs at {name}")
        start = pc - kernel.addr
        encoding_sites.inspect_text(kernel.data[start:start + 4], pc, {pc: instruction})
        result.append({**current, "scheduled_pc": original, "installed_pc": pc})
    return result


def _publisher(text: image.FixedSection, life: dict[str, Any], grants: list[dict[str, Any]]) -> int:
    """Recover the publication instruction and idle loop without a compiler symbol map."""
    pc = life["traps"][0]["pc"]
    if type(pc) is not int:
        raise ValueError("invalid supervisor trap PC")
    offset = pc - text.addr
    if not 12 <= offset <= len(text.data) - 16:
        raise ValueError("idle loop outside supervisor")
    wfi = dialect.encode("wfi", [], pc).to_bytes(4, "little")
    poll = pc if text.data[offset:offset + 4] == wfi else pc - 4
    # The [installed adapter](roster_supervisor.py#_adapter) checks every
    # guard, the sole direct call, the fence, sequence store and idle loop.
    sites = encoding_sites.inspect_text(text.data[:poll - text.addr], text.addr, {})
    calls = [args[1] for op, args in sites.values() if op == "cjal" and args[0] == 1]
    if len(calls) != 1:
        raise ValueError("expected one supervisor reaction call")
    symbols = {"supervisor_entry": text.addr, "s_vos_join_react": calls[0], "supervisor_publish": poll - 8,
               "supervisor_poll_return": poll, "supervisor_failed": poll + 8}
    roster_supervisor._adapter(text, symbols, [g for g in grants if g["phase"] == "supervisor"])
    return poll


def _boundaries(life: dict[str, Any], padded: int, layout: dict[str, int]) -> list[dict[str, int]]:
    """Use the single-step clock only inside the installed timer handler."""
    rows: list[dict[str, int]] = []
    durations: dict[str, int] = {}
    # Count the [interrupt record](../../docs/implementation/contracts/boot-roster.md#6-the-run-the-event-log-and-the-digests)
    # and the next entry. The final interrupt dispatches storage instead.
    for kind, trap, successor, release, work, ack in zip(
            ("idle", "start", "retire", "idle", "start"), life["traps"][:-1], life["entries"][1:],
            life["release_instants"], life["handler_steps_before_padding"], life["acknowledgments"], strict=True):
        if successor - trap["order"] + 1 != padded:
            raise ValueError("installed timer boundary differs from the padded schedule")
        elapsed = ack["words"][layout["ACK_NOW"]] - (release["observed"] - padded)
        # The [release observation](lifecycle_target.py#observations) assigns
        # the release tick to the successor entry. Count back from there.
        published = padded - (successor - ack["order"])
        if type(work) is not int or not 0 < elapsed < published < work <= padded:
            raise ValueError("acknowledgment outside measured handler work")
        interval = published - elapsed
        if durations.setdefault(kind, interval) != interval:
            raise ValueError(f"acknowledgment interval differs across {kind} boundaries")
        rows.append({"trap_order": trap["order"], "entry_order": successor, "handler_steps": work,
                     "ack_sample_offset": elapsed, "ack_publication_offset": published,
                     "sample_to_publication": interval})
    return rows


def _clock(profile: bytes, expected: str) -> None:
    config = json.loads(profile, object_pairs_hook=unique_object)
    rate = config["platform"]["instructions_per_tick"]
    if digest_bytes(profile) != expected or type(rate) is not int or rate != 1:
        raise ValueError("installed timer requires the retained single-step profile")


def _installed(replay: roster_rebuild.Replay, manifest: dict[str, Any], layout: dict[str, int],
               scheduled: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    """Check the complete context, including the initial and refresh snapshots omitted from the comparison."""
    report = replay.report
    binding = report["installation"]["manifest"]
    load = scheduled["manifest_binding"]["manifest_load"]
    policy = replay.layout.manifest
    if (report["full_roster"] is not False or report["production_admission"] is not False
            or binding["authenticated_boot"] is not False or binding["production_admission"] is not False
            or policy.name != supervisor_manifest.SECTION or policy.addr != load["base"] or policy.p_flags != image.PF_R
            or policy.data != supervisor_manifest.slot_bytes(manifest)
            or binding["image_sha256"] != report["expected"]["image_sha256"]
            or binding["expected_manifest_sha256"] != scheduled["manifest_binding"]["expected_manifest_sha256"]
            or binding["manifest_load"] != load or report["tables"]["manifest_bin_sha256"] != load["sha256"]):
        raise ValueError("installed policy differs from the scheduled reservation")
    life = report["observations"]["lifecycle"]
    sections = {section.name: section for section in replay.layout.sections}
    grants = _grants(sections, observed["static_grant_sites"], report["kernel_grants"])
    poll = _publisher(sections[".text.supervisor"], life, report["kernel_grants"])
    _context(life, manifest, layout, poll)
    return {"sequence_store_pc": poll - 4, "idle_pc": poll, "common_grants": grants,
            "boundaries": _boundaries(life, report["timer_account"]["padded_boundary_steps"], layout),
            "initial_snapshot_order": life["acknowledgments"][0]["order"],
            "retirement_finish_order": life["retire_order"],
            "refresh_order": life["acknowledgments"][3]["order"],
            "refresh_tick": life["acknowledgments"][3]["words"][layout["ACK_NOW"]],
            "release_ticks": [row["observed"] for row in life["release_instants"]]}


def _context(life: dict[str, Any], manifest: dict[str, Any], layout: dict[str, int], poll: int) -> None:
    # The comparison here checks each observed reaction against its slot. The compiled body
    # and static path account still belong to the [export](roster_supervisor.py#export).
    roster_supervisor._observations(life, manifest, layout, poll, lifecycle_target.SLOT - 1)
    entries, traps = life["entries"], life["traps"]
    for index, (entry, trap, steps) in enumerate(zip(entries, traps, life["reaction_steps"], strict=True)):
        if entry + steps >= trap["order"]:
            raise ValueError(f"reaction at entry {index} crosses its timer trap")
    for index, request in zip((1, 2, 4), life["requests"], strict=True):
        if (request["order"] + 1 != entries[index] + life["reaction_steps"][index]
                or canonical(request["prior_ack"]) != canonical(life["acknowledgments"][index - 1]["words"])):
            raise ValueError(f"publication or prior acknowledgment differs at entry {index}")


def _compare(scheduled: dict[str, Any], installed: dict[str, Any], layout: dict[str, int]) -> list[dict[str, Any]]:
    """Keep absolute timestamps alongside the common request and acknowledgment headers."""
    replies = installed["acknowledgments"]
    observed = (replies[1], replies[2], replies[4])
    epoch = layout["REQ_EPOCH"]
    epoch_offset = installed["requests"][0]["words"][epoch] - scheduled["requests"][0][epoch]
    now, deadline = layout["ACK_NOW"], layout["ACK_DEADLINE"]
    retired = scheduled["acknowledgments"][1][now]
    tick_offset = replies[2]["words"][now] - retired
    decisions = []
    for index, (message, result, request, ack) in enumerate(zip(
            scheduled["requests"], scheduled["acknowledgments"], installed["requests"], observed, strict=True)):
        expected, reply = message.copy(), result.copy()
        expected[epoch] += epoch_offset
        reply[layout["ACK_EPOCH"]] += epoch_offset
        reply[now] = ack["words"][now]
        if index:
            reply[deadline] += tick_offset
        if (canonical(expected) != canonical(request["words"][:len(supervisor_context.REQUEST)])
                or canonical(reply) != canonical(ack["words"][:len(supervisor_context.ACK)])):
            raise ValueError(f"lifecycle headers differ at sequence {index + 1}")
        decisions.append({
            "sequence": message[layout["REQ_SEQUENCE"]],
            "operation": supervisor_context.OPERATIONS[message[layout["REQ_OPERATION"]]],
            "members": message[layout["REQ_MEMBERS"]], "attempts": message[layout["REQ_ATTEMPTS"]],
            "status": supervisor_context.STATUS[result[layout["ACK_STATUS"]]],
            "started": result[layout["ACK_STARTED"]], "completed_count": result[layout["ACK_COUNT"]],
            "scheduled_epoch": message[epoch], "installed_epoch": expected[epoch],
            "scheduled_next_epoch": result[layout["ACK_EPOCH"]], "installed_next_epoch": reply[layout["ACK_EPOCH"]],
            "scheduled_ack_tick": result[now], "installed_ack_tick": reply[now],
            "backoff_ticks": result[deadline] - retired if index else None,
            "installed_publication_order": request["order"], "installed_ack_order": ack["order"],
        })
    return decisions


def analyze(root: Path) -> dict[str, Any]:
    """Read and validate each archive once, then recheck input stability before returning either timeline."""
    root = root.resolve()
    inputs: dict[Path, bytes] = {}
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/ring_measurement.py",)),
               boot_handoff.MAIN_CONFIG, "model/model/core/cap_format.sail", *_SHARED)
    helpers = file_digests(root, sources)
    projections = supervisor.checked_manifest(root)
    scheduled, capture, manifest = copy_recovery_measurement._activity(root, inputs, helpers, projections)
    installed, replay = copy_installed_measurement._activity(root, inputs, helpers)
    if (root / supervisor_context.ARTIFACT).read_bytes() != supervisor_context.header(root).encode():
        raise ValueError("current context layout differs from the generated header")
    for name in _SHARED:
        if helpers[name] != capture["sources"][name] or helpers[name] != replay.report["inputs"][name]:
            raise ValueError(f"lifecycle source differs between captures or checkout: {name}")
    profile = inputs[root / roster_rebuild._CAPTURE / "profile.json.gz"]
    _clock(gzip.decompress(profile), installed["profile_sha256"])
    layout = supervisor_context.layout(root)
    case, = (row for row in capture["results"] if row["name"] == "scheduled")
    observed = case["observations"]
    if (observed["ok"] is not True or any(observed["facts"].get(key) is not True for key in (
            "actual_start_retire_start", "actual_supervisor_manifest_reads", "separate_client_recovery",
            "ack_sequence_last_fences", "request_sequence_last_fences", "fixed_table_releases",
            "only_supervisor_rows_consume_requests", "ack_consumed_in_later_reaction"))):
        raise ValueError("incomplete scheduled lifecycle observations")
    positions = _installed(replay, manifest, layout, scheduled, observed)
    decisions = _compare(observed, replay.report["observations"]["lifecycle"], layout)
    scheduled_view = ipc_timeline.project(root, scheduled, installed=False)
    installed_view = ipc_timeline.project(root, installed, installed=True)
    composition_copy._stable(inputs)
    if helpers != file_digests(root, sources) or projections != supervisor.checked_manifest(root):
        raise ValueError("lifecycle sources or projections changed during replay")
    return {"schema_version": 1, "scope": "retained scheduled and installed development lifecycle",
            "milestone_acceptance": "open", "production_admission": False, "full_roster": False,
            "current_execution": False, "installed_client_recovery": False, "sources_sha256": helpers,
            "current_projections": scheduled["current_projections"],
            "manifest_load": scheduled["manifest_binding"]["manifest_load"], "decisions": decisions,
            "scheduled": {"copy": scheduled_view, "trace_sha256": scheduled["trace_sha256"],
                          "report_sha256": scheduled["report_sha256"], "clock": scheduled["logical_ticks"],
                          "retired_grant_bytes": scheduled["grants"]["retired_grant_bytes"],
                          "private_reset_bytes": scheduled["grants"]["private_reset_bytes"]},
            "installed": {"copy": installed_view, "trace_digest": installed["trace_digest"],
                          "profile_sha256": installed["profile_sha256"],
                          "target_manifest_sha256": installed["target_manifest_sha256"],
                          "payload_sha256": installed["payload_sha256"], **positions,
                          "owned_bytes_cleared": installed["allocation"]["retirements"][0]["owned_bytes_cleared"]}}


def render(report: dict[str, Any]) -> str:
    lines = ["ok supervisor decisions agree across the two development images, roster acceptance open"]
    lines.extend(f"  sequence {item['sequence']} {item['operation']} {item['status']}, "
                 f"scheduled epoch {item['scheduled_epoch']} -> {item['scheduled_next_epoch']}, "
                 f"installed epoch {item['installed_epoch']} -> {item['installed_next_epoch']}"
                 for item in report["decisions"])
    installed = report["installed"]
    lines.append(f"  {len(installed['common_grants'])} matching static grants, "
                 f"{len(installed['boundaries'])} padded returns to the supervisor")
    lines.append(f"  retirement refresh at instruction {installed['refresh_order']}, "
                 f"clock {installed['refresh_tick']} ticks")
    lines.append(ipc_timeline.render(report["scheduled"]["copy"]))
    lines.append(ipc_timeline.render(installed["copy"]))
    lines.append("  installed client recovery unobserved")
    return "\n".join(lines)
