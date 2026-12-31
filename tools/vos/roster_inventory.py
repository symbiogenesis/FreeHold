# SPDX-License-Identifier: Apache-2.0
"""Join installed grants, executable roles and [separate composition relations](../../docs/implementation/contracts/boot-roster.md#production-composition-input-and-projections)."""

from typing import TYPE_CHECKING, Any

from vos import (
    composition,
    composition_roster_image,
    copy_activation,
    holdfast_packet_caller,
    lifecycle_target,
    roster_cleanup,
    roster_roots,
    roster_slots,
    supervisor_manifest,
)
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

    from vos import authenticated_kernel_boot, image, roster_target


def _regions(layout: authenticated_kernel_boot._Payload, groups: dict[str, list[str]]) -> dict[str, Any]:
    """Partition every physical load. Members can share authority over a group."""
    roles = {}
    for group, names in groups.items():
        for name in names:
            if name in roles:
                raise ValueError(f"load assigned twice: {name}")
            roles[name] = group
    result = {}
    for section, offset in zip(layout.sections, layout.offsets, strict=True):
        if section.name not in roles:
            raise ValueError(f"unassigned load: {section.name}")
        result[section.name] = {"group": roles.pop(section.name), "address": section.addr, "payload_offset": offset,
                                "bytes": len(section.data), "flags": section.p_flags, "sha256": digest_bytes(section.data)}
    if roles:
        raise ValueError(f"missing load: {min(roles)}")
    return result


def _ranges(sections: dict[str, image.FixedSection], issuer: str, grants: list[dict[str, Any]],
            expected: dict[str, str], devices: dict[str, int]) -> list[dict[str, Any]]:
    """Check each decoded grant against its independent destination and physical permissions."""
    result = []
    issued: set[int] = set()
    pending = expected.copy()
    source = sections[issuer]
    for grant in grants:
        role = grant.get("role", grant["slot"])
        pc, base, mask = grant["pc"], grant["base"], grant["mask"]
        size = grant["length"] if "length" in grant else grant["bytes"]
        cursor = grant.get("cursor", base)
        if role not in pending or pc in issued or not source.addr <= pc < source.addr + len(source.data) or pc % 4:
            raise ValueError(f"unknown, duplicate or misplaced {issuer} grant {role}")
        issued.add(pc)
        name = pending.pop(role)
        if name in devices:
            if base != devices[name] or size != 8 or mask != (3 if name == "mtime" else 7) or cursor != base:
                raise ValueError(f"invalid device grant {role}")
        else:
            home = sections[name]
            if not (home.addr <= base < base + size <= home.addr + len(home.data)
                    and base <= cursor <= base + size):
                raise ValueError(f"grant {role} outside {name}")
            # The copy source byte and the acknowledgment share writable loads with other objects.
            if (home.executable != bool(mask & 0x100) or (mask & 4 and not home.writable)
                    or (role == "payload" and mask != 2) or (role == "c11" and mask != 3)
                    or (home.executable and (cursor == base + size or cursor % 4))):
                raise ValueError(f"grant {role} conflicts with {name} permissions")
        if issuer == ".text.kernel":
            sealed = grant["sealed"]
        elif issuer == ".copy.switcher":
            seal = grant["packed"] & (holdfast_packet_caller._FORWARD | holdfast_packet_caller._BACKWARD)
            if seal not in (0, holdfast_packet_caller._FORWARD):
                raise ValueError(f"unexpected copy seal for {role}")
            sealed = seal != 0
        else:
            # [The storage reader](roster_wiring.py#storage_sites) reports executable
            # grants at the seal instruction. Its trap vector stays in MTCC.
            sealed = bool(mask & 0x100)
        result.append({"issuer": issuer, "pc": pc, "role": role, "target": name, "base": base,
                       "slot": grant["slot"], "sealed": sealed,
                       "bytes": size, "cursor": cursor, "mask": mask})
    if pending:
        raise ValueError(f"missing {issuer} grant {min(pending)}")
    return result


def _bindings(sections: dict[str, image.FixedSection], lifecycle: roster_target.Lifecycle,
              resident: dict[str, Any], copy: dict[str, Any]) -> list[dict[str, Any]]:
    data = ".data.kernel"
    policy = supervisor_manifest.SECTION
    kernel = {
        "c31": data, "private+8": data, "private+16": "mtimecmp", "private+24": "mtime",
        "private+32": "bitmap", "mtcc": ".text.kernel", "private+88": ".text.supervisor",
        "manifest c11": policy, "init c17": data, "c2": data, "c10": policy, "c11": data,
        "c12": data, "mepcc": ".text.supervisor",
    }
    for generation in ("old", "fresh"):
        for index in range(lifecycle_target.GRANTS_PER_GENERATION):
            kernel[f"{generation} root {index}"] = data
    devices = {"mtimecmp": lifecycle.windows[0], "mtime": lifecycle.windows[1], "bitmap": lifecycle.bitmap[0]}
    storage = {
        "private": ".storage.private", "crypto stack": ".storage.stack", "HTIF": ".copy.data",
        "crypto fixture": ".storage.fixture", "readiness reply": ".storage.private",
        "binding": ".storage.crypto", "digest": ".storage.crypto", "resident": ".storage.client",
        "edge_binding": ".storage.switch", "edge_digest": ".storage.switch", "done": ".storage.switch",
    }
    for slot in range(2):
        for index, role in enumerate(("input", "service", "store", "medium", "stack")):
            storage[f"{slot} {role}"] = f".storage.{slot}.{index}"
    roles = dict.fromkeys(("private", "client_stack", "service_stack", "tohost", "ring", "payload",
                           "destination", "signal", "length", "request"), ".copy.data")
    roles.update(dict.fromkeys(copy_activation.CALLS, ".text.copy-service"))
    roles.update(dict.fromkeys(("done", "edge_0", "edge_1", "edge_2", "trap"), ".copy.switcher"))
    roles["client"] = ".copy.client"
    return [
        *_ranges(sections, ".text.kernel", lifecycle.grants, kernel, devices),
        *_ranges(sections, ".storage.switch", resident["grants"], storage, {}),
        *_ranges(sections, ".copy.switcher", copy["wiring"]["grants"], roles, {}),
    ]


def export(root: Path, layout: authenticated_kernel_boot._Payload, report: dict[str, Any],
           lifecycle: roster_target.Lifecycle, resident: dict[str, Any], copy: dict[str, Any]) -> dict[str, Any]:
    """Resolve the installed slots separately from the production recipe and admission request."""
    sections = {s.name: s for s in layout.sections}
    groups = {
        "kernel": [".text.kernel", ".data.kernel"],
        "supervisor": [".text.supervisor", supervisor_manifest.SECTION],
        "composer": [".handler_graph"],
        "storage switcher": [".storage.switch", ".storage.private"],
        "crypto-core": [".storage.crypto", ".storage.stack", ".storage.fixture"],
        "storage": [".storage.client", *(name for instance in resident["instances"] for name in instance["regions"])],
        "copy switcher and caller": [".copy.switcher", ".copy.client", ".copy.data"],
        "copy-service": [".text.copy-service"],
    }
    inventory = _regions(layout, groups)
    bindings = _bindings(sections, lifecycle, resident, copy)
    slots = roster_slots.resolve(root, layout, lifecycle, bindings)
    raw, source, roster, contract = composition._load(root, composition.EXAMPLE)
    graph = composition._graph(root, raw, roster)
    installed_graph = sections[".handler_graph"]
    if (graph is None or installed_graph.p_flags != 4 or layout.manifest.p_flags != 4
            or supervisor_manifest.slot_bytes(composition._manifest(raw)) != layout.manifest.data):
        raise ValueError("missing or invalid immutable graph or policy")
    graph.validate(installed_graph.data, tuple(m.id for m in roster.members))
    order = tuple(m.id for m in roster.image_members())
    relation = [{"member": "storage", "requires": "crypto-core"}]
    if (order != composition_roster_image.ROSTER_MEMBERS or raw["startup"]["dependencies"] != relation
            or raw["supervisor"]["authority"] != relation):
        raise ValueError("installed development wiring cannot supply the declared relations")
    entries = report["entries"]
    declared = {m["id"]: m for m in raw["members"]}
    members = []
    for member in roster.image_members():
        name = member.id
        row = declared[name]
        descriptor = row["descriptor"]
        path = descriptor["path"]
        entry = entries[name]
        if name != "mmode-firmware":
            home, actual = layout.symbols[f"{name}._start"]
            if actual != entry or inventory[home]["group"] != name:
                raise ValueError(f"misdirected {name} entry")
        members.append({"member": name, "rank": member.rank, "status": member.status, "entry": entry,
                        "artifact_slot": row["artifact_slot"], "derivation": row["derivation"],
                        "admission_tier": row["admission_tier"],
                        "descriptor": descriptor, "capture_descriptor_sha256": report["inputs"][path],
                        "descriptor_unchanged": descriptor["sha256"] == report["inputs"][path]})
    events = report["observations"]["events"]
    first = tuple(dict.fromkeys(event[6:] for event in events if event.startswith("ENTER ")))
    if first != order or tuple(raw["startup"]["order"]) != first[3:]:
        raise ValueError("first entries differ from the installed order")
    handoffs = roster_roots.inspect(layout, lifecycle.symbols, bindings, slots)
    observations = report["observations"]
    roster_cleanup.reconcile(handoffs, observations["privileged_slots"], observations["transfers"])
    roster_cleanup.check_refusal(layout.sections, layout.tohost, handoffs, report["storage_refusal"])
    return {"input": source, "roster": contract, "members": members, "regions": inventory, "grants": bindings,
            "installed_slots": slots, "supervisor_context": roster_slots.context_cycle(layout, lifecycle, slots),
            "privileged_handoffs": handoffs, "observed_privileged_slots": observations["privileged_slots"],
            "storage_refusal": report["storage_refusal"],
            "startup": raw["startup"], "supervisor_authority": raw["supervisor"]["authority"],
            "handler_graph": graph.document(), "tohost": layout.tohost,
            "switcher_entries": {k: sections[k].addr for k in (".storage.switch", ".copy.switcher")},
            "observed_transfers": report["observations"]["transfers"],
            "production_recipe": False, "checked_derivations": False, "complete_authority": False}
