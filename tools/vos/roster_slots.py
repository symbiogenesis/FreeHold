# SPDX-License-Identifier: Apache-2.0
"""Resolve [installed authority](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes)
to physical recipient slots in the signed development payload.

The adapter readers establish register provenance, call targets and control
flow. Here the recipient ABI determines the address and the store instruction
independently of the grant record. A slot denotes an installation site, not
a claim that the tag survived until a later capture.
"""

from typing import TYPE_CHECKING, Any

from vos import (
    composition_copy_activation,
    copy_activation,
    copy_target,
    dialect,
    kernel_restore,
    lifecycle_target,
    supervisor_context,
)

if TYPE_CHECKING:
    from pathlib import Path

    from vos import authenticated_kernel_boot, image, roster_target


def resolve(root: Path, layout: authenticated_kernel_boot._Payload, lifecycle: roster_target.Lifecycle,
            bindings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Check the memory destinations of the bounded reset, restore and dispatch grants."""
    sections = {s.name: s for s in layout.sections}
    offsets = {s.name: offset for s, offset in zip(layout.sections, layout.offsets, strict=True)}
    grants = {(g["issuer"], g["role"]): g for g in bindings}
    if len(grants) != len(bindings):
        raise ValueError("duplicate bounded grant")
    occupied: dict[int, str] = {}
    witnesses: list[dict[str, Any]] = []

    def install(role: str, slot: int | str, holder: str, container: image.FixedSection,
                frame: int, displacement: int, register: int, source: int, mask: int, *,
                sealed: bool = False, delta: int = 4, span: tuple[int, int] | None = None,
                cursor: int | None = None) -> None:
        grant = grants[issuer, role]
        pc = grant["pc"] + delta
        address = frame + displacement
        label = f"{issuer} {role} at {pc:#x} -> {holder} {slot} ({address:#x})"
        if (grant["slot"] != slot or grant["sealed"] is not sealed or grant["mask"] != mask
                or (span is not None and (grant["base"], grant["bytes"]) != span)
                or (cursor is not None and grant["cursor"] != cursor)):
            raise ValueError(f"grant differs from recipient contract: {label}, got {grant}")
        code = sections[issuer]
        if sealed and delta:
            site = grant["pc"] - code.addr
            seal = dialect.encode("csealentry", [source, source], grant["pc"]).to_bytes(4, "little")
            if site < 0 or code.data[site:site + 4] != seal:
                raise ValueError(f"missing installed sentry seal: {label}")
        start = pc - code.addr
        expected = dialect.encode("sc", [source, displacement, register], pc).to_bytes(4, "little")
        if start < 0 or code.data[start:start + 4] != expected:
            raise ValueError(f"wrong installed capability store: {label}")
        index = address - container.addr
        if (address % 8 or index < 0 or index + 8 > len(container.data)
                or not container.writable or any(container.data[index:index + 8])):
            raise ValueError(f"invalid slot initializer: {label}")
        if address in occupied:
            raise ValueError(f"aliased recipient slots: {label} and {occupied[address]}")
        occupied[address] = label
        witnesses.append({"issuer": issuer, "role": role, "grant_pc": grant["pc"], "store_pc": pc,
                          "source_register": source, "base_register": register, "displacement": displacement,
                          "store_payload_offset": offsets[issuer] + start, "holder": holder,
                          "region": container.name, "address": address,
                          "slot_payload_offset": offsets[container.name] + index})

    issuer = ".text.kernel"
    symbols = lifecycle.symbols
    kernel = sections[".data.kernel"]
    for offset, mask in ((8, 0xfe), (16, 7), (24, 3), (32, 7), (88, 0x1cb)):
        name = f"private+{offset}"
        install(name, name, "kernel", kernel, symbols["kernel_private"], offset, 31, 2 if offset == 8 else 20,
                mask, sealed=offset == 88, delta=0)
    count = lifecycle_target.GRANTS_PER_GENERATION
    for epoch, prefix in enumerate(("old", "fresh")):
        for index in range(count):
            name = f"{prefix} root {index}"
            base = symbols["grant_slots"] + (epoch * count + index) * 8
            install(name, name, "kernel", kernel, symbols[prefix + "_roots"], index * 8, 21, 20, 7,
                    delta=0, span=(base, 8), cursor=base)

    context = supervisor_context.layout(root)
    for number, base, size, mask in (
            (2, symbols["supervisor_stack"], lifecycle_target.STACK, 0xfe),
            (10, layout.manifest.addr, len(layout.manifest.data), 3),
            (11, symbols["acknowledgment"], context["ACK_BYTES"], 3),
            (12, symbols["request"], context["REQ_BYTES"], 7),
            (32, sections[".text.supervisor"].addr, len(sections[".text.supervisor"].data), 0x1cb)):
        name = "mepcc" if number == 32 else f"c{number}"
        install(name, name, "supervisor restore", kernel, symbols["restore_context"],
                number * kernel_restore.SLOT_BYTES, 19, 20, mask, sealed=number == 32, delta=0,
                span=(base, size), cursor=base + size if number == 2 else base)

    issuer = ".storage.switch"
    private = sections[".storage.private"]
    for role, offset, mask in (("crypto stack", 24, 0xfe), ("HTIF", 40, 6), ("binding", 48, 0x102),
                               ("digest", 56, 0x102), ("crypto fixture", 64, 2), ("readiness reply", 72, 6),
                               ("resident", 176, 0x102)):
        target = sections[grants[issuer, role]["target"]]
        span = (target.addr, len(target.data))
        if role == "HTIF":
            span = (layout.tohost, 8)
        elif role == "readiness reply":
            span = (private.addr + 512, 32)
        cursor = None if role in ("binding", "digest") else span[0]
        install(role, offset, "storage switcher", private, private.addr, offset, 31, 7, mask,
                sealed=mask == 0x102, span=span, cursor=cursor)
    for domain in range(2):
        for index, role in enumerate(("input", "service", "store", "medium", "stack")):
            target = sections[f".storage.{domain}.{index}"]
            offset = 96 + domain * 40 + index * 8
            install(f"{domain} {role}", offset, "storage switcher", private, private.addr, offset,
                    31, 7, 0xfe if index else 2, span=(target.addr, len(target.data)), cursor=target.addr)
        # The same three stores execute with a different stack root on the second dispatch.
        stack = sections[f".storage.{domain}.4"]
        for index, role in enumerate(("edge_binding", "edge_digest", "done")):
            install(role, f"stack+{index * 8}", f"resident {domain}", stack, stack.addr, index * 8,
                    2, 7, 0x9cb, sealed=True)

    issuer = ".copy.switcher"
    data = sections[".copy.data"]
    protected = (layout.tohost + 8 + 63) & ~63
    service_stack = data.addr + copy_target.RING_BYTES
    client = service_stack + composition_copy_activation._STACK_BYTES
    install("service_stack", "private+24", "copy switcher", data, protected, 24, 31, 7, 0xfe,
            span=(service_stack, client - service_stack), cursor=service_stack)
    # The switcher prepares c2 first and saves it immediately after the service stack.
    distance = grants[issuer, "service_stack"]["pc"] + 8 - grants[issuer, "client_stack"]["pc"]
    install("client_stack", "private+32", "copy switcher", data, protected, 32, 31, 2, 0xfe,
            delta=distance, span=(client, 128), cursor=client)
    install("tohost", "private+40", "copy switcher", data, protected, 40, 31, 7, 6,
            span=(layout.tohost, 8), cursor=layout.tohost)
    for index, role in enumerate(copy_activation.CALLS):
        offset = 48 + index * 8
        entry = layout.symbols["copy-service." + (role if index else "_start")][1]
        install(role, f"private+{offset}", "copy switcher", data, protected, offset, 31, 7, 0x102,
                sealed=True, cursor=entry)
    for index, (role, size) in enumerate((("ring", copy_target.RING_BYTES), ("payload", 1), ("destination", 1),
                                          ("signal", 4), ("length", 8), ("request", 4))):
        base = data.addr if index == 0 else client + 128 + (index - 1) * 8
        install(role, f"client+{8 * index}", "copy client", data, client, 8 * index, 2, 7,
                2 if role == "payload" else 6, span=(base, size), cursor=base)
    for index, role in enumerate(("done", *(f"edge_{i}" for i in range(len(copy_activation.CALLS))))):
        offset = 48 + index * 8
        install(role, f"client+{offset}", "copy client", data, client, offset, 2, 7, 0x9cb, sealed=True)
    # These grants terminate in registers. A producer adding a memory grant
    # must supply its recipient contract even if the target load is unchanged.
    registers = {
        (".text.kernel", "c31"), (".text.kernel", "mtcc"), (".text.kernel", "manifest c11"),
        (".text.kernel", "init c17"), (".storage.switch", "private"), (".copy.switcher", "private"),
        (".copy.switcher", "trap"), (".copy.switcher", "client"),
    }
    installed = {(row["issuer"], row["role"]) for row in witnesses}
    if installed & registers or installed | registers != grants.keys():
        raise ValueError("incomplete recipient classification")
    return witnesses


def context_cycle(layout: authenticated_kernel_boot._Payload, lifecycle: roster_target.Lifecycle,
                  slots: list[dict[str, Any]]) -> dict[str, Any]:
    """Join physical grants to the [save](kernel_effects.py#emit_save) and [restore](kernel_restore.py#emit) ABIs.

    The [adapter check](scalar_wiring.py#roster_sites) establishes the base
    registers and the paths through initialization, retirement and dispatch.
    Resolve the slots again here from the installed words and stage offsets.
    """
    kernel, _, data, _ = layout.sections[:4]
    if lifecycle.sections != layout.sections[:4]:
        raise ValueError("context instructions differ from installed lifecycle")
    symbols = lifecycle.symbols
    private = symbols["kernel_private"]
    saved, restore = symbols["saved_clear"], symbols["restore_context"]
    size, width = kernel_restore.CONTEXT_BYTES, kernel_restore.SLOT_BYTES
    if not (data.addr <= private < saved <= saved + size <= restore
            and restore + size <= private + 65536 <= data.addr + len(data.data)):
        raise ValueError("saved and restore frames must be separate within kernel storage")
    end = symbols["lifecycle_halt"] + 4
    code = kernel.data[:end - kernel.addr]

    def site(pc: int, operation: str, *operands: int) -> int:
        index = pc - kernel.addr
        expected = dialect.encode(operation, list(operands), pc).to_bytes(4, "little")
        if index < 0 or pc % 4 or code[index:index + 4] != expected:
            raise ValueError(f"wrong context {operation} at {pc:#x}")
        return layout.offsets[0] + index

    grants = [row for row in slots if row["holder"] == "supervisor restore"]
    by_role = {row["role"]: row for row in grants}
    if len(grants) != len(by_role) or set(by_role) != {"c2", "c10", "c11", "c12", "mepcc"}:
        raise ValueError("unexpected supervisor restore grants")
    # The clear is unrolled, unlike the two counted loops at retirement.
    zeroes = b"".join(dialect.encode("sc", [0, offset, 19], 0).to_bytes(4, "little")
                      for offset in range(0, size, width))
    index = code.find(zeroes)
    if index < 0 or index % 4 or code.count(zeroes) != 1:
        raise ValueError("missing or ambiguous restore clear")
    clear = kernel.addr + index
    if not (symbols["saved_clear_loop"] < clear
            and clear + len(zeroes) <= min(g["store_pc"] for g in grants)
            and max(g["store_pc"] for g in grants) < symbols["lifecycle_policy_set"]):
        raise ValueError("restore grant outside the fresh context setup")
    saves = symbols["lifecycle_trap_save_begin"] + 4
    loads = symbols["vos_restore_begin"]
    rows = []
    for offset in range(0, size, width):
        n = offset // width
        role = "mepcc" if offset == kernel_restore.ENTRY_OFFSET else f"c{n}"
        # c31 comes back from MTDC via c30. MEPCC then reuses that scratch register.
        store = saves + n * 4
        if n == 31:
            store += 4
        elif role == "mepcc":
            store += 12
        save_offset = site(store, "sc", min(n, 30), saved - private + offset, 31)
        grant = by_role.get(role)
        if grant is not None and (grant["address"] != restore + offset or grant["region"] != data.name
                                  or grant["slot_payload_offset"] != layout.offsets[2] + restore + offset - data.addr):
            raise ValueError(f"grant does not supply restored {role}")
        row = {"role": role, "save_address": saved + offset, "save_pc": store, "save_payload_offset": save_offset,
               "restore_address": restore + offset, "clear_pc": clear + 4 * n,
               "source": "grant" if grant is not None else "integer policy" if n == 13 else "zero"}
        if grant is not None:
            row["grant_pc"] = grant["store_pc"]
        if n:
            pc = symbols["vos_restore_setup"] if role == "mepcc" else loads + (n - 1) * 4
            register = 30 if role == "mepcc" else n
            row["load_pc"] = pc
            row["load_payload_offset"] = site(pc, "lc", register, offset, 31)
        rows.append(row)
    retire = {}
    for name in ("saved_clear", "restore_context"):
        pc = symbols["lifecycle_retire_" + name]
        retire[name] = {"address": symbols[name], "bytes": size, "pc": pc,
                        "payload_offset": site(pc, "sc", 0, 0, 20)}
    special = symbols["lifecycle_retire_mepcc"] + 4
    retire["mepcc"] = {"pc": special, "payload_offset": site(special, "cspecialrw", 0, dialect.SCRS["mepcc"], 5)}
    return {"slots": rows, "retirement": retire, "dispatch": symbols["vos_restore_dispatch"],
            "timer_entry": symbols["lifecycle_timer_entry"], "complete_machine_state": False}
