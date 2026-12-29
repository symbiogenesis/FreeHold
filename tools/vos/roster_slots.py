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
