# SPDX-License-Identifier: Apache-2.0
"""Check the [storage switcher](storage_resident_join.py#_kernel) in installed scalar payloads.

Use the actual section extents, domain roles and compiled entries as the
independent inputs to the initializer. The two privileged continuations
still rely on the probe's reset roots. Dynamic effects have a separate
[observer](storage_resident_join.py#Observer).
"""

from itertools import pairwise
from typing import Any

from vos import (
    copy_activation,
    dialect,
    encoding_sites,
    holdfast_packet_caller,
    image,
    lifecycle_target,
    supervisor_context,
)
from vos.composition_copy_activation import _Grant
from vos.scalar_wiring import GrantReader


def stages(record: dict[str, Any], supervisor: image.FixedSection) -> None:
    """Reconcile the per-stage observations with the single trace's global instruction order."""
    observed = record["observations"]
    transfers = observed["transfers"]
    if [stage for stage, _ in transfers] != ["kernel", "storage", "copy"]:
        raise ValueError("unexpected stage order")
    kernel, storage, copy = (order for _, order in transfers)
    effects = observed["lifecycle"]
    entries = effects["entries"]
    traps = effects["traps"]
    releases = effects["release_instants"]
    events = observed["events"]
    if (observed["htif_exit"] != 0 or effects["ok"] is not True or not effects["facts"]
            or any(v is not True for v in effects["facts"].values())
            or not 0 < kernel < storage < copy < record["expected"]["retired"]
            or len(entries) != len(traps) or len(entries) != len(releases) + 1 or len(releases) < 4
            or events[2:2 + 2 * len(entries)] != ["ENTER supervisor", "TRAP"] * len(entries)
            or events.count("ENTER supervisor") != len(entries) or events.count("TRAP") != len(traps)):
        raise ValueError("inconsistent lifecycle coverage or stage chronology")
    for fact in ("actual_fresh_bounded_entry", "all_capability_checks_observed",
                 "timer_only_consumption", "bitmap_and_fresh_roots", "saved_context_and_mepcc_cleared",
                 "resident_old_root_cleared", "real_owned_bytes_cleared", "post_replenish_epoch"):
        if fact not in effects["facts"]:
            raise ValueError(f"missing lifecycle authority observation: {fact}")
    last = kernel
    for start, trap in zip(entries, traps, strict=True):
        if (not last < start < trap["order"] < storage or (trap["interrupt"], trap["cause"]) != (1, 7)
                or not supervisor.addr <= trap["pc"] <= supervisor.addr + len(supervisor.data) - 4
                or trap["pc"] % 4):
            raise ValueError("unexpected timer trap or supervisor entry order")
        last = trap["order"]
    stride = record["timer_account"]["padded_boundary_steps"] + lifecycle_target.SLOT
    if (any(row["expected"] != row["observed"] for row in releases)
            or any(b["observed"] - a["observed"] != stride for a, b in pairwise(releases))):
        raise ValueError("supervisor release differs from timer account")
    requests = effects["requests"]
    if (len(requests) != 3 or not kernel < requests[0]["order"] < requests[1]["order"]
            < effects["retire_order"] < requests[2]["order"] < last
            or any(request["invalidated"] is not False for request in requests)):
        raise ValueError("retirement must separate the initial and fresh requests")
    acknowledgments = effects["acknowledgments"]
    if len(acknowledgments) != len(releases):
        raise ValueError("missing acknowledgment at supervisor release")
    pending = iter(requests)
    request = next(pending, None)
    seq = 0
    epoch = 0x100000001
    for index, ack in enumerate(acknowledgments):
        if not traps[index]["order"] < ack["order"] < entries[index + 1]:
            raise ValueError("acknowledgment outside the trusted timer handler")
        if request is not None and request["order"] < ack["order"]:
            seq += 1
            operation = supervisor_context.OPERATIONS.index("RETIRE" if seq == 2 else "START")
            if (not entries[index] < request["order"] < traps[index]["order"] or index == 0
                    or request["prior_ack"] != acknowledgments[index - 1]["words"]
                    or request["words"][:3] != [seq, operation, epoch]):
                raise ValueError("request outside its activation or stale supervisor snapshot")
            if seq == 2:
                if not traps[index]["order"] < effects["retire_order"] < ack["order"]:
                    raise ValueError("re-grant before retirement")
                epoch += 1
            request = next(pending, None)
        words = ack["words"]
        expected_op = ("NONE", "START", "RETIRE", "START")[seq]
        if (words[:4] != [seq, supervisor_context.STATUS.index("OK"),
                          supervisor_context.OPERATIONS.index(expected_op), epoch]
                or (seq >= 2 and ack["owned_zero"] is not True)):
            raise ValueError("acknowledgment does not match current request, epoch or clearing")
    if request is not None or seq != 3:
        raise ValueError("missing restart acknowledgment")
    resident = observed["resident"]
    windows = resident["windows"]
    if (resident["compiler_sha256"] != record["compiler_sha256"]
            or resident["owner_source_sha256"] != record["storage_source_sha256"]
            or resident["live_domain_queries"] != events.count("ENTER crypto-core")
            or resident["live_digests"] + resident["live_domain_queries"] != resident["scrubbed_returns"] + 1
            or len(windows) != events.count("ENTER storage") or [w["slot"] for w in windows] != [0, 1]):
        raise ValueError("storage and crypto observations differ from installed producers or calls")
    last = storage
    for window in windows:
        if (not last < window["open_order"] < window["close_order"] < copy or window["common_stores"] != 0
                or window["private_stores"] <= 0 or window["payload_bytes"] <= 0):
            raise ValueError("invalid protected read window")
        last = window["close_order"]


def _address(reader: GrantReader, register: int) -> int:
    """Reconstruct a PC-relative address from both instructions at the use site."""
    start = reader.pc
    op, args = reader.word()
    if op != "auipcc" or args[0] != register:
        raise ValueError(f"{reader.location()}: expected address in c{register}")
    reader.pc += 4
    op, args_low = reader.word()
    if op != "cincoffsetimm":
        raise ValueError(f"{reader.location()}: missing offset in address")
    low = args_low[-1]
    reader.expect("cincoffsetimm", register, register, low)
    return start + (args[1] << 12) + low


def _guard(reader: GrantReader, slot: int, expected: int, refuse: int) -> None:
    reader.expect("ld", 7, slot, 31)
    reader.literal(5, expected, "protected state")
    reader.expect("bne", 7, 5, refuse)


def _caller(reader: GrantReader, index: int | None, link: int, refuse: int) -> None:
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    _guard(reader, 0, 0, refuse)
    _guard(reader, 8, 1, refuse)
    if index is not None:
        _guard(reader, 16, index, refuse)
    _guard(reader, 304, 0, refuse)
    reader.expect("lc", 7, 32, 31)
    reader.expect("bne", 2, 7, refuse)
    reader.expect("cgettag", 7, 2)
    reader.expect("beq", 7, 0, refuse)
    reader.literal(7, link, "client continuation")
    reader.expect("bne", 1, 7, refuse)
    reader.expect("cgettag", 7, 1)
    reader.expect("beq", 7, 0, refuse)


def _scrub(reader: GrantReader, register: int, size: int) -> None:
    reader.literal(5, size // 8, "cleared words")
    loop = reader.pc
    reader.expect("sc", 0, 0, register)
    reader.expect("cincoffsetimm", register, register, 8)
    reader.expect("addi", 5, 5, -1)
    reader.expect("bne", 5, 0, loop)


def _resident_links(client: image.FixedSection, symbols: dict[str, tuple[str, int]] | None) -> list[int]:
    """Recover each continuation from the [client adapter](../../components/storage/test/resident_imports.s)."""
    base = client.addr
    end = base + 104
    reader = GrantReader(base, encoding_sites.inspect_text(client.data[:end - base], base, {}))
    reader.literal(5, 32768, "resident stack")
    reader.expect("cincoffset", 2, 2, 5)
    op, args = reader.word()
    if op != "cjal" or not end <= args[1] < base + len(client.data) or args[1] % 4:
        raise ValueError("invalid resident C entry")
    reader.expect("cjal", 1, args[1])
    reader.expect("cgetbase", 5, 2)
    reader.expect("csetaddr", 2, 2, 5)
    reader.expect("lc", 5, 16, 2)
    reader.expect("cjalr", 1, 5, 0)
    stop = reader.pc
    reader.expect("ebreak")
    resumes = []
    for index, role in enumerate(("binding", "digest")):
        reader.expect("cgetbase", 5, 2)
        reader.expect("csetaddr", 5, 2, 5)
        reader.expect("sc", 1, 32, 5)
        reader.expect("sc", 2, 40, 5)
        reader.expect("cmove", 2, 5)
        reader.expect("lc", 5, 8 * index, 2)
        reader.expect("cjalr", 1, 5, 0)
        resumes.append(reader.pc)
        if symbols is not None and symbols.get("storage.client.resume_" + role) != (client.name, reader.pc):
            raise ValueError(f"{role} client resume symbol differs")
        if index == 0:
            reader.expect("cjal", 0, end - 12)
    reader.expect("lc", 1, 32, 2)
    reader.expect("lc", 2, 40, 2)
    reader.expect("cjalr", 0, 1, 0)
    if reader.pc != end:
        raise ValueError("unexpected resident import extent")
    return [_Grant(base, len(client.data), 10, pc, holdfast_packet_caller._BACKWARD).bits()
            for pc in (*resumes, stop)]


def _narrow(reader: GrantReader, register: int, size_reg: int, mask: int, refuse: int) -> None:
    reader.expect("csetbounds", register, register, size_reg)
    reader.literal(5, mask, "argument mask")
    reader.expect("candperm", register, register, 5)
    reader.expect("cgettag", 5, register)
    reader.expect("beq", 5, 0, refuse)
    reader.expect("cgetlen", 5, register)
    reader.expect("bne", 5, size_reg, refuse)


def _callbacks(reader: GrantReader, edges: list[int], links: list[int], refuse: int,
               stack_bytes: int, switch: image.FixedSection, symbols: dict[str, tuple[str, int]] | None) -> None:
    """Check both entry paths before accepting the common crypto call and restore."""
    def site(name: str) -> None:
        if symbols is not None and symbols.get("storage.switch." + name) != (switch.name, reader.pc):
            raise ValueError(f"storage {name} instruction differs from compiled symbol")

    targets = []
    for index in range(2):
        if reader.pc != edges[index]:
            raise ValueError("misplaced storage callback")
        _caller(reader, None, links[index], refuse)
        reader.expect("cgettag", 7, 11)
        reader.expect("bne", 7, 0, refuse)
        reader.expect("ld", 7, 16, 31)
        reader.expect("bne", 11, 7, refuse)
        reader.literal(6, 32, "crypto reply bytes")
        if index == 0:
            _narrow(reader, 12, 6, 6, refuse)
            reader.literal(13, 0, "unused length")
            reader.expect("cmove", 14, 0)
        else:
            reader.expect("cgettag", 7, 13)
            reader.expect("bne", 7, 0, refuse)
            reader.literal(7, 39, "payload length")
            reader.expect("beq", 13, 7, reader.pc + 12)
            reader.literal(7, 164, "receipt length")
            reader.expect("bne", 13, 7, refuse)
            _narrow(reader, 12, 13, 2, refuse)
            _narrow(reader, 14, 6, 6, refuse)
        reader.literal(6, index, "crypto operation")
        reader.expect("lc", 7, 48 + 8 * index, 31)
        op, args = reader.word()
        if op != "cjal":
            raise ValueError("missing crypto invocation")
        targets.append(args[1])
        reader.expect("cjal", 0, args[1])
    if targets != [reader.pc, reader.pc]:
        raise ValueError("crypto paths do not converge at frame push")
    reader.expect("cincoffsetimm", 30, 31, 256)
    reader.literal(5, 1, "crypto depth")
    reader.expect("sd", 5, 0, 31)
    reader.expect("sc", 2, 0, 30)
    reader.expect("sc", 1, 8, 30)
    for offset, reg in ((16, 6), (24, 5), (40, 5), (48, 5)):
        reader.expect("sd", reg, offset, 30)
    reader.expect("lc", 2, 24, 31)
    reader.expect("sc", 2, 56, 30)
    reader.expect("sc", 7, 64, 30)
    reader.literal(7, 2, "crypto identity")
    reader.expect("sd", 7, 32, 30)
    _scrub(reader, 2, stack_bytes)
    target = _address(reader, 7)
    reader.literal(5, 0xffe, "local call mask")
    reader.expect("candperm", 7, 7, 5)
    reader.expect("cjalr", 0, 7, 0)
    if reader.pc != target:
        raise ValueError("crypto call bypasses phase publication")
    reader.literal(5, 2, "running")
    reader.expect("sd", 5, 8, 31)
    reader.expect("sd", 5, 48, 30)
    reader.expect("lc", 10, 64, 31)
    reader.expect("lc", 1, 64, 30)
    reader.expect("cclear", 0, 0x83f9)
    reader.expect("cclear", 1, 0xffff)
    site("call_core")
    reader.expect("cjalr", 1, 1, 0)
    site("return_core")
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    for slot, expected in ((0, 1), (8, 2), (280, 1), (288, 2), (296, 1), (304, 2)):
        _guard(reader, slot, expected, refuse)
    reader.expect("cgettag", 7, 10)
    reader.expect("bne", 7, 0, refuse)
    reader.expect("cincoffsetimm", 30, 31, 256)
    reader.literal(5, 3, "returning")
    reader.expect("sd", 5, 48, 30)
    reader.expect("sd", 10, 72, 30)
    reader.expect("lc", 2, 24, 31)
    _scrub(reader, 2, stack_bytes)
    reader.expect("lc", 2, 0, 30)
    reader.expect("lc", 1, 8, 30)
    reader.expect("ld", 10, 72, 30)
    _scrub(reader, 30, 256)
    reader.literal(5, 1, "client identity")
    reader.expect("sd", 5, 8, 31)
    reader.expect("sd", 0, 0, 31)
    reader.expect("cclear", 0, 0xfbf9)
    reader.expect("cclear", 1, 0xffff)
    site("restore")
    reader.expect("cjalr", 0, 1, 0)
    if reader.pc != edges[2]:
        raise ValueError("misplaced storage completion edge")
    _caller(reader, None, links[2], refuse)


def storage_sites(sections: tuple[image.FixedSection, ...], *, tohost: int,
                  binding: int, symbols: dict[str, tuple[str, int]] | None = None) -> list[dict[str, int | str]]:
    """Check startup, protected client dispatch, and cleanup before entering the copy switcher."""
    by_name = {section.name: section for section in sections}
    if len(sections) != len(by_name):
        raise ValueError("duplicate roster section name")

    def region(name: str, flags: int, size: int | None = None) -> image.FixedSection:
        section = by_name.get(name)
        if section is None or section.p_flags != flags or (size is not None and len(section.data) != size):
            raise ValueError(f"missing or invalid storage grant region {name}")
        return section

    read = image.PF_R
    write = read | image.PF_W
    execute = read | image.PF_X
    switch = region(".storage.switch", execute, 4096)
    private = region(".storage.private", write, 552)
    stack = region(".storage.stack", write, 4096)
    fixture = region(".storage.fixture", read, 2048)
    crypto = region(".storage.crypto", execute)
    client = region(".storage.client", execute)
    successor = region(".copy.switcher", execute)
    outputs = region(".copy.data", write)
    if (tohost % 8 or not outputs.addr <= tohost <= outputs.addr + len(outputs.data) - 8
            or any(outputs.data[tohost - outputs.addr:tohost - outputs.addr + 8])
            or any(private.data) or any(stack.data)):
        raise ValueError("invalid switcher initializer or HTIF location")
    # Keep executable guard words. Exclude zero fill to the extent of the reservation.
    end = (len(switch.data.rstrip(b"\x00")) + 3) & ~3
    reader = GrantReader(switch.addr, encoding_sites.inspect_text(switch.data[:end], switch.addr, {}))
    sites: list[dict[str, int | str]] = []

    def data(role: str, address: int, extent: int, mask: int, slot: int | None) -> None:
        reg = 31 if slot is None else 7
        reader.literal(5, address, role)
        reader.expect("csetaddr", reg, 4, 5)
        reader.literal(5, extent, role + " length")
        reader.expect("csetbounds", reg, reg, 5)
        reader.literal(5, mask, role + " mask")
        reader.expect("candperm", reg, reg, 5)
        sites.append({"role": role, "base": address, "bytes": extent, "mask": mask,
                      "slot": "c31" if slot is None else slot, "pc": reader.pc - 4})
        if slot is not None:
            reader.expect("sc", reg, slot, 31)

    reader.expect("cmove", 4, 1)
    data("private", private.addr, 512, 0xfe, None)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
    reader.expect("sc", 4, 80, 31)
    reader.expect("auipcc", 7, 0)
    reader.literal(5, successor.addr, "copy switcher")
    reader.expect("csetaddr", 7, 7, 5)
    reader.expect("csealentry", 7, 7)
    reader.expect("sc", 7, 88, 31)
    data("crypto stack", stack.addr, len(stack.data), 0xfe, 24)
    data("HTIF", tohost, 8, 6, 40)
    data("crypto fixture", fixture.addr, len(fixture.data), 2, 64)
    data("readiness reply", private.addr + 512, 32, 6, 72)
    for domain in range(2):
        for index, (role, size) in enumerate((("input", 1024), ("service", 8192), ("store", 524288),
                                               ("medium", 262144), ("stack", 32768))):
            area = region(f".storage.{domain}.{index}", write if index else read, size)
            if index and any(area.data):
                raise ValueError(f"nonempty storage initializer {area.name}")
            data(f"{domain} {role}", area.addr, size, 0xfe if index else 2, 96 + 40 * domain + 8 * index)

    def compiled(name: str, section: image.FixedSection, cursor: int) -> None:
        if (cursor % 4 or not section.addr <= cursor <= section.addr + len(section.data) - 4
                or (symbols is not None and symbols.get(name) != (section.name, cursor))):
            raise ValueError(f"{name} sentry cursor differs from installed entry")

    def executable(section: image.FixedSection, name: str, mask: int) -> int:
        reader.expect("auipcc", 7, 0)
        reader.literal(5, section.addr, name)
        reader.expect("csetaddr", 7, 7, 5)
        reader.literal(5, len(section.data), name + " length")
        reader.expect("csetbounds", 7, 7, 5)
        cursor = reader.integer()
        reader.expect("csetaddr", 7, 7, 5)
        reader.literal(5, mask, name + " mask")
        reader.expect("candperm", 7, 7, 5)
        return cursor

    for name, section, label, slot in (("binding", crypto, "crypto.vos_crypto_core_domain_binding", 48),
                                        ("digest", crypto, "crypto.vos_crypto_core_keyed_digest", 56),
                                        ("resident", client, "client._start", 176)):
        cursor = executable(section, name, 0x102)
        compiled("storage." + label, section, cursor)
        if (slot == 48) != (cursor == binding) or (slot == 176 and cursor != client.addr):
            raise ValueError(f"{name} sentry cursor differs from installed entry")
        reader.expect("csealentry", 7, 7)
        sites.append({"role": name, "base": section.addr, "bytes": len(section.data), "cursor": cursor,
                      "mask": 0x102, "slot": slot, "pc": reader.pc - 4})
        reader.expect("sc", 7, slot, 31)
    trap = executable(switch, "trap", 0x9ca)
    if reader.words.get(trap) != ("addiw", (10, 0, 111)):
        raise ValueError("unexpected storage trap vector")
    reader.expect("cspecialrw", 0, dialect.SCRS["mtcc"], 7)
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mepcc"], 5)
    reader.expect("lc", 2, 24, 31)
    _scrub(reader, 2, len(stack.data))
    reader.expect("lc", 10, 64, 31)
    reader.literal(11, 0, "boot slot")
    reader.expect("lc", 12, 72, 31)
    reader.expect("lc", 1, 48, 31)
    reader.expect("cclear", 0, 0xe3f9)
    reader.expect("cclear", 1, 0xffff)
    compiled("storage.switch.call_ready", switch, reader.pc)
    reader.expect("cjalr", 1, 1, 0)
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    refuse = trap + 8
    compiled("storage.switch.refuse", switch, refuse)
    reader.literal(5, 1, "readiness status")
    reader.expect("bne", 10, 5, refuse)
    reader.expect("lc", 7, 72, 31)
    reader.expect("ld", 6, 0, 7)
    reader.literal(5, int.from_bytes(by_name[".storage.0.0"].data[116:124], "big"), "readiness domain")
    reader.expect("bne", 6, 5, refuse)
    reader.expect("ld", 6, 16, 7)
    reader.literal(5, 1, "readiness epoch")
    reader.expect("bne", 6, 5, refuse)
    reader.expect("lc", 2, 24, 31)
    _scrub(reader, 2, len(stack.data))
    reader.literal(11, 0, "first slot")
    dispatch = reader.pc
    reader.expect("sd", 11, 16, 31)
    reader.literal(5, 1, "active client")
    reader.expect("sd", 5, 8, 31)
    reader.literal(5, 40, "domain stride")
    reader.expect("mul", 5, 5, 11)
    reader.expect("cincoffset", 6, 31, 5)
    for index, reg in enumerate((10, 12, 13, 14, 2)):
        reader.expect("lc", reg, 96 + 8 * index, 6)
    reader.expect("sc", 2, 32, 31)
    edges: list[int] = []
    for slot, name in enumerate(("edge_binding", "edge_digest", "done")):
        cursor = executable(switch, name, 0x9cb)
        compiled("storage.switch." + name, switch, cursor)
        edges.append(cursor)
        reader.expect("csealentry", 7, 7)
        sites.append({"role": name, "base": switch.addr, "bytes": len(switch.data), "cursor": cursor,
                      "mask": 0x9cb, "slot": f"stack+{slot * 8}", "pc": reader.pc - 4})
        reader.expect("sc", 7, slot * 8, 2)
    reader.expect("lc", 7, 176, 31)
    reader.expect("cclear", 0, 0x837b)
    reader.expect("cclear", 1, 0xffff)
    reader.expect("cjalr", 0, 7, 0)
    if not reader.pc == edges[0] < edges[1] < edges[2] < trap - 20:
        raise ValueError("storage callbacks misplaced or aliased")
    _callbacks(reader, edges, _resident_links(client, symbols), refuse, len(stack.data), switch, symbols)
    if reader.pc != trap - 20:
        raise ValueError("unexpected instructions between client completion and trap")
    finish = refuse + 4
    reader.expect("bne", 10, 0, finish)
    reader.expect("ld", 11, 16, 31)
    reader.expect("bne", 11, 0, finish)
    reader.literal(11, 1, "second slot")
    reader.expect("cjal", 0, dispatch)
    reader.literal(10, 111, "trap failure")
    reader.expect("cjal", 0, finish)
    reader.literal(10, 91, "switcher refusal")
    compiled("storage.switch.finish", switch, reader.pc)
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    reader.expect("lc", 7, 40, 31)
    reader.expect("lc", 1, 80, 31)
    reader.expect("lc", 6, 88, 31)
    for offset, size in ((24, len(stack.data)), (128, 32768), (168, 32768)):
        reader.expect("lc", 2, offset, 31)
        _scrub(reader, 2, size)
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
    _scrub(reader, 31, 512)
    reader.expect("cclear", 0, 0xfb3d)
    reader.expect("cclear", 1, 0xffff)
    reader.expect("bne", 10, 0, reader.pc + 12)
    reader.expect("cmove", 7, 0)
    compiled("storage.switch.advance", switch, reader.pc)
    reader.expect("cjalr", 0, 6, 0)
    reader.expect("cclear", 0, 0xfb7f)
    reader.expect("slli", 10, 10, 1)
    reader.expect("ori", 10, 10, 1)
    reader.expect("sd", 10, 0, 7)
    reader.expect("cjal", 0, reader.pc)
    expected = copy_activation.padded(switch.data[:reader.pc - switch.addr], switch.addr)
    if reader.stores or switch.data != expected.ljust(len(switch.data), b"\0"):
        raise ValueError("unexpected instructions after storage switcher halt")
    return sites
