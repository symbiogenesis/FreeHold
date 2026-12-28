# SPDX-License-Identifier: Apache-2.0
"""Recover the [installed copy wiring](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes)
from the signed scalar payload. The switcher's reset roots remain premises.
"""

from typing import Any

from vos import (
    composer,
    copy_activation,
    copy_authority,
    copy_service,
    dialect,
    encoding_sites,
    holdfast_packet_caller,
    image,
    roster_wiring,
)
from vos import composition_copy_activation as activation
from vos.composition_copy_activation import _Grant
from vos.copy_activation import CALLS
from vos.scalar_wiring import GrantReader

type Sites = list[dict[str, int | str]]
type Arguments = dict[int, int | str]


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


def _read(section: image.FixedSection) -> GrantReader:
    return GrantReader(section.addr, encoding_sites.inspect_text(section.data, section.addr, {}))


def _finish(reader: GrantReader, section: image.FixedSection) -> None:
    if reader.stores or section.data != copy_activation.padded(section.data[:reader.pc - section.addr], section.addr):
        raise ValueError(f"unaccounted instructions in {section.name}")


def _client(user: image.FixedSection, arguments: list[Arguments]) -> list[int]:
    """Identify each continuation from the import site. Check both client outcomes."""
    reader = _read(user)
    resumes = []
    fail = user.addr + len(user.data) - 16
    for index, signature in enumerate(arguments):
        for reg, value in sorted(signature.items()):
            if isinstance(value, str):
                reader.expect("lc", reg, 8 * _SLOTS.index(value), 2)
            else:
                reader.literal(reg, value, "client argument")
        reader.literal(6, 99 - index, "untrusted selector")
        reader.expect("lc", 5, 56 + index * 8, 2)
        reader.expect("cmove", 1, 0)
        reader.expect("cjalr", 1, 5, 0)
        resumes.append(reader.pc)
        reader.literal(5, 1, "success")
        reader.expect("bne", 10, 5, fail)
    for role, op, value in (("destination", "lbu", 123), ("length", "ld", 1), ("request", "lwu", 7)):
        reader.expect("lc", 7, 8 * _SLOTS.index(role), 2)
        reader.expect(op, 5, 0, 7)
        reader.literal(6, value, role)
        reader.expect("bne", 5, 6, fail)
    reader.literal(10, 0, "client success")
    reader.expect("cjal", 0, fail + 4)
    reader.literal(10, 1, "client failure")
    reader.expect("lc", 5, 48, 2)
    reader.expect("cjalr", 1, 5, 0)
    resumes.append(reader.pc)
    reader.expect("ebreak")
    _finish(reader, user)
    return resumes


_SLOTS = ("ring", "payload", "destination", "signal", "length", "request")


def _bootstrap(reader: GrantReader, switch: image.FixedSection, user: image.FixedSection,
               service: image.FixedSection, grants: copy_authority.Grants) -> tuple[Sites, dict[str, int]]:
    sites: Sites = []
    cursors: dict[str, int] = {}

    def emit(name: str, grant: _Grant, reg: int, mask: int, slot: str) -> None:
        reader.literal(5, mask, name + " mask")
        reader.expect("candperm", reg, reg, 5)
        if grant.sentry:
            reader.expect("csealentry", reg, reg)
        sites.append({"role": name, "pc": reader.pc - 4, "mask": mask, "slot": slot, **grant.describe()})

    def data(name: str, reg: int, slot: str) -> None:
        grant = grants[name]
        if _address(reader, 5) != grant.base:
            raise ValueError(f"{reader.location()}: {name} base differs")
        reader.expect("cgetaddr", 5, 5)
        reader.expect("csetaddr", reg, 4, 5)
        reader.literal(5, grant.size, name + " length")
        reader.expect("csetbounds", reg, reg, 5)
        emit(name, grant, reg, {1: 2, 2: 6, 9: 0xfe}[grant.permissions], slot)

    def code(name: str, section: image.FixedSection, mask: int, slot: str, *, sealed: bool) -> None:
        if _address(reader, 7) != section.addr:
            raise ValueError(f"{reader.location()}: {name} code base differs")
        reader.literal(5, len(section.data), name + " extent")
        reader.expect("csetbounds", 7, 7, 5)
        cursor = _address(reader, 5)
        reader.expect("cgetaddr", 5, 5)
        reader.expect("csetaddr", 7, 7, 5)
        grant = _Grant(section.addr, len(section.data), {0x102: 10, 0x9cb: 29, 0x9ca: 13}[mask],
                       cursor, holdfast_packet_caller._FORWARD if sealed else 0)
        if (section is service and grant != grants[name]) or (section is user and cursor != user.addr):
            raise ValueError(f"wrong installed {name} cursor")
        cursors[name] = cursor
        emit(name, grant, 7, mask, slot)

    reader.expect("cmove", 4, 1)
    data("private", 31, "mtdc")
    data("client_stack", 2, "private+32")
    data("service_stack", 7, "private+24")
    reader.expect("sc", 7, 24, 31)
    reader.expect("sc", 2, 32, 31)
    data("tohost", 7, "private+40")
    reader.expect("sc", 7, 40, 31)
    reader.literal(5, 1, "initial owner")
    reader.expect("sd", 5, 8, 31)
    for index, name in enumerate(_SLOTS):
        data(name, 7, f"client+{8 * index}")
        reader.expect("sc", 7, 8 * index, 2)
    for index, name in enumerate(CALLS):
        code(name, service, 0x102, f"private+{48 + 8 * index}", sealed=True)
        reader.expect("sc", 7, 48 + 8 * index, 31)
    for index, name in enumerate(("done", *[f"edge_{i}" for i in range(len(CALLS))])):
        code(name, switch, 0x9cb, f"client+{48 + 8 * index}", sealed=True)
        reader.expect("sc", 7, 48 + 8 * index, 2)
    code("trap", switch, 0x9ca, "mtcc", sealed=False)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtcc"], 7)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mepcc"], 5)
    code("client", user, 0x102, "pcc", sealed=False)
    reader.expect("cclear", 0, 0xff7b)
    reader.expect("cclear", 1, 0xffff)
    reader.expect("cjalr", 0, 7, 0)
    return sites, cursors


def _guard(reader: GrantReader, slot: int, expected: int, refuse: int) -> None:
    reader.expect("ld", 7, slot, 31)
    reader.literal(5, expected, "protected state")
    reader.expect("bne", 7, 5, refuse)


def _caller(reader: GrantReader, index: int, link: int, refuse: int) -> None:
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    for slot, value in ((0, 0), (8, 1), (16, index), (304, 0)):
        _guard(reader, slot, value, refuse)
    reader.expect("lc", 7, 32, 31)
    reader.expect("bne", 2, 7, refuse)
    reader.expect("cgettag", 7, 2)
    reader.expect("beq", 7, 0, refuse)
    reader.literal(7, link, "client continuation")
    reader.expect("bne", 1, 7, refuse)
    reader.expect("cgettag", 7, 1)
    reader.expect("beq", 7, 0, refuse)


def _edge(reader: GrantReader, index: int, link: int, signature: Arguments, refuse: int,
          stack: int) -> int:
    reader.literal(6, index, "edge selector")
    _caller(reader, index, link, refuse)
    for reg, value in sorted(signature.items()):
        reader.expect("cgettag", 7, reg)
        reader.expect("beq" if isinstance(value, str) else "bne", 7, 0, refuse)
    reader.expect("cincoffsetimm", 30, 31, 256)
    reader.literal(5, 1, "push")
    reader.expect("sd", 5, 48, 30)
    reader.expect("sc", 2, 0, 30)
    reader.expect("sc", 1, 8, 30)
    reader.expect("sd", 6, 16, 30)
    reader.expect("sd", 5, 24, 30)
    reader.literal(7, 2, "callee")
    reader.expect("sd", 7, 32, 30)
    reader.expect("sd", 5, 40, 30)
    reader.expect("sd", 5, 0, 31)
    reader.expect("lc", 2, 24, 31)
    reader.expect("sc", 2, 56, 30)
    reader.expect("lc", 1, 48 + 8 * index, 31)
    reader.expect("sc", 1, 64, 30)
    for reg, value in sorted(signature.items()):
        reader.expect("sc" if isinstance(value, str) else "sd", reg, 8 * reg, 30)
    roster_wiring._scrub(reader, 2, stack)
    local = _address(reader, 7)
    reader.literal(5, 0xffe, "local link mask")
    reader.expect("candperm", 7, 7, 5)
    reader.expect("cjalr", 0, 7, 0)
    if local != reader.pc:
        raise ValueError("unexpected local continuation")
    reader.literal(7, 2, "running")
    reader.expect("sd", 7, 8, 31)
    reader.expect("sd", 7, 48, 30)
    reader.expect("lc", 1, 64, 30)
    for reg, value in sorted(signature.items()):
        reader.expect("lc" if isinstance(value, str) else "ld", reg, 8 * reg, 30)
    clear = 0xffffffff ^ (6 | sum(1 << reg for reg in signature))
    reader.expect("cclear", 0, clear & 0xffff)
    reader.expect("cclear", 1, clear >> 16)
    call = reader.pc
    reader.expect("cjalr", 1, 1, 0)
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    for slot, expected in ((0, 1), (8, 2), (16, index), (304, 2), (272, index),
                           (280, 1), (288, 2), (296, 1)):
        _guard(reader, slot, expected, refuse)
    reader.expect("cgettag", 7, 10)
    reader.expect("bne", 7, 0, refuse)
    reader.expect("cincoffsetimm", 30, 31, 256)
    reader.literal(7, 3, "returning")
    reader.expect("sd", 7, 48, 30)
    reader.expect("sd", 10, 72, 30)
    reader.expect("lc", 2, 24, 31)
    roster_wiring._scrub(reader, 2, stack)
    reader.expect("lc", 2, 0, 30)
    reader.expect("lc", 1, 8, 30)
    reader.expect("ld", 10, 72, 30)
    roster_wiring._scrub(reader, 30, 256)
    reader.literal(5, 1, "caller")
    reader.expect("sd", 5, 8, 31)
    reader.expect("sd", 0, 0, 31)
    reader.literal(5, index + 1, "next edge")
    reader.expect("sd", 5, 16, 31)
    reader.expect("cclear", 0, 0xfbf9)
    reader.expect("cclear", 1, 0xffff)
    reader.expect("cjalr", 0, 1, 0)
    return call


def _terminal(reader: GrantReader, trap: int, refuse: int, grants: copy_authority.Grants) -> None:
    finish = refuse + 4
    reader.expect("bne", 10, 0, refuse)
    reader.expect("cjal", 0, finish)
    if reader.pc != trap:
        raise ValueError("misplaced copy trap")
    reader.literal(10, 111, "trap")
    reader.expect("cjal", 0, finish)
    reader.literal(10, 91, "refusal")
    reader.expect("cspecialrw", 31, dialect.SCRS["mtdc"], 0)
    reader.expect("lc", 7, 40, 31)
    for slot, role in ((24, "service_stack"), (32, "client_stack")):
        reader.expect("lc", 2, slot, 31)
        roster_wiring._scrub(reader, 2, grants[role].size)
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
    roster_wiring._scrub(reader, 31, grants["private"].size)
    reader.expect("cclear", 0, 0xfb7f)
    reader.expect("cclear", 1, 0xffff)
    reader.expect("slli", 10, 10, 1)
    reader.expect("ori", 10, 10, 1)
    reader.expect("sd", 10, 0, 7)
    reader.expect("cjal", 0, reader.pc)


def _observation(switch: image.FixedSection, grants: copy_authority.Grants, name: str, call: int,
                 observed: dict[str, Any], effects: list[copy_authority.Access]) -> None:
    """Compare the complete entry roots and ordered public effects with the captured call."""
    stack = grants["service_stack"]
    sentry = grants[name]
    outer = _Grant(switch.addr, len(switch.data), 13, call + 4, holdfast_packet_caller._BACKWARD)
    registers: copy_authority.Registers = dict.fromkeys(range(1, 32), (0, 0))
    registers[1] = 1, outer.bits()
    registers[2] = 1, stack.bits() + stack.size
    allowed = {"service_stack": stack}
    for reg, role in activation._CALLS[name].items():
        registers[reg] = 1, grants[role].bits()
        allowed[role] = grants[role]
    links = {outer.bits(): (switch.addr, switch.addr + len(switch.data))}
    entry = copy_authority._snapshot(registers, {}, allowed, sentry, links, sentry.cursor)
    expected = {"entry": name, "call_pc": call, "resume_pc": call + 4, "outcome": "return",
                "sentry": sentry.describe(), "entry_state": entry, "public_effects": effects}
    for key, value in expected.items():
        if composer.canonical_bytes(observed[key]) != composer.canonical_bytes(value):
            raise ValueError(f"{name} observation differs at {key}")


def inspect(sections: tuple[image.FixedSection, ...], exports: dict[str, int], tohost: int,
            config: copy_service.Config, observed: object) -> dict[str, Any]:
    """Read every switcher and client word and check the grants against the ABI roles."""
    homes = {s.name: s for s in sections}
    switch, data, user, service = (homes[name] for name in (
        ".copy.switcher", ".copy.data", ".copy.client", ".text.copy-service"))
    if (len(homes) != len(sections) or [s.p_flags for s in (switch, data, user, service)] != [5, 6, 5, 5]
            or service.addr != exports["_start"]):
        raise ValueError("invalid installed copy regions")
    offsets = {name: (exports[name] - service.addr if i else 0) for i, name in enumerate(CALLS)}
    client, grants = activation._private_grants(
        image.LoadSegment(data.addr, data.p_flags, data.data),
        image.LoadSegment(service.addr, service.p_flags, service.data), offsets)
    private = (grants["tohost"].base + 8 + 63) & ~63
    grants.update(client_stack=client, private=_Grant(private, 512, 9, private))
    payload = grants["payload"].base - data.addr
    if (tohost != grants["tohost"].base or len(data.data) != private + 512 - data.addr
            or data.data != bytes(payload) + b"\x7b" + bytes(len(data.data) - payload - 1)):
        raise ValueError("copy initializer or HTIF differs")
    if (not isinstance(observed, dict) or observed["control"] is not None or observed["client_returns"] != len(CALLS)
            or observed["client_stack"] != client.describe()
            or observed["protected_state"] != grants["private"].describe()):
        raise ValueError("copy protected state or client handoff differs")
    scalars = ({11: config.generation}, {11: config.generation, 12: 7, 13: 0, 15: 1, 16: 1}, {12: 1})
    arguments: list[Arguments] = [{**activation._CALLS[name], **scalar}
                                  for name, scalar in zip(CALLS, scalars, strict=True)]
    resumes = _client(user, arguments)
    links = [_Grant(user.addr, len(user.data), 10, resume, holdfast_packet_caller._BACKWARD).bits()
             for resume in resumes]
    reader = _read(switch)
    sites, cursors = _bootstrap(reader, switch, user, service, grants)
    refuse = cursors["trap"] + 8
    effects = copy_authority._expected(grants, config)
    edges = []
    for i, (name, row) in enumerate(zip(CALLS, observed["calls"], strict=True)):
        edge = reader.pc
        if edge != cursors[f"edge_{i}"]:
            raise ValueError("unexpected copy import cursor")
        call = _edge(reader, i, links[i], arguments[i], refuse, grants["service_stack"].size)
        _observation(switch, grants, name, call, row, effects[name])
        edges.append({"entry": name, "import": edge, "client_resume": resumes[i],
                      "call": call, "return": call + 4, "target": cursors[name]})
    if reader.pc != cursors["done"]:
        raise ValueError("unexpected copy completion cursor")
    _caller(reader, len(CALLS), links[-1], refuse)
    _terminal(reader, cursors["trap"], refuse, grants)
    _finish(reader, switch)
    return {"grants": sites, "edges": edges, "refusal": refuse, "trap": cursors["trap"],
            "switcher_words": len(reader.words), "client_words": len(user.data) // 4}
