# SPDX-License-Identifier: Apache-2.0
"""The RTL frame: its protocol, its projection onto the commit trace, and its verdicts.

Every case here decides on the host and needs no emulator and no RTL. **What these
fixtures establish is protocol handling and nothing about a core**: the golden
stream below is written in the commit trace's record grammar by hand, and the frames
are built by `rtltrace.encode` from retirements stated here, so a green run says the
adapter decodes what the contract says, refuses what it forbids, and reports what it
is seeded with. Whether the curated core writes such a frame, and agrees, is the
co-simulation gate's question and waits on the integrated RTL.

The instruction words are not decoded by anything in the adapter, which compares
them as strings; the few that are real encodings are named beside them only so a
reader can follow the fixture.
"""

import io
import re
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Final
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import dialect, rtltrace, rvfi, trace
from vos.cli import testrig

# A golden run as the emulator writes it: orders in, one line of noise the
# normalizer drops, and the capability-register, CSR and trap records a frame
# carries only in part.
_GOLDEN: Final = [
    "tohost located at 0x0000000080001000",
    "I 0 0000000080000000 00100293",                 # addi x5, x0, 1
    "X 5 0 0000000000000001",
    "I 1 0000000080000004 FE12825B",                 # a capability derivation
    "X 9 1 C8000000FFFF0400",
    "I 2 0000000080000008 0094B023",                 # a capability store
    "W 0000000080000400 8 1 C8000000FFFF0400",
    "I 3 000000008000000C 00042303",                 # lw x6, 0(c8)
    "R 0000000080000400 4 0 FFFF0400",
    "X 6 0 FFFFFFFFFFFF0400",
    "I 4 0000000080000010 00A4A3AF",                 # an atomic: read, write, register
    "R 0000000080000408 8 0 0000000000000003",
    "W 0000000080000408 8 0 0000000000000007",
    "X 7 0 0000000000000003",
    "I 5 0000000080000014 34029473",                 # a CSR write that returns zero
    "C 340 0000000000000005",
    "X 8 0 0000000000000000",
    "I 6 0000000080000018 00050003",                 # a load that faults
    "C 341 0000000080000018",
    "C 342 000000000000001C",
    "C 343 0000000000000402",
    "S 29 1 C8000000FFFF0018",
    "T 0 28",
]

_TAGGED_CAP: Final = 0xC8000000FFFF0400


_BASE: Final = rvfi.Execution(wire=rtltrace.WIRE, integer_present=True,
                              memory_present=True)


def _retires() -> list[rtltrace.Retire]:
    """The same run as a harness following the contract writes it."""
    return [
        rtltrace.Retire(replace(_BASE, order=0, pc_rdata=0x80000000, pc_wdata=0x80000004,
                                insn=0x00100293, rd_addr=5, rd_wdata=1)),
        rtltrace.Retire(replace(_BASE, order=1, pc_rdata=0x80000004, pc_wdata=0x80000008,
                                insn=0xFE12825B, rd_addr=9, rd_wdata=_TAGGED_CAP,
                                rd_tag=True)),
        rtltrace.Retire(replace(_BASE, order=2, pc_rdata=0x80000008, pc_wdata=0x8000000C,
                                insn=0x0094B023, mem_addr=0x80000400, mem_wmask=0x1FF,
                                mem_wdata=_TAGGED_CAP)),
        # The port at the pin reports a load's result where the record carries the
        # bytes read; the projection keeps the access's own width either way.
        rtltrace.Retire(replace(_BASE, order=3, pc_rdata=0x8000000C, pc_wdata=0x80000010,
                                insn=0x00042303, mem_addr=0x80000400, mem_rmask=0xF,
                                mem_rdata=0xFFFFFFFFFFFF0400, rd_addr=6,
                                rd_wdata=0xFFFFFFFFFFFF0400)),
        rtltrace.Retire(replace(_BASE, order=4, pc_rdata=0x80000010, pc_wdata=0x80000014,
                                insn=0x00A4A3AF, mem_addr=0x80000408, mem_rmask=0xFF,
                                mem_wmask=0xFF, mem_rdata=3, mem_wdata=7, rd_addr=7,
                                rd_wdata=3)),
        rtltrace.Retire(replace(_BASE, order=5, pc_rdata=0x80000014, pc_wdata=0x80000018,
                                insn=0x34029473, rd_addr=8, rd_wdata=0)),
        rtltrace.Retire(replace(_BASE, order=6, pc_rdata=0x80000018, pc_wdata=0x00000000,
                                insn=0x00050003, trap=1), cause=28),
    ]


def _refused(text: str, kind: str) -> None:
    try:
        rtltrace.decode(text)
    except rtltrace.FrameError as exc:
        ensure(exc.kind == kind, f"expected a `{kind}` refusal, got `{exc.kind}`: {exc}")
        return
    raise AssertionError(f"a frame with a `{kind}` break must be refused, not decoded:\n"
                         f"{text}")


def _lines() -> list[str]:
    return rtltrace.encode(_retires()).splitlines()


def _frame(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def _round_trip() -> None:
    retires = _retires()
    text = rtltrace.encode(retires)
    ensure(text.startswith(rtltrace.HEADER + "\n"), "a frame opens with its header")
    ensure(text.endswith(f"E {len(retires)}\n"), "and closes with its counted trailer")
    ensure(rtltrace.decode(text) == retires,
           "a decode of an encoded frame is the retirements again")
    lower = "".join(("P " + line[2:].lower() if line.startswith("P ") else line) + "\n"
                    for line in text.splitlines())
    ensure(lower != text and rtltrace.decode(lower) == retires,
           "lowercase hexadecimal decodes to the same retirements")


def _agrees_whole() -> None:
    result = rtltrace.compare(_GOLDEN, rtltrace.encode(_retires()))
    ensure(result.verdict.ok, f"the fixture run agrees, got {result.line()}")
    ensure(result.complete, f"and both streams are consumed whole, got {result.line()}")
    ensure(result.retired == 7 and result.reference == result.candidate == 17,
           f"seven retirements and seventeen compared records, got {result}")
    ensure((result.elided.scr, result.elided.csr, result.elided.traps) == (1, 4, 0),
           f"the S and C records are elided and counted and the T record is not, "
           f"got {result.elided}")


def _trap_cause_is_compared() -> None:
    wrong = _retires()
    wrong[6] = replace(wrong[6], cause=2)
    result = rtltrace.compare(_GOLDEN, rtltrace.encode(wrong))
    ensure(result.verdict.divergence == ("T 0 28", "T 0 2"),
           f"a wrong cause is a divergence at the T record, got {result.verdict}")
    silent = _retires()
    silent[6] = rtltrace.Retire(replace(silent[6].packet, trap=0))
    result = rtltrace.compare(_GOLDEN, rtltrace.encode(silent))
    ensure(not result.complete and result.verdict.divergence is None,
           f"a retirement that reports no trap loses the T record, got {result.line()}")


def _seeded_divergence_is_caught() -> None:
    """The defect S11 seeds first, now in the RTL's frame: a W form not sign-extended."""
    golden = [*_GOLDEN, "I 7 000000008000001C 0FF2829B", "X 5 0 FFFFFFFFFFFFFFF0"]
    retires = [*_retires(), rtltrace.Retire(rvfi.Execution(
        wire=rtltrace.WIRE, order=7, pc_rdata=0x8000001C, pc_wdata=0x80000020,
        insn=0x0FF2829B, rd_addr=5, rd_wdata=0x00000000FFFFFFF0))]
    result = rtltrace.compare(golden, rtltrace.encode(retires))
    ensure(result.verdict.divergence == ("X 5 0 FFFFFFFFFFFFFFF0", "X 5 0 00000000FFFFFFF0"),
           f"the missing sign extension is named at its record, got {result.verdict}")
    ensure(result.verdict.prefix == 18, f"after 18 agreed records, got {result.verdict}")
    ensure(not result.complete, "and a divergence is never green")


def _every_seed_is_reported() -> None:
    retires = _retires()
    golden, elided = rtltrace.view(_GOLDEN)
    for seed in rtltrace.SEEDS:
        sites = [at for at in range(len(retires))
                 if rtltrace.seed(retires, at, seed.name) is not None]
        ensure(bool(sites), f"the fixture carries a witness for seed `{seed.name}`")
        for at in sites:
            seeded = rtltrace.seed(retires, at, seed.name)
            if seeded is None or seeded == retires:
                raise AssertionError(f"seed `{seed.name}` at {at} changes the frame")
            try:
                decoded = rtltrace.decode(rtltrace.encode(seeded))
            except rtltrace.FrameError as exc:
                ensure(exc.kind == rtltrace.CONTINUITY,
                       f"seed `{seed.name}` at retirement {at} is refused for its "
                       f"continuity or not at all, got {exc}")
                continue
            result = rtltrace.compare_decoded(golden, decoded, elided)
            ensure(not result.complete,
                   f"seed `{seed.name}` at retirement {at} ({seed.what}) must be "
                   f"reported, got {result.line()}")


def _only_sampled_traces_are_built() -> None:
    golden, elided = rtltrace.view(_GOLDEN)
    with patch.object(rtltrace, "seed", wraps=rtltrace.seed) as build:
        testrig._seed_member("fixture", golden, _retires(), elided, 2, testrig._Carry())
    built: dict[str, list[int]] = {}
    for call in build.call_args_list:
        _, at, name = call.args
        built.setdefault(name, []).append(at)
    expected = {
        "pc": [0, 6], "insn": [0, 6], "lost": [0, 6],
        "rd-value": [0, 5], "rd-tag": [0, 5], "rd-register": [0, 5],
        "read-value": [3, 4], "write-value": [2, 4], "access-tag": [2, 4],
        "cause": [6], "trap-flag": [6],
    }
    ensure(built == expected, f"unexpected mutation builds: {built}")


def _seeds_need_a_witness() -> None:
    retires = _retires()
    ensure(rtltrace.seed(retires, 2, "rd-value") is None,
           "a register seed has no witness at a store")
    ensure(rtltrace.seed(retires, 3, "access-tag") is None,
           "a tag seed has no witness at a four-byte access")
    ensure(rtltrace.seed(retires, 0, "cause") is None,
           "a cause seed has no witness where nothing trapped")
    ensure(rtltrace.seed(retires, 0, "trap-flag") is None,
           "nor has a trap-flag seed")
    try:
        rtltrace.seed(retires, 0, "no-such-seed")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown seed must be refused rather than read as silent")


def _incomplete_is_not_green() -> None:
    short = rtltrace.encode(_retires()[:-1])
    result = rtltrace.compare(_GOLDEN, short)
    ensure(result.verdict.ok and not result.complete,
           f"a candidate that stops early agrees over a prefix and is incomplete, "
           f"got {result.line()}")
    long = [*_retires(), rtltrace.Retire(rvfi.Execution(
        wire=rtltrace.WIRE, order=7, pc_rdata=0x8000001C, insn=0x00000013))]
    result = rtltrace.compare(_GOLDEN, rtltrace.encode(long))
    ensure(result.verdict.ok and not result.complete,
           f"a candidate that retires past the reference is incomplete, got {result.line()}")
    ahead = [rtltrace.Retire(rvfi.Execution(wire=rtltrace.WIRE, order=0, pc_rdata=0x1000,
                                            pc_wdata=0x80000000, insn=0x00000013))]
    ahead += [replace(r, packet=replace(r.packet, order=r.packet.order + 1))
              for r in _retires()]
    result = rtltrace.compare(_GOLDEN, rtltrace.encode(ahead))
    ensure(result.verdict.ok and not result.complete,
           f"a candidate that retires before the reference's first pc is aligned past "
           f"it and is incomplete, not green, got {result.line()}")


def _protocol_refusals() -> None:
    good = _lines()
    p1 = good[1].split(" ")

    def with_field(name: str, token: str) -> str:
        index = [n for n, _ in rtltrace.FIELDS].index(name) + 1
        fields = list(p1)
        fields[index] = token
        return _frame([good[0], " ".join(fields), *good[2:-1], f"E {len(good) - 2}"])

    _refused("", "header")
    _refused(_frame(["vos-rtl-trace 1", *good[1:]]), "header")
    _refused(_frame([f"{rtltrace.FORMAT} 2", *good[1:]]), "version")
    _refused(rtltrace.encode(_retires())[:-1], "torn")
    _refused(rtltrace.encode(_retires())[:-40], "torn")
    _refused(rtltrace.encode(_retires()).replace("\n", "\r\n"), "carriage-return")
    _refused(_frame(good[:-1]), "partial")
    _refused(_frame(good[:3]), "partial")
    _refused(_frame([*good[:-1], "E 6"]), "trailer")
    _refused(_frame([*good[:-1], "E seven"]), "trailer")
    _refused(_frame([*good, "P 0"]), "after-trailer")
    _refused(_frame([good[0], "X 5 0 0000000000000001", *good[1:]]), "record")
    _refused(_frame([good[0], good[1] + " 00", *good[2:]]), "field-count")
    _refused(_frame([good[0], good[1][:-1], *good[2:]]), "field-width")
    _refused(with_field("insn", "0010029G"), "field-width")
    _refused(with_field("trap", "2"), "flag")
    _refused(with_field("rd_addr", "20"), "register")
    _refused(with_field("rd_addr", "00"), "rd-x0")
    _refused(with_field("cause", "000000000000001C"), "cause")
    _refused(with_field("mem_rmask", "05"), "mask")
    _refused(with_field("mem_rtag", "1"), "tag")
    lost = [good[0], good[1], *good[3:-1], f"E {len(good) - 3}"]
    _refused(_frame(lost), "order")
    repeated = [good[0], good[1], good[1], *good[2:-1], f"E {len(good) - 1}"]
    _refused(_frame(repeated), "order")


def _renumbered(retires: list[rtltrace.Retire]) -> str:
    """A frame of `retires` with the orders a writer that counts them assigns."""
    return rtltrace.encode([replace(r, packet=replace(r.packet, order=i))
                            for i, r in enumerate(retires)])


def _continuity_is_held() -> None:
    """A loss the writer's own count hides is refused at its successor."""
    retires = _retires()
    _refused(_renumbered(retires[:2] + retires[3:]), rtltrace.CONTINUITY)
    _refused(_renumbered([*retires[:3], retires[2], *retires[3:]]), rtltrace.CONTINUITY)
    misreported = _retires()
    misreported[1] = replace(misreported[1], packet=replace(misreported[1].packet,
                                                            pc_wdata=0x80000010))
    _refused(rtltrace.encode(misreported), rtltrace.CONTINUITY)
    for name, want in (("lost", {1, 2, 3, 4, 5}), ("pc", {1, 2, 3, 4, 5, 6})):
        refused: set[int] = set()
        for at in range(len(retires)):
            seeded = rtltrace.seed(retires, at, name)
            if seeded is None:
                raise AssertionError(f"seed `{name}` has a witness at every retirement")
            try:
                rtltrace.decode(rtltrace.encode(seeded))
            except rtltrace.FrameError as exc:
                ensure(exc.kind == rtltrace.CONTINUITY, f"seed `{name}` at {at}: {exc}")
                refused.add(at)
        ensure(refused == want,
               f"seed `{name}` is refused where the retirement before it did not trap and "
               f"its frame goes on, at {sorted(want)}, got {sorted(refused)}")


def _continuity_is_not_read_across_a_trap() -> None:
    """A trap's next program counter is not read, and a loss there is the comparison's."""
    golden = [*_GOLDEN, "I 7 0000000080000100 00000013", "I 8 0000000080000104 00000013"]
    retires = [*_retires(),
               rtltrace.Retire(replace(_BASE, order=7, pc_rdata=0x80000100,
                                       pc_wdata=0x80000104, insn=0x00000013)),
               rtltrace.Retire(replace(_BASE, order=8, pc_rdata=0x80000104,
                                       pc_wdata=0x80000108, insn=0x00000013))]
    ensure(retires[6].packet.trap == 1 and retires[6].packet.pc_wdata != 0x80000100,
           "the fixture's trap names no handler as its next program counter")
    result = rtltrace.compare(golden, rtltrace.encode(retires))
    ensure(result.complete, f"a handler entered after a trap is not refused, got "
                            f"{result.line()}")
    result = rtltrace.compare(golden, _renumbered(retires[:7] + retires[8:]))
    ensure(result.verdict.divergence is not None and not result.complete,
           f"the handler's first retirement lost is a divergence, got {result.line()}")


def _continuity_misses_a_jump_to_itself() -> None:
    """The limit the contract states: a loss at its successor's own address."""
    golden = [f"I {n} 0000000080000000 0000006F" for n in range(3)]     # j .
    spin = [rtltrace.Retire(replace(_BASE, order=n, pc_rdata=0x80000000,
                                    pc_wdata=0x80000000, insn=0x0000006F))
            for n in range(3)]
    result = rtltrace.compare(golden, _renumbered(spin[:1] + spin[2:]))
    ensure(result.verdict.ok and not result.complete,
           f"a lost jump to itself decodes and is incomplete, got {result.line()}")


def _narrow_tag_is_refused() -> None:
    """R-15-203: only a whole granule carries a tag, and the frame keeps it so."""
    text = rtltrace.encode(_retires())
    lines = text.splitlines()
    index = [n for n, _ in rtltrace.FIELDS].index("mem_rtag") + 1
    fields = lines[4].split(" ")                     # the four-byte load
    ensure(fields[index] == "0", "the fixture's load carries no tag")
    fields[index] = "1"
    _refused(_frame([*lines[:4], " ".join(fields), *lines[5:]]), "tag")


def _packet_view_carries_only_what_it_is_told() -> None:
    commit = trace.normalize_commit(_GOLDEN)
    plain, elided = rvfi.packet_view(commit)
    ensure(not any(r.startswith("T ") for r in plain) and elided.traps == 1,
           "the standard packet's view elides the trap and counts it")
    carried, elided = rvfi.packet_view(commit, carried=rtltrace.CARRIED)
    ensure(carried[-1] == "T 0 28" and elided.traps == 0,
           "a view told the executor carries causes keeps the trap and does not count it")
    try:
        rvfi.packet_view(commit, carried=frozenset({"S"}))
    except ValueError:
        pass
    else:
        raise AssertionError("no executor view carries the S record, and asking is refused")


def _address_width_is_measured() -> None:
    golden, _ = rtltrace.view(_GOLDEN)
    ensure(rvfi.address_digits(golden) == 16, "the fixture writes sixteen-digit addresses")
    narrow = ["I 0000000080000000 00042303", "R 080000400 4 0 FFFF0400"]
    ensure(rvfi.address_digits(narrow) == 9, "and the width is read off the record")
    ensure(rvfi.address_digits(["I 0000000080000000 00100293"]) == rvfi.PHYSADDR_DIGITS,
           "a view with no memory record answers the default")


def _carry_round_trips() -> None:
    golden, elided = rtltrace.view(_GOLDEN)
    retires, refusals = rtltrace.carry(golden)
    ensure(not refusals, f"every fixture retirement fits a frame line, got {refusals}")
    decoded = rtltrace.decode(rtltrace.encode(retires))
    result = rtltrace.compare_decoded(golden, decoded, elided)
    ensure(result.complete, f"the golden run re-encoded agrees whole, got {result.line()}")


def _carry_names_what_no_line_holds() -> None:
    golden = [
        "I 0000000080000000 0001200F",               # a block write of 64 bytes
        "W 0000000080000400 64 0 " + "0" * 128,
        "I 0000000080000004 00000013",
        "X 5 0 0000000000000001",
        "X 6 0 0000000000000002",
        "I 0000000080000008 00000013",
        "R 0000000080000400 8 0 0000000000000001",
        "W 0000000080000440 8 0 0000000000000002",
    ]
    retires, refusals = rtltrace.carry(golden)
    got = [(r.at, r.reason) for r in refusals]
    ensure(got == [(0, "wide-access"), (1, "two-registers"), (2, "two-addresses")],
           f"each shape no frame line holds is named at its retirement, got {got}")
    ensure(set(rtltrace.REASONS) >= {r.reason for r in refusals},
           "every refusal names a declared reason")
    decoded = rtltrace.decode(rtltrace.encode(retires))
    result = rtltrace.compare_decoded(golden, decoded, rvfi.Elided())
    ensure(not result.complete,
           "a refused retirement is still written, so the comparison diverges at it "
           "rather than agreeing over a stream that skipped it")


def _carry_totals_name_their_members() -> None:
    """`carry`'s corpus totals count every member, and its whole totals only those
    carried whole, so a refused member moves the first and never the second."""
    refused = ["I 0 0000000080000000 0001200F",       # a block write of 64 bytes
               "W 0000000080000400 64 0 " + "0" * 128,
               "I 1 0000000080000004 00000013",
               "X 5 0 0000000000000001"]
    tally = testrig._Carry()
    rows = testrig.family_rows()
    seen: dict[int, str] = {}
    with redirect_stdout(io.StringIO()):
        testrig._carry_member("whole", _GOLDEN, tally, rows, seen, 1)
        testrig._carry_member("refused", refused, tally, rows, seen, 1)
    ensure(tally.whole == ["whole"] and list(tally.refused) == ["refused"],
           f"one member whole and one refused, got {tally.whole} and {tally.refused}")
    ensure((tally.retirements, tally.records) == (9, 21),
           f"the corpus totals count both members, got {tally.retirements} retirements "
           f"and {tally.records} records")
    ensure((tally.whole_retirements, tally.whole_records) == (7, 17),
           f"the whole totals count the whole member alone, got "
           f"{tally.whole_retirements} retirements and {tally.whole_records} records")
    _, elided = rtltrace.view(_GOLDEN)
    ensure(tally.whole_elided == elided == tally.elided,
           f"the elided counts are scoped the same way, got {tally.whole_elided} and "
           f"{tally.elided} against {elided}")


def _writer_mutants_are_seeded() -> None:
    """Each writer mutant `framesim --controls` builds has one place in the writer."""
    writer = (TOOLS / "rvfi-harness" / "vos_rvfi_frame.sv").read_text(encoding="utf-8")
    for name, (old, new) in testrig.WRITER_MUTANTS.items():
        ensure(writer.count(old) == 1,
               f"the anchor of writer mutant `{name}` occurs once in the writer, got "
               f"{writer.count(old)}")
        ensure(old != new, f"writer mutant `{name}` changes its anchor")


_V2_GROUPS: Final = (
    ("X 4 0 0000000000000000",
     "X 5 1 C8000000FFFF0400",
     "R 080001000 8 1 C8000000FFFF0400",
     "W 080002000 1 0 7F",
     "R 080003000 2 0 CAFE",
     "W 080004000 64 0 " + "00" * 63 + "1A"),
    ("S 31 1 C8000000FFFF0404",
     "C 342 000000000000001C",
     "C 343 00000000000001B3",
     "T 0 28"),
    ("S 28 1 C8000000FFFF0410",),
)


def _v2_fixture(groups: tuple[tuple[str, ...], ...] = _V2_GROUPS) -> tuple[bytes, list[str]]:
    fetches = ((0x80000000, 0x80000004, 0x10293, 0),
               (0x80000004, 0xFFFFFFFF, 0, 1),
               (0x80000100, 0x80000104, 0x13, 0))
    lines = ["vos-rtl-rvfi 2 000000000000002A"]
    golden = ["tohost located at 0x80001000"]
    for order, ((pc, following, insn, trap), effects) in enumerate(zip(fetches, groups, strict=True)):
        lines.append(f"P {order:016X} {pc:016X} {following:016X} {insn:08X} {trap} {len(effects)}")
        lines.extend(f"D {order:016X} {index} {effect}" for index, effect in enumerate(effects))
        golden.extend((f"I {order + 7} {pc:016X} {insn:08X}", *effects))
    lines.append(f"E {len(fetches)} {sum(map(len, groups))}")
    return ("\n".join(lines) + "\n").encode("ascii"), golden


def _v2_carries_full_records() -> None:
    wire, golden = _v2_fixture()
    decoded = rtltrace.decode_v2(wire)
    normalized = trace.normalize_commit(golden)
    ensure((decoded.hart, decoded.retired, decoded.records) == (42, 3, normalized),
           "v2 dropped, reordered or changed a complete commit record")
    result = rtltrace.compare(golden, wire)
    ensure(result.complete and result.hart == 42 and result.elided.total == 0,
           result.line())
    ensure(result.verdict.compared == 14, result.line())


def _v2_streams_match_list_adjudication() -> None:
    wire, golden = _v2_fixture()
    decoded = rtltrace.decode_v2(wire)
    changed = wire.replace(b"T 0 28", b"T 0 27")
    changed_records = rtltrace.decode_v2(changed).records
    empty = wire.split(b"\n", 1)[0] + b"\nE 0 0\n"
    for raw, records in ((wire, decoded.records), (changed, changed_records), (empty, [])):
        cases = (
            golden,
            golden[:4],
            golden[8:],
            ["T 0 28", *golden],
            ["T 0 28", "T 0 1"],
            ["I 0 00000000FFFFFFFF 00100293", *golden],
            [*golden, *golden],
        )
        for lines in cases:
            normalized = trace.normalize_commit(lines)
            for context in (-1, 0, 1, 4, 10**30):
                verdict = trace.adjudicate(normalized, records, context=context)
                result = rtltrace.compare(iter(lines), raw, context=context)
                ensure(result.verdict == verdict and result.reference == len(normalized)
                       and result.candidate == len(records), repr((verdict, result)))


def _v2_checks_after_first_mismatch() -> None:
    wire, golden = _v2_fixture()
    first_mismatch = wire.replace(b"00010293 0 6", b"00010294 0 6")
    bad_trailer = first_mismatch.replace(b"E 3 11\n", b"E 3 12\n")
    with tempfile.TemporaryDirectory() as directory:
        frame = Path(directory) / "frame.trace"
        reference = Path(directory) / "golden.trace"
        reference.write_text("\v".join(golden) + "\n", encoding="utf-8")
        frame.write_bytes(first_mismatch)
        expected = rtltrace.compare(golden, first_mismatch)
        ensure(rtltrace.compare_frame_file(reference, frame) == expected, "file comparison changed verdict")
        for malformed, kind in (
            (bad_trailer, "trailer"),
            (bad_trailer[:-1], "torn"),
            (bad_trailer + b"\xff", "encoding"),
            (bad_trailer + b"\n", "trailer"),
            (first_mismatch + b"\n", "after-trailer"),
        ):
            frame.write_bytes(malformed)
            try:
                rtltrace.compare_frame_file(reference, frame)
            except rtltrace.FrameError as error:
                ensure(error.kind == kind, f"expected {kind}: {error}")
            else:
                raise AssertionError(f"completed comparison before {kind} refusal")
        reference.write_bytes(("\n".join(golden) + "\n").encode("utf-8") + b"\xff\n")
        frame.write_bytes(bad_trailer)
        try:
            rtltrace.compare_frame_file(reference, frame)
        except UnicodeDecodeError:
            pass
        else:
            raise AssertionError("accepted an unreadable suffix of the golden input")


def _v2_carry_checks_seeded_effects() -> None:
    _, golden = _v2_fixture()
    golden.insert(4, "W 080008000 8 0 C8000000FFFF0400")
    frame = rtltrace.carry_v2(golden)
    decoded = rtltrace.decode_v2(frame)
    ensure(decoded.hart == 0 and decoded.retired == 3, f"unexpected frame: {decoded}")
    ensure(decoded.records == trace.normalize_commit(golden), "carry must keep every effect in order")

    tally = testrig._Carry(members=1)
    out = io.StringIO()
    with redirect_stdout(out), patch.object(trace, "normalize_record", wraps=trace.normalize_record) as normalize, \
            patch.object(testrig, "_change_v2_effect", wraps=testrig._change_v2_effect) as change:
        testrig._carry_v2_member("fixture", golden, tally, 1)
        status = testrig._report_carry_v2(tally)
    expected = {
        "X.register", "X.tag", "X.value", "S.register", "S.tag", "S.value", "C.csr", "C.value",
        "R.address", "R.width", "R.tag", "R.value", "W.address", "W.width", "W.tag", "W.value",
        "T.interrupt", "T.cause",
    }
    ensure(tally.killed == dict.fromkeys(expected, 1), out.getvalue())
    ensure(change.call_count == len(expected), "only the sampled effect fields are changed")
    ensure(normalize.call_count == len(golden), "carry must normalize each input line once across all seeds")
    ensure(status == 0 and tally.whole_records == 15 and "TOTAL v2 1 of 1" in out.getvalue(),
           out.getvalue())


def _v2_wire_rows_and_seed_isolation() -> None:
    # A trap still names the next retirement, and the final retirement names itself.
    golden = ["I 0000000000000020 00000000", "T 0 28", "I 0000000000000010 00000013"]
    frame = (b"vos-rtl-rvfi 2 0000000000000000\n"
             b"P 0000000000000000 0000000000000020 0000000000000010 00000000 1 1\n"
             b"D 0000000000000000 0 T 0 28\n"
             b"P 0000000000000001 0000000000000010 0000000000000010 00000013 0 0\n"
             b"E 2 1\n")
    ensure(rtltrace.carry_normalized_v2(iter(golden)) == frame, "changed next PCs or wire framing")
    rows = frame.splitlines(keepends=True)
    tally = testrig._Carry()
    with redirect_stdout(io.StringIO()), patch.object(
        testrig, "_change_v2_effect", side_effect=[b"bad record\n", rows[2]],
    ):
        testrig._seed_v2_member("trap", golden, rows, 1, tally)
    ensure(tally.stillborn == {"T.interrupt": 1} and tally.survived == {"T.cause": ["trap@3"]}
           and not tally.killed and b"".join(rows) == frame, "seed leaked or changed classification")


def _v2_carry_refuses_unattached_or_unsound_effects() -> None:
    _, golden = _v2_fixture()
    malformed = (
        ["tohost located at 0x80001000"],
        ["T 0 28", *golden],
        ["T 0 28" if line.startswith("C 342 ") else line for line in golden],
    )
    for lines in malformed:
        tally = testrig._Carry(members=1)
        out = io.StringIO()
        with redirect_stdout(out):
            testrig._carry_v2_member("malformed", lines, tally, 1)
            status = testrig._report_carry_v2(tally)
        ensure(status == 1 and tally.broken == ["malformed"] and not tally.whole,
               out.getvalue())


def _v2_refuses_malformed_groups() -> None:
    wire, _ = _v2_fixture()
    rows = wire.splitlines(keepends=True)
    cases = (
        (wire[:-1], "torn"),
        (wire.replace(b"002A\n", b"002a\n", 1), "header"),
        (wire.replace(b"002A\n", b"002A\r\n", 1), "header"),
        (wire.replace(b"002A\n", b"002\xff\n", 1), "encoding"),
        (b"".join((rows[0], rows[2], *rows[1:])), "record"),
        (b"".join(rows[:3] + rows[4:]), "continuation"),
        (b"".join(rows[:4] + rows[3:]), "continuation"),
        (b"".join([*rows[:2], rows[3], rows[2], *rows[4:]]), "continuation"),
        (wire.replace(b"D 0000000000000001 3 T", b"D 0000000000000002 3 T"), "continuation"),
        (wire.replace(b"00010293 0 6", b"00010293 0 7"), "group"),
        (b"".join(rows[:7]), "group"),
        (wire.replace(b"00010293 0 6", b"00010293 1 6"), "trap"),
        (wire.replace(b" C 342 000000000000001C", b" T 0 28"), "trap"),
        (wire.replace(b"T 0 28", b"T 0 9223372036854775808"), "field"),
        (wire.replace(b"R 080003000 2 0 CAFE", b"R 080003000 2 1 CAFE"), "effect"),
        (wire.replace(b"R 080003000 2 0 CAFE", b"R 080003000 3 0 CAFE"), "effect"),
        (wire.replace(b"R 080003000 2 0 CAFE", b"R 080003000 02 0 CAFE"), "field"),
        (wire.replace(b"X 4 0", b"X 32 0"), "field"),
        (wire.replace(b"P 0000000000000001", b"P 0000000000000002"), "order"),
        (wire.replace(b"0000000080000004 00000000FFFFFFFF", b"0000000080000008 00000000FFFFFFFF"),
         rtltrace.CONTINUITY),
        (wire.replace(b"E 3 11", b"E 4 11"), "trailer"),
        (wire.replace(b"E 3 11", b"E 3 10"), "trailer"),
        (wire.replace(b"E 3 11", b"E 3 18446744073709551616"), "field"),
        (b"".join(rows[:-1]), "partial"),
        (wire + b"\n", "after-trailer"),
    )
    for malformed, expected in cases:
        ensure(malformed != wire, f"unmodified {expected} fixture")
        try:
            rtltrace.decode_v2(malformed)
        except rtltrace.FrameError as error:
            ensure(error.kind == expected, f"expected {expected}: {error}")
        else:
            raise AssertionError(f"accepted malformed {expected} fixture")


def _v2_observes_effect_changes() -> None:
    wire, golden = _v2_fixture()
    changes = (
        (b"X 4 0", b"X 6 0"),
        (b"X 5 1", b"X 5 0"),
        (b"FFFF0400", b"FFFF0408"),
        (b"S 31 1", b"S 30 1"),
        (b"C 343", b"C 341"),
        (b"00000000000001B3", b"00000000000001B4"),
        (b"R 080001000", b"R 080001008"),
        (b"R 080001000 8 1", b"R 080001000 8 0"),
        (b"R 080003000 2 0 CAFE", b"R 080003000 1 0 CA"),
        (b"W 080004000", b"W 080004008"),
        (b"1A\n", b"1B\n"),
        (b"T 0 28", b"T 1 28"),
        (b"T 0 28", b"T 0 27"),
    )
    for old, new in changes:
        mutated = wire.replace(old, new, 1)
        ensure(mutated != wire, f"mutation anchor missing: {old!r}")
        result = rtltrace.compare(golden, mutated)
        ensure(result.verdict.divergence is not None, f"effect mutation survived: {old!r}, {result.line()}")
    first, trap, last = _V2_GROUPS
    for groups in ((first, trap[:2] + trap[3:], last),
                   (first, trap, ()),
                   ((first[1], first[0], *first[2:]), trap, last)):
        changed, _ = _v2_fixture(groups)
        result = rtltrace.compare(golden, changed)
        ensure(not result.complete, "complete verdict for an omitted or reordered effect")


def _adapt_command() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-test-") as td:
        scratch = Path(td)
        reference = scratch / "golden.trace"
        reference.write_text("\n".join(_GOLDEN) + "\n", encoding="utf-8", newline="")
        v1 = rtltrace.encode(_retires()).encode()
        v2, v2_golden = _v2_fixture()
        full_reference = scratch / "golden-v2.trace"
        full_reference.write_text("\n".join(v2_golden) + "\n", encoding="utf-8")
        cases = (
            ("whole", v1, reference, 0, "TOTAL"),
            ("torn", v1[:-5], reference, 1, "FAIL protocol"),
            ("short", rtltrace.encode(_retires()[:-1]).encode(), reference, 1, "not a corpus-green"),
            ("whole-v2", v2, full_reference, 0, "14 complete commit records"),
            ("torn-v2", v2[:-1], full_reference, 1, "FAIL protocol"),
            ("divergent-v2", v2.replace(b"T 0 28", b"T 0 27"), full_reference, 1, "disagree"),
        )
        for name, content, golden_file, want, marker in cases:
            frame = scratch / f"{name}.frame"
            frame.write_bytes(content)
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = testrig.main(["adapt", str(frame), str(golden_file)])
            said = out.getvalue() + err.getvalue()
            ensure(code == want and marker in said,
                   f"`testrig adapt` on the {name} frame exits {want} saying {marker!r}, "
                   f"got {code}: {said[-300:]!r}")


_FIELD_RE: Final = re.compile(r"^\s*logic\s*(?:\[(\d+):0\])?\s*(\w+);", re.MULTILINE)


def _stimulus_matches_its_bench() -> None:
    """The Python copy of `stim_t` against the bench that declares it.

    The bench is the owner; `framesim` would report a drifted copy as a frame that
    does not come back, and this reports it on the host, by field.
    """
    bench = (TOOLS / "rvfi-harness" / "vos_rvfi_frame_tb.sv").read_text(encoding="utf-8")
    struct = bench[bench.index("typedef struct packed {"):bench.index("} stim_t;")]
    declared = tuple((name, int(high) + 1 if high else 1)
                     for high, name in _FIELD_RE.findall(struct))
    ensure(declared == testrig.STIMULUS,
           f"the stimulus layout differs from the bench's stim_t: {declared} against "
           f"{testrig.STIMULUS}")
    ensure(sum(width for _, width in declared) == testrig.STIMULUS_BITS,
           "the stimulus word is the width the bench reads")


def _stimulus_places_each_field() -> None:
    retire = _retires()[4]                         # the atomic: read, write and register
    word = int(testrig.stimulus_line(testrig.Drive(retire)), 16)
    fields: dict[str, int] = {}
    shift = testrig.STIMULUS_BITS
    for name, width in testrig.STIMULUS:
        shift -= width
        fields[name] = (word >> shift) & ((1 << width) - 1)
    ensure((fields["valid"], fields["trap"], fields["rd_addr"], fields["rd_bits"]) == (1, 0, 7, 3),
           f"the register fields land where the bench reads them, got {fields}")
    ensure((fields["mem_rmask"], fields["mem_wmask"], fields["mem_rdata"],
            fields["mem_wdata"]) == (0xFF, 0xFF, 3, 7),
           f"the access fields land where the bench reads them, got {fields}")
    trap = testrig.stimulus_line(testrig.Drive(_retires()[6]))
    stale = testrig.stimulus_line(testrig.Drive(_retires()[5], stale_cause=5))
    ensure(int(trap, 16) >> (testrig.STIMULUS_BITS - 8) & 0b11 == 0b01,
           "a trap drives trap and not valid, which is how the imported port presents it")
    ensure(int(stale, 16) != int(testrig.stimulus_line(testrig.Drive(_retires()[5])), 16),
           "a stale cause is driven where the port would present one")


_CONTRACT: Final = TOOLS.parent / "docs" / "assurance" / "rtl-cosimulation-harness.md"
_ROW_RE: Final = re.compile(r"^\| ((?:`\w+`(?:, )?)+) \| ([\d, ]+) \|", re.MULTILINE)


def _contract_states_the_fields() -> None:
    """The contract's field table against `FIELDS`, names, order and widths.

    The document states the frame for the harness writer and the decoder implements
    it, so the two are one fact written twice; this is what holds them together.
    """
    text = _CONTRACT.read_text(encoding="utf-8")
    start = text.index("### 2.2 Fields")
    section = text[start:text.index("\n### ", start + 1)]
    stated: list[tuple[str, int]] = []
    for names, digits in _ROW_RE.findall(section):
        fields = re.findall(r"`(\w+)`", names)
        widths = [int(d) for d in digits.split(",")]
        ensure(len(fields) == len(widths),
               f"a contract row names {fields} and states {widths} digit widths")
        stated.extend(zip(fields, widths, strict=True))
    ensure(tuple(stated) == rtltrace.FIELDS,
           f"the contract's field table differs from rtltrace.FIELDS: {stated} against "
           f"{list(rtltrace.FIELDS)}")


def _family_is_the_decoding_directory() -> None:
    rows = testrig.family_rows()
    for mnemonic, operands, want in (("add", [5, 6, 7], "I"), ("mul", [5, 6, 7], "M"),
                                     ("lc", [5, 0, 25], "CHERI"),
                                     ("csrrw", [0, 0x300, 5], "Zicsr")):
        got = testrig.family(dialect.encode(mnemonic, operands, 0), rows)
        ensure(got == want, f"`{mnemonic}` decodes under {want}, got {got}")
    ensure(testrig.family(0xFFFFFFFF, rows) == "unmatched",
           "a word no row decodes is named as such rather than assigned a family")


def cases() -> list[Case]:
    return [
        Case("round-trip", _round_trip),
        Case("agrees-whole", _agrees_whole),
        Case("trap-cause-is-compared", _trap_cause_is_compared),
        Case("seeded-divergence-is-caught", _seeded_divergence_is_caught),
        Case("every-seed-is-reported", _every_seed_is_reported),
        Case("only-sampled-traces-are-built", _only_sampled_traces_are_built),
        Case("seeds-need-a-witness", _seeds_need_a_witness),
        Case("incomplete-is-not-green", _incomplete_is_not_green),
        Case("protocol-refusals", _protocol_refusals),
        Case("continuity-is-held", _continuity_is_held),
        Case("continuity-is-not-read-across-a-trap", _continuity_is_not_read_across_a_trap),
        Case("continuity-misses-a-jump-to-itself", _continuity_misses_a_jump_to_itself),
        Case("narrow-tag-is-refused", _narrow_tag_is_refused),
        Case("packet-view-carries-only-what-it-is-told",
             _packet_view_carries_only_what_it_is_told),
        Case("address-width-is-measured", _address_width_is_measured),
        Case("carry-round-trips", _carry_round_trips),
        Case("carry-names-what-no-line-holds", _carry_names_what_no_line_holds),
        Case("carry-totals-name-their-members", _carry_totals_name_their_members),
        Case("writer-mutants-are-seeded", _writer_mutants_are_seeded),
        Case("v2-carries-full-records", _v2_carries_full_records),
        Case("v2-streams-match-list-adjudication", _v2_streams_match_list_adjudication),
        Case("v2-checks-after-first-mismatch", _v2_checks_after_first_mismatch),
        Case("v2-carry-checks-seeded-effects", _v2_carry_checks_seeded_effects),
        Case("v2-wire-rows-and-seed-isolation", _v2_wire_rows_and_seed_isolation),
        Case("v2-carry-refuses-unattached-or-unsound-effects", _v2_carry_refuses_unattached_or_unsound_effects),
        Case("v2-refuses-malformed-groups", _v2_refuses_malformed_groups),
        Case("v2-observes-effect-changes", _v2_observes_effect_changes),
        Case("adapt-command", _adapt_command),
        Case("stimulus-matches-its-bench", _stimulus_matches_its_bench),
        Case("stimulus-places-each-field", _stimulus_places_each_field),
        Case("family-is-the-decoding-directory", _family_is_the_decoding_directory),
        Case("contract-states-the-fields", _contract_states_the_fields),
    ]
