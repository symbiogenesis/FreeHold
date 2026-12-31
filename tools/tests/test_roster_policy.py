# SPDX-License-Identifier: Apache-2.0
"""Controls for [kernel manifest refusal](../vos/roster_policy.py#observe)."""

from functools import partial

from tests.harness import TOOLS, Case, ensure
from tests.test_roster_rebuild import _refuse
from vos import dialect, holdfast_packet_caller, roster_policy, roster_rebuild, supervisor_manifest


def _variants() -> None:
    replay = roster_rebuild._replay(TOOLS.parent, {})
    policy = replay.layout.manifest
    offset = replay.layout.offsets[replay.layout.sections.index(policy)]
    cases = roster_policy.changes(policy.data)
    ensure(len({case.name for case in cases}) == len(cases), "aliased test names")
    ensure({case.index for case in cases} == {0, 1, 2, 3, 17, 18, 19, *range(33, 57), *range(59, 65), 77, 79},
           "missing active policy row")
    seen = set()
    for case in cases:
        blob = roster_policy.variant(replay.payload, offset, case)
        start = offset + 4 * case.index
        ensure(blob[:start] == replay.payload[:start] and blob[start + 4:] == replay.payload[start + 4:]
               and blob[start:start + 4] == case.value.to_bytes(4, "little"), "changed unrelated payload bytes")
        changed = blob[offset:offset + len(policy.data)]
        ensure(changed not in seen and changed != policy.data, "missing distinct policy control")
        seen.add(changed)
        _refuse(partial(roster_policy.variant, blob, offset, case), "unchanged")
    for index in (-1, 80):
        _refuse(partial(roster_policy.variant, replay.payload, offset, roster_policy.Change("bad", index, 1)),
                "out-of-range")
    _refuse(partial(roster_policy.changes, bytes(supervisor_manifest.SLOT)), "families")


def _effects() -> None:
    # The real campaign checks every issued word against the installed text.
    # This compact trace isolates the observations from that separate check.
    private, policy, tohost, root = 0x81000000, 0x82000000, 0x83000000, 0x1234
    symbols = {
        "kernel_text_base": 0, "kernel_text_end": 256, "kernel_private": private,
        "kernel_private_end": private + 65536, supervisor_manifest.SYMBOL: policy,
        "k_vos_kernel_effect_init": 128, "image_manifest_return": 12,
        "k_vos_join_bind": 140, "vos_restore_dispatch": 28, "lifecycle_timer_entry": 32,
        "lifecycle_fail": 48, "lifecycle_halt": 128,
    }
    mtdc = dialect.SCRS["mtdc"]
    frame = holdfast_packet_caller._data_capability(private, 65536, 9)
    htif = holdfast_packet_caller._data_capability(tohost, 8, 2)
    pc = [0, 4, 8, 128, 132, 136, 12, 16, *range(48, 128, 4)]
    effects = {
        0: [f"X 18 1 {root:016X}"],
        4: [f"W {private:X} 8 1 {root:X}"],
        8: [f"S {mtdc} 1 {frame:016X}"],
        132: [f"R {policy:X} 4 0 0"],
        136: ["X 10 0 0000000000000000"],
        52: [f"R {private:X} 8 1 {root:X}", f"X 18 1 {root:016X}"],
        60: ["X 6 0 0000000000000003"],
        96: [f"X 20 1 {htif:016X}"],
        100: [f"W {private + 96:X} 8 0 0"],
        104: [f"W {private:X} 8 0 0"],
        112: [f"S {mtdc} 0 0000000000000000"],
        116: [f"X {i} 0 0000000000000000" for i in range(1, 16) if i != 6],
        120: [f"X {i} 0 0000000000000000" for i in range(16, 32) if i != 20],
        124: [f"W {tohost:X} 8 0 3"],
    }

    def check(changed: dict[int, list[str]], addresses: list[int]) -> dict[str, int]:
        lines = []
        for i, addr in enumerate(addresses):
            lines.extend([f"I {i} {addr:016X} 00000013", *changed.get(addr, [])])
        return roster_policy.observe(lines, symbols, tohost, roster_policy.Change("empty", 0, 0))

    result = check(effects, pc)
    ensure(result["read_pc"] == 132 and result["published"] == len(pc) - 1, "lost policy observation")
    for site, wanted in ((0, "root"), (4, "root"), (8, "MTDC"), (132, "read"), (136, "accepted"), (52, "root"),
                         (60, "HTIF"), (96, "HTIF"), (100, "HTIF"), (104, "root"), (112, "MTDC"),
                         (116, "register"), (120, "register"), (124, "HTIF")):
        for i in range(len(effects[site])):
            replacement = effects[site][:i] + effects[site][i + 1:]
            _refuse(partial(check, effects | {site: replacement}, pc), wanted)
    for site, value, wanted in ((132, f"R {policy:X} 4 0 1", "different policy"),
                                (136, "X 10 0 0000000000000001", "accepted"),
                                (96, f"X 20 1 {htif ^ 1:016X}", "HTIF"),
                                (124, f"W {tohost:X} 8 0 1", "HTIF"),
                                (104, f"W {policy:X} 4 0 0", "outside")):
        _refuse(partial(check, effects | {site: [value]}, pc), wanted)
    for addr in (28, 32, 140, 256):
        _refuse(partial(check, effects, [*pc[:6], addr, *pc[6:]]), "escaped")
    _refuse(partial(check, effects, [*pc[:8], 20, *pc[8:]]), "refusal path")


def cases() -> list[Case]:
    return [Case("one-word controls on the retained payload", _variants),
            Case("policy read, refusal and terminal authority", _effects)]
