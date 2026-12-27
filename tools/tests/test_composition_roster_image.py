# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for [composition_roster_image.py](../vos/composition_roster_image.py)."""

import json
from dataclasses import replace
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import composition, image
from vos import composition_roster_image as cri
from vos.composition_roster_image import RosterImageError

_ROOT = TOOLS.parent
_NOP = b"\x13\x00\x00\x00"


def _specs() -> tuple[cri.MemberSpec, ...]:
    return tuple(
        cri.MemberSpec(
            member=name,
            text_base=0x80000000 + idx * 0x10000,
            text=_NOP * 4,
            grants=cri.REQUIRED_PERMISSIONS[name],
        )
        for idx, name in enumerate(cri.ROSTER_MEMBERS)
    )


def _expect_refusal(fn_call: object, fragment: str) -> None:
    if not callable(fn_call):
        raise TypeError("expected callable refusal probe")
    try:
        fn_call()
    except RosterImageError as error:
        ensure(fragment in str(error), f"expected {fragment!r}, got: {error}")
        return
    raise AssertionError(f"expected RosterImageError containing {fragment!r}")


def _assemble_and_validate() -> None:
    blob, report = cri.assemble_roster_elf(_ROOT, _specs())
    ensure(report["production_admission"] is False, "production_admission must stay false")
    ensure(report["final_target_acceptance"] is False, "final_target_acceptance must stay false")
    ensure(report["segments"] == 9, f"expected 6 text + manifest + graph + tohost, got {report['segments']}")
    ensure(len(blob) > 1024, "unexpectedly small roster ELF")
    graph = json.loads(image.read_only_section(blob, ".handler_graph").data)
    ensure("graph" in graph and "payload" not in graph, "expected a composed handler graph")


def _recheck() -> None:
    members = _specs()
    blob, _ = cri.assemble_roster_elf(_ROOT, members)
    changed = (*members[:-1], replace(members[-1], text=_NOP * 3))
    _expect_refusal(lambda: cri.validate_roster_elf(blob, root=_ROOT, members=changed), "physical load")
    # A symbol substitution retains every physical load.
    for label in (b"tohost", b"storage._start"):
        altered = blob.replace(b"\0" + label + b"\0", b"\0" + label.upper() + b"\0")
        _expect_refusal(lambda candidate=altered: cri.validate_roster_elf(candidate, root=_ROOT, members=members),
                        "symbol")
    excess = {m.member: m.grants for m in members}
    excess["kernel"] |= {"undeclared"}
    _expect_refusal(lambda: cri.verify_grants(excess), "undeclared")
    snapshot = composition.projections(_ROOT)
    with patch.object(composition, "projections", return_value={**snapshot, "graph-input.json": b"{}"}):
        _expect_refusal(lambda: cri.load_checked_tables(_ROOT), "stale roster projection")


def _refusals() -> None:
    base_specs = _specs()
    # 1. Excess forbidden grant: supervisor holding ASR.
    bad_grants = {m.member: m.grants for m in base_specs}
    bad_grants["supervisor"] = bad_grants["supervisor"] | {"asr"}
    _expect_refusal(lambda: cri.verify_grants(bad_grants), "forbidden excess grant")

    # 2. Storage leaking crypto volume keys.
    bad_storage = {m.member: m.grants for m in base_specs}
    bad_storage["storage"] = bad_storage["storage"] | {"volume_keys"}
    _expect_refusal(lambda: cri.verify_grants(bad_storage), "volume_keys")

    # 3. Copy-service leaking block PIO authority.
    bad_copy = {m.member: m.grants for m in base_specs}
    bad_copy["copy-service"] = bad_copy["copy-service"] | {"block_pio"}
    _expect_refusal(lambda: cri.verify_grants(bad_copy), "block_pio")

    # 4. Swapped member rank order.
    swapped = (base_specs[1], base_specs[0], *base_specs[2:])
    _expect_refusal(lambda: cri.assemble_roster_elf(_ROOT, swapped), "exact rank order")

    # 5. Overlapping physical load segments.
    overlap = (
        base_specs[0],
        cri.MemberSpec(base_specs[1].member, base_specs[0].text_base, _NOP * 4, base_specs[1].grants),
        *base_specs[2:],
    )
    _expect_refusal(lambda: cri.assemble_roster_elf(_ROOT, overlap), "overlap")

    # 6. RWX violation caught by validator.
    rwx = image.elf_bytes(
        [image.FixedSection(".text.rwx", 0x80000000, _NOP, writable=True, executable=True)],
        {"_start": (".text.rwx", 0x80000000)},
        0x80000000,
    )
    _expect_refusal(
        lambda: cri.validate_roster_elf(rwx, root=_ROOT, members=base_specs),
        "permissions",
    )


def cases() -> list[Case]:
    return [
        Case("composition_roster_image_valid", _assemble_and_validate),
        Case("composition_roster_image_refusals", _refusals),
        Case("composition_roster_image_recheck", _recheck),
    ]
