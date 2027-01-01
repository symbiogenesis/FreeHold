# SPDX-License-Identifier: Apache-2.0
"""Check the [two retained supervisor executions](../vos/lifecycle_timeline.py#analyze)."""

import json
from copy import deepcopy
from dataclasses import replace
from functools import partial
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from tests.test_composition_copy import _refused
from tests.test_ipc_timeline import _run
from vos import (
    copy_recovery_measurement,
    dialect,
    lifecycle_timeline,
    roster_rebuild,
    supervisor,
    supervisor_context,
)
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes

_ROOT = TOOLS.parent


def _replay() -> None:
    with (patch.object(copy_recovery_measurement, "_retained", wraps=copy_recovery_measurement._retained) as schedule,
          patch.object(roster_rebuild, "_replay", wraps=roster_rebuild._replay) as image):
        report = json.loads(_run("--replay-lifecycle", "--json"), object_pairs_hook=unique_object)
        ensure(schedule.call_count == image.call_count == 1, "read one capture more than once")
    ensure(report["milestone_acceptance"] == "open" and not report["production_admission"]
           and not report["full_roster"] and not report["current_execution"]
           and not report["installed_client_recovery"], "overstated development scope")
    first, retire, restart = report["decisions"]
    ensure([(row["sequence"], row["operation"], row["members"], row["started"], row["status"])
            for row in report["decisions"]] ==
           [(1, "START", 7, 7, "OK"), (2, "RETIRE", 7, 0, "OK"), (3, "START", 7, 7, "OK")],
           "refresh treated as an effect or dropped lifecycle operation")
    scheduled, installed = report["scheduled"], report["installed"]
    ensure(first["scheduled_epoch"] == retire["scheduled_epoch"] == 1
           and retire["scheduled_next_epoch"] == restart["scheduled_epoch"] == 2
           and first["installed_epoch"] == retire["installed_epoch"] == 0x100000001
           and retire["installed_next_epoch"] == restart["installed_epoch"] == 0x100000002
           and retire["backoff_ticks"] == restart["backoff_ticks"] == 1,
           "absolute epochs or relative deadline differ")
    ensure(retire["installed_publication_order"] < installed["retirement_finish_order"]
           < retire["installed_ack_order"] < installed["refresh_order"] < restart["installed_publication_order"]
           and installed["refresh_tick"] >= retire["installed_ack_tick"] + retire["backoff_ticks"],
           "reordered or premature restart")
    ensure([row["sample_to_publication"] for row in installed["boundaries"]]
           == [11623, 11639, 11721, 11623, 11639], "clock distances differ")
    grants = {row["role"]: row for row in installed["common_grants"]}
    ensure(len(grants) == 13 and grants["mepcc"]["sealed"] and grants["c11"]["mask"] == 3
           and grants["c12"]["mask"] == 7 and grants["c10"]["base"] == report["manifest_load"]["base"]
           and grants["c11"]["scheduled_pc"] != grants["c11"]["installed_pc"],
           "lost grant, recipient or distinct sites")
    old, fresh = scheduled["copy"]["requests"]
    current, = installed["copy"]["requests"]
    ensure(old["request_id"] == fresh["request_id"] == current["request_id"] == 7
           and [old["generation"], fresh["generation"], current["generation"]] == [1, 2, 1]
           and current["session"] is None and "client outcome" in current["unobserved"]
           and installed["copy"]["image_sha256"] != scheduled["copy"]["image_sha256"]
           and installed["owned_bytes_cleared"] == 64 and scheduled["private_reset_bytes"] == 524288,
           "conflated the two clients or their reset spans")
    rendered = lifecycle_timeline.render(report)
    ensure("peer_restarted" in rendered and "installed client recovery unobserved" in rendered,
           "missing recovery evidence or scope")


def _context_controls(life: dict[str, Any], manifest: dict[str, Any], layout: dict[str, int],
                      poll: int, padded: int) -> None:
    """Change each complete context word and use independent timing evidence for the last clock."""
    def check() -> None:
        lifecycle_timeline._context(life, manifest, layout, poll)
        lifecycle_timeline._boundaries(life, padded, layout)

    check()
    for group, field in (("requests", "words"), ("requests", "prior_ack"), ("acknowledgments", "words")):
        for row in life[group]:
            words = row[field]
            for index in range(len(words)):
                words[index] ^= 1
                try:
                    _refused(check, "acknowledg")
                finally:
                    words[index] ^= 1
    for row in life["requests"]:
        with patch.dict(row, order=row["order"] - 1):
            _refused(check, "publication")
    for trap in life["traps"][:-1]:
        with patch.dict(trap, order=trap["order"] + 1):
            _refused(check, "padded schedule")
    for row in life["acknowledgments"]:
        with patch.dict(row, order=row["order"] + padded):
            _refused(check, "handler work")
    with patch.dict(life["traps"][-1], pc=poll - 4):
        _refused(check, "idle loop")
    with patch.dict(life["requests"][-1], prior_ack=life["acknowledgments"][2]["words"]):
        _refused(check, "snapshot")


def _grant_controls(replay: roster_rebuild.Replay, observed: dict[str, Any], poll: int) -> None:
    sections = {s.name: s for s in replay.layout.sections}
    kernel = sections[".text.kernel"]
    scheduled, installed = observed["static_grant_sites"], replay.report["kernel_grants"]
    check = partial(lifecycle_timeline._grants, sections, scheduled, installed)
    for grant in check():
        role = grant["role"]
        record, = (item for item in installed if item["slot"] == role)
        for key in ("base", "cursor", "length", "mask", "sealed"):
            value = not record[key] if key == "sealed" else record[key] ^ 1
            with patch.dict(record, {key: value}):
                _refused(check, role)
        pc = grant["installed_pc"]
        start = pc - kernel.addr
        nop = dialect.encode("addi", [0, 0, 0], pc).to_bytes(4, "little")
        changed = replace(kernel, data=kernel.data[:start] + nop + kernel.data[start + 4:])
        with patch.dict(sections, {kernel.name: changed}):
            _refused(check, "expected")
    for row in scheduled:
        if row["phase"] == "supervisor":
            with patch.dict(row, mask=row["mask"] ^ 1):
                _refused(check, row["slot"])
    reduced = [row for row in installed if row["slot"] != "mepcc"]
    _refused(partial(lifecycle_timeline._grants, sections, scheduled, reduced), "missing")
    _refused(partial(lifecycle_timeline._grants, sections, scheduled, [*installed, installed[-1]]), "duplicate")
    text = sections[".text.supervisor"]
    life = replay.report["observations"]["lifecycle"]
    for pc in (poll - 8, poll - 4):
        start = pc - text.addr
        nop = dialect.encode("addi", [0, 0, 0], pc).to_bytes(4, "little")
        changed = replace(text, data=text.data[:start] + nop + text.data[start + 4:])
        _refused(partial(lifecycle_timeline._publisher, changed, life, installed), "expected")


def _controls() -> None:
    replay = roster_rebuild._replay(_ROOT, {})
    capture, _ = copy_recovery_measurement._retained(_ROOT, {})
    case, = (row for row in capture["results"] if row["name"] == "scheduled")
    observed = case["observations"]
    life = replay.report["observations"]["lifecycle"]
    layout = supervisor_context.layout(_ROOT)
    manifest = json.loads(supervisor.checked_manifest(_ROOT)["manifest.json"], object_pairs_hook=unique_object)["payload"]
    scheduled = copy_recovery_measurement._measure(_ROOT, capture, manifest)
    check = partial(lifecycle_timeline._installed, replay, manifest, layout, scheduled, observed)
    poll = check()["idle_pc"]
    _context_controls(deepcopy(life), manifest, layout, poll, replay.report["timer_account"]["padded_boundary_steps"])
    _grant_controls(replay, observed, poll)
    compare = partial(lifecycle_timeline._compare, observed, life, layout)
    for group in ("requests", "acknowledgments"):
        for row in observed[group]:
            for index in range(len(row)):
                if group == "acknowledgments" and index == layout["ACK_NOW"]:
                    continue  # Clock readings belong to their individual runs.
                row[index] ^= 1
                try:
                    _refused(compare, "headers differ")
                finally:
                    row[index] ^= 1
    with patch.dict(replay.report["installation"]["manifest"]["manifest_load"], permissions="rw"):
        _refused(check, "policy differs")
    for change in (True, 0, 2):
        profile = json.dumps({"platform": {"instructions_per_tick": change}}).encode()
        _refused(partial(lifecycle_timeline._clock, profile, digest_bytes(profile)), "single-step")
    for boundary in (2, 4, 8):
        work = observed["handler_steps"].copy()
        work[boundary] = 1
        with patch.dict(observed, handler_steps=work):
            _refused(partial(copy_recovery_measurement._measure, _ROOT, capture, manifest), "clock differs")
    with (patch.dict(capture["sources"], {supervisor_context.ARTIFACT: "0" * 64}),
          patch.object(copy_recovery_measurement, "_retained", return_value=(capture, "0" * 64)),
          patch.object(roster_rebuild, "_replay", return_value=replay)):
        result = json.loads(_run("--replay-lifecycle", "--json", status=2), object_pairs_hook=unique_object)
        ensure(result["verdict"] == "malformed" and "lifecycle source" in result["reason"]
               and not {"scheduled", "installed", "decisions"}.intersection(result), "partial view on source drift")


def cases() -> list[Case]:
    return [
        Case("compare supervisor decisions and both retained copy timelines", _replay),
        Case("detect changed context words, timer order, installed instructions and crossed sources", _controls),
    ]
