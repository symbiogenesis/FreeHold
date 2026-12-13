# SPDX-License-Identifier: Apache-2.0
"""Recompute outer identities while corrupting the packet entry observations."""

import hashlib
import json
import tempfile
from copy import deepcopy
from pathlib import Path
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_entry_audit, holdfast_pin, holdfast_readiness
from vos.corpus import find_root
from vos.retained_evidence import read_record

_EVIDENCE = find_root() / holdfast_pin.EVIDENCE_REL
_CURRENT = _EVIDENCE / "holdfast-q25ba-6bd3175-20261213"


def _replayed_inventory() -> None:
    for bundle in (_CURRENT, _EVIDENCE / "holdfast-q25ba-ad7cbdb-20261212"):
        raw = read_record(bundle / "packet-entry-audit.json")
        audit = json.loads(raw)
        comparison = json.loads(read_record(bundle / "comparison.json"))
        protected = json.loads(read_record(bundle / "protected-entry-report.json"))
        summary = comparison["readiness_audits"]["Q25ap_entry_audit"]
        stops = holdfast_entry_audit.verify(audit, protected, summary, hashlib.sha256(raw).hexdigest())
        ensure(stops == {
            "untagged_arena": 2, "sealed_packet": 54, "shifted_cursor": 57, "misaligned_base": 59,
            "truncated_packet": 62, "truncated_result": 28, "writable_packet_perm": 65, "overlapping_arg_objects": 66,
        }, "guard stops must match the reviewed failing checks")


def _refusals() -> None:
    audit = json.loads(read_record(_CURRENT / "packet-entry-audit.json"))
    protected = json.loads(read_record(_CURRENT / "protected-entry-report.json"))
    summary = json.loads(read_record(_CURRENT / "comparison.json"))["readiness_audits"]["Q25ap_entry_audit"]
    receipt = json.loads(read_record(_CURRENT / "handoff-verify.json"))
    tools = receipt["freehold_tools"]
    verified = {
        "packet_source_core": None, "packet_entry_bridge": audit["entry_bridge"], "packet_entry_tools": tools,
        "revision": receipt["git_revision"], "manifest_sha256": receipt["manifest_sha256"],
    }
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)

        def check(candidate: dict[str, Any], report: dict[str, Any], expected: str | None = None) -> None:
            raw = json.dumps(candidate).encode()
            (root / "packet-entry-audit.json").write_bytes(raw)
            meta = {"readiness_audits": {"Q25ap_entry_audit": summary | {"sha256": hashlib.sha256(raw).hexdigest()}}}
            try:
                result = holdfast_readiness._verify_readiness_audits(
                    root, tools["simulator"]["sha256"], tools["profile"]["sha256"], meta, verified, receipt, report,
                )
            except holdfast_readiness.ReadinessError as exc:
                ensure(expected is not None and expected in str(exc), str(exc))
            else:
                ensure(expected is None and result is not None and "refusal_guard_steps" in result["Q25ap_entry_audit"],
                       f"missing Q25ap refusal for {expected}")

        check(audit, protected)
        for name in audit["cases"]:
            changed = deepcopy(audit)
            changed["cases"][name]["sail"]["observed"]["guard_memory_events"] = False
            check(changed, protected, name)
        for label, alter in (
            ("inventory", lambda a: a["cases"].pop("sealed_packet")),
            ("theorems", lambda a: a["theorems"].reverse()),
            ("raw export", lambda a: a["raw_entry_exclusion"]["negative_control"].update(refused=False)),
            ("cold-branch", lambda a: a["cold_branch_control"].update(pc=0)),
            ("cold-branch", lambda a: a["cold_branch_control"].update(word=0)),
            ("misaligned_base", lambda a: a["cases"]["misaligned_base"].update(theorem_ref="other")),
            ("sealed_packet", lambda a: a["cases"]["sealed_packet"]["symtab"].update(raw_bind="STB_GLOBAL")),
            ("truncated_result", lambda a: a["cases"]["truncated_result"]["sail"]["observed"].update(guard_steps_executed=62)),
            ("writable_packet_perm", lambda a: a["cases"]["writable_packet_perm"]["sail"]["observed"].update(raw_reached=True)),
            ("short", lambda a: a["cases"]["short"]["sail"]["observed"].update(body_pc=None)),
            ("overlap", lambda a: a["cases"]["overlap"]["sail"]["observed"].update(outcome="success")),
            ("identity", lambda a: a["cases"]["shifted_cursor"].update(elf_sha256="a" * 64)),
            ("identity", lambda a: a["cases"]["untagged_arena"]["sail"].update(trace_digest="0" * 16)),
        ):
            changed = deepcopy(audit)
            alter(changed)
            check(changed, protected, label)
        for name in protected["cases"]:
            report = deepcopy(protected)
            report["cases"][name]["normalized_trace_digest"] = "0" * 16
            check(audit, report, "protected replay")
        summary["cases"] -= 1
        check(audit, protected, "audit comparison")


def cases() -> list[Case]:
    return [
        Case("holdfast-entry-audit-guard-stops", _replayed_inventory),
        Case("holdfast-entry-audit-semantic-refusals", _refusals),
    ]
