# SPDX-License-Identifier: Apache-2.0
"""Recognized structural candidates preserve the portable check and fallback boundary."""

import hashlib
import itertools
import json
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_memory_planner_cli import invoke
from vos import arenaplan_pin
from vos.planner import cli as portable
from vos.planner import core as planner
from vos.planner.idealloc import comparison_corpus


def fixture(intervals: list[list[int]], sizes: tuple[int, ...]) -> tuple[dict[str, Any], planner.Placement]:
    raw: dict[str, Any] = {"name": "small-structural", "pools": [{"id": "pool", "capacity": 16}],
           "buffers": [{"id": f"object-{index}", "size": size, "allowed_pools": ["pool"],
                        "intervals": [interval]}
                       for index, (interval, size) in enumerate(zip(intervals, sizes, strict=True))]}
    offset = 0
    baseline = []
    for index, size in enumerate(sizes):
        baseline.append({"id": f"object-{index}", "pool": "pool", "offset": offset})
        offset += size
    return raw, baseline


def small_exact_oracle() -> None:
    families = ([[0, 4], [1, 3], [1, 2]], [[0, 2], [1, 3], [2, 4]],
                [[0, 1], [1, 2], [2, 3]], [[0, 2], [0, 2], [2, 3]])
    with tempfile.TemporaryDirectory() as directory:
        instance = Path(directory) / "instance.json"
        standing = Path(directory) / "baseline.json"
        for intervals in families:
            for sizes in itertools.product((1, 2), repeat=3):
                raw, baseline = fixture(intervals, sizes)
                instance.write_text(json.dumps(raw), encoding="utf-8")
                standing.write_text(json.dumps(baseline), encoding="utf-8")
                code, result = invoke(["plan", "--instance", str(instance), "--baseline", str(standing),
                                       "--two-stack", "--two-stack-max-objects", "3", "--certify"])
                checked = planner.verify_evidence(planner.parse_instance(raw), result)
                ensure(code == 0 and checked["status"] == "checked optimal",
                       "FreeHold two-stack evidence must replay with the FreeHold checker")
                peak = max(sum(size for (start, end), size in zip(intervals, sizes, strict=True)
                               if start <= tick < end) for tick in range(4))
                ensure(result["evidence"]["pool_heights"] == {"pool": peak},
                       "selected height agrees with the half-open peak in the caller's input")


def alignment_and_fallback() -> None:
    raw, baseline = fixture([[0, 1], [1, 2]], (4, 2))
    with tempfile.TemporaryDirectory() as directory:
        instance = Path(directory) / "instance.json"
        standing = Path(directory) / "baseline.json"
        standing.write_text(json.dumps(baseline), encoding="utf-8")
        for alignment in (2, 3):
            raw["buffers"][0]["alignment"] = alignment
            instance.write_text(json.dumps(raw), encoding="utf-8")
            code, result = invoke(["plan", "--instance", str(instance), "--baseline", str(standing),
                                   "--two-stack", "--two-stack-max-objects", "2"])
            ensure(code == 0 and not planner.check_placement(planner.parse_instance(raw), result["placement"]),
                   "the command retains a feasible placement for each alignment")
            diagnostic = result["two_stack_candidate"]
            if alignment == 2:
                ensure(diagnostic["unit_bytes"] == 2 and result["evidence"]["pool_heights"] == {"pool": 4},
                       "a common alignment unit allows overlay in exact bytes")
            else:
                ensure(diagnostic["status"] == "unsupported" and result["placement"] == baseline,
                       "an unsupported alignment must retain the standing plan")


def cli_controls_and_source_binding() -> None:
    for action in ("check", "solve", "verify", "contracts", "resources", "resource-proof", "demo-tflm", "structure-corpus"):
        code, result = invoke([action, "--two-stack"])
        ensure(code == 2 and not result["input_sha256"]
               and "--two-stack" in result["evidence"]["findings"][0],
               "unused candidate controls are explicitly refused before I/O")
    for action in ("check", "solve", "verify", "contracts", "resources", "resource-proof", "demo-tflm"):
        for value in ("0", "3"):
            code, result = invoke([action, "--two-stack-max-objects", value])
            ensure(code == 2 and not result["input_sha256"]
                   and "--two-stack-max-objects" in result["evidence"]["findings"][0],
                   "unused object controls are explicitly refused even when set to zero")
    for arguments in (["demo", "--two-stack"], ["structure-corpus"],
                      ["demo", "--two-stack-max-objects", "3"],
                      ["demo", "--two-stack", "--two-stack-max-objects", "0"],
                      ["demo", "--two-stack", "--two-stack-max-objects", "-1"]):
        code, result = invoke(arguments)
        ensure(code == 2 and not result["input_sha256"], "the explicit positive object limit is required and consumed")
    raw, baseline = fixture([[0, 1], [1, 2]], (2, 3))
    with tempfile.TemporaryDirectory() as directory:
        instance = Path(directory) / "instance.json"
        standing = Path(directory) / "baseline.json"
        instance.write_text(json.dumps(raw), encoding="utf-8")
        standing.write_text(json.dumps(baseline), encoding="utf-8")
        code, result = invoke(["plan", "--instance", str(instance), "--baseline", str(standing),
                               "--two-stack", "--two-stack-max-objects", "2"])
    ensure(code == 0 and result["evidence"]["status"] == "checked feasible"
           and result["two_stack_candidate"]["status"] == "checked candidate",
           "explicit structural selection preserves the separate certification endpoint")
    root = Path(__file__).resolve().parents[2]
    for name in (f"{arenaplan_pin.PLANNER}/structure.py", f"{arenaplan_pin.PLANNER}/_corpus.py",
                 "tools/vos/static_memory.py", "tools/vos/static_memory_structure.py"):
        ensure(result["sources_sha256"][name] == hashlib.sha256((root / name).read_bytes()).hexdigest(),
               "candidate and corpus implementation bytes are bound in the receipt")
    code, result = invoke(["demo", "--two-stack", "--two-stack-max-objects", "8"])
    ensure(code == 0 and result["two_stack_candidate"]["status"] == "unsupported"
           and bool(result["placement"]), "the richer service demo retains its checked incumbent")


def corpus_is_deterministic() -> None:
    code, report = invoke(["structure-corpus", "--two-stack-max-objects", "512"])
    ensure(report["schema"] == "vos-two-stack-corpus-v1", "preserve the FreeHold report schema")
    ensure(code == 0 and report == invoke(["structure-corpus", "--two-stack-max-objects", "512"])[1],
           "same corpus, source identities and object limit yield identical reports")
    ensure([row["name"] for row in report["results"]] == [i.name for i in comparison_corpus()],
           "corpus membership comes from the existing owner")
    ensure([row["name"] for row in report["results"] if row["eligible"]]
           == ["adjacent", "equal-overlap", "mixed-crossing", "nested"],
           "recognized examples and diagnosed non-bipartite larger traces remain visible")
    ensure(all(row["selected"]["evidence"]["status"] == "checked feasible" for row in report["results"]),
           "a structural report does not claim finite optimality certification")
    _, limited = invoke(["structure-corpus", "--two-stack-max-objects", "2"])
    ensure(all(not row["eligible"] for row in limited["results"]), "corpus honors the same object limit")
    with patch.object(portable, "run", return_value={"schema": "unknown"}):
        code, refused = invoke(["structure-corpus", "--two-stack-max-objects", "2"])
        ensure(code == 2 and "schema" not in refused, "unexpected upstream formats cannot acquire a FreeHold schema")
    ensure("seconds" not in json.dumps(report) and "elapsed" not in json.dumps(report),
           "eligibility reporting contains no benchmark measurements")


def cases() -> list[Case]:
    return [Case("two-stack small oracle and endpoint replay", small_exact_oracle),
            Case("two-stack alignment and retained fallback", alignment_and_fallback),
            Case("two-stack CLI controls and source identity", cli_controls_and_source_binding),
            Case("two-stack deterministic corpus eligibility", corpus_is_deterministic)]
