# SPDX-License-Identifier: Apache-2.0
"""Preserve FreeHold's corpus schema around [ArenaPlan](../arenaplan/structure.py)."""

from typing import Any

from arenaplan import structure
from arenaplan.structure import TwoStackCandidate, convert, object_limit

__all__ = ["TwoStackCandidate", "convert", "corpus_report", "object_limit"]


def corpus_report(*, max_objects: int) -> dict[str, Any]:
    report = structure.corpus_report(max_objects=max_objects)
    if report["schema"] != "arenaplan-two-stack-corpus-v1":
        raise ValueError("unsupported ArenaPlan two-stack corpus schema")
    return {**report, "schema": "vos-two-stack-corpus-v1"}
