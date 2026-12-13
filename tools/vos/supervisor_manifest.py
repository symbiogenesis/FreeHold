# SPDX-License-Identifier: Apache-2.0
"""Shared physical layout for the scalar lifecycle and assembly image."""

import struct
from typing import Any

SLOT = 512
SECTION = ".supervisor_manifest"
SYMBOL = "supervisor_manifest"


def manifest_bytes(payload: dict[str, Any]) -> bytes:
    """Independent RV64 C layout account for the three-unit component join."""
    if (payload["units"] != ["crypto-core", "storage", "copy-service"] or
            payload["order"] != [0, 1, 2] or payload["edges"] != [0, 1, 0] or
            payload["policy"]["restart_members"] != 7):
        raise ValueError("generated manifest does not match the three-unit target component")
    policy = payload["policy"]
    words = [3, *payload["order"], *([0] * 13), *payload["edges"], *([0] * 13),
             *policy["threshold"], *policy["clear_threshold"], *policy["respond"],
             policy["min_dwell"], policy["max_interventions"], policy["escalation"],
             len(policy["backoff"]), *policy["backoff"], *([0] * (16 - len(policy["backoff"]))),
             policy["ceiling"], policy["boot_bound"], policy["restart_members"]]
    if len(words) != 80:
        raise ValueError("generated manifest exceeds the checked target C layout")
    return struct.pack("<80I", *words)


def slot_bytes(payload: dict[str, Any]) -> bytes:
    return manifest_bytes(payload).ljust(SLOT, b"\0")
