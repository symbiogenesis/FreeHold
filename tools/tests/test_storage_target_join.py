# SPDX-License-Identifier: Apache-2.0
"""Host fixture checks for [storage_target_join.py](../vos/storage_target_join.py)."""

from tests.harness import TOOLS, Case, ensure
from vos import storage_target_join as stj

_ROOT = TOOLS.parent


def _fixture_separation() -> None:
    core, slots = stj._load_fixture(_ROOT)
    ensure(len(core) == 2048, f"expected 2 KiB core image, got {len(core)}")
    ensure(len(slots) == 2, "expected 2 domain slots")
    ensure(slots[0]["data"] == slots[1]["data"], "payloads must match")
    ensure(slots[0]["digest"] != slots[1]["digest"], "per-domain digests must differ (R-10-016)")
    ensure(slots[0]["root"] != slots[1]["root"], "per-domain receipt roots must differ")


def cases() -> list[Case]:
    return [
        Case("storage_target_join_fixture", _fixture_separation),
    ]
