# SPDX-License-Identifier: Apache-2.0
"""Independent width, patch, reachability and interruption checks."""

from typing import TYPE_CHECKING
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import storage_layout as layout
from vos.receipts import file_digests

if TYPE_CHECKING:
    from collections.abc import Callable


def _reject(action: Callable[[], object], error: type[Exception], reason: str) -> None:
    try:
        action()
    except error as exc:
        ensure(reason in str(exc), f"unexpected failure {exc}")
    else:
        raise AssertionError(f"no rejection for {reason}")


def _owner_inputs() -> None:
    root = TOOLS.parent
    report = layout.experiment(root)
    ensure(report["inputs_sha256"] == file_digests(root, layout.HEADER_PATHS),
           "digest coverage must include both geometry owners")
    publication, entry = ((root / path).read_text(encoding="utf-8")
                          for path in layout.HEADER_PATHS)
    geometry = layout.geometry(publication, entry)
    ensure(report["geometry"] == {"extent_bytes": geometry.extent_bytes,
                                  "key_bytes": geometry.key_bytes,
                                  "descriptor_bytes": geometry.descriptor_bytes},
           "report must disclose input widths")
    _reject(lambda: layout.geometry("", entry), ValueError, "missing")
    _reject(lambda: layout.geometry(publication, entry + entry), ValueError, "ambiguous")
    _reject(lambda: layout.geometry(publication, entry.replace(" + ", " - ")),
            ValueError, "composition")
    _reject(lambda: layout.geometry("VOS_STORAGE_TYPED_MAX_EXTENT_BYTES = 0100u", entry),
            ValueError, "width")
    _reject(lambda: layout.Geometry(65, 1, 2), ValueError, "geometry")
    _reject(lambda: layout.Geometry(64, 1, 0), ValueError, "geometry")


def _patches() -> None:
    geometry = layout.Geometry(64, 3, 5)
    stream = layout.patches(geometry.extent_bytes)
    whole = layout.measure(geometry, 1, stream)
    split = layout.measure(geometry, layout.SEGMENTS, stream)
    ensure(whole["entry_bytes_per_root"] == 8 and split["entry_bytes_per_root"] == 64,
           "each independent extent needs a complete key and descriptor")
    ensure(whole["payload_capacity_bytes"] == split["payload_capacity_bytes"] == 192,
           "both variants need the same payload budget")
    ensure([row["seals"] for row in split["steps"]] == [1, 1, 1, 2, 2, 1, 8],
           "crossing and repeated edits touch both segments in one transaction")
    ensure(whole["totals"] == {"changed_bytes": 73, "reseal_bytes": 448,
                               "seals": 7, "updated_entry_bytes": 56},
           "whole payload must be resealed for each patch")
    ensure(split["totals"] == {"changed_bytes": 73, "reseal_bytes": 128,
                               "seals": 16, "updated_entry_bytes": 128},
           "segment metadata and seal count grow independently of payload cost")
    ensure(whole["peak_payload_bytes"] == 192 and split["peak_payload_bytes"] == 152,
           "charge the retained root, modified slots and staged full replacement at once")
    repeat = layout.measure(geometry, 8, ((4, b"data"), (4, b"data")))
    ensure(repeat["steps"][1]["changed_bytes"] == 0 and repeat["steps"][1]["seals"] == 1,
           "a repeated identical write touches a segment without changing bytes")
    ensure(repeat["peak_payload_bytes"] == 80, "equal payload copies occupy distinct slots")


def _refuse_invalid_replay() -> None:
    geometry = layout.Geometry(64, 3, 5)
    _reject(lambda: layout.measure(geometry, 3, ((1, b"a"),)), ValueError, "unsupported")
    _reject(lambda: layout.measure(geometry, 1, ()), ValueError, "empty")
    for edit in ((-1, b"a"), (0, b""), (63, b"ab"), (64, b"a")):
        _reject(lambda edit=edit: layout.measure(geometry, 1, (edit,)), ValueError, "outside")
    original = layout.replace_bytes

    def omit_second(old: bytes, start: int, edit: layout.Patch) -> bytes:
        return old if start else original(old, start, edit)

    with patch.object(layout, "replace_bytes", side_effect=omit_second):
        _reject(lambda: layout.measure(geometry, 8, ((7, b"ab"),)), AssertionError, "replay")


def _retirement() -> None:
    pool = layout.Pool(2)
    live = pool.reserve(1)
    ensure(pool.audit(live, live, live) == 1, "shared backing must be charged once")
    _reject(lambda: pool.reserve(2), ValueError, "capacity")
    pool.audit(live)
    pool.free.update(live)
    _reject(lambda: pool.reserve(1), ValueError, "overlaps")
    pool.restart()
    pool.audit(live)
    other = pool.reserve(1)
    ensure(pool.audit(live, live, other) == 2, "a staged copy needs separate capacity")
    _reject(lambda: pool.audit(live), AssertionError, "reachability")
    pool.begin_erase(live)
    _reject(lambda: pool.audit(live, other), AssertionError, "premature")
    pool.finish_erase()
    _reject(lambda: pool.audit(live, other), AssertionError, "reachability")
    pool.audit(other)
    ensure(pool.reserve(1) == live, "the erasure barrier must return capacity")
    ensure(layout.retirement_checks(3) == {"capacity_slots": 6, "peak_slots": 6,
                                          "quarantined_slots": 3, "reused_slots": 3},
           "an interrupted reclaim requires a fresh barrier before reuse")
    with patch.object(layout.Pool, "restart", return_value=None):
        _reject(lambda: layout.retirement_checks(2), AssertionError, "reachability")


def cases() -> list[Case]:
    return [Case("owner-inputs", _owner_inputs),
            Case("matched-patches", _patches),
            Case("refuse-invalid-replay", _refuse_invalid_replay),
            Case("retirement", _retirement)]
