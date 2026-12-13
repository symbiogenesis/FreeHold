# SPDX-License-Identifier: Apache-2.0
"""Refusal controls for abstract packet entry evidence across the store-history change."""

import gzip
import json
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import holdfast_pin, holdfast_readiness
from vos.corpus import find_root


def _store_history_controls() -> None:
    evidence = find_root() / holdfast_pin.EVIDENCE_REL
    old = evidence / "holdfast-q25ba-ad7cbdb-20261212/verifiedos-handoff.json.gz"
    handoff = json.loads(gzip.decompress(old.read_bytes()))
    verify = holdfast_readiness._verify_handoff_entry_bridge
    historical = verify(handoff)
    ensure(historical is not None and "store_history" not in historical, "historical bridge gained a premise")

    def refuses(candidate: dict[str, Any]) -> None:
        try:
            verify(candidate)
        except holdfast_readiness.ReadinessError as exc:
            ensure("entry bridge store history" in str(exc), str(exc))
        else:
            raise AssertionError("accepted an omitted or changed store-history proof")

    # Exercise the new inventory independently of whichever replay is active.
    bridge = handoff["local_producers"]["Q25ap"]["live_check"]["entry_bridge"]
    bridge["store_history"] = {
        "theorems": ["decoded_descriptor_valid", "caller_stores_establish_entry",
                     "short_caller_stores_enter_layout", "invalid_caller_stores_refused"],
        "premises": ["decoded_tag_seal_and_permissions", "36_bit_address_bounds",
                     "exact_pre_entry_store_history", "successful_destination_and_packet_decoding"],
    }
    refuses(handoff)
    handoff["git_revision"] = "a" * 40
    ensure(verify(handoff) == bridge, "complete store-history proof was lost")
    for change in (
        lambda b: b.pop("store_history"),
        lambda b: b.update(store_history=None),
        lambda b: b["store_history"]["theorems"].pop(),
        lambda b: b["store_history"]["theorems"].append("decoded_descriptor_valid"),
        lambda b: b["store_history"]["premises"].remove("exact_pre_entry_store_history"),
        lambda b: b["store_history"]["premises"].reverse(),
        lambda b: b["store_history"].update(deployed_claims_closed=True),
    ):
        altered = deepcopy(handoff)
        change(altered["local_producers"]["Q25ap"]["live_check"]["entry_bridge"])
        refuses(altered)


def cases() -> list[Case]:
    return [Case("holdfast-entry-bridge-store-history", _store_history_controls)]
