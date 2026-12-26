# SPDX-License-Identifier: Apache-2.0
"""Behavioral tests and refusal controls for [storage_role_split.py](../vos/storage_role_split.py)."""

import copy
import json

from tests.harness import TOOLS, Case, ensure
from vos import storage_role_split
from vos.storage_role_split import StorageRoleSplitError

_ROOT = TOOLS.parent


def _expect_refusal(payload: dict[str, object], active: frozenset[str], fragment: str) -> None:
    raw = json.dumps(payload).encode("utf-8")
    try:
        storage_role_split.validate_bytes(raw, active)
    except StorageRoleSplitError as error:
        ensure(fragment in str(error), f"expected {fragment!r} in refusal, got: {error}")
        return
    raise AssertionError(f"expected StorageRoleSplitError containing {fragment!r}")


def _live_declaration() -> None:
    loaded = storage_role_split.load(_ROOT)
    ensure(loaded["production_admission"] is False, "production_admission must stay false")
    roles = loaded["roles"]
    ensure(set(roles) == storage_role_split.REQUIRED_ROLES, "missing required storage roles")
    ensure(roles["contained-filesystem"]["route"] == "checker-admitted", "filesystem route")
    ensure(roles["contained-filesystem"]["crypto_slot"] == 1, "filesystem slot")
    ensure(roles["protected-integrity-reader"]["route"] == "tcb-release", "integrity reader route")
    ensure(roles["protected-integrity-reader"]["crypto_slot"] == 0, "integrity reader slot")
    ensure(roles["protected-ab-transactor"]["route"] == "tcb-release", "transactor route")
    ensure(roles["protected-ab-transactor"]["crypto_slot"] is None, "transactor slot")
    ensure(roles["protected-ab-transactor"]["publishes_generation_root"] is True, "transactor root pub")


def _refusals() -> None:
    active = storage_role_split._active_requirements(_ROOT)
    base = json.loads((_ROOT / storage_role_split.DECLARATION).read_text(encoding="utf-8"))

    shared_slot = copy.deepcopy(base)
    shared_slot["roles"][0]["crypto_slot"] = 0
    _expect_refusal(shared_slot, active, "shared across storage roles")

    downgraded = copy.deepcopy(base)
    downgraded["roles"][1]["route"] = "checker-admitted"
    _expect_refusal(downgraded, active, "proof route must be")

    merged = copy.deepcopy(base)
    merged["roles"][0]["publishes_generation_root"] = True
    _expect_refusal(merged, active, "contained-filesystem")

    transactor_user = copy.deepcopy(base)
    transactor_user["roles"][2]["writable_user_data"] = True
    _expect_refusal(transactor_user, active, "protected-ab-transactor")

    alias_entry = copy.deepcopy(base)
    alias_entry["roles"][1]["entry"] = alias_entry["roles"][0]["entry"]
    _expect_refusal(alias_entry, active, "aliases another storage role")

    bad_req = copy.deepcopy(base)
    bad_req["roles"][0]["requirements"].append("R-99-999")
    _expect_refusal(bad_req, active, "inactive or unknown IDs")

    promoted = copy.deepcopy(base)
    promoted["production_admission"] = True
    _expect_refusal(promoted, active, "production_admission false")

    dup = (b'{"schema_version": 1, "schema_version": 1, "scope": "installed-storage-role-split", '
           b'"production_admission": false, "roles": []}')
    try:
        storage_role_split.validate_bytes(dup, active)
    except StorageRoleSplitError:
        pass
    else:
        raise AssertionError("duplicate JSON keys must be refused")


def cases() -> list[Case]:
    return [
        Case("storage_role_split_live", _live_declaration),
        Case("storage_role_split_refusals", _refusals),
    ]
