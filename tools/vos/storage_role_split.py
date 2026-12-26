# SPDX-License-Identifier: Apache-2.0
"""Validate the installed M5.3d/M5.4 storage role split for M7.1c.

Enforces [the storage role boundary](../../docs/implementation/contracts/production-admission.md#storage-role-decision-still-owed)
by checking disjoint entries, capability roots, crypto-core slots, and proof routes
for the contained filesystem, protected integrity reader, and A/B update transactor.
"""

import json
from pathlib import Path
from typing import Any, Final, TypedDict

from vos import corpus
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.register import REGISTER, REQ_TOKEN_RE, read_register

DECLARATION: Final = "tools/admission/storage-role-split.json"
REQUIRED_ROLES: Final = frozenset({
    "contained-filesystem",
    "protected-integrity-reader",
    "protected-ab-transactor",
})
EXPECTED_ROUTES: Final[dict[str, str]] = {
    "contained-filesystem": "checker-admitted",
    "protected-integrity-reader": "tcb-release",
    "protected-ab-transactor": "tcb-release",
}
_ROOT_FIELDS: Final = frozenset({"schema_version", "scope", "production_admission", "roles"})
_ROLE_FIELDS: Final = frozenset({
    "role",
    "owner",
    "member",
    "instance",
    "route",
    "entry",
    "crypto_slot",
    "root_authority",
    "writable_user_data",
    "publishes_generation_root",
    "rot_counter_authority",
    "verifies_base_object_before_release",
    "requirements",
})


class StorageRoleSplitError(ValueError):
    """Raised when the installed storage role split violates separation or schema rules."""


class RoleRecord(TypedDict):
    role: str
    owner: str
    member: str
    instance: str
    route: str
    entry: str
    crypto_slot: int | None
    root_authority: str
    writable_user_data: bool
    publishes_generation_root: bool
    rot_counter_authority: bool
    verifies_base_object_before_release: bool
    requirements: list[str]


def _nonempty_str(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StorageRoleSplitError(f"{where}: expected nonempty string")
    return value


def _strict_bool(value: object, where: str) -> bool:
    if type(value) is not bool:
        raise StorageRoleSplitError(f"{where}: expected boolean")
    return value


def _active_requirements(root: Path) -> frozenset[str]:
    register_path = root / REGISTER
    try:
        text = register_path.read_text(encoding="utf-8")
        document = corpus.from_text(text, REGISTER)
    except (OSError, UnicodeDecodeError, RuntimeError) as error:
        raise StorageRoleSplitError(f"unreadable requirements register: {error}") from error
    return frozenset(read_register(corpus.Corpus(root, [document], {}, [REGISTER])).id_set)


def validate_bytes(data: bytes, active_requirements: frozenset[str]) -> dict[str, Any]:
    """Parse and validate a canonical storage-role-split JSON payload."""
    try:
        parsed = json.loads(data, object_pairs_hook=unique_object)
    except (UnicodeDecodeError, ValueError) as error:
        raise StorageRoleSplitError(f"unreadable JSON: {error}") from error
    if not isinstance(parsed, dict) or set(parsed) != _ROOT_FIELDS:
        raise StorageRoleSplitError("storage role split root must match the closed field set")
    if type(parsed["schema_version"]) is not int or parsed["schema_version"] != 1:
        raise StorageRoleSplitError("storage role split schema_version must be integer 1")
    if parsed["scope"] != "installed-storage-role-split":
        raise StorageRoleSplitError("storage role split scope is invalid")
    if type(parsed["production_admission"]) is not bool or parsed["production_admission"]:
        raise StorageRoleSplitError("storage role split must keep production_admission false")
    raw_roles = parsed["roles"]
    if not isinstance(raw_roles, list) or len(raw_roles) != len(REQUIRED_ROLES):
        raise StorageRoleSplitError("storage role split must declare exactly the three storage roles")

    by_role: dict[str, RoleRecord] = {}
    entries: set[str] = set()
    roots: set[str] = set()
    instances: set[str] = set()
    slots: set[int] = set()

    for idx, raw in enumerate(raw_roles):
        where = f"roles[{idx}]"
        if not isinstance(raw, dict) or set(raw) != _ROLE_FIELDS:
            raise StorageRoleSplitError(f"{where}: role must match the closed field set")
        role = _nonempty_str(raw["role"], f"{where}.role")
        if role not in REQUIRED_ROLES:
            raise StorageRoleSplitError(f"{where}: unknown storage role {role!r}")
        if role in by_role:
            raise StorageRoleSplitError(f"{where}: duplicate storage role {role!r}")
        owner = _nonempty_str(raw["owner"], f"{where}.owner")
        member = _nonempty_str(raw["member"], f"{where}.member")
        instance = _nonempty_str(raw["instance"], f"{where}.instance")
        route = _nonempty_str(raw["route"], f"{where}.route")
        entry = _nonempty_str(raw["entry"], f"{where}.entry")
        root_auth = _nonempty_str(raw["root_authority"], f"{where}.root_authority")
        slot = raw["crypto_slot"]
        if slot is not None and (type(slot) is not int or not 0 <= slot < 4):
            raise StorageRoleSplitError(f"{where}.crypto_slot: expected null or slot 0..3")
        writable_user = _strict_bool(raw["writable_user_data"], f"{where}.writable_user_data")
        publishes_gen = _strict_bool(raw["publishes_generation_root"], f"{where}.publishes_generation_root")
        rot_counter = _strict_bool(raw["rot_counter_authority"], f"{where}.rot_counter_authority")
        verifies_base = _strict_bool(raw["verifies_base_object_before_release"],
                                     f"{where}.verifies_base_object_before_release")
        reqs = raw["requirements"]
        if (not isinstance(reqs, list) or not reqs
                or any(not isinstance(item, str) or REQ_TOKEN_RE.fullmatch(item) is None for item in reqs)
                or len(reqs) != len(set(reqs))):
            raise StorageRoleSplitError(f"{where}.requirements: expected unique requirement tokens")
        unknown_reqs = sorted(item for item in reqs if item not in active_requirements)
        if unknown_reqs:
            raise StorageRoleSplitError(f"{where}.requirements: inactive or unknown IDs: {unknown_reqs}")

        if route != EXPECTED_ROUTES[role]:
            raise StorageRoleSplitError(
                f"{role}: proof route must be {EXPECTED_ROUTES[role]!r}, got {route!r}")
        if not verifies_base:
            raise StorageRoleSplitError(f"{role}: must verify authenticated object before release")

        if entry in entries:
            raise StorageRoleSplitError(f"{role}: entry {entry!r} aliases another storage role")
        if root_auth in roots:
            raise StorageRoleSplitError(f"{role}: root_authority {root_auth!r} aliases another role")
        if instance in instances:
            raise StorageRoleSplitError(f"{role}: instance {instance!r} aliases another role")
        entries.add(entry)
        roots.add(root_auth)
        instances.add(instance)
        if slot is not None:
            if slot in slots:
                raise StorageRoleSplitError(f"{role}: crypto_slot {slot} shared across storage roles")
            slots.add(slot)

        if role == "contained-filesystem":
            if not writable_user or publishes_gen or rot_counter or slot is None:
                raise StorageRoleSplitError(
                    "contained-filesystem must hold writable user-data + dedicated crypto slot, "
                    "never generation-root or RoT counter publication authority")
        elif role == "protected-integrity-reader":
            if writable_user or publishes_gen or rot_counter or slot is None:
                raise StorageRoleSplitError(
                    "protected-integrity-reader must be read-only with dedicated crypto slot "
                    "and no user-data write or generation-root publication authority")
        elif (role == "protected-ab-transactor"
              and (writable_user or not publishes_gen or not rot_counter or slot is not None)):
            raise StorageRoleSplitError(
                "protected-ab-transactor must publish generation roots with RoT counter "
                "authority and stay disjoint from mutable filesystem data and volume slots")

        by_role[role] = {
            "role": role,
            "owner": owner,
            "member": member,
            "instance": instance,
            "route": route,
            "entry": entry,
            "crypto_slot": slot,
            "root_authority": root_auth,
            "writable_user_data": writable_user,
            "publishes_generation_root": publishes_gen,
            "rot_counter_authority": rot_counter,
            "verifies_base_object_before_release": verifies_base,
            "requirements": list(reqs),
        }

    if set(by_role) != REQUIRED_ROLES:
        raise StorageRoleSplitError("storage role split missing required role(s)")

    return {
        "schema_version": 1,
        "scope": "installed-storage-role-split",
        "production_admission": False,
        "declaration_sha256": digest_bytes(data),
        "roles": by_role,
    }


def load(root: Path, relative: str = DECLARATION) -> dict[str, Any]:
    """Load and validate the repository's storage role split against the active register."""
    target = (root / relative).resolve()
    if not target.is_relative_to(root.resolve()):
        raise StorageRoleSplitError(f"declaration escapes checkout: {relative}")
    try:
        data = target.read_bytes()
    except OSError as error:
        raise StorageRoleSplitError(f"cannot read {relative}: {error}") from error
    return validate_bytes(data, _active_requirements(root))
