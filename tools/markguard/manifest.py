# SPDX-License-Identifier: Apache-2.0
"""Check the root-only closest profile against independent assignment and text pins."""

import hashlib
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .policy import (
    HOLDER,
    MANIFEST,
    TAG,
    Assignment,
    Policy,
    Rule,
    fields,
    pattern,
    strings,
    table,
)


@dataclass
class Coverage:
    faults: list[str] = field(default_factory=list)
    matched: dict[str, Rule] = field(default_factory=dict)
    texts: dict[str, str] = field(default_factory=dict)


def _rules(root: Path, policy: Policy) -> list[Rule]:
    data = tomllib.loads((root / MANIFEST).read_text(encoding="utf-8"))
    fields(data, {"version", "annotations"})
    entries = data.get("annotations")
    if (
        type(data.get("version")) is not int
        or data["version"] != 1
        or not isinstance(entries, list)
        or not entries
    ):
        raise ValueError("expected version 1 and at least one annotation table")
    rules = []
    for number, item in enumerate(entries, 1):
        name = f"annotation {number}"
        entry = table(item, name)
        fields(entry, {"path", "precedence", TAG, HOLDER})
        if entry.get("precedence", "closest") != "closest":
            raise ValueError(f"{name} must have closest precedence")
        raw = entry.get("path")
        paths = strings([raw] if isinstance(raw, str) else raw, f"{name} path")
        notice = entry.get(HOLDER)
        if isinstance(notice, list) and len(notice) == 1:
            notice = notice[0]
        if not isinstance(notice, str) or not notice.strip():
            raise ValueError(f"{name} requires nonempty copyright text for one holder")
        ident = entry.get(TAG)
        if not isinstance(ident, str) or ident not in policy.texts:
            raise ValueError(f"{name} has unsupported SPDX license {ident!r}")
        rules.extend(Rule(path, pattern(path), Assignment(ident, notice)) for path in paths)
    return rules


def _texts(root: Path, policy: Policy, index: set[str], result: Coverage) -> None:
    for ident, digest in sorted(policy.texts.items()):
        path = f"LICENSES/{ident}.txt"
        if path not in index:
            result.faults.append(f"{path}: required license text must be tracked")
            continue
        try:
            text = (root / path).read_text(encoding="utf-8")
            if not text.strip():
                result.faults.append(f"{path}: required license text is empty")
            elif hashlib.sha256(text.encode()).hexdigest() != digest:
                result.faults.append(f"{path}: license text differs from the reviewed SHA-256")
            else:
                result.texts[ident] = text
            if (
                policy.mirror is not None
                and ident == policy.default
                and (
                    policy.mirror not in index
                    or (root / policy.mirror).read_bytes() != (root / path).read_bytes()
                )
            ):
                result.faults.append(
                    f"{policy.mirror}: expected a tracked byte-for-byte copy of {path}"
                )
        except (OSError, UnicodeError) as exc:
            result.faults.append(f"{path}: cannot verify license text ({exc})")


def scan_manifest(
    root: Path,
    policy: Policy,
    tracked: Iterable[str],
    *,
    indexed: Iterable[str] | None = None,
    strict: bool = True,
) -> Coverage:
    """Resolve the last matching annotation and compare both fields to local expectations."""
    result = Coverage()
    if policy.mode != "reuse":
        raise ValueError("manifest checks require a REUSE policy")
    files = sorted(tracked)
    index = set(files if indexed is None else indexed)
    if MANIFEST not in index:
        result.faults.append(f"{MANIFEST}: the root license manifest must be tracked")
        return result
    try:
        rules = _rules(root, policy)
    except (OSError, ValueError) as exc:
        result.faults.append(f"{MANIFEST}: {exc}")
        return result

    licenses = {f"LICENSES/{ident}.txt" for ident in policy.texts}
    used = set()
    overrides = set()
    for path in files:
        if path.startswith("LICENSES/"):
            if path not in licenses:
                result.faults.append(
                    f"{path}: license text is outside the repository license policy"
                )
            continue
        if (
            (PurePosixPath(path).name == MANIFEST and path != MANIFEST)
            or path.endswith(".license")
            or path.startswith(".reuse/")
        ):
            result.faults.append(f"{path}: license annotations belong in the root {MANIFEST}")
            continue
        expected = policy.expected(path)
        override = next(
            (r for r in reversed(policy.assignments) if r.matcher.fullmatch(path)), None
        )
        if override:
            overrides.add(override)
        matched = next((r for r in reversed(rules) if r.matcher.fullmatch(path)), None)
        if not matched:
            result.faults.append(f"{path}: no copyright and license assignment in {MANIFEST}")
            continue
        result.matched[path] = matched
        used.add(matched)
        if matched.value.license != expected.license:
            result.faults.append(
                f"{path}: expected {expected.license} in {MANIFEST}, found {matched.value.license}"
            )
        if matched.value.copyright != expected.copyright:
            result.faults.append(
                f"{path}: expected copyright {expected.copyright!r} in {MANIFEST}, "
                f"found {matched.value.copyright!r}"
            )
    if strict:
        for reserved in policy.assignments:
            if reserved.allow_empty and not any(reserved.matcher.fullmatch(p) for p in files):
                pair = Rule(reserved.path, reserved.matcher, reserved.value)
                if pair in rules:
                    overrides.add(reserved)
                    used.add(pair)
        if len(set(rules)) != len(rules):
            result.faults.append(f"{MANIFEST}: duplicate path assignment")
        if len(set(policy.assignments)) != len(policy.assignments):
            result.faults.append("duplicate policy assignment")
        result.faults.extend(
            f"{MANIFEST}: unused annotation path {r.path!r}" for r in rules if r not in used
        )
        result.faults.extend(
            f"unused policy assignment {r.path!r}" for r in policy.assignments if r not in overrides
        )
    _texts(root, policy, index, result)
    return result
