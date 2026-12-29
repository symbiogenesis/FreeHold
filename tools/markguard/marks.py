# SPDX-License-Identifier: Apache-2.0
"""Classify every tracked file and inspect opening comments without writing source."""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .policy import HOLDER, TAG, Policy, relative

_EXAMPLE = re.compile(
    rf"^\x60{{3}}text\r?\n# {TAG}: ([A-Za-z0-9.+-]+)\r?\n\x60{{3}}\r?$", re.MULTILINE
)
_IDENT = re.compile(rf"{TAG}:\s*([A-Za-z0-9.+-]+)")
_PREFIX = r"(?:#+|\*+|;+|-{2,}|/{2,}!?|/\*+!?|\(\*+|<!--)"
_DECLARATION = re.compile(
    rf"[ \t]*(?:{_PREFIX}[ \t]*)?({TAG}|{HOLDER}):[ \t]*(.*?)[ \t]*(?:\*/|\*\)|-->)?[ \t]*"
)
_IGNORE = re.compile(rf"[ \t]*{_PREFIX}[ \t]*REUSE-Ignore(Start|End)[ \t]*(?:\*/|\*\)|-->)?[ \t]*")
_BREAK = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")


@dataclass
class Marks:
    faults: list[str] = field(default_factory=list)
    rulings: list[str] = field(default_factory=list)
    markable: list[str] = field(default_factory=list)


def opening_fault(
    text: str, path: str, expected: str, styles: Sequence[str], depth: int
) -> str | None:
    """Depth zero means exact first line or the line immediately after a shebang."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    want = tuple(style.format(f"{TAG}: {expected}") for style in styles)
    if not depth:
        first, _, tail = text.partition("\n")
        if first.startswith("#!"):
            first = tail.partition("\n")[0]
        return (
            None
            if first in want
            else f"{path}: expected opening mark {want[0]!r}, found {first[:160]!r}"
        )
    lines = _BREAK.split(text, maxsplit=depth)[:depth]
    if any(line.strip() in want for line in lines):
        return None
    found = _IDENT.search(text)
    if not found:
        return f"{path}: carries no license mark, expected {want[0]!r}"
    line = len(_BREAK.findall(text, 0, found.start())) + 1
    if line > depth:
        return f"{path}: marked at line {line}, expected {want[0]!r} within the first {depth} lines"
    if found[1] != expected:
        return f"{path}: marked `{found[1]}`, expected {expected}"
    return f"{path}: right license in the wrong syntax, expected {want[0]!r}"


def _declarations(policy: Policy, path: str, text: str) -> list[str]:
    if (
        (TAG not in text or (policy.kind(path) in policy.syntax and text.count(TAG) == 1))
        and HOLDER not in text
        and "REUSE-Ignore" not in text
    ):
        return []
    expected = policy.expected(path)
    problems: list[str] = []
    ignored = 0
    for number, line in enumerate(text.splitlines(), 1):
        if "REUSE-Ignore" in line and (marker := _IGNORE.fullmatch(line)):
            if (marker[1] == "Start") == bool(ignored):
                problems.append(f"{path}:{number}: unbalanced REUSE ignore marker")
            ignored = number if marker[1] == "Start" else 0
        elif (
            not ignored
            and (TAG in line or HOLDER in line)
            and (mark := _DECLARATION.fullmatch(line))
        ):
            wanted = expected.license if mark[1] == TAG else expected.copyright
            if wanted and mark[2] != wanted:
                problems.append(
                    f"{path}:{number}: expected {wanted} in SPDX declaration, found {mark[2]!r}"
                )
    if ignored:
        problems.append(f"{path}:{ignored}: unterminated REUSE ignore block")
    return problems


def _read(root: Path, path: str, cache: Mapping[str, str] | None) -> str:
    if cache is not None and path in cache:
        return cache[path].replace("\r\n", "\n").replace("\r", "\n")
    return (root / path).read_text(encoding="utf-8")


def classification(policy: Policy, path: str) -> tuple[str, str]:
    """Return a decision and its controlling key. No implicit fallback exemption."""
    if policy.mode == "reuse" and path.startswith("LICENSES/"):
        return "license-text", path
    for prefix in policy.trees:
        if path.startswith(prefix):
            return "excluded-tree", prefix
    if path in policy.binary:
        return "binary", path
    kind = policy.kind(path)
    if kind in policy.syntax:
        return "marked", kind
    if kind in policy.exempt:
        return "exempt", kind
    return "unknown", kind


def scan_marks(
    root: Path,
    policy: Policy,
    tracked: Iterable[str],
    *,
    cache: Mapping[str, str] | None = None,
    strict: bool = True,
) -> Marks:
    """Collect mark errors separately from classification errors and coverage counts."""
    result = Marks()
    files = sorted(tracked)
    if policy.declaration is not None:
        name = policy.declaration
        try:
            examples = _EXAMPLE.findall(_read(root, name, cache)) if name in files else []
        except (OSError, UnicodeError) as exc:
            result.faults.append(f"{name}: unreadable ({exc})")
        else:
            if examples != [policy.default]:
                result.faults.append(
                    f"{name} must have exactly one fenced SPDX license declaration "
                    f"for {policy.default}"
                )
    used = set()
    for path in files:
        decision, key = classification(policy, relative(path))
        used.add((decision, key))
        if decision == "unknown":
            result.rulings.append(f"{path}: file kind {key!r} has no SPDX comment syntax ruling")
            continue
        if decision == "marked":
            result.markable.append(path)
        elif decision != "exempt" or policy.mode != "reuse":
            continue
        try:
            text = _read(root, path, cache)
        except (OSError, UnicodeError) as exc:
            result.faults.append(f"{path}: unreadable, cannot check SPDX declarations ({exc})")
            continue
        if decision == "marked":
            fault = opening_fault(
                text, path, policy.expected(path).license, policy.syntax[key], policy.depth
            )
            if fault is not None:
                result.faults.append(fault)
                continue
        result.faults.extend(_declarations(policy, path, text))
    if strict:
        for label, rules in (
            ("marked", policy.syntax),
            ("exempt", policy.exempt),
            ("binary", policy.binary),
            ("excluded-tree", policy.trees),
        ):
            result.rulings.extend(
                f"unused {label} ruling for {kind!r}" for kind in rules if (label, kind) not in used
            )
    return result
