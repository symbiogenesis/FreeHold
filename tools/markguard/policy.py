# SPDX-License-Identifier: Apache-2.0
"""Parse independent repository expectations and the supported REUSE path grammar."""

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

POLICY = "licensing.toml"
MANIFEST = "REUSE.toml"
TAG = "SPDX-License-" + "Identifier"
HOLDER = "SPDX-FileCopyrightText"
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*")


class PolicyError(ValueError):
    """The policy file does not conform to the selected profile."""


def string(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.splitlines()) != 1:
        raise PolicyError(f"expected a nonempty string for {name}")
    if value.strip() != value:
        raise PolicyError(f"unexpected outer whitespace in {name}")
    return value


def table(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise PolicyError(f"expected a table for {name}")
    return {string(key, name): val for key, val in value.items()}


def fields(data: Mapping[str, object], allowed: set[str]) -> None:
    unknown = sorted(data.keys() - allowed)
    if unknown:
        raise PolicyError(f"unsupported fields {unknown}")


def strings(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PolicyError(f"expected a nonempty list for {name}")
    values = tuple(string(item, name) for item in value)
    if len(set(values)) != len(values):
        raise PolicyError(f"duplicate value in {name}")
    return values


def _mapping(data: Mapping[str, object], key: str) -> dict[str, str]:
    return {k: string(v, key) for k, v in table(data.get(key, {}), key).items()}


def relative(name: str) -> str:
    if (
        any(c in name for c in "\\:\0")
        or any(part in {"", ".", ".."} for part in name.split("/"))
        or any(ord(c) < 32 for c in name)
    ):
        raise PolicyError(f"not a portable repository path: {name!r}")
    return name


def pattern(path: str) -> re.Pattern[str]:
    """Match complete components including dotfiles, with zero or more levels for **/."""
    parts = relative(path).split("/")
    if any(c in path for c in "?[]") or any("**" in part and part != "**" for part in parts):
        raise PolicyError(f"unsupported annotation path {path!r}")
    regex = ""
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if part == "**":
            regex += r".+" if last else r"(?:[^/]+/)*"
        else:
            regex += r"[^/]*".join(re.escape(piece) for piece in part.split("*"))
            if not last:
                regex += "/"
    return re.compile(regex)


@dataclass(frozen=True)
class Assignment:
    license: str
    copyright: str


@dataclass(frozen=True)
class Rule:
    path: str
    matcher: re.Pattern[str]
    value: Assignment
    allow_empty: bool = False


@dataclass(frozen=True)
class Policy:
    mode: str
    default: str
    depth: int
    declaration: str | None
    syntax: Mapping[str, tuple[str, ...]]
    exempt: Mapping[str, str]
    trees: Mapping[str, str]
    binary: Mapping[str, str]
    copyright: str
    assignments: tuple[Rule, ...]
    texts: Mapping[str, str]
    mirror: str | None

    def expected(self, path: str) -> Assignment:
        for rule in reversed(self.assignments):
            if rule.matcher.fullmatch(path):
                return rule.value
        return Assignment(self.default, self.copyright)

    def kind(self, path: str) -> str:
        name = PurePosixPath(path).name
        return name if name in self.syntax or name in self.exempt else kind_of(path)


def kind_of(path: str) -> str:
    p = PurePosixPath(path)
    if p.name.endswith(".json.archive.gz"):
        return ".json.archive.gz"
    if p.suffix == ".in":
        return "".join(p.suffixes[-2:])
    return p.suffix or p.name


def _assignments(
    data: Mapping[str, object], copyright_text: str, texts: Mapping[str, str]
) -> tuple[Rule, ...]:
    entries = data.get("assignments", [])
    if not isinstance(entries, list):
        raise PolicyError("assignments must be an array of tables")
    rules = []
    for item in entries:
        assignment = table(item, "assignments")
        fields(assignment, {"path", "license", "copyright", "allow_empty"})
        path = string(assignment.get("path"), "path")
        ident = string(assignment.get("license"), "license")
        notice = string(assignment.get("copyright", copyright_text), "copyright")
        if ident not in texts:
            raise PolicyError(f"no reviewed license text for {ident}")
        allowed = assignment.get("allow_empty", False)
        if type(allowed) is not bool:
            raise PolicyError("allow_empty must be a boolean")
        rules.append(Rule(path, pattern(path), Assignment(ident, notice), allowed))
    return tuple(rules)


def load(root: Path) -> Policy:
    """Reject malformed and unrecognized settings, including exceptions in the wrong mode."""
    data = tomllib.loads((root / POLICY).read_text(encoding="utf-8"))
    mode = string(data.get("mode"), "mode")
    if (
        type(data.get("version")) is not int
        or data["version"] != 1
        or mode not in {"reuse", "marks"}
    ):
        raise PolicyError("expected version 1 and mode reuse or marks")
    common = {"version", "mode", "default", "syntax", "exempt", "declaration"}
    reuse = {"copyright", "texts", "binary", "assignments", "mirror"}
    fields(data, common | (reuse if mode == "reuse" else {"depth", "trees"}))
    ident = string(data.get("default"), "default")
    if not _ID.fullmatch(ident):
        raise PolicyError("expected a single default license identifier")
    depth = data.get("depth", 0)
    if type(depth) is not int or depth < 0:
        raise PolicyError("depth must be a nonnegative integer")
    declaration = (
        relative(string(data["declaration"], "declaration")) if "declaration" in data else None
    )
    syntax = {k: strings(v, k) for k, v in table(data.get("syntax"), "syntax").items()}
    exempt = _mapping(data, "exempt")
    if not syntax or syntax.keys() & exempt.keys():
        raise PolicyError("expected comment syntaxes disjoint from exemptions")
    for kind in (*syntax, *exempt):
        if "/" in relative(kind) or "*" in kind:
            raise PolicyError(f"expected a literal filename or suffix for {kind!r}")
    for styles in syntax.values():
        for style in styles:
            if (
                style.count("{}") != 1
                or any(c in style.replace("{}", "") for c in "{}")
                or style == "{}"
            ):
                raise PolicyError(f"invalid comment template {style!r}")
    trees = _mapping(data, "trees")
    for prefix in trees:
        if not prefix.endswith("/") or "*" in relative(prefix[:-1]):
            raise PolicyError("tree exclusions need a literal path with a trailing slash")
    binary = _mapping(data, "binary")
    for path in binary:
        if "*" in relative(path):
            raise PolicyError("binary exclusions must name exact files")
    mirror = relative(string(data["mirror"], "mirror")) if "mirror" in data else None
    texts = _mapping(data, "texts")
    notice = ""
    if mode == "reuse":
        notice = string(data.get("copyright"), "copyright")
        if ident not in texts or any(
            not _ID.fullmatch(key) or not re.fullmatch("[0-9a-f]{64}", digest)
            for key, digest in texts.items()
        ):
            raise PolicyError("expected a reviewed SHA-256 for each license text")
    assignments = _assignments(data, notice, texts)
    if texts and set(texts) != {ident, *(rule.value.license for rule in assignments)}:
        raise PolicyError("license texts must match the policy's license identifiers")
    return Policy(
        mode,
        ident,
        depth,
        declaration,
        syntax,
        exempt,
        trees,
        binary,
        notice,
        assignments,
        texts,
        mirror,
    )
