# SPDX-License-Identifier: Apache-2.0
"""Check a composition memory binding and project its devicetree node."""

import json
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from typing import NotRequired, TypedDict, cast

from vos import config
from vos.jsonutil import unique_object
from vos.schema import validate

SCHEMA = Path("interfaces/island-binding.schema.json")
CONFIGURATION = Path("model/config/verifiedos.json")
GRANULE_BYTES = 8


class _Island(TypedDict):
    id: str
    assurance: str


class _Macro(TypedDict):
    id: str
    tier: str
    memory_class: str


class _Range(TypedDict):
    base: int
    size: int


class _Bank(TypedDict):
    id: str
    macro: str
    island: str
    ranges: list[_Range]


class _DomainExtent(_Range):
    domain: str
    island: str


class _Binding(TypedDict):
    schema_version: int
    islands: list[_Island]
    tiers: list[str]
    macros: list[_Macro]
    banks: list[_Bank]
    domain_extents: NotRequired[list[_DomainExtent]]


def _unique_by_id[T: (_Island, _Macro, _Bank)](rows: list[T], kind: str) -> dict[str, T]:
    result: dict[str, T] = {}
    for row in rows:
        name = row["id"]
        if name in result:
            raise ValueError(f"duplicate {kind} id: {name}")
        result[name] = row
    return result


def _check_placement(extents: list[_DomainExtent], islands: dict[str, _Island],
                     coverage: dict[str, list[tuple[int, int]]]) -> None:
    placed: list[tuple[int, int, str]] = []
    high_assurance_domains: dict[str, str] = {}
    for extent in extents:
        domain, island = extent["domain"], extent["island"]
        if island not in islands:
            raise ValueError(f"domain {domain} names unknown island: {island}")
        if (islands[island]["assurance"] == "high"
                and high_assurance_domains.setdefault(island, domain) != domain):
            raise ValueError(f"high-assurance island {island} holds multiple domains")
        base, end = extent["base"], extent["base"] + extent["size"]
        lo = base - base % GRANULE_BYTES
        hi = end + (-end % GRANULE_BYTES)
        ranges = coverage.get(island, [])
        index = bisect_right(ranges, lo, key=lambda span: span[0]) - 1
        if index < 0 or hi > ranges[index][1]:
            raise ValueError(f"domain {domain} granule is outside island {island}")
        placed.append((lo, hi, domain))

    # Within one domain the placement checker owns overlapping live ranges.
    # Here any shared granule across different domains is a refusal.
    previous_end = 0
    previous_domain = ""
    for lo, hi, domain in sorted(placed):
        if lo < previous_end and domain != previous_domain:
            raise ValueError(f"domains {previous_domain} and {domain} share a granule")
        if hi > previous_end:
            previous_end, previous_domain = hi, domain


def _check_binding(binding: _Binding, address_space: int) -> None:
    islands = _unique_by_id(binding["islands"], "island")
    tiers = set(binding["tiers"])
    if len(tiers) != len(binding["tiers"]):
        raise ValueError("duplicate tier id")
    macros = _unique_by_id(binding["macros"], "macro")
    banks = _unique_by_id(binding["banks"], "bank")

    if {macro["tier"] for macro in macros.values()} != tiers:
        raise ValueError("tiers and macro references must name the same tiers")
    macro_owners: dict[str, set[str]] = defaultdict(set)
    ranges: list[tuple[int, int, str, str]] = []
    for name, bank in banks.items():
        macro, island = bank["macro"], bank["island"]
        if macro not in macros:
            raise ValueError(f"bank {name} names unknown macro: {macro}")
        if island not in islands:
            raise ValueError(f"bank {name} names unknown island: {island}")
        macro_owners[macro].add(island)
        for span in bank["ranges"]:
            lo, size = span["base"], span["size"]
            hi = lo + size
            if hi > address_space:
                raise ValueError(f"bank {name} range exceeds the physical address space")
            ranges.append((lo, hi, island, name))
    if macro_owners.keys() != macros.keys():
        raise ValueError("every macro must contain a bank")
    for macro, owners in macro_owners.items():
        if len(owners) > 1 and any(islands[owner]["assurance"] == "high" for owner in owners):
            raise ValueError(f"high-assurance island shares macro: {macro}")

    coverage: dict[str, list[tuple[int, int]]] = defaultdict(list)
    end = 0
    for lo, hi, island, bank in sorted(ranges):
        if lo < end:
            raise ValueError(f"overlapping physical bank range: {bank}")
        spans = coverage[island]
        if spans and spans[-1][1] == lo:
            spans[-1] = (spans[-1][0], hi)
        else:
            spans.append((lo, hi))
        end = hi
    _check_placement(binding.get("domain_extents", []), islands, coverage)
    # Adjacent ranges within an island can meet inside a granule. Its complete
    # physical coverage still starts and ends on granule boundaries.
    for island, spans in coverage.items():
        if any(lo % GRANULE_BYTES or hi % GRANULE_BYTES for lo, hi in spans):
            raise ValueError(f"island {island} has a split capability granule")


def _string_property(name: str, value: str) -> str:
    return f'      verifiedos,{name} = "{value}";'


def _ranges_property(bank: _Bank) -> str:
    def cells(number: int) -> str:
        return f"0x{number >> 32:08x} 0x{number & 0xffffffff:08x}"

    ordered = sorted(bank["ranges"], key=lambda span: span["base"])
    rows = [f"<{cells(span['base'])} {cells(span['size'])}>" for span in ordered]
    return f"      verifiedos,bank-ranges = {', '.join(rows)};"


def _node(binding: _Binding) -> list[str]:
    lines = ["  memory-island-binding {", f"    verifiedos,schema-version = <{binding['schema_version']}>;"]
    for row in sorted(binding["islands"], key=lambda entry: entry["id"]):
        lines.extend((f"    island-{row['id']} {{", _string_property("assurance", row["assurance"]), "    };"))
    for tier in sorted(binding["tiers"]):
        lines.append(f"    tier-{tier} {{}};")
    for row in sorted(binding["macros"], key=lambda entry: entry["id"]):
        lines.extend((f"    macro-{row['id']} {{", _string_property("tier", row["tier"]),
                      _string_property("memory-class", row["memory_class"]), "    };"))
    for row in sorted(binding["banks"], key=lambda entry: entry["id"]):
        lines.extend((f"    bank-{row['id']} {{", _string_property("macro", row["macro"]),
                      _string_property("island", row["island"]), _ranges_property(row), "    };"))
    lines.append("  };")
    return lines


def project(root: Path, raw: bytes, *, standalone: bool = False) -> bytes:
    """Project the checked binding as a DT node or a complete standalone DTS."""
    source: object = json.loads(raw, object_pairs_hook=unique_object)
    validate(root / SCHEMA, source)
    width = config.integer(root / CONFIGURATION, "memory", "physaddr_bits")
    if width is None or not 13 <= width <= 64:
        raise ValueError(f"{CONFIGURATION}: missing or invalid memory.physaddr_bits")
    binding = cast("_Binding", source)
    _check_binding(binding, 1 << width)
    lines = _node(binding)
    if standalone:
        lines = ["/dts-v1/;", "", "/ {", *lines, "};"]
    return ("\n".join(lines) + "\n").encode("ascii")
