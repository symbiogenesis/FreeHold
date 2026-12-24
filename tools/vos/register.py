# SPDX-License-Identifier: Apache-2.0
"""Parse [docs/requirements-register.md](../../docs/requirements-register.md) and counted companion tables."""

import re
from dataclasses import dataclass, field

from . import requirement_ids
from .corpus import Corpus

REGISTER = "docs/requirements-register.md"
CROWN_JEWELS = "docs/assurance/crown-jewels.md"
ABSENCE_CONTRACT = "docs/hardware/absence-contract.md"
ISA_PROFILE = "docs/hardware/isa-profile.md"
COVERAGE_MATRIX = "docs/assurance/coverage-matrix.md"

REQ_ID_PATTERN = requirement_ids.REQ_ID_PATTERN
REQ_TOKEN_RE = requirement_ids.REQ_TOKEN_RE
CJ_ID_PATTERN = r"CJ-[A-Z][A-Z-]*"
CJ_TOKEN_RE = re.compile(rf"(?<![\w-]){CJ_ID_PATTERN}(?![\w-])")
CJ_ROW_RE = re.compile(rf"^\| `({CJ_ID_PATTERN})` \|")

_SECTION_RE = re.compile(r"^## §(\d+)")
_SUBSECTION_RE = re.compile(r"^### (\d+\.\d+) ")
_ENTRY_RE = re.compile(rf"^\*\*({REQ_ID_PATTERN})\*\* (?:IS|MUST NOT|MUST)")
_CONFER_RE = re.compile(r"^· (Fail-closed|RoT-fresh):")


@dataclass
class Register:
    """Parsed requirement entries, section counts, conferrals, and traces."""

    ids: list[str] = field(default_factory=list)
    id_set: set[str] = field(default_factory=set)
    cj_targets: list[str] = field(default_factory=list)
    subsection: dict[str, str | None] = field(default_factory=dict)   # id -> "15.4"
    body: dict[str, str] = field(default_factory=dict)                # id -> entry line
    entry_lines: dict[str, list[int]] = field(default_factory=dict)   # id -> source line indices
    trace_of: dict[str, str] = field(default_factory=dict)            # id -> · Trace: line
    per_section: dict[str, int] = field(default_factory=dict)         # section -> entry count
    confers: dict[str, dict[str, str]] = field(default_factory=dict)  # kind -> (id -> line)
    criterion_counts: dict[str, int] = field(default_factory=dict)    # id -> nonempty criterion count
    accept_text: dict[str, str] = field(default_factory=dict)         # id -> joined accept lines
    entries_with_late_criteria: list[str] = field(default_factory=list)


def read_register(corpus: Corpus) -> Register:
    """Parse `docs/requirements-register.md` in a single pass."""
    requirements = Register()
    section = subsection = open_entry_id = last_entry_id = None
    saw_conferral_or_trace = False

    document = corpus.by_name[REGISTER]
    for line_index, line in enumerate(document.lines):
        if not line or document.fenced[line_index]:
            continue
        lead = line[0]

        if lead == "#":
            m = _SECTION_RE.match(line)
            if m:
                section, subsection = m.group(1), None
                requirements.per_section.setdefault(section, 0)
                continue
            m = _SUBSECTION_RE.match(line)
            if m:
                subsection = m.group(1)

        elif lead == "*":
            m = _ENTRY_RE.match(line)
            if m:
                open_entry_id = last_entry_id = m.group(1)
                saw_conferral_or_trace = False
                requirements.ids.append(open_entry_id)
                requirements.subsection[open_entry_id] = subsection
                requirements.body[open_entry_id] = line
                requirements.entry_lines[open_entry_id] = [line_index]
                requirements.criterion_counts[open_entry_id] = 0
                requirements.accept_text[open_entry_id] = ""
                if bool(section):
                    requirements.per_section[section] += 1

        elif lead == "·":
            if bool(last_entry_id) and line.startswith("· Accept:"):
                # Keep the last entry ID after its trace closes the entry so a late
                # acceptance criterion still counts as an ordering error.
                if line.removeprefix("· Accept:").strip():
                    requirements.criterion_counts[last_entry_id] += 1
                requirements.entry_lines[last_entry_id].append(line_index)
                requirements.accept_text[last_entry_id] += " " + line
                if saw_conferral_or_trace:
                    requirements.entries_with_late_criteria.append(last_entry_id)
            elif bool(open_entry_id):
                m = _CONFER_RE.match(line)
                if m:
                    requirements.confers.setdefault(m.group(1), {})[open_entry_id] = line
                    requirements.entry_lines[open_entry_id].append(line_index)
                    saw_conferral_or_trace = True
                elif line.startswith("· Trace:"):
                    requirements.trace_of[open_entry_id] = line
                    requirements.entry_lines[open_entry_id].append(line_index)
                    open_entry_id = None
                    saw_conferral_or_trace = True

        elif lead == "|":
            m = CJ_ROW_RE.match(line)
            if m:
                requirements.cj_targets.append(m.group(1))

    requirements.id_set = set(requirements.ids)
    return requirements


def cj_status(row: str) -> str:
    return row.split("|")[-2].strip()


def cj_class(row: str) -> str | None:
    """Classify a crown-jewel status cell into `unauthored`, `partial`, `authored`, or `None`."""
    status = cj_status(row).lower()
    if status.startswith("not authored"):
        return "unauthored"
    if status.startswith("partial"):
        return "partial"
    if "authored" in status:
        return "authored"
    return None


@dataclass
class Artifacts:
    """Counted tables from crown jewels, absence contract, ISA profile, and coverage matrix."""

    cj_lines: list[str] = field(default_factory=list)
    cj_rows: list[str] = field(default_factory=list)
    absence_ids: list[str] = field(default_factory=list)
    csr_rows: dict[str, list[str]] = field(default_factory=dict)
    exclusion_rows: list[str] = field(default_factory=list)
    coverage_boundaries: list[str] = field(default_factory=list)
    coverage_properties: list[str] = field(default_factory=list)
    coverage_cells: dict[str, str] = field(default_factory=dict)
    duplicate_cell_findings: list[str] = field(default_factory=list)


_ABSENCE_RE = re.compile(r"^\| \*\*(A-\d+[a-z]?)\*\*")
_CSR_SECTION_RE = re.compile(r"^### (5\.\d) ")
_EXCLUSION_SECTION_RE = re.compile(r"^## 6\. ")
_TABLE_RULE_RE = re.compile(r"^\|[\s\-:|]+\|$")
_CM_CELL_RE = re.compile(r"^\| `(B-\d\d)` \| `(P-\d)` \|")
_CM_BOUND_RE = re.compile(r"^\| `(B-\d\d)` \| [^`|]")
_CM_PROP_RE = re.compile(r"^\| `(P-\d)` \| [^`|]")


def read_artifacts(corpus: Corpus) -> Artifacts:
    artifacts = Artifacts()

    cj = corpus.get(CROWN_JEWELS)
    if cj:
        artifacts.cj_lines = list(cj.unfenced_lines())
        artifacts.cj_rows = [line for line in artifacts.cj_lines if re.match(r"^\| \d+ \|", line)]

    absence = corpus.get(ABSENCE_CONTRACT)
    if absence:
        artifacts.absence_ids = [m.group(1) for _, m in absence.unfenced("A-", _ABSENCE_RE)]

    # Collect CSR bank rows per §5.n table and §6 exclusion rows from `isa-profile.md`.
    profile = corpus.get(ISA_PROFILE)
    if profile:
        csr_section = None
        in_exclusions = False
        for line in profile.unfenced_lines():
            m = _CSR_SECTION_RE.match(line)
            if m:
                csr_section = m.group(1)
                artifacts.csr_rows[csr_section] = []
            elif line.startswith("#"):
                csr_section = None
                in_exclusions = bool(_EXCLUSION_SECTION_RE.match(line))
            elif bool(csr_section) and line.startswith("| `"):
                artifacts.csr_rows[csr_section].append(line)
            elif (in_exclusions and line.startswith("|")
                  and not _TABLE_RULE_RE.match(line)
                  and not line.startswith("| Excluded ")):
                artifacts.exclusion_rows.append(line)

    matrix = corpus.get(COVERAGE_MATRIX)
    if matrix:
        for line in matrix.unfenced_lines():
            cell = _CM_CELL_RE.match(line)
            if cell:
                pair = f"{cell.group(1)} by {cell.group(2)}"
                if pair in artifacts.coverage_cells:
                    artifacts.duplicate_cell_findings.append(f"{pair} has more than one cell")
                artifacts.coverage_cells[pair] = line
                continue
            boundary_match = _CM_BOUND_RE.match(line)
            if boundary_match:
                artifacts.coverage_boundaries.append(boundary_match.group(1))
                continue
            property_match = _CM_PROP_RE.match(line)
            if property_match:
                artifacts.coverage_properties.append(property_match.group(1))

    return artifacts
