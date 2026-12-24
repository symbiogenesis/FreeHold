# SPDX-License-Identifier: Apache-2.0
"""Normalize and adjudicate commit traces (`--trace-commit`) and verbose oracle traces (`-v`).

The [commit-trace schema](../../docs/assurance/differential-corpus.md#4-the-commit-trace-schema-version-1)
defines the records. The [corpus manifest](../../corpus/manifest.json) records the measured digests.
"""

import hashlib
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Final

# Records from the [commit-trace emitter](../../model/c_emulator/riscv_callbacks_commit.cpp).
#   I <order> <pc> <insn>            retired instruction
#   X <reg> <tag> <value>            merged register write
#   S <scr> <tag> <value>            special capability register write
#   C <csr> <value>                  CSR write
#   R <addr> <width> <tag> <value>   memory read
#   W <addr> <width> <tag> <value>   memory write
#   T <interrupt> <cause>            trap
_REGISTER_FIELDS: Final = (r"\d+", "[01]", "[0-9A-F]{16}")
_MEMORY_FIELDS: Final = ("[0-9A-F]+", r"\d+", "[01]", "[0-9A-F]+")
_FIELDS: Final = {
    "I": (r"\d+", "[0-9A-F]{16}", "[0-9A-F]{8}"),
    "X": _REGISTER_FIELDS,
    "S": _REGISTER_FIELDS,
    "C": ("[0-9A-F]{3}", "[0-9A-F]{16}"),
    "R": _MEMORY_FIELDS,
    "W": _MEMORY_FIELDS,
    "T": ("[01]", r"\d+"),
}
_RECORDS: Final = {kind: " ".join((kind, *fields)) for kind, fields in _FIELDS.items()}
COMMIT_RE = re.compile(r"^(?:" + "|".join(_RECORDS.values()) + r")$")
_RE_BY_KIND: Final = {kind: re.compile(f"^{record}$") for kind, record in _RECORDS.items()}
_PARSE_BY_KIND: Final = {
    kind: re.compile(f"^{kind} " + " ".join(f"({field})" for field in fields) + "$")
    for kind, fields in _FIELDS.items()
}
_FLUSH_BATCH: Final = 4096

# Strip the retire sequence number (`I <order> `) before comparing or hashing traces.
ORDER_RE = re.compile(r"^I \d+ ")
_SEPARATOR = "\n"


def normalize_record(raw: str) -> str | None:
    """Normalize one commit record, or return None for other output."""
    line = raw.rstrip()
    if not line:
        return None
    pattern = _RE_BY_KIND.get(line[0])
    if pattern is None or pattern.match(line) is None:
        return None
    if line.startswith("I "):
        return "I " + line[line.index(" ", 2) + 1:]
    return line


def parse_commit_line(
    raw: str, *, strip_leading: bool = False
) -> tuple[str, int | None, tuple[int, ...], str] | None:
    """Validate and parse one raw commit-trace line in a single pass.

    Returns `(kind, order_or_none, fields, normalized_record)` or `None` for non-commit lines.
    """
    line = raw.strip() if strip_leading else raw.rstrip()
    if not line:
        return None
    kind = line[0]
    pattern = _PARSE_BY_KIND.get(kind)
    if pattern is None:
        return None
    match = pattern.match(line)
    if match is None:
        return None
    if kind == "I":
        order_s, pc_s, insn_s = match.group(1, 2, 3)
        return "I", int(order_s), (int(pc_s, 16), int(insn_s, 16)), f"I {pc_s} {insn_s}"
    if kind in ("X", "S"):
        a, b, c = match.group(1, 2, 3)
        return kind, None, (int(a), int(b), int(c, 16)), line
    if kind == "C":
        a, b = match.group(1, 2)
        return "C", None, (int(a, 16), int(b, 16)), line
    if kind in ("R", "W"):
        a, b, c, d = match.group(1, 2, 3, 4)
        return kind, None, (int(a, 16), int(b), int(c), int(d, 16)), line
    a, b = match.group(1, 2)
    return "T", None, (int(a), int(b)), line


def iter_commit(lines: Iterable[str]) -> Iterator[str]:
    """Yield valid commit-trace records with retire sequence numbers stripped."""
    for record in map(normalize_record, lines):
        if record is not None:
            yield record


def normalize_commit(lines: Iterable[str]) -> list[str]:
    """Collect normalized commit records for callers that need a materialized trace."""
    return list(iter_commit(lines))


def instruction_groups(records: Iterable[str]) -> Iterator[list[str]]:
    """Yield each normalized instruction and the effects it produced."""
    group: list[str] = []
    for record in records:
        if record.startswith("I "):
            if group:
                yield group
            group = [record]
        elif group:
            group.append(record)
        else:
            raise ValueError(f"a golden view opens with an effect and no instruction: {record!r}")
    if group:
        yield group


class CommitDigest:
    """Count and hash normalized records, with newlines only between records."""

    def __init__(self, records: Sequence[str] = ()) -> None:
        self._sha256 = hashlib.sha256(_SEPARATOR.join(records).encode())
        self._hashed = len(records)
        self._buf: list[str] = []
        self.records = self._hashed

    def _flush(self) -> None:
        if not self._buf:
            return
        prefix = _SEPARATOR if self._hashed else ""
        self._sha256.update((prefix + _SEPARATOR.join(self._buf)).encode())
        self._hashed += len(self._buf)
        self._buf.clear()

    def add(self, record: str) -> None:
        self._buf.append(record)
        self.records += 1
        if len(self._buf) >= _FLUSH_BATCH:
            self._flush()

    def hexdigest(self) -> str:
        self._flush()
        return self._sha256.hexdigest()

    def short_digest(self) -> str:
        return self.hexdigest()[:16]


def commit_digest(lines: Iterable[str]) -> CommitDigest:
    """Fingerprint raw emulator output without retaining normalized records."""
    result = CommitDigest()
    for record in iter_commit(lines):
        result.add(record)
    return result


def digest(records: list[str]) -> str:
    """Return the first 16 hex digits of the SHA-256 over newline-joined `records`."""
    return CommitDigest(records).short_digest()


# Verbose (`-v`) trace normalization between the curated C++ emulator and the upstream C oracle.
RETIRE_RE = re.compile(r"^\[\d+\](?: \[\w+\])?: 0x([0-9A-Fa-f]+) \(0x([0-9A-Fa-f]+)\)")

XWRITE_RE = {
    "curated": re.compile(r"^x(\d+) <- t:\d+ 0x([0-9A-Fa-f]+)\s*$"),
    "oracle": re.compile(r"^x(\d+) <-\s+t:\d+ .*\baddress:0x([0-9A-Fa-f]+)\b"),
}

MEMREAD_RE = re.compile(r"^mem\[R,0x([0-9A-Fa-f]+)\] -> (?:t:\d+ )?0x([0-9A-Fa-f]+)\s*$")

DIALECTS = tuple(XWRITE_RE)


def normalize(lines: list[str], dialect: str) -> list[str]:
    xwrite = XWRITE_RE[dialect]
    records: list[str] = []
    for raw in lines:
        line = raw.rstrip("\n")
        m = RETIRE_RE.match(line)
        if m:
            records.append(f"I {int(m.group(1), 16):016X} {int(m.group(2), 16):08X}")
            continue
        m = xwrite.match(line)
        if m:
            records.append(f"X {int(m.group(1)):2d} {int(m.group(2), 16):016X}")
            continue
        m = MEMREAD_RE.match(line)
        if m:
            records.append(f"R {int(m.group(1), 16):016X} {m.group(2).upper()}")
    return records


def _first_retire_pc(records: list[str]) -> int | None:
    for record in records:
        if record.startswith("I "):
            return int(record.split()[1], 16)
    return None


def _align(records: list[str], first_pc: int) -> list[str]:
    """Drop records before the first instruction retired at `first_pc`."""
    for i, record in enumerate(records):
        if record.startswith("I ") and int(record.split()[1], 16) == first_pc:
            return records[i:]
    return []


@dataclass(frozen=True)
class Verdict:
    """Adjudication result comparing two normalized trace streams."""

    prefix: int = 0
    compared: int = 0
    divergence: tuple[str, str] | None = None
    error: str | None = None
    agreed: tuple[str, ...] = ()          # records immediately preceding a divergence

    @property
    def ok(self) -> bool:
        return self.error is None and self.divergence is None

    def line(self) -> str:
        if bool(self.error):
            return self.error
        if self.divergence:
            return f"prefix {self.prefix} of {self.compared} compared"
        return f"agreed over {self.compared} records"


def adjudicate(curated: list[str], oracle: list[str], context: int = 4) -> Verdict:
    """Align `oracle` to `curated`'s first retired PC and compare records up to the shorter stream."""
    start = _first_retire_pc(curated)
    if start is None:
        return Verdict(error="no retire records in the curated trace")
    aligned = _align(oracle, start)
    if not aligned:
        return Verdict(error="the oracle never reaches the curated model's first PC "
                             f"0x{start:016X}")

    compared = min(len(curated), len(aligned))
    for i in range(compared):
        if curated[i] != aligned[i]:
            return Verdict(prefix=i, compared=compared,
                           divergence=(curated[i], aligned[i]),
                           agreed=tuple(curated[max(0, i - context):i]))
    return Verdict(prefix=compared, compared=compared)


def adjudicate_complete(reference: list[str], candidate: list[str], context: int = 4) -> Verdict:
    """Compare same-run projections, including any leading or trailing records."""
    if _first_retire_pc(reference) is None:
        return Verdict(error="no retire records in the reference trace")
    compared = min(len(reference), len(candidate))
    for i in range(compared):
        if reference[i] != candidate[i]:
            return Verdict(prefix=i, compared=compared,
                           divergence=(reference[i], candidate[i]),
                           agreed=tuple(reference[max(0, i - context):i]))
    if len(reference) != len(candidate):
        return Verdict(prefix=compared, compared=compared,
                       error=f"incomplete traces: {len(reference)} reference records, "
                             f"{len(candidate)} candidate records")
    return Verdict(prefix=compared, compared=compared)
