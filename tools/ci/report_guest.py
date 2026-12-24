# SPDX-License-Identifier: Apache-2.0
"""Retain guest receipts and render diagnostics without deciding gate verdicts."""

import html
import json
import math
import os
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from vos import receipts  # noqa: E402  (standalone reporting needs no locked environment)

# Each lane's workflow step ids, in execution order. The proofs lane's `reading` runs
# only when a dispatch names a reading base, and is skipped otherwise.
LANES: dict[str, tuple[str, ...]] = {
    "model": ("bootstrap", "adapter", "evidence", "native-controls"),
    "rtl": ("bootstrap", "bundle", "lint", "widthcheck", "crosscheck", "framesim"),
    "proofs": ("bootstrap", "proofs", "reading"),
}
# The lanes that run Sail over a restored memo, the model lane's build and the rtl
# lane's bundle, and so state how that memo started.
SAIL_LANES: tuple[str, ...] = ("model", "rtl")
# The files the reading step writes into the log directory the lane's artifact keeps.
READING_FILES = ("proof-reading-base.json", "proof-reading-candidate.json",
                 "proof-reading-compare.log")
# How bootstrap found the lane's toolchains; only a cold run shows that they install.
TOOLCHAINS: dict[str, str] = {
    "partial": "partially restored",
    "cold": "installed cold.",
    "restored": "restored from the installed-toolchain cache; not cold-installation evidence.",
}
# How a Sail lane's memo started; only a cold memo re-discharges every obligation.
SAIL_MEMO: dict[str, str] = {
    "cold": "none restored; Sail discharges every solver obligation.",
    "restored": "restored from an earlier main run; its cached solver verdicts were "
                "not discharged again.",
}


@dataclass(frozen=True)
class Member:
    name: str
    exit_code: int
    seconds: float


def read_members(path: Path) -> list[Member]:
    """Validate the entire table before rendering it or retaining a proof receipt."""
    record = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(record, dict) or not isinstance(record.get("members"), list):
        raise TypeError("evidence must contain a members array")
    members: list[Member] = []
    names: set[str] = set()
    for item in record["members"]:
        if not isinstance(item, dict):
            raise TypeError("evidence members must be objects")
        name, code, seconds = (item.get(key) for key in ("name", "exit_code", "seconds"))
        if not isinstance(name, str):
            raise TypeError("evidence member names must be strings")
        if not name or name in names:
            raise ValueError("evidence member names must be nonempty and unique")
        if not isinstance(code, int) or isinstance(code, bool):
            raise TypeError(f"{name}: exit_code must be an integer")
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool):
            raise TypeError(f"{name}: seconds must be numeric")
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError(f"{name}: seconds must be finite and nonnegative")
        names.add(name)
        members.append(Member(name, code, float(seconds)))
    return members


def retain(source: Path, destination: Path, rows: list[str]) -> None:
    """A missing diagnostic must not discard the command outcomes or other diagnostics."""
    try:
        with receipts.atomic_path(destination) as pending:
            shutil.copyfile(source, pending)
    except OSError as error:
        print(f"Could not retain {destination}: {error}", file=sys.stderr)
        rows.extend(("", f"Could not retain {destination.name}: {type(error).__name__}. See logs."))


def cell(value: str) -> str:
    return html.escape(value).replace("|", "&#124;").replace("\r", " ").replace("\n", " ")


def evidence_rows(logs: Path, outcome: str) -> list[str]:
    """Render only a record that the current evidence step finished writing."""
    if outcome not in {"success", "failure"}:
        return ["", "No evidence record for this run: the evidence step did not finish."]
    try:
        members = read_members(logs / "evidence.json")
    except FileNotFoundError:
        return ["", "No evidence record was written; see the bootstrap and gate logs."]
    except (OSError, ValueError, TypeError, OverflowError) as error:
        print(f"Could not read guest evidence: {error}", file=sys.stderr)
        return ["", f"Evidence report could not be read: {type(error).__name__}. See logs."]
    rows = ["", "| Evidence member | Exit | Seconds |", "| --- | --- | --- |",
            *(f"| {cell(m.name)} | {m.exit_code} | {m.seconds:.1f} |" for m in members)]
    if any(member.name == "build" and member.exit_code != 0 for member in members):
        rows.extend(build_failure_rows(logs / "model-build.log"))
    return rows


def build_failure_rows(path: Path) -> list[str]:
    """Bounded current-run failure excerpts; diagnostic text never becomes markup."""
    try:
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 65536))
            tail = stream.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return []
    failures = [line[:1000] for line in tail.splitlines()
                if re.search(r"assertion failed|error:|\bFAILED\b|\bFAIL:", line, re.IGNORECASE)][-12:]
    if not failures:
        return []
    return ["", "Model build failure excerpt (full log retained):", "",
            "<pre>" + html.escape("\n".join(failures)) + "</pre>"]


def report(lane: str, logs: Path, console: Path, proof: Path,
           steps: dict[str, dict[str, str]], revision: str, *, toolchains: str,
           sail_memo: str | None = None, reading_base: str | None = None,
           opam_candidate: bool = False) -> str:
    """Keep command outcomes even when evidence is absent or unreadable."""
    logs.mkdir(parents=True, exist_ok=True)
    outcomes = {name: steps.get(name, {}).get("outcome", "skipped") for name in LANES[lane]}
    results: dict[str, object] = {"revision": revision, "lane": lane, "toolchains": toolchains}
    if opam_candidate:
        results["opam_candidate"] = True
    if sail_memo is not None:
        results["sail_memo"] = sail_memo
    if reading_base is not None:
        results["reading_base"] = reading_base
    receipts.write(logs / "results.json", {**results, "commands": outcomes})
    title = "Opam candidate" if opam_candidate else "Guest gates"
    rows = [f"### {title}: {lane}", "", f"Toolchains: {TOOLCHAINS[toolchains]}"]
    if sail_memo is not None:
        rows.extend(("", f"Sail memo: {SAIL_MEMO[sail_memo]}"))
    rows.extend(("", "| Command | Outcome |", "| --- | --- |"))
    rows.extend(f"| {name} | {outcome} |" for name, outcome in outcomes.items())
    if reading_base is not None:
        # Only a passing reading step recorded and compared both readings.
        rows.extend(("", f"Proof reading base: {cell(reading_base)}. " + (
            f"Both readings and the comparison's log are retained as {', '.join(READING_FILES)}."
            if outcomes.get("reading") == "success"
            else "The reading step did not pass, so no comparison is reported.")))
    retained_proof = logs / "proof-evidence.json"
    retained_proof.unlink(missing_ok=True)
    if console.is_file():
        retain(console, logs / "bootstrap-console.log", rows)
    # The checkout's tracked receipt predates this run unless this lane's gate passed.
    if outcomes.get("proofs") == "success":
        retain(proof, retained_proof, rows)
    if "evidence" in outcomes:
        rows.extend(evidence_rows(logs, outcomes["evidence"]))
    return "\n".join(rows) + "\n"


def main() -> None:
    lane = os.environ["GUEST_LANE"]
    if lane not in LANES:
        raise SystemExit(f"unknown guest lane {lane!r}; expected one of {', '.join(LANES)}")
    toolchains = os.environ["GUEST_TOOLCHAINS"]
    if toolchains not in TOOLCHAINS:
        raise SystemExit(f"unknown toolchain state {toolchains!r}; "
                         f"expected one of {', '.join(TOOLCHAINS)}")
    # Only the lanes that run Sail may state a memo, and each must.
    sail_memo = os.environ.get("GUEST_SAIL_MEMO", "")
    if lane in SAIL_LANES and sail_memo not in SAIL_MEMO:
        raise SystemExit(f"unknown Sail memo state {sail_memo!r}; "
                         f"expected one of {', '.join(SAIL_MEMO)}")
    if lane not in SAIL_LANES and sail_memo:
        raise SystemExit(f"the {lane} lane runs no Sail to state a memo for")
    # Only the proofs lane reads proofs against a base, which the dispatch check verified.
    reading_base = os.environ.get("GUEST_READING_BASE", "")
    if reading_base and lane != "proofs":
        raise SystemExit(f"the {lane} lane reads no proofs against a base")
    if reading_base and not re.fullmatch(r"[0-9a-f]{40}", reading_base):
        raise SystemExit(f"reading base {reading_base!r} is not a full lowercase commit SHA")
    summary = report(
        lane,
        Path(os.environ.get("VOS_LOG_DIR", Path.home() / "freehold-guest" / "logs")),
        Path(os.environ["RUNNER_TEMP"]) / "guest-bootstrap-console.log",
        ROOT / "proofs" / "proof-evidence.json",
        json.loads(os.environ["STEP_RESULTS"]),
        os.environ.get("GUEST_REVISION") or os.environ["GITHUB_SHA"],
        toolchains=toolchains, sail_memo=sail_memo or None,
        reading_base=reading_base or None,
        opam_candidate=os.environ.get("GUEST_OPAM_CANDIDATE") == "true",
    )
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8", newline="") as stream:
        stream.write(summary)


if __name__ == "__main__":
    main()
