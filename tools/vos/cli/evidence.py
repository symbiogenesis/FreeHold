# SPDX-License-Identifier: Apache-2.0
"""Run the evidence sweep against current build receipts and record its verdicts.

--no-build requires matching sources, tools, artifacts and test log. Model consumers
hold the build lock. Proofs run in a separate process alongside those consumers;
each member preserves its output and exit status in a unique JSON execution record.
--no-proofs leaves the proof gate to a separate run and records that exclusion.
"""

import argparse
import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import IO

from vos import cli, env, receipts
from vos.cli import model as model_cli
from vos.cli import proofs as proofs_cli
from vos.report import Reporter

HEADING = "=== evidence: the exit-evidence sweep over the curated model ==="
# Newer CTest omits the failed-test clause when every test passes.
_CTEST_RE = re.compile(r"(\d+)% tests passed(?:, (\d+) tests failed)? out of (\d+)")


@dataclass(frozen=True)
class Member:
    name: str
    command: tuple[str, ...]


@dataclass(frozen=True)
class Result:
    name: str
    command: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    seconds: float


MEMBERS = (
    Member("build", ("model", "build")),
    Member("reference", ("model", "reference")),
    Member("sweep", ("model", "sweep")),
    Member("corpus", ("model", "corpus")),
    Member("devicetree", ("model", "devicetree")),
    Member("proofs", ("proofs",)),
)

TIMEOUTS = {"build": 7200, "proofs": 3600}


def _launch(member: Member) -> Result:
    started = time.perf_counter()
    print(f"running evidence member: {member.name}", flush=True)
    try:
        with subprocess.Popen(
                cli.entry(*member.command), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                encoding="utf-8", errors="replace", start_new_session=True) as child:
            try:
                stdout, stderr = child.communicate(timeout=TIMEOUTS.get(member.name, 900))
            except subprocess.TimeoutExpired:
                # This command runs in the guest. End its process group as well, so
                # a hung compiler cannot keep writing after the sweep releases locks.
                # Windows ignores `start_new_session` and has no `os.killpg`, so there
                # the child alone is killed.
                if sys.platform == "win32":
                    child.kill()
                else:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                stdout, stderr = child.communicate()
                return Result(member.name, member.command, 1, stdout,
                              stderr + "\nevidence member timed out", time.perf_counter() - started)
            return Result(member.name, member.command, child.returncode,
                          stdout, stderr, time.perf_counter() - started)
    except OSError as err:
        return Result(member.name, member.command, 1, "", str(err),
                      time.perf_counter() - started)


def _ctest(log: Path) -> str:
    """A complete successful test tally from the verified build's own log.

    The tally sums every ctest summary the log carries, each of which must report a
    nonempty complete success: a build that starts the Sail property test beside the
    build runs it in a ctest run of its own beside the rest of the suite's
    (`model._ctest_stage`)."""
    text = log.read_text(encoding="utf-8")
    matches = list(_CTEST_RE.finditer(text))
    if not matches or not text.rstrip().endswith("ALL_DONE"):
        raise ValueError("the verified build log carries no complete ctest result")
    tally = 0
    for found in matches:
        percentage, failed, total = map(int, found.groups(default="0"))
        if percentage != 100 or failed or total == 0:
            raise ValueError("the build's ctest result is empty or failing")
        tally += total
    return f"{tally} of {tally}"


def _figures(results: list[Result], log: Path,
             proof: dict[str, object] | None) -> dict[str, str]:
    """Display measurements only after every producing process succeeded."""
    said = {result.name: result.stdout for result in results}
    fields: tuple[tuple[str, str, str], ...] = (
        ("model revision", "reference", r"model revision\s+(\S+)"),
        ("$[test] harness", "reference", r"properties\s+(\d+)"),
        ("profile sweep", "sweep", r"TOTAL pass=\d+ refuse=\d+ hang=\d+ of \d+"),
        ("differential corpus", "corpus", r"TOTAL pass=\d+ fail=\d+ of \d+"),
        ("corpus size", "reference", r"corpus\s+v\d+, \d+ members, \d+ checks, \d+ records"),
        ("devicetree", "devicetree", r"at (\d+) bytes"),
    )
    figures: dict[str, str] = {"ctest": _ctest(log)}
    if proof is not None:
        figures["proof gate"] = str(proof["constants"])
    for label, member, pattern in fields:
        found = re.search(pattern, said.get(member, ""))
        if found is None:
            raise ValueError(f"{member} produced no {label} measurement")
        figures[label] = found.group(1) if bool(found.lastindex) else found.group(0)
    return figures


def _proof_record(root: Path) -> dict[str, object]:
    """Revalidate compiled proofs after every consumer finishes, under their lock."""
    held = proofs_cli._hold(proofs_cli.workspace(root))
    try:
        proofs_cli._validate_receipt(root)
        path = proofs_cli.receipt_path(root)
        record = json.loads(path.read_text(encoding="utf-8"))
        # A reused proof run reports reuse, not the fresh run's constant-count line.
        # Both have the same validated native inventory.
        constants = sum(len(artifact["symbols"]) for artifact in record["artifacts"].values())
        return {"sha256": receipts.digest(path), "receipt": record, "constants": constants}
    finally:
        os.close(held)


def _inputs(root: Path) -> dict[str, str]:
    """Bind proof sources without treating the receipt they publish as an input.

    The model's manifest comes from the build's own reading, so the sweep binds the
    gitlinks a model command opens and refuses a checkout missing one, as the build
    identity does."""
    return model_cli.build_inputs(root, "proofs", "docs/requirements-register.md",
                                  f":(exclude){proofs_cli.RECEIPT}")


def run(build: bool = True, out: Path | None = None, proofs: bool = True) -> Reporter:
    e = env.load()
    rep = Reporter()
    rep.line(HEADING)
    run_id = uuid.uuid4().hex
    record_path = out or e.root / "out" / "evidence" / f"{run_id}.json"
    results: list[Result] = []
    faults: list[str] = []
    figures: dict[str, str] = {}
    build_record: dict[str, object] = {}
    proof_record: dict[str, object] = {}
    consumer_tools: dict[str, str] = {}
    sources: dict[str, str] = {}
    held: IO[str] | None = None
    try:
        held = env.hold_lock(e.lane_root / "exit-evidence", "an evidence sweep")
        sources = _inputs(e.root)
        consumer_tools = receipts.executables("dtc")
        if build:
            print(f"model build log: {e.log('model-build')}", flush=True)
            results.append(_launch(MEMBERS[0]))
            if results[-1].exit_code:
                faults.append("build failed; no model evidence was collected")
        if not faults:
            lock = env.build_lock(e.build_dir)
            try:
                build_record = model_cli.verified_build(e)
                middle = MEMBERS[1:-1]
                with ThreadPoolExecutor(max_workers=1 + len(middle)) as pool:
                    proof = pool.submit(_launch, MEMBERS[-1]) if proofs else None
                    middle_futures = [pool.submit(_launch, member) for member in middle]
                    results.extend(future.result() for future in middle_futures)
                    if proof is not None:
                        results.append(proof.result())
                faults.extend(f"{result.name}: exited {result.exit_code}"
                              for result in results if result.exit_code)
                if model_cli.verified_build(e) != build_record:
                    faults.append("the build identity changed during the sweep")
                if not faults:
                    checked = _proof_record(e.root) if proofs else None
                    proof_record = checked or {}
                    figures = _figures(results, e.log("model-build"), checked)
            finally:
                if lock is not None:
                    lock.close()
        if _inputs(e.root) != sources:
            faults.append("the evidence inputs changed during the sweep")
        if receipts.executables("dtc") != consumer_tools:
            faults.append("the evidence consumer tools changed during the sweep")
    except (OSError, ValueError, TypeError, RuntimeError, SystemExit) as err:
        faults.append(str(err))
    finally:
        if held is not None:
            held.close()

    for result in results:
        rep.line(f"--- {result.name}: exit {result.exit_code}, {result.seconds:.1f} s ---")
        rep.out.extend((result.stdout + result.stderr).splitlines())
    if not faults:
        rep.line("=== exit evidence ===")
        rep.out.extend(f"  {label}: {value}" for label, value in figures.items())
    excluded = [] if proofs else [MEMBERS[-1].name]
    rep.report("evidence", "incomplete or stale evidence:", faults,
               f"all {len(results)} executed member(s) green"
               + "".join(f"; {name} excluded" for name in excluded))
    receipts.write(record_path, {
        "schema": 1, "run_id": run_id, "exit_code": 1 if faults else 0,
        "inputs": sources, "build": build_record, "proofs": proof_record,
        "excluded": excluded, "consumer_tools": consumer_tools,
        "members": [asdict(result) for result in results],
        "measurements": figures if not faults else {}, "failures": faults,
    })
    rep.line(f"execution record: {record_path}")
    return rep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py evidence", description=__doc__)
    parser.add_argument("--no-build", action="store_true",
                        help="require current build evidence without rebuilding")
    parser.add_argument("--no-proofs", action="store_true",
                        help="leave the proof gate to a separate run; the record names it excluded")
    parser.add_argument("--out", metavar="FILE", type=Path, help="where to write the JSON execution record")
    args = parser.parse_args(argv)
    report = run(build=not args.no_build, out=args.out, proofs=not args.no_proofs)
    print("\n".join(report.out))
    return 1 if report.findings else 0
