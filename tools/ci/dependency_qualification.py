#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Join one manual dependency trial. No production input is written by this job."""

import json
import math
import os
import re
import statistics
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from ci import (  # noqa: E402
    instrument_route,
    opam_candidate,
    report_guest,
    sail_runtime_qualification,
    sail_support_route,
    wasm_oracle_qualification,
)
from vos import proofenv, receipts  # noqa: E402
from vos.cli import instrument_ci  # noqa: E402
from vos.jsonutil import unique_object  # noqa: E402
from vos.pyversion import require_supported  # noqa: E402


def read(path: Path) -> dict[str, Any]:
    row = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    if not isinstance(row, dict):
        raise ValueError(f"expected a receipt at {path}")
    return row


@dataclass(frozen=True)
class Run:
    incoming: Path
    revision: str
    base: str
    run_id: str
    attempt: str
    arch: str

    def check(self, record: dict[str, Any]) -> None:
        if record.get("run_id") != self.run_id or record.get("run_attempt") != self.attempt:
            raise ValueError("receipt from a different run or attempt")

    def guests(self) -> dict[str, Path]:
        """Check the production and trial switches independently, including shared lane inputs."""
        exports: dict[str, Path] = {}
        for candidate in (False, True):
            prefix = "opam-candidate" if candidate else "guest"
            owner = opam_candidate.CANDIDATES if candidate else Path("tools/opam")
            version = opam_candidate.VERSION if candidate else proofenv.ROCQ_VERSION
            for lane, commands in report_guest.LANES.items():
                folder = self.incoming / f"{prefix}-{lane}-{self.revision}-{self.attempt}"
                result = read(folder / "results.json")
                expected = {name: "skipped" if name == "reading" else "success" for name in commands}
                if (result["lane"] != lane or result["revision"] != self.revision
                        or result.get("opam_candidate", False) is not candidate
                        or result["toolchains"] != "cold" or result["commands"] != expected
                        or (lane in report_guest.SAIL_LANES and result["sail_memo"] != "cold")):
                    raise ValueError(f"{folder.name} lacks a complete cold verdict")
                required = {"model": ("sail", "rocq"), "rtl": ("sail",), "proofs": ("rocq",)}
                locks = {tool: opam_candidate.LOCKS[tool] for tool in required[lane]}
                digests = {tool: receipts.digest(ROOT / owner / name) for tool, name in locks.items()}
                bootstrap = read(folder / "bootstrap.json")
                if (bootstrap["source_revision"] != self.revision or bootstrap["rocq"] != version
                        or bootstrap["exit_code"] != 0 or bootstrap["snapshots"] != digests):
                    raise ValueError(f"{folder.name} installed different locks")
                if candidate:
                    for tool, name in locks.items():
                        if receipts.digest(folder / name) != digests[tool]:
                            raise ValueError(f"{folder.name} exported a different {name}")
                        exports[name] = folder / name
                    if lane == "proofs":
                        checks = read(folder / "rocq-regressions/result.json")
                        if (checks["version"] != version or checks["lock_sha256"] != digests["rocq"]
                                or checks["release_sha256"] != opam_candidate.RELEASE_SHA256):
                            raise ValueError("Rocq regressions ran on another candidate")
        return exports

    def replay(self) -> dict[str, Path]:
        """The support library and generator must have used the same replay base."""
        from ci import fiat_qualification

        suffix = f"{self.run_id}-{self.attempt}"
        support = read(self.incoming / f"sail-support-join-{suffix}/report.json")
        lock = sail_support_route.CANDIDATE_LOCK
        if (support["status"] != "passed" or support["candidate_base_lock"] != lock
                or len(support["jobs"]) != 2 or {job["phase"] for job in support["jobs"]} != {"build", "import"}):
            raise ValueError("missing independent Sail support verdicts on the trial lock")
        for job in support["jobs"]:
            self.check(job)
            if job["revision"] != self.revision or job["status"] != "passed" or job["candidate_base_lock"] != lock:
                raise ValueError("Sail support jobs disagree on the tested revision or lock")
        folder = self.incoming / f"fiat-replay-{suffix}"
        selected = fiat_qualification.selected_lock()
        if selected != ROOT / lock["path"] or receipts.digest(selected) != lock["sha256"]:
            raise ValueError("Fiat-Crypto and Sail support replay bases differ")
        fiat_qualification.verify(folder, selected)
        return {"rocq.lock": folder / "rocq.lock", "fiat-manifest.json": folder / "manifest.json",
                "review.patch": folder / "review.patch"}

    def quickchick(self) -> dict[str, Path]:
        """Apply the instrument reader's release checks, including all three seed journals."""
        route = instrument_route
        jobs = ("plan", "build", "import", "join", *(f"seed-{run}" for run in route.SEED_RUNS))
        paths = {key: self.incoming / route.artifact_name(key, self.base if key == "seed-base" else self.revision)
                 for key in jobs}
        for folder in paths.values():
            self.check(read(folder / route.RECEIPT))
        plan = read(paths["plan"] / route.PLAN)
        self.check(plan)
        report = read(paths["join"] / route.REPORT)
        self.check(report)
        request = plan["request"]
        if (plan["accepted"] is not True or plan["seed"] is not True
                or plan["dispatching_commit"] != self.revision or report["dispatching_commit"] != self.revision
                or request != report["request"] or request["revision"] != self.revision
                or request["base_revision"] != self.base or request["build"] != "recipe"
                or request["sample"] != str(route.FULL_SAMPLE)):
            raise ValueError("QuickChick did not compare the requested release against its qualified base")
        refusals, _ = instrument_ci.closing_evidence(
            ROOT, report, plan, paths, parent=self.revision, closing=None, closing_paths=())
        if refusals:
            raise ValueError("\n".join(refusals))
        return {"quickchick.lock": paths["build"] / route.EXPORT, "quickchick-report.json": paths["join"] / route.REPORT}

    def sail(self) -> tuple[Path, Path, Path]:
        runtime = sail_runtime_qualification
        timing = self.incoming / f"sail-runtime-pinned-{self.run_id}-{self.attempt}/results.json"
        data = read(timing)
        self.check(data)
        sha = runtime.ARCHIVES[runtime.CANDIDATE]
        if (data["status"] != "passed" or data["source_mode"] != "pinned"
                or data["candidate_revision"] != runtime.CANDIDATE or data["verifiedos_revision"] != self.revision
                or data["archives"]["candidate"]["sha256"] != sha):
            raise ValueError("Sail measurements used a different runtime")
        check_dump(data)
        model = self.incoming / f"model-bulk-{self.revision}-{self.arch}/results.json"
        archive = self.incoming / f"model-snapshot-{self.revision}-{self.arch}/model-snapshot.tar.gz"
        comparison = read(model)
        if (comparison["passed"] is not True or comparison["revision"] != self.revision
                or not comparison["outputs"]["dump"] or comparison["outputs"] != comparison["candidate_outputs"]
                or comparison["run_id"] != self.run_id or comparison["attempt"] != self.attempt
                or comparison["architecture"] != wasm_oracle_qualification.MACHINES[self.arch]
                or comparison["candidate_revision"] != runtime.CANDIDATE or comparison["candidate_sha256"] != sha
                or comparison["snapshot_archive_sha256"] != receipts.digest(archive)):
            raise ValueError("the bulk emulator, snapshot and measured runtime disagree")
        return timing, model, archive


def check_dump(data: dict[str, Any]) -> None:
    """Recompute the paired emulator result without imposing a speedup threshold."""
    runtime = sail_runtime_qualification
    case = "emulator_dump_sparse"
    summary, = (row for row in data["comparisons"] if row["case"] == case)
    checksums: set[str] = set()
    medians: dict[str, float] = {}
    for label in ("before", "after"):
        seconds: list[float] = []
        for repetition in data["samples"][label]:
            sample, = (row for row in repetition if row["case"] == case)
            duration = sample["seconds"]
            if (sample["bytes"] != runtime.DUMP_SIZE or sample["iterations"] != runtime.DUMP_ITERATIONS
                    or type(duration) not in (float, int) or not math.isfinite(duration) or duration <= 0
                    or not isinstance(sample["checksum"], str) or not re.fullmatch("[0-9a-f]{64}", sample["checksum"])):
                raise ValueError("invalid Sail dump workload or duration")
            checksums.add(sample["checksum"])
            seconds.append(duration)
        if len(seconds) != runtime.REPETITIONS:
            raise ValueError("missing Sail dump samples")
        medians[label] = statistics.median(seconds)
        if medians[label] != summary[label]["median_seconds"]:
            raise ValueError("Sail dump median differs from its samples")
    if (len(checksums) != 1 or type(summary["speedup"]) not in (float, int)
            or summary["speedup"] != medians["before"] / medians["after"]):
        raise ValueError("Sail dump results or reported ratio differ")


def measurements(output: Path) -> str:
    """Report only within-run medians for the two measured operations."""
    rows = ["### IPC oracle process times", "",
            "Each pair runs the same module. Times include process startup.", "",
            "| Architecture | Switch | Vector | Node median (ms) | Wasmtime median (ms) | Node / Wasmtime |",
            "| --- | --- | --- | ---: | ---: | ---: |"]
    for arch in wasm_oracle_qualification.MACHINES:
        for stage in wasm_oracle_qualification.STAGES:
            data = read(output / f"oracle-{stage}-{arch}/timings.json")
            for case in ("positive", "mask-mutant"):
                median = data["measurements"][case]["median_ns"]
                node, wasmtime = median["node"], median["wasmtime"]
                rows.append(f"| {arch} | {stage} | {case} | {node / 1e6:.3f} | {wasmtime / 1e6:.3f} "
                            f"| {node / wasmtime:.3f} |")
    dump, = (row for row in read(output / "sail-runtime.json")["comparisons"] if row["case"] == "emulator_dump_sparse")
    rows.extend(["", "### Sparse emulator dump", "",
                 f"Median time including writes and flushes was {dump['before']['median_seconds'] * 1000:.3f} ms "
                 f"for scalar reads and {dump['after']['median_seconds'] * 1000:.3f} ms for bulk reads "
                 f"(scalar / bulk {dump['speedup']:.3f}).", "",
                 "Ratios below one mean the candidate took longer. These measurements cover only the listed workloads."])
    return "\n".join(rows) + "\n"


def collect(run: Run, url: str, output: Path) -> None:
    exports = run.guests() | run.replay() | run.quickchick()
    timing, model, archive = run.sail()
    stages = wasm_oracle_qualification.join(run.incoming, run.revision, url, run_attempt=int(run.attempt))
    files = {f"exports/{name}": source for name, source in exports.items()}
    files.update({"sail-runtime.json": timing, "model-bulk.json": model})
    for stage, expected in stages.items():
        path = run.incoming / stage / "stage.json"
        if receipts.digest(path) != expected:
            raise ValueError("oracle stage changed after validation")
        files[f"{stage}/stage.json"] = path
        for name in read(path)["files"]:
            if Path(name).anchor or ".." in Path(name).parts:
                raise ValueError("invalid oracle evidence path")
            files[f"{stage}/{name}"] = path.parent / name
    output.mkdir()
    for name, source in files.items():
        with receipts.atomic_path(output / name) as temporary:
            temporary.write_bytes(source.read_bytes())
    if wasm_oracle_qualification.join(output, run.revision, url, run_attempt=int(run.attempt)) != stages:
        raise ValueError("the packaged oracle comparison changed")
    receipts.write(output / "review.json", {
        "schema": "freehold-dependency-review/1", "revision": run.revision, "quickchick_base": run.base,
        "run_url": url, "run_attempt": run.attempt, "architecture": run.arch,
        "snapshot": archive.relative_to(run.incoming).as_posix(), "snapshot_sha256": receipts.digest(archive),
        "files": receipts.file_digests(output, sorted(files)),
        "scope": "hosted comparison only", "production_changed": False,
    })


def main() -> None:
    require_supported(ROOT)
    env = os.environ
    revision, base = subprocess.check_output(
        ["git", "rev-list", "--parents", "-1", "HEAD"], cwd=ROOT, text=True).split()[:2]
    if (env["GITHUB_EVENT_NAME"] != "workflow_dispatch" or env["GITHUB_REF"] != "refs/heads/main"
            or revision != env["GITHUB_SHA"]):
        raise ValueError("expected the manual main checkout")
    temp = Path(env["RUNNER_TEMP"])
    run = Run(temp / "incoming", revision, base, env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"],
              env["ARCHITECTURE"].upper())
    url = f"https://github.com/{env['GITHUB_REPOSITORY']}/actions/runs/{run.run_id}"
    collect(run, url, temp / "review")
    with Path(env["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"### Hosted dependency comparisons passed for `{revision}`\n\n"
                      f"Download `dependency-review-{revision}-{run.attempt}` and "
                      f"`model-snapshot-{revision}-{run.arch}` for the private target comparison. "
                      "The compiler, firmware, upstream runtime and production adoption checks remain open.\n\n")
        summary.write(measurements(temp / "review"))


if __name__ == "__main__":
    main()
