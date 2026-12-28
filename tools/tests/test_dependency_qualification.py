# SPDX-License-Identifier: Apache-2.0
"""Focused controls for the manual, single-revision dependency comparison."""

import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ci import dependency_qualification as trial
from ci import instrument_route, opam_candidate, report_guest
from ci import sail_runtime_qualification as runtime
from tests.harness import TOOLS, Case, ensure
from vos import proofenv, receipts, yamlutil


def refuses(check: Callable[[], object]) -> None:
    try:
        check()
    except (ValueError, FileNotFoundError, KeyError):
        return
    raise AssertionError("incomplete or mismatched qualification passed")


def run_at(folder: Path) -> trial.Run:
    return trial.Run(folder, "a" * 40, "b" * 40, "234", "3", "ARM64")


def guest_pair() -> None:
    with tempfile.TemporaryDirectory() as work:
        run = run_at(Path(work))
        for candidate in (False, True):
            owner = opam_candidate.CANDIDATES if candidate else Path("tools/opam")
            version = opam_candidate.VERSION if candidate else proofenv.ROCQ_VERSION
            prefix = "opam-candidate" if candidate else "guest"
            for lane in report_guest.LANES:
                folder = run.incoming / f"{prefix}-{lane}-{run.revision}-{run.attempt}"
                steps = {name: {"outcome": "success"} for name in report_guest.LANES[lane] if name != "reading"}
                report_guest.report(lane, folder, folder / "console", folder / "proof", steps, run.revision,
                                    toolchains="cold", sail_memo="cold" if lane in report_guest.SAIL_LANES else None,
                                    opam_candidate=candidate)
                digests = {}
                for tool, name in opam_candidate.LOCKS.items():
                    if (tool == "rocq" and lane == "rtl") or (tool == "sail" and lane == "proofs"):
                        continue
                    path = TOOLS.parent / owner / name
                    digests[tool] = receipts.digest(path)
                    if candidate:
                        (folder / name).write_bytes(path.read_bytes())
                receipts.write(folder / "bootstrap.json", {"source_revision": run.revision, "rocq": version,
                                                           "exit_code": 0, "snapshots": digests})
                if candidate and lane == "proofs":
                    receipts.write(folder / "rocq-regressions/result.json", {
                        "version": version, "lock_sha256": digests["rocq"],
                        "release_sha256": opam_candidate.RELEASE_SHA256})
        ensure(set(run.guests()) == set(opam_candidate.LOCKS.values()), "both real trial exports are required")
        path = run.incoming / f"guest-model-{run.revision}-{run.attempt}/results.json"
        result = trial.read(path)
        for changes in ({"revision": run.base}, {"opam_candidate": True}, {"sail_memo": "restored"},
                        {"commands": result["commands"] | {"native-controls": "skipped"}}):
            receipts.write(path, result | changes)
            refuses(run.guests)
        receipts.write(path, result)
        (run.incoming / f"opam-candidate-rtl-{run.revision}-{run.attempt}/sail.lock").write_bytes(b"crossed")
        refuses(run.guests)


def sail_pair() -> None:
    with tempfile.TemporaryDirectory() as work:
        run = run_at(Path(work))
        archive = run.incoming / f"model-snapshot-{run.revision}-{run.arch}/model-snapshot.tar.gz"
        archive.parent.mkdir()
        archive.write_bytes(b"snapshot")
        bulk = run.incoming / f"model-bulk-{run.revision}-{run.arch}/results.json"
        data: dict[str, Any] = {
            "passed": True, "run_id": run.run_id, "attempt": run.attempt, "revision": run.revision,
            "architecture": "aarch64", "candidate_revision": runtime.CANDIDATE,
            "candidate_sha256": runtime.ARCHIVES[runtime.CANDIDATE],
            "snapshot_archive_sha256": receipts.digest(archive),
            "outputs": {"dump": {"region": "same"}}, "candidate_outputs": {"dump": {"region": "same"}}}
        receipts.write(bulk, data)
        timing = run.incoming / f"sail-runtime-pinned-{run.run_id}-{run.attempt}/results.json"
        case = "emulator_dump_sparse"
        samples = {key: [[{"case": case, "checksum": "c" * 64, "bytes": runtime.DUMP_SIZE,
                           "iterations": runtime.DUMP_ITERATIONS, "seconds": duration}]
                         for _ in range(runtime.REPETITIONS)] for key, duration in (("before", 1), ("after", 2))}
        verdict = {"status": "passed", "run_id": run.run_id, "run_attempt": run.attempt, "source_mode": "pinned",
                   "candidate_revision": runtime.CANDIDATE, "verifiedos_revision": run.revision,
                   "archives": {"candidate": {"sha256": runtime.ARCHIVES[runtime.CANDIDATE]}},
                   "samples": samples, "comparisons": [{"case": case, "speedup": 0.5,
                       "before": {"median_seconds": 1}, "after": {"median_seconds": 2}}]}
        receipts.write(timing, verdict)
        ensure(run.sail() == (timing, bulk, archive), "a measured slowdown must be reported faithfully")
        for change in ({"attempt": "2"}, {"candidate_revision": runtime.BASE}, {"candidate_outputs": {}},
                       {"passed": 1}, {"snapshot_archive_sha256": "0" * 64}):
            receipts.write(bulk, data | change)
            refuses(run.sail)
        receipts.write(bulk, data)
        for change in ({"run_id": "999"}, {"source_mode": "patch"}, {"comparisons": []}):
            receipts.write(timing, verdict | change)
            refuses(run.sail)
        samples["after"][0][0]["checksum"] = "b" * 64
        receipts.write(timing, verdict)
        refuses(run.sail)


def instrument_pair() -> None:
    with tempfile.TemporaryDirectory() as work:
        run = run_at(Path(work))
        identity = {"run_id": run.run_id, "run_attempt": run.attempt, "dispatching_commit": run.revision}
        record = {**identity, "request": {"revision": run.revision, "base_revision": run.base,
                                          "build": "recipe", "sample": str(instrument_route.FULL_SAMPLE)}}
        for key in ("plan", "build", "import", "join", *(f"seed-{name}" for name in instrument_route.SEED_RUNS)):
            folder = run.incoming / instrument_route.artifact_name(key, run.base if key == "seed-base" else run.revision)
            receipts.write(folder / instrument_route.RECEIPT, identity)
            if key == "plan":
                receipts.write(folder / instrument_route.PLAN, {**record, "seed": True, "accepted": True})
            if key == "join":
                receipts.write(folder / instrument_route.REPORT, record)
        with patch.object(trial.instrument_ci, "closing_evidence", return_value=([], [])) as close:
            ensure("quickchick.lock" in run.quickchick(), "release export missing")
            close.return_value = (["undecided mutant"], [])
            refuses(run.quickchick)
            close.return_value = ([], [])
            receipts.write(folder / instrument_route.RECEIPT, identity | {"run_attempt": "1"})
            refuses(run.quickchick)


def handoff() -> None:
    from ci import fiat_qualification as fiat
    from tests import test_fiat_qualification as generator
    from tests import test_wasm_oracle_qualification as oracle

    with tempfile.TemporaryDirectory() as work, patch.dict(
            os.environ, TESTED_REVISION=oracle._REVISION, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1",
            SAIL_SUPPORT_OPAM_CANDIDATE="true", FIAT_JOB="success"):
        incoming, review = Path(work) / "incoming", Path(work) / "review"
        run = trial.Run(incoming, oracle._REVISION, "b" * 40, "123", "1", "ARM64")
        for arch, machine in trial.wasm_oracle_qualification.MACHINES.items():
            for stage in trial.wasm_oracle_qualification.STAGES:
                oracle._stage(incoming / f"oracle-{stage}-{arch}", stage, machine)
        support = incoming / "sail-support-join-123-1/report.json"
        job = {"status": "passed", "run_id": run.run_id, "run_attempt": run.attempt, "revision": run.revision,
               "candidate_base_lock": trial.sail_support_route.CANDIDATE_LOCK}
        receipts.write(support, {**job, "jobs": [job | {"phase": phase} for phase in ("build", "import")]})
        upload = incoming / "fiat-replay-123-1"
        lock = fiat.selected_lock()
        generator.fixture(upload, lock)
        (upload / "review.patch").write_bytes(fiat.review_patch(upload, lock))
        receipts.write(upload / "result.json", fiat.result(upload, lock))
        os.environ["FIAT_RESULT_SHA256"] = receipts.digest(upload / "result.json")
        timing, model, archive = (incoming / name for name in ("timing", "model", "archive"))
        receipts.write(timing, {"comparisons": [{"case": "emulator_dump_sparse", "speedup": 0.5,
                        "before": {"median_seconds": 1}, "after": {"median_seconds": 2}}]})
        model.write_bytes(b"model")
        archive.write_bytes(b"snapshot")
        with (patch.object(trial.Run, "guests", return_value={}), patch.object(trial.Run, "quickchick", return_value={}),
              patch.object(trial.Run, "sail", return_value=(timing, model, archive))):
            trial.collect(run, oracle._RUN, review)
        report = trial.read(review / "review.json")
        ensure(report["snapshot_sha256"] == receipts.digest(archive)
               and report["files"]["exports/rocq.lock"] == receipts.digest(lock)
               and report["files"] == receipts.file_digests(review, report["files"])
               and not (review / "archive").exists(), "missing or crossed handoff files")
        summary = trial.measurements(review)
        ensure("scalar / bulk 0.500" in summary and "| ARM64 | replay | mask-mutant |" in summary
               and "| X64 | qualified | positive |" in summary, "missing timing or slowdown")
        data = trial.read(support)
        data["jobs"][0]["run_attempt"] = "2"
        receipts.write(support, data)
        refuses(run.replay)


def action_inputs(job: yamlutil.Node, name: str) -> list[dict[str, str]]:
    inputs: list[dict[str, str]] = []
    for step in yamlutil.mappings(job):
        fields = yamlutil.fields(step)
        action = fields.get("uses")
        if isinstance(action, yamlutil.ScalarNode) and action.value.startswith(f"actions/{name}@"):
            options = fields["with"]
            if not isinstance(options, yamlutil.MappingNode):
                raise TypeError("expected action options")
            inputs.append({key: value.value for key, value in yamlutil.fields(options).items()})
    return inputs


def workflow() -> None:
    source = (TOOLS.parent / ".github/workflows/dependency-qualification.yml").read_text(encoding="utf-8")
    root = yamlutil.read(source)
    if not isinstance(root, yamlutil.MappingNode):
        raise TypeError("workflow needs jobs")
    fields = yamlutil.fields(root)
    triggers, jobs = fields["on"], fields["jobs"]
    if not isinstance(triggers, yamlutil.MappingNode) or not isinstance(jobs, yamlutil.MappingNode):
        raise TypeError("missing triggers or jobs")
    events = yamlutil.fields(triggers)
    ensure(set(events) == {"workflow_dispatch", "schedule"} and "cron: '37 5 * * 2'" in source
           and "options: [qualification, advisories]" in source and "default: qualification" in source,
           "retain weekly advisories and default manual qualification")
    entries = yamlutil.fields(jobs)
    plan, report = entries["plan"], entries["advisories"]
    if not isinstance(plan, yamlutil.MappingNode) or not isinstance(report, yamlutil.MappingNode):
        raise TypeError("expected qualification and advisory jobs")
    ensure(yamlutil.fields(plan)["if"].value == "github.event_name == 'workflow_dispatch' && inputs.task == 'qualification'"
           and yamlutil.fields(report)["if"].value ==
           "github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || inputs.task == 'advisories')"
           and "needs" not in yamlutil.fields(report)
           and "dependency-audit --query --runner-packages" in source
           and action_inputs(report, "upload-artifact")[0]["name"] == "dependency-advisories",
           "the schedule and advisory dispatch must run only the report")
    for name, job in entries.items():
        if name not in {"advisories", "plan", "join"}:
            ensure(isinstance(job, yamlutil.MappingNode) and yamlutil.fields(job)["needs"].value == "plan"
                   and "if" not in yamlutil.fields(job), f"{name} must wait for a successful manual plan")
    join = entries["join"]
    if not isinstance(join, yamlutil.MappingNode):
        raise TypeError("expected a final job")
    needs = yamlutil.fields(join)["needs"]
    ensure(isinstance(needs, yamlutil.SequenceNode) and {item.value for item in needs.value} ==
           set(entries) - {"join", "advisories"} == {"plan", "production", "candidate", "support", "quickchick",
                                                     "oracle", "runtime", "snapshot"}
           and yamlutil.fields(join)["if"].value == "${{ !cancelled() && needs.plan.result == 'success' }}",
           "only a successful manual plan can join the complete qualification")
    ensure(source.count("cold: true") == 2 and source.count("opam_candidate: true") == 2
           and "opam_candidate: false" in source and "compare_bulk_dump: true" in source
           and f'sample: "{instrument_route.FULL_SAMPLE}"' in source and "build: recipe" in source
           and "continue-on-error" not in source and "secrets:" not in source,
           "retain the complete trial and the distinct production baseline")
    checkout, = action_inputs(entries["plan"], "checkout")
    ensure(checkout["fetch-depth"] == "2" and checkout["sparse-checkout"] == instrument_route.LOCK
           and checkout["sparse-checkout-cone-mode"] == "false"
           and f'git diff --exit-code "$base" HEAD -- {instrument_route.LOCK}' in source,
           "the planner needs the parent and compares the qualified switch before starting jobs")
    ensure(action_inputs(join, "download-artifact") == [
        {"pattern": "{guest,opam-candidate,sail-support-join,fiat-replay,sail-runtime-pinned}-*-${{ github.run_attempt }}",
         "path": "${{ runner.temp }}/incoming"},
        {"pattern": "{instrument,oracle,model-bulk,model-snapshot}-*", "path": "${{ runner.temp }}/incoming"},
    ], "collect all handoff inputs without fetching raw support graphs, diagnostics or previous attempts")


def cases() -> list[Case]:
    return [Case("both-guest-profiles", guest_pair), Case("sail-dump-and-snapshot", sail_pair),
            Case("quickchick-release-refusals", instrument_pair), Case("private-handoff", handoff),
            Case("complete-manual-dispatch", workflow)]
