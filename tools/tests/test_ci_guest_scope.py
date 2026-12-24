# SPDX-License-Identifier: Apache-2.0
"""Guest planning rejects malformed selections before allocating toolchain runners."""

import json
import os
import re
import subprocess
import tempfile
import textwrap
from pathlib import Path
from unittest.mock import patch

from ci import opam_candidate as trial
from ci.report_guest import report
from tests import test_fanout_ci as workflows
from tests.harness import TOOLS, Case, ensure
from vos import env, receipts

WORKFLOW = TOOLS.parent / ".github/workflows/guest-gates.yml"
LANES = ("model", "rtl", "proofs")
TOOLCHAINS = {
    "model": "--toolchain sail --toolchain rocq",
    "rtl": "--toolchain sail --toolchain rtl",
    "proofs": "--toolchain rocq",
}
SAVERS = {"sail": "model", "rocq": "proofs", "rtl": "rtl"}


def _plan() -> str:
    contents = WORKFLOW.read_text(encoding="utf-8")
    changes = workflows._workflow_jobs(contents)["changes"]
    steps = [step for step in workflows._step_texts(changes)
             if workflows._step_values(step, "id") == ["plan"]]
    ensure(len(steps) == 1, "Guest CI has one planning step")
    return steps[0]


def _wiring() -> None:
    contents = WORKFLOW.read_text(encoding="utf-8")
    jobs = workflows._workflow_jobs(contents)
    changes, gates = jobs["changes"], jobs["guest-gates"]
    ensure(not re.search(r"(?m)^    if:", changes), "the plan runs for every trigger")
    ensure("actions/checkout@" not in changes and "tools/" not in changes,
           "planning runs no checked-out code or installation command")
    plan = _plan()
    env = workflows._step_block(plan, "env")
    ensure("          REQUESTED_LANES: ${{ inputs.lanes }}" in env
           and "          GUEST_EVENT: ${{ github.event_name }}" in env,
           "raw selection data reaches Bash only through its environment")
    ensure("          FORCE_ALL: ${{ github.event_name == 'schedule' || inputs.cold == true || "
           "inputs.opam_candidate == true || inputs.reading_base != '' || github.run_attempt > 1 }}" in env,
           "scheduled, cold, proof-reading and repeated plans require all lanes")
    ensure("      matrix: ${{ steps.plan.outputs.matrix }}" in changes
           and "      matrix: ${{ fromJSON(needs.changes.outputs.matrix) }}" in gates,
           "the matrix comes from the validated plan")
    ensure("    needs: changes\n" in gates
           and "    if: ${{ !cancelled() && needs.changes.result == 'success' && "
           "needs.changes.outputs.unchanged != 'true' }}\n" in gates,
           "a failed or canceled plan cannot allocate guest runners")
    previous = [step for step in workflows._step_texts(changes)
                if workflows._step_values(step, "id") == ["previous"]]
    ensure(len(previous) == 1 and workflows._step_values(previous[0], "if") == [
        "${{ github.event.schedule == '23 4 * * 1' && github.run_attempt == 1 }}"],
        "only the ordinary weekly schedule can use previous full-suite evidence")
    for lane in LANES:
        ensure(f'grep -q "^guest-{lane}-$GITHUB_SHA-"' in previous[0],
               f"a partial manual run cannot supply the {lane} lane's scheduled evidence")
    gate_steps = workflows._step_texts(gates)
    for layer, saver in SAVERS.items():
        key_line = f"          key: ${{{{ steps.{layer}-toolchain.outputs.cache-primary-key }}}}"
        savers = [
            step for step in gate_steps
            if any("actions/cache/save@" in value
                   for value in workflows._step_values(step, "uses"))
            and key_line in workflows._step_block(step, "with")
        ]
        ensure(len(savers) == 1,
               f"toolchain layer {layer} must have exactly one cache-save step")
        expected_if = (
            f"${{{{ github.ref == 'refs/heads/main' && inputs.opam_candidate != true && matrix.lane == '{saver}' "
            f"&& steps.bootstrap.outcome == 'success' "
            f"&& steps.{layer}-toolchain.outputs.cache-hit != 'true' }}}}"
        )
        ensure(workflows._step_values(savers[0], "if") == [expected_if],
               f"toolchain layer {layer} must save only on {saver}: "
               f"{workflows._step_values(savers[0], 'if')!r}")


def _candidate_is_separate() -> None:
    contents = WORKFLOW.read_text(encoding="utf-8")
    body = workflows._workflow_jobs(contents)["guest-gates"]
    ensure("GUEST_COLD: ${{ inputs.cold == true || inputs.opam_candidate == true ||" in contents
           and "GUEST_OPAM_CANDIDATE: ${{ inputs.opam_candidate == true }}" in contents,
           "trial runs must identify themselves and rebuild cold")
    ensure(body.index("id: dispatch") < body.index("python3 tools/ci/opam_candidate.py stage")
           < body.index("id: recipe") < body.index("id: bootstrap")
           < body.index('python3 tools/ci/opam_candidate.py verify "${toolchain_options[@]}"')
           < body.index("id: proofs"), "verify the revision, stage, install and compare exports in order")
    for step in workflows._step_texts(body):
        if "actions/cache/save@" in step or "actions/cache@" in step:
            ensure("inputs.opam_candidate != true" in step, "no candidate cache writes")
    ensure("name: ${{ inputs.opam_candidate && 'opam-candidate' || 'guest' }}-" in body,
           "candidate evidence cannot satisfy weekly production deduplication")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        summary = report("proofs", root, root / "console", root / "receipt", {}, "a" * 40,
                         toolchains="cold", opam_candidate=True)
        ensure("Opam candidate" in summary and json.loads(
            (root / "results.json").read_bytes())["opam_candidate"] is True,
            "the summary and machine report must identify the trial")


def _candidate_exports() -> None:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        logs = root / "logs"
        logs.mkdir()
        for relative in (trial.PIN, *(base / name for name in trial.LOCKS.values()
                                     for base in (trial.CANDIDATES, Path("tools/opam")))):
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_bytes((TOOLS.parent / relative).read_bytes())
        before = (root / trial.PIN).read_bytes()
        trial.stage(root)
        ensure((root / trial.PIN).read_bytes() == before.replace(
            b'ROCQ_VERSION = "9.3.0"', f'ROCQ_VERSION = "{trial.VERSION}"'.encode()),
            "only the expected prover version changes in the runner's proof environment")
        try:
            trial.stage(root)
        except ValueError as error:
            ensure("pin has moved" in str(error), "do not stage on a different production pin")
        else:
            raise AssertionError("staged the candidate over an unexpected prover pin")

        requested = ["sail", "rocq"]
        revision = "a" * 40
        exports = {key: (root / trial.CANDIDATES / filename).read_bytes()
                   for key, filename in trial.LOCKS.items()}
        record = {"source_revision": revision, "rocq": trial.VERSION, "toolchains": requested,
                  "exit_code": 0, "snapshots": {key: receipts.digest(root / trial.CANDIDATES / name)
                                                for key, name in trial.LOCKS.items()}}
        (logs / "bootstrap.json").write_text(json.dumps(record), encoding="utf-8")
        with (patch.dict(os.environ, GUEST_REVISION=revision),
              patch.object(env, "ROCQ_SWITCH", f"verifiedos-rocq-{trial.VERSION}-ocaml-{env.OCAML_VERSION}"),
              patch.object(subprocess, "run") as invariant,
              patch.object(subprocess, "check_output", side_effect=[
                  exports["rocq"], exports["sail"], b"trial diff",
                  (TOOLS / "opam/proof-gate.lock").read_bytes()]) as exported):
            trial.verify(root, root, requested)
            ensure(invariant.call_count == 2 and all(
                call.args[0][1:3] == ["switch", "set-invariant"]
                and call.args[0][-3:] == ["--no-action", f"ocaml-base-compiler.{env.OCAML_VERSION}", "-y"]
                for call in invariant.call_args_list),
                "restoring compiler metadata cannot change installed packages")
            ensure(exported.call_count == 3 and (logs / "opam-candidate.patch").read_bytes() == b"trial diff",
                   "retain the exact change and independently export both switches")
            for key, data in exports.items():
                ensure((logs / trial.LOCKS[key]).read_bytes() == data, f"did not retain {key}")
            try:
                trial.verify(root, root, requested)
            except ValueError as error:
                ensure("differs from proof-gate.lock" in str(error), "name the mismatched export")
            else:
                raise AssertionError("a production export passed the candidate check")


def _run(lanes: str, *, event: str = "workflow_dispatch", force_all: bool = False
         ) -> tuple[subprocess.CompletedProcess[str], str, str]:
    script = textwrap.dedent(_plan().split("        run: |\n", 1)[1])
    with tempfile.TemporaryDirectory(prefix="vos-guest-plan-") as directory:
        root = Path(directory)
        output, summary = root / "output", root / "summary"
        environment = {"PATH": os.defpath, "REQUESTED_LANES": lanes, "GUEST_EVENT": event,
                       "FORCE_ALL": str(force_all).lower(), "GITHUB_OUTPUT": str(output),
                       "GITHUB_STEP_SUMMARY": str(summary)}
        result = subprocess.run(["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", script],
                                cwd=root, env=environment, capture_output=True, text=True,
                                check=False, timeout=10)
        return (result, output.read_text(encoding="utf-8") if output.exists() else "",
                summary.read_text(encoding="utf-8") if summary.exists() else "")


def _selection() -> None:
    for requested, expected in (("all", LANES), ("model", ("model",)), ("rtl", ("rtl",)),
                                ("proofs", ("proofs",)), ("rtl,model", ("model", "rtl")),
                                ("proofs,model", ("model", "proofs"))):
        result, output, summary = _run(requested)
        ensure(result.returncode == 0, f"valid lanes {requested!r} failed: {result.stderr}")
        rows = json.loads(output.removeprefix("matrix="))["include"]
        ensure([row["lane"] for row in rows] == list(expected),
               f"requested {requested!r} allocated the wrong lanes: {rows!r}")
        for row in rows:
            lane = row["lane"]
            ensure(set(row) == {"lane", "toolchains"}
                   and row["toolchains"] == TOOLCHAINS[lane],
                   f"selection changed {lane}'s toolchain ownership")
        ensure(summary == f"Guest CI lanes: `{','.join(expected)}`.\n",
               "the summary records exactly the selected lane set")


def _refusals() -> None:
    for requested in ("", "unknown", "all,rtl", "model,model", "proofs,rtl,proofs", "Model",
                      " model", "model ", "model,", ",rtl", "rtl,,proofs", "rtl\nproofs",
                      "$(echo model)", "model;exit 0"):
        result, output, summary = _run(requested)
        ensure(result.returncode != 0 and not output and not summary,
               f"invalid selection {requested!r} allocated a matrix or claimed a selection")


def _full_overrides() -> None:
    for requested, event, force_all in (("proofs", "workflow_dispatch", True),
                                        ("", "schedule", True), ("", "schedule", False)):
        result, output, _ = _run(requested, event=event, force_all=force_all)
        ensure(result.returncode == 0
               and [row["lane"] for row in json.loads(output.removeprefix("matrix="))["include"]]
               == list(LANES), "full acceptance must not inherit a narrower handoff selection")
    result, output, _ = _run("proofs,proofs", force_all=True)
    ensure(result.returncode != 0 and not output,
           "a full override cannot make a malformed dispatch input valid")


def cases() -> list[Case]:
    return [Case("guest selection precedes toolchain runner allocation", _wiring),
            Case("candidate runs cannot supply production evidence", _candidate_is_separate),
            Case("candidate snapshots must match the re-export", _candidate_exports),
            Case("guest selections preserve lane and toolchain ownership", _selection, lane="guest"),
            Case("invalid guest selections allocate no matrix", _refusals, lane="guest"),
            Case("full acceptance overrides selective handoffs", _full_overrides, lane="guest")]
