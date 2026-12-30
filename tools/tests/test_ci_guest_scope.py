# SPDX-License-Identifier: Apache-2.0
"""Guest planning rejects malformed selections before allocating toolchain runners."""

import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import textwrap
from pathlib import Path
from unittest.mock import patch

from ci import bootstrap_guest
from ci import opam_candidate as trial
from ci.report_guest import report
from tests import test_fanout_ci as workflows
from tests.harness import TOOLS, Case, ensure
from tests.test_proofaudit import KERNEL_CLEAN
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


def _recipe_layers() -> None:
    contents = WORKFLOW.read_text(encoding="utf-8")
    job = workflows._workflow_jobs(contents)["guest-gates"]
    recipe, = (step for step in workflows._step_texts(job) if workflows._step_values(step, "id") == ["recipe"])
    script = textwrap.dedent(recipe.split("        run: |\n", 1)[1])
    with tempfile.TemporaryDirectory() as directory:
        for lane, options in TOOLCHAINS.items():
            output = Path(directory) / lane
            subprocess.run(["bash", "-eo", "pipefail", "-c", script], check=True,
                           cwd=TOOLS.parent, timeout=60,
                           env=os.environ | {"GITHUB_OUTPUT": str(output), "GUEST_TOOLCHAIN_OPTIONS": options})
            expected = [f"{layer}={bootstrap_guest.recipe_identity((layer,))}" for layer in options.split()[1::2]]
            ensure(output.read_text(encoding="utf-8").splitlines() == expected,
                   f"{lane} must compute exactly its selected layer identities")


def _candidate_is_separate() -> None:
    contents = WORKFLOW.read_text(encoding="utf-8")
    body = workflows._workflow_jobs(contents)["guest-gates"]
    ensure("GUEST_COLD: ${{ inputs.cold == true || inputs.opam_candidate == true ||" in contents
           and "GUEST_OPAM_CANDIDATE: ${{ inputs.opam_candidate == true }}" in contents,
           "trial runs must identify themselves and rebuild cold")
    ensure(body.index("id: dispatch") < body.index("python3 tools/ci/opam_candidate.py stage")
           < body.index("id: recipe") < body.index("id: bootstrap")
           < body.index('if [[ "$GUEST_COLD" == true ]]; then', body.index("id: bootstrap"))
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
        for relative in (trial.PIN, *(base / name for name in ("rocq.lock", *trial.LOCKS.values())
                                     for base in (trial.CANDIDATES, Path("tools/opam")))):
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_bytes((TOOLS.parent / relative).read_bytes())
        before = (root / trial.PIN).read_bytes()
        ensure(not trial.replacements(root), "a qualified replay must not modify the production locks")
        for name in ("rocq.lock", *trial.LOCKS.values()):
            target = root / "tools/opam" / name
            original = target.read_bytes()
            target.write_bytes(original.replace(b"dune.3.25.0", b"dune.3.24.2"))
            try:
                trial.stage(root)
            except ValueError:
                ensure(target.read_bytes() != original, "never repair a partial adoption during replay")
            else:
                raise AssertionError(f"ignored a changed production {name}")
            target.write_bytes(original)
        for name in ("rocq.lock", *trial.LOCKS.values()):
            target = root / trial.CANDIDATES / name
            original = target.read_bytes()
            target.write_bytes(original.replace(b"dune.3.25.0", b"dune.3.24.2"))
            try:
                trial.stage(root)
            except ValueError:
                ensure((root / trial.PIN).read_bytes() == before and all(
                    (root / "tools/opam" / filename).read_bytes() == (TOOLS / "opam" / filename).read_bytes()
                    for filename in trial.LOCKS.values()), "refuse unreviewed exports before changing any inputs")
            else:
                raise AssertionError(f"staged a changed candidate {name}")
            target.write_bytes(original)
        old = before.replace(b'ROCQ_VERSION = "9.3.1"', b'ROCQ_VERSION = "9.3.0"')
        (root / trial.PIN).write_bytes(old)
        for filename in trial.LOCKS.values():
            path = root / "tools/opam" / filename
            path.write_bytes(path.read_bytes().replace(b"3.25.0", b"3.24.2").replace(b"9.3.1", b"9.3.0"))
        trial.stage(root)
        ensure((root / trial.PIN).read_bytes() == before,
            "only the expected prover version changes in the runner's proof environment")
        (root / trial.PIN).write_bytes(before.replace(b"9.3.1", b"9.3.2"))
        try:
            trial.stage(root)
        except ValueError as error:
            ensure("pin has moved" in str(error), "do not stage on a different production pin")
        else:
            raise AssertionError("staged the candidate over an unexpected prover pin")
        (root / trial.PIN).write_bytes(before)

        requested = ["sail", "rocq"]
        revision = "a" * 40
        exports = {key: (root / trial.CANDIDATES / filename).read_bytes()
                   for key, filename in trial.LOCKS.items()}
        record = {"source_revision": revision, "rocq": trial.VERSION, "toolchains": requested,
                  "exit_code": 0, "snapshots": {key: receipts.digest(root / trial.CANDIDATES / name)
                                                for key, name in trial.LOCKS.items()}}
        (logs / "bootstrap.json").write_text(json.dumps(record), encoding="utf-8")
        with (patch.dict(os.environ, GUEST_REVISION=revision, GUEST_OPAM_CANDIDATE="true"),
              patch.object(env, "ROCQ_SWITCH", f"verifiedos-rocq-{trial.VERSION}-ocaml-{env.OCAML_VERSION}"),
              patch.object(trial, "regressions") as regressions,
              patch.object(subprocess, "run") as invariant,
              patch.object(subprocess, "check_output", side_effect=[
                  exports["rocq"], exports["sail"], b"trial diff",
                  exports["rocq"].replace(b"9.3.1", b"9.3.0")]) as exported):
            trial.verify(root, root, requested)
            regressions.assert_not_called()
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
                raise AssertionError("a stale export passed the candidate check")
            record["toolchains"] = ["rocq"]
            record["snapshots"] = {"rocq": receipts.digest_bytes(exports["rocq"])}
            (logs / "bootstrap.json").write_text(json.dumps(record), encoding="utf-8")
            exported.side_effect = [exports["rocq"], b"trial diff"]
            trial.verify(root, root, ["rocq"])
            regressions.assert_called_once_with(root, root, root / "opam-rocq", env.ROCQ_SWITCH)
            regressions.reset_mock()
            os.environ["GUEST_OPAM_CANDIDATE"] = "false"
            (logs / "opam-candidate.patch").unlink()
            exported.side_effect = [exports["rocq"]]
            trial.verify(root, root, ["rocq"])
            regressions.assert_called_once_with(root, root, root / "opam-rocq", env.ROCQ_SWITCH)
            ensure(not (logs / "opam-candidate.patch").exists(),
                   "a production regression replay must not generate a candidate patch")


def _cold_verification() -> None:
    with (patch.dict(os.environ, GUEST_COLD="true", GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="schedule",
                     GITHUB_WORKSPACE=str(trial.ROOT), GITHUB_REF="refs/heads/main", GUEST_OPAM_CANDIDATE="false"),
          patch.object(trial, "verify") as verify, patch.object(trial, "stage") as stage,
          patch.object(trial.sys, "argv", ["opam_candidate.py", "verify", "--toolchain", "rocq"])):
        trial.main()
        verify.assert_called_once_with(trial.ROOT, Path.home() / "freehold-guest", ["rocq"])
        for event, candidate, command in (("schedule", "true", "verify"),
                                          ("workflow_dispatch", "false", "stage"),
                                          ("push", "false", "verify")):
            os.environ.update(GITHUB_EVENT_NAME=event, GUEST_OPAM_CANDIDATE=candidate)
            trial.sys.argv[1:] = [command, "--toolchain", "rocq"] if command == "verify" else [command]
            try:
                trial.main()
            except SystemExit as error:
                ensure(error.code != 0, "expected a refusal")
            else:
                raise AssertionError(f"unexpected permission to {command} on {event}")
        stage.assert_not_called()
        ensure(verify.call_count == 1, "only the scheduled production check can verify here")


def _release_archive() -> None:
    with tempfile.TemporaryDirectory() as scratch:
        opam = Path(scratch)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            fixture = tarfile.TarInfo(f"rocq-{trial.VERSION}/test-suite/bugs/bug_22386.v")
            fixture.size = 1
            archive.addfile(fixture, io.BytesIO(b"x"))
            archive.addfile(tarfile.TarInfo("other.v"), io.BytesIO())
        digest = receipts.digest_bytes(buffer.getvalue())
        source = opam / "download-cache/sha256" / digest[:2] / digest
        source.parent.mkdir(parents=True)
        source.write_bytes(buffer.getvalue())
        with patch.object(trial, "RELEASE_SHA256", digest), patch.object(trial, "BUGS", (22386,)):
            work = opam / "work"
            trial.release_sources(opam, work)
            ensure(list(work.iterdir()) == [work / "bug_22386.v"]
                   and (work / "bug_22386.v").read_bytes() == b"x", "extract only selected assertions")
            source.write_bytes(buffer.getvalue() + b"!")
            try:
                trial.release_sources(opam, opam / "changed")
            except ValueError as error:
                ensure("reviewed archive" in str(error) and not (opam / "changed").exists(),
                       "reject modified source before staging")
            else:
                raise AssertionError("changed Rocq release archive was trusted")


def _regression_checks() -> None:
    sealed = KERNEL_CLEAN.replace("Axioms: <none>", "Axioms:\n    bug_15842.DONTFAIL.id")
    unsafe = sealed.replace("unsafe (co)fixpoints: <none>", "unsafe (co)fixpoints:\n    Bad.loop")
    for norec, recursive, accepted in ((sealed, sealed, True), (KERNEL_CLEAN, sealed, False),
                                       (sealed, KERNEL_CLEAN, False), (sealed, unsafe, False)):
        with tempfile.TemporaryDirectory() as scratch:
            guest = Path(scratch)
            work = guest / "build/rocq-regressions"
            tools = guest / "opam/switch/bin"
            for file in (guest / "logs/proof-gate.lock", work / "bug_15842.v", work / "resolver/tools.txt",
                         tools / "rocq", tools / "rocqchk"):
                file.parent.mkdir(parents=True, exist_ok=True)
                file.touch()
            outputs = [(f"The Rocq Prover, version {trial.VERSION}", ""),
                       (f"The Rocq Proof Checker, version {trial.VERSION}", ""),
                       ("", ""), ("", norec), ("", recursive), ("", "")]
            with (patch.object(trial, "release_sources"), patch.object(trial, "BUGS", (15842,)),
                  patch.object(subprocess, "run", side_effect=[
                      subprocess.CompletedProcess([], 0, stdout=out, stderr=err) for out, err in outputs]) as run):
                try:
                    trial.regressions(guest, guest, guest / "opam", "switch")
                except ValueError as error:
                    ensure(not accepted and ("context" in str(error) or "unsafe" in str(error)), str(error))
                else:
                    calls = [call.args[0] for call in run.call_args_list]
                    ensure(accepted and "-norec" in calls[3] and "-norec" not in calls[4]
                           and calls[5][0] == "bash", "both checker modes and the resolver must run")
            ensure((guest / "logs/rocq-regressions/result.json").exists() == accepted,
                   "publish a regression receipt only on exact contexts")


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
            Case("only selected layers own guest recipe hashes", _recipe_layers, lane="guest"),
            Case("candidate runs cannot supply production evidence", _candidate_is_separate),
            Case("candidate snapshots must match the re-export", _candidate_exports),
            Case("scheduled cold proof checks preserve the staging boundary", _cold_verification),
            Case("only verified release fixtures are staged", _release_archive),
            Case("candidate kernel contexts must match in both modes", _regression_checks),
            Case("guest selections preserve lane and toolchain ownership", _selection, lane="guest"),
            Case("invalid guest selections allocate no matrix", _refusals, lane="guest"),
            Case("full acceptance overrides selective handoffs", _full_overrides, lane="guest")]
