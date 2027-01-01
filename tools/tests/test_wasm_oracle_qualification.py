# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the fresh, replay and cross-architecture oracle checks."""

import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ci import bootstrap_oracle as bootstrap
from ci import wasm_oracle_qualification as oracle
from tests.harness import TOOLS, Case, ensure
from vos import compiler_component as component
from vos import gallina, opam_client, proofaudit, receipts, wasm_fixture, yamlutil

_REVISION = "1" * 40
_REPO = "https://github.com/owner/repo"
_RUN = _REPO + "/actions/runs/123"


def _refuse(check: Callable[[], object], reason: str) -> None:
    try:
        check()
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason}, got {error}")
        return
    raise AssertionError(f"expected refusal for {reason}")


def _consumers() -> None:
    names = component.population(oracle.ipc_source())
    fault = ""

    def run(argv: tuple[str, ...], *, cwd: Path, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        item = argv[-1]
        module = Path(item).stem
        output, error, code = "", "", 0
        if item == "--version":
            output = f"The Rocq Prover, version {gallina.ORACLE_ROCQ_VERSION}\n"
        elif item.endswith(".wasm"):
            negative = item.startswith("ipc_negative.")
            output = "false\n" if negative else "true\n"
            code = int(negative)
            if negative and "run_wasmtime.py" in argv[1] and fault == "trap":
                output, error = "", "trap"
        elif "-silent" in argv:
            ensure("-admit" not in argv and "EndpointIPC" in argv and all(
                name in argv and name + "Check" in argv for name in oracle.SCALARS
            ), "kernel check omitted a consumer or admitted a library")
            error = ("\nCONTEXT SUMMARY\n===============\n* Theory: Set is predicative\n"
                     "* Theory: Rewrite rules are not allowed\n* Axioms:\n    Core.f\n"
                     + "".join(f"* {section}: <none>\n" for section in proofaudit.KERNEL_UNSAFE))
        elif module.endswith("Inventory"):
            name = module.removesuffix("Inventory")
            output = f"{proofaudit.EMPTY_BLACKLIST}\n{name}.sample: bool\n"
        elif module.endswith("Assumptions"):
            name = module.removesuffix("Assumptions")
            ensure("Set Printing Fully Qualified." not in (cwd / item).read_text(encoding="utf-8"),
                   "the oracle uses a printing option unavailable in Rocq 9.1")
            if fault == "assumption" and name == "ipc_oracle":
                output = f"{proofaudit.MARKER}{name}.sample\nAxioms:\nCore.f : bool\n"
            elif fault != "omission":
                output = f"{proofaudit.MARKER}{name}.sample\nClosed under the global context\n"
        elif module in oracle.SCALARS:
            wasm = cwd / f"{module}.{oracle.SCALARS[module]}.wasm"
            wasm.write_bytes(b"fixture")
            if module != "demo":
                negative = "(upto 32)." in (cwd / item).read_text(encoding="utf-8")
                answer = "false" if negative and fault != "wrong" else "true"
                output = f"= {len(names)} : nat\n= {answer} : bool\n"
        return subprocess.CompletedProcess(argv, code, output, error)

    with TemporaryDirectory() as directory, patch.object(oracle.subprocess, "run", side_effect=run):
        root = Path(directory)
        (root / "proofs").mkdir()
        (root / "proofs/EndpointIPC.v").write_bytes(b"Definition example := true.")
        (root / "bin").mkdir()
        for tool in ("coqc", "coqchk"):
            (root / "bin" / tool).write_bytes(tool.encode())
        with patch.object(oracle, "TOOLS", root / "tools"):
            oracle.consumers(root / "ok", root, "test", root)
            result = oracle.read(root / "consumers.json")
            ensure(set(oracle.SCALARS) <= set(result["symbols"]), "missing consumer assumptions")
            ensure(result["kernel_axioms"] == ["Core.f"], "missing recursive dependency axioms")
            for case, reason in (("wrong", "kernel answer"), ("trap", "Boolean"),
                                 ("omission", "assumption responses"),
                                 ("assumption", "ipc_oracle.sample has unexpected assumptions")):
                fault = case
                _refuse(lambda case=case: oracle.consumers(root / case, root, "test", root), reason)


def _hosted_schedule() -> None:
    def exercise(tmp: Path, jobs: int, failure: str) -> None:
        root, out = tmp / "oracle-tools", tmp / "evidence"
        switch = gallina.ORACLE_SWITCH
        barrier = threading.Barrier(2, timeout=5)
        finished: list[str] = []

        def finish(name: str) -> None:
            if jobs > 1:
                barrier.wait()
            elif name == "vectors":
                ensure(finished == ["scalar"], "consumer work exceeded the single worker budget")
            finished.append(name)
            if failure == name:
                raise ValueError(name + " failed")

        def scalar(work: Path, evidence: Path, name: str, prefix: Path) -> None:
            ensure(work == root / "consumers" and evidence == out and name == switch
                   and prefix == root / "opam-oracle" / switch, "unexpected scalar staging")
            finish("scalar")

        def run(argv: list[str], *, check: bool, **_kwargs: object) -> None:
            ensure(check, "hosted commands must propagate errors")
            if argv[-1] == "test_wasm_host":
                return
            if argv[1].endswith("bootstrap_oracle.py"):
                for suffix in ("json", "export"):
                    (root / f"{switch}.{suffix}").write_bytes(b"fixture")
                return
            ensure(argv[1:] == [str(oracle.ORACLE / "compare_component.py"), "--engines-only",
                                "--switch", switch, "--oracle-snapshot", str(bootstrap.LOCK),
                                "--trial-wasmtime", "--out", str(out / "vectors")], "unexpected vector staging")
            finish("vectors")

        def measure(folder: Path, revision: str, machine: str) -> None:
            ensure(sorted(finished) == ["scalar", "vectors"] and folder == out / "vectors",
                   "paired timing began before both consumers finished")

        def native() -> None:
            oracle.native(tmp, "qualified", "x86_64", _REVISION, _RUN, 1)

        with (patch.dict(os.environ), patch.object(oracle.env, "worker_jobs", return_value=jobs),
              patch.object(oracle.guest, "prepare_root", oracle.guest.claim_root),
              patch.object(oracle.guest, "system_packages") as packages,
              patch.object(oracle, "consumers", scalar), patch.object(subprocess, "run", run),
              patch.object(oracle, "measure", side_effect=measure) as timed,
              patch.object(oracle, "stage_record", return_value={}) as record):
            if failure:
                _refuse(native, failure + " failed")
                timed.assert_not_called()
                record.assert_not_called()
            else:
                native()
                timed.assert_called_once()
                record.assert_called_once()
            ensure("ccache" in packages.call_args.args[2], "missing bootstrap compiler cache")
            ensure(sorted(finished) == ["scalar", "vectors"], "unfinished consumer work")

    for jobs, failure in ((1, ""), (2, ""), (2, "scalar"), (2, "vectors")):
        with TemporaryDirectory() as directory:
            exercise(Path(directory), jobs, failure)


def _stage(folder: Path, stage: str, machine: str, export: bytes = b"candidate") -> None:
    vectors = folder / "vectors"
    (vectors / "producer").mkdir(parents=True, exist_ok=True)
    root = folder.parent / "oracle-tools"
    switch, commands = bootstrap.recipe(stage != "qualified")
    if stage == "replay":
        (folder / "replay.export").write_bytes(export)
        commands = bootstrap.recipe(True, root / f"{switch}.export")[1]
        root /= "replay"
    (folder / "switch.export").write_bytes(export)
    digest = receipts.digest(folder / "switch.export")
    lock = receipts.digest(bootstrap.LOCK) if stage == "qualified" else digest if stage == "replay" else None
    receipts.write(folder / "switch.json", {
        "schema": 1, "switch": switch, "action": "created", "candidate": stage != "qualified",
        "recipe": commands, "repositories": opam_client.frozen_manifest(root / "opam-repositories", bootstrap.REPOSITORIES),
        "installed_recipe_sha256": digest,
        "export_sha256": digest, "lock_sha256": lock, "opam_sha256": opam_client.OPAM_HASHES[machine][1]})
    receipts.write(folder / "consumers.json", {"symbols": {"demo": []}, "kernel_axioms": ["Core.f"]})
    receipts.write(folder / "commands.json", [])
    receipts.write(folder / "producers.json", {})
    identity = vectors / "producer/identity.json"
    receipts.write(identity, {"switch": switch, "oracle_snapshot_sha256": lock or digest,
                              "certirocq_recipe_sha256": digest, "representation_sha256": digest,
                              "installed_metadata_sha256": digest, "package_export_sha256": digest,
                              "wasmtime": {"machine": machine, "lock_sha256": receipts.digest(TOOLS / "uv.lock"),
                                           "wheel": digest, "release": "test", "binding_sha256": digest}})
    ids = component.population(oracle.ipc_source())
    receipts.write(vectors / "population.json", ids)
    transcript = vectors / "wasmtime-controls.stdout"
    receipts.write(transcript, {"passed": True, "refused": ["trap"], "imported_memory": [["copied"]],
                                "session": wasm_fixture.session_trace()})
    receipts.write(vectors / "steps.json", [{"name": "wasmtime-controls", "exit": 0,
                                            "stdout_sha256": receipts.digest(transcript)}])
    (folder / "application.log").write_bytes(b"ok test_wasm_host: fixture")
    failed = ids.index("c_no_proper_mask_is_the_surface") + 1
    rows = []
    measurements = {}
    for name, first in (("positive", 0), ("mask-mutant", failed)):
        path = vectors / name
        path.mkdir(exist_ok=True)
        observation = component.encode(ids, tuple(i != first for i in range(1, len(ids) + 1)), first)
        files = {}
        (path / oracle.WASM).write_bytes(name.encode())
        files[oracle.WASM] = receipts.digest(path / oracle.WASM)
        measurements[name] = {"module_sha256": files[oracle.WASM],
                              "samples_ns": {key: [2] * oracle.PAIRS for key in ("node", "wasmtime")},
                              "median_ns": {"node": 2, "wasmtime": 2}}
        for filename in ("host.json", "wasmtime.json"):
            (path / filename).write_bytes(observation.encode())
            files[filename] = receipts.digest(path / filename)
        rows.append({"name": name, "population": len(ids), "first_failure": first,
                     "false_positions": [first] if first else [], "files": files})
    receipts.write(vectors / "result.json", {
        "schema": "freehold-wasm-engine-comparison/1", "passed": True, "wasmtime_compared": True, "engine": "node",
        "target_compared": False, "rows": rows, "population_sha256": receipts.digest(vectors / "population.json"),
        "producer_identity_sha256": receipts.digest(identity), "coordinate_controls": len(ids),
        "steps_sha256": receipts.digest(vectors / "steps.json"),
        "cross_controls": [f"mutated-{engine}: component value differs at {failed}" for engine in ("wasmtime", "node")]})
    receipts.write(folder / "timings.json", {
        "revision": _REVISION, "machine": machine, "measurements": measurements,
        "producer_identity_sha256": receipts.digest(identity), "pairs": oracle.PAIRS})
    receipts.write(folder / "stage.json", oracle.stage_record(folder, stage, machine, _REVISION, _RUN, 1))


def _standalone_consumers() -> None:
    """Load the engine comparison and its controls before importing the Wasmtime wheel."""
    command = (
        "from runpy import run_path\n"
        "run_path('run_wasmtime.py')\n"
        "from vos import wasm_controls\n"
        "parse = run_path('compare_component.py')['arguments']\n"
        "parse(['--engines-only', '--trial-wasmtime', '--out', 'fixture'])\n")
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", command],
                            cwd=oracle.ORACLE, env=os.environ | {"CHERIASM_OFFLINE": "1"},
                            capture_output=True, check=False, timeout=30)
    ensure(result.returncode == 0, f"engine setup required another installed package: {result.stderr!r}")


def _join() -> None:
    with TemporaryDirectory() as directory:
        incoming = Path(directory)
        for arch, machine in oracle.MACHINES.items():
            for stage in oracle.STAGES:
                _stage(incoming / f"oracle-{stage}-{arch}", stage, machine)
        (incoming / "unrelated").mkdir()
        joined = oracle.join(incoming, _REVISION, _RUN)
        ensure(len(joined) == len(oracle.MACHINES) * len(oracle.STAGES), "missing stage receipts")
        command = (
            "import json, sys\n"
            "from pathlib import Path\n"
            "from runpy import run_path\n"
            "join = run_path(sys.argv[1])['join']\n"
            "print(json.dumps(join(Path(sys.argv[2]), sys.argv[3], sys.argv[4], run_attempt=1)))\n")
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", command,
                                 str(TOOLS / "ci/wasm_oracle_qualification.py"), str(incoming), _REVISION, _RUN],
                                env=os.environ | {"CHERIASM_OFFLINE": "1"}, capture_output=True, check=False, timeout=30)
        ensure(result.returncode == 0 and json.loads(result.stdout) == joined,
               f"isolated receipt replay must produce the same stage digests: {result.stderr!r}")
        _refuse(lambda: oracle.join(incoming, "2" * 40, _RUN), "producer")
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN + "0"), "revision")
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN, run_attempt=2), "attempt")
        replay = incoming / "oracle-replay-ARM64"
        receipts.write(replay / "stage.json", {**oracle.read(replay / "stage.json"), "run_attempt": 2})
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), "attempt")
        _stage(replay, "replay", "aarch64", b"other")
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), "independent replay")
        _stage(replay, "replay", "aarch64")
        (replay / "replay.export").write_bytes(b"different input")
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), "replay input")
        _stage(replay, "replay", "aarch64")
        for stage in ("candidate", "replay"):
            folder = incoming / f"oracle-{stage}-ARM64"
            reason = "build receipt" if stage == "candidate" else "replay recipe"
            for field in ("recipe", "repositories"):
                row = oracle.read(folder / "switch.json")
                row[field].pop()
                receipts.write(folder / "switch.json", row)
                receipts.write(folder / "stage.json", oracle.stage_record(folder, stage, "aarch64", _REVISION, _RUN, 1))
                _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), reason)
                _stage(folder, stage, "aarch64")
        _stage(replay, "replay", "aarch64")
        receipts.write(replay / "consumers.json", {"symbols": {"demo": ["Extra.axiom"]}, "kernel_axioms": []})
        receipts.write(replay / "stage.json", oracle.stage_record(replay, "replay", "aarch64", _REVISION, _RUN, 1))
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), "assumptions")
        _stage(replay, "replay", "x86_64")
        _refuse(lambda: oracle.join(incoming, _REVISION, _RUN), "switch identity")


def _workflow() -> None:
    def fields(node: yamlutil.Node) -> dict[str, yamlutil.Node]:
        if not isinstance(node, yamlutil.MappingNode):
            raise TypeError("expected a workflow mapping")
        return yamlutil.fields(node)

    source = (TOOLS.parent / ".github/workflows/wasm-oracle-qualification.yml").read_text(encoding="utf-8")
    jobs = fields(fields(yamlutil.read(source))["jobs"])
    matrix_job = fields(jobs["fresh"])
    strategy = fields(matrix_job["strategy"])
    matrix = fields(strategy["matrix"])
    ensure("needs" not in matrix_job and set(jobs) == {"fresh", "join", "docker"}
           and fields(jobs["join"])["needs"].value == "fresh" and strategy["fail-fast"].value == "false",
           "the join needs all independent fresh installations")
    for key, expected in (("runner", ["ubuntu-26.04", "ubuntu-26.04-arm"]), ("stage", list(oracle.STAGES))):
        values = matrix[key]
        ensure(isinstance(values, yamlutil.SequenceNode) and [item.value for item in values.value] == expected,
               f"incomplete oracle matrix {key}")
    ensure(oracle.STAGES["replay"] == ("--projected-replay",) and "evidence/*.export" in source
           and "continue-on-error" not in source and 'wasm_oracle_qualification.py --stage "$STAGE"' in source,
           "the replay must run the same checks and retain the input and output locks")
    runner = "tools/ci/wasm_oracle_qualification.py"
    for job, expected_args in (
            ("fresh", ["time", "uv", "run", "--project", "tools", "--locked", "--exact",
                       "--only-group", "wasm", "--no-python-downloads", "python", runner, "--stage", "$STAGE"]),
            ("join", ["python", "-I", "-S", "-B", runner, "--stage", "join"])):
        steps = fields(jobs[job])["steps"]
        if not isinstance(steps, yamlutil.SequenceNode):
            raise TypeError(f"missing {job} steps")
        entries = [fields(step) for step in steps.value]
        actions = {action.value.partition("@")[0]: step for step in entries
                   if isinstance(action := step.get("uses"), yamlutil.ScalarNode)}
        python = fields(actions["actions/setup-python"]["with"])
        command, = (run.value for step in entries if isinstance(run := step.get("run"), yamlutil.ScalarNode))
        ensure(python["python-version-file"].value == "tools/pyproject.toml"
               and ("astral-sh/setup-uv" in actions) == (job == "fresh")
               and shlex.split(command.replace("\\\n", " ")) == expected_args,
               f"{job} must use pinned Python and install Wasmtime only for execution")


def _vector_evidence() -> None:
    with TemporaryDirectory() as directory:
        out = Path(directory)
        _stage(out, "candidate", "x86_64")
        vectors = out / "vectors"
        path = vectors / "result.json"
        report = oracle.read(path)
        receipts.write(path, {**report, "coordinate_controls": 0})
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION, _RUN, 1), "controls")
        for engine in ("host.json", "wasmtime.json"):
            mutant = vectors / "mask-mutant" / engine
            mutant.write_bytes((vectors / "positive" / engine).read_bytes())
            report["rows"][1]["files"][engine] = receipts.digest(mutant)
        receipts.write(path, report)
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION, _RUN, 1), "component value")
        population = vectors / "population.json"
        receipts.write(population, json.loads(population.read_bytes())[::-1])
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION, _RUN, 1), "population")


def _session_evidence() -> None:
    """Rebinding every enclosing file digest cannot replace the observations."""
    with TemporaryDirectory() as directory:
        out = Path(directory)
        _stage(out, "candidate", "x86_64")
        trace = out / "vectors/wasmtime-controls.stdout"
        steps = out / "vectors/steps.json"
        result = out / "vectors/result.json"
        original = trace.read_bytes()
        for fault in ("missing", "module", "reorder", "import", "callback", "result", "trap", "start"):
            controls = json.loads(original)
            session = controls["session"]
            calls, failed = session["runs"]
            match fault:
                case "missing":
                    del controls["session"]
                case "module":
                    session["module_sha256"] = "0" * 64
                case "reorder":
                    calls[1], calls[2] = calls[2], calls[1]
                case "import":
                    calls[1]["imports"] *= 2
                case "callback":
                    calls[2]["imports"][0][1] = calls[2]["page_sha256"]
                case "result":
                    calls[2]["outcome"] = float(calls[2]["outcome"])
                case "trap":
                    calls[-1]["outcome"] = "ready"
                case "start":
                    failed[0]["page_sha256"] = calls[0]["page_sha256"]
            receipts.write(trace, controls)
            actions = json.loads(steps.read_bytes())
            actions[0]["stdout_sha256"] = receipts.digest(trace)
            receipts.write(steps, actions)
            receipts.write(result, {**oracle.read(result), "steps_sha256": receipts.digest(steps)})
            _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION, _RUN, 1), "Wasm session")


def _hosted_controls() -> None:
    with TemporaryDirectory() as directory:
        out = Path(directory)
        _stage(out, "qualified", "x86_64")

        def check() -> None:
            oracle.stage_record(out, "qualified", "x86_64", _REVISION, _RUN, 1)

        log = out / "application.log"
        log.write_bytes(log.read_bytes() + b"\nskipped test_wasm_host: native controls")
        _refuse(check, "application host")
        _stage(out, "qualified", "x86_64")
        timings = oracle.read(out / "timings.json")
        timings["measurements"]["positive"]["samples_ns"]["node"].pop()
        receipts.write(out / "timings.json", timings)
        _refuse(check, "paired timings")
        receipts.write(out / "vectors/wasmtime-controls.stdout", {"passed": True})
        _refuse(check, "imported memory")


def _snapshot() -> None:
    with TemporaryDirectory() as directory:
        out = Path(directory)
        names = ("model-build.json", "model-build.log", "sail_riscv_sim", "system-libraries.json")
        for name in names:
            (out / name).write_bytes(name.encode())
        receipts.write(out / "snapshot.json", {"architecture": "aarch64", "revision": _REVISION,
                                               "files": receipts.file_digests(out, names), "run_url": _RUN})
        oracle.model_snapshot(out, _REVISION, "aarch64", _REPO)
        _refuse(lambda: oracle.model_snapshot(out, _REVISION, "x86_64", _REPO), "architecture")
        _refuse(lambda: oracle.model_snapshot(out, "2" * 40, "aarch64", _REPO), "revision")
        _refuse(lambda: oracle.model_snapshot(out, _REVISION, "aarch64", _REPO + "2"), "repository")
        (out / "sail_riscv_sim").write_bytes(b"changed")
        _refuse(lambda: oracle.model_snapshot(out, _REVISION, "aarch64", _REPO), "inventory")


def _target_comparison() -> None:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        _stage(root, "candidate", "aarch64")
        hosted = root / "vectors"
        local = shutil.copytree(hosted, root / "local")
        compiler = root / "ccomp"
        compiler.write_bytes(b"compiler")

        def check() -> None:
            oracle.compare_target(hosted, local, root / "switch.export", "aarch64", compiler, "model")

        _refuse(check, "comparison")
        report = oracle.read(local / "result.json")
        report.update(schema="verifiedos-reference-component-comparison-v1", engine="wasmtime", target_compared=True,
                      tools={str(compiler.resolve()): receipts.digest(compiler)}, model_receipt_sha256="model")
        report["cross_controls"] = [name.replace("wasmtime", "host").replace("node", "target")
                                    for name in report["cross_controls"]]
        for row in report["rows"]:
            path = local / row["name"]
            shutil.copyfile(path / "wasmtime.json", path / "target.json")
            row["files"]["target.json"] = receipts.digest(path / "target.json")
        receipts.write(local / "result.json", report)
        check()
        compiler.write_bytes(b"stale")
        _refuse(check, "compiler")
        compiler.write_bytes(b"compiler")
        (local / "positive" / oracle.WASM).write_bytes(b"stale")
        _refuse(check, "module differs")
        report["engine"] = "node"
        receipts.write(local / "result.json", report)
        _refuse(check, "comparison")


def _target_driver() -> None:
    """Exercise candidate selection without an opam installation or a private compiler."""
    with TemporaryDirectory() as directory:
        lane = Path(directory)
        model = lane / "model"
        model.mkdir()
        names = ("model-build.json", "model-build.log", "sail_riscv_sim", "system-libraries.json")
        for name in names:
            (model / name).write_bytes(name.encode())
        receipts.write(model / "snapshot.json", {"architecture": "aarch64", "revision": _REVISION,
                                                 "files": receipts.file_digests(model, names), "run_url": _RUN})
        incoming = lane / "incoming"
        for arch, machine in oracle.MACHINES.items():
            for stage in oracle.STAGES:
                _stage(incoming / f"oracle-{stage}-{arch}", stage, machine)
        out = lane / "target"
        args = oracle.arguments(["--stage", "target", "--candidate-oracle", "--candidate-compiler",
                                 "--incoming", str(incoming), "--model-snapshot", str(model),
                                 "--compiler", "ccomp", "--compiler-config", "compcert.ini", "--out", str(out)])
        selected = incoming.resolve() / "oracle-candidate-ARM64/switch.export"

        def run(argv: list[str], *, check: bool) -> None:
            ensure(check and argv[argv.index("--engine") + 1] == "wasmtime" and "--trial-wasmtime" not in argv,
                   "the native run must exercise standalone Wasmtime")
            ensure(argv[argv.index("--oracle-snapshot") + 1] == str(selected), "wrong oracle export")
            receipts.write(out / "vectors/result.json", {"test": True})

        tools = oracle.paired_benchmark
        with (patch.object(oracle, "sys", platform="linux", executable="python"),
              patch.object(oracle.env, "lane_of", return_value="test"),
              patch.object(oracle.env, "lane_root", return_value=lane),
              patch.object(tools, "require_clean_checkout"), patch.object(tools, "verify_unchanged_checkout"),
              patch.object(oracle.compiler_provenance, "read", return_value=({}, {})) as provenance,
              patch.object(oracle.guest, "prepare_root", return_value=out / "oracle-tools"),
              patch.object(bootstrap, "native") as install,
              patch.object(oracle.subprocess, "run", side_effect=run),
              patch.object(oracle, "compare_target") as checked):
            oracle.target_run(args, _REVISION, "aarch64")
            install.assert_called_once_with(out / "oracle-tools", True, selected)
            checked.assert_called_once()
            ensure("opam-20261224" in str(provenance.call_args.args[1]), "production lock used for Q45")
            result = oracle.read(out / "qualification.json")
            ensure(result["passed"] is True and result["oracle_snapshot_sha256"] == receipts.digest(selected)
                   and result["result_sha256"] == receipts.digest(out / "vectors/result.json"), "unbound result")
            _refuse(lambda: oracle.target_run(args, _REVISION, "aarch64"), "fresh output")


def cases() -> list[Case]:
    return [Case("independent kernel and both scalar engines distinguish failure and refusal", _consumers),
            Case("engine consumers load without other installed packages", _standalone_consumers),
            Case("bounded consumer overlap requires both successes before timing", _hosted_schedule),
            Case("oracle joins require an exact replay and unchanged assumptions on both hosts", _join),
            Case("both replay imports start beside the candidate builds", _workflow),
            Case("engine comparison redecodes both vectors and checks controls", _vector_evidence),
            Case("session evidence rejects missing or changed observations after rehashing", _session_evidence),
            Case("paired timings, imported memory and native application controls are mandatory", _hosted_controls),
            Case("complete model snapshot matches the run and architecture", _snapshot),
            Case("standalone Wasmtime target requires the exact hosted modules", _target_comparison),
            Case("candidate export and private compiler select one fresh target run", _target_driver)]
