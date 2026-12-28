#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare fresh hosted oracles and join them to a private, source-bound target run."""

import argparse
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from ci import bootstrap_guest as guest  # noqa: E402
from ci import bootstrap_oracle as bootstrap  # noqa: E402
from ci import paired_benchmark  # noqa: E402
from vos import compiler_component as component  # noqa: E402
from vos import (  # noqa: E402
    compiler_provenance,
    env,
    gallina,
    jsonutil,
    opam_client,
    proof_staging,
    proofaudit,
    receipts,
)

ORACLE = TOOLS / "wasm-oracle"
STAGES = {"qualified": (), "candidate": ("--candidate",), "replay": ("--projected-replay",)}
MACHINES = {"ARM64": "aarch64", "X64": "x86_64"}
SCALARS = {"demo": "oracle_demo", "ipc_oracle": "ipc_oracle", "ipc_negative": "ipc_oracle"}
WASM = "ipc_oracle.ipc_checks.wasm"
PAIRS = 7
VECTOR_FILES = ("result.json", "population.json", "steps.json", "producer/identity.json", "wasmtime-controls.stdout",
                *(f"{arm}/{engine}.json" for arm in ("positive", "mask-mutant")
                  for engine in ("host", "wasmtime")))


def read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes(), object_pairs_hook=jsonutil.unique_object)
    if not isinstance(value, dict):
        raise TypeError(f"expected a JSON object in {path}")
    return value


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def ipc_source() -> str:
    return (ORACLE / "ipc_oracle.v").read_text(encoding="utf-8")


def scalar_sources() -> dict[str, str]:
    ipc = ipc_source()
    require(ipc.count("(upto 31).") == 1, "expected exactly one IPC mask bound")
    return {"demo": (ORACLE / "demo.v").read_text(encoding="utf-8"), "ipc_oracle": ipc,
            "ipc_negative": ipc.replace("(upto 31).", "(upto 32).")}


def consumers(work: Path, out: Path, switch: str, prefix: Path) -> None:
    """Recompile every dependency and audit all checked roots, including the widened mask."""
    work.mkdir()
    staged = proof_staging.stage(TOOLS.parent, work, ("EndpointIPC.v",))
    steps: list[dict[str, object]] = []

    def run(*argv: str, status: int = 0) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(argv, check=False, cwd=work, capture_output=True, text=True, encoding="utf-8")
        steps.append({"argv": argv, "exit": result.returncode,
                      "stdout": result.stdout, "stderr": result.stderr})
        receipts.write(out / "commands.json", steps)
        require(result.returncode == status, f"{argv} returned {result.returncode}: {result.stderr}")
        return result

    opam = ("opam", "exec", f"--switch={switch}", "--")
    compiler, checker = (prefix / "bin" / name for name in ("coqc", "coqchk"))
    tools = {str(path): receipts.digest(path) for path in (compiler, checker)}
    require(component.reports_release(run(*opam, str(compiler), "--version").stdout,
                                      gallina.ORACLE_ROCQ_VERSION), "unexpected oracle prover")

    def compile_source(module: str, source: str | None = None) -> str:
        name = f"{module}.v"
        if source is not None:
            (work / name).write_text(source, encoding="utf-8", newline="\n")
        return run(*opam, str(compiler), "-q", "-Q", ".", "", name).stdout

    modules = [source.stem for source in staged.sources]
    for module in modules:
        compile_source(module)
    sources = scalar_sources()
    ids = component.population(sources["ipc_oracle"])
    wasm: dict[str, str] = {}
    for module, entry in SCALARS.items():
        answer = "false" if module == "ipc_negative" else "true"
        output = compile_source(module, sources[module])
        if module != "demo":
            require(output.split() == ["=", str(len(ids)), ":", "nat", "=", answer, ":", "bool"],
                    f"unexpected kernel answer for {module}: {output}")
        # Force the kernel to check conversion too, independently of Compute and of both engines.
        check = f"Require {module}.\nExample answer : {module}.{entry} = {answer} := eq_refl.\n"
        if module != "demo":
            check = ("Require EndpointIPC.\n" + check
                     + f"Example count : EndpointIPC.count_of {module}.ipc_checks = {len(ids)} := eq_refl.\n")
        compile_source(module + "Check", check)
        modules.extend((module, module + "Check"))
        filename = f"{module}.{entry}.wasm"
        wasm[filename] = receipts.digest(work / filename)
        for engine in (("sh", str(ORACLE / "node.sh"), "--stack-size=10000000", str(ORACLE / "run_demo.mjs")),
                       (sys.executable, str(ORACLE / "run_wasmtime.py"))):
            value = run(*engine, filename, status=int(answer == "false"))
            require(value.stdout == answer + "\n", f"{module}: missing or incorrect Boolean from {engine}")
            require(receipts.digest(work / filename) == wasm[filename], f"{module} Wasm changed")

    inventory: dict[str, list[proofaudit.Symbol]] = {}
    for module in modules:
        listing = compile_source(module + "Inventory", proofaudit.inventory_query(module))
        symbols = proofaudit.inventory(listing, module)
        require(bool(symbols), f"empty inventory for {module}")
        query = proofaudit.assumption_query(module, symbols)
        proofaudit.assumptions(compile_source(module + "Assumptions", query), symbols)
        for symbol in symbols:
            require(not symbol["assumptions"],
                    f"{symbol['name']} has unexpected assumptions: {symbol['assumptions']}")
        inventory[module] = symbols
    result = run(*opam, str(checker), "-silent", "-o", "-Q", ".", "", *modules)
    # The compatibility launcher can warn before the native summary.
    _, header, summary = result.stderr.partition(proofaudit.KERNEL_CONTEXT[0])
    axioms = proofaudit.oracle_kernel_context(header + summary)
    staged.validate(TOOLS.parent)
    require(sources == scalar_sources() and all(
        (work / f"{name}.v").read_text(encoding="utf-8") == source for name, source in sources.items()
    ), "oracle consumers changed during qualification")
    require(all(receipts.digest(Path(path)) == digest for path, digest in tools.items()),
            "consumer tools changed during qualification")
    receipts.write(out / "consumers.json", {
        "sources": {name: receipts.digest(work / f"{name}.v") for name in modules},
        "symbols": inventory, "kernel_axioms": sorted(axioms)})
    receipts.write(out / "producers.json", {"tools": tools, "wasm": wasm})


def vectors(folder: Path, switch: str, snapshot: str, machine: str, *, target: bool = False) -> None:
    """Bind both complete observations to the population and the unique mask failure."""
    ids = component.population(ipc_source())
    require(json.loads((folder / "population.json").read_bytes()) == list(ids), "population changed")
    failed = ids.index("c_no_proper_mask_is_the_surface") + 1
    result = read(folder / "result.json")
    producer = folder / "producer/identity.json"
    identity = read(producer)
    require(identity["switch"] == switch and identity["oracle_snapshot_sha256"] == snapshot
            and identity["wasmtime"]["machine"] == machine
            and identity["wasmtime"]["lock_sha256"] == receipts.digest(TOOLS / "uv.lock"),
            "vector producer does not match this switch, snapshot, architecture or runtime lock")
    schema = "verifiedos-reference-component-comparison-v1" if target else "freehold-wasm-engine-comparison/1"
    names = ("host", "target") if target else ("wasmtime", "node")
    require(result["schema"] == schema and result["engine"] == ("wasmtime" if target else "node")
            and result["passed"] is True and result["wasmtime_compared"] is True
            and result["target_compared"] is target
            and result["population_sha256"] == receipts.digest(folder / "population.json")
            and result["steps_sha256"] == receipts.digest(folder / "steps.json")
            and result["producer_identity_sha256"] == receipts.digest(producer)
            and result["coordinate_controls"] == len(ids)
            and result["cross_controls"] == [f"mutated-{name}: component value differs at {failed}"
                                              for name in names],
            "incomplete engine comparison or controls")
    if not target:
        transcript = folder / "wasmtime-controls.stdout"
        controls = read(transcript)
        steps = json.loads((folder / "steps.json").read_bytes(), object_pairs_hook=jsonutil.unique_object)
        control, = (step for step in steps if step["name"] == "wasmtime-controls")
        require(control["exit"] == 0 and control["stdout_sha256"] == receipts.digest(transcript)
                and controls["passed"] is True and controls["refused"] and controls["imported_memory"],
                "missing Wasmtime or imported memory controls")
    for row, (name, first) in zip(result["rows"], (("positive", 0), ("mask-mutant", failed)), strict=True):
        positions = [first] if first else []
        require(row["name"] == name and row["population"] == len(ids)
                and row["first_failure"] == first and row["false_positions"] == positions,
                f"incorrect {name} result")
        expected = component.Observation(tuple(i != first for i in range(1, len(ids) + 1)), first)
        for engine in ("host.json", "target.json" if target else "wasmtime.json"):
            path = folder / name / engine
            require(row["files"][engine] == receipts.digest(path), f"{name}/{engine} changed")
            component.compare(expected, component.decode(path.read_text(encoding="utf-8"), ids))


def measure(folder: Path, revision: str, machine: str) -> None:
    """On a hosted runner, time fresh processes on the same two compiled modules."""
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("ORACLE_RUNNER") == "github-hosted",
            "paired engine measurements run on GitHub-hosted runners only")
    node = subprocess.check_output(["sh", str(ORACLE / "node.sh"), "-p", "process.execPath"], text=True).strip()
    commands = {"node": [node, "--stack-size=10000000", str(ORACLE / "run_vector.mjs")],
                "wasmtime": [sys.executable, str(ORACLE / "run_wasmtime.py")]}
    result = read(folder / "result.json")
    ids = component.population(ipc_source())
    population = folder / "population.json"
    measurements = {}
    for row in result["rows"]:
        path = folder / row["name"] / WASM
        argv = {key: [*command, str(path), str(population)] for key, command in commands.items()}
        samples: dict[str, list[int]] = {key: [] for key in commands}
        for index in range(-1, PAIRS):
            for side in paired_benchmark.paired_order(index):
                engine = "node" if side == "baseline" else "wasmtime"
                before = time.perf_counter_ns()
                answer = subprocess.run(argv[engine], capture_output=True, text=True, timeout=150, check=True)
                elapsed = time.perf_counter_ns() - before
                component.verify_mask(ids, component.decode(answer.stdout, ids), mutant=row["name"] == "mask-mutant")
                require(receipts.digest(path) == row["files"][WASM]
                        and receipts.digest(population) == result["population_sha256"],
                        "timed input changed")
                if index >= 0:
                    samples[engine].append(elapsed)
        measurements[row["name"]] = {"argv": argv, "module_sha256": row["files"][WASM],
                                     "samples_ns": samples,
                                     "median_ns": {key: statistics.median(times) for key, times in samples.items()}}
    require(all(receipts.digest(Path(path)) == result["tools"][path] for path in (node, sys.executable)),
            "engine executable changed")
    receipts.write(folder.parent / "timings.json", {
        "revision": revision, "machine": machine, "workers": 1, "warmups": 1, "pairs": PAIRS,
        "first": "node", "order": "alternating", "measurements": measurements,
        "producer_identity_sha256": result["producer_identity_sha256"]})


def stage_record(out: Path, stage: str, machine: str, revision: str, run_url: str, run_attempt: int) -> dict[str, object]:
    """Recompute what each upload claims before replay or comparison."""
    require(type(run_attempt) is int and run_attempt > 0, "invalid workflow attempt")
    receipt = read(out / "switch.json")
    switch = bootstrap.recipe(stage != "qualified")[0]
    export = receipts.digest(out / "switch.export")
    lock = receipts.digest(bootstrap.LOCK) if stage == "qualified" else export if stage == "replay" else None
    require(receipt["schema"] == 1 and receipt["action"] == "created"
            and receipt["switch"] == switch and receipt["candidate"] is (stage != "qualified")
            and receipt["lock_sha256"] == lock and receipt["export_sha256"] == export
            and receipt["opam_sha256"] == opam_client.OPAM_HASHES[machine][1],
            "switch identity, fresh installation, export or replay differs")
    if stage == "replay":
        require((out / "replay.export").read_bytes() == (out / "switch.export").read_bytes(),
                "independent replay input differs from its re-export")
    vectors(out / "vectors", switch, lock or export, machine)
    producer = read(out / "vectors/producer/identity.json")
    require(producer["package_export_sha256"] == export
            and producer["installed_metadata_sha256"] == receipt["installed_recipe_sha256"],
            "vector producer differs from the installed oracle")
    timings = read(out / "timings.json")
    require(timings["revision"] == revision and timings["machine"] == machine
            and timings["producer_identity_sha256"] == receipts.digest(out / "vectors/producer/identity.json")
            and timings["pairs"] == PAIRS, "timed producer differs")
    for row in read(out / "vectors/result.json")["rows"]:
        measurement = timings["measurements"][row["name"]]
        require(measurement["module_sha256"] == row["files"][WASM], "timed module differs")
        for engine in ("wasmtime", "node"):
            samples = measurement["samples_ns"][engine]
            require(isinstance(samples, list) and len(samples) == PAIRS
                    and all(type(n) is int and n > 0 for n in samples)
                    and statistics.median(samples) == measurement["median_ns"][engine], "invalid paired timings")
    if stage == "qualified":
        log = (out / "application.log").read_text(encoding="utf-8")
        require("ok test_wasm_host:" in log and "skipped test_wasm_host:" not in log
                and "no cases selected" not in log, "incomplete application host controls")
    names = ("switch.json", "switch.export", "consumers.json", "commands.json", "producers.json", "timings.json",
             *(("application.log",) if stage == "qualified" else ()),
             *(("replay.export",) if stage == "replay" else ()),
             *(f"vectors/{name}" for name in VECTOR_FILES))
    return {"schema": 2, "stage": stage, "machine": machine, "revision": revision,
            "run_url": run_url, "run_attempt": run_attempt,
            "files": {name: receipts.digest(out / name) for name in names}}


def verify(out: Path, stage: str, machine: str, revision: str, run_url: str, run_attempt: int) -> None:
    record = read(out / "stage.json")
    require(type(record["run_attempt"]) is int and record == stage_record(
        out, stage, machine, revision, run_url, run_attempt),
        f"{stage} on {machine} differs from its revision, run attempt or recorded evidence")


def native(tmp: Path, stage: str, machine: str, revision: str, run_url: str, run_attempt: int) -> None:
    root, out = tmp / "oracle-tools", tmp / "evidence"
    require(not root.exists(), "a hosted oracle needs a fresh root")
    out.mkdir()
    root = guest.prepare_root(root)
    candidate = stage != "qualified"
    switch = bootstrap.recipe(candidate)[0]
    with (out / "packages.log").open("w", encoding="utf-8") as log:
        guest.system_packages(True, log, (*guest.packages(("rocq",)), "clang", "ccache", "curl", "gzip", "xz-utils"))
    if not candidate:
        with (out / "application.log").open("w", encoding="utf-8") as log:
            subprocess.run([sys.executable, str(TOOLS / "run.py"), "test", "--only", "test_wasm_host"],
                           check=True, stdout=log, stderr=subprocess.STDOUT)
    active = root / "replay" if stage == "replay" else root
    try:
        subprocess.run([sys.executable, str(TOOLS / "ci/bootstrap_oracle.py"),
                        "--root", str(root), *STAGES[stage]], check=True)
    finally:
        log_path = active / f"{switch}.log"
        if log_path.exists():
            shutil.copyfile(log_path, out / "bootstrap.log")
        if stage == "replay" and (root / "projection.log").exists():
            shutil.copyfile(root / "projection.log", out / "projection.log")
    if stage == "candidate":
        bootstrap.replay_input(root)
    if stage == "replay":
        shutil.copyfile(root / f"{switch}.export", out / "replay.export")
    for suffix in ("export", "json"):
        shutil.copyfile(active / f"{switch}.{suffix}", out / f"switch.{suffix}")
    opam = active / ("opam-candidate" if candidate else "opam-oracle")
    os.environ.update(OPAMROOT=str(opam), NODE_TOOLCHAIN_ROOT=str(tmp / "oracle-node"),
                      PATH=str(active / "bin") + os.pathsep + os.environ["PATH"])
    snapshot = active / f"{switch}.export" if candidate else bootstrap.LOCK
    compare = [sys.executable, str(ORACLE / "compare_component.py"), "--engines-only",
               "--switch", switch, "--oracle-snapshot", str(snapshot),
               "--trial-wasmtime", "--out", str(out / "vectors")]
    # Both checks read the finished switch and stage separate proof trees.
    # Wait for both before measuring so the benchmark has the runner to itself.
    with ThreadPoolExecutor(max_workers=min(2, env.worker_jobs(2048, label="oracle"))) as pool:
        scalar = pool.submit(consumers, active / "consumers", out, switch, opam / switch)
        comparison = pool.submit(subprocess.run, compare, check=True)
        scalar.result()
        comparison.result()
    measure(out / "vectors", revision, machine)
    receipts.write(out / "stage.json", stage_record(out, stage, machine, revision, run_url, run_attempt))


def _compare_replay(candidate: Path, replay: Path, machine: str) -> None:
    """Check the original build receipt against the independent runner's input location."""
    receipt = read(replay / "switch.json")
    recipe = receipt.get("recipe")
    if not (isinstance(recipe, list) and len(recipe) > 1 and isinstance(recipe[1], list)
            and len(recipe[1]) > 3 and isinstance(recipe[1][3], str)):
        raise ValueError("missing replay import command")
    snapshot = Path(recipe[1][3])
    root = snapshot.parent
    switch, commands = bootstrap.recipe(True, snapshot)
    require(root.is_absolute() and root.name == "oracle-tools" and snapshot.name == f"{switch}.export"
            and recipe == [list(command) for command in commands]
            and receipt["repositories"] == opam_client.frozen_manifest(
                root / "replay/opam-repositories", bootstrap.REPOSITORIES), "independent replay recipe differs")
    export = candidate / "switch.export"
    bootstrap.verify_candidate(root, read(candidate / "switch.json"), export)
    require(export.read_bytes() == (replay / "replay.export").read_bytes(),
            f"independent replay differs from the original {machine} candidate")


def join(incoming: Path, revision: str, run_url: str, *, run_attempt: int | None = None) -> dict[str, str]:
    """Require the same consumer assumptions, kernel context and vectors on all six runners."""
    baseline = incoming / "oracle-qualified-X64"
    if run_attempt is None:
        run_attempt = int(read(baseline / "stage.json")["run_attempt"])
    stages = {}
    for arch, machine in MACHINES.items():
        candidate = incoming / f"oracle-candidate-{arch}"
        for stage in STAGES:
            folder = incoming / f"oracle-{stage}-{arch}"
            verify(folder, stage, machine, revision, run_url, run_attempt)
            stages[folder.name] = receipts.digest(folder / "stage.json")
            require(read(folder / "vectors/wasmtime-controls.stdout") == read(baseline / "vectors/wasmtime-controls.stdout"),
                    f"{stage} on {machine}: Wasmtime controls differ")
            require(read(folder / "consumers.json") == read(baseline / "consumers.json"),
                    f"{stage} on {machine}: consumer sources, statements, assumptions or kernel context differ")
            if stage == "replay":
                _compare_replay(candidate, folder, machine)
    return stages


def model_snapshot(folder: Path, revision: str, machine: str, repository: str) -> dict[str, Any]:
    """Check the entire unpacked snapshot before invoking its executable."""
    record = read(folder / "snapshot.json")
    require(record["architecture"] == machine and record["revision"] == revision
            and re.fullmatch(re.escape(repository) + r"/actions/runs/[1-9]\d*", record["run_url"]) is not None,
            "expected a hosted model snapshot for this repository, revision and architecture")
    files = {}
    for path in folder.rglob("*"):
        require(not path.is_symlink(), "indirect model snapshot entry")
        if path.is_file() and path != folder / "snapshot.json":
            files[path.relative_to(folder).as_posix()] = receipts.digest(path)
    require({"model-build.json", "model-build.log", "sail_riscv_sim", "system-libraries.json"} <= files.keys()
            and files == record["files"], "model snapshot file inventory differs")
    return record


def compare_target(hosted: Path, local: Path, snapshot: Path, machine: str, compiler: Path,
                   model_sha256: str) -> None:
    """Recheck both engines against the target, including crossed and corrupted observations."""
    reference = read(hosted / "producer/identity.json")
    vectors(local, reference["switch"], receipts.digest(snapshot), machine, target=True)
    producer = read(local / "producer/identity.json")
    require(all(producer[field] == reference[field] for field in
                ("package_export_sha256", "certirocq_recipe_sha256", "representation_sha256"))
            and all(producer["wasmtime"][field] == reference["wasmtime"][field]
                    for field in ("release", "wheel", "binding_sha256")), "local and hosted Wasm producers differ")
    result = read(local / "result.json")
    require(result["model_receipt_sha256"] == model_sha256
            and result["tools"][str(compiler.resolve())] == receipts.digest(compiler),
            "target compiler or model receipt differs")
    ids = component.population(ipc_source())
    for row, prior in zip(result["rows"], read(hosted / "result.json")["rows"], strict=True):
        arm = row["name"]
        require(row["files"][WASM] == prior["files"][WASM] == receipts.digest(local / arm / WASM),
                f"{arm} module differs from the hosted trial")
    for engine, filename in (("node", "host.json"), ("wasmtime", "wasmtime.json")):
        pairs = []
        for arm in ("positive", "mask-mutant"):
            observed = component.decode((hosted / arm / filename).read_text(encoding="utf-8"), ids)
            target = component.decode((local / arm / "target.json").read_text(encoding="utf-8"), ids)
            pairs.append((observed, target))
        component.comparison_controls(ids, pairs[0], pairs[1], names=(engine, "target"))


def target_run(args: argparse.Namespace, revision: str, machine: str) -> None:
    """Consume a successful hosted run in the assigned private compiler lane."""
    root = TOOLS.parent
    lane = env.lane_of(root, declared=False)
    out = args.out.resolve()
    require(sys.platform == "linux" and machine in MACHINES.values() and lane != ""
            and env.lane_root(lane).resolve() in out.parents and not out.exists(),
            "use a fresh output under the assigned native Linux lane")
    paired_benchmark.require_clean_checkout(root, "the target comparison needs a clean checkout")
    incoming = args.incoming.resolve(strict=True)
    arch, = (key for key, name in MACHINES.items() if name == machine)
    stage = "candidate" if args.candidate_oracle else "qualified"
    selected = incoming / f"oracle-{stage}-{arch}"
    run_url = read(selected / "stage.json")["run_url"]
    repository = run_url.partition("/actions/runs/")[0]
    require(re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/[1-9]\d*", run_url) is not None,
            "invalid hosted oracle run URL")
    stages = join(incoming, revision, run_url)
    model = args.model_snapshot.resolve(strict=True)
    record = model_snapshot(model, revision, machine, repository)
    model_digest = receipts.digest(model / "snapshot.json")
    lock = root / ("docs/implementation/evidence/opam-20261224/contained-compiler.lock"
                   if args.candidate_compiler else compiler_provenance.LOCK)
    compiler, inputs = compiler_provenance.read(args.compiler, lock)
    snapshot = selected / "switch.export" if args.candidate_oracle else bootstrap.LOCK
    switch = bootstrap.recipe(args.candidate_oracle)[0]
    out.mkdir(parents=True)
    if args.candidate_oracle:
        # Import the exact export from the reviewed run in a new private root.
        bootstrap.native(guest.prepare_root(out / "oracle-tools"), True, snapshot)
    local = out / "vectors"
    subprocess.run([sys.executable, str(ORACLE / "compare_component.py"),
                    "--engine", "wasmtime", "--switch", switch, "--oracle-snapshot", str(snapshot),
                    "--compiler", str(args.compiler), "--compiler-config", str(args.compiler_config),
                    "--model-snapshot", str(model), "--out", str(local)], check=True)
    compare_target(selected / "vectors", local, snapshot, machine, args.compiler,
                   record["files"]["model-build.json"])
    require(stages == join(incoming, revision, run_url) and compiler_provenance.read(args.compiler, lock)
            == (compiler, inputs) and receipts.digest(model / "snapshot.json") == model_digest
            and model_snapshot(model, revision, machine, repository) == record, "target inputs changed")
    paired_benchmark.verify_unchanged_checkout(root, revision)
    receipts.write(out / "qualification.json", {
        "schema": "freehold-wasm-target-qualification/1", "passed": True, "revision": revision,
        "run_url": run_url, "run_attempt": read(selected / "stage.json")["run_attempt"],
        "machine": machine, "stages": stages, "engine": "wasmtime",
        "model_snapshot_sha256": model_digest, "model_run_url": record["run_url"],
        "compiler": compiler, "compiler_inputs": inputs, "oracle_snapshot_sha256": receipts.digest(snapshot),
        "switch": switch, "result_sha256": receipts.digest(local / "result.json")})
    print(f"Wasmtime, Node and the private C target agree. Evidence: {out / 'qualification.json'}")


def arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=(*STAGES, "join", "target"))
    fields = ("incoming", "model-snapshot", "compiler", "compiler-config", "out")
    for field in fields:
        parser.add_argument("--" + field, type=Path)
    parser.add_argument("--candidate-oracle", action="store_true", help="install the reviewed hosted candidate export")
    parser.add_argument("--candidate-compiler", action="store_true", help="check against the Q45 compiler lock")
    args = parser.parse_args(argv)
    paths = [getattr(args, name.replace("-", "_")) for name in fields]
    if args.stage == "target":
        if not all(paths):
            parser.error("target requires --incoming, --model-snapshot, --compiler, --compiler-config and --out")
    elif any(paths) or args.candidate_oracle or args.candidate_compiler:
        parser.error("private comparison arguments require --stage target")
    return args


def main() -> None:
    args = arguments()
    stage = args.stage
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=TOOLS, text=True).strip()
    if stage == "target":
        target_run(args, actual, platform.machine())
        return
    revision = os.environ["GITHUB_SHA"]
    tmp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    run_url = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    run_attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    require(sys.platform == "linux" and os.environ["GITHUB_REF"] == "refs/heads/main"
            and actual == revision, "expected the dispatched main revision on Linux")
    if stage == "join":
        join(tmp / "incoming", revision, run_url, run_attempt=run_attempt)
        print("Consumer, engine and replay checks agree. The separate contained-C comparison is pending.")
    else:
        native(tmp, stage, platform.machine(), revision, run_url, run_attempt)


if __name__ == "__main__":
    main()
