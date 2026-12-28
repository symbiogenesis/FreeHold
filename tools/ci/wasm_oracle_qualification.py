#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build or replay a fresh hosted oracle, then compare the two architectures."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

from ci import bootstrap_guest as guest  # noqa: E402
from ci import bootstrap_oracle as bootstrap  # noqa: E402
from vos import compiler_component as component  # noqa: E402
from vos import (  # noqa: E402
    gallina,
    jsonutil,
    opam_client,
    proof_staging,
    proofaudit,
    receipts,
)

ORACLE = TOOLS / "wasm-oracle"
STAGES = {"qualified": (), "candidate": ("--candidate",), "replay": ("--replay-candidate",)}
MACHINES = {"ARM64": "aarch64", "X64": "x86_64"}
SCALARS = {"demo": "oracle_demo", "ipc_oracle": "ipc_oracle", "ipc_negative": "ipc_oracle"}
VECTOR_FILES = ("result.json", "population.json", "steps.json", "producer/identity.json",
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


def vectors(folder: Path, switch: str, snapshot: str, machine: str) -> None:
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
    require(result["schema"] == "freehold-wasm-engine-comparison/1"
            and result["passed"] is True and result["wasmtime_compared"] is True
            and result["target_compared"] is False
            and result["population_sha256"] == receipts.digest(folder / "population.json")
            and result["steps_sha256"] == receipts.digest(folder / "steps.json")
            and result["producer_identity_sha256"] == receipts.digest(producer)
            and result["coordinate_controls"] == len(ids)
            and result["cross_controls"] == [f"mutated-{name}: component value differs at {failed}"
                                              for name in ("wasmtime", "node")],
            "incomplete engine comparison or controls")
    for row, (name, first) in zip(result["rows"], (("positive", 0), ("mask-mutant", failed)), strict=True):
        positions = [first] if first else []
        require(row["name"] == name and row["population"] == len(ids)
                and row["first_failure"] == first and row["false_positions"] == positions,
                f"incorrect {name} result")
        expected = component.Observation(tuple(i != first for i in range(1, len(ids) + 1)), first)
        for engine in ("host.json", "wasmtime.json"):
            path = folder / name / engine
            require(row["files"][engine] == receipts.digest(path), f"{name}/{engine} changed")
            component.compare(expected, component.decode(path.read_text(encoding="utf-8"), ids))


def stage_record(out: Path, stage: str, machine: str, revision: str) -> dict[str, object]:
    """Recompute what each upload claims before replay or comparison."""
    receipt = read(out / "switch.json")
    switch = bootstrap.recipe(stage != "qualified")[0]
    export = receipts.digest(out / "switch.export")
    lock = receipts.digest(bootstrap.LOCK) if stage == "qualified" else export if stage == "replay" else None
    require(receipt["schema"] == 1 and receipt["action"] == "created"
            and receipt["switch"] == switch and receipt["candidate"] is (stage != "qualified")
            and receipt["lock_sha256"] == lock and receipt["export_sha256"] == export
            and receipt["opam_sha256"] == opam_client.OPAM_HASHES[machine][1],
            "switch identity, fresh installation, export or replay differs")
    vectors(out / "vectors", switch, lock or export, machine)
    names = ("switch.json", "switch.export", "consumers.json", "commands.json", "producers.json",
             *(f"vectors/{name}" for name in VECTOR_FILES))
    return {"schema": 1, "stage": stage, "machine": machine, "revision": revision,
            "files": {name: receipts.digest(out / name) for name in names}}


def verify(out: Path, stage: str, machine: str, revision: str) -> None:
    require(read(out / "stage.json") == stage_record(out, stage, machine, revision),
            f"{stage} on {machine} differs from its revision or recorded evidence")


def native(tmp: Path, stage: str, machine: str, revision: str) -> None:
    root, out = tmp / "oracle-tools", tmp / "evidence"
    require(not root.exists(), "a hosted oracle needs a fresh root")
    out.mkdir()
    root = guest.prepare_root(root)
    candidate = stage != "qualified"
    switch = bootstrap.recipe(candidate)[0]
    if stage == "replay":
        incoming = tmp / "candidate"
        verify(incoming, "candidate", machine, revision)
        for suffix in ("export", "json"):
            shutil.copyfile(incoming / f"switch.{suffix}", root / f"{switch}.{suffix}")
        bootstrap.replay_input(root)

    with (out / "packages.log").open("w", encoding="utf-8") as log:
        guest.system_packages(True, log, (*guest.packages(("rocq",)), "clang", "curl", "gzip", "xz-utils"))
    active = root / "replay" if stage == "replay" else root
    try:
        subprocess.run([sys.executable, str(TOOLS / "ci/bootstrap_oracle.py"),
                        "--root", str(root), *STAGES[stage]], check=True)
    finally:
        log_path = active / f"{switch}.log"
        if log_path.exists():
            shutil.copyfile(log_path, out / "bootstrap.log")
    for suffix in ("export", "json"):
        shutil.copyfile(active / f"{switch}.{suffix}", out / f"switch.{suffix}")
    opam = active / ("opam-candidate" if candidate else "opam-oracle")
    os.environ.update(OPAMROOT=str(opam), NODE_TOOLCHAIN_ROOT=str(tmp / "oracle-node"),
                      PATH=str(active / "bin") + os.pathsep + os.environ["PATH"])
    consumers(active / "consumers", out, switch, opam / switch)
    snapshot = active / f"{switch}.export" if candidate else bootstrap.LOCK
    subprocess.run([sys.executable, str(ORACLE / "compare_component.py"), "--engines-only",
                    "--switch", switch, "--oracle-snapshot", str(snapshot),
                    "--trial-wasmtime", "--out", str(out / "vectors")], check=True)
    receipts.write(out / "stage.json", stage_record(out, stage, machine, revision))


def join(incoming: Path, revision: str) -> None:
    """Require the same consumer assumptions, kernel context and vectors on all six runners."""
    baseline = incoming / "oracle-qualified-X64"
    for arch, machine in MACHINES.items():
        candidate = incoming / f"oracle-candidate-{arch}"
        for stage in STAGES:
            folder = incoming / f"oracle-{stage}-{arch}"
            verify(folder, stage, machine, revision)
            require(read(folder / "consumers.json") == read(baseline / "consumers.json"),
                    f"{stage} on {machine}: consumer sources, statements, assumptions or kernel context differ")
            if stage == "replay":
                require(receipts.digest(folder / "switch.export") == receipts.digest(candidate / "switch.export"),
                        f"independent replay differs from the original {machine} candidate")
    print("All consumer, engine and replay checks agree. The separate contained-C comparison is pending.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=(*STAGES, "join"))
    stage = parser.parse_args().stage
    revision = os.environ["GITHUB_SHA"]
    tmp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=TOOLS, text=True).strip()
    require(sys.platform == "linux" and os.environ["GITHUB_REF"] == "refs/heads/main"
            and actual == revision, "expected the dispatched main revision on Linux")
    if stage == "join":
        join(tmp / "incoming", revision)
    else:
        native(tmp, stage, platform.machine(), revision)


if __name__ == "__main__":
    main()
