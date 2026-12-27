# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the fresh, replay and cross-architecture oracle checks."""

import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ci import bootstrap_oracle as bootstrap
from ci import wasm_oracle_qualification as oracle
from tests.harness import TOOLS, Case, ensure
from vos import compiler_component as component
from vos import gallina, opam_client, proofaudit, receipts

_REVISION = "1" * 40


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


def _stage(folder: Path, stage: str, machine: str, export: bytes = b"candidate") -> None:
    vectors = folder / "vectors"
    (vectors / "producer").mkdir(parents=True, exist_ok=True)
    switch = bootstrap.recipe(stage != "qualified")[0]
    (folder / "switch.export").write_bytes(export)
    digest = receipts.digest(folder / "switch.export")
    lock = receipts.digest(bootstrap.LOCK) if stage == "qualified" else digest if stage == "replay" else None
    receipts.write(folder / "switch.json", {
        "schema": 1, "switch": switch, "action": "created", "candidate": stage != "qualified",
        "export_sha256": digest, "lock_sha256": lock, "opam_sha256": opam_client.OPAM_HASHES[machine][1]})
    receipts.write(folder / "consumers.json", {"symbols": {"demo": []}, "kernel_axioms": ["Core.f"]})
    receipts.write(folder / "commands.json", [])
    receipts.write(folder / "producers.json", {})
    identity = vectors / "producer/identity.json"
    receipts.write(identity, {"switch": switch, "oracle_snapshot_sha256": lock or digest,
                              "wasmtime": {"machine": machine, "lock_sha256": receipts.digest(TOOLS / "uv.lock")}})
    ids = component.population(oracle.ipc_source())
    receipts.write(vectors / "population.json", ids)
    receipts.write(vectors / "steps.json", [])
    failed = ids.index("c_no_proper_mask_is_the_surface") + 1
    rows = []
    for name, first in (("positive", 0), ("mask-mutant", failed)):
        path = vectors / name
        path.mkdir(exist_ok=True)
        observation = component.encode(ids, tuple(i != first for i in range(1, len(ids) + 1)), first)
        files = {}
        for filename in ("host.json", "wasmtime.json"):
            (path / filename).write_bytes(observation.encode())
            files[filename] = receipts.digest(path / filename)
        rows.append({"name": name, "population": len(ids), "first_failure": first,
                     "false_positions": [first] if first else [], "files": files})
    receipts.write(vectors / "result.json", {
        "schema": "freehold-wasm-engine-comparison/1", "passed": True, "wasmtime_compared": True,
        "target_compared": False, "rows": rows, "population_sha256": receipts.digest(vectors / "population.json"),
        "producer_identity_sha256": receipts.digest(identity), "coordinate_controls": len(ids),
        "steps_sha256": receipts.digest(vectors / "steps.json"),
        "cross_controls": [f"mutated-{engine}: component value differs at {failed}" for engine in ("wasmtime", "node")]})
    receipts.write(folder / "stage.json", oracle.stage_record(folder, stage, machine, _REVISION))


def _join() -> None:
    with TemporaryDirectory() as directory:
        incoming = Path(directory)
        for arch, machine in oracle.MACHINES.items():
            for stage in oracle.STAGES:
                _stage(incoming / f"oracle-{stage}-{arch}", stage, machine)
        oracle.join(incoming, _REVISION)
        _refuse(lambda: oracle.join(incoming, "2" * 40), "revision")
        replay = incoming / "oracle-replay-ARM64"
        _stage(replay, "replay", "aarch64", b"other")
        _refuse(lambda: oracle.join(incoming, _REVISION), "independent replay")
        _stage(replay, "replay", "aarch64")
        receipts.write(replay / "consumers.json", {"symbols": {"demo": ["Extra.axiom"]}, "kernel_axioms": []})
        receipts.write(replay / "stage.json", oracle.stage_record(replay, "replay", "aarch64", _REVISION))
        _refuse(lambda: oracle.join(incoming, _REVISION), "assumptions")
        _stage(replay, "replay", "x86_64")
        _refuse(lambda: oracle.join(incoming, _REVISION), "switch identity")


def _vector_evidence() -> None:
    with TemporaryDirectory() as directory:
        out = Path(directory)
        _stage(out, "candidate", "x86_64")
        vectors = out / "vectors"
        path = vectors / "result.json"
        report = oracle.read(path)
        receipts.write(path, {**report, "coordinate_controls": 0})
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION), "controls")
        for engine in ("host.json", "wasmtime.json"):
            mutant = vectors / "mask-mutant" / engine
            mutant.write_bytes((vectors / "positive" / engine).read_bytes())
            report["rows"][1]["files"][engine] = receipts.digest(mutant)
        receipts.write(path, report)
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION), "component value")
        population = vectors / "population.json"
        receipts.write(population, json.loads(population.read_bytes())[::-1])
        _refuse(lambda: oracle.stage_record(out, "candidate", "x86_64", _REVISION), "population")


def cases() -> list[Case]:
    return [Case("independent kernel and both scalar engines distinguish failure and refusal", _consumers),
            Case("oracle joins require an exact replay and unchanged assumptions on both hosts", _join),
            Case("engine comparison redecodes both vectors and checks controls", _vector_evidence)]
