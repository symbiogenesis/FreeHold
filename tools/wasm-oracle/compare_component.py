#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fresh, source-bound reference IPC comparison through the Wasm oracle's switch.

Run in WSL with the locked wasm group and --out in the assigned native lane.
Wasmtime is the default. --engine node selects Node and --trial-wasmtime
compares both engines. Unless --switch names another, use the switch imported
from the [qualified snapshot](../opam/certirocq.lock). --oracle-snapshot
selects a candidate's frozen export for qualification without installing it.
See the [component contract](../../docs/implementation/contracts/compiler-component.md).
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vos import asm, assembly_sources, env, gallina, image, proof_staging, receipts, trace
from vos import compiler_component as cc
from vos import compiler_diff as cd
from vos.jsonutil import unique_object

# The switch the Wasm side compiles in by default, the oracle's declared one, and the
# Rocq release its prover must report. K-117 reads both here.
SWITCH = gallina.ORACLE_SWITCH
ROCQ_VERSION = gallina.ORACLE_ROCQ_VERSION
# The declared switch's snapshot, including its frozen CertiRocq source recipe.
SNAPSHOT = "tools/opam/certirocq.lock"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def require(test: bool, why: str) -> None:
    if not test:
        raise ValueError(why)


def compile_reference(root: Path, work: Path, before: dict[str, str],
                      compile_source: Callable[[Path], None]) -> proof_staging.Staged:
    """Compile every local import before the IPC root, retaining exact input bytes."""
    staged = proof_staging.stage(root, work, ("EndpointIPC.v",))
    require(staged.inputs == before, "proof inputs changed before staging")
    for source in staged.sources:
        compile_source(source)
    staged.validate(root)
    return staged


class Target:
    """Private compiler and full-suite emulator inputs for the two-arm comparison."""

    def __init__(self, args: argparse.Namespace, root: Path, out: Path) -> None:
        compiler = Path(args.compiler).resolve()
        config = out / "compcert.ini"
        config.write_bytes(args.compiler_config.read_bytes())
        snapshot = Path(args.model_snapshot).resolve()
        simulator = snapshot / "sail_riscv_sim"
        model_path = snapshot / "model-build.json"
        model_receipt_sha256 = sha(model_path)
        model = json.loads(model_path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        stages = model.get("stages")
        require(type(model.get("exit_code")) is int and model["exit_code"] == 0
                and isinstance(stages, dict) and set(stages) == {"configure", "build", "ctest"}
                and all(type(code) is int and code == 0 for code in stages.values()),
                "model build did not pass")
        require(sha(simulator) == model["artifacts"]["c_emulator/sail_riscv_sim"], "model binary drift")
        model_sources = {name: digest for name, digest in model["identity"]["inputs"].items()
                         if name.startswith("model/")}
        require(receipts.inputs(root, "model") == model_sources, "complete model source roster differs")
        require(sha(snapshot / "model-build.log") == model["log_sha256"], "model log drift")
        profile = out / "profile.json"
        profile.write_bytes((root / "model/config/verifiedos.json").read_bytes())
        self.compiler = compiler
        self.config = config
        self.simulator = simulator
        self.profile = profile
        self.model_identity = model["identity"]
        self.model_sources = model_sources
        self.model_receipt = model_path
        self.receipt_sha256 = model_receipt_sha256
        self.tools = {str(path): sha(path) for path in (compiler, config, simulator, profile,
                                                        snapshot / "model-build.log")}

    def verify(self, root: Path) -> None:
        require(receipts.inputs(root, "model") == self.model_sources
                and sha(self.model_receipt) == self.receipt_sha256,
                "model source roster or receipt changed during comparison")

    def execute(self, stage: Path, label: str, source: Path, ids: tuple[str, ...], *,
                mutant: bool) -> tuple[cc.Observation, dict[str, object]]:
        compiled = cd.compile_c([str(self.compiler), "-conf", str(self.config), "-fverifiedos-typed"],
                                source, stage / "compiled")
        save(stage / "compile.json", cd.compiled_json(compiled))
        require(compiled.stream is not None and compiled.exit_code == 0, "component C lowering failed: " + compiled.diagnostics)
        if compiled.stream is None:
            raise ValueError("missing compiler stream")
        setup = "        li t0, __vos_observed\n        csetaddr ca0, c4, t0\n        call main\n"
        prologue = cd.PROLOGUE.replace("        call    main\n", setup)
        stream = cd.compose(compiled.stream, prologue) + f"\n.align 3\n__vos_observed:\n.space {(len(ids)+1)*8}\n"
        (stage / "composed.s").write_text(stream, encoding="utf-8", newline="\n")
        sections, symbols, entry = asm.Assembler(stream, label).assemble()
        elf = stage / "ipc_vector.elf"
        image.write_elf(elf, sections, symbols, entry)
        argv = [str(self.simulator), "--config", str(self.profile), "--trace-commit", "--inst-limit", "10000000", str(elf)]
        before = time.monotonic()
        target = subprocess.run(argv, cwd=stage, text=True, capture_output=True, timeout=180, check=False)
        require(target.returncode == int(mutant), "unexpected emulator process status")
        raw = target.stdout + target.stderr
        (stage / "trace.log").write_text(raw, encoding="utf-8", newline="\n")
        verdict, code, _ = cd.htif_verdict(raw, target.returncode)
        require(code is not None and verdict in ("pass", "fail") and code < cd.TRAP_BASE, "target fault or incomplete output")
        start_address = symbols["__vos_observed"][1]
        slots: dict[int, int] = {}
        for record in trace.normalize_commit(raw.splitlines()):
            words = record.split()
            if words[0] != "W":
                continue
            address, width = int(words[1], 16), int(words[2])
            if address < start_address + (len(ids)+1)*8 and address + width > start_address:
                require(width == 8 and address % 8 == 0 and words[3] == "0", "malformed component output store")
                index = (address - start_address) // 8
                require(index not in slots, "duplicate component output store")
                slots[index] = int(words[4], 16)
        require(set(slots) == set(range(len(ids)+1)) and slots[len(ids)] == len(ids), "missing or extra target observation")
        require(all(slots[i] in (0, 1) for i in range(len(ids))), "non-Boolean target observation")
        if code is None:
            raise ValueError("missing target first failure")
        target_text = cc.encode(ids, tuple(bool(slots[i]) for i in range(len(ids))), code)
        (stage / "target.json").write_text(target_text, encoding="utf-8", newline="\n")
        return cc.decode(target_text, ids), {"target_argv": argv, "target_exit": target.returncode,
                                            "target_seconds": time.monotonic() - before}


def arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--engines-only", action="store_true",
                        help="compare Node and Wasmtime on fresh vectors without the private target arm")
    for name in ("compiler", "compiler-config", "model-snapshot"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--switch", default=SWITCH)
    engines = parser.add_mutually_exclusive_group()
    engines.add_argument("--engine", choices=("node", "wasmtime"),
                         help="single host engine for the target comparison (default: wasmtime)")
    engines.add_argument("--trial-wasmtime", action="store_true",
                         help="run Node and Wasmtime, require vector agreement and check runtime controls")
    parser.add_argument("--oracle-snapshot", type=Path,
                        help="candidate frozen opam export; defaults to the declared oracle snapshot")
    args = parser.parse_args(argv)
    # Dual-engine receipts always bind host.json to Node and wasmtime.json to Wasmtime.
    if args.engine is None:
        args.engine = "node" if args.trial_wasmtime else "wasmtime"
    inputs = (args.compiler, args.compiler_config, args.model_snapshot)
    if args.engines_only:
        if any(inputs) or not args.trial_wasmtime:
            parser.error("--engines-only requires --trial-wasmtime and no target inputs")
    elif not all(inputs):
        parser.error("component comparison requires --compiler, --compiler-config and --model-snapshot")
    return args


def main() -> int:
    args = arguments(None)
    root = Path(__file__).resolve().parents[2]
    proof_entries = ("EndpointIPC.v",)
    proof_inputs = proof_staging.inputs(root, proof_entries)
    oracle_snapshot = (args.oracle_snapshot or root / SNAPSHOT).resolve()
    out = Path(args.out).resolve()
    temporary = os.environ.get("RUNNER_TEMP")
    hosted = (args.engines_only and os.environ.get("GITHUB_ACTIONS") == "true"
              and temporary and Path(temporary).is_absolute()
              and Path(temporary).resolve() in out.parents)
    local = (out.is_relative_to(Path("/root/build")) and len(out.parts) > 4
             and out.parts[3].startswith("lane-"))
    require(sys.platform == "linux" and bool(local or hosted), "use a dedicated native lane or runner output")
    out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    steps: list[dict[str, object]] = []

    def execute(name: str, command: list[str], cwd: Path, timeout: int = 600) -> subprocess.CompletedProcess[str]:
        # No step answers a question: each runs with no standard input and in the
        # declining environment, so an opam read over a root whose format upgrade cannot
        # be made in memory declines it and fails rather than waiting on a prompt its
        # captured output hides or rewriting the root one way on the caller's OPAMYES.
        before = time.monotonic()
        done = subprocess.run(command, cwd=cwd, text=True, capture_output=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL,
                              env=env.declining_environment())
        (out / (name + ".stdout")).write_text(done.stdout, encoding="utf-8", newline="\n")
        (out / (name + ".stderr")).write_text(done.stderr, encoding="utf-8", newline="\n")
        steps.append({"name": name, "argv": command, "cwd": str(cwd), "exit": done.returncode,
                      "seconds": time.monotonic() - before,
                      "stdout_sha256": sha(out / (name + ".stdout")),
                      "stderr_sha256": sha(out / (name + ".stderr"))})
        save(out / "steps.json", steps)
        require(done.returncode == 0, f"{name} failed: {done.stderr[-1500:]}")
        return done

    selected = [root / name for name in (
        "proofs/EndpointIPC.v", "tools/wasm-oracle/ipc_oracle.v", "tools/wasm-oracle/ipc_oracle.c",
        "tools/wasm-oracle/compare_component.py", "tools/vos/compiler_component.py", "tools/vos/compiler_diff.py",
        *assembly_sources.PACKAGE, "tools/generated/dialect-table.json", "docs/implementation/contracts/compiler-component.md")]
    selected.append(oracle_snapshot)
    wasmtime = [sys.executable, str(root / "tools/wasm-oracle/run_wasmtime.py")]
    if args.engine == "node":
        selected.extend(root / "tools/wasm-oracle" / name for name in ("node.sh", "run_vector.mjs"))
    if args.trial_wasmtime or args.engine == "wasmtime":
        selected.extend(root / name for name in (
            "tools/wasm-oracle/run_wasmtime.py", "tools/pyproject.toml", "tools/uv.lock"))
    if args.trial_wasmtime:
        selected.extend(root / name for name in (
            "tools/wasm-oracle/run_demo.mjs", "tools/wasm-oracle/run_session.mjs",
            "components/wasm-host/test/object_access.mjs"))
    selected += [root / name for name in proof_inputs]
    selected += sorted((root / "tools/vos").rglob("*.py"))
    sources = {str(path): sha(path) for path in selected}
    target = None if args.engines_only else Target(args, root, out)
    producer = out / "producer"
    producer.mkdir()
    execute("package-export", ["opam", "switch", "export", "--full", "--freeze", "--switch=" + args.switch,
                               str(producer / "packages.export")], out)
    package_export = (producer / "packages.export").read_text(encoding="utf-8")
    require(cc.matches_oracle_snapshot(package_export, oracle_snapshot.read_text(encoding="utf-8")),
            "oracle installed packages or frozen CertiRocq source recipe differ from the selected snapshot")
    prefix = Path(execute("switch-prefix", ["opam", "var", "prefix", "--switch=" + args.switch], out).stdout.strip())
    require(prefix.is_absolute() and prefix.is_dir(), "invalid oracle switch prefix")
    installed_metadata = (prefix / ".opam-switch/packages"
                          / f"rocq-certirocq.{gallina.CERTIROCQ_VERSION}" / "opam")
    installed_metadata_bytes = installed_metadata.read_bytes()
    require(cc.matches_installed_oracle(installed_metadata_bytes.decode("utf-8"),
                                       oracle_snapshot.read_text(encoding="utf-8"),
                                       gallina.CERTIROCQ_VERSION),
            "last-installed CertiRocq recipe differs from the selected snapshot")
    (producer / "certirocq-installed.opam").write_bytes(installed_metadata_bytes)
    coqc = prefix / "bin/coqc"
    tool_paths = [coqc, prefix / "bin/ocamlrun"]
    def library_manifest() -> dict[str, str]:
        return {str(path.relative_to(prefix)): sha(path) for path in sorted((prefix / "lib").rglob("*"))
                if path.is_file() and path.suffix in (".vo", ".cmxs", ".so", ".cma", ".cmxa")}

    libraries = library_manifest()
    require(bool(libraries) and any("CertiRocq" in name for name in libraries), "missing Wasm producer libraries")
    save(producer / "libraries.json", libraries)
    tool_ids = {str(path): sha(path) for path in tool_paths}
    version = execute("prover-version", ["opam", "exec", "--switch=" + args.switch, "--", str(coqc), "--version"], out)
    require(cc.reports_release(version.stdout, ROCQ_VERSION),
            f"the {args.switch} switch's prover is not Rocq {ROCQ_VERSION}")
    host_command = wasmtime
    if args.engine == "node":
        node_sh = root / "tools/wasm-oracle/node.sh"
        node_probe = execute("node-identity", ["sh", str(node_sh), "-p", "process.execPath"], out)
        node = Path(node_probe.stdout.strip())
        tool_ids[str(node)] = sha(node)
        host_command = [str(node), "--stack-size=10000000", str(root / "tools/wasm-oracle/run_vector.mjs")]
    wasmtime_identity = None
    if args.trial_wasmtime or args.engine == "wasmtime":
        wasmtime_identity = execute("wasmtime-identity", [*wasmtime, "--identity"], out).stdout
        tool_ids[sys.executable] = sha(Path(sys.executable))
    if args.trial_wasmtime:
        execute("wasmtime-controls", [*wasmtime, "--controls"], out)
    if target is not None:
        tool_ids.update(target.tools)
    representation = prefix / "lib/coq/user-contrib/CertiRocq/CodegenWasm/LambdaANF_to_Wasm.v"
    shutil.copy2(representation, producer / "LambdaANF_to_Wasm.v")
    # For full snapshots, recipe comparison includes source/patch provenance: a package
    # at the same version cannot qualify as the snapshot's backported producer.
    declared = args.switch == SWITCH and oracle_snapshot == (root / SNAPSHOT).resolve()
    legacy = cc.legacy_oracle_snapshot(oracle_snapshot.read_text(encoding="utf-8"))
    save(producer / "identity.json", {"switch": args.switch, "tools": tool_ids,
        "wasmtime": (json.loads(wasmtime_identity, object_pairs_hook=unique_object)
                     if wasmtime_identity is not None else None),
        "package_export_sha256": sha(producer / "packages.export"), "libraries_sha256": sha(producer / "libraries.json"),
        "oracle_snapshot": str(oracle_snapshot), "oracle_snapshot_sha256": sha(oracle_snapshot),
        "installed_metadata": str(installed_metadata),
        "installed_metadata_sha256": sha(producer / "certirocq-installed.opam"),
        "certirocq_recipe_sha256": hashlib.sha256(json.dumps(
            cc.package_recipe(package_export, "rocq-certirocq"), separators=(",", ":")).encode()).hexdigest(),
        "representation_sha256": sha(representation),
        "source_provenance_checked": not legacy,
        "scope": "legacy oracle switch, matching its snapshot's installed package versions" if legacy
                 else "the declared oracle switch, matching its frozen source recipe and packages" if declared
                 else "candidate oracle switch, matching the selected frozen snapshot"})
    gallina_source = (root / "tools/wasm-oracle/ipc_oracle.v").read_text(encoding="utf-8")
    c_source = (root / "tools/wasm-oracle/ipc_oracle.c").read_text(encoding="utf-8")
    observed_g, observed_c, ids = cc.wrappers(gallina_source, c_source)
    save(out / "population.json", ids)
    population_digest = sha(out / "population.json")
    observations: dict[str, tuple[cc.Observation, cc.Observation]] = {}
    rows: list[dict[str, object]] = []
    proof_stages: list[proof_staging.Staged] = []
    for mutant in (False, True):
        label = "mask-mutant" if mutant else "positive"
        stage = out / label
        stage.mkdir()
        g, c = observed_g, observed_c
        if mutant:
            require(g.count("(upto 31).") == 1 and c.count("upto(31, masks)") == 1,
                    "semantic mutation site missing or ambiguous")
            g, c = g.replace("(upto 31).", "(upto 32)."), c.replace("upto(31, masks)", "upto(32, masks)")
        def compile_source(proof: Path, label: str = label, stage: Path = stage) -> None:
            execute(label + "-" + proof.stem,
                    ["opam", "exec", "--switch=" + args.switch, "--", str(coqc), proof.name], stage)

        staged = compile_reference(root, stage, proof_inputs, compile_source)
        proof_stages.append(staged)
        (stage / "ipc_oracle.v").write_text(g, encoding="utf-8", newline="\n")
        execute(label + "-ipc_oracle",
                ["opam", "exec", "--switch=" + args.switch, "--", str(coqc), "ipc_oracle.v"], stage)
        staged.validate(root)
        wasm = stage / "ipc_oracle.ipc_checks.wasm"
        require(wasm.is_file() and wasm.stat().st_size > 0, "Wasm compiler emitted no current module")
        wasm_digest = sha(wasm)
        host = execute(label + "-wasm", [*host_command, str(wasm), str(out / "population.json")], stage)
        primary = cc.decode(host.stdout, ids)
        host_observation = primary
        if args.trial_wasmtime:
            alternate = execute(label + "-wasmtime", [*wasmtime, str(wasm), str(out / "population.json")], stage)
            host_observation = cc.decode(alternate.stdout, ids)
            cc.compare(primary, host_observation)
            (stage / "wasmtime.json").write_text(alternate.stdout, encoding="utf-8", newline="\n")
        (stage / "host.json").write_text(host.stdout, encoding="utf-8", newline="\n")
        details: dict[str, object] = {}
        if target is None:
            peer = primary
        else:
            source = stage / "ipc_vector.c"
            source.write_text(c, encoding="utf-8", newline="\n")
            peer, details = target.execute(stage, label, source, ids, mutant=mutant)
        require(sha(wasm) == wasm_digest and sha(out / "population.json") == population_digest,
                "Wasm or population changed during comparison")
        observations[label] = host_observation, peer
        rows.append({"name": label, "population": len(ids), "first_failure": peer.first_failure,
                     "false_positions": [i for i, value in enumerate(peer.values, 1) if not value],
                     **details,
                     "files": {str(path.relative_to(stage)): sha(path) for path in stage.rglob("*") if path.is_file()}})
    cross_controls = cc.comparison_controls(
        ids, observations["positive"], observations["mask-mutant"],
        names=("wasmtime", "node") if target is None else ("host", "target"))
    if wasmtime_identity is not None:
        require(execute("wasmtime-final", [*wasmtime, "--identity"], out).stdout == wasmtime_identity,
                "Wasmtime installation changed during comparison")
    require(all(sha(Path(path)) == digest for path, digest in sources.items()), "source changed during comparison")
    for staged in proof_stages:
        staged.validate(root)
    require(proof_staging.inputs(root, proof_entries) == proof_inputs,
            "proof dependency membership changed during comparison")
    require(all(sha(Path(path)) == digest for path, digest in tool_ids.items()), "tool changed during comparison")
    require(library_manifest() == libraries, "oracle library content or membership changed during comparison")
    require(installed_metadata.read_bytes() == installed_metadata_bytes,
            "last-installed CertiRocq recipe changed during comparison")
    execute("package-reexport", ["opam", "switch", "export", "--full", "--freeze", "--switch=" + args.switch,
                                 str(producer / "packages.final.export")], out)
    require(cc.matches_oracle_snapshot((producer / "packages.final.export").read_text(encoding="utf-8"),
                                      package_export), "oracle packages or source recipe changed during comparison")
    if target is not None:
        target.verify(root)
    require({str(path) for path in (root / "tools/vos").rglob("*.py")} <= set(sources),
            "tool source membership changed during comparison")
    if target is None:
        schema = "freehold-wasm-engine-comparison/1"
        scope = "Node and Wasmtime only. No contained compiler or Sail comparison."
    else:
        schema = "verifiedos-reference-component-comparison-v1"
        scope = "finite authored-C reference comparison; no extraction/refinement proof"
    save(out / "result.json", {"schema": schema, "passed": True, "target_compared": target is not None,
        "engine": args.engine, "wasmtime_compared": wasmtime_identity is not None,
        "sources": sources, "proof_inputs": proof_inputs, "tools": tool_ids,
        "producer_identity_sha256": sha(producer / "identity.json"),
        "population_sha256": population_digest, "rows": rows, "cross_controls": cross_controls,
        "coordinate_controls": len(ids), "model_source_identity": target.model_identity if target else None,
        "model_receipt_sha256": target.receipt_sha256 if target else None,
        "steps_sha256": sha(out / "steps.json"), "seconds": time.monotonic()-started,
        "scope": scope + ("" if declared else "; Wasm producer outside the declared oracle switch")})
    for row in rows:
        print(row["name"], "agrees at", len(ids), "positions; first failure", row["first_failure"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
