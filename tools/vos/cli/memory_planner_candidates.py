# SPDX-License-Identifier: Apache-2.0
"""Build and compare the optional pinned idealloc candidate behind checked fallback."""

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tarfile
import time
import tomllib
from collections.abc import Generator
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.request import urlopen

from arenaplan import core as planner
from arenaplan import idealloc
from arenaplan.cli import read_json

from vos import arenaplan_pin, env, rust_toolchain
from vos.corpus import find_root
from vos.receipts import digest, download

PIN_PATH = "tools/memory-planner/idealloc.json"
PIN_SCHEMA = "vos-idealloc-pin-v4"
BRIDGE_PATH = f"{arenaplan_pin.package(Path(__file__).resolve().parents[3])}/native/idealloc/bridge.rs"


def native_output(root: Path, output: Path) -> Path:
    root, output = root.resolve(), output.resolve()
    if output.is_relative_to(root) or not output.is_relative_to(Path("/root/build")):
        raise ValueError("idealloc outputs must stay under /root/build outside the checkout")
    output.mkdir(parents=True, exist_ok=True)
    return output


def rust_target() -> str:
    triple = {"x86_64": "x86_64-unknown-linux-gnu",
              "aarch64": "aarch64-unknown-linux-gnu"}.get(platform.machine())
    if platform.system() != "Linux" or triple is None:
        raise ValueError("idealloc demonstration requires a supported 64-bit Linux Rust toolchain")
    return triple


def rust_environment(root: Path, output: Path) -> tuple[str, dict[str, str], dict[str, str]]:
    """Verify all pinned archives before installing Rust in the guest lane."""
    triple = rust_target()
    pin = rust_toolchain.load(root)
    version, components = pin["version"], pin["components"][triple]
    prefix = output / "rust"
    stamp = prefix / "vos-rust-components.json"
    wanted = {"version": version, "target": triple, "components": components}
    try:
        installed = json.loads(stamp.read_text(encoding="utf-8")) == wanted
    except OSError, ValueError:
        installed = False
    if not installed or not (prefix / "bin/cargo").is_file():
        shutil.rmtree(prefix, ignore_errors=True)
        downloads = output / "rust-dist"
        rows = rust_toolchain.archives(pin, triple)
        for name, url, expected in rows:
            if not url.startswith(rust_toolchain.DIST):
                raise ValueError("Rust components come only from the HTTPS distribution server")
            archive = downloads / f"{name}.tar.xz"
            if archive.is_file():
                if digest(archive) == expected:
                    continue
                archive.unlink()
            download(url, archive, expected)
        with (output / "rust-install.log").open("w", encoding="utf-8", newline="") as log:
            for name, _, _ in rows:
                with tarfile.open(downloads / f"{name}.tar.xz") as stream:
                    stream.extractall(downloads, filter="data")
                subprocess.run(["sh", str(downloads / name / "install.sh"), f"--prefix={prefix}",
                                "--disable-ldconfig"], cwd=output, stdout=log, stderr=subprocess.STDOUT,
                               timeout=600, check=True)
        stamp.write_text(json.dumps(wanted, indent=2), encoding="utf-8", newline="")
    process_env = dict(os.environ, CARGO_HOME=str(output / "cargo-home"),
                       RUSTC=str(prefix / "bin/rustc"), CARGO_TARGET_DIR=str(output / "target"))
    process_env["PATH"] = str(prefix / "bin") + os.pathsep + process_env.get("PATH", "")
    return str(prefix / "bin/cargo"), process_env, components


def verify_crate(package_root: Path, archive: Path, checksum: str) -> None:
    """Check Cargo's unpacked inputs against the lock-bound archive without extracting it."""
    if digest(archive) != checksum:
        raise ValueError("Cargo dependency archive differs from pinned lock checksum")
    expected: set[str] = set()
    with tarfile.open(archive, "r:gz") as stream:
        for member in stream.getmembers():
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != package_root.name:
                raise ValueError("Cargo archive path escapes its package")
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError("unsupported Cargo archive entry kind")
            relative = Path(*path.parts[1:])
            target = (package_root / relative).resolve()
            if not target.is_relative_to(package_root.resolve()):
                raise ValueError("Cargo source path escapes package")
            data = stream.extractfile(member)
            if data is None or hashlib.sha256(data.read()).hexdigest() != digest(target):
                raise ValueError("unpacked Cargo source differs from locked archive")
            expected.add(relative.as_posix())
    actual = {path.relative_to(package_root).as_posix() for path in package_root.rglob("*") if path.is_file()}
    if actual - expected - {".cargo-ok", ".cargo-checksum.json"}:
        raise ValueError("unexpected source file in Cargo package")


def _build_copy(root: Path, output: Path, source: Path, pin: dict[str, Any]) -> Path:
    """Validate the override before installers and copy only hash-verified source files."""
    name, versions = pin.get("cargo_lock"), pin.get("cargo_lock_overrides")
    if (not isinstance(name, str) or name in ("", ".", "..")
            or Path(name).name != name or "/" in name or "\\" in name
            or not isinstance(versions, dict)
            or any(not isinstance(key, str) or not isinstance(value, str) for key, value in versions.items())):
        raise ValueError("idealloc needs a local lock override and declared package releases")
    override = (root / PIN_PATH).parent / name
    raw = override.read_bytes()
    rust_toolchain.check_lock_override((source / "Cargo.lock").read_text(encoding="utf-8"),
                                      raw.decode("utf-8"), versions, consumer="idealloc")
    build = output / "build"
    if build.exists():
        shutil.rmtree(build)
    build.mkdir()
    for entry in pin["files"]:
        relative = Path(entry["path"])
        target = build / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / relative, target)
    (build / "Cargo.lock").write_bytes(raw)
    return build


def _source_path(pin: dict[str, Any], relative: Path) -> str:
    """Use the reviewed repository and exact revision, keeping the raw source host fixed."""
    repo, revision = pin.get("repository"), pin.get("commit")
    if (not isinstance(repo, str) or not re.fullmatch(r"https://github\.com/[A-Za-z0-9-]+/idealloc", repo)
            or not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision)):
        raise ValueError("invalid idealloc repository or commit")
    project = repo.removeprefix("https://github.com/")
    return f"{project}/{revision}/{relative.as_posix()}"


def _adapt_bridge(source: bytes) -> bytes:
    """Keep the non-Send placement in one worker and return only the encoded rows."""
    start = b"    let (placement, _untrusted_height) = algo::idealloc(jobs, 1.0, 0, iterations);\n"
    end = b"    fs::write(&args[2], output)?;"
    prefix, _, rest = source.partition(start)
    encoding, _, suffix = rest.partition(end)
    if source.count(start) != 1 or source.count(end) != 1 or not suffix:
        raise ValueError("the pinned ArenaPlan bridge no longer matches the idealloc adapter")
    worker = (b"    // FreeHold selects one worker, the upstream stack size, seed zero and quiet output.\n"
              b"    let output = coreba::pool::with_pool(1, 0, move || {\n"
              b"        let (placement, _untrusted_height) = algo::idealloc(jobs, 1.0, 0, iterations, 0, false);\n")
    body = b"".join(b"    " + line for line in encoding.splitlines(keepends=True))
    return prefix + worker + body + b"        output\n    })?;\n" + end + suffix


def build_idealloc(root: Path, output: Path) -> dict[str, Any]:
    """Build the pinned core and ArenaPlan bridge while the caller holds the output lock."""
    output = native_output(root, output)
    pin = json.loads((root / PIN_PATH).read_text(encoding="utf-8"))
    # Version 4 permits only declared graph-preserving registry lock overrides.
    if pin.get("schema") != PIN_SCHEMA or "rust" in pin:
        raise ValueError(f"unsupported idealloc pin manifest; expected {PIN_SCHEMA}")
    source = output / "upstream"
    for entry in pin["files"]:
        relative = Path(entry["path"])
        target = (source / relative).resolve()
        if relative.is_absolute() or not target.is_relative_to(source):
            raise ValueError("idealloc manifest path escapes source root")
        if not target.is_file() or digest(target) != entry["sha256"]:
            url = f"https://raw.githubusercontent.com/{_source_path(pin, relative)}"
            with urlopen(url, timeout=30) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError(f"idealloc source digest mismatch: {relative}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    upstream_lock = digest(source / "Cargo.lock")
    source = _build_copy(root, output, source, pin)
    workspace = source / "Cargo.toml"
    bridge = source / "coreba/src/bin/vos_bridge.rs"
    bridge.parent.mkdir(parents=True, exist_ok=True)
    bridge.write_bytes(_adapt_bridge((root / BRIDGE_PATH).read_bytes()))
    manifest = source / "coreba/Cargo.toml"
    with manifest.open("a", encoding="utf-8", newline="") as stream:
        stream.write('\n[[bin]]\nname = "vos-idealloc"\npath = "src/bin/vos_bridge.rs"\n')
    cargo, cargo_env, rust_components = rust_environment(root, output)
    command = [cargo, "build", "--locked", "--release", "--jobs", "2", "-p", "coreba", "--bin", "vos-idealloc"]
    begin = time.perf_counter()
    # On a cold Cargo home, metadata downloads every locked crate to read its manifest.
    metadata = subprocess.run([cargo, "metadata", "--locked", "--format-version", "1"],
                              cwd=source, env=cargo_env, capture_output=True, text=True, check=True, timeout=600)
    resolved = json.loads(metadata.stdout)
    packages = resolved["packages"]
    root_id = next(p["id"] for p in packages if p["name"] == "coreba")
    nodes = {node["id"]: node for node in resolved["resolve"]["nodes"]}
    reachable, pending = set(), [root_id]
    while pending:
        identifier = pending.pop()
        if identifier not in reachable:
            reachable.add(identifier)
            pending.extend(dep["pkg"] for dep in nodes[identifier]["deps"])
    closure: list[dict[str, str]] = []
    lock = tomllib.loads((source / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"] if "checksum" in p}
    for package in packages:
        if package["id"] not in reachable:
            continue
        package_root = Path(package["manifest_path"]).parent
        if package["source"] is not None:
            filename = f"{package['name']}-{package['version']}.crate"
            archives = list((output / "cargo-home/registry/cache").glob("*/" + filename))
            if len(archives) != 1:
                raise ValueError("Cargo dependency archive absent or ambiguous")
            verify_crate(package_root, archives[0], checksums[package["name"], package["version"]])
        records = [(p.relative_to(package_root).as_posix(), digest(p))
                   for p in sorted(package_root.rglob("*")) if p.is_file()]
        closure.append({"id": package["id"], "license": package.get("license") or "unspecified",
                        "source_tree_sha256": hashlib.sha256(json.dumps(records).encode()).hexdigest()})
    with (output / "compile.log").open("w", encoding="utf-8", newline="") as log:
        done = subprocess.run(command, cwd=source, env=cargo_env, stdout=log, stderr=subprocess.STDOUT,
                              check=False, timeout=600)
    if done.returncode:
        raise ValueError(f"idealloc build failed; inspect {output / 'compile.log'}")
    executable = output / "target/release/vos-idealloc"
    rustc = Path(cargo_env["RUSTC"])
    receipt = {"schema": "vos-idealloc-build-v4", "commit": pin["commit"], "license": pin["license"],
               "manifest_sha256": digest(root / PIN_PATH), "bridge_sha256": digest(root / BRIDGE_PATH),
               "compiled_bridge_sha256": digest(bridge),
               "rust_pin_sha256": digest(root / rust_toolchain.PATH),
               "workspace_sha256": digest(workspace), "patched_crate_manifest_sha256": digest(manifest),
               "upstream_lock_sha256": upstream_lock,
               "lock_sha256": digest(source / "Cargo.lock"),
               "cargo_lock_overrides": pin["cargo_lock_overrides"], "dependency_closure": closure,
               "command": command, "build_seconds": time.perf_counter() - begin,
               "executable": str(executable), "executable_sha256": digest(executable),
               "compiler": subprocess.run([str(rustc), "-vV"], cwd=output, env=cargo_env,
                                          capture_output=True, text=True, check=True).stdout.strip(),
               "rustc_sha256": digest(rustc), "cargo_sha256": digest(Path(cargo)),
               "rust_component_sha256": rust_components,
               "compile_log_sha256": digest(output / "compile.log")}
    (output / "build-evidence.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8", newline="")
    return receipt


def run(args: argparse.Namespace, root: Path, output: Path) -> tuple[dict[str, Any], bool]:
    """Return the result and whether this run recorded it in the guest directory."""
    if not 0 < args.timeout <= 300 or not 1 <= args.iterations <= 100:
        raise ValueError("invalid candidate process limits")
    if args.action != "plan" and (args.instance is not None or args.baseline is not None):
        raise ValueError("instance and baseline inputs are accepted only by plan")
    if args.action == "logs":
        return {"logs": {name: "\n".join((output / name).read_text(encoding="utf-8").splitlines()[-60:])
                         for name in ("rust-install.log", "compile.log") if (output / name).is_file()}}, False
    inputs: dict[str, str] = {}
    result: dict[str, Any]
    with contextlib.ExitStack() as stack:
        held = False

        def build(instance: planner.Instance | None = None) -> dict[str, Any]:
            # Retirement watches the lock beside the output, beyond Cargo's own locks.
            nonlocal held
            directory = native_output(root, output)
            try:
                stack.enter_context(env.hold_lock(directory, "an idealloc candidate run"))
            except SystemExit as refusal:
                raise ValueError(str(refusal)) from refusal
            held = True
            if instance is not None:
                idealloc.supported(instance)
            return build_idealloc(root, directory)

        if args.action == "plan":
            if args.instance is None or args.baseline is None:
                raise ValueError("plan requires --instance and --baseline")
            instance = planner.parse_instance(read_json(args.instance, inputs))
            baseline = read_json(args.baseline, inputs)
            details: dict[str, Any] = {}

            def proposals() -> Generator[idealloc.IdeallocCandidate]:
                # ArenaPlan checks and retains the baseline before requesting a candidate.
                try:
                    receipt = build(instance)
                    candidate = idealloc.IdeallocCandidate(
                        Path(receipt["executable"]), receipt["executable_sha256"], output,
                        timeout=args.timeout, iterations=args.iterations)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    details["candidate"] = {"status": "rejected/unsupported", "reason": str(error)}
                    return
                yield candidate
                details.update(build=receipt, candidate=candidate.last_evidence)

            result = planner.plan(instance, baseline, candidates=proposals())
            if result["placement"] is None:
                raise ValueError("invalid baseline; optional build and search not started")
            result.update(details)
        else:
            receipt = build()
            result = idealloc.compare(Path(receipt["executable"]), receipt["executable_sha256"], output,
                                      timeout=args.timeout, iterations=args.iterations)
            if result["schema"] != "arenaplan-idealloc-comparison-v1":
                raise ValueError("unsupported ArenaPlan comparison format")
            result.update(schema="vos-idealloc-comparison-v1", build=receipt)
        result["input_sha256"] = inputs
        result["sources_sha256"] = arenaplan_pin.source_identity(
            root, PIN_PATH, rust_toolchain.PATH, "tools/vos/rust_toolchain.py", "tools/vos/env.py",
            "tools/vos/cli/memory_planner_candidates.py")
        if held:
            (output / "latest-evidence.json").write_text(json.dumps(result, indent=2), encoding="utf-8", newline="")
    return result, held


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py memory-candidates", description=__doc__)
    parser.add_argument("action", choices=("demo", "plan", "logs"))
    parser.add_argument("--instance", metavar="FILE", type=Path,
                        help="portable planning instance JSON for plan")
    parser.add_argument("--baseline", metavar="FILE", type=Path,
                        help="baseline placement JSON checked before candidate generation")
    parser.add_argument("--timeout", metavar="SECONDS", type=float, default=30,
                        help="candidate process time limit (default %(default)s)")
    parser.add_argument("--iterations", metavar="N", type=int, default=1,
                        help="search iterations (1 to 100, default %(default)s)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    root = find_root()
    output = env.lane_root(env.lane_of(root)) / "memory-planner-idealloc"
    try:
        result, recorded = run(args, root, output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "failed", "reason": str(error)}))
        return 1
    # A result recorded nowhere is printed whole, as its only record.
    print(f"{result.get('status', 'checked plan')}: {output / 'latest-evidence.json'}" if recorded and not args.json
          else json.dumps(result, indent=2, sort_keys=True))
    return 1 if result.get("status") == "failed" else 0
