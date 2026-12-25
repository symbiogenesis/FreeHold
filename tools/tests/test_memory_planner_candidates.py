# SPDX-License-Identifier: Apache-2.0
"""Check FreeHold's pinned guest build and the retained baseline on optional search failure."""

import argparse
import hashlib
import io
import json
import tarfile
import tempfile
from collections.abc import Generator
from contextlib import contextmanager, nullcontext, redirect_stdout
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from arenaplan import core as planner
from arenaplan import idealloc

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import arenaplan_pin
from vos.cli import memory_planner_candidates as candidates


def dependency_archive_and_source_identity() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        package = output / "crate-1.0"
        package.mkdir()
        source = package / "lib.rs"
        source.write_bytes(b"original")
        archive = output / "crate-1.0.crate"
        with tarfile.open(archive, "w:gz") as stream:
            row = tarfile.TarInfo("crate-1.0/lib.rs")
            row.size = 8
            stream.addfile(row, io.BytesIO(b"original"))
        checksum = candidates.digest(archive)
        candidates.verify_crate(package, archive, checksum)
        source.write_bytes(b"tampered")
        try:
            candidates.verify_crate(package, archive, checksum)
        except ValueError:
            pass
        else:
            raise AssertionError("tampered unpacked dependency passed its lock-bound archive")
        with tarfile.open(archive, "w:gz") as stream:
            row = tarfile.TarInfo("crate-1.0/../outside")
            row.size = 1
            stream.addfile(row, io.BytesIO(b"x"))
        try:
            candidates.verify_crate(package, archive, candidates.digest(archive))
        except ValueError:
            return
        raise AssertionError("archive traversal was accepted")


def pin_manifest_schema_is_current() -> None:
    pin = json.loads((TOOLS / "memory-planner/idealloc.json").read_text(encoding="utf-8"))
    ensure(pin["schema"] == candidates.PIN_SCHEMA and "rust" not in pin,
           "the idealloc manifest must be the schema whose Rust pin lives in the shared owner")


def pinned_source_url() -> None:
    pin = json.loads((TOOLS.parent / candidates.PIN_PATH).read_bytes())
    item = Path("coreba/src/lib.rs")
    expected = pin["repository"].removeprefix("https://github.com/")
    ensure(candidates._source_path(pin, item) == f"{expected}/{pin['commit']}/{item.as_posix()}",
           "the source URL must follow the repository and commit in the reviewed pin")
    for change in ({"repository": "https://github.com.example.org/x/idealloc"},
                   {"repository": "https://github.com/x/y/idealloc"}, {"commit": "main"}):
        try:
            candidates._source_path({**pin, **change}, item)
        except ValueError:
            continue
        raise AssertionError("accepted a non-GitHub source or a moving revision")


def bridge_call_and_output_are_bound() -> None:
    source = (TOOLS.parent / candidates.BRIDGE_PATH).read_bytes()
    adapted = candidates._adapt_bridge(source)
    ensure(adapted.count(b"coreba::pool::with_pool(1, 0, move || {") == 1
           and adapted.count(b"algo::idealloc(jobs, 1.0, 0, iterations, 0, false)") == 1
           and b"output\n    })?;\n    fs::write(&args[2], output)?;" in adapted,
           "only encoded rows may leave the worker")
    for drift in (source.replace(b"algo::idealloc", b"algo::other"),
                  source.replace(b"fs::write", b"write"), source + source):
        try:
            candidates._adapt_bridge(drift)
        except ValueError:
            continue
        raise AssertionError("accepted a changed or ambiguous bridge")


def override_copy_and_early_refusal() -> None:
    upstream = ('version = 3\n[[package]]\nname = "crate"\nversion = "1.0.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{"a" * 64}"\ndependencies = []\n')
    override = upstream.replace('"1.0.0"', '"1.0.1"').replace('"' + "a" * 64 + '"', '"' + "b" * 64 + '"')
    selected = {"Cargo.lock": upstream, "Cargo.toml": "[workspace]\nmembers = []\n"}
    pin = {"schema": candidates.PIN_SCHEMA, "commit": "0" * 40, "license": "MIT",
           "files": [{"path": name, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                     for name, text in selected.items()],
           "cargo_lock": "idealloc.Cargo.lock", "cargo_lock_overrides": {"crate": "1.0.1"}}
    with sandbox_tree({candidates.PIN_PATH: json.dumps(pin),
                       "tools/memory-planner/idealloc.Cargo.lock": override}) as root:
        output = root / "native"
        source = output / "upstream"
        source.mkdir(parents=True)
        for name, text in selected.items():
            (source / name).write_bytes(text.encode("utf-8"))
        (source / "unselected.rs").write_text("stale source", encoding="utf-8")
        build = candidates._build_copy(root, output, source, pin)
        ensure((source / "Cargo.lock").read_text(encoding="utf-8") == upstream,
               "the downloaded upstream lock must stay pristine")
        ensure((build / "Cargo.lock").read_text(encoding="utf-8") == override
               and not (build / "unselected.rs").exists(),
               "only selected source and the declared override reach the fresh build copy")
        (build / "stale.rs").write_text("stale build", encoding="utf-8")
        candidates._build_copy(root, output, source, pin)
        ensure(not (build / "stale.rs").exists(), "a previous build must not contribute source")
        (root / "tools/memory-planner/idealloc.Cargo.lock").write_text(
            override.replace("dependencies = []", 'dependencies = ["undeclared"]'), encoding="utf-8")
        with (patch.object(candidates, "native_output", return_value=output),
              patch.object(candidates, "rust_environment") as install):
            try:
                candidates.build_idealloc(root, output)
            except ValueError:
                pass
            else:
                raise AssertionError("a graph-changing override reached the build")
            ensure(not install.called, "an override must be refused before tool installation")


def rust_component_digest_mismatch_is_refused() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        with (patch.object(candidates.platform, "system", return_value="Linux"),
              patch.object(candidates.platform, "machine", return_value="aarch64"),
              patch("urllib.request.urlopen", return_value=io.BytesIO(b"not the pinned archive")),
              patch.object(candidates.subprocess, "run") as run):
            try:
                candidates.rust_environment(TOOLS.parent, output)
            except ValueError:
                pass
            else:
                raise AssertionError("an unpinned Rust component archive was accepted")
            ensure(not run.called, "an installer ran before every component matched its pin")
        ensure(not list((output / "rust-dist").glob("*.tar.xz*")), "a mismatched archive was kept")


def _plan_arguments(output: Path) -> tuple[argparse.Namespace, planner.Placement]:
    """A `plan` invocation over the fixture model and its separate baseline."""
    instance = idealloc.comparison_corpus()[1]
    baseline = idealloc.separate_baseline(instance)
    source, standing = output / "instance.json", output / "baseline.json"
    source.write_text(json.dumps(asdict(instance)), encoding="utf-8")
    standing.write_text(json.dumps(baseline), encoding="utf-8")
    return argparse.Namespace(action="plan", instance=source, baseline=standing, timeout=30, iterations=1), baseline


def invalid_baseline_skips_setup() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        args, _ = _plan_arguments(output)
        args.baseline.write_text("[]", encoding="utf-8")
        with (patch.object(candidates, "native_output") as prepare,
              patch.object(candidates.env, "hold_lock") as lock,
              patch.object(candidates, "build_idealloc") as build):
            try:
                candidates.run(args, TOOLS.parent, output)
            except ValueError as error:
                ensure("invalid baseline" in str(error), "expected invalid baseline refusal")
            else:
                raise AssertionError("an empty placement was accepted")
            prepare.assert_not_called()
            lock.assert_not_called()
            build.assert_not_called()
        ensure(not (output / "latest-evidence.json").exists(), "invalid baseline wrote evidence")


def setup_failure_preserves_cli_baseline() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        args, baseline = _plan_arguments(output)
        with (patch.object(candidates, "native_output", side_effect=lambda _, path: path),
              patch.object(candidates.env, "hold_lock", return_value=nullcontext()),
              patch.object(candidates, "build_idealloc", side_effect=ValueError("fixture setup failure"))):
            result, recorded = candidates.run(args, TOOLS.parent, output)
        ensure(result["placement"] == baseline, "optional setup failure lost checked CLI baseline")
        ensure(result["candidate"]["reason"] == "fixture setup failure", "setup failure diagnostic lost")
        ensure(recorded, "a build failure under the lock records the fallback")
        evidence = json.loads((output / "latest-evidence.json").read_text(encoding="utf-8"))
        package = arenaplan_pin.package(TOOLS.parent)
        ensure({arenaplan_pin.MANIFEST, f"{package}/core.py", f"{package}/_corpus.py",
                f"{package}/idealloc.py", candidates.BRIDGE_PATH, "tools/vos/cli/memory_planner_candidates.py",
                "tools/vos/rust_toolchain.py", candidates.rust_toolchain.PATH} <= evidence["sources_sha256"].keys(),
               "the fallback receipt identifies ArenaPlan and the synthetic corpus")
        ensure(evidence["placement"] == baseline and evidence["candidate"] == result["candidate"],
               "a run holding its output's lock records its result")


def lock_spans_build_search_and_evidence() -> None:
    """The lock a lane retirement takes is taken once and held from the build through
    the candidate search and the evidence write. A stand-in records it, since a
    Windows host has no `flock`."""
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        args, baseline = _plan_arguments(output)
        events: list[str] = []

        @contextmanager
        def held(target: Path, what: str) -> Generator[None]:
            events.append(f"{what} holds {target.name}")
            try:
                yield
            finally:
                recorded = (output / "latest-evidence.json").is_file()
                events.append(f"released {'after' if recorded else 'before'} the evidence")

        def build(*_: object) -> dict[str, str]:
            events.append("build")
            return {"executable": str(output / "fixture-binary"), "executable_sha256": "0" * 64}

        def search(self: idealloc.IdeallocCandidate, instance: planner.Instance) -> planner.Placement:
            events.append("search")
            self.last_evidence = {"status": "fixture"}
            return idealloc.separate_baseline(instance)

        with (patch.object(candidates, "native_output", side_effect=lambda _, path: path),
              patch.object(candidates.env, "hold_lock", side_effect=held) as lock,
              patch.object(candidates, "build_idealloc", side_effect=build),
              patch.object(idealloc.IdeallocCandidate, "__call__", search),
              patch.object(planner, "plan", wraps=planner.plan) as plan):
            result, recorded = candidates.run(args, TOOLS.parent, output)
        plan.assert_called_once()
        ensure(recorded and result["placement"] == baseline and result["candidate"] == {"status": "fixture"},
               f"precondition: the stand-in search ran, got {result.get('candidate')}")
        ensure(lock.call_count == 1 and events == [
            f"an idealloc candidate run holds {output.name}", "build", "search", "released after the evidence"],
            f"the run holds its output's lock once, across build, search and evidence, got {events}")


_HOLDER = "an idealloc candidate run already holds /root/build/memory-planner-idealloc (pid 4242)"


def held_output_retains_cli_baseline() -> None:
    """`env.hold_lock` refuses a held lock with `SystemExit`: a `plan` keeps its checked
    baseline, naming the holder and recording nothing in the held directory, and a
    `demo` fails as the command's own JSON verdict."""
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary)
        args, baseline = _plan_arguments(output)
        with (patch.object(candidates, "native_output", side_effect=lambda _, path: path),
              patch.object(candidates.env, "hold_lock", side_effect=SystemExit(_HOLDER)),
              patch.object(candidates, "build_idealloc") as build):
            result, recorded = candidates.run(args, TOOLS.parent, output)
            ensure(result["placement"] == baseline and result["candidate"]["status"] == "rejected/unsupported"
                   and "(pid 4242)" in result["candidate"]["reason"],
                   f"a held output retains the checked baseline, naming its holder, got {result.get('candidate')}")
            ensure(not recorded and not build.called and not (output / "latest-evidence.json").exists(),
                   "a run refused the lock neither builds nor records evidence")
            with (patch.object(candidates, "find_root", return_value=TOOLS.parent),
                  patch.object(candidates.env, "lane_of", return_value="worker"),
                  patch.object(candidates.env, "lane_root", return_value=output),
                  redirect_stdout(io.StringIO()) as printed):
                status = candidates.main(["demo", "--json"])
        verdict = json.loads(printed.getvalue())
        ensure(status == 1 and verdict["status"] == "failed" and "(pid 4242)" in verdict["reason"],
               f"a held output fails the demo as its JSON verdict, got {status}, {verdict}")


def cases() -> list[Case]:
    return [Case("dependency archive and unpacked-source tampering refused", dependency_archive_and_source_identity),
            Case("idealloc pin manifest schema leaves Rust to its owner", pin_manifest_schema_is_current),
            Case("idealloc source follows the pinned GitHub repository and commit", pinned_source_url),
            Case("idealloc bridge binds the worker call and output", bridge_call_and_output_are_bound),
            Case("idealloc override preserves source and refuses drift before installers", override_copy_and_early_refusal),
            Case("Rust component digest mismatch refused before install", rust_component_digest_mismatch_is_refused),
            Case("invalid baseline skips optional setup", invalid_baseline_skips_setup),
            Case("optional setup failure preserves CLI baseline", setup_failure_preserves_cli_baseline),
            Case("output lock spans build, search and evidence", lock_spans_build_search_and_evidence),
            Case("held output lock preserves CLI baseline", held_output_retains_cli_baseline)]
