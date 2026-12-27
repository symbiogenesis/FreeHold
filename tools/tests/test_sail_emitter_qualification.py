# SPDX-License-Identifier: Apache-2.0
"""Fixture controls for the hosted Sail emitter qualification."""

import json
import os
import shutil
import sys
import tarfile
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from ci import sail_emitter_qualification as emitter
from tests.harness import TOOLS, Case, ensure
from vos import env, receipts, rocqterm, sail_source, sailbundle

REVISION = "a" * 40
PROVISIONED: dict[str, rocqterm.Named] = {
    name: {"path": str((TOOLS / "fixture" / name).resolve()), "sha256": f"locked-{name}"}
    for name in ("sail", "z3")
}


def fixture(backend: str, output: str) -> dict[str, Any]:
    plugin = {"path": "/private/plugins/" + emitter.PLUGIN, "sha256": backend, "version": ""}
    other = {"path": "/private/plugins/sail_plugin_c.cmxs", "sha256": "other", "version": ""}
    return {
        "format": rocqterm.FORMAT,
        "target": rocqterm.TARGET,
        "checkout": {"revision": REVISION, "model_dirty": False},
        "inputs": {"sources": "source", "configuration": "config"},
        "command": [PROVISIONED["sail"]["path"], "--rocq"],
        "axioms": {"names": ["fixture"]},
        "outputs": {name: {"sha256": output} for name in rocqterm.OUTPUTS},
        "toolchain": {
            "sail": {**PROVISIONED["sail"], "version": "fixture"},
            "z3": {**PROVISIONED["z3"], "version": "fixture"},
            "library": "locked-library",
            "plugin_directories": ["/private/plugins"],
            "loaded_plugins": [plugin, other],
            "rocq_plugin": plugin,
        },
    }


def paired_comparison() -> None:
    stock, candidate = fixture("stock", "before"), fixture("patched", "after")
    options = {"revision": REVISION, "original_plugin": "stock", "patched_plugin": "patched"}
    emitter.check_comparison(stock, candidate, deepcopy(candidate), provisioned=PROVISIONED, **options)
    mutations = (
        ("candidate changed source", "candidate", "inputs", {}),
        ("repeat changed outputs", "repeat", "outputs", stock["outputs"]),
        ("stock and candidate outputs identical", "stock", "outputs", candidate["outputs"]),
        ("stock missing output", "stock", "outputs", {}),
        ("candidate changed axioms", "candidate", "axioms", {}),
        ("candidate changed target invocation", "candidate", "command", ["/tools/sail", "--cpp"]),
        ("candidate changed revision", "candidate", "checkout", {}),
    )
    for reason, label, field, value in mutations:
        versions = {"stock": deepcopy(stock), "candidate": deepcopy(candidate), "repeat": deepcopy(candidate)}
        versions[label][field] = value
        try:
            emitter.check_comparison(versions["stock"], versions["candidate"], versions["repeat"],
                                     provisioned=PROVISIONED, **options)
        except ValueError:
            continue
        raise AssertionError(f"accepted {reason}")


def native_plugin_order() -> None:
    stock = fixture("stock", "before")
    candidate = fixture("patched", "after")
    candidate["toolchain"]["loaded_plugins"].reverse()
    try:
        emitter.check_comparison(stock, candidate, deepcopy(candidate), revision=REVISION,
                                 original_plugin="stock", patched_plugin="patched", provisioned=PROVISIONED)
    except ValueError:
        return
    raise AssertionError("accepted a native load-order change outside the Rocq plugin bytes")


def substituted_producer() -> None:
    other = str((TOOLS / "elsewhere" / "sail").resolve())
    for name, field, value in (("command", 0, other), ("sail", "path", other),
                               ("sail", "sha256", "different Sail"), ("z3", "path", other),
                               ("z3", "sha256", "different Z3")):
        stock, candidate = fixture("stock", "before"), fixture("patched", "after")
        for record in (stock, candidate):
            if name == "command":
                record["command"][0] = value
            else:
                record["toolchain"][name][field] = value
        try:
            emitter.check_comparison(stock, candidate, deepcopy(candidate), revision=REVISION,
                                     original_plugin="stock", patched_plugin="patched", provisioned=PROVISIONED)
        except ValueError as error:
            ensure("bootstrapped" in str(error), f"unexpected refusal: {error}")
        else:
            raise AssertionError(f"accepted the same substituted {name} {field} in all three emissions")


def retained_source_inputs() -> None:
    root = TOOLS.parent
    emitter.evidence_input(root / emitter.SCOPED, "sail-emission-syntax.patch")
    emitter.evidence_input(root / emitter.SCOPED, "LICENSE.sail")
    emitter.evidence_input(root / emitter.BUILD_INPUT, "backend-dune-project.txt")
    hashes = emitter._retained_backend_sources(root)
    ensure(hashes.keys() == {"original", "candidate"} and hashes["original"] != hashes["candidate"],
           "retained evidence must identify both distinct backend sources")


def _try_backend_source(
    checkout: Path, release: Path, attempt: Path, expected: dict[str, str], substitution: str,
) -> None:
    attempt.mkdir()
    archive = attempt / "fixture.tar"
    backend = release / emitter.BACKEND_SOURCE
    backend.write_text("substituted" if substitution == "original" else "original",
                       encoding="utf-8")
    with tarfile.open(archive, "w") as stream:
        stream.add(release, arcname=release.name)

    commands: list[str] = []

    def command(argv: list[str], directory: Path, _log: Path, **_options: object) -> None:
        commands.append(argv[0])
        if argv[0] == "patch":
            (directory / emitter.BACKEND_SOURCE).write_text(
                "substituted" if substitution == "patched" else "candidate", encoding="utf-8",
            )
        else:
            plugin = directory / "_build/default" / emitter.BUILD_TARGET
            plugin.parent.mkdir(parents=True)
            plugin.write_bytes(b"fixture plugin")

    with (patch.object(emitter, "_retained_backend_sources", return_value=expected),
          patch.object(receipts, "download",
                       side_effect=lambda _url, target, _sha: shutil.copyfile(archive, target)),
          patch.object(emitter, "command", side_effect=command)):
        try:
            plugin, _ = emitter.source_candidate(checkout, attempt, attempt, {})
        except ValueError as error:
            ensure(bool(substitution) and f"the {substitution} Rocq backend source" in str(error),
                   f"unexpected source refusal: {error}")
        else:
            ensure(not substitution and plugin.is_file(), "accepted a substituted backend source")
    expected_commands = {"": ["patch", "opam"], "original": [], "patched": ["patch"]}
    ensure(commands == expected_commands[substitution],
           f"unexpected build commands after {substitution or 'unchanged'} backend input")


def backend_source_substitution() -> None:
    checkout = TOOLS.parent
    _, sail = emitter._locked_sail_source(checkout)
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        release = root / sail["directory"]
        backend = release / emitter.BACKEND_SOURCE
        backend.parent.mkdir(parents=True)
        shutil.copyfile(checkout / emitter.SCOPED / "LICENSE.sail", release / "LICENSE")
        expected: dict[str, str] = {}
        for label in ("original", "candidate"):
            backend.write_text(label, encoding="utf-8")
            expected[label] = receipts.digest(backend)
        for substitution in ("", "original", "patched"):
            _try_backend_source(checkout, release, root / (substitution or "unchanged"),
                                expected, substitution)


def frozen_emission_join() -> None:
    root = TOOLS.parent
    stock, candidate = (
        emitter.load(root / emitter.REFRESH / f"{label}-generation.json")
        for label in ("original", "candidate")
    )
    for record in (stock, candidate):
        record["checkout"]["revision"] = REVISION
        record["command"][0] = "/runner/sail/bin/sail"
    bound = emitter.check_frozen_pair(root, stock, candidate)
    ensure(set(bound) == {"comparison", "inputs", "handwritten_source", "library_inputs", "original", "candidate",
                          "types_comparison", "types_inputs", "refreshed_original", "refreshed_candidate"},
           "hosted result omitted frozen comparison inputs")

    stale_stock = deepcopy(stock)
    stale_stock["inputs"]["sources"]["aggregate"] = "0" * 64
    changed_stock = deepcopy(stock)
    changed_stock["outputs"][rocqterm.OUTPUTS[0]]["sha256"] = "different stock"
    changed_candidate = deepcopy(candidate)
    changed_candidate["outputs"][rocqterm.OUTPUTS[1]]["sha256"] = "different candidate"
    changed_flags = deepcopy(candidate)
    changed_flags["command"].append("--different")
    changed_library = deepcopy(stock)
    changed_candidate_library = deepcopy(candidate)
    for record in (changed_library, changed_candidate_library):
        record["toolchain"]["library"] = rocqterm.manifest({"replacement.sail": "0" * 64})
    for left, right, expected in (
        (stale_stock, candidate, "hosted original inputs"),
        (changed_stock, candidate, "hosted original outputs"),
        (stock, changed_candidate, "hosted candidate outputs"),
        (stock, changed_flags, "hosted candidate arguments"),
        (changed_library, changed_candidate_library, "original Sail library"),
    ):
        try:
            emitter.check_frozen_pair(root, left, right)
        except ValueError as error:
            ensure(str(error).startswith(expected), f"unexpected refusal: {error}")
        else:
            raise AssertionError(f"accepted changed frozen emission: {expected}")

    # A refresh with different emitted bytes cannot substitute for the frozen readings.
    load = emitter.load

    def load_changed_refresh(path: Path) -> dict[str, Any]:
        if path == root / emitter.REFRESH / "candidate-generation.json":
            return changed_candidate
        return load(path)

    with patch.object(emitter, "load", side_effect=load_changed_refresh):
        try:
            emitter.check_frozen_pair(root, stock, changed_candidate)
        except ValueError as error:
            ensure(str(error).startswith("refreshed candidate outputs"),
                   f"unexpected refusal: {error}")
        else:
            raise AssertionError("accepted a refreshed emission with changed output bytes")


def changed_reading_inputs() -> None:
    root = TOOLS.parent
    with TemporaryDirectory() as temporary:
        checkout = Path(temporary)
        for directory in (emitter.FROZEN, emitter.REPLAY, emitter.REFRESH):
            shutil.copytree(root / directory, checkout / directory)
        source = Path("model/handwritten_support/riscv_extras.v")
        support = checkout / source
        support.parent.mkdir(parents=True)
        shutil.copyfile(root / source, support)
        stock, candidate = (emitter.load(checkout / emitter.REFRESH / f"{label}-generation.json")
                            for label in ("original", "candidate"))

        def expect_refusal(diagnostic: str) -> None:
            try:
                emitter.check_frozen_pair(checkout, stock, candidate)
            except ValueError as error:
                ensure(diagnostic in str(error), f"unexpected refusal: {error}")
            else:
                raise AssertionError(f"missing frozen comparison refusal: {diagnostic}")

        comparison = checkout / emitter.FROZEN / "comparison.json"
        load = emitter.load

        def changed_dependencies(path: Path) -> dict[str, Any]:
            record = load(path)
            if path == comparison:
                record["library_inputs_unchanged"] = False
            return record

        with patch.object(emitter, "load", side_effect=changed_dependencies):
            expect_refusal("Rocq library inputs changed")

        def changed_types(path: Path) -> dict[str, Any]:
            record = load(path)
            if path.name == "types-comparison.json":
                record["candidate"]["frozen"]["sha256"] = "0" * 64
            return record

        def stale_types_inputs(path: Path) -> dict[str, Any]:
            record = load(path)
            if path.name == "types-inputs.json":
                record["generation_receipts"]["original"] = "0" * 64
            return record

        with patch.object(emitter, "load", side_effect=changed_types):
            expect_refusal("comparison did not match: types-comparison.json")
        with patch.object(emitter, "load", side_effect=stale_types_inputs):
            expect_refusal("types and main comparisons require the same inputs")

        for path in (support, checkout / emitter.FROZEN / "library-inputs-before.json"):
            with path.open("ab") as stream:
                stream.write(b"\n")
            expect_refusal(path.name)
            shutil.copyfile(root / path.relative_to(checkout), path)


def _copy_preflight_checkout(root: Path, checkout: Path) -> list[str]:
    for directory in (emitter.SCOPED, emitter.BUILD_INPUT, emitter.REPLAY,
                      emitter.FROZEN, emitter.REFRESH):
        shutil.copytree(root / directory, checkout / directory)
    refresh = emitter.load(root / emitter.REFRESH / "original-generation.json")
    source_paths = [str(rel) for rel in sorted(refresh["inputs"]["sources"]["sha256"])]
    fixed_files = [
        sail_source.PATH,
        "model/config/verifiedos.json",
        "model/model/riscv.sail_project",
        "model/model/CMakeLists.txt",
        "model/handwritten_support/riscv_extras.v",
    ]
    for rel in [*fixed_files, *source_paths]:
        target = checkout / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, target)
    return source_paths


def live_preflight() -> None:
    root = TOOLS.parent
    summary = emitter.preflight_checkout(root)
    ensure(summary["status"] == "pass", f"unexpected preflight status: {summary}")
    ensure(summary["sail_version"] == env.SAIL_VERSION, "preflight recorded unexpected Sail version")
    refresh = emitter.load(root / emitter.REFRESH / "original-generation.json")
    model_inputs = summary["model_inputs"]
    if not isinstance(model_inputs, dict):
        raise TypeError(f"expected dict model_inputs in preflight summary: {summary}")
    bundle = emitter.load(root / sailbundle.SOURCE_IDENTITY)
    ensure(refresh["inputs"]["sources"] == bundle["sources"]
           and refresh["inputs"]["project_file"] == bundle["project_file"],
           "canonical emission and the model bundle select different Sail inputs")
    ensure(model_inputs["sources_files"] == len(bundle["sources"]["sha256"]),
           "preflight source count differs from the model bundle inventory")
    ensure(model_inputs["sources_aggregate"] == refresh["inputs"]["sources"]["aggregate"],
           "preflight aggregate digest differs from refreshed generation receipt")

    clean_env = {key: value for key, value in os.environ.items()
                 if key not in {"GITHUB_ACTIONS", "GITHUB_REF", "RUNNER_TEMP"}}
    with (patch.dict(os.environ, clean_env, clear=True),
          patch.object(sys, "argv", ["sail_emitter_qualification.py", "--preflight",
                                     "--checkout", str(root)])):
        ensure(emitter.main() == 0, "--preflight CLI failed on live checkout")


def preflight_drift_controls() -> None:
    root = TOOLS.parent
    with TemporaryDirectory() as temporary:
        checkout = Path(temporary)
        source_paths = _copy_preflight_checkout(root, checkout)
        ensure(emitter.preflight_checkout(checkout)["status"] == "pass",
               "clean temporary checkout failed preflight")

        def expect_refusal(diagnostic: str) -> None:
            try:
                emitter.preflight_checkout(checkout)
            except ValueError as error:
                ensure(diagnostic in str(error), f"unexpected refusal: {error}")
            else:
                raise AssertionError(f"preflight accepted drifted input: {diagnostic}")

        for rel in (
            "model/config/verifiedos.json",
            "model/model/riscv.sail_project",
            source_paths[0],
            "model/handwritten_support/riscv_extras.v",
            f"{emitter.SCOPED.as_posix()}/sail-emission-syntax.patch",
        ):
            target = checkout / rel
            with target.open("ab") as stream:
                stream.write(b"\n")
            expect_refusal(Path(rel).name)
            shutil.copyfile(root / rel, target)

        lock_path = checkout / sail_source.PATH
        for key, value, diagnostic in (
            ("version", "0.20.99", "locked Sail version"),
            ("revision", REVISION, "locked Sail source revision"),
        ):
            lock_data = emitter.load(lock_path)
            if key == "version":
                for field in ("directory", "url"):
                    lock_data[field] = lock_data[field].replace(lock_data[key], value)
            lock_data[key] = value
            lock_path.write_text(json.dumps(lock_data), encoding="utf-8")
            expect_refusal(diagnostic)
            shutil.copyfile(root / sail_source.PATH, lock_path)


def cases() -> list[Case]:
    return [
        Case("paired-canonical-emission", paired_comparison),
        Case("native-plugin-order", native_plugin_order),
        Case("substituted-producer", substituted_producer),
        Case("retained-source-inputs", retained_source_inputs),
        Case("substituted-backend-source-before-build", backend_source_substitution),
        Case("frozen-emission-join", frozen_emission_join),
        Case("changed-reading-inputs", changed_reading_inputs),
        Case("live-preflight", live_preflight),
        Case("preflight-drift-controls", preflight_drift_controls),
    ]
