# SPDX-License-Identifier: Apache-2.0
"""Guest installation refuses corrupt inputs and preserves failed process verdicts."""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import IO, cast
from unittest.mock import patch

from ci import bootstrap_guest as bootstrap
from tests.harness import Case, ensure
from tests.test_opam_client import opam_root


def _missing_dependency_refuses() -> None:
    with (patch.object(bootstrap, "missing_packages", return_value=["device-tree-compiler"]),
          patch.object(bootstrap, "run") as launched):
        try:
            bootstrap.system_packages(False, io.StringIO(), ("device-tree-compiler",))
        except ValueError as error:
            ensure("device-tree-compiler" in str(error), "missing package was not named")
        else:
            raise AssertionError("missing dependency was accepted")
        ensure(not launched.called, "check-only mode attempted a system mutation")


def _package_query_is_batched() -> None:
    packages = ("installed", "missing", "unconfigured", "multiarch")
    result = subprocess.CompletedProcess([], 1, stdout=(
        "installed\tinstall ok installed\n"
        "unconfigured\tinstall ok unpacked\n"
        "multiarch\tinstall ok installed\nmultiarch\tinstall ok installed\n"))
    with patch.object(bootstrap.subprocess, "run", return_value=result) as query:
        ensure(bootstrap.missing_packages(packages) == list(packages[1:]),
               "batch query lost missing, unconfigured or ambiguous packages")
        ensure(query.call_count == 1 and query.call_args.args[0][-4:] == packages
               and query.call_args.kwargs["stdin"] == subprocess.DEVNULL,
               "package detection must use one noninteractive query for every dependency")
    result = subprocess.CompletedProcess([], 0, stdout="installed install ok installed\n")
    with patch.object(bootstrap.subprocess, "run", return_value=result):
        try:
            bootstrap.missing_packages(packages)
        except ValueError as error:
            ensure("dpkg-query" in str(error), str(error))
        else:
            raise AssertionError("malformed package database output was accepted")
    result = subprocess.CompletedProcess([], 2, stdout="", stderr="database unreadable")
    with patch.object(bootstrap.subprocess, "run", return_value=result):
        try:
            bootstrap.missing_packages(packages)
        except subprocess.CalledProcessError as error:
            ensure(error.returncode == 2, "fatal query failure was changed")
        else:
            raise AssertionError("a broken package database was treated as missing packages")


def _nonroot_system_install() -> None:
    # The installation is Linux's, so a host run patches the platform this module
    # reads rather than the interpreter's own.
    with (patch.object(bootstrap, "missing_packages", side_effect=[["m4"], []]),
          patch.object(bootstrap, "sys", SimpleNamespace(platform="linux")),
          patch.object(bootstrap.os, "geteuid", return_value=1000, create=True),
          patch.object(bootstrap, "run") as launched):
        bootstrap.system_packages(True, io.StringIO(), ("m4",))
        ensure(len(launched.call_args_list) == 2, "system install did not update and install")
        for call in launched.call_args_list:
            ensure(call.args[0][:2] == ("sudo", "-n"), "non-root install may prompt or lacks sudo")


def _existing_switch_resumes_import() -> None:
    steps = (("opam", "switch", "create", "private", "--empty", "-y"),
             ("opam", "switch", "import", "snapshot.lock", "--switch=private", "-y"))
    result = subprocess.CompletedProcess([], 0, stdout="private\n")
    with (patch.object(bootstrap.subprocess, "run", return_value=result),
          patch.object(bootstrap, "run") as launched):
        bootstrap.install_switch(steps, io.StringIO())
        ensure(len(launched.call_args_list) == 1, "retry recreated an existing switch")
        ensure(launched.call_args.args[0] == steps[1], "retry skipped the snapshot import")


def _failed_child_remains_failure() -> None:
    with (tempfile.TemporaryDirectory() as directory,
          (Path(directory) / "log").open("w", encoding="utf-8") as log):
        try:
            bootstrap.run((sys.executable, "-c", "raise SystemExit(7)"), log)
        except subprocess.CalledProcessError as error:
            ensure(error.returncode == 7, "child's failure code was changed")
        else:
            raise AssertionError("failed prerequisite was accepted")


def _opam_reads_decline() -> None:
    """The switch listing and a step marked declining read the private root with no
    standard input and no answer from this process's environment, keeping the root and
    the rest of the environment; any other step inherits both, its OPAMYES among them."""
    answers = {"OPAMYES": "1", "OPAMCONFIRMLEVEL": "unsafe-yes", "OPAMROOT": "/private/opam"}

    def declined(kwargs: Mapping[str, object]) -> bool:
        passed = kwargs.get("env")
        if kwargs.get("stdin") is not subprocess.DEVNULL or not isinstance(passed, dict):
            return False
        named = {str(key).upper() for key in passed}
        return not named & set(bootstrap.env.OPAM_ANSWERS) and bool(
            passed.get("OPAMROOT") == "/private/opam")

    listing = subprocess.CompletedProcess([], 0, stdout="")
    with (patch.dict(os.environ, answers),
          patch.object(bootstrap.subprocess, "run", return_value=listing) as query,
          patch.object(bootstrap, "run")):
        bootstrap.install_switch((("opam", "switch", "create", "private", "-y"),),
                                 io.StringIO())
    ensure(query.call_args.args[0] == ("opam", "switch", "list", "--short")
           and declined(query.call_args.kwargs),
           f"the switch listing declines the client's questions: {query.call_args}")
    finished = subprocess.CompletedProcess([], 0)
    for declining in (True, False):
        with (patch.dict(os.environ, answers),
              patch.object(bootstrap.subprocess, "run", return_value=finished) as step,
              redirect_stdout(io.StringIO())):
            bootstrap.run(("opam", "exec", "--", "sail", "--version"), io.StringIO(),
                          declining=declining)
        kwargs = step.call_args.kwargs
        ensure(declined(kwargs) if declining
               else kwargs.get("stdin") is None and kwargs.get("env") is None,
               f"a step marked declining={declining} runs with {kwargs}")


def _solver_available_before_sail() -> None:
    root = Path.home() / "guest-bootstrap-toolchain-fixture"
    solver_bin = str(root / "z3" / "bin")
    observed: list[str] = []

    def run(argv: tuple[str, ...], log: IO[str], *, declining: bool = False) -> None:
        ensure(declining is ("sail" in argv),
               f"only the Sail probe, a read of the root, declines: {argv} {declining}")
        if argv[0] == "uv":
            ensure(argv == bootstrap.env.z3_install(root / "z3", sys.executable)[0]
                   and "--require-hashes" in argv and "--no-build" in argv,
                   f"the solver must install by the shared hashed recipe, got {argv}")
            observed.append("solver-install")
        elif argv[0] == str(root / "z3" / "bin" / "z3"):
            observed.append("solver-probe")
        elif "sail" in argv:
            ensure(observed == ["solver-install", "solver-probe", "sail-install"],
                   "Sail started before its solver was installed and probed")
            ensure(os.environ["PATH"].split(os.pathsep) == [solver_bin, "existing-tools"],
                   "Sail cannot find the private solver ahead of existing tools")
            observed.append("sail-probe")
        elif argv[0] == str(root / "opam-rocq" / bootstrap.env.ROCQ_SWITCH / "bin" / "rocq"):
            observed.append("rocq-probe")
        elif "rtl" in argv:
            observed.append("rtl-install")

    def install(steps: tuple[tuple[str, ...], ...], log: IO[str]) -> None:
        observed.append("sail-install" if steps == bootstrap.env.SAIL_INSTALL else "rocq-install")

    with (patch.dict(os.environ, {"PATH": "existing-tools"}),
          patch.object(bootstrap, "run", side_effect=run),
          patch.object(bootstrap, "install_switch", side_effect=install)):
        bootstrap.install_toolchains(root, 2, io.StringIO())
    ensure(observed == ["solver-install", "solver-probe", "sail-install", "sail-probe",
                        "rocq-install", "rocq-probe", "rtl-install"],
           "toolchain probes were deferred until after unrelated builds")


def _selected_toolchains_only() -> None:
    root = Path.home() / "guest-bootstrap-toolchain-fixture"
    expected = {
        ("rocq",): ["rocq-install", "rocq-probe"],
        ("sail", "rtl"): ["solver-install", "solver-probe", "sail-install", "sail-probe",
                          "rtl-install"],
    }
    for selected, wanted in expected.items():
        observed: list[str] = []

        def run(argv: tuple[str, ...], log: IO[str], observed: list[str] = observed, *,
                declining: bool = False) -> None:
            if argv[0] == "uv":
                observed.append("solver-install")
            elif argv[0] == str(root / "z3" / "bin" / "z3"):
                observed.append("solver-probe")
            elif "sail" in argv:
                observed.append("sail-probe")
            elif argv[0] == str(root / "opam-rocq" / bootstrap.env.ROCQ_SWITCH / "bin" / "rocq"):
                observed.append("rocq-probe")
            elif "rtl" in argv:
                observed.append("rtl-install")

        def install(steps: tuple[tuple[str, ...], ...], log: IO[str],
                    observed: list[str] = observed) -> None:
            observed.append("sail-install" if steps == bootstrap.env.SAIL_INSTALL
                            else "rocq-install")

        with (patch.dict(os.environ),
              patch.object(bootstrap, "run", side_effect=run),
              patch.object(bootstrap, "install_switch", side_effect=install)):
            bootstrap.install_toolchains(root, 2, io.StringIO(), selected)
        ensure(observed == wanted, f"selection {selected} installed {observed}")


def _sail_probe_failure_stops_remaining_builds() -> None:
    root = Path.home() / "guest-bootstrap-toolchain-fixture"

    def run(argv: tuple[str, ...], log: IO[str], *, declining: bool = False) -> None:
        if "sail" in argv:
            raise subprocess.CalledProcessError(2, argv)

    with (patch.dict(os.environ), patch.object(bootstrap, "run", side_effect=run),
          patch.object(bootstrap, "install_switch") as install):
        try:
            bootstrap.install_toolchains(root, 2, io.StringIO())
        except subprocess.CalledProcessError as error:
            ensure(error.returncode == 2, "the Sail probe failure was changed")
        else:
            raise AssertionError("failed Sail probe was accepted")
        ensure(install.call_count == 1, "a failed Sail probe still built the Rocq switch")


def _foreign_directory_is_not_adopted() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "foreign"
        root.mkdir()
        other = root / "valuable.txt"
        other.write_text("keep", encoding="utf-8")
        try:
            bootstrap.claim_root(root)
        except ValueError as error:
            ensure("nonempty unowned" in str(error), "the ownership check was not reached")
        else:
            raise AssertionError("installer adopted an unrelated nonempty directory")
        ensure(other.read_text(encoding="utf-8") == "keep", "foreign contents changed")
        ensure(not (root / bootstrap.MARKER).exists(), "foreign directory acquired ownership")


def _owned_directory_reused() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "private"
        first = bootstrap.claim_root(root)
        (first / "retained.txt").write_text("keep", encoding="utf-8")
        second = bootstrap.claim_root(root)
        ensure(first == second and (second / "retained.txt").exists(),
               "resuming bootstrap discarded its existing state")


def _invalid_marker_refused() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        marker = root / bootstrap.MARKER
        for content in ("", "2\n", "unrelated\n"):
            marker.write_text(content, encoding="utf-8", newline="")
            try:
                bootstrap.claim_root(root)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid ownership marker accepted")
            ensure(marker.read_text(encoding="utf-8") == content,
                   "refused ownership marker was overwritten")


def _unsupported_filesystem_refused() -> None:
    root = Path.home() / "guest-bootstrap-placement-fixture"
    for kind in ("", "9p", "tmpfs"):
        with (patch.object(bootstrap.env, "filesystem", return_value=kind),
              patch.object(bootstrap, "claim_root") as claimed):
            try:
                bootstrap.prepare_root(root)
            except ValueError as error:
                ensure("native persistent filesystem" in str(error), "wrong placement refusal")
            else:
                raise AssertionError(f"unsupported filesystem {kind!r} was accepted")
            ensure(not claimed.called, "installer wrote into unverified storage")


def _environment_is_private_and_exports_validated() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with patch.dict(os.environ, {}, clear=True):
            values = bootstrap.environment(root, 2)
        for key in ("OPAMROOT", "VOS_BUILD_ROOT", "VOS_LOG_DIR", "VOS_Z3_BIN", "CCACHE_DIR",
                    "TMPDIR", "UV_CACHE_DIR"):
            ensure(Path(values[key]).is_relative_to(root), f"{key} escapes the private root")
        env_file, path_file = root / "github-env", root / "github-path"
        paths = (root / "z3" / "bin", root / "bin")
        bootstrap.export_environment(values, paths, env_file, path_file)
        ensure(f"TMPDIR={root / 'tmp'}\n" in env_file.read_text(encoding="utf-8"),
               "GitHub environment did not retain native scratch path")
        before = env_file.read_bytes()
        ensure(path_file.read_text(encoding="utf-8").splitlines() ==
               [str(path) for path in reversed(paths)], "GitHub PATH precedence was changed")
        activation = bootstrap.activation(values, paths)
        ensure(str(paths[0]) in activation and str(paths[1]) in activation,
               "shell activation omitted a private tool directory")
        try:
            bootstrap.export_environment({"TMPDIR": "a\nINJECTED=b"}, paths, env_file, path_file)
        except ValueError:
            pass
        else:
            raise AssertionError("multiline environment value accepted")
        ensure(env_file.read_bytes() == before, "invalid export partially wrote its output")


def _failed_retention_preserves_verdict() -> None:
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
        root = Path(directory)
        logs = root / "logs"
        logs.mkdir()
        stale = (root / "environment.sh", logs / "evidence.json", logs / "proof-evidence.json",
                 logs / "results.json")
        for path in stale:
            path.write_text("old success", encoding="utf-8")
        (logs / "bootstrap.json").write_text('{"exit_code": 0}', encoding="utf-8")
        args = argparse.Namespace(jobs=None, toolchains=["rtl", "rocq"], install_system=False,
                                  github_env=None, github_path=None)
        with (patch.object(bootstrap, "system_packages",
                           side_effect=subprocess.CalledProcessError(7, ("apt-get", "update"))),
              patch.object(bootstrap, "retain_logs", side_effect=OSError("copy failed")),
              # Reading the real Windows platform with the environment cleared
              # would cache an empty architecture for later modules in this worker.
              patch.object(bootstrap.platform, "platform", return_value="fixture-host"),
              patch.object(bootstrap.env, "worker_jobs", return_value=4)):
            code = bootstrap.install(args, root, "fixture")
        record = json.loads((logs / "bootstrap.json").read_text(encoding="utf-8"))
        ensure(record["jobs"] == 4, "automatic worker selection was not recorded")
        ensure(record["toolchains"] == ["rocq", "rtl"],
               "the toolchain selection was not recorded in installation order")
        ensure(all(os.environ[key] == "4" for key in ("OPAMJOBS", "VOS_JOBS", "VOS_TEST_JOBS")),
               "automatic workers did not reach the private environment")
        ensure(code == record["exit_code"] == 1, "diagnostic failure lost the bootstrap verdict")
        ensure("7" in record["error"] and record["diagnostic_error"] == "copy failed",
               "log retention failure masked the original command error")
        ensure("seconds" in record, "failure lost its duration")
        ensure(not any(path.exists() for path in stale), "retry retained stale gate evidence")


def _busy_root_is_untouched() -> None:
    manifest = bootstrap.tomllib.loads((bootstrap.TOOLS / "pyproject.toml").read_text(encoding="utf-8"))
    version = manifest["tool"]["uv"]["required-version"].removeprefix("==")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        logs = root / "logs"
        logs.mkdir()
        record = logs / "environment.json"
        record.write_text("another bootstrap owns this", encoding="utf-8")
        args = argparse.Namespace(root=root, jobs=2, install_system=False,
                                  github_env=None, github_path=None)
        with (patch.object(bootstrap.sys, "platform", "linux"),
              patch.object(bootstrap.platform, "machine", return_value="x86_64"),
              patch.object(bootstrap.subprocess, "run", return_value=subprocess.CompletedProcess(
                  [], 0, stdout=f"uv {version}\n")),
              patch.object(bootstrap, "prepare_root", return_value=root),
              patch.object(bootstrap.env, "hold_lock", side_effect=SystemExit("already held")),
              patch.object(bootstrap, "install") as install):
            try:
                bootstrap.bootstrap(args)
            except SystemExit as error:
                ensure(str(error) == "already held", "lock refusal was changed")
            else:
                raise AssertionError("a busy root was accepted")
            ensure(not install.called, "bootstrap installed into a busy root")
        ensure(record.read_text(encoding="utf-8") == "another bootstrap owns this",
               "bootstrap wrote run state before acquiring its lock")
        ensure(not (root / "bin").exists(), "bootstrap created directories in a busy root")


def _opam_client_has_one_owner() -> None:
    """The reviewed client lives in one module that bootstrap and provision both read."""
    client = bootstrap.opam_client
    ensure(not hasattr(bootstrap, "OPAM_VERSION") and not hasattr(bootstrap, "OPAM_HASHES"),
           "bootstrap must read the client's release and hashes, not restate them")
    ensure(set(client.OPAM_HASHES) == {"aarch64", "x86_64"}
           and all(len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
                   for _, digest in client.OPAM_HASHES.values()),
           "each guest architecture has one reviewed SHA-256")
    for suffix, _ in client.OPAM_HASHES.values():
        ensure(client.release_url(suffix).endswith(
            f"/{client.OPAM_VERSION}/opam-{client.OPAM_VERSION}-{suffix}-linux"),
            f"the download is the reviewed release's {suffix} asset")


def _root_prerequisites_come_from_the_owner() -> None:
    """Selections using opam inherit its root prerequisites from their owner."""
    for selected in (("sail",), ("rocq",), bootstrap.TOOLCHAINS):
        missing = [package for package in bootstrap.opam_client.ROOT_PREREQUISITES
                   if package not in bootstrap.packages(selected)]
        ensure(not missing, f"bootstrap installs every root prerequisite for {selected}, "
                            f"lacking {missing}")
    ensure(not set(bootstrap.opam_client.ROOT_PREREQUISITES) & set(bootstrap.packages(("rtl",))),
           "Verilator alone must not provision an unused opam root")
    source = Path(bootstrap.__file__).read_text(encoding="utf-8")
    restated = [package for package in bootstrap.opam_client.ROOT_PREREQUISITES
                if f'"{package}"' in source]
    ensure(not restated, f"bootstrap must read the root prerequisites, not restate {restated}")


def _packages_follow_the_selection() -> None:
    """A selection installs the root's packages and its own toolchains', each once: the
    Rocq-only lane none of the model build's or Verilator's, and the model lane's
    selection every package the Sail and Verilator entries name."""
    rocq = bootstrap.packages(("rocq",))
    ensure(rocq == ("build-essential", "git", "time", *bootstrap.opam_client.ROOT_PREREQUISITES,
                    "rsync", "patch", "pkg-config", "m4", "libgmp-dev"),
           f"the prover's package list or recipe order changed: {rocq}")
    for package in ("cmake", "ninja-build", "clang", "ccache", "device-tree-compiler",
                    "help2man", "libfl-dev"):
        ensure(package not in rocq, f"the prover's selection installs {package}")
    for selected in (("sail",), ("rtl",), ("sail", "rtl"), bootstrap.TOOLCHAINS):
        found = bootstrap.packages(selected)
        wanted = {*bootstrap.BASE_PACKAGES,
                  *(package for name in selected for package in bootstrap.PACKAGES[name])}
        ensure(set(found) == wanted and len(set(found)) == len(found),
               f"selection {selected} installs {found}, each once, not {sorted(wanted)}")
    ensure(set(bootstrap.rtl.VERILATOR_PACKAGES) <= set(bootstrap.packages(("rtl",))),
           "Verilator's build prerequisites come from its installer's owner")
    # Installation asks the package database for its own selection's packages alone.
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
        args = argparse.Namespace(jobs=2, toolchains=["rocq"], install_system=True,
                                  github_env=None, github_path=None)
        with (patch.object(bootstrap, "system_packages", side_effect=subprocess.CalledProcessError(
                  1, ("apt-get", "install"))) as installed,
              patch.object(bootstrap, "retain_logs"),
              patch.object(bootstrap.platform, "platform", return_value="fixture-host"),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            code = bootstrap.install(args, Path(directory), "fixture")
    ensure(code == 1 and installed.call_args.args[0] is True
           and installed.call_args.args[2] == rocq,
           f"the prover's installation asks for its packages alone: {installed.call_args}")


def _recipe_identity_follows_its_owners() -> None:
    """The installed-toolchain cache identity is a SHA-256 of the owner data deciding a
    selection's installed bytes: stable and independent of the checkout's location, moved
    by a selected snapshot's bytes, the selection's packages, the client's pin, a
    switch's recipe or Verilator's pin, and by nothing an unselected toolchain or other
    code owns."""
    model_lane, proofs_lane = ("sail", "rtl"), ("rocq",)

    def identities() -> tuple[str, str]:
        return bootstrap.recipe_identity(model_lane), bootstrap.recipe_identity(proofs_lane)

    model, proofs = identities()
    ensure(all(re.fullmatch(r"[0-9a-f]{64}", found) for found in (model, proofs))
           and model != proofs and identities() == (model, proofs),
           f"each selection has one stable SHA-256 identity, got {model} and {proofs}")
    text = json.dumps(bootstrap.recipe(bootstrap.TOOLCHAINS))
    ensure('"tools/opam/sail.lock"' in text and '"tools/opam/proof-gate.lock"' in text
           and json.dumps(str(bootstrap.TOOLS.parent))[1:-1] not in text,
           f"the recipe names checkout files relative to the checkout: {text}")
    digest = bootstrap.receipts.digest
    read: list[str] = []

    def reading(path: Path) -> str:
        read.append(Path(path).name)
        return digest(path)

    with patch.object(bootstrap.receipts, "digest", side_effect=reading):
        identities()
    ensure(read == ["sail.lock", "proof-gate.lock"],
           f"each selection reads its own switch's snapshot and no source file, read {read}")
    ensure(bootstrap._snapshot_digests(("rocq",)) == {
        "rocq": digest(bootstrap.TOOLS / "opam/proof-gate.lock")
    }, "the bootstrap receipt must bind the active proof gate lock alone")

    def changed(name: str) -> AbstractContextManager[object]:
        return patch.object(bootstrap.receipts, "digest", side_effect=lambda path: (
            "0" * 64 if Path(path).name == name else digest(path)))

    # Built through lists, so the patched values are typed as the attributes they replace.
    packages = [*bootstrap.BASE_PACKAGES, "another-package"]
    more_packages = tuple(packages)
    pins = bootstrap.opam_client.FROZEN_REPOSITORIES
    moved: dict[str, tuple[AbstractContextManager[object], tuple[bool, bool]]] = {
        "sail.lock's bytes": (changed("sail.lock"), (True, False)),
        "proof-gate.lock's bytes": (changed("proof-gate.lock"), (False, True)),
        "the prover's packages": (patch.dict(bootstrap.PACKAGES, {
            "rocq": (*bootstrap.SWITCH_PACKAGES, "another-package")}), (False, True)),
        "every selection's packages": (patch.object(bootstrap, "BASE_PACKAGES", more_packages),
                                       (True, True)),
        "the client's release": (patch.object(bootstrap.opam_client, "OPAM_VERSION", "9.9.9"),
                                 (True, True)),
        "the client's SHA-256": (patch.dict(bootstrap.opam_client.OPAM_HASHES, {
            "x86_64": ("x86_64", "0" * 64)}), (True, True)),
        "the common metadata archive": (patch.dict(pins, {
            "default": replace(pins["default"], archive_sha256="0" * 64)}), (True, True)),
        "the Rocq metadata revision": (patch.dict(pins, {
            "rocq-released": replace(pins["rocq-released"], revision="0" * 40)}), (False, True)),
        "the Rocq package definitions": (patch.dict(pins, {
            "rocq-released": replace(pins["rocq-released"], metadata_sha256="0" * 64)}),
            (False, True)),
        "the Sail switch's recipe": (patch.object(bootstrap.env, "SAIL_INSTALL", tuple(
            tuple(argument.replace(bootstrap.env.SAIL_SWITCH, "another-switch")
                  for argument in argv) for argv in bootstrap.env.SAIL_INSTALL)),
            (True, False)),
        "Verilator's pin": (patch.object(bootstrap.rtl, "VERILATOR_SHA256", "0" * 64),
                            (True, False)),
        # The solver installs uncached on every run; tag identities and code decide no
        # installed byte.
        "the solver's version": (patch.object(bootstrap.env, "Z3_VERSION", "0.0.0"),
                                 (False, False)),
        "Verilator's tag identities": (patch.object(bootstrap.rtl, "VERILATOR_TAGS", {}),
                                       (False, False)),
        "the client's root reading": (patch.object(bootstrap.opam_client, "root_gaps",
                                                   lambda root: []), (False, False)),
    }
    for what, (edit, expected) in moved.items():
        with edit:
            found = identities()
        ensure((found[0] != model, found[1] != proofs) == expected,
               f"an edit to {what} moves the model and proofs lanes' identities "
               f"{expected}, moved {(found[0] != model, found[1] != proofs)}")
    with redirect_stdout(io.StringIO()) as said:
        code = bootstrap.main(["--print-recipe-identity", "--toolchain", "rocq"])
    ensure(code == 0 and said.getvalue() == proofs + "\n",
           f"the command prints the selection's identity alone, without a root: "
           f"{said.getvalue()!r}")
    with patch.object(bootstrap, "bootstrap") as install, redirect_stderr(io.StringIO()):
        try:
            bootstrap.main(["--toolchain", "rocq"])
        except SystemExit as error:
            ensure(error.code == 2, "an installation without a root must be an argument error")
        else:
            raise AssertionError("an installation without a root was accepted")
        ensure(not install.called, "an installation without a root reached installation")


def _fixture_urls(opam: Path) -> tuple[tuple[str, str], ...]:
    return bootstrap.opam_client.frozen_urls(opam.parent / "opam-repositories",
                                              bootstrap.OPAM_METADATA["rocq"])


def _repositories_come_from_the_owner() -> None:
    """A cold root only receives the archives its selected switch requires."""
    client = bootstrap.opam_client
    launched: list[tuple[str, ...]] = []
    for toolchain in ("sail", "rocq"):
        names = bootstrap.OPAM_METADATA[toolchain]
        launched.clear()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "opam-repositories"
            urls = client.frozen_urls(sources, names)
            with (patch.object(bootstrap, "run", side_effect=lambda argv, log: launched.append(argv)),
                  patch.object(client, "prepare_frozen_repository") as prepare,
                  patch.object(client, "verify_frozen_root") as verify):
                how, _ = bootstrap.initialize_repositories(root / "absent", io.StringIO(), sources, names)
            verify.assert_called_once_with(root / "absent", sources, names)
            ensure(how == "created" and launched == list(client.create_route(urls)),
                   f"bootstrap runs the owner route for {toolchain}: {launched}")
            ensure([call.args[2] for call in prepare.call_args_list] == list(names),
                   f"{toolchain} fetched unrelated definitions: {prepare.call_args_list}")


@dataclass(frozen=True)
class _Installed:
    """Records from a fixture run through the real opam initialization selection."""

    code: int
    record: dict[str, object]
    commands: list[tuple[str, ...]]
    installed: bool

    @property
    def opam_commands(self) -> list[tuple[str, ...]]:
        return [argv for argv in self.commands if argv and Path(argv[0]).name == "opam"]

    @property
    def rocq_record(self) -> dict[str, object]:
        return cast("dict[str, dict[str, object]]", self.record["opam_roots"]).get("rocq", {})


def _fixture_root(opam: Path, urls: tuple[tuple[str, str], ...] | None = None, *,
                  stamps: dict[str, str] | None = None, layout: str = "flat") -> None:
    configured = _fixture_urls(opam) if urls is None else urls
    if stamps is None:
        stamps = {name: bootstrap.opam_client.FROZEN_REPOSITORIES[name].revision
                  for name, _ in configured if name in bootstrap.opam_client.FROZEN_REPOSITORIES}
    opam_root(opam, layout, stamps=stamps, configured=configured)
    if layout == "flat":
        for name, _ in configured:
            # Move the fixture opam's metadata into the local backend's layout.
            packed = opam / "repo" / f"{name}.tar.gz"
            target = opam / "repo" / name
            with tarfile.open(packed, "r:gz") as archive:
                archive.extractall(target, filter="data")
            packed.unlink()


def _install_over(standing: Callable[[Path], None] | None,
                  route: Callable[[Path], None] = _fixture_root) -> _Installed:
    commands: list[tuple[str, ...]] = []
    with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
        root = Path(directory)
        opam = root / "opam-rocq"
        if standing is not None:
            standing(opam)

        def launch(argv: tuple[str, ...], log: IO[str]) -> None:
            commands.append(tuple(argv))
            if tuple(argv) == bootstrap.opam_client.create_route(_fixture_urls(opam))[-1]:
                shutil.rmtree(opam, ignore_errors=True)
                route(opam)

        def query(argv: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(tuple(argv))
            return subprocess.CompletedProcess(argv, 0, stdout="f" * 40 + "\n")

        args = argparse.Namespace(jobs=2, toolchains=["rocq"], install_system=False,
                                  github_env=None, github_path=None)
        with (patch.object(bootstrap, "system_packages"),
              patch.object(bootstrap.subprocess, "run", side_effect=query),
              patch.object(bootstrap.platform, "platform", return_value="fixture-host"),
              patch.object(bootstrap.platform, "machine", return_value="x86_64"),
              patch.object(bootstrap.receipts, "download",
                           side_effect=lambda url, target, expected: target.write_bytes(b"")),
              patch.object(bootstrap.opam_client, "prepare_frozen_repository"),
              patch.object(bootstrap.opam_client, "_verified_metadata"),
              patch.object(bootstrap.opam_client, "prepare_compiler_install"),
              patch.object(bootstrap, "run", side_effect=launch),
              patch.object(bootstrap, "install_toolchains") as toolchains,
              patch.object(bootstrap, "retain_logs"),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            code = bootstrap.install(args, root, "fixture")
        record = cast("dict[str, object]", json.loads(
            (root / "logs" / "bootstrap.json").read_text(encoding="utf-8")))
        return _Installed(code, record, commands, toolchains.called)


def _sail_archive() -> None:
    with (tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, OPAMROOT="original"),
          patch.object(bootstrap.opam_client, "install"),
          patch.object(bootstrap, "initialize_repositories", return_value=("kept", [])),
          patch.object(bootstrap.opam_client, "prepare_compiler_install") as compiler,
          patch.object(bootstrap.opam_client, "prepare_menhir") as prepare,
          patch.object(bootstrap, "install_toolchains"), patch.object(bootstrap.receipts, "digest")):
        root = Path(directory)
        bootstrap.install_layers(root, 2, io.StringIO(), ("sail", "rocq"), {})
        sail = root / bootstrap.OPAM_ROOTS["sail"]
        ensure([call.args for call in compiler.call_args_list] == [(sail,), (root / bootstrap.OPAM_ROOTS["rocq"],)],
               "both frozen switches need the compiler install file")
        prepare.assert_called_once_with(sail / "download-cache", sail / "repo")


def _repository_state_is_recorded() -> None:
    run = _install_over(None)
    ensure(run.code == 0 and run.installed, f"the fixture installs, got {run.record}")
    ensure(run.rocq_record["action"] == "created" and len(run.opam_commands) == 2,
           f"where no root stands the route creates one, ran {run.opam_commands}")
    ensure(run.rocq_record["format"] == bootstrap.opam_client.OPAM_ROOT_FORMAT
           and run.record["opam"] == bootstrap.opam_client.OPAM_VERSION,
           f"the client's format and version must be recorded: {run.record}")
    repositories = cast("list[dict[str, str]]", run.rocq_record["repositories"])
    ensure({repo["name"]: repo["stamp"] for repo in repositories} ==
           {name: pin.revision for name, pin in bootstrap.opam_client.FROZEN_REPOSITORIES.items()},
           f"the reviewed metadata revisions are recorded: {repositories}")
    ensure(all(entry["url"].startswith("file:") for entry in repositories),
           f"fixture bootstrap unexpectedly reads a rolling feed: {repositories}")


def _complete_root_is_kept() -> None:
    run = _install_over(_fixture_root)
    ensure(run.code == 0 and run.installed and not run.opam_commands
           and run.rocq_record["action"] == "kept",
           f"a complete root is verified without rewriting it: {run.record}")


def _resumable_root_is_finished() -> None:
    default = bootstrap.opam_client.FROZEN_REPOSITORIES["default"].revision
    for configured in (False, True):
        run = _install_over(lambda opam, configured=configured: _fixture_root(
            opam, _fixture_urls(opam) if configured else _fixture_urls(opam)[:1],
            stamps={"default": default}))
        ensure(run.code == 0 and run.installed and run.rocq_record["action"] == "finished"
               and len(run.opam_commands) == 1 and run.opam_commands[0][1:4] ==
               ("repository", "add", "rocq-released"),
               f"the interrupted root finishes only its remaining step: {run.record}")


def _incomplete_root_is_refused() -> None:
    roots: list[tuple[Callable[[Path], None], str]] = [
        (lambda opam: _fixture_root(opam, layout="nested"), "format 2.2"),
        (lambda opam: _fixture_root(opam, stamps={}), "no metadata stamp"),
        (lambda opam: _fixture_root(opam, _fixture_urls(opam)[:1], stamps={}),
         "no metadata stamp for default"),
        (lambda opam: _fixture_root(opam, (*_fixture_urls(opam), ("extra", "file:///extra"))),
         "is configured with"),
        (lambda opam: _fixture_root(opam, (("default", "file:///elsewhere"),
                                          _fixture_urls(opam)[1])), "is configured with"),
        (lambda opam: _fixture_root(opam, ()), "no repositories"),
        (lambda opam: _fixture_root(opam, stamps=dict.fromkeys(
            bootstrap.opam_client.FROZEN_REPOSITORIES, "wrong")),
         "unexpected metadata stamp"),
    ]
    for standing, reason in roots:
        run = _install_over(standing)
        ensure(run.code == 1 and not run.installed and not run.opam_commands
               and not run.rocq_record and reason in str(run.record.get("error"))
               and "left as it is" in str(run.record.get("error")),
               f"a standing root with {reason} must be refused untouched: {run.record}")


def _unverified_fresh_root_is_refused() -> None:
    for route, reason in (
            (lambda opam: None, "root format"),
            (lambda opam: _fixture_root(opam, stamps={}), "no metadata stamp"),
            (lambda opam: _fixture_root(opam, layout="nested"), "format 2.2")):
        run = _install_over(None, route)
        ensure(run.code == 1 and not run.installed and not run.rocq_record
               and reason in str(run.record.get("error")),
               f"a fresh root with {reason} must fail before installed tools: {run.record}")


def _layer_environment_isolated() -> None:
    root = Path.home() / "guest-bootstrap-toolchain-fixture"
    model = bootstrap.environment(root, 2, ("sail", "rocq"))
    proofs = bootstrap.environment(root, 2, ("rocq",))
    ensure(model["OPAMROOT"] == str(root / "opam") and proofs["OPAMROOT"] == str(root / "opam-rocq"),
           "model and proof commands must use their primary private roots")
    ensure(model["VOS_ROCQ"] == proofs["VOS_ROCQ"] == str(
        root / "opam-rocq" / bootstrap.env.ROCQ_SWITCH / "bin" / "rocq"),
        "both consumers must see the same private Rocq layer")


def _job_arguments() -> None:
    for extra, expected in (([], None), (["--jobs", "64"], 64)):
        with patch.object(bootstrap, "bootstrap", return_value=0) as install:
            ensure(bootstrap.main(["--root", str(Path.home() / "guest"), *extra]) == 0,
                   "valid job selection was refused")
            ensure(install.call_args.args[0].jobs == expected, "explicit or automatic selection lost")
    for value in ("0", "-1", "invalid"):
        with patch.object(bootstrap, "bootstrap") as install, redirect_stderr(io.StringIO()):
            try:
                bootstrap.main(["--root", str(Path.home() / "guest"), "--jobs", value])
            except SystemExit as error:
                ensure(error.code == 2, "invalid jobs must be an argument error")
            else:
                raise AssertionError("invalid worker count was accepted")
            ensure(not install.called, "invalid jobs reached installation")


def _toolchain_arguments() -> None:
    for extra, expected in (([], None), (["--toolchain", "rocq"], ["rocq"]),
                            (["--toolchain", "sail", "--toolchain", "rtl"], ["sail", "rtl"])):
        with patch.object(bootstrap, "bootstrap", return_value=0) as install:
            ensure(bootstrap.main(["--root", str(Path.home() / "guest"), *extra]) == 0,
                   "valid toolchain selection was refused")
            ensure(install.call_args.args[0].toolchains == expected,
                   "toolchain selection was lost")
    with patch.object(bootstrap, "bootstrap") as install, redirect_stderr(io.StringIO()):
        try:
            bootstrap.main(["--root", str(Path.home() / "guest"), "--toolchain", "z3"])
        except SystemExit as error:
            ensure(error.code == 2, "an unknown toolchain must be an argument error")
        else:
            raise AssertionError("an unknown toolchain was accepted")
        ensure(not install.called, "an unknown toolchain reached installation")


def cases() -> list[Case]:
    return [
        Case("automatic and explicit worker arguments", _job_arguments),
        Case("toolchain selection arguments", _toolchain_arguments),
        Case("missing dependency refusal", _missing_dependency_refuses),
        Case("batched package query preserves missing and fatal outcomes", _package_query_is_batched),
        Case("unattended non-root package installation", _nonroot_system_install),
        Case("retry imports existing switch", _existing_switch_resumes_import),
        Case("opam reads of the private root decline its questions", _opam_reads_decline),
        Case("failed process remains failure", _failed_child_remains_failure),
        Case("private solver precedes Sail startup", _solver_available_before_sail),
        Case("only the Sail layer needs the mirrored Menhir archive", _sail_archive),
        Case("selected toolchains alone are installed", _selected_toolchains_only),
        Case("failed Sail probe stops subsequent builds", _sail_probe_failure_stops_remaining_builds),
        Case("foreign directory not adopted", _foreign_directory_is_not_adopted),
        Case("owned directory resumed", _owned_directory_reused),
        Case("invalid ownership marker refused without replacement", _invalid_marker_refused),
        Case("unverified or unsuitable filesystem refused", _unsupported_filesystem_refused),
        Case("private native environment and validated export", _environment_is_private_and_exports_validated),
        Case("log retention failure preserves verdict and discards stale evidence", _failed_retention_preserves_verdict),
        Case("busy root preserves the active bootstrap's state", _busy_root_is_untouched),
        Case("the opam client has one owner", _opam_client_has_one_owner),
        Case("root prerequisites come from the owner", _root_prerequisites_come_from_the_owner),
        Case("installed packages follow the toolchain selection", _packages_follow_the_selection),
        Case("the recipe identity follows its owners' data alone",
             _recipe_identity_follows_its_owners),
        Case("repositories come from the owner", _repositories_come_from_the_owner),
        Case("repository state is recorded", _repository_state_is_recorded),
        Case("a complete root is kept without the route", _complete_root_is_kept),
        Case("a resumable root is finished by the route", _resumable_root_is_finished),
        Case("an incomplete root is refused untouched", _incomplete_root_is_refused),
        Case("unverified fresh root is refused", _unverified_fresh_root_is_refused),
        Case("layers select the proper stable opam roots", _layer_environment_isolated),
    ]
