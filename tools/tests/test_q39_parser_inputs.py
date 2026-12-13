# SPDX-License-Identifier: Apache-2.0
"""Focused controls for the sealed Parser observation input boundary."""

import gzip
import hashlib
import io
import json
import subprocess
import tarfile
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import q39_parser_inputs as inputs
from vos.q39_parser_observation import Capture, Process, ReplayError, SiteMap, Timing
from vos.q39_parser_static import FileBinding, StaticEvidence


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _write(path: Path, raw: bytes) -> FileBinding:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return FileBinding(path, _hash(raw))


def _json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True).encode()


@contextmanager
def _fixture() -> Generator[tuple[inputs.InputSources, Path]]:
    with TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        basis = root / "basis"
        parser = _write(basis / "compiler/Parser.vo", b"Parser")
        extra = _write(basis / "config", b"sealed only")
        lock = _write(basis / "switch.lock", b"locked")
        original = root / inputs._CATALOG_CANDIDATE
        receipt = _write(original / "compiler/build-result.json", _json({
            "revision": "1" * 40,
            "kernel_profile": "locked-rocq9.3-bytecode-compiler-yes",
            "kernel_options": ["-bytecode-compiler", "yes"],
        }))
        config = _write(original / "compiler/Makefile.config", b"configuration")
        copied_config = _write(basis / "compiler/Makefile.config", b"configuration")
        history = {row.path.as_posix(): row.sha256 for row in (parser, receipt, config)}
        original_lock = (original / "tools/opam/contained-compiler.lock").as_posix()
        history[original_lock] = lock.sha256
        for name in inputs._HELPERS:
            history[inputs._HISTORICAL_HELPER_DIR + name] = _hash(name.encode())
        seal = _write(basis / "compile-seal.json", _json({
            "schema": "verifiedos-clean-compile-seal/2",
            "kernel_options": ["-bytecode-compiler", "yes"],
            "kernel_profile": "locked-rocq9.3-bytecode-compiler-yes",
            "original": original.as_posix(),
            "lock": original_lock,
            "lock_sha256": lock.sha256,
            "helpers": {name: value for name, value in history.items()
                        if name.startswith(inputs._HISTORICAL_HELPER_DIR)},
            "population": {"compiler/Parser.vo": parser.sha256, "config": extra.sha256,
                           "compiler/Makefile.config": copied_config.sha256},
        }))
        history[seal.path.as_posix()] = seal.sha256
        historical_raw = _json(history)
        h_bind = _write(root / "history.gz", gzip.compress(historical_raw))
        operation = _write(root / "operation.json", _json({
            "binding_manifest_sha256": _hash(historical_raw), "source_revision": "1" * 40,
        }))
        git = _write(root / "git", b"git")
        phase_tool = _write(root / "gdb", b"debugger")
        phase = {phase_tool.path.as_posix(): phase_tool.sha256}
        members = {}
        for name, member in inputs._RETAINED_ROWS.items():
            members[member] = member.encode()
            phase[name] = _hash(members[member])
        phase.update({name: _hash(name.encode()) for name in inputs._UNEXPORTED_CONTROLS})
        members[inputs._PHASE_ROWS] = _json(phase)
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as bundle:
            for name, raw in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                bundle.addfile(info, io.BytesIO(raw))
        archive = _write(root / "phase.tar.gz", output.getvalue())

        def read_helper(argv: list[str], **_options: object) -> subprocess.CompletedProcess[bytes]:
            if argv[-2:] == ["rev-parse", "--show-toplevel"]:
                return subprocess.CompletedProcess(argv, 0, (root.as_posix() + "\n").encode())
            ensure(argv[-1].startswith("1" * 40 + ":test/verifiedos-q39/"), "wrong Git blob source")
            return subprocess.CompletedProcess(argv, 0, argv[-1].split("/")[-1].encode())

        with (
            patch.object(inputs, "_BASIS", basis),
            patch.object(inputs, "_HISTORICAL_LOCK_PATH_SHA256", _hash(original_lock.encode())),
            patch.object(inputs.subprocess, "run", side_effect=read_helper),
        ):
            yield inputs.InputSources(operation, h_bind, archive, root, git, ()), root


def _refused(action: Callable[[], object], message: str) -> None:
    try:
        action()
    except ReplayError as error:
        ensure(message in str(error), f"expected {message!r}, got {error}")
    else:
        raise AssertionError(f"bound input reader accepted {message!r}")


def _rehashes_the_union() -> None:
    with _fixture() as (sources, root):
        first = dict(sources.measure())
        ensure(first[(root / "basis/config").as_posix()] == _hash(b"sealed only"), str(first))
        ensure(first[(root / "gdb").as_posix()] == _hash(b"debugger"), str(first))
        for name in inputs._HELPERS:
            ensure(first[inputs._HISTORICAL_HELPER_DIR + name] == _hash(name.encode()), str(first))
        ensure(first == dict(sources.measure()), "re-reading identical bytes changed the ledger")


def _refuses_changed_native_inputs() -> None:
    with _fixture() as (sources, _), patch.object(inputs, "_HISTORICAL_LOCK_PATH_SHA256", "0" * 64):
        _refused(sources.measure, "seal and historical operation differ")
    for filename in ("basis/config", "basis/switch.lock", "basis/compiler/Parser.vo", "gdb"):
        with _fixture() as (sources, root):
            sources.measure()
            (root / filename).write_bytes(b"substituted")
            _refused(sources.measure, "input bytes changed")


def _refuses_substitute_archive_and_blobs() -> None:
    with _fixture() as (sources, root):
        wrong = replace(sources, phase_archive=replace(sources.phase_archive, sha256="0" * 64))
        _refused(wrong.measure, "input changed")
        before = subprocess.CompletedProcess([], 0, (root.as_posix() + "\n").encode())
        forged = subprocess.CompletedProcess([], 0, b"forged")
        with patch.object(inputs.subprocess, "run", side_effect=(before, forged)):
            _refused(sources.measure, "Git blob changed")
        with patch.object(inputs.subprocess, "run", return_value=forged):
            _refused(sources.measure, "not its Git checkout root")
        missing = replace(sources, private_repository=root / "missing-private-source")
        _refused(missing.measure, "private Git source checkout is unavailable")
        conflicting = replace(sources, additional=(FileBinding(root / "gdb", "0" * 64),))
        _refused(conflicting.measure, "conflicting Q39 bindings")


def _joins_original_basis() -> None:
    with _fixture() as (sources, root):
        original = root / inputs._CATALOG_CANDIDATE
        receipt = original / "compiler/build-result.json"
        copied_seal = root / "basis/compile-seal.json"
        files = {
            name: {"bytes": path.stat().st_size, "sha256": _hash(path.read_bytes())}
            for name, path in (("compiler/build-result.json", receipt), ("compile-seal.json", copied_seal))
        }
        candidate = {"name": inputs._CATALOG_CANDIDATE, "native_root": original.as_posix(),
                     "source_revision": "1" * 40, "files": files}

        def bind(rows: list[object]) -> tuple[inputs.InputSources, FileBinding]:
            catalog = _write(root / "catalog.json", _json({"schema": inputs.CATALOG, "candidates": rows}))
            return replace(sources, additional=(catalog,)), catalog

        def reject(rows: list[object], message: str) -> None:
            altered, new_catalog = bind(rows)
            _refused(lambda: altered.retained_basis(new_catalog, altered.measure()), message)

        selected, catalog = bind([candidate])
        measured = selected.measure()
        basis = selected.retained_basis(catalog, measured)
        packed = _write(root / "catalog.json.archive.gz", gzip.compress(catalog.path.read_bytes()))
        archived = replace(sources, additional=(packed,))
        ensure(archived.retained_basis(packed, archived.measure()) == replace(basis, catalog=packed),
               "the archived catalog must bind the same candidate as the original")
        ensure(basis.original_root == original and basis.receipt.path == receipt, str(basis))
        ensure(basis.copied_seal.path == copied_seal and basis.configuration.path.parent == receipt.parent,
               str(basis))
        ensure(basis.lock.path == root / "basis/switch.lock" and basis.source_revision == "1" * 40,
               str(basis))
        ensure(len(basis.historical_helpers) == 3 and basis.switch == "q39-port", str(basis))
        _refused(lambda: selected.retained_basis(catalog, sources.measure()), "absent from the measured ledger")
        refusals: tuple[tuple[list[object], str], ...] = (
            ([candidate, candidate], "one original candidate"),
            ([{**candidate, "source_revision": "2" * 40}], "source revision and original root"),
            ([{**candidate, "native_root": (root / "basis").as_posix()}], "source revision and original root"),
            ([{**candidate, "files": {**files, "compile-seal.json": {
                **files["compile-seal.json"], "sha256": "0" * 64
            }}}], "catalog bytes differ"),
        )
        for rows, message in refusals:
            reject(rows, message)

        selected, catalog = bind([candidate])
        measured = selected.measure()
        receipt.write_bytes(b"substituted")
        _refused(lambda: selected.retained_basis(catalog, measured), "input changed")


def _refuses_stale_capture_readings() -> None:
    with _fixture() as (sources, _):
        ledger = sources.measure()
    checker = sources.git
    sites = SiteMap(0, 1, (), (), ())
    prepared = inputs.PreparedObservation(sources, ledger, checker, checker, checker,
                                          StaticEvidence(sites, b"", b"", b""))
    process = Process(1, 1, "/fixture/bin/checker", (1, 1), 1)
    capture = Capture(b"", b"", b"", process, process, Timing(0, 0, 0, 0), (),
                      ledger, ledger, ledger)
    with patch.object(inputs.PreparedObservation, "recheck", return_value=ledger):
        _refused(lambda: prepared.classify(replace(capture, expected=())), "recorded input readings")
        _refused(lambda: prepared.classify(replace(capture, before=())), "recorded input readings")
        _refused(lambda: prepared.classify(replace(capture, after=())), "recorded input readings")


def _invocation() -> None:
    with TemporaryDirectory() as folder:
        lane = Path(folder).resolve()
        basis = lane / "sealed"
        cwd = lane / "capture"
        checker = _write(lane / "switch/bin/coqchk", b"checker")
        parser = basis / "compiler/cparser"
        loads = ["-R", (basis / "compiler/common").as_posix(), "compcert.common",
                 "-R", parser.as_posix(), "compcert.cparser",
                 "-R", (basis / "compiler/MenhirLib").as_posix(), "MenhirLib"]
        profile = (lane / "archived/profile.json").as_posix()
        prefix = [checker.path.as_posix(), "-o", "-bytecode-compiler", "yes"]
        selection = ["-norec", "compcert.cparser.Parser"]
        operation = {
            "schema": "q39-bounded-parser-profile/1",
            "argv": [*prefix, "-profile", profile, *loads, *selection],
            "profile_path": profile,
        }
        history = _write(lane / "history.json", _json(operation))
        loader = (lane / "toolchain/ld.so").as_posix()
        debugger = (lane / "toolchain/bin/gdb").as_posix()
        library = lane / "toolchain/lib"
        data = lane / "toolchain/share/gdb"
        debugger_argv = [
            loader, "--library-path", library.as_posix(), debugger,
            "--nx", "--interpreter=mi2", "--data-directory", data.as_posix(),
            "-iex", "set auto-load off", "-iex", "set debuginfod enabled off",
            "-iex", "set startup-with-shell off", "-iex", "set disable-randomization off",
            "-iex", "maintenance set worker-threads 1",
        ]
        environment = {
            "DEBUGINFOD_URLS": "", "LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1", "TERM": "dumb",
            "TMPDIR": (lane / "archived").as_posix(),
        }
        report: dict[str, object] = {
            "opening_passed": True, "unchanged_inputs": True, "architecture": "aarch64",
            "argv": debugger_argv, "env": environment,
            "inferior_env": {**environment, "COLUMNS": "80", "LINES": "24"},
        }

        def archive(record: dict[str, object]) -> FileBinding:
            raw = _json(record)
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w:gz") as bundle:
                info = tarfile.TarInfo(inputs._DEBUGGER_REPORT)
                info.size = len(raw)
                bundle.addfile(info, io.BytesIO(raw))
            return _write(lane / "phase.tar.gz", output.getvalue())

        archive_file = archive(report)
        sources = inputs.InputSources(history, history, archive_file, lane / "private-source", checker, ())
        ledger = tuple((name, _hash(name.encode())) for name in (
            loader, debugger, (library / "libgdb.so").as_posix(), (data / "init.py").as_posix(),
            (parser / "Parser.vo").as_posix(),
        ))
        static = StaticEvidence(SiteMap(0, 1, (), (), ()), b"", b"", b"")
        prepared = inputs.PreparedObservation(sources, ledger, checker, checker, checker, static)
        with patch.object(inputs, "_BASIS", basis):
            invocation = prepared.invocation(lane_root=lane, cwd=cwd)
            ensure(invocation.checker == (*prefix, *loads, *selection), "checker argument order changed")
            ensure(invocation.debugger == tuple(debugger_argv), "qualified debugger arguments changed")
            expected_env = {**environment, "TMPDIR": cwd.as_posix()}
            ensure(dict(invocation.debugger_environment) == expected_env, "debugger environment drift")
            ensure(dict(invocation.inferior_environment) == {**expected_env, "COLUMNS": "80", "LINES": "24"},
                   "inferior environment drift")
            ensure(not cwd.exists(), "planning created the native execution directory")
            _refused(lambda: prepared.invocation(lane_root=lane, cwd=checker.path.parent), "fresh directory")
            _refused(lambda: prepared.invocation(lane_root=lane, cwd=basis / "unused"), "overlaps")
            _refused(lambda: prepared.invocation(lane_root=lane, cwd=sources.private_repository / "unused"),
                     "overlaps")
            _refused(lambda: replace(prepared, before=ledger[:-1]).invocation(lane_root=lane, cwd=cwd),
                     "selected Parser object is absent")
            _refused(lambda: replace(prepared, before=ledger[1:]).invocation(lane_root=lane, cwd=cwd),
                     "debugger paths are absent")
            malformed = _write(history.path, _json({**operation, "argv": [
                *prefix, "-profile", profile, *loads, *loads, *selection,
            ]}))
            wrong_history = replace(prepared, sources=replace(sources, historical_operation=malformed))
            _refused(lambda: wrong_history.invocation(lane_root=lane, cwd=cwd), "duplicate -R binding")
            history.path.write_bytes(_json(operation))
            wrong_debugger = archive({**report, "argv": [*debugger_argv[:-1], "maintenance set worker-threads 8"]})
            wrong_prepared = replace(prepared, sources=replace(sources, phase_archive=wrong_debugger))
            _refused(lambda: wrong_prepared.invocation(lane_root=lane, cwd=cwd), "qualified one-worker tuple")


def _continuation_ledger() -> None:
    with _fixture() as (sources, root), TemporaryDirectory() as sibling:
        checkout = Path(sibling).resolve()
        lane = root / "owned-lane"
        revision = "7" * 40
        inputs_to_bind = ("q39_parser_inputs", "q39_parser_observation", "q39_parser_static", "controller")
        driver = tuple(_write(checkout / f"tools/vos/{name}.py", name.encode())
                       for name in inputs_to_bind)
        basis = inputs.RetainedBasis(sources.git, "candidate", "1" * 40, root, sources.git, sources.git,
                                     sources.git, sources.git, "profile", root, "switch", ())
        static = StaticEvidence(SiteMap(0, 1, (), (), ()), b"instructions", b"symbols", b"lines")
        measured = tuple((binding.path.as_posix(), binding.sha256) for binding in driver)
        prepared = inputs.PreparedObservation(sources, measured, sources.git, sources.git,
                                              sources.git, static, basis)
        invocation = inputs.ParserInvocation(lane / "capture", ("debugger",), ("checker",), (), ())

        def committed(_git: FileBinding, target: Path, command: str, object_kind: str, reference: str,
                      *, deadline: float) -> bytes:
            ensure(target == checkout and command == "cat-file" and object_kind == "blob", "wrong Git call")
            ensure(deadline > 0 and reference.startswith(revision + ":"), "unbound controller revision")
            return (checkout / reference.split(":", 1)[1]).stem.encode()

        def ledger(bindings: tuple[FileBinding, ...] = driver) -> inputs.ContinuationLedger:
            return prepared.continuation(checkout=checkout, revision=revision, owner="Q39 worker",
                                         lane_root=lane, cwd=invocation.cwd, driver=bindings)

        with (patch.object(inputs, "verify_worktree", return_value={"lane_root": lane.as_posix()}) as verify,
              patch.object(inputs.env, "filesystem", return_value="ext4") as filesystem,
              patch.object(inputs.PreparedObservation, "invocation", return_value=invocation),
              patch.object(inputs, "_read_git", side_effect=committed)):
            report = ledger()
            verify.assert_called_once_with(checkout, checkout, revision, exact=True)
            ensure(report.driver == driver and report.expected == measured and report.basis == basis, str(report))
            ensure(report.invocation == invocation and report.private_source == root, str(report))
            ensure(report.capture == report.query == report.build == "not_run", "planning claimed execution")
            ensure(dict(report.static_evidence)["disassembly"] == _hash(b"instructions"), "static bytes missing")
            _refused(lambda: ledger(driver[:-1]), "distinct controller and replay")
            _refused(lambda: ledger((*driver, driver[0])), "distinct controller and replay")
            _refused(lambda: ledger((*driver[:-1], replace(driver[-1], sha256="0" * 64))), "unbound Q39")
            driver[-1].path.write_bytes(b"changed controller")
            _refused(ledger, "static map input changed")
            filesystem.return_value = "9p"
            _refused(ledger, "verified native ext4 lane")


def cases() -> list[Case]:
    return [
        Case("bind the exact unprofiled Parser invocation and qualified debugger tuple", _invocation),
        Case("bind the continuation to committed public sources and its native lane", _continuation_ledger),
        Case("refuse any stale digest reading in the recorded capture", _refuses_stale_capture_readings),
        Case("rehash the retained manifests, seal and current native bindings", _rehashes_the_union),
        Case("join the copied Parser seal to the exact original catalog and receipt", _joins_original_basis),
        Case("refuse drift after initial validation", _refuses_changed_native_inputs),
        Case("refuse substituted archive, helper blob and conflicting identities", _refuses_substitute_archive_and_blobs),
    ]
