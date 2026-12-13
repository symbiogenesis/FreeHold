# SPDX-License-Identifier: Apache-2.0
"""Freeze the selected Q39 Parser observation inputs without running a checker."""

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import time
from dataclasses import dataclass, replace
from itertools import batched
from pathlib import Path
from typing import cast

from vos import corpus, env
from vos.cli.worktree import WorktreeError
from vos.cli.worktree import verify as verify_worktree
from vos.compiler_relocation import CATALOG
from vos.jsonutil import unique_object
from vos.q39_parser_observation import Capture, DigestLedger, Observation, ReplayError, replay
from vos.q39_parser_static import FileBinding, StaticEvidence, derive_static_map, replay_static_map
from vos.receipts import digest
from vos.retained_evidence import ARCHIVE_SUFFIX

_BASIS = Path("/root/build/lane-checklist-20261010-c/q39/vm-qualified-build-1")
_SWITCH = _BASIS.parent / "opam-root/q39-port"
_RETIRED = "/root/build/lane-plan-q39-observer-20261129/"
_PHASE_ROWS = "phase-controls-separated/bindings.json"
_DEBUGGER_REPORT = "worker-count/one-worker/report.json"
_DEBUGGER_OPTIONS = (
    "-iex", "set auto-load off",
    "-iex", "set debuginfod enabled off",
    "-iex", "set startup-with-shell off",
    "-iex", "set disable-randomization off",
    "-iex", "maintenance set worker-threads 1",
)
_DEBUGGER_ENVIRONMENT = {
    "DEBUGINFOD_URLS": "",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
    "PYTHONDONTWRITEBYTECODE": "1",
    "TERM": "dumb",
}
_INFERIOR_TERMINAL = {"COLUMNS": "80", "LINES": "24"}
_PARSER_MODULE = "compcert.cparser.Parser"
_CATALOG_CANDIDATE = "vm-clean-rebuild-1"
_RETAINED_ROWS = {
    _RETIRED + name: name for name in (
        "phase-controls-separated/control.c",
        "phase-controls-separated/phase_control.ml",
        "worker-count/one-worker/report.json",
        "worker-count/opening.c",
        "worker-count/opening.py",
    )
}
_UNEXPORTED_CONTROLS = frozenset((_RETIRED + name) for name in (
    "phase-controls-separated/control-c",
    "phase-controls-separated/control-ocaml",
    "worker-count/opening",
))
_HELPERS = ("audit.py", "build.py", "qualify.py")
# The seal binds the original checkout's absolute path as well as the lock contents.
_HISTORICAL_LOCK_PATH_SHA256 = "4df1576792cdb1ddacfd11f0a3a661ef339c65bcd225e45201d6227fd87c8c29"
_HISTORICAL_HELPER_DIR = (
    "/mnt/c/Users/symbi/source/repos/verifiedos-cheri-compcert/.worktrees/"
    "checklist-q39-vm-20261011/test/verifiedos-q39/"
)
_SHA256 = re.compile(r"[a-f0-9]{64}")
_REVISION = re.compile(r"[a-f0-9]{40}")
_WINDOW = 60.0


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _bound_bytes(binding: FileBinding) -> bytes:
    raw = binding.path.read_bytes()
    binding.verify(raw)
    return raw


def _object(raw: bytes) -> dict[str, object]:
    result = cast("object", json.loads(raw, object_pairs_hook=unique_object))
    if not isinstance(result, dict):
        raise ReplayError("expected a Q39 input object")
    return cast("dict[str, object]", result)


def _hashes(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict) or not raw:
        raise ReplayError("expected a nonempty Q39 input population")
    rows: dict[str, str] = {}
    for name, value in cast("dict[object, object]", raw).items():
        if not isinstance(name, str) or not name or not isinstance(value, str) or not _SHA256.fullmatch(value):
            raise ReplayError("invalid Q39 path or SHA-256")
        rows[name] = value
    return rows


def _absolute(name: str) -> Path:
    path = Path(name)
    if not path.is_absolute() or ".." in path.parts or path.as_posix() != name:
        raise ReplayError(f"expected a canonical absolute Q39 path: {name}")
    return path


def _add_file(files: dict[Path, str], path: Path, expected: str) -> None:
    if files.setdefault(path, expected) != expected:
        raise ReplayError(f"conflicting Q39 bindings: {path}")


def _member(bundle: tarfile.TarFile, name: str) -> bytes:
    rows = [row for row in bundle.getmembers() if row.name == name]
    if len(rows) != 1 or not rows[0].isfile():
        raise ReplayError(f"expected one regular phase control member: {name}")
    stream = bundle.extractfile(rows[0])
    if stream is None:
        raise ReplayError(f"phase control member is unreadable: {name}")
    with stream:
        return stream.read()


def _argv(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, list) or any(
        not isinstance(arg, str) or not arg or "\0" in arg for arg in cast("list[object]", raw)
    ):
        raise ReplayError("expected a recorded Q39 argument array")
    return tuple(cast("list[str]", raw))


def _read_git(git: FileBinding, repository: Path, *arguments: str, deadline: float) -> bytes:
    return subprocess.run(
        [str(git.path), "-c", f"safe.directory={repository}", "-C", str(repository), *arguments],
        check=True, capture_output=True, timeout=_remaining(deadline),
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
             "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"},
    ).stdout


def _checker_arguments(operation: dict[str, object], checker: Path) -> tuple[str, ...]:
    argv = _argv(operation.get("argv"))
    profile = operation.get("profile_path")
    prefix = (checker.as_posix(), "-o", "-bytecode-compiler", "yes")
    selection = ("-norec", _PARSER_MODULE)
    if (operation.get("schema") != "q39-bounded-parser-profile/1" or argv[:4] != prefix
            or not isinstance(profile, str) or argv[4:6] != ("-profile", profile)
            or argv[-2:] != selection):
        raise ReplayError("retained Q39 operation is not the selected Parser-only checker")
    load_paths = argv[6:-2]
    paths: dict[Path, str] = {}
    names: set[str] = set()
    for entry in batched(load_paths, 3, strict=False):
        if len(entry) != 3 or entry[0] != "-R":
            raise ReplayError("retained Q39 checker requires ordered -R triplets")
        path, name = _absolute(entry[1]), entry[2]
        if (path.parent != _BASIS / "compiler" or path in paths or name in names
                or not all(part.isidentifier() for part in name.split("."))):
            raise ReplayError("retained Q39 checker has an invalid or duplicate -R binding")
        paths[path] = name
        names.add(name)
    parser = _BASIS / "compiler/cparser"
    if paths.get(parser) != "compcert.cparser":
        raise ReplayError("retained Q39 -R map does not bind the selected Parser")
    return (*prefix, *load_paths, *selection)


def _debugger_arguments(report: dict[str, object], measured: dict[str, str]) -> tuple[str, ...]:
    argv = _argv(report.get("argv"))
    environment = report.get("env")
    if (report.get("opening_passed") is not True or report.get("unchanged_inputs") is not True
            or report.get("architecture") != "aarch64" or len(argv) != 8 + len(_DEBUGGER_OPTIONS)
            or argv[1] != "--library-path" or argv[4:7] != ("--nx", "--interpreter=mi2", "--data-directory")
            or argv[8:] != _DEBUGGER_OPTIONS or not isinstance(environment, dict)):
        raise ReplayError("retained Q39 debugger is not the qualified one-worker tuple")
    recorded_environment = cast("dict[str, object]", environment)
    inherited = dict(recorded_environment)
    previous_tmpdir = inherited.pop("TMPDIR", None)
    if (inherited != _DEBUGGER_ENVIRONMENT or not isinstance(previous_tmpdir, str)
            or report.get("inferior_env") != {**recorded_environment, **_INFERIOR_TERMINAL}):
        raise ReplayError("retained Q39 debugger environment differs from its qualified settings")
    _absolute(previous_tmpdir)
    loader, library, debugger, data = (_absolute(argv[index]) for index in (0, 2, 3, 7))
    if (loader.as_posix() not in measured or debugger.as_posix() not in measured
            or not any(Path(name).is_relative_to(data) for name in measured)
            or not any(Path(name).is_relative_to(library) for name in measured)):
        raise ReplayError("qualified Q39 debugger paths are absent from the measured phase inputs")
    return argv


@dataclass(frozen=True)
class ParserInvocation:
    """Exact commands and clean environment for the future single inferior launch."""

    cwd: Path
    debugger: tuple[str, ...]
    checker: tuple[str, ...]
    debugger_environment: tuple[tuple[str, str], ...]
    inferior_environment: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class RetainedBasis:
    """The original compiler inputs and the sealed copy selected for observation."""

    catalog: FileBinding
    candidate: str
    source_revision: str
    original_root: Path
    receipt: FileBinding
    copied_seal: FileBinding
    lock: FileBinding
    configuration: FileBinding
    kernel_profile: str
    opam_root: Path
    switch: str
    historical_helpers: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class ContinuationLedger:
    """Review inputs recorded before any single-stop Parser launch."""

    checkout: Path
    revision: str
    owner: str
    lane_root: Path
    private_source: Path
    driver: tuple[FileBinding, ...]
    basis: RetainedBasis
    invocation: ParserInvocation
    expected: DigestLedger
    static_evidence: DigestLedger
    operation: str = "single stopped Parser observation"
    build: str = "not_run"
    query: str = "not_run"
    capture: str = "not_run"


@dataclass(frozen=True)
class InputSources:
    """Independently selected source bytes and bindings for the contracted operation."""

    historical_operation: FileBinding
    historical_bindings: FileBinding
    phase_archive: FileBinding
    private_repository: Path
    git: FileBinding
    additional: tuple[FileBinding, ...]

    def measure(self) -> DigestLedger:
        """Rebuild and rehash the selected populations within the input-reading window."""
        deadline = time.monotonic() + _WINDOW
        try:
            return self._measure(deadline)
        except (OSError, EOFError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
            raise ReplayError(f"Q39 input could not be read: {error}") from error

    def _measure(self, deadline: float) -> DigestLedger:
        operation = _object(_bound_bytes(self.historical_operation))
        history_raw = gzip.decompress(_bound_bytes(self.historical_bindings))
        if _sha256(history_raw) != operation.get("binding_manifest_sha256"):
            raise ReplayError("historical Q39 operation and input population differ")
        history = _hashes(_object(history_raw))
        files, helpers = self._historical_files(history, operation, deadline)
        archive = _bound_bytes(self.phase_archive)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            phase = _hashes(_object(_member(bundle, _PHASE_ROWS)))
            self._add_phase(files, phase, bundle)
        for binding in (self.historical_operation, self.historical_bindings, self.phase_archive,
                        self.git, *self.additional):
            _add_file(files, _absolute(binding.path.as_posix()), binding.sha256)

        measured = list(helpers.items())
        for path, expected in files.items():
            _remaining(deadline)
            if not path.is_file() or (actual := digest(path)) != expected:
                raise ReplayError(f"Q39 input bytes changed or are missing: {path}")
            measured.append((path.as_posix(), actual))
        _remaining(deadline)
        return tuple(sorted(measured))

    def retained_basis(self, catalog: FileBinding, measured: DigestLedger) -> RetainedBasis:
        """Connect the sealed Parser copy to the original catalog candidate and receipt."""
        identities = dict(measured)
        if identities.get(catalog.path.as_posix()) != catalog.sha256:
            raise ReplayError("Q39 catalog is absent from the measured ledger")
        payload = _bound_bytes(catalog)
        if catalog.path.name.endswith(ARCHIVE_SUFFIX):
            payload = corpus.gzip_contents(payload)
        raw = _object(payload)
        revision = _object(_bound_bytes(self.historical_operation)).get("source_revision")
        members = raw.get("candidates")
        if raw.get("schema") != CATALOG or not isinstance(members, list):
            raise ReplayError("invalid Q39 compilation catalog")
        candidates = [
            cast("dict[str, object]", member) for member in cast("list[object]", members)
            if isinstance(member, dict) and member.get("name") == _CATALOG_CANDIDATE
        ]
        if len(candidates) != 1 or not isinstance(revision, str) or not _REVISION.fullmatch(revision):
            raise ReplayError("Q39 catalog must identify one original candidate and source revision")
        candidate, = candidates
        native_root = candidate.get("native_root")
        files = candidate.get("files")
        if (candidate.get("source_revision") != revision or not isinstance(native_root, str)
                or _absolute(native_root) != _BASIS.with_name(_CATALOG_CANDIDATE)
                or not isinstance(files, dict)):
            raise ReplayError("Q39 catalog does not bind the Parser source revision and original root")
        original = _absolute(native_root)
        refs = cast("dict[str, object]", files)

        def checked_file(path: Path, reference: str) -> tuple[FileBinding, bytes]:
            expected = refs.get(reference)
            measured_digest = identities.get(path.as_posix())
            if measured_digest is None or not isinstance(expected, dict):
                raise ReplayError(f"missing Q39 catalog and measured binding for {reference}")
            row = cast("dict[str, object]", expected)
            binding = FileBinding(path, measured_digest)
            data = _bound_bytes(binding)
            if (set(row) != {"bytes", "sha256"} or row["sha256"] != measured_digest
                    or type(row["bytes"]) is not int or row["bytes"] != len(data)):
                raise ReplayError(f"Q39 catalog bytes differ from the measured {reference}")
            return binding, data

        receipt, receipt_bytes = checked_file(original / "compiler/build-result.json", "compiler/build-result.json")
        seal, seal_bytes = checked_file(_BASIS / "compile-seal.json", "compile-seal.json")
        producer = _object(receipt_bytes)
        sealed = _object(seal_bytes)
        lock_digest = identities.get((_BASIS / "switch.lock").as_posix())
        config_path = original / "compiler/Makefile.config"
        config_digest = identities.get(config_path.as_posix())
        copied_config = _BASIS / "compiler/Makefile.config"
        profile = sealed.get("kernel_profile")
        helpers = _hashes(sealed.get("helpers"))
        if (producer.get("revision") != revision or producer.get("kernel_profile") != profile
                or producer.get("kernel_options") != sealed.get("kernel_options")):
            raise ReplayError("Q39 original receipt does not describe the selected Parser producer")
        if (sealed.get("original") != native_root or not isinstance(profile, str) or not profile
                or lock_digest is None or sealed.get("lock_sha256") != lock_digest
                or config_digest is None
                or identities.get(copied_config.as_posix()) != config_digest
                or helpers != {name: identities.get(name) for name in
                               (_HISTORICAL_HELPER_DIR + item for item in _HELPERS)}):
            raise ReplayError("Q39 seal does not bind the original root, configuration, lock and helpers")
        return RetainedBasis(
            catalog, _CATALOG_CANDIDATE, revision, original, receipt, seal,
            FileBinding(_BASIS / "switch.lock", lock_digest), FileBinding(config_path, config_digest),
            profile, _SWITCH.parent, _SWITCH.name,
            tuple((_HISTORICAL_HELPER_DIR + name, f"{revision}:test/verifiedos-q39/{name}",
                   helpers[_HISTORICAL_HELPER_DIR + name]) for name in _HELPERS),
        )

    def _historical_files(self, history: dict[str, str], operation: dict[str, object],
                          deadline: float) -> tuple[dict[Path, str], dict[str, str]]:
        revision = operation.get("source_revision")
        if not isinstance(revision, str) or not _REVISION.fullmatch(revision):
            raise ReplayError("invalid historical Q39 source revision")
        repository = self.private_repository
        if not repository.is_absolute() or repository.resolve() != repository or not repository.is_dir():
            raise ReplayError(f"Q39 private Git source checkout is unavailable at {repository}")
        self.git.verify()
        root = _read_git(self.git, repository, "rev-parse", "--show-toplevel", deadline=deadline)
        if root.decode("utf-8").removesuffix("\n") != repository.as_posix():
            raise ReplayError(f"Q39 private source is not its Git checkout root: {repository}")
        helpers = {}
        for name in _HELPERS:
            historical = _HISTORICAL_HELPER_DIR + name
            raw = _read_git(self.git, repository, "cat-file", "blob",
                            f"{revision}:test/verifiedos-q39/{name}", deadline=deadline)
            if (actual := _sha256(raw)) != history[historical]:
                raise ReplayError(f"historical Q39 Git blob changed: {name}")
            helpers[historical] = actual

        lock = _BASIS / "switch.lock"
        seal_path = _BASIS / "compile-seal.json"
        seal = _object(_bound_bytes(FileBinding(seal_path, history[seal_path.as_posix()])))
        historical_lock = seal.get("lock")
        if (seal.get("schema") != "verifiedos-clean-compile-seal/2"
                or seal.get("kernel_options") != ["-bytecode-compiler", "yes"]
                or not isinstance(historical_lock, str)
                or _sha256(historical_lock.encode("utf-8")) != _HISTORICAL_LOCK_PATH_SHA256
                or seal.get("lock_sha256") != history[historical_lock]):
            raise ReplayError("the selected Q39 seal and historical operation differ")

        files = {_absolute(name): expected for name, expected in history.items()
                 if name not in helpers and name != historical_lock}
        _add_file(files, lock, history[historical_lock])
        for name, expected in _hashes(seal.get("population")).items():
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
                raise ReplayError(f"invalid sealed Q39 path: {name}")
            _add_file(files, _BASIS / relative, expected)
        return files, helpers

    @staticmethod
    def _add_phase(files: dict[Path, str], phase: dict[str, str], bundle: tarfile.TarFile) -> None:
        retired = {name for name in phase if name.startswith(_RETIRED)}
        if retired != _RETAINED_ROWS.keys() | _UNEXPORTED_CONTROLS:
            raise ReplayError("unexpected retired Q39 phase control population")
        for name, member in _RETAINED_ROWS.items():
            if _sha256(_member(bundle, member)) != phase[name]:
                raise ReplayError(f"retained phase control input changed: {member}")
        for name, expected in phase.items():
            if name not in retired:
                _add_file(files, _absolute(name), expected)


@dataclass(frozen=True)
class PreparedObservation:
    """The measured sources and static evidence to retain with a single capture."""

    sources: InputSources
    before: DigestLedger
    checker: FileBinding
    mod_checking: FileBinding
    typeops: FileBinding
    static: StaticEvidence
    basis: RetainedBasis | None = None

    def continuation(self, *, checkout: Path, revision: str, owner: str, lane_root: Path,
                     cwd: Path, driver: tuple[FileBinding, ...]) -> ContinuationLedger:
        """Bind a committed controller/replay deployment and the assigned native paths."""
        if (self.basis is None or not owner.strip() or not _REVISION.fullmatch(revision)
                or not checkout.is_absolute() or checkout.resolve() != checkout):
            raise ReplayError("Q39 continuation requires a retained basis, committed checkout and owner")
        private_source = self.sources.private_repository
        if private_source.is_relative_to(checkout) or checkout.is_relative_to(private_source):
            raise ReplayError("Q39 private source must be outside the public checkout")
        try:
            assigned = verify_worktree(checkout, checkout, revision, exact=True)
            filesystem = env.filesystem(lane_root)
        except (OSError, WorktreeError, subprocess.SubprocessError) as error:
            raise ReplayError(f"Q39 lane identity could not be verified: {error}") from error
        if assigned.get("lane_root") != lane_root.as_posix() or filesystem != "ext4":
            raise ReplayError("Q39 continuation requires its verified native ext4 lane")
        invocation = self.invocation(lane_root=lane_root, cwd=cwd)
        measured = dict(self.before)
        paths = {binding.path for binding in driver}
        replay_inputs = {checkout / f"tools/vos/{name}.py" for name in (
            "q39_parser_inputs", "q39_parser_observation", "q39_parser_static",
        )}
        if len(paths) != len(driver) or not replay_inputs < paths:
            raise ReplayError("Q39 continuation requires distinct controller and replay source bindings")
        deadline = time.monotonic() + _WINDOW
        try:
            self.sources.git.verify()
            for binding in driver:
                path = binding.path
                if (not path.is_relative_to(checkout) or path.resolve() != path
                        or measured.get(path.as_posix()) != binding.sha256):
                    raise ReplayError(f"unbound Q39 controller or replay source: {path}")
                raw = _read_git(self.sources.git, checkout, "cat-file", "blob",
                                f"{revision}:{path.relative_to(checkout).as_posix()}", deadline=deadline)
                binding.verify(raw)
                binding.verify()
        except (OSError, subprocess.SubprocessError) as error:
            raise ReplayError(f"Q39 controller source could not be verified: {error}") from error
        static_evidence = tuple((name, _sha256(raw)) for name, raw in (
            ("disassembly", self.static.disassembly), ("symbols", self.static.symbols),
            ("source_lines", self.static.source_lines),
        ))
        return ContinuationLedger(checkout, revision, owner, lane_root, private_source, driver,
                                  self.basis, invocation, self.before, static_evidence)

    def invocation(self, *, lane_root: Path, cwd: Path) -> ParserInvocation:
        """Plan from measured inputs in a fresh directory owned by the caller's lane."""
        if (not lane_root.is_absolute() or lane_root.resolve() != lane_root
                or not cwd.is_absolute() or cwd.resolve() != cwd
                or cwd == lane_root or not cwd.is_relative_to(lane_root) or cwd.exists()
                or cwd.is_symlink()):
            raise ReplayError("Q39 invocation requires a fresh directory in the assigned native lane")
        protected = (_BASIS, _SWITCH, self.sources.private_repository,
                     *(Path(name) for name, _ in self.before))
        if any(path.is_relative_to(cwd) or cwd.is_relative_to(path) for path in protected):
            raise ReplayError("Q39 invocation directory overlaps a measured input")
        operation = _object(_bound_bytes(self.sources.historical_operation))
        measured = dict(self.before)
        checker = _checker_arguments(operation, self.checker.path)
        if (_BASIS / "compiler/cparser/Parser.vo").as_posix() not in measured:
            raise ReplayError("selected Parser object is absent from the measured input")
        archive = _bound_bytes(self.sources.phase_archive)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            report = _object(_member(bundle, _DEBUGGER_REPORT))
            debugger = _debugger_arguments(report, measured)
        environment = {**_DEBUGGER_ENVIRONMENT, "TMPDIR": cwd.as_posix()}
        return ParserInvocation(cwd, debugger, checker, tuple(sorted(environment.items())),
                                tuple(sorted({**environment, **_INFERIOR_TERMINAL}.items())))

    def recheck(self) -> DigestLedger:
        """Independently rehash inputs and re-resolve the retained phase map."""
        after = self.sources.measure()
        if self.before != after:
            raise ReplayError("Q39 capture inputs changed")
        replay_static_map(checker=self.checker, mod_checking=self.mod_checking,
                          typeops=self.typeops, evidence=self.static)
        return after

    def classify(self, capture: Capture) -> Observation:
        """Classify only if the recorded input readings match independent measurements."""
        return self.classify_verified(capture, self.recheck())

    def classify_verified(self, capture: Capture, after: DigestLedger) -> Observation:
        """Classify after the caller has taken the independent post-capture reading."""
        if capture.expected != self.before or capture.before != self.before or capture.after != after:
            raise ReplayError("Q39 capture does not bind the recorded input readings")
        checker = self.checker.path.resolve(strict=True)
        status = checker.stat()
        process = capture.stopped
        if (os.name != "posix" or process.executable != checker.as_posix()
                or process.inode != status.st_ino
                or process.device != (os.major(status.st_dev), os.minor(status.st_dev))):
            raise ReplayError("stopped process does not bind the measured Q39 checker file")
        return replay(capture, self.static.sites)


def prepare(sources: InputSources, *, catalog: FileBinding, objdump: FileBinding,
            addr2line: FileBinding) -> PreparedObservation:
    """Bind the contracted checker and derive its actual static evidence before launch."""
    sources = replace(sources, additional=(*sources.additional, catalog, objdump, addr2line))
    before = sources.measure()
    basis = sources.retained_basis(catalog, before)
    measured = dict(before)
    checker = _SWITCH / "bin/coqchk"
    runtime = _SWITCH / "lib/rocq-runtime"

    def bound(path: Path) -> FileBinding:
        identity = measured.get(path.as_posix())
        if identity is None:
            raise ReplayError(f"Q39 static input is absent from the retained ledger: {path}")
        return FileBinding(path, identity)

    checker_file = bound(checker)
    mod_checking = bound(runtime / "checklib/mod_checking.ml")
    typeops = bound(runtime / "kernel/typeops.ml")
    static = derive_static_map(checker=checker_file, mod_checking=mod_checking, typeops=typeops,
                               objdump=objdump, addr2line=addr2line)
    return PreparedObservation(sources, before, checker_file, mod_checking, typeops, static, basis)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ReplayError("Q39 input reading exceeded its 60-second window")
    return remaining
