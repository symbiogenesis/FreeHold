# SPDX-License-Identifier: Apache-2.0
"""FreeHold output selection and WSL transport for GitFanout retirement."""

import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import cast

from gitfanout import native, retire
from gitfanout.retire import LaneRecord, RetirementError, _entries, _plain, _tree_safe

from vos import env
from vos.cli.worktree import worktree


def _guest(record: LaneRecord, batch: str, root: Path) -> dict[str, object]:
    if record.log_root is None:
        raise RetirementError("missing FreeHold log root")
    registered = worktree.registered(root)
    if any(item.lane is None for item in registered):
        raise RetirementError("an unavailable peer checkout prevents native output ownership checks")
    peers = [cast(str, item.lane) for item in registered]
    if sys.platform != "win32":
        return retain_native(record.lane, record.lane_root, record.log_root, batch, peers)
    code = ("import json,sys;sys.path.insert(0,'tools');"
            "import gitfanout_bootstrap;gitfanout_bootstrap.activate(offline=True);"
            "from vos.fanout_retire import retain_native;"
            "print(json.dumps(retain_native(**json.load(sys.stdin))))")
    payload = {"lane": record.lane, "lane_root": record.lane_root,
               "log_root": record.log_root, "batch": batch, "peers": peers}
    done = subprocess.run(["wsl", "-u", "root", "-e", "python3", "-B", "-c", code],
                          cwd=root, input=json.dumps(payload), capture_output=True,
                          text=True, check=False, timeout=120)
    if done.returncode:
        raise RetirementError(f"native output retention refused: {done.stderr.strip()}")
    result = json.loads(done.stdout)
    if not isinstance(result, dict):
        raise RetirementError("native output retention returned invalid evidence")
    return cast(dict[str, object], result)


# Environment.log callers own these stems. The tests compare literal callers to
# this inventory; dynamic Isla names are bounded by its Runner labels and controls.
_LOG_STEMS = frozenset({
    "model-build", "model-build-fast", "model-smt", "oracle-build", "rtl-elaborate",
    "testrig", "sail-lsp-install", "sail-lsp-server", "sail-isla-baseline",
    "sail-isla-semantic-defect", "sail-isla-outside-scope", "sail-isla-rejected-build",
})
_LOG_CHILDREN = ("composer-reference", "copy-service", "supervisor")


def _log_inventory(logs: Path, lane: str, children: list[Path], *, existing: bool = True) -> set[Path]:
    """Exact current output layouts, including companions and adjacent lock files."""
    suffix = f"-{lane}" if lane else ""
    paths = {logs / f"{stem}{suffix}.log" for stem in _LOG_STEMS}
    paths.update(logs / f"{stem}{suffix}.json" for stem in ("model-build", "model-build-fast"))
    paths.add(logs / f"testrig{suffix}.trace")
    # Source owners: composer/copy_service/supervisor, cli/admission,
    # cli/sail_assist, and sailmodular._qualify_locked (UUID hex run names).
    paths.update(logs / lane / child for child in _LOG_CHILDREN)
    paths.add(env.lane_dir(logs, lane) / "admission-reference")
    paths.add(logs / f"sail-assist-{lane or 'main'}")
    isla = re.compile(r"sail-isla-(?:provision|qualify)-[0-9]{2,}" + re.escape(suffix) + r"\.log")
    modular = re.compile(r"sail-modular-" + re.escape(lane or "primary") + r"-[0-9a-f]{32}")
    paths.update(path for path in children if isla.fullmatch(path.name) or modular.fullmatch(path.name))
    paths.update(env._lock_path(path) for path in tuple(paths))
    return {path for path in paths if not existing or path.exists() or path.is_symlink()}


def _owned_logs(logs: Path, lane: str, peers: list[str]) -> tuple[list[Path], list[dict[str, str]]]:
    children = list(logs.iterdir()) if logs.exists() else []
    wanted = _log_inventory(logs, lane, children)
    others = {path for peer in set(peers) | {""} if peer != lane
              for path in _log_inventory(logs, peer, children, existing=False)}
    ambiguous = {path for path in wanted if any(
        path == other or path.is_relative_to(other) or other.is_relative_to(path) for other in others)}
    # Unknown legacy names are evidence to keep, not a license to infer ownership
    # from a suffix: build-other-worker.log cannot be claimed by lane worker.
    unknown = {path for path in children if path not in wanted and (
        any(path.name.endswith(f"-{lane}{ending}") for ending in (".log", ".json", ".trace", ".log.lock"))
        or path.name.startswith(f"sail-modular-{lane}-"))}
    for container in {logs / lane, env.lane_dir(logs, lane)}:
        if container.is_dir():
            _plain(container)
            unknown.update(path for path in container.iterdir() if path not in wanted)
    deferred = [{"path": str(path), "reason": "output layout also belongs to a registered peer"}
                for path in sorted(ambiguous)]
    deferred.extend({"path": str(path), "reason": "unrecognized output layout; ownership is not inferred"}
                    for path in sorted(unknown))
    return sorted(wanted - ambiguous), deferred


# The directories a producer flocks through their own descriptor, relative to the lane
# root: the proof workspace (`vos.cli.proofs._hold`). The other locks the tools' own
# Python and shell producers take are `*.lock` files: `env.hold_lock` and
# `env.build_lock` lock `<target>.lock` beside their target, and the toolchain
# installer scripts `.<name>.lock`, and the private OpenSSL installer
# `<prefix>/.install.lock`. A producer the tools run can lock files of its own
# inside its output, and those are covered only through a `*.lock` its launcher holds
# beside that output, and only while the launcher holds it: the curated emulator's
# block-image lock through the `persistence.lock` a block persistence campaign holds
# in its corpus directory, or under ctest through the lock its caller holds beside the
# build tree or a directory containing it, and Cargo's `.cargo-lock` and
# `.package-cache` through the locks an idealloc candidate run and Isla provisioning
# hold. The tests classify every `flock` site in the tools' Python and in the
# checkout's shell, C and C++ sources against this list, and fail on a POSIX record
# lock, which a `flock` neither excludes nor is excluded by.
_DIRECTORY_LOCKS = ("proof-gate",)


def _native_locks(targets: list[tuple[Path, Path]], source: Path, *, oracle: bool) -> set[Path]:
    """The locks `retain_native` holds through the move of `targets`, selected afresh."""
    lock_paths: set[Path] = set()
    for before, _ in targets:
        # A root's own descriptor: the lane root, a log directory, or a log file.
        lock_paths.add(before)
        if before == source:
            # Named rather than walked: the walk drops an internal link, and the proof
            # gate flocks the link's resolved target under a name not in this list, so
            # the link itself is selected, and refused as a redirecting lock.
            lock_paths.update(source / name for name in _DIRECTORY_LOCKS
                              if (source / name).exists() or (source / name).is_symlink())
        if before.is_dir():
            lock_paths.update(path for path in _tree_safe(before) if path.name.endswith(".lock"))
        adjacent = env._lock_path(before)
        if adjacent.exists() or adjacent.is_symlink():
            lock_paths.add(adjacent)
    # The oracle is shared across lanes; its owner locks the shared build tree,
    # whereas its lane-specific log must travel with this lane. The tree is named for
    # the oracle pin under a directory keyed by the Sail edition, and the log's name
    # carries neither, so a log another checkout wrote is covered only by holding the
    # lock of every tree of the family, under every edition and at the unkeyed
    # spelling earlier checkouts locked, whichever pin it names. Names match
    # case-sensitively, and a linked edition is listed through its link, whose locks
    # `_plain` then refuses. `Path.glob` passes over a directory it cannot list, and
    # the locks in it, so each directory is listed by `_entries`, which refuses.
    if oracle:
        family, build = env.ORACLE_TREE.rsplit("-", 1)[0], source.parent
        names = _entries(build)
        listed = [(build, names)]
        listed.extend((build / name, _entries(build / name)) for name in names
                      if fnmatch.fnmatchcase(name, "sail-*"))
        for directory, found in listed:
            for name in found:
                oracle_lock = directory / name
                if fnmatch.fnmatchcase(name, f"{family}-*.lock") and (
                        oracle_lock.exists() or oracle_lock.is_symlink()):
                    lock_paths.add(oracle_lock)
    return lock_paths


def retain_native(lane: str, lane_root: str, log_root: str, batch: str,
                  peers: list[str] | None = None) -> dict[str, object]:
    """Run only on the native guest; retain outputs while holding their live locks.

    Symlink files are renamed as links, never followed. Relative internal directory
    links are retained with their targets; external links, mounted subtrees and a
    `_DIRECTORY_LOCKS` entry that is a link refuse. The locks held non-blockingly
    through the move are the locks the tools' own Python and shell producers take,
    among them the `*.lock` a launcher holds beside the output of a tool-run producer
    that locks files of its own: each moved root's own descriptor and its `<name>.lock`
    beside it, every `*.lock` entry beneath a moved directory, the lane's
    `_DIRECTORY_LOCKS`, and the oracle family's tree locks when this lane's oracle log
    moves. Such a producer's own locks inside its output, such as the curated
    emulator's block-image lock and Cargo's `.cargo-lock` and `.package-cache`, are
    covered only through its launcher's lock. No other directory is opened, so the
    number of directories in a tree (a private opam root holds tens of thousands)
    never meets the descriptor limit; more `*.lock` entries than descriptors refuse,
    naming the path. A file several selected paths name, such as a `*.lock` file a
    lane's uv cache hard-links into an environment it installs, is locked once. Any
    other lock that cannot be opened or taken, a directory the selection cannot list
    (also for want of a descriptor once the locks are held) and a move the filesystem
    rejects refuse, naming the path and the cause. With every selected lock held the
    selection is repeated, and a lock that appeared, vanished or names another file
    since refuses. Exact peer-colliding and unknown log layouts remain in place with
    explicit deferred evidence. No source path is recursively deleted.

    Residual: a producer that takes no lock, such as the corpus command's member
    assembly and emulation, is not seen, nor is a tool-run producer that outlives the
    process holding its launcher's lock. A producer that takes a new lock after the
    repeated selection and before the rename is not seen, and one that opens its lock
    after the rename recreates the lane root, because `env._open_lock` and
    `proofs._hold` create missing parents.
    """
    if sys.platform == "win32":
        raise RetirementError("native output retention must run through the guest")

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", lane) or lane in {".", ".."}:
        raise RetirementError("invalid native lane")
    if not re.fullmatch(r"[a-f0-9]{20}", batch):
        raise RetirementError("invalid native batch")
    peers = [] if peers is None else peers
    if any(peer and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", peer) for peer in peers):
        raise RetirementError("invalid native peer lane")
    source, logs = Path(lane_root), Path(log_root)
    if not PurePosixPath(lane_root).is_absolute() or source.name != f"lane-{lane}":
        raise RetirementError("native lane root does not match the handoff")
    if not logs.is_absolute() or logs == source or logs.is_relative_to(source):
        raise RetirementError("invalid native log root")
    for path in (source, logs):
        _plain(path)
        kind = env.filesystem(path)
        if not kind or kind in env.CROSS_OS_FILESYSTEMS | env.VOLATILE_FILESYSTEMS:
            raise RetirementError(f"retention requires a persistent native filesystem: {path} ({kind})")
    destination = source.parent / "fanout-retained" / batch / lane
    _plain(destination)
    selected_logs, deferred = _owned_logs(logs, lane, peers)
    targets = [(source, destination / "lane")] if source.exists() else []
    targets.extend((path, destination / "logs" / path.relative_to(logs)) for path in selected_logs)
    for before, after in targets:
        _plain(before)
        if before.is_mount() or after.exists() or after.is_symlink():
            raise RetirementError(f"native output or retained destination needs review: {before}, {after}")
    oracle = logs / f"oracle-build-{lane}.log" in selected_logs
    native.move_locked(targets, lambda: _native_locks(targets, source, oracle=oracle))
    return {"archive": str(destination), "retained": [str(after) for _, after in targets],
            "deferred": deferred}


retire.configure(guest=_guest, log_root=lambda: env.log_root().as_posix())
