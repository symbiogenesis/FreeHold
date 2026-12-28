# SPDX-License-Identifier: Apache-2.0
# Adapted from FreeHold and HoldFast by Edward Miller. See NOTICE for provenance.
"""Retain outputs and retire an explicitly handed-off local Git worktree."""

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Never, cast

from . import worktree
from .atomic import read_json, write_json


class RetirementError(ValueError):
    """A retirement cannot establish ownership, integration or safe retention."""


@dataclass(frozen=True)
class LaneRecord:
    """Immutable handoff identity; ownership is declared by the batch integrator."""

    path: str
    head: str
    branch: str | None
    owned: bool
    lane: str
    lane_root: str
    primary: str
    admin: str
    log_root: str | None = None


@dataclass
class _Retention:
    guest: Callable[[LaneRecord, str, Path], dict[str, object]] | None = None
    log_root: Callable[[], str | None] | None = None


_policy = _Retention()


def configure(
    *,
    guest: Callable[[LaneRecord, str, Path], dict[str, object]] | None = None,
    log_root: Callable[[], str | None] | None = None,
) -> None:
    """Bind guest retention once at application startup. Standalone Git uses host retention only."""
    _policy.guest = guest
    _policy.log_root = log_root


def _guest(record: LaneRecord, batch: str, root: Path) -> dict[str, object]:
    if _policy.guest is None:
        return {}
    return _policy.guest(record, batch, root)


def record_dict(record: LaneRecord) -> dict[str, object]:
    """Preserve the serialized handoff and archive keys of journals without a log root."""
    fields = cast("dict[str, object]", asdict(record))
    if record.log_root is None:
        del fields["log_root"]
    return fields


def validate_record(value: object) -> LaneRecord:
    """Reject malformed persisted input before interpreting it as a filesystem path."""
    keys = set(LaneRecord.__dataclass_fields__)
    if not isinstance(value, dict) or set(value) - {"log_root"} != keys - {"log_root"}:
        raise RetirementError("invalid lane record fields")
    data = cast("dict[str, object]", value)
    strings = keys - {"branch", "owned", "log_root"}
    if any(not isinstance(data[key], str) or not data[key] for key in strings):
        raise RetirementError("invalid lane record strings")
    logs = data.get("log_root")
    if logs is not None and (not isinstance(logs, str) or not logs):
        raise RetirementError("invalid lane log root")
    if type(data["owned"]) is not bool or not (
        data["branch"] is None or (isinstance(data["branch"], str) and data["branch"])
    ):
        raise RetirementError("invalid lane ownership or branch")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", str(data["head"])):
        raise RetirementError("invalid lane commit")
    lane = str(data["lane"])
    if lane in {".", ".."} or any(char in lane for char in "/\\\0"):
        raise RetirementError("invalid lane name")
    return LaneRecord(
        str(data["path"]),
        str(data["head"]),
        cast("str | None", data["branch"]),
        data["owned"],
        lane,
        str(data["lane_root"]),
        str(data["primary"]),
        str(data["admin"]),
        logs,
    )


def _git(root: Path, *args: str, allowed: tuple[int, ...] = (0,)) -> bytes:
    try:
        return worktree._git(root, *args, allowed=allowed)
    except worktree.WorktreeError as exc:
        raise RetirementError(str(exc)) from exc


def _registered(root: Path) -> list[worktree.Worktree]:
    try:
        return worktree.registered(root)
    except worktree.WorktreeError as exc:
        raise RetirementError(str(exc)) from exc


def _plain(path: Path) -> None:
    """Reject paths redirected by a link or a Windows junction."""
    if not path.is_absolute() or path.resolve() != path:
        raise RetirementError(f"path redirects or is not absolute: {path}")
    for part in (path, *path.parents):
        if part.is_symlink() or part.is_junction():
            raise RetirementError(f"path contains a link or junction: {part}")


def _lexists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError, NotADirectoryError:
        return False
    return True


def _contained(owner: Path, path: Path) -> None:
    _plain(owner)
    _plain(owner / worktree.DIRECTORY)
    _plain(path)
    if (
        path.parent != owner / worktree.DIRECTORY
        or path.is_mount()
        or (owner / worktree.DIRECTORY).is_mount()
    ):
        raise RetirementError(
            f"retirement requires a direct child of {owner / worktree.DIRECTORY}: {path}"
        )


def _clean(path: Path) -> None:
    if _git(path, "status", "--porcelain=v1", "--untracked-files=all", "--ignore-submodules=none"):
        raise RetirementError(f"worker is dirty, including untracked files: {path}")


def _unlistable(error: OSError) -> Never:
    raise RetirementError(
        f"directory cannot be listed: {error.filename} ({error.strerror or error})"
    ) from error


def _entries(directory: Path) -> list[str]:
    """The names `directory` holds: none when it is absent or not a directory, which
    holds no lock, and a refusal naming it and the cause when it cannot be listed."""
    try:
        with os.scandir(directory) as found:
            return [entry.name for entry in found]
    except FileNotFoundError, NotADirectoryError:
        return []
    except OSError as error:
        _unlistable(error)


def _tree_safe(path: Path, *, checkout: bool = False) -> list[Path]:
    """Do not traverse links; retain relative internal links with their real targets.

    A directory that cannot be listed, whether for its permissions or for want of a
    descriptor, refuses naming it and the cause: what it holds, a nested repository or
    a producer's `*.lock`, is unknown, so passing over it would vouch for it.
    """
    found: list[Path] = []
    if not path.exists():
        return found
    _plain(path)
    for directory, dirs, files in os.walk(path, onerror=_unlistable, followlinks=False):
        current = Path(directory)
        for name in dirs[:]:
            child = current / name
            if checkout and name == ".git":
                raise RetirementError(f"nested repository must be retained separately: {child}")
            if child.is_junction() or child.is_mount():
                raise RetirementError(f"output directory redirects or is mounted: {child}")
            if child.is_symlink():
                if (
                    child.readlink().is_absolute()
                    or name.endswith(".lock")
                    or not child.resolve(strict=True).is_relative_to(path)
                ):
                    raise RetirementError(f"output directory redirects outside its tree: {child}")
                # Python venv lib64 -> lib is retained by the enclosing rename.
                # Its real target is traversed, and its locks held, independently below.
                dirs.remove(name)
                continue
            found.append(child)
        for name in files:
            child = current / name
            if checkout and name == ".git" and current != path:
                raise RetirementError(f"nested checkout must be retired separately: {child}")
            found.append(child)
    return found


def snapshot(
    root: Path,
    path: Path,
    owned: bool = True,
    *,
    records: list[worktree.Worktree] | None = None,
) -> LaneRecord:
    """Freeze Git's identity for one explicitly selected, available worker checkout."""
    _plain(path)
    try:
        if records is None:
            records = worktree.registered(root)
        owner = worktree._primary_from_records(records)
        record = next((item for item in records[1:] if Path(item.path) == path), None)
        if record is None or not bool(record.lane) or not bool(record.lane_root):
            raise RetirementError(f"not a dedicated registered checkout: {path}")
        verified, admin = worktree._verify_details(
            root,
            path,
            record.head,
            branch=record.branch,
            exact=True,
            _records=records,
        )
        if verified["branch"] != record.branch:
            raise RetirementError("worker branch changed during handoff")
        if owned:
            _contained(owner, path)
        return LaneRecord(
            str(path),
            record.head,
            record.branch,
            owned,
            record.lane,
            record.lane_root,
            str(owner),
            str(admin.resolve()),
            _policy.log_root() if _policy.log_root else None,
        )
    except worktree.WorktreeError as exc:
        raise RetirementError(str(exc)) from exc


def _write(path: Path, value: dict[str, object]) -> None:
    _plain(path)
    write_json(path, value)


def _archive(root: Path, record: LaneRecord, archive_root: Path) -> tuple[Path, str]:
    _plain(root)
    _plain(archive_root)
    allowed = root / "out" / "fanout"
    if not archive_root.is_relative_to(allowed) or archive_root == allowed:
        raise RetirementError(f"retention destination must be beneath {allowed}")
    path = Path(record.path)
    if archive_root.is_relative_to(path):
        raise RetirementError("retention destination is inside the retiring worktree")
    encoded = json.dumps(record_dict(record), sort_keys=True).encode()
    digest = hashlib.sha256(encoded).hexdigest()[:16]
    destination = archive_root / f"{record.lane}-{digest}"
    _plain(destination)
    # Include the integration identity: equal batch labels in separate checkouts do
    # not share a native archive. Only the native helper examines native outputs.
    batch = hashlib.sha256(str(archive_root).encode()).hexdigest()[:20]
    return destination, batch


def _check_identity(
    root: Path,
    record: LaneRecord,
    revision: str,
    *,
    records: list[worktree.Worktree] | None = None,
) -> bool:
    """Return whether the original checkout remains; never repair changed identity."""
    try:
        if records is None:
            records = worktree.registered(root)
        if str(worktree._primary_from_records(records)) != record.primary:
            raise RetirementError("record belongs to another primary checkout")
        path = Path(record.path)
        _contained(Path(record.primary), path)
        if root.resolve() == path:
            raise RetirementError("the integration checkout cannot retire itself")
        _git(root, "merge-base", "--is-ancestor", record.head, revision)
        matches = [item for item in records if Path(item.path) == path]
        if not matches:
            if _lexists(path):
                raise RetirementError("removed worktree path has been recreated")
            return False
        current = matches[0]
        if current.locked or current.prunable:
            raise RetirementError("worktree is locked or unavailable")
        if (current.head, current.branch, current.lane, current.lane_root) != (
            record.head,
            record.branch,
            record.lane,
            record.lane_root,
        ):
            raise RetirementError("worker HEAD, branch or output lane changed after handoff")
        verified = snapshot(root, path, owned=True, records=records)
        if verified != record:
            raise RetirementError("worker administrative identity changed after handoff")
        for item in records:
            child = Path(item.path)
            if child != path and child.is_relative_to(path):
                raise RetirementError(f"nested registered worktree must remain: {child}")
        for operation in (
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "rebase-merge",
            "rebase-apply",
            "sequencer",
        ):
            if _lexists(Path(verified.admin) / operation):
                raise RetirementError(f"unfinished Git operation in worker: {operation}")
        _clean(path)
        _tree_safe(path, checkout=True)
    except worktree.WorktreeError as exc:
        raise RetirementError(str(exc)) from exc
    return True


def _branch_safe(
    root: Path,
    record: LaneRecord,
    revision: str,
    *,
    removing: bool,
    records: list[worktree.Worktree] | None = None,
) -> bool:
    if record.branch is None:
        return False
    ref = f"refs/heads/{record.branch}"
    current = _git(root, "rev-parse", "--verify", "--quiet", ref, allowed=(0, 1)).decode().strip()
    if not current:
        if removing:
            raise RetirementError("worker branch disappeared before removal")
        return False
    if current != record.head:
        raise RetirementError("worker branch changed after handoff")
    if current != revision:
        _git(root, "merge-base", "--is-ancestor", current, revision)
    for item in records if records is not None else _registered(root):
        if item.branch == record.branch and (not removing or item.path != record.path):
            raise RetirementError(f"worker branch is checked out at {item.path}")
    return True


def _retain_host(path: Path, destination: Path, retaining: Callable[[str], None]) -> None:
    """Move each ignored output Git lists beneath `destination`, ancestors first,
    passing each target to `retaining` before its move.

    Git lists a directory whose own `.gitignore` ignores `*`, as ruff's cache does,
    together with entries inside it, which travel with the directory: an entry beneath
    one this pass moved is passed over, and any other target that exists refuses.
    """
    ignored = _git(
        path,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "--directory",
        "-z",
    )
    entries: list[Path] = []
    for raw in ignored.split(b"\0"):
        if not raw:
            continue
        relative = Path(os.fsdecode(raw).rstrip("/"))
        if not relative.parts or relative.anchor or ".." in relative.parts:
            raise RetirementError("Git returned an escaping ignored output")
        entries.append(relative)
    moved: set[Path] = set()
    for relative in sorted(entries, key=lambda entry: entry.parts):
        if not moved.isdisjoint(relative.parents):
            continue
        source, target = path / relative, destination / "checkout" / relative
        _plain(source.parent)
        _plain(target)
        if source.is_dir():
            _tree_safe(source)
        if _lexists(target):
            raise RetirementError(
                f"retained output already exists; review before resuming: {target}"
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        retaining(str(target))
        # Recording a move can take time. Check the destination again before renaming.
        _plain(target.parent)
        if _lexists(target):
            raise RetirementError(f"retained output appeared during retention: {target}")
        source.rename(target)
        moved.add(relative)


def retire(root: Path, record: LaneRecord, revision: str, archive_root: Path) -> dict[str, object]:
    """Retain outputs, remove one worktree, then prune only its unchanged merged branch.

    A durable receipt precedes removal. If interrupted after Git removes the checkout,
    a retry recognizes that receipt and still checks branch identity and ancestry.
    The receipt names each host output before it moves, and a retry keeps the native
    outputs an earlier pass moved, so a retirement interrupted while retaining still
    records each output once. Refusals preserve everything that has not already been
    safely archived.
    """
    validate_record(record_dict(record))
    if not record.owned:
        return {"status": "retained-host-managed", "path": record.path, "branch": record.branch}
    revision = worktree._commit(root, revision)
    destination, batch = _archive(root, record, archive_root)
    receipt_path = destination / "retirement.json"
    receipt: dict[str, object] = {
        "record": record_dict(record),
        "revision": revision,
        "phase": "prepared",
    }
    _plain(receipt_path)
    previous = _lexists(receipt_path)
    if previous:
        try:
            loaded = read_json(receipt_path)
        except ValueError as exc:
            raise RetirementError(f"invalid retirement receipt: {exc}") from exc
        if validate_record(loaded.get("record")) != record:
            raise RetirementError("retirement receipt belongs to another handoff")
        if loaded.get("phase") not in ("prepared", "removing", "removed", "complete"):
            raise RetirementError("invalid retirement receipt phase")
        retained_paths = loaded.get("retained", [])
        if not isinstance(retained_paths, list) or any(
            not isinstance(entry, str)
            or ".." in Path(entry).parts
            or not Path(entry).is_relative_to(destination / "checkout")
            for entry in retained_paths
        ):
            raise RetirementError("invalid retained output paths")
        saved_native = loaded.get("native", {})
        if not isinstance(saved_native, dict):
            raise RetirementError("invalid native retention receipt")
        kept_paths = saved_native.get("retained", [])
        if not isinstance(kept_paths, list) or not all(
            isinstance(path, str) for path in kept_paths
        ):
            raise RetirementError("invalid native retained paths")
        receipt = loaded
    records = _registered(root)
    present = _check_identity(root, record, revision, records=records)
    branch_exists = _branch_safe(root, record, revision, removing=present, records=records)
    if not present and (
        not previous or receipt.get("phase") not in {"removing", "removed", "complete"}
    ):
        raise RetirementError("missing worker has no durable removal receipt")
    # A name may be reused immediately after removal, even with the very same Git tip.
    if present and receipt["phase"] in {"removed", "complete"}:
        raise RetirementError("removed worktree has been recreated")
    if branch_exists and receipt["phase"] == "complete":
        raise RetirementError("retired worker branch has been recreated")
    destination.mkdir(parents=True, exist_ok=True)
    if present:
        _write(receipt_path, receipt)
        # A resumed native pass no longer finds the outputs an earlier one moved: they
        # stay recorded, ahead of those this pass moves, each once.
        earlier = receipt.get("native")
        native = _guest(record, batch, root)
        if isinstance(earlier, dict) and earlier.get("retained"):
            kept = cast(list[str], earlier["retained"])
            added = [
                target
                for target in cast(list[str], native.get("retained", []))
                if target not in kept
            ]
            native = {**native, "retained": kept + added}
        receipt["native"] = native
        _write(receipt_path, receipt)
        # Each host output is recorded once, before it moves, so a pass interrupted on
        # either side of a rename resumes with its target named, and an output still in
        # place moves to that target then; a target whose output had gone is dropped.
        retained = cast(list[str], receipt.setdefault("retained", []))

        def retaining(target: str) -> None:
            if target not in retained:
                retained.append(target)
                _write(receipt_path, receipt)

        _retain_host(Path(record.path), destination, retaining)
        receipt["retained"] = [target for target in retained if _lexists(Path(target))]
        fresh = _registered(root)
        if not _check_identity(root, record, revision, records=fresh):
            raise RetirementError("worker disappeared during retention")
        _branch_safe(root, record, revision, removing=True, records=fresh)
        receipt["phase"] = "removing"
        _write(receipt_path, receipt)
        # Git's removal check permits ignored paths. A late writer must keep its outputs.
        if _git(Path(record.path), "ls-files", "--others", "--ignored", "--exclude-standard", "-z"):
            raise RetirementError("new ignored outputs appeared during retention")
        _git(root, "worktree", "remove", "--", record.path)
        receipt["phase"] = "removed"
        _write(receipt_path, receipt)
    if branch_exists and _branch_safe(root, record, revision, removing=False):
        _git(root, "branch", "-d", "--", cast("str", record.branch))
    receipt.update({"phase": "complete", "revision": revision})
    _write(receipt_path, receipt)
    return {
        "status": "retired",
        "path": record.path,
        "branch": record.branch,
        "archive": str(destination),
        "native": receipt.get("native"),
        "retained": receipt.get("retained", []),
        "revision": revision,
    }
