# SPDX-License-Identifier: Apache-2.0
# Adapted from FreeHold and HoldFast. Copyright 2026 Edward Miller.
"""Provision isolated Git worktrees beneath the primary checkout's .worktrees directory."""

import argparse
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

DIRECTORY = ".worktrees"
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?")
_GIT_LOCATION = {
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_NAMESPACE",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_SHALLOW_FILE",
}


class WorktreeError(ValueError):
    """A worktree cannot be provisioned or verified without guessing."""


@dataclass(frozen=True)
class Worktree:
    """Git's registered checkout, including records whose directory is missing.

    The lane comes from Git's metadata. The default lane root is the checkout
    itself. An integration can report a separate build root for each lane.
    Both fields are None for a registration whose directory is gone.
    """

    path: str
    head: str = ""
    branch: str | None = None
    bare: bool = False
    locked: bool = False
    prunable: bool = False
    lane: str | None = None
    lane_root: str | None = None


def _discover() -> Path:
    value = _git(Path.cwd(), "rev-parse", "--show-toplevel")
    return _path(os.fsdecode(value).removesuffix("\n"))


def _pointer(path: Path) -> str:
    pointer = path / ".git"
    if not pointer.is_file():
        return ""
    return os.fsdecode(pointer.read_bytes()).removeprefix("gitdir: ").rstrip("\r\n")


def _default_lane(path: Path) -> tuple[str | None, str | None]:
    if not (path / ".git").exists():
        return None, None
    admin = PurePosixPath(_pointer(path).replace("\\", "/"))
    lane = admin.name if admin.parent.name == "worktrees" else ""
    return lane, str(path)


def _git_overlay(path: Path) -> dict[str, str]:
    if sys.platform != "win32" and PureWindowsPath(target := _pointer(path)).is_absolute():
        return {"GIT_DIR": str(_windows_path(target)), "GIT_WORK_TREE": str(path)}
    return {}


def _executable() -> str:
    return "git"


@dataclass
class _Hooks:
    discover: Callable[[], Path] = _discover
    lane_fields: Callable[[Path], tuple[str | None, str | None]] = _default_lane
    git_env: Callable[[Path], Mapping[str, str]] = _git_overlay
    git_executable: Callable[[], str] = _executable


_hooks = _Hooks()


def configure(
    *,
    find_root: Callable[[], Path] = _discover,
    lane_fields: Callable[[Path], tuple[str | None, str | None]] = _default_lane,
    git_env: Callable[[Path], Mapping[str, str]] = _git_overlay,
    git_executable: Callable[[], str] = _executable,
) -> None:
    """Install a project's process-wide callbacks at startup. No arguments restores defaults."""
    _hooks.discover = find_root
    _hooks.lane_fields = lane_fields
    _hooks.git_env = git_env
    _hooks.git_executable = git_executable


def find_root() -> Path:
    """Resolve the checkout used when the caller has not supplied an explicit repository."""
    return _hooks.discover()


def _git(
    root: Path,
    *args: str,
    allowed: tuple[int, ...] = (0,),
    stdin: bytes | None = None,
) -> bytes:
    if bool(os.environ.get("VOS_GIT_DIR")):
        raise WorktreeError(
            "unset VOS_GIT_DIR before using worktree commands; each checkout "
            "must resolve its own Git administrative directory"
        )
    child_env = {key: value for key, value in os.environ.items() if key not in _GIT_LOCATION}
    done = subprocess.run(
        [_hooks.git_executable(), "-C", str(root), *args],
        capture_output=True,
        env={
            **child_env,
            **_hooks.git_env(root),
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
        },
        input=stdin,
        check=False,
        timeout=60,
    )
    if done.returncode not in allowed:
        raise WorktreeError(
            done.stderr.decode("utf-8", errors="replace").strip()
            or f"git {args[0]} exited {done.returncode}"
        )
    return done.stdout


def _windows_path(value: str) -> Path:
    bridge = shutil.which("wslpath")
    if bridge is None:
        raise WorktreeError(f"cannot resolve this platform's worktree path: {value}")
    done = subprocess.run(
        [bridge, "-u", value],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if done.returncode:
        raise WorktreeError(f"cannot translate worktree path: {value}")
    return Path(done.stdout.removesuffix("\n"))


def _path(value: str) -> Path:
    """Translate a Windows registration when Git is being read through WSL."""
    path = Path(value)
    if sys.platform != "win32" and not path.exists():
        # Linux Git can prepend the admin directory to a Windows absolute backlink.
        # Only its own gitdir file may establish that this suffix is a Windows path.
        windows = re.search(r"/([A-Za-z]:/.*)$", value)
        if windows:
            admin = Path(value[: windows.start()])
            pointer = admin / "gitdir"
            if admin.parent.name == "worktrees" and pointer.is_file():
                target = PureWindowsPath(pointer.read_text(encoding="utf-8").removesuffix("\n"))
                if (
                    target.is_absolute()
                    and target.name == ".git"
                    and target.parent == PureWindowsPath(windows[1])
                ):
                    return _path(windows[1])
    if not path.is_absolute() and PureWindowsPath(value).is_absolute():
        path = _windows_path(value)
    if not path.is_absolute():
        raise WorktreeError(f"Git returned a non-absolute worktree path: {value}")
    return path.resolve()


def registered(root: Path) -> list[Worktree]:
    """Parse NUL-delimited porcelain; spaces, newlines and quotes are path content."""
    result: list[Worktree] = []
    for block in _git(root, "worktree", "list", "--porcelain", "-z").split(b"\0\0"):
        if not block:
            continue
        fields = dict(os.fsdecode(part).partition(" ")[::2] for part in block.split(b"\0") if part)
        if "worktree" not in fields:
            raise WorktreeError("Git returned a worktree record without its path")
        branch = fields.get("branch")
        where = _path(fields["worktree"])
        lane, lane_root = _hooks.lane_fields(where)
        result.append(
            Worktree(
                str(where),
                fields.get("HEAD", ""),
                branch.removeprefix("refs/heads/") if bool(branch) else None,
                "bare" in fields,
                "locked" in fields,
                "prunable" in fields,
                lane=lane,
                lane_root=lane_root,
            )
        )
    if not result:
        raise WorktreeError("Git returned no worktrees")
    return result


def _primary_from_records(records: Sequence[Worktree]) -> Path:
    """Git lists the main checkout first, even when invoked in a linked checkout."""
    if not records:
        raise WorktreeError("Git returned no worktrees")
    first = records[0]
    if first.bare:
        raise WorktreeError("a bare repository has no primary checkout for .worktrees")
    path = Path(first.path)
    if not path.is_dir():
        raise WorktreeError(f"primary checkout is unavailable: {path}")
    return path


def primary(root: Path, *, records: list[Worktree] | None = None) -> Path:
    """Git lists the main checkout first, even when invoked in a linked checkout."""
    return _primary_from_records(registered(root) if records is None else records)


def _commit_and_paths(root: Path, revision: str, *options: str) -> tuple[str, tuple[Path, ...]]:
    """Ask Git for the checkout paths and the verified commit in one invocation."""
    if not revision or revision.startswith("-"):
        raise WorktreeError("--base must name a commit revision")
    query = ("rev-parse", "--path-format=absolute")
    raw = _git(root, *query, *options, "--verify", "--end-of-options", f"{revision}^{{commit}}")
    *paths, commit = raw.removesuffix(b"\n").split(b"\n")
    if len(paths) != len(options):
        # Git separates paths with LF, which can also be part of a filename.
        paths = [_git(root, *query, option).removesuffix(b"\n") for option in options]
    return commit.decode("ascii"), tuple(_path(os.fsdecode(path)) for path in paths)


def _commit(root: Path, revision: str) -> str:
    return _commit_and_paths(root, revision)[0]


def portable_name(name: str) -> bool:
    """Apply Windows filename restrictions to lane and batch names on every host."""
    return _SLUG.fullmatch(name) is not None and not ntpath.isreserved(name)


def _branch(root: Path, branch: str) -> None:
    validated = _git(root, "check-ref-format", "--branch", branch).decode("utf-8").strip()
    if validated != branch:
        raise WorktreeError("branch must be a literal fresh branch name")
    for part in branch.split("/"):
        if ntpath.isreserved(part):
            raise WorktreeError(f"branch contains a Windows-reserved component: {part}")


def _checkout_ignored(root: Path, relative: str) -> bool:
    """Only a checkout's effective .gitignore rule travels with its sources."""
    ignored = _git(
        root,
        "check-ignore",
        "--no-index",
        "--verbose",
        "--stdin",
        "-z",
        allowed=(0, 1),
        stdin=os.fsencode(f"{relative}/") + b"\0",
    )
    if not ignored:
        return False
    fields = ignored.split(b"\0")
    if len(fields) != 5 or fields[-1]:
        raise WorktreeError("Git returned a malformed ignore match")
    source = (root / os.fsdecode(fields[0])).resolve()
    target = root / relative
    return (
        source.name == ".gitignore"
        and source.is_relative_to(root)
        and target != source.parent
        and target.is_relative_to(source.parent)
        and not fields[2].startswith(b"!")
    )


def _isolated(path: Path, records: list[Worktree]) -> None:
    """Every enclosing checkout must exclude this worktree from its own corpus."""
    for record in records:
        ancestor = Path(record.path)
        if ancestor == path or not path.is_relative_to(ancestor):
            continue
        relative = path.relative_to(ancestor).as_posix()
        if _git(ancestor, "--literal-pathspecs", "ls-files", "-z", "--", relative):
            raise WorktreeError(
                f"ancestor checkout {ancestor} tracks entries at or beneath "
                f"{relative}; choose a destination outside its tracked corpus"
            )
        if not _checkout_ignored(ancestor, relative):
            raise WorktreeError(
                f"ancestor checkout {ancestor} must ignore /{relative}/ in "
                "its .gitignore before this worktree can be used"
            )


def _verify_details(
    root: Path,
    path: Path,
    base: str,
    *,
    branch: str | None = None,
    exact: bool = False,
    _records: list[Worktree] | None = None,
) -> tuple[dict[str, str | bool | None], Path]:
    """Verify a registered dedicated checkout and return ``(summary, admin_dir)``."""
    if not path.is_absolute():
        raise WorktreeError("verification requires the assigned absolute checkout path")
    path = path.resolve(strict=True)
    records = registered(root) if _records is None else _records
    matches = [record for record in records[1:] if Path(record.path) == path]
    if len(matches) != 1 or matches[0].bare:
        raise WorktreeError(f"not an available dedicated worktree of this repository: {path}")
    _isolated(path, records)
    head, (actual_root, common_path, admin) = _commit_and_paths(
        path, "HEAD", "--show-toplevel", "--git-common-dir", "--absolute-git-dir",
    )
    if actual_root != path:
        raise WorktreeError(f"assigned path is not a checkout root: {path}")
    expected, (common_root,) = _commit_and_paths(root, base, "--git-common-dir")
    if common_root != common_path:
        raise WorktreeError(f"registered path now belongs to a different repository: {path}")
    backlink = (admin / "gitdir").read_text(encoding="utf-8").removesuffix("\n")
    linked = (
        _path(backlink)
        if Path(backlink).is_absolute() or PureWindowsPath(backlink).is_absolute()
        else (admin / backlink).resolve()
    )
    if linked != path / ".git":
        raise WorktreeError(f"Git administrative directory points to a different checkout: {linked}")
    # A tag may share a branch name. Git's --short would then include a heads/ prefix.
    ref = _git(path, "symbolic-ref", "--quiet", "HEAD", allowed=(0, 1)).decode("utf-8").strip()
    if ref and not ref.startswith("refs/heads/"):
        raise WorktreeError(f"HEAD is not a local branch: {ref}")
    actual_branch = ref.removeprefix("refs/heads/") or None
    if matches[0].head != head or matches[0].branch != actual_branch:
        raise WorktreeError(f"worktree HEAD or branch changed during verification: {path}")
    if branch is not None and actual_branch != branch:
        raise WorktreeError(
            f"expected branch {branch}, found {actual_branch or 'detached HEAD'}"
        )
    if head != expected:
        _git(path, "merge-base", "--is-ancestor", expected, head)
    if exact and head != expected:
        raise WorktreeError(f"expected exact base {expected}, found HEAD {head}")
    lane, lane_root = _hooks.lane_fields(path)
    return (
        {
            "path": str(path),
            "base": expected,
            "head": head,
            "branch": actual_branch,
            "exact_base": head == expected,
            "lane": lane,
            "lane_root": lane_root,
        },
        admin,
    )


def verify(
    root: Path,
    path: Path,
    base: str,
    *,
    branch: str | None = None,
    exact: bool = False,
    records: list[Worktree] | None = None,
) -> dict[str, str | bool | None]:
    """Accept a registered dedicated checkout, including one supplied by an application."""
    return _verify_details(root, path, base, branch=branch, exact=exact, _records=records)[0]


def _create_lanes(
    root: Path,
    specs: Sequence[tuple[str, str | None]],
    base: str,
) -> list[dict[str, str | bool | None]]:
    """Pre-validate every lane before creating any checkout or branch."""
    if not specs:
        raise WorktreeError("provide at least one lane name")
    seen: set[str] = set()
    for lane, _ in specs:
        if not portable_name(lane):
            raise WorktreeError(
                "lane must be 1-80 lowercase letters/digits with interior hyphens, "
                "and cannot be a Windows-reserved name"
            )
        if lane in seen:
            raise WorktreeError(f"duplicate lane name in batch create: {lane}")
        seen.add(lane)
    records = registered(root)
    owner = _primary_from_records(records)
    worktrees = owner / DIRECTORY
    if worktrees.is_symlink() or worktrees.is_junction() or worktrees.resolve() != worktrees:
        raise WorktreeError(f"worktree directory must not redirect outside its primary: {worktrees}")
    if worktrees.exists() and not worktrees.is_dir():
        raise WorktreeError(f"worktree root is not a directory: {worktrees}")
    if not _checkout_ignored(owner, DIRECTORY):
        raise WorktreeError(f"add /{DIRECTORY}/ to the primary checkout's .gitignore first")
    prepared: list[tuple[Path, str]] = []
    # Check the whole local branch namespace before allocating the first lane.
    # A prefix collision can make an otherwise fresh branch impossible to create.
    branches = {
        ref.removeprefix("refs/heads/").casefold()
        for ref in os.fsdecode(
            _git(owner, "for-each-ref", "--format=%(refname)", "refs/heads/")
        ).split("\n") if ref
    }
    for lane, branch in specs:
        target = worktrees / lane
        if target.exists() or target.is_symlink() or target.is_junction():
            raise WorktreeError(
                f"worktree path already exists, including an empty directory: {target}"
            )
        if any(Path(record.path) == target for record in records):
            raise WorktreeError(f"worktree path is already registered: {target}")
        _isolated(target, records)
        name = branch if branch is not None else f"work/{lane}"
        _branch(owner, name)
        key = name.casefold()
        if key in branches:
            raise WorktreeError(f"branch already exists; choose a fresh branch: {name}")
        if any(key.startswith(f"{other}/") or other.startswith(f"{key}/") for other in branches):
            raise WorktreeError(f"branch namespace conflict; choose a fresh branch: {name}")
        branches.add(key)
        prepared.append((target, name))
    expected = _commit(root, base)
    # mkdir is deliberately non-recursive: the resolved primary owns this one root.
    worktrees.mkdir(exist_ok=True)
    for target, name in prepared:
        if worktrees.is_symlink() or worktrees.is_junction() or worktrees.resolve() != worktrees:
            raise WorktreeError(f"worktree directory changed before provisioning: {worktrees}")
        if target.exists() or target.is_symlink() or target.is_junction():
            raise WorktreeError(f"worktree path changed before provisioning: {target}")
        _git(owner, "worktree", "add", "--relative-paths", "-b", name, "--", str(target), expected)
    post_records = registered(owner)
    return [
        _verify_details(
            owner,
            target,
            expected,
            branch=name,
            exact=True,
            _records=post_records,
        )[0]
        for target, name in prepared
    ]


def create(
    root: Path,
    lane: str,
    base: str,
    *,
    branch: str | None = None,
) -> dict[str, str | bool | None]:
    """Create once at an explicit commit; never reuse a path or reset an existing branch."""
    return _create_lanes(root, [(lane, branch)], base)[0]


def create_many(
    root: Path,
    lanes: Sequence[str],
    base: str,
) -> list[dict[str, str | bool | None]]:
    """Check every requested path and branch before creating the worktrees at one base commit."""
    return _create_lanes(root, [(lane, None) for lane in lanes], base)


def _format_plain(result: Mapping[str, object] | Sequence[Mapping[str, object]]) -> str:
    if isinstance(result, Sequence):
        return "\n\n".join(
            "\n".join(f"{key}: {value}" for key, value in item.items()) for item in result
        )
    return "\n".join(f"{key}: {value}" for key, value in result.items())


def main(argv: list[str] | None = None, *, prog: str = "gitfanout worktree") -> int:
    parser = argparse.ArgumentParser(prog=prog, suggest_on_error=True, description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    listing = subs.add_parser(
        "list",
        suggest_on_error=True,
        help="show primary, default directory and registered worktrees",
    )
    creating = subs.add_parser(
        "create",
        suggest_on_error=True,
        help="provision one or more fresh lanes at an explicit base commit",
    )
    creating.add_argument(
        "lanes", nargs="+", metavar="lane",
        help="fresh lowercase lane names with optional digits and interior hyphens",
    )
    verifying = subs.add_parser(
        "verify",
        suggest_on_error=True,
        help="verify an assigned registered checkout",
    )
    verifying.add_argument("path", type=Path, help="registered worktree to verify")
    verifying.add_argument("--exact", action="store_true", help="require HEAD equal to --base")
    for sub in (creating, verifying):
        sub.add_argument("--base", required=True, help="expected base commit revision")
        sub.add_argument(
            "--branch",
            help="fresh branch name (create), or expected branch (verify)",
        )
    for sub in (listing, creating, verifying):
        sub.add_argument("--json", action="store_true", help="emit machine-readable absolute paths")
        sub.add_argument(
            "--repo",
            type=Path,
            help="explicit repository checkout (defaults to the current repository)",
        )
    args = parser.parse_args(argv)
    try:
        root = args.repo.resolve() if args.repo is not None else find_root()
        result: Mapping[str, object] | Sequence[Mapping[str, object]]
        if args.command == "list":
            records = registered(root)
            owner = _primary_from_records(records)
            result = {
                "primary": str(owner),
                "root": str(owner / DIRECTORY),
                "worktrees": [asdict(record) for record in records],
            }
        elif args.command == "create":
            if len(args.lanes) == 1:
                result = create(root, args.lanes[0], args.base, branch=args.branch)
            else:
                if args.branch is not None:
                    raise WorktreeError(
                        "--branch applies to a single lane; omit it when creating multiple lanes"
                    )
                result = create_many(root, args.lanes, args.base)
        else:
            result = verify(root, args.path, args.base, branch=args.branch, exact=args.exact)
        print(json.dumps(result, indent=2) if args.json else _format_plain(result))
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        print(f"worktree failed: {err}", file=sys.stderr)
        return 1
    return 0
