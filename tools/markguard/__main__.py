# SPDX-License-Identifier: Apache-2.0
"""Inspect tracked working-tree files without modifying them."""

import argparse
import json
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Callable, Iterable
from pathlib import Path

from . import pin
from .audit import audit
from .distribution import verify_distribution
from .manifest import Coverage, scan_manifest
from .marks import classification, scan_marks
from .policy import POLICY, Policy, load, relative


def tracked_files(root: Path) -> set[str]:
    """Use Git index membership with worktree bytes. Never follow links into another tree."""
    if not (root / ".git").exists():
        raise ValueError("run from a Git checkout root or supply --root")
    git = subprocess.run(
        ["git", "ls-files", "--stage", "-z"],
        cwd=root,
        capture_output=True,
        check=False,
        env=pin.git_environment(),
        timeout=60,
    )
    if git.returncode:
        raise ValueError(git.stderr.decode(errors="replace"))
    files: set[str] = set()
    parents = {root}
    for entry in git.stdout.decode().split("\0"):
        if not entry:
            continue
        status, path = entry.split("\t", 1)
        mode, _, stage = status.split()
        if stage != "0":
            raise ValueError(f"unmerged index entry: {path}")
        if mode == "160000":
            continue
        local = root / relative(path)
        for directory in local.parents:
            if directory in parents:
                break
            if directory.is_symlink() or directory.is_junction():
                raise ValueError(f"redirected parent: {path}")
            parents.add(directory)
        if (
            mode not in {"100644", "100755"}
            or local.is_symlink()
            or local.is_junction()
            or not local.is_file()
        ):
            raise ValueError(f"expected a regular tracked file: {path}")
        files.add(path)
    if POLICY not in files:
        raise ValueError(f"{POLICY} must be tracked")
    return files


def _inventory(policy: Policy, files: Iterable[str], report: Coverage) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for path in sorted(files):
        decision, key = classification(policy, path)
        row: dict[str, object] = {"path": path, "classification": decision, "rule": key}
        if decision == "marked":
            row["styles"] = policy.syntax[key]
            row["opening_depth"] = policy.depth
        if decision in {"exempt", "excluded-tree", "binary"}:
            row["reason"] = {
                "exempt": policy.exempt,
                "excluded-tree": policy.trees,
                "binary": policy.binary,
            }[decision][key]
        if policy.mode == "reuse" and decision != "license-text":
            expected = policy.expected(path)
            row.update(license=expected.license, copyright=expected.copyright)
            rule = report.matched.get(path)
            if rule:
                row.update(
                    annotation=rule.path,
                    assigned_license=rule.value.license,
                    assigned_copyright=rule.value.copyright,
                )
        elif decision == "marked":
            row["license"] = policy.default
        rows.append(row)
    return rows


class _Options(argparse.Namespace):
    root: Path
    command: str
    json: bool
    paths: list[str]
    archives: list[Path]


def _parse(argv: list[str] | None) -> _Options:
    parser = argparse.ArgumentParser(prog="markguard", description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Git checkout root")
    actions = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("check", "check local policy, optionally limit opening checks to selected paths"),
        ("explain", "show how policy applies to a tracked file"),
        ("inventory", "list all tracked files with their rulings and assignments"),
        ("audit", "run local checks and the FSFE REUSE reference audit"),
        ("verify-distribution", "compare packaged notices in wheels and source archives"),
    ):
        action = actions.add_parser(name, help=help_text, allow_abbrev=False)
        action.add_argument("--json", action="store_true", help="emit a versioned JSON object")
        if name == "check":
            action.add_argument(
                "--path", dest="paths", action="append", default=[], help="repository-relative file"
            )
        elif name == "explain":
            action.add_argument("paths", nargs=1, metavar="PATH")
        elif name == "verify-distribution":
            action.add_argument("archives", nargs="+", type=Path)
        else:
            action.set_defaults(paths=[])
    return parser.parse_args(argv, namespace=_Options())


def _run(
    args: _Options, result: dict[str, object], validate: Callable[[Policy], None] | None
) -> list[str]:
    root = args.root.resolve(strict=True)
    files = tracked_files(root)
    tools = root / "tools"
    if (tools / "markguard").exists() or any(
        path.startswith("tools/markguard/") or path == "tools/markguard-pin.json" for path in files
    ):
        pin.verify_index(tools, files)
    policy = load(root)
    if policy.declaration is not None and policy.declaration not in files:
        raise ValueError(f"{policy.declaration} must be tracked")
    if validate is not None:
        validate(policy)
    result.update(mode=policy.mode, tracked=len(files))
    if args.command == "verify-distribution":
        if not {"LICENSE", "NOTICE"} <= files:
            raise ValueError("distribution checks require tracked LICENSE and NOTICE files")
        if policy.mode == "reuse":
            coverage = scan_manifest(root, policy, files)
            if coverage.faults:
                return coverage.faults
        for archive in args.archives:
            verify_distribution(root, archive)
        result["archives"] = [str(archive) for archive in args.archives]
        return []
    selected = set(args.paths) if args.paths else files
    if selected - files:
        raise ValueError(f"untracked or unknown paths: {sorted(selected - files)}")
    scope = selected | {policy.declaration} if policy.declaration is not None else selected
    marks = scan_marks(root, policy, scope, strict=not args.paths)
    result.update(markable=len(marks.markable), partial=bool(args.paths))
    report = scan_manifest(root, policy, files) if policy.mode == "reuse" else Coverage()
    problems = marks.rulings + marks.faults + report.faults
    if args.command in {"inventory", "explain"}:
        result["files"] = _inventory(policy, selected, report)
    if args.command == "audit":
        findings, reference = audit(root, policy, files)
        result["reference"] = reference
        problems.extend(findings)
    return problems


def main(argv: list[str] | None = None, *, validate: Callable[[Policy], None] | None = None) -> int:
    args = _parse(argv)
    result: dict[str, object] = {"version": 1, "command": args.command}
    try:
        faults = sorted(_run(args, result, validate))
        code = int(bool(faults))
    except (
        OSError,
        ValueError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
        tarfile.TarError,
        EOFError,
        RuntimeError,
    ) as exc:
        faults = [str(exc)]
        code = 2
    result.update(ok=not faults, findings=faults)
    if args.json:
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    else:
        if "files" in result:
            sys.stdout.write(json.dumps(result["files"], sort_keys=True, indent=2) + "\n")
        for fault in faults:
            sys.stderr.write(f"{fault}\n")
        verdict = "failed" if faults else "passed"
        sys.stdout.write(
            f"MarkGuard {args.command} {verdict} "
            f"({result.get('mode', 'setup')}, {len(faults)} findings)\n"
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
