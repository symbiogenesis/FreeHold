# SPDX-License-Identifier: Apache-2.0
"""Run an independently installed FSFE reference tool and compare effective metadata."""

import json
import re
import subprocess
from pathlib import Path, PurePosixPath

from .pin import git_environment
from .policy import HOLDER, MANIFEST, Policy, string, table

VERSION = "6.3.0"
_PROTOCOL = {"lint_version": "1.0", "reuse_tool_version": VERSION, "reuse_spec_version": "3.3"}


def _rows(value: object, name: str) -> list[dict[str, object]]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"missing or empty REUSE {name}")
    return [table(item, name) for item in value]


def _covered(root: Path, path: str) -> bool:
    """Regular files that must appear in a complete reference report."""
    *parents, name = PurePosixPath(path).parts
    return (
        name not in {MANIFEST, ".hgtags"}
        and not name.endswith(".license")
        and not set(parents).intersection({"LICENSES", ".reuse", ".hg", ".sl"})
        and "subprojects" not in parents[:-1]
        and not re.fullmatch(r"(?:CAL-1\.0(?:-Combined-Work-Exception)?|SHL-2\.1)(?:\..+)?", name)
        and not re.fullmatch(r"(?:LICEN[CS]E|COPYING)(?:[-.].*)?", name)
        and not re.fullmatch(r".+\.spdx(?:\.(?:rdf|json|xml|ya?ml))?", name)
        and (root / path).stat().st_size > 0
    )


def _holder(text: str) -> str:
    cleaned = text.removeprefix(f"{HOLDER}: ").removeprefix("Copyright" + " ")
    return cleaned.removeprefix("(c) ").removesuffix(".")


def compare(root: Path, policy: Policy, files: set[str], report: dict[str, object]) -> list[str]:
    if any(report.get(key) != value for key, value in _PROTOCOL.items()):
        raise ValueError(f"expected FSFE reuse {VERSION}, REUSE 3.3 and lint JSON 1.0")
    summary = table(report.get("summary"), "summary")
    rows = _rows(report.get("files"), "files")
    faults = []
    diagnostics = table(report.get("non_compliant"), "non_compliant")
    if any(diagnostics.values()):
        faults.append("FSFE reports licensing defects or unreadable files")
    if summary.get("compliant") is not True:
        faults.append("FSFE REUSE audit reports noncompliance")
    if any(
        type(summary.get(key)) is not int or summary[key] != len(rows)
        for key in ("files_total", "files_with_copyright_info", "files_with_licensing_info")
    ):
        faults.append("FSFE REUSE coverage is incomplete or inconsistent")
    seen: set[str] = set()
    for row in rows:
        path = string(row.get("path"), "path")
        if path in seen or path not in files:
            faults.append(f"{path}: duplicate or untracked REUSE result")
            continue
        seen.add(path)
        expected = policy.expected(path)
        for key in ("spdx_expressions", "copyrights"):
            try:
                entries = _rows(row.get(key), key)
            except ValueError as exc:
                faults.append(f"{path}: {exc}")
                continue
            for entry in entries:
                try:
                    value = string(entry.get("value"), key)
                except ValueError as exc:
                    faults.append(f"{path}: {exc} in REUSE result")
                    continue
                if key == "spdx_expressions" and entry.get("is_valid") is not True:
                    faults.append(f"{path}: invalid SPDX expression {value!r}")
                if policy.mode == "marks":
                    continue
                if (entry.get("source"), entry.get("source_type")) not in (
                    (path, "file-header"),
                    (MANIFEST, "reuse-toml"),
                ):
                    faults.append(f"{path}: unexpected REUSE source for {value!r}")
                if key == "spdx_expressions":
                    if value != expected.license:
                        faults.append(
                            f"{path}: REUSE resolved {value!r}, expected {expected.license}"
                        )
                elif _holder(value) != _holder(expected.copyright):
                    faults.append(
                        f"{path}: REUSE resolved {value!r}, expected {expected.copyright!r}"
                    )
    faults.extend(
        f"{path}: absent from REUSE results" for path in files - seen if _covered(root, path)
    )
    return sorted(faults)


def audit(root: Path, policy: Policy, files: set[str]) -> tuple[list[str], dict[str, object]]:
    env = {**git_environment(), "REUSE_ENCODING_MODULE": "charset_normalizer", "PYTHONUTF8": "1"}
    run = subprocess.run(
        ["reuse", "--root", str(root), "lint", "--json"],
        cwd=root,
        env=env,
        capture_output=True,
        check=False,
        timeout=600,
    )
    if not run.stdout.strip():
        raise ValueError(f"REUSE returned no report: {run.stderr.decode(errors='replace')[:1000]}")
    report = table(json.loads(run.stdout), "REUSE report")
    faults = compare(root, policy, files, report)
    if run.returncode:
        faults.append(f"reuse lint exited with status {run.returncode}")
    return faults, {
        **_PROTOCOL,
        "summary": report["summary"],
        "non_compliant": report.get("non_compliant"),
    }
