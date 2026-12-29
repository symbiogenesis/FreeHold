# SPDX-License-Identifier: Apache-2.0
"""FreeHold's policy declaration, opening window, scope and offline MarkGuard snapshot."""

import io
import json
import os
import shutil
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import markguard
from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import corpus
from vos.checks import Context, marks
from vos.cli import licensing
from vos.register import Artifacts, Register
from vos.report import Reporter

INDEPENDENT_CASES = True

LICENSE = "Apache-2.0"
MARK = f"# SPDX-License-Identifier: {LICENSE}"
FENCE = chr(96) * 3
DECLARATION = f"{FENCE}text\n{MARK}\n{FENCE}\n"


def _fixture(root: Path) -> list[str]:
    """Provide each tracked ruling with a witness and copy the real offline package."""
    shutil.copyfile(TOOLS.parent / marks.POLICY, root / marks.POLICY)
    policy = markguard.load(root)
    files = [marks.POLICY, marks.LICENSE_MAP]
    for source in (TOOLS / "markguard-pin.json", *(TOOLS / "markguard").glob("*.py")):
        rel = source.relative_to(TOOLS.parent).as_posix()
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, root / rel)
        files.append(rel)
    for kind, formats in policy.syntax.items():
        rel = kind if kind in {"Dockerfile", ".editorconfig"} else f"sample{kind}"
        (root / rel).write_text(formats[0].format(MARK[2:]) + "\n", encoding="utf-8")
        files.append(rel)
    for kind in policy.exempt:
        rel = kind if kind.startswith(".git") else f"data{kind}"
        (root / rel).write_bytes(b"\xff" if kind.endswith(".gz") else b"data")
        files.append(rel)
    for tree in policy.trees:
        (root / tree).mkdir(parents=True)
        rel = f"{tree}sample.py"
        (root / rel).write_bytes(b"\xff")
        files.append(rel)
    return files


def _check(root: Path, files: list[str], declaration: str = DECLARATION,
           *, omit: str = "") -> Context:
    doc = corpus.from_text(declaration, marks.LICENSE_MAP)
    source = corpus.Corpus(root, [doc], {}, files, set(files) - {omit})
    ctx = Context(root, source, Register(), Artifacts(), Reporter(), fix=True)
    marks.run(ctx)
    ensure(not ctx.fixed, "marks must never be auto-repaired")
    ensure(ctx.reporter.decisions == ["K-52", "K-53"], "the adapter must decide both rules")
    return ctx


def _license_declaration() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-marks-policy-") as temp:
        root = Path(temp)
        files = _fixture(root)
        for raw, clean in (
            (f"An example mentions SPDX-License-Identifier: MIT.\n\n{DECLARATION}", True),
            (DECLARATION.replace("\n", "\r\n"), True),
            (DECLARATION.replace(LICENSE, "MIT"), False),
            (DECLARATION.replace(LICENSE, f"{LICENSE} OR MIT"), False),
            (f"{DECLARATION}\n{DECLARATION}", False),
            (f"{MARK}\n", False),
        ):
            ctx = _check(root, files, raw)
            verdict = "ok" if clean else "FAIL"
            ensure(any(line.startswith(f"{verdict} K-52:") for line in ctx.reporter.out),
                   f"licensing declaration gave an unexpected verdict for {raw!r}: {ctx.reporter.out}")


def _opening_window() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-marks-source-") as temp:
        root = Path(temp)
        files = _fixture(root)
        path = root / "sample.py"
        header = MARK.encode()
        fixtures = (
            (b"\r\n" * (marks.DEPTH - 1) + header, None),
            ("\u2028".encode() * (marks.DEPTH - 1) + header, None),
            (b"   " + header + b"  ", None),
            (b"\n" * marks.DEPTH + header, f"marked at line {marks.DEPTH + 1}"),
            (b"//" + header[1:], "wrong syntax"),
            (header.replace(LICENSE.encode(), b"MIT"), "marked `MIT`"),
            (header + b"\n# SPDX-License-Identifier: MIT\n", "expected Apache-2.0"),
            (b"unmarked\n", "carries no license mark"),
            (header + b"\n" + b"x" * 16384 + b"\xff", "unreadable"),
        )
        for payload, diagnostic in fixtures:
            path.write_bytes(payload)
            ctx = _check(root, files)
            if diagnostic is None:
                ensure(not ctx.reporter.findings, f"opening mark had a finding: {ctx.reporter.out}")
            else:
                ensure(any(diagnostic in line and "sample.py" in line for line in ctx.reporter.out),
                       f"missing {diagnostic!r} finding: {ctx.reporter.out}")
            ensure(path.read_bytes() == payload, "checker must leave license marks untouched")


def _coverage() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-marks-coverage-") as temp:
        root = Path(temp)
        files = _fixture(root)
        ctx = _check(root, files)
        ensure(not ctx.reporter.findings, f"unexpected licensing findings: {ctx.reporter.out}")
        expected = {"sample.ml.in", "sample.v.in", "sample.py", "sample.hf", "Dockerfile"}
        marked = set(ctx.shared["markable"])
        ensure(expected <= marked and not any(p.startswith(("model/", corpus.COMPRESSED_EVIDENCE,
                                                             "data.")) for p in marked),
               "markable floor must count templates and skip exempt paths")
        for missing in (marks.POLICY, marks.LICENSE_MAP, "tools/markguard-pin.json",
                        "tools/markguard/__init__.py"):
            ctx = _check(root, files, omit=missing)
            ensure(ctx.reporter.findings > 0, f"untracked input accepted: {missing}")

        unknown = "unexpected.sail.in"
        (root / unknown).write_bytes(b"")
        ctx = _check(root, [*files, unknown])
        ensure(any(line.startswith("FAIL K-53:") for line in ctx.reporter.out)
               and any(unknown in line for line in ctx.reporter.out),
               f"unclassified template was accepted: {ctx.reporter.out}")

        policy = root / marks.POLICY
        original = policy.read_text(encoding="utf-8")
        for changed in ("[broken", original.replace("depth = 5", "depth = 6"),
                        original.replace('declaration = "COPYRIGHT.md"', ""),
                        original + '"tools/" = "exclude the checker"\n',
                        original.replace("[exempt]", '[exempt]\n".stale" = "unused"')):
            policy.write_text(changed, encoding="utf-8")
            ctx = _check(root, files)
            ensure(any(line.startswith("FAIL K-53:") for line in ctx.reporter.out),
                   f"broken or weakened licensing policy escaped detection: {changed}")


def _cli() -> None:
    inputs = {
        marks.POLICY: (TOOLS.parent / marks.POLICY).read_text(encoding="utf-8"),
        marks.LICENSE_MAP: DECLARATION,
        "sample.ml.in": f"(* {MARK[2:]} *)",
        "README.md": "Original prose",
        "model/example.py": "upstream",
        f"{corpus.COMPRESSED_EVIDENCE}example.py": "preserved bytes",
    }
    with sandbox_tree(inputs) as root, patch.object(licensing, "find_root", return_value=root):
        for rel, wanted, expected in (
            ("sample.ml.in", "marked", LICENSE),
            ("README.md", "exempt", None),
            ("model/example.py", "excluded-tree", None),
            (f"{corpus.COMPRESSED_EVIDENCE}example.py", "excluded-tree", None),
        ):
            output = io.StringIO()
            foreign = {"GIT_INDEX_FILE": str(root / "foreign-index")}
            with patch.dict(os.environ, foreign), redirect_stdout(output):
                code = licensing.main(["explain", rel, "--json"])
            ensure(code == 0, f"cannot explain {rel}: {output.getvalue()}")
            report = json.loads(output.getvalue())
            row, = report["files"]
            ensure(report["ok"] and report["mode"] == "marks" and row["path"] == rel
                   and row["classification"] == wanted and row.get("license") == expected,
                   f"unexpected mark assignment for {rel}: {row}")
            if expected is None:
                ensure(row.get("reason") and not row.get("copyright"),
                       f"an exemption needs a reason, without an authorship assignment: {row}")
        (root / marks.POLICY).write_text(inputs[marks.POLICY].replace("depth = 5", "depth = 9"),
                                        encoding="utf-8")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            ensure(licensing.main(["explain", "README.md"]) != 0, "CLI must bind the same policy")
            for option in (["--root", "."], ["--root=."]):
                ensure(licensing.main([*option, "check"]) == 2, "the checkout root must be fixed")


def cases() -> list[Case]:
    return [Case("canonical-license-declaration", _license_declaration),
            Case("bounded-opening-mark-window", _opening_window),
            Case("licensing-coverage-and-pin", _coverage),
            Case("licensing-command", _cli)]
