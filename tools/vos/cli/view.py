#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Weave the specification and requirements register into a generated reading view.

    tools/run.py view                 # writes out/spec-woven.md
    tools/run.py view --out PATH      # writes to an ignored or external path

Renders [docs/spec.md](../../../docs/spec.md) verbatim with each entry from
[docs/requirements-register.md](../../../docs/requirements-register.md) quoted beneath
its citing bookmark ([vos/coread.py](../coread.py)).
"""

import argparse
import subprocess
from pathlib import Path

from vos import coread
from vos import corpus as corpus_mod
from vos.atomic import atomic_path
from vos.corpus import PROSE, Corpus
from vos.register import REGISTER, read_register

BANNER = (
    "*A generated reading view, never a source: the specification's prose with each "
    "register entry rendered beneath the bookmark that cites it. Derived by "
    "`tools/run.py view` from [spec.md](../docs/spec.md) and "
    "[requirements-register.md](../docs/requirements-register.md); edit those and "
    "regenerate.*"
)


def weave(corpus: Corpus) -> tuple[list[str], int, list[str]]:
    """The woven lines, how many entries were placed, and any entry left homeless."""
    reg = read_register(corpus)
    spec = corpus.by_name[PROSE]
    register = corpus.by_name[REGISTER].lines
    marks = coread.bookmarks(corpus, reg)

    def quote(ident: str) -> list[str]:
        return ["> " + register[i] for i in reg.entry_lines[ident]]

    home: dict[str, list[str]] = {}      # bookmark -> entries rendered beneath it
    repeats: dict[str, list[str]] = {}   # bookmark -> entries it cites again
    homeless: list[str] = []
    for ident in reg.ids:
        targets = marks.get(ident, [])
        if not targets:
            homeless.append(ident)
            continue
        base = "r" + ident[1:].lower()
        anchor = base if base in targets else targets[0]
        home.setdefault(anchor, []).append(ident)
        for other in targets:
            if other != anchor:
                repeats.setdefault(other, []).append(ident)

    lines: list[str] = [BANNER, ""]
    placed = 0
    for i, line in enumerate(spec.lines):
        lines.append(line)
        for anchor in corpus.prose_anchors.get(i, ()):
            for ident in home.get(anchor, ()):
                lines.append("")
                lines.extend(quote(ident))
                placed += 1
            cited = repeats.get(anchor, ())
            if cited:
                # direction-neutral on purpose: a -n repeat may precede its base
                # bookmark in the prose (r-12-035-2 does), so "above" would misdirect
                lines.append("")
                lines.append("> ↳ cited here again: " + ", ".join(cited)
                             + ", stated in full at their own bookmarks.")
    if homeless:
        lines += ["", "## Entries no bookmark places", ""]
        for ident in homeless:
            lines.append("")
            lines.extend(quote(ident))
    return lines, placed, homeless


def _output_path(root: Path, name: str | None) -> Path:
    """Keep derived output outside source files, including in nested checkouts."""
    base = root.resolve()
    requested = Path(name) if bool(name) else Path("out/spec-woven.md")
    path = (requested if requested.is_absolute() else base / requested).resolve()
    owners = [parent for parent in path.parents if (parent / ".git").exists()]
    if path.is_relative_to(base) and base not in owners:
        owners.append(base)
    for owner in owners:
        relative = path.relative_to(owner).as_posix()
        result = subprocess.run(["git", "-C", str(owner), "check-ignore", "--quiet", "--", relative],
                                cwd=owner, env=corpus_mod._git_environment(owner),
                                capture_output=True, text=True, check=False, timeout=30)
        if result.returncode == 1:
            raise ValueError(f"output inside the repository must be ignored and untracked: {relative}")
        if result.returncode != 0:
            raise ValueError(f"cannot establish an ignored output path: {result.stderr.strip()}")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py view",
        description="Render requirements alongside their specification text.")
    parser.add_argument("--out", metavar="PATH",
                        help="external or ignored repository-relative output (default: out/spec-woven.md)")
    args = parser.parse_args(argv)

    try:
        root = corpus_mod.find_root()
        out_path = _output_path(root, args.out)
        corpus = corpus_mod.load(root)
        lines, placed, homeless = weave(corpus)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with atomic_path(out_path) as pending:
            pending.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL view: {error}")
        return 1

    print(f"wove {placed} entries into the prose -> {out_path}")
    if homeless:
        print(f"{len(homeless)} entries reach no bookmark and are appended at the "
              f"end: {', '.join(homeless)}")
    return 0

