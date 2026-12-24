# SPDX-License-Identifier: Apache-2.0
"""links: validate Markdown links, source-comment references, and license paths (K-12, K-80).

- **K-12**: Validates Markdown document links via offline Lychee ([vos/lychee.py](../lychee.py))
  and source-comment/docstring references via [vos/source_refs.py](../source_refs.py),
  requiring targets to belong to the Git index and fragments to resolve to headings,
  anchors, or supported source declarations.
- **K-80**: Checks that every license file path listed in the redistributed and
  fetched-at-build-time tables of [THIRD-PARTY.md](../../../THIRD-PARTY.md) is tracked
  in the Git index.
"""

import subprocess
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING
from urllib.parse import quote

lazy from vos import lychee, sailbundle, source_refs

if TYPE_CHECKING:
    from markdown_it.token import Token

    from vos.corpus import Corpus

    from . import Context

HEADING = "=== links: every cross-reference against what it points at ==="

# The two tables of THIRD-PARTY.md whose last column names where a component's terms
# arrive. The other tables on that page are deliberately out of reach: the submodule
# table names terms without naming a file this tree carries, and the read-ahead tables
# name a file inside an upstream nothing here tracks, which is what "read ahead"
# means.
THIRD_PARTY = "THIRD-PARTY.md"
LICENCE_TABLES = ("Vendored, and redistributed here", "Fetched at build time")
LICENCE_COLUMN = "License text"


def _licence_tables(text: str) -> Iterator[tuple[str, dict[int, Token]]]:
    """Read the last cell of each row, including the header, keyed by source line."""
    tokens = source_refs.link_parser(tables=True).parse(text)
    section = ""
    rows: dict[int, Token] | None = None
    for i, token in enumerate(tokens):
        if token.type == "heading_open" and token.level == 0 and token.tag in {"h1", "h2"}:
            section = tokens[i + 1].content if token.tag == "h2" else ""
        elif token.type == "table_open" and token.level == 0 and section in LICENCE_TABLES:
            rows = {}
        elif rows is not None:
            if token.type == "inline" and token.map is not None:
                rows[token.map[0] + 1] = token
            elif token.type == "table_close":
                yield section, rows
                rows = None


def _pointers(cell: Token) -> Iterator[tuple[str, bool]]:
    """Read each destination and standalone code path, ignoring code inside link labels."""
    in_link = False
    for part in cell.children or ():
        if part.type == "link_open":
            in_link = True
            yield str(part.attrs["href"]), True
        elif part.type == "link_close":
            in_link = False
        elif part.type == "code_inline" and not in_link:
            yield part.content, False


def _licence_path(target: str, *, linked: bool) -> str:
    """Code spans are literal paths. Only links use URL escaping."""
    resolved = source_refs.local_target(THIRD_PARTY, target if linked else quote(target))
    if not target or resolved is None or resolved[1]:
        raise ValueError("expected a local file without a fragment")
    return resolved[0]


def licence_findings(corpus: Corpus) -> tuple[int, list[str]]:
    """Check every licence pointer against tracked files and return the enumeration size."""
    doc = corpus.get(THIRD_PARTY)
    if doc is None:
        return 0, [f"{THIRD_PARTY} is not in the repository, so no component's "
                   "licence text can be located at all"]

    tracked = corpus.indexed.intersection(corpus.tracked)
    seen: set[str] = set()
    faults: list[str] = []
    count = 0
    for section, rows in _licence_tables(doc.raw):
        if not rows:
            faults.append(f"{THIRD_PARTY} cannot locate the rows under '{section}'")
            continue
        seen.add(section)
        cells = iter(rows.items())
        first, header = next(cells)
        if header.content != LICENCE_COLUMN:
            faults.append(f"{THIRD_PARTY}:{first} the '{section}' table's last column is "
                          f"'{header.content}' and not '{LICENCE_COLUMN}'")
            continue
        if len(rows) == 1:
            faults.append(f"{THIRD_PARTY}:{first} the '{section}' table has no component rows")
        for line, cell in cells:
            site = f"{THIRD_PARTY}:{line}"
            pointers = list(_pointers(cell))
            if not pointers:
                faults.append(f"{site} names no licence text")
            for target, linked in pointers:
                count += 1
                try:
                    path = _licence_path(target, linked=linked)
                except ValueError as exc:
                    faults.append(f"{site} invalid licence path {target!r}: {exc}")
                    continue
                if path in tracked:
                    continue
                if linked and path not in corpus.gitlinks and not (corpus.root / path).exists():
                    continue  # K-12 owns absent local links.
                faults.append(f"{site} locates licence text at {path}, which the index does not carry")
    faults.extend(f"{THIRD_PARTY} carries no table under '{name}'" for name in LICENCE_TABLES
                  if name not in seen)
    return count, faults


def run(ctx: Context) -> None:
    reporter, corpus = ctx.reporter, ctx.corpus
    reporter.line(HEADING)

    bundle = ctx.shared.get("bundle")
    sail_id = ctx.shared.get("sail_source_identity")
    sail_arg = (
        (bundle, sail_id[2])
        if (bundle is not None and isinstance(sail_id, tuple) and len(sail_id) == 3
            and {sailbundle.BUNDLE, sailbundle.SOURCE_IDENTITY} <= corpus.indexed
            and sailbundle.BUNDLE not in ctx.fixed
            and sailbundle.SOURCE_IDENTITY not in ctx.fixed)
        else None
    )

    def run_lychee() -> list[str]:
        try:
            return lychee.findings(ctx.root, [doc.name for doc in corpus.docs], corpus.gitlinks)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            return [f"ordinary link validation could not complete: {exc}"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        lychee_future = pool.submit(run_lychee)
        source_future = pool.submit(source_refs.findings, ctx.root, corpus, sail_bundle=sail_arg)
        dead = lychee_future.result() + source_future.result()
    reporter.report("K-12", "dead link(s):", dead,
                    "Markdown and source-comment links resolve; fragments name headings, "
                    "anchors or supported source declarations")

    count, findings = licence_findings(corpus)
    ctx.shared["licence_texts"] = count
    reporter.report("K-80", "licence text(s) the repository does not carry:", findings,
                    f"all {count} licence texts the third-party page locates are tracked files")
    reporter.line()
