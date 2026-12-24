# SPDX-License-Identifier: Apache-2.0
"""Pair each requirement entry in [requirements-register.md](../../docs/requirements-register.md) with its cited prose span in [spec.md](../../docs/spec.md) and manage [tools/co-read.json](../co-read.json).

- A bookmark `<a id="r-..."></a>` in [spec.md](../../docs/spec.md) owns the lines from its
  declaration line up to the next bookmark line or Markdown heading. Bookmarks on
  the same line share that span.
- An entry's prose side is the union of the bookmark derived from its ID (`r-nn-nnn`),
  any `-2`/`-3` repeat bookmarks for that ID, and any explicit `(spec.md#...)` bookmark
  in its `· Trace:` line.
- Each side is hashed to a 12-hex-character SHA-256 prefix after stripping anchor tags
  and collapsing whitespace ([`digest`](#digest)).
- [checks/coread.py](checks/coread.py) (`K-61`) checks that every pair's current digests
  match [tools/co-read.json](../co-read.json); [cli/coread.py](cli/coread.py) (`run.py coread`)
  displays and blesses changed pairs.
"""

import contextlib
import hashlib
import json
import re
from itertools import pairwise
from pathlib import Path

from .atomic import atomic_path
from .corpus import PROSE, Corpus
from .jsonutil import unique_object
from .register import REQ_ID_PATTERN, Register

LEDGER = "tools/co-read.json"

_TRACE_ANCHOR_RE = re.compile(r"\(spec\.md#([^)]+)\)")
_CITATION_SUFFIX_RE = re.compile(rf"^({REQ_ID_PATTERN.lower()})-\d+$")
_PROSE_ID_RE = re.compile(r"^r-\d\d-\d")
_TAG_RE = re.compile(r'<a id="[^"]*"></a>')
_DIGEST_CHARS = 12
_CONFERRAL_KINDS = ("Fail-closed", "RoT-fresh")


def digest(text: str) -> str:
    """Return the 12-hex-char SHA-256 digest of `text` with `<a id="..."></a>` stripped and whitespace collapsed."""
    flat = " ".join(_TAG_RE.sub(" ", text).split())
    return hashlib.sha256(flat.encode("utf-8")).hexdigest()[:_DIGEST_CHARS]


def spans(corpus: Corpus) -> dict[str, str]:
    """Return `{bookmark_id: owned_prose_text}` for every unfenced bookmark in [spec.md](../../docs/spec.md)."""
    doc = corpus.by_name[PROSE]
    anchors_by_line = corpus.prose_anchors
    boundaries = sorted(anchors_by_line.keys() | {i for i, _ in doc.headings} | {len(doc.lines)})
    text_by_bookmark: dict[str, str] = {}
    for start, end in pairwise(boundaries):
        if start not in anchors_by_line:
            continue
        text = "\n".join(doc.lines[start:end])
        for ident in anchors_by_line[start]:
            text_by_bookmark[ident] = text
    return text_by_bookmark


def bookmarks(corpus: Corpus, reg: Register) -> dict[str, list[str]]:
    """Return the sorted prose bookmarks cited by each requirement."""
    bookmarks_by_base: dict[str, list[str]] = {}
    for ident in corpus.anchor_count:
        if _PROSE_ID_RE.match(ident):
            bookmarks_by_base.setdefault(_CITATION_SUFFIX_RE.sub(r"\1", ident), []).append(ident)

    bookmarks_by_requirement: dict[str, list[str]] = {}
    for ident in reg.ids:
        derived = "r" + ident[1:].lower()
        targets = set(bookmarks_by_base.get(derived, ()))
        trace = reg.trace_of.get(ident, "")
        if "(spec.md#" in trace:
            targets.update(anchor for anchor in _TRACE_ANCHOR_RE.findall(trace)
                           if anchor in corpus.anchor_count)
        bookmarks_by_requirement[ident] = sorted(targets)
    return bookmarks_by_requirement


def pairs(corpus: Corpus, reg: Register) -> dict[str, tuple[str, str]]:
    """Return `{requirement_id: (prose_text, entry_text)}` for every requirement in `reg`."""
    text_by_bookmark = spans(corpus)
    bookmarks_by_requirement = bookmarks(corpus, reg)
    return {
        ident: ("\n".join(text_by_bookmark[bookmark] for bookmark in bookmarks_by_requirement[ident]),
                entry_text(reg, ident))
        for ident in reg.ids
    }


def entry_text(reg: Register, ident: str) -> str:
    """Return the co-read text of `ident` (body, acceptance criteria, and conferrals, excluding `· Trace:`)."""
    parts = [reg.body.get(ident, ""), reg.accept_text.get(ident, "")]
    parts += [reg.confers.get(kind, {}).get(ident, "") for kind in _CONFERRAL_KINDS]
    return " ".join(part for part in parts if part)


def current(corpus: Corpus, reg: Register) -> dict[str, tuple[str, str]]:
    """Return `{requirement_id: (prose_digest, entry_digest)}` for the current tree."""
    return {ident: (digest(prose), digest(entry))
            for ident, (prose, entry) in pairs(corpus, reg).items()}


def read_ledger(root: Path, *, strict: bool = False) -> dict[str, tuple[str, str]]:
    """Read [tools/co-read.json](../co-read.json). Strict consumers must see any damage before accepting or writing."""
    path = root / LEDGER
    try:
        raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except FileNotFoundError:
        return {}
    except OSError, ValueError:
        if strict:
            raise
        return {}
    if not isinstance(raw, dict):
        if strict:
            raise ValueError("expected a JSON object of co-read pairs")
        return {}
    rows: dict[str, tuple[str, str]] = {}
    for ident, pair in raw.items():
        if isinstance(pair, list) and len(pair) == 2 and all(isinstance(d, str) for d in pair):
            rows[ident] = (pair[0], pair[1])
        elif strict:
            raise ValueError(f"{ident}: expected two digest strings")
    return rows


def write_ledger(root: Path, rows: dict[str, tuple[str, str]]) -> None:
    """Atomically write `rows` to [tools/co-read.json](../co-read.json), one requirement per line."""
    body = ",\n".join(f'  {json.dumps(ident)}: [{json.dumps(prose_digest)}, {json.dumps(entry_digest)}]'
                      for ident, (prose_digest, entry_digest) in rows.items())
    text = "{\n" + body + "\n}\n" if rows else "{}\n"
    path = root / LEDGER
    with contextlib.suppress(OSError):
        if path.read_bytes() == text.encode("utf-8"):
            return
    with (atomic_path(path) as pending,
          pending.open("w", encoding="utf-8", newline="\n") as stream):
        stream.write(text)
