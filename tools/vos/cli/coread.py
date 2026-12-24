#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inspect and record requirement register entry / prose co-reads (K-61).

    tools/run.py coread                     # list pairs owed a reading
    tools/run.py coread --show R-15-073c    # show prose and register entry side by side
    tools/run.py coread --show --all        # show all pending pairs
    tools/run.py coread --where R-15-073c   # print file:line locations for prose and entry
    tools/run.py coread --bless R-15-073c   # record that the pair was read and agrees
    tools/run.py coread --bless --all       # record all pending pairs and purge stale rows

Blessing requires judgment and is never run by `check.py --fix`. This command is a
worklist and exits 0 whether or not readings are pending; `check.py` (K-61) is the gate.
"""

import argparse
from pathlib import Path

from vos import coread
from vos import corpus as corpus_mod
from vos.corpus import PROSE
from vos.register import REGISTER, read_register

RULE = "tools/run.py coread"


def _ledger(root: Path) -> dict[str, tuple[str, str]]:
    try:
        return coread.read_ledger(root, strict=True)
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read {coread.LEDGER}: {error}") from error


def _state(root: Path) -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    """Return current `(prose_digest, entry_digest)` pairs and the recorded ledger."""
    corpus = corpus_mod.load(root)
    return coread.current(corpus, read_register(corpus)), _ledger(root)


def _pending(live: dict[str, tuple[str, str]],
             ledger: dict[str, tuple[str, str]]) -> list[tuple[str, str]]:
    """Return `(id, reason)` for every pair whose prose or entry digest differs from the ledger."""
    out: list[tuple[str, str]] = []
    for ident, (prose, entry) in live.items():
        was = ledger.get(ident)
        if was is None:
            out.append((ident, "never recorded"))
        elif (prose, entry) != was:
            moved = [side for side, now, before in
                     (("prose", prose, was[0]), ("entry", entry, was[1]))
                     if now != before]
            out.append((ident, " and ".join(moved) + " changed"))
    return out


def _list(root: Path) -> int:
    live, ledger = _state(root)
    pending = _pending(live, ledger)
    stale = [i for i in sorted(ledger) if i not in live]

    if not pending and not stale:
        print(f"every one of the {len(live)} pairs was last read as it now stands.")
        return 0

    if pending:
        print(f"{len(pending)} pair(s) owed a reading:\n")
        for ident, why in pending:
            print(f"  {ident:<12} {why}")
        print(f"\nread one with `python {RULE} --show <id>`, "
              f"then record it with `--bless <id>`.")
    if stale:
        print(f"\n{len(stale)} ledger row(s) naming no live requirement: "
              f"{', '.join(stale)}")
    return 0


def _show(root: Path, idents: list[str], everything: bool) -> int:
    corpus = corpus_mod.load(root)
    reg = read_register(corpus)
    pairs = coread.pairs(corpus, reg)
    ledger = _ledger(root)

    if everything:
        live = {i: (coread.digest(p), coread.digest(e)) for i, (p, e) in pairs.items()}
        idents = [i for i, _ in _pending(live, ledger)]
        if not idents:
            print("nothing pending; the ledger already stands as the pairs do.")
            return 0
    else:
        unknown = [i for i in idents if i not in reg.id_set]
        if unknown:
            raise SystemExit(f"no requirement '{', '.join(unknown)}' in the register")

    for ident in idents:
        prose, entry = pairs[ident]
        was = ledger.get(ident)
        now = (coread.digest(prose), coread.digest(entry))
        state = ["never recorded" if was is None
                 else "unchanged" if now[n] == was[n]
                 else "CHANGED since the last reading" for n in (0, 1)]

        print(f"=== {ident} ===\n")
        print(f"--- the prose it cites ({state[0]}) ---\n")
        print(prose or "(no prose reaches this entry)")
        print(f"\n--- the entry ({state[1]}) ---\n")
        print(entry)
        print()

    if len(idents) == 1:
        print(f"record the reading with `python {RULE} --bless {idents[0]}`.")
    else:
        print(f"record the readings with `python {RULE} --bless {' '.join(idents)}`.")
    return 0


def _where(root: Path, idents: list[str]) -> int:
    """Each pair's sites as file:line, one block per requirement.

    The prose lines are the bookmarks the pairing rule reaches, so what an editor
    opens here is exactly what `--show` digests; the entry line is where the register
    declares the requirement. Presentation only: nothing here decides anything.
    """
    corpus = corpus_mod.load(root)
    reg = read_register(corpus)
    unknown = [i for i in idents if i not in reg.id_set]
    if unknown:
        raise SystemExit(f"no requirement '{', '.join(unknown)}' in the register")

    anchor_at: dict[str, int] = {}
    for i, anchors in corpus.prose_anchors.items():
        for anchor in anchors:
            anchor_at.setdefault(anchor, i + 1)

    marks = coread.bookmarks(corpus, reg)
    for ident in idents:
        print(f"{ident}:")
        for mark in marks[ident]:
            print(f"  {PROSE}:{anchor_at[mark]}  #{mark}")
        print(f"  {REGISTER}:{reg.entry_lines[ident][0] + 1}")
    return 0


def _bless(root: Path, idents: list[str], everything: bool) -> int:
    live, ledger = _state(root)
    stale = sorted(i for i in ledger if i not in live)

    if everything:
        idents = [i for i, _ in _pending(live, ledger)]
        # A stale row alone still wants the rebuild: with every pair blessed, K-61
        # fails on the row a retired requirement left behind, and this is the one
        # command that purges it.
        if not idents and not stale:
            print("nothing pending; the ledger already stands as the pairs do.")
            return 0
    else:
        unknown = [i for i in idents if i not in live]
        if unknown:
            raise SystemExit(f"no requirement in the register: {', '.join(unknown)}")

    # Rebuilt in the register's order rather than appended to, so the file's order is
    # the register's however the blessings arrived, and a stale row for a retired
    # requirement goes out with the rebuild instead of needing its own command.
    blessed = set(idents)
    rows = {i: (live[i] if i in blessed else ledger[i])
            for i in live if i in blessed or i in ledger}
    coread.write_ledger(root, rows)

    print(f"recorded {len(blessed)} co-read(s); the ledger now holds {len(rows)} "
          f"of {len(live)} pairs.")
    if stale:
        print(f"purged {len(stale)} stale row(s) naming no live requirement: "
              f"{', '.join(stale)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        suggest_on_error=True, prog="run.py coread",
        description="Compare a register entry with its cited prose and record agreement.")
    parser.add_argument("--show", nargs="*", metavar="ID",
                        help="print these pairs' two sides against each other")
    parser.add_argument("--where", nargs="*", metavar="ID",
                        help="print where each pair's two sides live, as file:line")
    parser.add_argument("--bless", nargs="*", metavar="ID",
                        help="record that these pairs were read and agree")
    parser.add_argument("--all", action="store_true",
                        help="with --show or --bless, cover every pending pair")
    args = parser.parse_args(argv)

    # Each flag names a different act, so a run combining them would have to drop one
    # silently; refusing is the only answer that cannot be misread as the other act.
    acts = [name for name, value in
            (("--show", args.show), ("--where", args.where), ("--bless", args.bless))
            if value is not None]
    if len(acts) > 1:
        raise SystemExit(f"{' and '.join(acts)} are different acts: run one, then the other")
    if args.all and args.show is None and args.bless is None:
        raise SystemExit("--all covers pending pairs and needs --show or --bless")

    root = corpus_mod.find_root()
    if args.show is not None:
        if args.all and args.show:
            raise SystemExit("--show takes explicit ids or --all, not both")
        if not args.all and not [i for i in args.show if i]:
            raise SystemExit("--show needs a requirement id, or --all for every pending pair")
        return _show(root, args.show, args.all)
    if args.where is not None:
        if not [i for i in args.where if i]:
            raise SystemExit("--where needs a requirement id")
        return _where(root, args.where)
    if args.bless is not None:
        if args.all and args.bless:
            raise SystemExit("--bless takes explicit ids or --all, not both")
        if not args.bless and not args.all:
            raise SystemExit("--bless needs an id, or --all to record every pending pair")
        return _bless(root, args.bless, args.all)
    return _list(root)

