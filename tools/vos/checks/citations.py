# SPDX-License-Identifier: Apache-2.0
"""Resolve authored proof citations (K-103) and validate generated regions (K-108).

Generated references must never select their own membership. The probes
exercise this exclusion even if no source currently has a derived region.
[Header generation](headers.py#run) checks the final bytes after repairs.
"""

import re
from typing import TYPE_CHECKING

from vos import proofcites
from vos.register import REGISTER, REQ_ID_PATTERN

if TYPE_CHECKING:
    from vos.register import Register

    from . import Context

HEADING = "=== citations: what the proof artifacts cite, against the register ==="

MODULE = "tools/vos/proofcites.py"

# `(rel_path, raw_text, derived_regions)` parsed once per file in `run()`.
type Artifact = tuple[str, str, proofcites.Derived]

# Vernacular keywords forbidden inside derived regions (`K-108`).
_COMMANDS = ("Require", "Import", "Export", "Axiom", "Parameter", "Hypothesis",
             "Ltac", "Notation")
_STANDALONE = ("Proof", "Qed", "Defined", "Admitted")
_VERNACULAR_RE = re.compile(
    rf"^\s*(?:{proofcites.MODIFIERS}"
    rf"(?:{'|'.join((*proofcites.DEFINERS, *_COMMANDS))})\s+[\w'(]"
    rf"|(?:{'|'.join(_STANDALONE)})\s*\.)")

_MANIFEST_RE = re.compile(
    rf"\s*Owner: {re.escape(REGISTER)}\r?\n"
    rf"[ \t]+Requirements: {REQ_ID_PATTERN}(?:[ \t\r\n]+{REQ_ID_PATTERN})*\r?\n"
    r"[ \t]+SHA256: [0-9a-f]{64}\s*\Z")


def _manifest(body: str) -> bool:
    """Recognize an attempted manifest, including one with missing or broken fields."""
    return any(line.lstrip().startswith(("Owner:", "Requirements:", "SHA256:"))
               for line in body.splitlines())

# Synthetic requirement IDs used only by `_probe()` to test derived-region exclusion.
_OUTSIDE = "R-99-001"
_INSIDE = "R-99-002"


def run(ctx: Context) -> None:
    reporter = ctx.reporter
    reporter.line(HEADING)

    rels = [rel for rel in ctx.corpus.tracked if proofcites.is_source(rel)]
    # An artifact this run could not open is handed to both rules, because neither can
    # decide about a file it has no bytes of; the empty index is spelled at each rule
    # instead, in the terms that rule reads, since what is missing there is not the same
    # thing twice.
    pairs, faults = proofcites.read(ctx.root, rels)
    read = [(rel, text, ctx.proof_reading.region(text)) for rel, text in pairs]

    _cited(ctx, rels, read, faults)
    _regions(ctx, rels, read, faults)
    reporter.line()


def _absent(what: str) -> list[str]:
    """The finding an index carrying no proof artifact at all is, in a rule's own terms."""
    return [f"the git index carries no {proofcites.SUFFIX} file under "
            f"{proofcites.PROOFS}/, so there is no proof artifact for this rule to "
            f"{what}"]


def _cited(ctx: Context, rels: list[str], read: list[Artifact],
           faults: list[str]) -> None:
    """K-103: every citation a shipped proof artifact makes names a live requirement."""
    reporter, requirements = ctx.reporter, ctx.requirements
    findings = list(faults) if rels else _absent("read a citation out of") + faults

    total = 0
    distinct: set[str] = set()
    for rel, text, _region in read:
        cited = ctx.proof_reading.ids(text)
        total += len(cited)
        distinct |= set(cited)
        findings += [f"{rel} cites {ident}, which names no live requirement: the "
                     "register declares no such entry, or has struck it"
                     for ident in sorted(set(cited)) if ident not in requirements.id_set]

    if rels and not total:
        findings.append(f"the {len(read)} proof artifacts make no requirement citation "
                        "at all, so this rule would agree with every one of no citations")

    reporter.report("K-103", "proof citation(s) naming no live requirement:", findings,
                    f"all {total} requirement citations the {len(read)} proof artifacts "
                    f"make, {len(distinct)} of them distinct, name a live requirement of the "
                    "register")


def _transcribable(requirements: Register, cited: set[str]) -> set[str]:
    """IDs permitted in legacy normative transcriptions, excluding criteria."""
    named = set(cited)
    for ident in cited:
        body = requirements.body.get(ident)
        if bool(body):
            named |= set(proofcites.ids(body))
    return named


def _content(rel: str, text: str, span: tuple[int, int]) -> list[str]:
    """Permit a compact reference manifest or a legacy normative transcription.

    A blank line is admitted, a line naming a requirement is a transcribed entry line,
    and an indented line under one is its continuation, which is how a long normative
    line arrives inside a header wrapped. Anything else is prose a regeneration would
    delete or code it would delete, and the two are told apart because the finding a
    reader gets should say which of the two it is looking at.
    """
    body = text[span[0]:span[1]]
    if _manifest(body):
        if _MANIFEST_RE.fullmatch(body):
            return []
        return [f"{rel}:{proofcites.line_at(text, span[0])} has a malformed reference "
                "manifest; only its register Owner, Requirements IDs and SHA256 "
                "fields are permitted"]
    found: list[str] = []
    entry = False
    for n, line in enumerate(text[span[0]:span[1]].splitlines(),
                             start=proofcites.line_at(text, span[0])):
        if not line.strip():
            continue
        if _VERNACULAR_RE.match(line):
            found.append(f"{rel}:{n} opens a vernacular inside a derived region, which "
                         "is either the region swallowing the file it sits in or a "
                         "definition the next regeneration would delete")
            continue
        if proofcites.ids(line):
            entry = True
            continue
        if not (entry and line[:1].isspace()):
            found.append(f"{rel}:{n} is inside a derived region and names no "
                         "requirement, so it is neither a transcribed entry line nor "
                         "the continuation of one")
    return found


def _probe() -> tuple[int, list[str]]:
    """The exclusion held against its own contract, which is this rule's floor.

    A tree with no regions still tests the shared parse against texts composed from
    the module's delimiters. Four readings, because the
    exclusion can fail in four directions and only one of them is the obvious one: it
    can stop excluding, it can over-reach past a region, it can reach text no delimiter
    marks, and it can swallow an imbalance instead of reporting it.
    """
    plain = f"an artifact citing {_OUTSIDE} and {_INSIDE}\n"
    region = (f"an artifact citing {_OUTSIDE}\n{proofcites.DERIVED_BEGIN}\n"
              f"**{_INSIDE}** MUST be transcribed here.\n{proofcites.DERIVED_END}\n")
    unclosed = (f"an artifact citing {_OUTSIDE}\n{proofcites.DERIVED_BEGIN}\n"
                f"**{_INSIDE}** MUST be transcribed here.\n")

    readings: list[tuple[str, bool]] = [
        ("text no delimiter marks is read whole",
         proofcites.ids(plain) == [_OUTSIDE, _INSIDE]),
        ("what a region carries is held out of the citation reading",
         proofcites.ids(region) == [_OUTSIDE]),
        ("a well-formed region is one span and no fault",
         len(proofcites.derived(region).spans) == 1
         and not proofcites.derived(region).faults),
        ("an unclosed region is a fault and excludes nothing",
         bool(proofcites.derived(unclosed).faults)
         and proofcites.ids(unclosed) == [_OUTSIDE, _INSIDE]),
    ]
    return len(readings), [f"{MODULE} no longer holds that {what}, so the exclusion "
                           "this rule guards has moved under it"
                           for what, held in readings if not held]


def _regions(ctx: Context, rels: list[str], read: list[Artifact],
             faults: list[str]) -> None:
    """K-108: a derived region references what its artifact already cites.

    Fail-closed where K-103 is: an index carrying no artifact leaves this rule nothing
    to read a region out of, and an artifact whose bytes this run could not get is one
    whose regions are undecided rather than absent. Floored on the probe rather than on
    a member count, so a tree with no derived region at all still decides that the
    exclusion excludes, which is the property that stops it widening while nobody looks.
    """
    reporter, requirements = ctx.reporter, ctx.requirements
    findings = list(faults) if rels else _absent("read a derived region out of") + faults

    probes, moved = _probe()
    findings += moved

    regions = lines = 0
    for rel, text, region in read:
        findings += [f"{rel}: {fault}" for fault in region.faults]
        if not region.spans:
            continue
        cited = set(ctx.proof_reading.ids(text))
        for span in region.spans:
            allowed = cited if _manifest(text[span[0]:span[1]]) else _transcribable(requirements, cited)
            regions += 1
            lines += sum(1 for line in text[span[0]:span[1]].splitlines() if line.strip())
            findings += _content(rel, text, span)
            findings += [
                f"{rel} names {ident} inside a derived region beyond its permitted "
                "authored citations or legacy transcriptions, so the region is "
                "holding a citation out of K-103's reading"
                for ident in sorted(set(proofcites.cited_within(text, span)))
                if ident not in allowed]

    reporter.report("K-108", "derived region(s) the citation exclusion cannot be held to:",
                    findings,
                    f"the {len(read)} proof artifacts' derived-region delimiters balance, "
                    f"the {lines} lines their {regions} regions carry reference only "
                    f"permitted entries, and the exclusion holding a region out "
                    f"of K-103's reading answers at each of its {probes} probes")
