# SPDX-License-Identifier: Apache-2.0
"""ring: check the generated ring-contract Gallina artifact against its owners and profile (K-89, K-99).

- **K-89**: Re-runs [vos/ring.py](../ring.py#emit) over
  [interfaces/ring-reference.json](../../../interfaces/ring-reference.json) and the
  governing register entries (`R-12-093`, `R-12-094`, etc.) and compares the result
  against the tracked [proofs/RingContract.v](../../../proofs/RingContract.v). Report-only
  (`run.py ring emit` regenerates the artifact).
- **K-99**: Checks the wire-encoding definitions emitted by [vos/ring.py](../ring.py)
  against [docs/languages/idl-profile.md](../../../docs/languages/idl-profile.md):
  - `disc_width` against the byte-width ladder in `IDL-023`,
  - `descriptor_bytes` terms against the member list and §4.2 `WF-*` rows in `IDL-053`
    (in both directions), and
  - `buffer_ref_bytes` terms against the members listed in §4.2's `WF-11` row.
"""

import re
from typing import TYPE_CHECKING

from vos import figures, report
from vos import ring as emitter

if TYPE_CHECKING:
    from . import Context

HEADING = "=== ring: the generated interface artifact against its owners ==="

REPAIR = "run.py ring emit"

PROFILE = "docs/languages/idl-profile.md"

LADDER_ENTRY = "IDL-023"
DESCRIPTOR_ENTRY = "IDL-053"
BUFFER_ROW = "WF-11"

# The rungs, in the entry's own words, and the ceiling the criterion restates. Both are
# anchored on the sentence rather than on a number: a reworded entry is a finding here
# and never a reading that quietly stopped happening.
_RUNGS_RE = re.compile(r"the smallest of ([a-z]+(?:, [a-z]+)*,? or [a-z]+) bytes")
_CEILING_RE = re.compile(r"its ([a-z]+)-byte ceiling")

# A row of §4.2, by the id in its first cell.
_WF_ROW_RE = re.compile(r"(?m)^\| `(WF-\d+)` \|(.*)$")

# A row id a profile sentence names.
_WF_CITED_RE = re.compile(r"`(WF-\d+)`")

# The descriptor's members: the term the emitter spends on each, the words IDL-053
# spells that member with, and the §4.2 row that entry names for it. Held in both
# directions against the entry's own sentence, so a member added there with a row of its
# own is a finding rather than a member this table happens not to carry.
_DESCRIPTOR: tuple[tuple[str, str, str], ...] = (
    ("tag_width", "the operation tag", "WF-7"),
    ("enc_request_id_bytes", "the request identifier", "WF-1"),
    ("op_scalar_bytes", "the operation-specific scalars", "WF-1"),
    ("buffer_ref_bytes", "each buffer reference", "WF-11"),
    ("deadline_width", "the deadline", "WF-8"),
    ("enc_flag_set_bytes", "the flag set", "WF-10"),
)

# The buffer reference's members: the declared encoding width the emitter spends on each,
# and the words `WF-11`'s own row spells it with.
_BUFFER_REF: tuple[tuple[str, str], ...] = (
    ("enc_session_index_bytes", "session-table index"),
    ("enc_offset_bytes", "offset"),
    ("enc_length_bytes", "length"),
    ("enc_direction_bytes", "direction"),
    ("enc_content_type_bytes", "content type"),
)


def _entry_re(ident: str) -> re.Pattern[str]:
    """One entry of the profile, from its bold id to the blank line ending its block.

    The criterion and trace lines are read with the requirement rather than dropped,
    because IDL-023 states its rungs in the requirement and its ceiling in the
    criterion, and both are this rule's.
    """
    return re.compile(rf"(?s)\*\*{ident}\*\*[^*].*?(?=\n\n)")


def _definition(text: str, name: str) -> str | None:
    """A Gallina definition's body, whitespace-normalized, or None if it is not there.

    The terminator is a period at end of line, which the `Nat.leb` inside a body is
    not, so a definition spanning several lines comes back whole.
    """
    hit = re.search(rf"(?ms)^Definition\s+{re.escape(name)}\b[^\n]*?:=(.*?)\.$", text)
    return " ".join(hit.group(1).split()) if hit else None


def run(ctx: Context) -> None:
    reporter = ctx.reporter
    reporter.line(HEADING)

    findings: list[str] = []
    owners = 0
    try:
        wanted = emitter.emit(ctx.root, register=ctx.requirements)
        owners = len(emitter.OWNED_ENTRIES)
    except emitter.RingError as exc:
        findings.append(f"{emitter.ARTIFACT} cannot be emitted: {exc}")
        wanted = None
    # The emitter's own refusal is above; this is the same fact arriving as any other
    # exception, which is what an owner shaped in a way no guard names looks like from
    # here. Both are this rule's finding, because a checker that dies on one owner
    # decides nothing about the rest of the run.
    except Exception as exc:
        findings.append(f"{emitter.ARTIFACT} cannot be emitted: the emitter raised "
                        f"{type(exc).__name__}: {exc}, so an owner no longer carries "
                        f"what it reads out of it in a shape any guard names")
        wanted = None

    if wanted is not None:
        if emitter.ARTIFACT not in ctx.corpus.indexed:
            findings.append(
                f"{emitter.ARTIFACT} is generated by `{REPAIR}` and the git index does "
                f"not carry it, so nothing this checker decides about it means anything")
        else:
            path = ctx.root / emitter.ARTIFACT
            got = path.read_bytes() if path.is_file() else None
            if got is None:
                findings.append(f"{emitter.ARTIFACT} is in the index and not in the "
                                f"working tree, so there is no artifact here to read")
            elif (difference := report.byte_difference(wanted.encode("utf-8"), got)) is not None:
                _, line = difference
                findings.append(
                    f"{emitter.ARTIFACT}:{line} is not what "
                    f"`{REPAIR}` writes from {emitter.DECLARATION} and the register; "
                    f"either an owner moved and the artifact was not regenerated, or "
                    f"the artifact was edited by hand")

    reporter.report("K-89", "generated interface artifact(s) adrift from an owner:", findings,
                    f"{emitter.ARTIFACT} is what `{REPAIR}` writes from "
                    f"{emitter.DECLARATION} and the {owners} register entries it reads")
    _encoding(ctx, wanted)
    reporter.line()


def _ladder(entry: str, emitted: str, findings: list[str]) -> None:
    """K-99's first reading: the emitter's width rule is the ladder IDL-023 states.

    The ladder is recomputed from the rungs rather than compared against a second copy
    of it, which is what makes a rung added to the profile a finding at the edit that
    adds it: a rung of `k` bytes holds every case count up to `2 ** (8 * k)`, the rungs
    below the top take an arm apiece, and the top rung is the ceiling and takes the
    `else`. The word-to-figure map is built from `figures.words`, so the spelling this
    reads is the one every other count word in this repository is written in.
    """
    numeral = {figures.words(n): n for n in range(1, 17)}
    # Every statement of the ladder and not the first, because that entry states it
    # twice, once of a length or count and once of a discriminant, and the second is the
    # one the emitter's `disc_width` implements. A rule reading one of them would leave
    # the other free to move with every gate green, which is the drift this rule exists
    # for arriving inside its own subject.
    said = _RUNGS_RE.findall(entry)
    if not said:
        findings.append(f"{PROFILE}'s {LADDER_ENTRY} no longer states its rungs as the "
                        "smallest of a list of byte widths, so the ladder the emitter "
                        "writes is held against nothing")
        return
    if len(set(said)) != 1:
        findings.append(f"{PROFILE}'s {LADDER_ENTRY} states "
                        f"{len(set(said))} different ladders, "
                        + " and ".join(f"'{one}'" for one in sorted(set(said)))
                        + "; a length form is one form, so the widths and the "
                        "discriminants climb one ladder or the entry disagrees with "
                        "itself")
        return

    words = [word.strip() for word in said[0].replace(", or ", ", ")
             .replace(" or ", ", ").split(",") if word.strip()]
    rungs = [numeral[word] for word in words if word in numeral]
    if len(rungs) != len(words) or len(rungs) < 2 or rungs != sorted(set(rungs)):
        findings.append(f"{PROFILE}'s {LADDER_ENTRY} states its rungs as "
                        f"'{said[0]}', which is not two or more ascending byte "
                        "widths this rule can read as a ladder")
        return

    ceiling = _CEILING_RE.search(entry)
    if ceiling is None:
        findings.append(f"{PROFILE}'s {LADDER_ENTRY} no longer restates its ceiling as "
                        "an n-byte ceiling, so the top of the ladder is stated once")
    elif ceiling.group(1) != figures.words(rungs[-1]):
        findings.append(f"{PROFILE}'s {LADDER_ENTRY} restates its ceiling as "
                        f"{ceiling.group(1)}-byte over a ladder whose top rung is "
                        f"{rungs[-1]}")

    want = "".join(f"if Nat.leb cases {2 ** (8 * rung)} then {rung} else "
                   for rung in rungs[:-1]) + str(rungs[-1])
    got = _definition(emitted, "disc_width")
    if got is None:
        findings.append(f"{emitter.ARTIFACT} states no disc_width in a form this rule "
                        f"reads, so {LADDER_ENTRY}'s ladder is held against nothing")
    elif got != want:
        findings.append(f"{emitter.ARTIFACT}'s disc_width is `{got}` where "
                        f"{LADDER_ENTRY}'s rungs give `{want}`; the profile owns the "
                        "ladder and the emitter implements it, so the repair is the "
                        "emitter's")


def _members(profile: str, emitted: str, findings: list[str]) -> None:
    """K-99's second and third readings: the encoded sizes against the rows placing them.

    Two pairings and they are not symmetrical, because their owners are not. IDL-053
    names its members *and* the row encoding each, so its row set is read in both
    directions and a member added there is a finding. `WF-11`'s row is one sentence
    naming what a data-plane resource reference carries, so what is held is that the
    emitter spends a declared width on each thing that sentence names.
    """
    rows = dict(_WF_ROW_RE.findall(profile))
    if not rows:
        findings.append(f"{PROFILE}'s §4.2 yields no row table this rule can read, so "
                        "no encoded size is held against a row at all")

    entry = _entry_re(DESCRIPTOR_ENTRY).search(profile)
    body = _definition(emitted, "descriptor_bytes")
    if entry is None:
        findings.append(f"{PROFILE} carries no {DESCRIPTOR_ENTRY} in a form this rule "
                        "reads, so the descriptor's members are held against nothing")
    elif body is None:
        findings.append(f"{emitter.ARTIFACT} states no descriptor_bytes in a form this "
                        "rule reads")
    else:
        said = entry.group(0)
        for term, member, row in _DESCRIPTOR:
            if term not in body:
                findings.append(f"{emitter.ARTIFACT}'s descriptor_bytes spends nothing "
                                f"on `{term}`, where {DESCRIPTOR_ENTRY} carries "
                                f"{member}")
            if member not in said:
                findings.append(f"{DESCRIPTOR_ENTRY} no longer carries {member}, which "
                                f"{emitter.ARTIFACT}'s descriptor_bytes encodes")
            if row not in said:
                findings.append(f"{DESCRIPTOR_ENTRY} no longer names `{row}` for "
                                f"{member}")
            elif rows and row not in rows:
                findings.append(f"{DESCRIPTOR_ENTRY} encodes {member} by `{row}`, which "
                                "§4.2 carries no row for")
        claimed = {row for _, _, row in _DESCRIPTOR}
        findings += [f"{DESCRIPTOR_ENTRY} names `{row}` and no member "
                     f"{emitter.ARTIFACT}'s descriptor_bytes encodes is placed by it"
                     for row in sorted(set(_WF_CITED_RE.findall(said)) - claimed)]

    body = _definition(emitted, "buffer_ref_bytes")
    row_text = rows.get(BUFFER_ROW)
    if row_text is None:
        if rows:
            findings.append(f"{PROFILE}'s §4.2 carries no `{BUFFER_ROW}` row, which is "
                            f"what {emitter.ARTIFACT}'s buffer_ref_bytes encodes")
    elif body is None:
        findings.append(f"{emitter.ARTIFACT} states no buffer_ref_bytes in a form this "
                        "rule reads")
    else:
        for term, member in _BUFFER_REF:
            if term not in body:
                findings.append(f"{emitter.ARTIFACT}'s buffer_ref_bytes spends nothing "
                                f"on `{term}`, where `{BUFFER_ROW}` carries the "
                                f"{member}")
            if member not in row_text:
                findings.append(f"§4.2's `{BUFFER_ROW}` row no longer carries the "
                                f"{member}, which {emitter.ARTIFACT}'s buffer_ref_bytes "
                                "spends a declared width on")


def _encoding(ctx: Context, emitted: str | None) -> None:
    """K-99: what the emitter states about the wire encoding, against §4 that states it.

    The emitted text is the run's own, so the artifact this reads is the one K-89 has
    just held against its owners rather than a second emission or a file on disk. An
    emitter that did not run is this rule's own fail-closed finding, named as such: K-89
    says why, and a green line here would claim agreement with §4.2 over nothing.
    """
    reporter = ctx.reporter
    findings: list[str] = []
    profile = ctx.text(PROFILE)

    if emitted is None:
        findings.append(f"{emitter.ARTIFACT} was not emitted at this gate, which K-89 "
                        "names, so nothing the emitter states about the encoding was "
                        "held against §4.2")
    if not profile:
        findings.append(f"{PROFILE} is not in the repository, so the rows the emitter "
                        "implements are held against nothing")

    if emitted is not None and profile:
        entry = _entry_re(LADDER_ENTRY).search(profile)
        if entry is None:
            findings.append(f"{PROFILE} carries no {LADDER_ENTRY} in a form this rule "
                            "reads, so the width ladder is held against nothing")
        else:
            _ladder(entry.group(0), emitted, findings)
        _members(profile, emitted, findings)

    reporter.report("K-99", "statement(s) of the wire encoding the emitter and the profile "
                    "disagree on:", findings,
                    f"{emitter.ARTIFACT}'s width ladder is the one {LADDER_ENTRY}'s rungs "
                    f"give, and its two encoded sizes spend one declared width on each of "
                    f"{DESCRIPTOR_ENTRY}'s {len(_DESCRIPTOR)} descriptor members and each of "
                    f"`{BUFFER_ROW}`'s {len(_BUFFER_REF)}")
