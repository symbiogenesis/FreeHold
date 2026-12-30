# SPDX-License-Identifier: Apache-2.0
"""Validate discharge annotations (K-105) and generate the
[proof ledger](../../generated/proof-ledger.md) from live requirements (K-106).

The ledger depends on the parsed register and proof citations. Keeping it
outside the early generated-artifact group also keeps it in K-81's pin scan.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from vos import proofcites
from vos.report import byte_difference

if TYPE_CHECKING:
    from . import Context

HEADING = "=== ledger: what each proof constant claims, and the ledger that joins it ==="

ARTIFACT = "tools/generated/proof-ledger.md"
GENERATOR = "run.py check --fix"

# A discharge annotation is claimed; a requirement reference without one is cited.
CLAIMED = "claimed"
CITED = "cited"

NONE = "n/a"

# Sort cited rows before annotation positions, which start at zero.
# A requirement/artifact pair has either cited or claimed rows.
CITED_RANK = -1


@dataclass(frozen=True)
class Row:
    """Record a proof claim or a citation without a named constant."""

    requirement: str
    artifact: str
    constant: str
    claims: str

    def rendered(self) -> str:
        return (f"| {self.requirement} | {self.artifact} | {self.constant} "
                f"| {self.claims} |")


PREAMBLE = """\
# The proof ledger

K-106 regenerates this table with `run.py check --fix` from the
[requirements register](../../docs/requirements-register.md) and
[proof sources](../../proofs/). Edit those sources to change the rows.

- **cited** means the artifact mentions a live requirement without naming a
  constant that claims to discharge it. The constant column reads `n/a`.
- **claimed** names the constant whose discharge annotation lists the requirement.
  Reviewers still need to compare the statement with the obligation
  (R-05-150, R-17-016).

Rows follow register order, then artifact path and annotation order. Missing
or retired IDs produce findings outside the table. Requirements with no
citation or claim have no row. This index cannot establish proof coverage
without an independent list of obligations that require formal discharge.

| Requirement | Artifact | Constant | Claims |
| --- | --- | --- | --- |
"""


def order_of(ids: list[str]) -> dict[str, int]:
    """Use each ID's first position for stable sorting even if K-10 reports duplicates."""
    place: dict[str, int] = {}
    for ident in ids:
        place.setdefault(ident, len(place))
    return place


def rows(place: dict[str, int], cites: dict[str, set[str]],
         claimed: dict[str, list[proofcites.Claim]]) -> list[Row]:
    """Join live requirements with citations and claims in register order.

    K-103 and K-105 report unknown IDs. A claim replaces the citation-only
    row for the same requirement and artifact.
    """
    keyed: list[tuple[tuple[int, str, int], Row]] = []
    for artifact in set(cites) | set(claimed):
        by_id: dict[str, set[tuple[int, str]]] = {}
        for order, (name, listed) in enumerate(claimed.get(artifact, [])):
            for ident in listed:
                by_id.setdefault(ident, set()).add((order, name))
        for ident in set(cites.get(artifact, set())) | set(by_id):
            if ident not in place:
                continue
            found = sorted(by_id.get(ident, set()))
            if not found:
                keyed.append(((place[ident], artifact, CITED_RANK),
                              Row(ident, artifact, NONE, CITED)))
                continue
            keyed += [((place[ident], artifact, order),
                       Row(ident, artifact, name, CLAIMED)) for order, name in found]
    return [row for _, row in sorted(keyed, key=lambda pair: pair[0])]


def emit(joined: list[Row]) -> str:
    """Render the rows already computed for the verdict."""
    return PREAMBLE + "".join(f"{row.rendered()}\n" for row in joined)


def run(ctx: Context) -> None:
    reporter, requirements = ctx.reporter, ctx.requirements
    reporter.line(HEADING)

    rels = [rel for rel in ctx.corpus.tracked if proofcites.is_source(rel)]
    pairs, _ = proofcites.read(ctx.root, rels)
    claimed, findings = proofcites.claims(pairs)
    cites = {rel: set(ctx.proof_reading.ids(text)) for rel, text in pairs}

    if len(pairs) < len(rels):
        # K-103 reports per-file errors. Report incomplete coverage here.
        findings.append(f"{len(rels) - len(pairs)} of the {len(rels)} proof artifacts "
                        "the index carries could not be read here, so what their "
                        "constants claim is undecided")
    if not requirements.id_set:
        findings.append("the register yields no live requirement at all, so every "
                        "discharge claim would be held against an empty set")

    total = 0
    for rel in sorted(claimed):
        for name, listed in claimed[rel]:
            total += 1
            findings += [f"{rel}: `{name}` claims to discharge {ident}, which names no "
                         "live requirement: the register declares no such entry, or has "
                         "struck it" for ident in listed if ident not in requirements.id_set]

    reporter.report("K-105", "discharge annotation(s) that do not decide what they claim:",
                    findings,
                    f"all {total} discharge annotations the {len(pairs)} proof artifacts "
                    "carry are well formed, sit above a statement, and name only live "
                    "requirements; whether each theorem states the obligation it claims is "
                    "the review gate's")

    _ledger(ctx, order_of(requirements.ids), cites, claimed)
    reporter.line()


def _ledger(ctx: Context, place: dict[str, int], cites: dict[str, set[str]],
            claimed: dict[str, list[proofcites.Claim]]) -> None:
    """Check the complete generated ledger and queue any requested repair."""
    reporter = ctx.reporter
    findings: list[str] = []
    joined = rows(place, cites, claimed)
    if not joined:
        findings.append("the register and the shipped proofs join at no pair at all, so "
                        f"{ARTIFACT} would be a table with no row and this rule would "
                        "hold a generated file against nothing")

    if ARTIFACT not in ctx.corpus:
        findings.append(f"{ARTIFACT} is generated by `{GENERATOR}` and this checkout "
                        "does not carry it as a tracked document, so nothing this "
                        "checker decides about it means anything")
    else:
        expected = emit(joined)
        # Include repairs queued earlier in this run, before they reach disk.
        held = ctx.text(ARTIFACT).encode("utf-8")
        if (difference := byte_difference(expected.encode("utf-8"), held)) is not None:
            _, line = difference
            findings.append(
                f"{ARTIFACT} is generated by `{GENERATOR}` and the working tree differs "
                f"from what its generator writes at line {line}: "
                "a generated artifact is not edited by hand")
            if ctx.fix:
                ctx.fixed[ARTIFACT] = expected
                reporter.line(f"fixed: {ARTIFACT} rewritten by its generator, "
                              f"{len(joined)} ledger row(s)")

    claims = sum(1 for row in joined if row.claims == CLAIMED)
    reporter.report("K-106", "generated proof ledger that is not the join it states:",
                    findings,
                    f"{ARTIFACT} is the {len(joined)} pairs the register and the {len(cites)} "
                    f"proof artifacts join at, {claims} of them claimed by a constant and the "
                    "rest cited, in the register's own order")
