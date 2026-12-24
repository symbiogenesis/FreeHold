# SPDX-License-Identifier: Apache-2.0
"""Check facts co-stated across multiple requirement/prose sites (`K-68`).

While `K-61` checks each requirement entry against the prose bookmark its `Trace:`
cites, `K-68` checks facts stated across *multiple* entries or documents (`COSTATED`).
Each entry in `COSTATED` lists `(site, expected_literal)` pairs; if any site stops
carrying its literal, `K-68` reports the moved site alongside its sibling sites so they
can be updated together. `K-68` is never auto-repaired.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import Context

HEADING = "=== costated: every fact stated across pairs, at each site stating it ==="

SPEC = "docs/spec.md"
REGISTER = "docs/requirements-register.md"
CHECKLIST = "PLAN.md"
INSPIRATIONS = "docs/background/inspirations.md"

# `(fact_description, [(site_req_id_or_doc_path, expected_literal), ...])`.
COSTATED: list[tuple[str, list[tuple[str, str]]]] = [
    ("the sub-compartmentalization population", [
        ("R-14-007", "parsing attacker-controlled input, and any third-party library "
                     "handed capabilities beyond pure compute"),
        (SPEC, "parses attacker-controlled input or is handed authority beyond pure "
               "compute"),
    ]),
    ("the goal-ordering axiom", [
        ("R-01-006", "pessimism is free by axiom"),
        (SPEC, "performance is subordinate to security"),
        (SPEC, "the pessimism is free by axiom"),
    ]),
    ("the legacy radio generations' absence", [
        ("R-15-129", "5G and 6G only"),
        ("R-15-129", "cannot be received at all"),
        (SPEC, "The silicon omits 2G/3G/4G"),
    ]),
    ("the foreign-computer exception count", [
        ("R-12-045", "the one tolerated foreign computer"),
        ("R-04-011", "the exception count is one"),
        (SPEC, "The single tolerated exception is the eUICC"),
    ]),
    # three spellings coexist on purpose: the owner's "wired data port", the threat
    # model's "USB data lanes", and R-15-150's "USB-data"; a normalizer that "fixes"
    # them apart is exactly the edit this row reports
    ("the sealed-cutoff device trio", [
        ("R-15-145", "the microphone, the radios, and the wired data port"),
        ("R-15-150", "The microphone, radio, and USB-data cutoffs"),
        (SPEC, "The microphone, radios and USB data lanes"),
    ]),
    # the two heads state one relationship: the register's line-3 banner and the
    # banner spec.md opens with; editing either names the other for a joint revisit
    ("the precedence relationship, stated at both documents' heads", [
        (REGISTER, "This register, not the prose, is the artifact"),
        (SPEC, "takes precedence if the two disagree (R-05-152)"),
        (SPEC, "rule K-61 reports the affected pairs and `tools/run.py coread` "
               "records the review"),
    ]),
    ("the admission rule's non-duplication clause, cited by ordinal", [
        ("R-05-132", "(2) duplicates no existing grade or label axis"),
    ]),
    ("the frozen theory's absence (2), cited by ordinal", [
        ("R-05-129", "Absence (2): no type-level computation"),
    ]),
    ("the consent TCB's two proof clauses", [
        ("R-06-017", "exactly two clauses: mint only on witnessed consent, and bound "
                     "the mint to the named object"),
        ("R-08-036", "R-06-017's two clauses are mint-on-witness and "
                     "bound-to-the-named-object"),
    ]),
    # the terminal period encodes the list's tail: a reorder that stops the ninth
    # seam being ninth breaks this literal while every id still resolves
    ("the seam-lemma list's tail, which 'the ninth seam' resolves against", [
        ("R-05-160", "attestation ⋈ capability safety."),
    ]),
    ("the fence.t completeness map's four classes, cited by letter elsewhere", [
        ("R-15-217", "four classes: architectural or context-switched; "
                     "partition-owned; `fence.t`-flushed; or stream-determined "
                     "pipeline state"),
    ]),
    ("the background origin's floor share", [
        ("R-17-005", "one percent of one core"),
        (SPEC, "receives roughly one percent of one core"),
    ]),
    ("the recorded-nondeterminism enumeration", [
        ("R-16-015", "enumerated as exactly four sources"),
        ("R-16-015", "and the physical event stream the sentinel consumes"),
        (SPEC, "(entropy draws, link-layer address draws, counter reads, the "
               "sentinel's physical-event stream)"),
    ]),
    ("the RTL ⊑ Sail ladder's staging", [
        ("R-18-010", "rvfi first, then Sail-generated SystemVerilog plus commercial "
                     "FEV, then Isla-generated obligations, then the Kami/Kôika "
                     "Coq refinement"),
        ("R-01-002a", "the rungs R-18-010 stages split at the unbounded one"),
        (SPEC, "**Kami/Kôika** (Coq) is the closing vehicle"),
        (SPEC, "**riscv-formal/rvfi** (SVA + BMC) is the cheapest bring-up gate"),
        (SPEC, "**Isla** (symbolic Sail) generates the obligations"),
    ]),
    # R-05-022 names two interim anchors. aiT, Binsec/Rel and Cranelift/Crocus's
    # SMT remain reference tools. R-18-020 also states the status of Cranelift.
    ("the interim-anchor books", [
        ("R-05-022", "The two entries (F\\*/Z3 for libcrux/HACL\\*, EasyCrypt's "
                     "Why3/SMT)"),
        ("R-05-022", "aiT, Binsec/Rel and Cranelift/Crocus's SMT are not interim "
                     "anchors and carry no retirement rule"),
        ("R-18-020", "and never an interim anchor under R-05-022"),
        (SPEC, "aiT, Binsec/Rel and Cranelift/Crocus's SMT are on no book at all"),
        (SPEC, "aiT, Binsec/Rel and Cranelift/Crocus's SMT are bring-up gates, "
               "cross-checks and reference material that carry no claim"),
        (SPEC, "never the shipped certifier, an admission path or an interim anchor"),
    ]),
    # R-05-022 names the replacements for both anchors. The crypto sections,
    # R-05-075 and R-18-023 restate those destinations.
    ("the interim destinations", [
        ("R-05-022", "F\\*/Z3's destination is the Gallina ML-KEM and ML-DSA with the "
                     "CompCert C refined against them"),
        ("R-05-022", "EasyCrypt's is the SSProve/FCF reduction R-05-075 requires of "
                     "each scheme"),
        ("R-05-075", "EasyCrypt results are accelerators with SSProve as the stated "
                     "destination"),
        ("R-18-023", "the SSProve/FCF restatement is the trust-base-minimizing "
                     "follow-through"),
        (SPEC, "Its Coq-native destination is the Gallina ML-KEM and ML-DSA authored "
               "against FIPS 203 and FIPS 204, with the CompCert-C refined against them"),
        (SPEC, "with the SSProve/FCF Coq-native statement as the destination"),
    ]),
    ("the WCET tooling disposition", [
        ("R-18-024", "retired as a workstream"),
        ("R-18-025", "never the bound"),
        (SPEC, "the standalone Coq-verified estimator is retired rather than built"),
        (SPEC, "**aiT (AbsInt) stays the unverified commercial cross-check**, never "
               "the axiom"),
    ]),
    ("the capacity-recovery field names", [
        ("R-16-025", "`reclaim_min` and `complete_by`"),
        ("R-18-036", "an action returning less than `reclaim_min`, an action missing "
                     "`complete_by`"),
    ]),
    ("the control-flow-signature protected sequences", [
        ("R-16-008c", "the measured-boot chain's per-stage verify-then-transfer, the "
                      "credential comparison at the RoT gate, and the lifecycle "
                      "transition over one-way fuse state"),
        ("R-16-008e", "instrumentation in three named regions"),
        ("R-16-008f", "The three R-16-008c sequences"),
        ("R-17-058c", "the three R-16-008c sequences"),
        (SPEC, "the three protected sequences carry their detection as a theorem"),
        (SPEC, "The three [§16](#16-reliability) protected sequences"),
    ]),
    ("the admission test's numbered discharges, cited by test ordinal elsewhere", [
        ("R-15-010", "(1) deterministic architectural semantics"),
        ("R-15-010", "(2) data-independent timing"),
        ("R-15-010", "(3) no new hidden shared microarchitectural state"),
        ("R-15-010", "(5) no autonomous behaviour"),
    ]),
    # the disturbance class's one headline, standing in three pairs: the entry that
    # owns it with the prose it is extracted from, the §15 safety inventory's bullet
    # under a neighbouring anchor, and the §17 residual roll-call, which states the
    # residual and cites the headline rather than restating it. A strength claim is
    # what grew back here last, so each site is pinned in its own spelling and the
    # two citing sites are pinned as citations
    ("the disturbance class's headline: deletion rather than tuning", [
        ("R-15-184", "deleting the apparatus rather than tuning it"),
        (SPEC, "the apparatus that answers them is deleted rather than tuned"),
        (SPEC, "deleting the RFM and PRAC apparatus rather than tuning it"),
        ("R-17-058", "only as the per-class residual R-15-184 states"),
        (SPEC, "only as the narrowed per-class residual [§15](#15-hardware-platform) states"),
    ]),
    ("the admissible power mechanisms, cited by ordinal elsewhere", [
        ("R-15-186", "race-to-idle with in-slot gating; static per-partition "
                     "operating points; pre-proved global mode schedules; deep sleep "
                     "as a boot-chain variant; and composition-time gating of "
                     "unallocated SRAM"),
    ]),
    # The one row whose sites are all outside the register and the spec, and it is
    # here for the reason the rest are: the masking obligation's nearest start-from
    # is a fact about the outside world, so it moves without any act of this
    # repository moving it, and it is stated wherever that obligation is priced. The
    # source's checked statement and the missing local connection must stay aligned:
    # a cardinality theorem is not already the required probabilistic composition
    # theorem. The source inventory, plan and rationale state that same limitation.
    ("the masking obligation's nearest start-froms", [
        (CHECKLIST, "Lean arithmetic source proves a cardinality statement"),
        (CHECKLIST, "Its translation to a conditional-probability bound is informal"),
        (CHECKLIST, "prove the cardinality-to-probability connection"),
        (INSPIRATIONS, "Its probability interpretation is informal"),
        ("docs/assurance/proof-reuse/crypto.md",
         "informal translation to a conditional-probability bound"),
    ]),
]


def _site_text(ctx: Context, where: str) -> str:
    """What a site is held against: an entry's own lines, or a document's text."""
    if where.startswith("R-"):
        requirements = ctx.requirements
        parts = [requirements.body.get(where, ""), requirements.accept_text.get(where, "")]
        parts += [lines.get(where, "") for lines in requirements.confers.values()]
        return " ".join(p for p in parts if p)
    return ctx.text(where)


def run(ctx: Context) -> None:
    reporter = ctx.reporter
    reporter.line(HEADING)

    findings: list[str] = []
    sites = 0
    for fact, stated in COSTATED:
        moved: list[str] = []
        for where, literal in stated:
            sites += 1
            if literal not in _site_text(ctx, where):
                moved.append(f"{where} no longer states it as '{literal}'")
        if moved:
            siblings = ", ".join(where for where, _ in stated)
            findings.append(f"{fact}: " + "; ".join(moved) +
                            f" (the sites stating it together: {siblings})")

    reporter.report("K-68", "co-stated fact(s) with a moved site:", findings,
                    f"all {len(COSTATED)} co-stated facts stand at every one of their "
                    f"{sites} sites")
    reporter.line()
