# Reviewing the requirements register

This guide helps independent reviewers familiar with Coq navigate the
[requirements register](../requirements-register.md). The register governs
review. The guide adds no obligations and supplies no evidence of review
(R-05-150a). Qualified reviewers are scarce, and the time needed to bring
new reviewers up to speed remains unpriced.

## 1. Scope of review

Audit the register entry by entry and cite requirement IDs (R-05-150, R-05-152).

- Evaluate obligations from their entries. Look for normative claims missing from the register (R-05-151). [Design rationale](../spec.md)
- Compare derived views with their governing entries. Correct inaccurate views and bring defective requirements to the review gate. [Coverage matrix](coverage-matrix.md) · [Absence contract](../hardware/absence-contract.md)
- Check specification status and premises in the inventory. Check implementation and validation scope at the recorded revision. [Crown-jewel inventory](crown-jewels.md) · [Completion log](../implementation/completion-log.md)

## 2. How to read one entry

The [entry format](../requirements-register.md#how-to-read-this) defines
each line. Four questions help test an entry.

1. Does every acceptance criterion affect the decision? For `IS` entries, is the definition or classification correct?
2. Can you decide the obligation from the entry alone? A missing premise or an untestable clause is a finding.
3. Should this entry declare a refusal or fresh state? `· Fail-closed:` and `· RoT-fresh:` add it to the refusal and freshness sets. K-20 checks that every declared refusal appears in the seam register. K-23 flags candidates that lack a declaration or an explanation.
4. Does the trace name the right specification? Follow the bookmark derived from the ID or the explicit exception. The checker resolves the bookmark. Judge whether the text supports the entry.

## 3. Conventions that can look like errors

Permanent IDs explain gaps, letter suffixes and struck entries. A reference to
another entry's set keeps one definition. For derived figures and sets, check
the source and report a missing generator or a mismatch.
[Register conventions](../requirements-register.md#how-to-read-this)

## 4. Co-read ledger

K-61 flags edits to an entry or its cited prose. `coread --show <id>` displays
both texts. After reading them together, an author can use `coread --bless <id>`
to record agreement for that exact pair. Independent reviewers still judge it.
[Co-read commands](../../tools/README.md#running-them)

## 5. Questions for the reviewer

Look for criteria that check only for a claim, enumerations that assume completeness and proofs against inadequate specifications. Record disagreements or new defects. [Existing critiques](../background/critique.md)

## 6. Review tools and validation evidence

Use `view` to browse entries with their prose, `rtl provenance` for absence bindings and `oracle list` for differential coverage. [Commands](../../tools/README.md#one-entry-point-and-the-commands-under-it) · [Checker rules](../../tools/check-rules.md)

Use the [check schedule](../../tools/README.md#check-scheduling-during-fan-out) for validation and handoff. Read hosted results against the [CI contract](../../tools/ci/README.md).

## 7. Where a finding goes

Cite the affected requirement ID. The [findings register](findings-register.md) indexes project findings by plan owner.

1. Propose a correction for a wrong obligation.
2. Give a case the criterion incorrectly admits or refuses.
3. Record unregistered normative prose as an extraction defect under R-05-153.

For an unbuilt artifact already listed in the [crown-jewel inventory](crown-jewels.md), identify the defect in its obligation or criterion.
