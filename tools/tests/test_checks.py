# SPDX-License-Identifier: Apache-2.0
"""Single check groups over fixture corpora, at Context altitude.

Each case builds a Context by hand over a sandbox tree and runs one group's
`run(ctx)`, asserting on that group's lines and on `ctx.fixed` alone: a small
fixture cannot satisfy every rule the checker carries at once, so other rules'
findings are tolerated rather than fought, and the count is left out of this
sentence rather than hand-copied into it. What is pinned here is the wave the
selftest's single-defect mutants cannot reach: a `--fix` whose only edit is
refused writes nothing, a repair reaches its fixpoint in one application, a
truncated table row is a finding rather than a crash, an overgrown quantity is a
finding rather than a stopped run, and K-75 decides the one floor site its single
mutant does not seed.
"""

import gzip
import json
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import corpus as corpus_mod
from vos import device_regs, findings, rtl_width, sailbundle, workorder
from vos.checks import Context, bindings, compounds, counts, estimates, generated, meta, pins
from vos.register import read_artifacts, read_register
from vos.report import Reporter

# Each case builds its own sandbox trees and patches only inside a `with`, so the cases
# share no state, and a sharded run spreads them over every shard (vos/cli/test.py).
INDEPENDENT_CASES = True

# enough register for read_register to parse; the groups under test never read it
_REGISTER_MIN = "# Register\n\n## §1\n\n**R-01-001** MUST x.\n· Trace: t\n"

PLAN = estimates.PLAN


def _work_files(plan: str, m8a: tuple[str, ...] = (),
                m8b: tuple[str, ...] = ()) -> dict[str, str]:
    items, _, _ = estimates._parse(plan)
    assigned = set(m8a + m8b)
    owner = {
        "version": 1,
        "buckets": {"m8a": list(m8a), "m8b": list(m8b), "committed": [],
                    "conditional": [], "option": [i.label for i in items if not i.done
                        and estimates._head(i.label) not in assigned]},
        "dispatch": [{"item": key, "start": [],
                      "artifacts": ["docs/requirements-register.md"], "unmet": [], "join": []}
                     for key in m8a],
        "unpriced": ["docs/requirements-register.md"],
    }
    return {"docs/requirements-register.md": _REGISTER_MIN, PLAN: plan,
            workorder.SCHEMA: (TOOLS.parent / workorder.SCHEMA).read_text(encoding="utf-8"),
            workorder.OWNER: json.dumps(owner)}


def _context(root: Path, fix: bool = False) -> Context:
    corpus = corpus_mod.load(root)
    requirements = read_register(corpus)
    artifacts = read_artifacts(corpus)
    return Context(root=root, corpus=corpus, requirements=requirements,
                   artifacts=artifacts, reporter=Reporter(), fix=fix)


def _findings_under(ctx: Context, rule: str) -> list[str]:
    """The indented findings under one rule's FAIL line."""
    out: list[str] = []
    collecting = False
    for line in ctx.reporter.out:
        if line.startswith(f"FAIL {rule}:"):
            collecting = True
        elif collecting and line.startswith("       "):
            out.append(line.strip())
        elif collecting:
            break
    return out


def _estimates_refused_edit_writes_nothing() -> None:
    # two identical stale item lines: each edit matches two sites, so both are
    # refused as unrewritable, and a refusal must leave nothing to flush, or
    # --fix writes a byte-identical file and reports a rewrite on every run
    plan = ("# Plan\n\n"
            "* [ ] **A** · 3 h, range 2–4 · 100.0%\n"
            "* [ ] **A** · 3 h, range 2–4 · 100.0%\n\n"
            "**S subtotal:** 6 h · 100% · open range 4–8 h.\n")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       PLAN: plan}) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        ensure(ctx.fixed == {},
               f"a refused edit staged a write anyway: {list(ctx.fixed)!r}")
        ensure("not unique enough to rewrite"
               in " ".join(_findings_under(ctx, "K-36")),
               f"the refusal is K-36's finding: {ctx.reporter.out!r}")
        ensure(not any(line.startswith("fixed:") for line in ctx.reporter.out),
               "nothing was rewritten, so nothing may report as fixed")


def _estimates_repair_reaches_fixpoint() -> None:
    # one legacy share: the first --fix removes it, and a second --fix over the
    # repaired text computes the same cells and stages nothing, which is the
    # one-application fixpoint the ground rules ask every mutating path to prove
    plan = ("# Plan\n\n"
            "* [ ] **A** · 3 h, range 2–4 · 99.0%\n\n"
            "**S subtotal:** 3 h · 100% · open range 2–4 h.\n")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       PLAN: plan}) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        ensure(list(ctx.fixed) == [PLAN], f"the stale cell repairs: {list(ctx.fixed)!r}")
        repaired = ctx.fixed[PLAN]
        ensure("· 3 h, range 2–4\n" in repaired,
               f"the obsolete share is removed: {repaired!r}")
        ensure(any(line.startswith("fixed: A:") for line in ctx.reporter.out),
               f"the rewrite reports itself: {ctx.reporter.out!r}")

    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       PLAN: repaired}) as root:
        again = _context(root, fix=True)
        estimates.run(again)
        ensure(again.fixed == {},
               f"the second --fix must stage nothing: {list(again.fixed)!r}")
        ensure(not any(line.startswith("fixed:") for line in again.reporter.out),
               f"and report no rewrite: {again.reporter.out!r}")


def _estimate_summary() -> str:
    values = {key: "999–999" if "range" in key else "999"
              for key in estimates.SUMMARY_FIELDS}
    return (estimates.SUMMARY_START + "\n" + estimates._summary_table(values)
            + "\n" + estimates.SUMMARY_END + "\n\n")


def _nested_estimates_use_explicit_leaves() -> None:
    plan = ("# Plan\n\n" + _estimate_summary() +
            "* [ ] **M1.2 · Backend**\n"
            "  * [ ] **M1.2g · Carrier**\n"
            "    * [ ] **M1.2g-i · Memory** · 1.5 h, range 1–2 · 0.0% · X\n"
            "    * [ ] **M1.2g-ii · Integration** · 7.5 h, range 4–11 · 0.0% · X\n"
            "  * [ ] **M1.2f · Campaign** · 7 h, range 4–10 · 0.0% · X\n"
            "* [ ] **M1.7 · Boot** · 9 h, range 6–12 · 0.0% · I\n"
            "**M1 subtotal:** 25 h · 100% · open range 15–35 h.\n")
    items, _, malformed = estimates._parse(plan)
    ensure(not malformed, f"nested cell-less parents are legal: {malformed}")
    ensure([item.ancestors for item in items] == [
        ("M1.2", "M1.2g"), ("M1.2", "M1.2g"), ("M1.2",), ()],
        "grandchildren retain the outer parent and the next sibling restores it")
    with sandbox_tree(_work_files(plan, ("M1.2g-i", "M1.2g-ii", "M1.2f", "M1.7"))) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        ensure("| Committed M8a open h | 25 |" in ctx.fixed[PLAN]
               and "| Committed M8a open range h | 15–35 |" in ctx.fixed[PLAN],
               "only explicitly listed nested leaves enter the committed effort")


def _retained_estimates_are_scope_not_actuals() -> None:
    plan = ("# Plan\n\n" + _estimate_summary() +
            "* [x] **M1.2b · Accepted** · 6 h retained estimate, actual n/a · 99.0%"
            " · agent-parallel\n"
            "* [ ] **M1.2g · Open** · 9 h, range 5–13 · 60.0% · X\n\n"
            "**M1 subtotal:** 15 h · 100% · 6 h complete · open range 5–13 h.\n\n"
            "#### The agent-parallel series\n\n"
            "| Item | Pool | Estimate |\n| --- | --- | --- |\n"
            "| M1.2b | n/a | n/a |\n")
    with sandbox_tree(_work_files(plan, ("M1.2g",))) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        repaired = ctx.fixed[PLAN]
        ensure("6 h retained estimate, actual n/a · agent-parallel" in repaired,
               f"repair must preserve the unavailable actual: {repaired!r}")
        ensure("| Retained completion estimate h | 6 |" in repaired
               and "| Unmeasured completed items | 1 |" in repaired,
               "retained scope must be reported separately")
        ensure("| Committed M8a open h | 9 |" in repaired
               and "| Committed M8a open class X h | 9 |" in repaired,
               "completed estimated scope must leave the remaining-work budget")
        ensure(not _findings_under(ctx, "K-34"), "the completed form must be readable")
    items, _, malformed = estimates._parse(repaired)
    ensure(not malformed, f"the repaired plan must parse: {malformed!r}")
    completed = {"M1.2b": items[0]}
    findings: list[str] = []
    fit = estimates._fit([("M1.2b", "n/a", "n/a")], completed,
                         "record", "completed item", findings)
    ensure(not findings and not any(fit.values()), "unmeasured work cannot enter a fit")
    estimates._fit([("M1.2b", "X-authored", "6")], completed,
                   "record", "completed item", findings)
    ensure(any("not a measured actual" in f for f in findings),
           "a retained estimate cannot masquerade as a calibration measurement")
    _, _, malformed = estimates._parse(repaired.replace("* [x]", "* [ ]"))
    ensure(any("completed checkbox" in f for f in malformed),
           "an open checkbox cannot carry completed unmeasured work")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       PLAN: repaired}) as root:
        again = _context(root, fix=True)
        estimates.run(again)
        ensure(not again.fixed, "retained-cell repair must reach its fixpoint")


def _archived_estimate_preserves_scope_and_identity() -> None:
    plan = ("# Plan\n\n" + _estimate_summary() +
            "* [ ] **Q2 · Open** · 3 h, range 2–4 · I\n\n"
            "**Q subtotal:** 3 h · 100% · open range 2–4 h.\n")
    archive = ("### Q1 · Done\n\n"
               "**Archived estimate** · Q · 2 h retained estimate, actual n/a · agent-parallel\n\n"
               "Landed: Tier A.\n")
    files = _work_files(plan)
    owner = json.loads(files[workorder.OWNER])
    owner["buckets"]["committed"] = ["Q1"]
    files[workorder.OWNER] = json.dumps(owner)
    files[findings.LOG] = archive
    with sandbox_tree(files) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        repaired = ctx.fixed[PLAN]
        ensure("**Q subtotal:** 5 h · 100% · 2 h complete · open range 2–4 h." in repaired
               and "| Complete by estimate % | 40.0 |" in repaired
               and "| Remaining h | 3 |" in repaired,
               "the archived estimate must count once across the subtotal and summary")
        ensure(not _findings_under(ctx, "K-34"), "the archive must supply the old leaf identity")
    items, _, malformed = estimates._parse(plan, archive)
    read = findings.plan(plan, archive)
    ensure(not malformed and read.archived == {"Q1"} and "Q1" in read.items,
           "an archive must resolve both findings and estimate references")
    calibration: list[str] = []
    estimates._fit([], {"Q1": items[-1]}, "calibration", "completed item", calibration)
    ensure(not calibration, "unmeasured archives supply no calibration interval")
    measured, _, malformed = estimates._parse(
        plan, archive.replace("2 h retained estimate, actual n/a", "2 h actual"))
    ensure(not malformed, "a measured archive has a readable completion cell")
    historical = archive.replace("Landed: Tier A.", "**Original landing tier** · unrecorded")
    measured_history = historical.replace("2 h retained estimate, actual n/a", "2 h actual")
    historical_items, _, historical_errors = estimates._parse(plan, measured_history)
    ensure(not historical_errors and historical_items[-1] == measured[-1],
           "an unrecorded original tier preserves a measured actual")
    estimates._fit([], {"Q1": measured[-1]}, "calibration", "completed item", calibration)
    ensure(bool(calibration), "measured archives still require calibration rows")
    for broken in (archive.replace(" · Q · ", " · Missing · "),
                   archive.replace("Tier A", "Tier B"),
                   archive.replace("Landed: Tier A.", ""),
                   historical,
                   archive.replace("2 h retained estimate, actual n/a", "2 h, range 1–3 · I"),
                   archive + archive):
        ensure(bool(estimates._parse(plan, broken)[2]), "malformed archives must refuse")
    collision = plan.replace("Q2 · Open", "Q1 · Reused ID")
    ensure(bool(estimates._parse(collision, archive)[2])
           and bool(findings.plan(collision, archive).archive_findings),
           "an archived ID cannot reappear in the checklist")


def _optional_work_never_enters_gates_by_default() -> None:
    plan = ("# Plan\n\n" + _estimate_summary() +
            "* [ ] **M1.7 · Software fixture** · 10 h, range 8–12 · I\n"
            "* [ ] **R2 · RTL fixture** · 20 h, range 16–24 · I\n"
            "* [ ] **Q3b · Conditional fault evidence** · 17 h, range 10–24 · X\n"
            "* [ ] **New · Uncommissioned option** · 100 h, range 50–150 · X\n"
            "**S subtotal:** 147 h · 100% · open range 84–210 h.\n")
    with sandbox_tree(_work_files(plan, ("M1.7",), ("R2",))) as root:
        ctx = _context(root, fix=True)
        estimates.run(ctx)
        repaired = ctx.fixed[PLAN]
        ensure("| Committed M8a open h | 10 |" in repaired
               and "| Committed M8b open h | 20 |" in repaired
               and "| Committed remaining h | 30 |" in repaired
               and "| Remaining h | 147 |" in repaired
               and "| Unfunded option open h | 117 |" in repaired,
               "an option changes full scope, not either gate or total committed effort")


def _explicitly_deferred_checklist_leaves_leave_early_gates() -> None:
    root = Path(__file__).resolve().parents[2]
    items, _, malformed = estimates._parse((root / PLAN).read_text(encoding="utf-8"))
    ensure(not malformed, f"the shipped plan must parse: {malformed!r}")
    deferred = {estimates._head(item.label) for item in items
                if not item.done and "after the M8a gate" in item.tail}
    owner = json.loads((root / workorder.OWNER).read_text(encoding="utf-8"))
    early = set(owner["buckets"]["m8a"] + owner["buckets"]["m8b"])
    ensure(bool(deferred) and not deferred & early,
           "explicitly deferred leaves must not enlarge an early gate")


def _k96_record_is_held_total_in_both_directions() -> None:
    # There are two records and each is a totality claim over its own series, so the
    # fixture crosses them: the attended record carries a row naming no item and misses
    # the attended item, and the agent-parallel record carries the attended item and
    # misses the agent-parallel one. Four findings, and the pair of them is what says
    # the two records are read apart rather than as one table with a heading in it.
    plan = ("# Plan\n\n"
            "* [x] **A · Done** · 3 h actual · 50.0%\n"
            "* [x] **P · Fanned out** · 3 h actual · 50.0% · agent-parallel\n\n"
            "**S subtotal:** 6 h · 100% · 6 h complete.\n\n"
            "### Calibration record\n\n"
            "| Item | Pool | Estimate |\n"
            "| --- | --- | --- |\n"
            "| B | I | 4 |\n\n"
            "#### The agent-parallel series\n\n"
            "| Item | Pool | Estimate |\n"
            "| --- | --- | --- |\n"
            "| A | I | 4 |\n")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       PLAN: plan}) as root:
        ctx = _context(root)
        estimates.run(ctx)
        found = _findings_under(ctx, "K-96")
        ensure("A is a completed attended item the calibration record carries no row for"
               in found, f"the missing row is a finding: {found!r}")
        ensure("the calibration record carries B, which is not a completed attended item "
               "of the plan" in found, f"the stray row is a finding: {found!r}")
        ensure("P is a completed agent-parallel item the agent-parallel record carries "
               "no row for" in found, f"the missing parallel row is a finding: {found!r}")
        ensure("the agent-parallel record carries A, which is not a completed "
               "agent-parallel item of the plan" in found,
               f"an attended item is a stray row in the parallel record: {found!r}")
        ensure(ctx.shared.get("calibration_rows") == 1
               and ctx.shared.get("parallel_rows") == 1,
               f"each floor counts its own record's rows: "
               f"{ctx.shared.get('calibration_rows')!r} and "
               f"{ctx.shared.get('parallel_rows')!r}")


def _bindings_truncated_row_is_a_finding() -> None:
    # a row too narrow for the view's cells was an IndexError that aborted the
    # whole run before wave 1; it is K-42's finding now, and the group must still
    # decide K-43 and K-44 past it
    apex_v = ("Record Vocabulary : Type := {\n"
              "  spatial_safety : Prop ;\n"
              "  temporal_safety : Prop\n"
              "}.\n\n"
              "Definition uses (v : Vocabulary) : Prop := v.(spatial_safety).\n")
    bind_md = ("# Field bindings\n\n"
               "| Field | Consumed by | Owner | Instantiated by |\n"
               "| --- | --- | --- | --- |\n"
               "| `spatial_safety` | `uses` | r | none yet |\n"
               "| `temporal_safety` | truncated |\n")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       "proofs/ApexTheorem.v": apex_v,
                       "docs/assurance/field-bindings.md": bind_md}) as root:
        ctx = _context(root)
        bindings.run(ctx)
        found = _findings_under(ctx, "K-42")
        ensure(any("too narrow to carry the view's cells" in f for f in found),
               f"the truncated row is a K-42 finding, not a crash: {found!r}")
        ensure(any(line.startswith(("ok K-43:", "FAIL K-43:")) for line in ctx.reporter.out)
               and any(line.startswith(("ok K-44:", "FAIL K-44:"))
                       for line in ctx.reporter.out),
               f"the group decides its other rules past the bad row: {ctx.reporter.out!r}")


def _counts_overflow_is_a_finding() -> None:
    # a words-style quantity past ninety-nine has no word form; before wave 1 the
    # whole run stopped on figures.words' ValueError, and the exit code could not
    # tell that crash from a verdict
    register = "# Register\n\n## §15\n\n" + "".join(
        f"**R-15-{n:03}** MUST: Absence (fixture {n}).\n· Trace: t\n"
        for n in range(1, 101))
    language = "# Typed assembly language\n\n### 7.1 The ninety-nine absences\n"
    with sandbox_tree({counts.REGISTER: register, counts.TAL: language}) as root:
        ctx = _context(root, fix=True)
        # the shared keys confers and views would have produced; counts reads
        # them positionally and this test runs counts alone
        ctx.shared.update(cj_confer=[], fc_seams=[], fc_confer=[], rf_confer=[],
                          dispositions=0, rot_cases=0)
        # This fixture deliberately registers a word count; narrative absence
        # counts in the real documents are optional and no longer registered.
        claim = (counts.TAL, "frozen-absences", "words",
                 r"(?<=### 7\.1 The )[\w-]+(?= absences)")
        with patch.object(counts, "CLAIMS", [claim]):
            counts.run(ctx)
        ensure("frozen-absences is 100, which has no word form; the claim in "
               f"{counts.TAL} must state it in digits" in _findings_under(ctx, "K-24"),
               f"the overflow is K-24's finding, naming the claim owed digits: "
               f"{_findings_under(ctx, 'K-24')!r}")
        ensure(counts.TAL not in ctx.fixed,
               "a quantity with no word form must not stage a repair")
        ensure(ctx.text(counts.TAL) == language,
               "the unresolved language claim must retain its original content")


_PREREQ_REGISTER = (
    "# Register\n\n## §6\n\n"
    "**R-06-024** MUST: Four artifacts are hard prerequisites.\n"
    "· Accept: the list has four entries rather than five.\n· Trace: t\n")
_PREREQ_SPEC = (
    "# Specification\n\n## 6. Trusted Computing Base\n\n1. One TCB member.\n"
    'Prerequisites: <a id="r-06-024"></a><a id="r-06-025"></a>\n\n'
    "- (1) Verified compiler.\n- (2) Certifying compiler.\n"
    "- (3) Cost annotations.\n- (4) Constant-time verification.\n\n"
    '<a id="r-06-026"></a>\nAn unrelated enumeration: (1), (2).\n'
    "All four are untrusted evidence-producing machinery.\n")


def _counts_prereqs(spec: str, fix: bool = False) -> Context:
    with sandbox_tree({counts.REGISTER: _PREREQ_REGISTER,
                       counts.SPEC: spec}) as root:
        ctx = _context(root, fix=fix)
        ctx.shared.update(cj_confer=[], fc_seams=[], fc_confer=[], rf_confer=[],
                          dispositions=0, rot_cases=0)
        counts.run(ctx)
        return ctx


def _counts_multiline_prerequisites_keep_their_owner() -> None:
    ctx = _counts_prereqs(_PREREQ_SPEC)
    ensure(ctx.quantities["build-prereqs"] == 4,
           "the whole bookmarked list counts, and the next bookmark's markers do not")
    ensure(ctx.quantities["tcb-items"] == 1,
           "the prerequisite bullets must not become extra TCB members")
    found = _findings_under(ctx, "K-24")
    ensure(not any("build-prereqs" in f for f in found),
           f"all three prerequisite claims agree with the multiline owner: {found!r}")


def _counts_removed_prerequisite_is_a_finding() -> None:
    ctx = _counts_prereqs(_PREREQ_SPEC.replace("- (3) Cost annotations.\n", ""))
    found = _findings_under(ctx, "K-24")
    ensure(ctx.quantities["build-prereqs"] == 3
           and any("build-prereqs asserted as 'Four', the artifact gives 'three'" in f
                   for f in found),
           f"removing a member invalidates the declared count: {found!r}")


def _counts_unreadable_prerequisite_owner_is_not_repaired() -> None:
    for spec in (_PREREQ_SPEC.replace('id="r-06-024"', 'id="other-owner"'),
                 _PREREQ_SPEC.replace("(1)", "one").replace("(2)", "two")
                 .replace("(3)", "three").replace("(4)", "four")):
        ctx = _counts_prereqs(spec, fix=True)
        found = _findings_under(ctx, "K-24")
        ensure(ctx.quantities["build-prereqs"] == 0
               and any(f.startswith("build-prereqs's owner no longer states") for f in found),
               f"a missing bookmark or unreadable enumeration is a finding: {found!r}")
        ensure(counts.REGISTER not in ctx.fixed and counts.SPEC not in ctx.fixed,
               f"unresolved claims must not be repaired to zero: {ctx.fixed!r}")


def _k116(files: dict[str, str], gitlinks: dict[str, str]) -> list[str]:
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN, **files}) as root:
        ctx = _context(root, fix=True)
        ctx.corpus.gitlinks.clear()
        ctx.corpus.gitlinks.update(gitlinks)
        pins._bindings(ctx)
        ensure(not ctx.fixed, "a consumed binding is re-derived, never rewritten")
        return _findings_under(ctx, "K-116")


def _k116_consumed_bindings_are_held_whole_and_fail_closed() -> None:
    core = "c" * 40
    registry = json.dumps({"schema": "vos.rtl-width-transforms/1", "pin": core})
    files = {rtl_width.REGISTRY: registry}
    links = {rtl_width.CORE: core}
    ensure(not _k116(files, links), "a binding recording its gitlink's commit passes")
    for changed, gitlinks, needle in (
            # a moved gitlink with the registry not re-derived
            (files, {rtl_width.CORE: "e" * 40}, "carries upstream/cva6-cheri at eeee"),
            # the whole id is held, not the abbreviation a finding quotes
            (files, {rtl_width.CORE: core[:39] + "e"}, "carries upstream/cva6-cheri at cccc"),
            ({rtl_width.REGISTRY: json.dumps({"pin": core[:8]})},
             links, "registry pin cannot be read"),
            ({}, links, "is not in the repository"),
            (files, {}, "carries no gitlink")):
        found = _k116(changed, gitlinks)
        ensure(len(found) == 1 and needle in found[0],
               f"each broken binding is one finding naming it: {found!r}")
    # The device-register stamp is a generated artifact's binding, held by its K-88
    # row; holding it here too would price one moved gitlink as two findings.
    ensure(all(file not in generated.paths() for _, file, _, _ in pins.BINDINGS),
           "K-116 holds no binding inside an artifact K-88 already holds")


def _k116_moved_gitlink_is_quoted_apart_from_its_binding() -> None:
    # A binding off its gitlink is quoted beside it at twelve digits, or as far as the
    # two must run to differ, so a gitlink sharing the binding's first twelve digits and
    # differing in its last prints two distinct ids.
    core = "0123456789abcdef0123456789abcdef01234567"
    registry = json.dumps({"schema": "vos.rtl-width-transforms/1", "pin": core})
    last = f"{core[:-1]}8"
    middle = f"{core[:19]}f{core[20:]}"
    for moved, stated, carried in (
            (last, core, last),
            (middle, core[:20], middle[:20]),
            ("f" * 40, "0123456789ab", "ffffffffffff")):
        found = _k116({rtl_width.REGISTRY: registry}, {rtl_width.CORE: moved})
        quoted = (f"width-transform registry pin is {stated} and the index carries "
                  f"{rtl_width.CORE} at {carried};")
        ensure(len(found) == 1 and quoted in found[0],
               f"a moved gitlink is quoted apart from its binding ({quoted}): {found!r}")


def _k88_device_regs(files: dict[str, str], gitlinks: dict[str, str],
                     edit: str | None = None) -> list[str]:
    """The device-register row's findings, its header edited after staging if asked."""
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN, **files}) as root:
        if edit is not None:
            (root / device_regs.ARTIFACT).write_text(edit, encoding="utf-8", newline="")
        ctx = _context(root, fix=True)
        ctx.corpus.gitlinks.clear()
        ctx.corpus.gitlinks.update(gitlinks)
        row = next(row for row in generated.GENERATED if row.path == device_regs.ARTIFACT)
        staged = corpus_mod.staged_blobs(root, [row.path])[row.path]
        if row.inspect is None or row.lane != "guest":
            raise AssertionError("the device-register package is a guest row with a host "
                                 "inspector")
        reading = row.inspect(ctx, row, staged)
        ensure(not ctx.fixed and not reading.fixed,
               "a device-register finding is a regeneration, never a rewrite")
        return reading.findings


_K88_MODEL = ("let blkdev_max_bytes : int(8192) = 8192\n"
              "let blkdev_max_block_bytes : int(4096) = 4096\n")
_K88_OWNERS = {device_regs.BLOCK_MODEL: _K88_MODEL}
_K88_STAMP_FIXTURE = "0123456789abcdef0123456789abcdef01234567"
# The Mocha owners, used only to emit the fixture package: the checks below run in a
# tree without them, as the host does.
_K88_UART_OWNERS = {
    device_regs.UART: "\n".join(f"parameter logic [5:0] UART_{name}_OFFSET = 6'h {offset};"
                                for name, offset in zip(device_regs.UART_OFFSETS,
                                                        ("14", "18", "1c"), strict=True)),
    device_regs.UART_SPEC: "\n".join(f'{{ bits: "{i}" name: "{name}" }}'
                                     for i, name in enumerate(device_regs.UART_BITS))}


def _k88_device_header(mocha: str) -> str:
    """The package the generator emits from the fixture's owners, stamped at `mocha`."""
    with sandbox_tree({**_K88_OWNERS, **_K88_UART_OWNERS}) as root:
        return device_regs.emit(root, mocha)


def _k88_device_register_stamp_is_held_whole_and_fail_closed() -> None:
    mocha = "d" * 40
    header = _k88_device_header(mocha)
    files = {**_K88_OWNERS, device_regs.ARTIFACT: header}
    links = {device_regs.UPSTREAM: mocha}
    ensure(not _k88_device_regs(files, links),
           "an indexed header recording its gitlink's commit passes")
    cases: tuple[tuple[dict[str, str], dict[str, str], str | None, str], ...] = (
        # the gitlink moved and the header, still what the index holds, was not
        # regenerated: the whole id is held, not the abbreviation a finding quotes
        (files, {device_regs.UPSTREAM: mocha[:39] + "e"}, None,
         "carries upstream/mocha at dddd"),
        # a hand edit of a UART value, which only the guest decides against its owner,
        # leaves the stamp and the rendering agreeing and the bytes off the index
        (files, links, header.replace("UART_WDATA = 64'h1c", "UART_WDATA = 64'h2c"),
         "differs from its indexed emission"),
        ({**files, device_regs.ARTIFACT: header.replace(device_regs.STAMP, "// ")}, links,
         None, "records no readable owner revision"),
        (_K88_OWNERS, links, None, "the git index does not carry it"),
        (files, {}, None, "carries no gitlink"))
    for changed, gitlinks, edit, needle in cases:
        found = _k88_device_regs(changed, gitlinks, edit)
        ensure(len(found) == 1 and needle in found[0],
               f"each broken reading is one finding naming it: {found!r}")


def _k88_device_register_moved_gitlink_is_quoted_apart_from_its_stamp() -> None:
    # The stamp off its gitlink is quoted beside it at twelve digits, or as far as the
    # two must run to differ, so a gitlink sharing the stamp's first twelve digits and
    # differing in its last prints two distinct ids.
    mocha = _K88_STAMP_FIXTURE
    files = {**_K88_OWNERS, device_regs.ARTIFACT: _k88_device_header(mocha)}
    last = f"{mocha[:-1]}8"
    middle = f"{mocha[:19]}f{mocha[20:]}"
    for moved, stated, carried in (
            (last, mocha, last),
            (middle, mocha[:20], middle[:20]),
            ("f" * 40, "0123456789ab", "ffffffffffff")):
        found = _k88_device_regs(files, {device_regs.UPSTREAM: moved})
        quoted = (f"{device_regs.ARTIFACT} records its owners at {stated} and the index "
                  f"carries {device_regs.UPSTREAM} at {carried};")
        ensure(len(found) == 1 and quoted in found[0],
               f"a moved gitlink is quoted apart from the stamp ({quoted}): {found!r}")


def _k88_device_register_is_decided_on_the_host_but_its_uart_values() -> None:
    mocha = "d" * 40
    header = _k88_device_header(mocha)
    files = {**_K88_OWNERS, device_regs.ARTIFACT: header}
    links = {device_regs.UPSTREAM: mocha}
    moved = "is not what `run.py rtl device-regs` renders"
    status = "  localparam logic [63:0] UART_STATUS = 64'h14;"
    bound = "  localparam int unsigned BLK_MAX_BLOCK_BYTES = 4096;"

    def package(text: str) -> dict[str, str]:
        return {**files, device_regs.ARTIFACT: text}

    cases: tuple[tuple[dict[str, str], str], ...] = (
        # A model bound changed without regenerating the indexed package.
        ({**files, device_regs.BLOCK_MODEL: _K88_MODEL.replace("= 4096", "= 2048")}, moved),
        # A changed constant in the tracked package itself agrees with its index.
        (package(header.replace(bound, bound.replace("4096", "2048"))), moved),
        (package(header.replace(bound + "\n", "")),
         moved),
        # Bytes no bound line carries: a duplicate inside a block comment, a declaration
        # the generator does not write, a changed comment, the UART lines reordered
        (package(header.replace(bound, f"{bound}\n  /* {bound} */")), moved),
        (package(header.replace("endpackage", "  localparam int unsigned EXTRA = 1;\n"
                                              "endpackage")), moved),
        (package(header.replace("// Generated by vos.device_regs", "// Written by hand")),
         moved),
        (package(header.replace(status + "\n", "").replace(
            "  localparam logic [63:0] UART_WDATA", f"{status}\n"
                                                    "  localparam logic [63:0] UART_WDATA")),
         moved),
        # a UART declaration outside the generator's form cannot be rendered around
        (package(header.replace(status, f"{status}\n/*\n{status}\n*/")),
         "UART constants are not the ones"),
        (package(header.replace(status, status.replace("64'h14", "64'h014"))),
         "UART constants are not the ones"),
        # The bound owner is gone or ambiguous.
        ({device_regs.ARTIFACT: header}, "block geometry bounds cannot be derived"),
        ({**files, device_regs.BLOCK_MODEL: _K88_MODEL + _K88_MODEL},
         "block geometry bounds cannot be derived"))
    for changed, needle in cases:
        found = _k88_device_regs(changed, links)
        ensure(len(found) == 1 and needle in found[0],
               f"each defect outside the UART values is one finding naming it: {found!r}")
    # a hand edit outside the UART values is off the index and off the generator both
    found = _k88_device_regs(files, links, header.replace("package vos_device_regs_pkg;",
                                                          "package q;"))
    ensure(len(found) == 2 and "differs from its indexed emission" in found[0]
           and moved in found[1],
           f"an unstaged edit is reported against the index and the generator: {found!r}")


def _k81(files: dict[str, str], residues: dict[tuple[str, str], str],
         table_id: str = "1234abcd") -> Context:
    record = ("# Components\n\n## Pinned as submodules\n\n"
              "| Submodule | Upstream | Pin |\n| --- | --- | --- |\n"
              f"| `upstream/example-core` | `example/example-core` | `{table_id}` |\n")
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       "THIRD-PARTY.md": record, **files}) as root:
        ctx = _context(root)
        ctx.corpus.gitlinks["upstream/example-core"] = "1234abcd" + "0" * 32
        ctx.shared["citation_window"] = []
        with (patch.object(pins, "RESIDUE", {}),
              patch.object(pins, "SITE_RESIDUE", residues)):
            pins._pins(ctx)
        return ctx


def _k81_historical_residue_is_scoped() -> None:
    site = ("docs/history.md", "abcd1234")
    recorded = {site[0]: "example-core measured at abcd1234\n"}
    residue = {site: "the completed fixture measurement"}
    ensure(not _findings_under(_k81(recorded, residue), "K-81"),
           "the declared historical edition is accepted at its own site")
    ctx = _k81({**recorded, "docs/current.md": "example-core pins abcd1234\n"}, residue)
    found = _findings_under(ctx, "K-81")
    ensure(len(found) == 1 and "docs/current.md:1 states" in found[0],
           f"the same id elsewhere must still fail: {found!r}")
    ensure(ctx.shared["pin_restatements"] == 1,
           "only current restatements contribute to the held-site count")
    changed = _k81({site[0]: "example-core measured at abcd1234 and deadbeef\n"}, residue)
    ensure(any("pin as deadbeef" in item for item in _findings_under(changed, "K-81")),
           "an exception for one id must not cover another id in the same file")


def _k81_unused_historical_residue_fails() -> None:
    site = ("docs/history.md", "abcd1234")
    for files in ({}, {site[0]: "```text\nexample-core measured at abcd1234\n```\n"}):
        found = _findings_under(_k81(files, {site: "the completed fixture measurement"}),
                                "K-81")
        ensure(len(found) == 1 and "no site outside the pin table states it" in found[0],
               f"a removed or displayed site must leave an unused residue: {found!r}")


def _k81_historical_residue_cannot_exempt_table() -> None:
    ctx = _k81({}, {("THIRD-PARTY.md", "abcd1234"): "an old fixture pin"},
               table_id="abcd1234")
    found = _findings_under(ctx, "K-81")
    ensure(any("pins upstream/example-core at abcd1234" in item for item in found),
           f"the current table is unconditionally held against the index: {found!r}")
    ensure(any("no site outside the pin table states it" in item for item in found),
           f"a table row cannot exercise a historical exception: {found!r}")


def _k81_moved_gitlink_is_quoted_apart_from_its_row() -> None:
    # A row's id off its gitlink is quoted whole, as the record spells it, and the gitlink
    # beside it at twelve digits or as far as the two must run to differ, so an id longer
    # than twelve digits differing only in its last prints two distinct ids rather than a
    # twelve-digit prefix of itself, and one differing before its twelfth digit is not
    # cut. An id the gitlink starts with, at any length, is the pin and no finding.
    gitlink = "1234abcd" + "0" * 32
    ensure(not _findings_under(_k81({}, {}, table_id=gitlink[:14]), "K-81"),
           "a fourteen-digit id the gitlink starts with is the pin")
    for table_id, stated, carried in (
            ("1234abcd000001", "1234abcd000001", "1234abcd000000"),
            (f"{gitlink[:-1]}1", f"{gitlink[:-1]}1", gitlink),
            ("1234abce", "1234abce", "1234abcd0000"),
            ("1234abce000000", "1234abce000000", "1234abcd0000")):
        found = _findings_under(_k81({}, {}, table_id=table_id), "K-81")
        quoted = (f"THIRD-PARTY.md:7 pins upstream/example-core at {stated} and the index "
                  f"carries it at {carried};")
        ensure(len(found) == 1 and quoted in found[0],
               f"a moved gitlink is quoted apart from its row ({quoted}): {found!r}")


def _k81_generated_device_package_is_outside_the_window() -> None:
    # The same line in a tracked document is a restatement; in the generated device
    # package it is the generator's record, held by K-88 and read by nothing here.
    line = "// UART owner revision: example-core at deadbeef\n"
    ctx = _k81({device_regs.ARTIFACT: line, "docs/current.md": line}, {})
    found = _findings_under(ctx, "K-81")
    ensure(len(found) == 1 and "docs/current.md:1 states" in found[0],
           f"only the tracked document's restatement is read: {found!r}")


def _k81_name_candidates_keep_scan_decisions() -> None:
    unnamed = "evidence/terms.txt"
    named = "evidence/current.txt"
    decoy = "evidence/decoy.txt"
    with patch.object(pins.pins_mod, "scan_text", wraps=pins.pins_mod.scan_text) as scan:
        ctx = _k81({unnamed: "deadbeef 0123456789\n" * 100,
                    named: "\n\nEXAMPLE-CORE at deadbeef\n",
                    decoy: "longexample-core at deadbeef\n"
                           "deadbeef before example-core\n"}, {})
    found = _findings_under(ctx, "K-81")
    ensure(len(found) == 1 and f"{named}:3 states" in found[0],
           f"case folding, name boundaries and name-before-id ownership hold: {found!r}")
    ensure(ctx.shared["pin_restatements"] == 1,
           "substring candidates still require the authoritative attribution scan")
    scanned = {call.args[0] for call in scan.call_args_list}
    ensure(unnamed not in scanned and named in scanned and decoy in scanned,
           f"only a file carrying no upstream spelling skips the id scan: {scanned!r}")


def _k81_compressed_text_keeps_decisions() -> None:
    plain = corpus_mod.COMPRESSED_EVIDENCE + "reading.txt"
    packed = plain + ".gz"
    text = "first\rsecond\r\nEXAMPLE-CORE at deadbeef\r\n"
    pin = pins.pins_mod.Pin("upstream/example-core", "example/example-core", "1234abcd", 1)
    settled = {pin.path: (pin, pin.short + "0" * 32)}
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       plain: text, packed: ""}) as root:
        (root / packed).write_bytes(gzip.compress(text.encode(), mtime=0))
        ctx = _context(root)
        found: list[str] = []
        held, _, _ = pins._restatements(ctx, [pin], settled, found)
        ensure(held == 2 and len(found) == 2,
               f"both representations remain restatement surfaces: {found!r}")
        ensure(found[0].replace(plain, packed) == found[1] and f"{plain}:3 states" in found[0],
               f"compressed text keeps universal newline attribution and diagnostics: {found!r}")
        for blob in (b"", b"plaintext", gzip.compress(b"bad\xff"),
                     gzip.compress(text.encode())[:-3]):
            (root / packed).write_bytes(blob)
            found = []
            held, _, _ = pins._restatements(ctx, [pin], settled, found)
            ensure(held == 1 and len(found) == 1 and f"{plain}:3 states" in found[0],
                   f"an unreadable binary keeps the pin scan's existing skip: {found!r}")


def _k81_historical_residue_requires_reason() -> None:
    ctx = _k81({"docs/history.md": "example-core measured at abcd1234\n"},
               {("docs/history.md", "abcd1234"): " "})
    found = _findings_under(ctx, "K-81")
    ensure(len(found) == 1 and "scoped residue with no reason" in found[0],
           f"a historical exception needs an explicit reading: {found!r}")


def _k88_foreign_library_is_a_finding() -> None:
    raw: dict[str, object] = {key: {} for key in sailbundle._TOP_LEVEL}
    raw.update(version=1, embedding="plain",
               hashes={"/root/.opam/unselected-switch/share/sail/lib/arith.sail":
                       {"md5": "0" * 32}})
    bundle = sailbundle.Bundle(raw)
    with (sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN, sailbundle.SOURCE_IDENTITY: "{}"}) as root,
          patch.object(sailbundle, "read_source_identity", return_value={})):
        owners, findings = generated._owners(
            _context(root), generated.GENERATED[0], bundle, json.dumps(raw).encode("utf-8"))
    ensure(owners == 0 and len(findings) == 1 and "unselected-switch" in findings[0],
           f"a foreign Sail library must be a finding, not a crash or silent omission: {findings}")



def _wasm_fixture() -> str:
    return (
        "# Performance\n\n"
        "| General scalar | **−20% to −40%** | fixture |\n"
        "| Wasm applications covered by whole-loop handlers or native-service batches | "
        "**−1% to −2%** | fixture |\n\n"
        "<!-- wasm-model-inputs -->\n" + compounds.WASM_INPUT_HEADER + "\n"
        "| Broad coverage | 0.95 | 5 / 10 | 0.03 / 0.05 |\n"
        "| Very high coverage | 0.99 | 5 / 10 | 0.02 / 0.05 |\n"
        "<!-- /wasm-model-inputs -->\n\n"
        "<!-- wasm-model-results -->\nstale\n<!-- /wasm-model-results -->\n")


def _wasm_model_repair_and_comparator() -> None:
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       compounds.PERF: _wasm_fixture()}) as root:
        ctx = _context(root, fix=True)
        compounds._wasm(ctx)
        fixed = ctx.fixed[compounds.PERF]
        ensure("| Broad coverage | −80% to −90% | −19% to −33% | −35% to −60% |" in fixed,
               "native-work coverage must use the fixture's conventional comparator")
        ensure("| Very high coverage | −80% to −90% | −6% to −12% | −25% to −47% |" in fixed,
               "high coverage must retain residual interpreter and overhead costs")
        ensure("**−25% to −60%**" in fixed, "archetype must cover both scenarios")
        ensure("| Broad coverage | 0.95 | 5 / 10 | 0.03 / 0.05 |" in fixed,
               "repair must not alter engineering assumptions")
        (root / compounds.PERF).write_text(fixed, encoding="utf-8", newline="")
        again = _context(root, fix=True)
        compounds._wasm(again)
        ensure(not again.fixed and not _findings_under(again, "K-111"),
               f"Wasm repair must reach a fixpoint: {again.reporter.out!r}")


def _wasm_model_bad_inputs_refuse_repair() -> None:
    good = _wasm_fixture()
    row = "| Broad coverage | 0.95 | 5 / 10 | 0.03 / 0.05 |"
    mutations = [
        good.replace(row, ""),
        good.replace(row, row + "\n" + row),
        good.replace("wasm-model-inputs", "wasm-model-lost"),
        good.replace("<!-- /wasm-model-results -->", ""),
        good.replace("| General scalar |", "| Removed native comparator |"),
        good.replace("| Wasm applications covered", "| Lost Wasm applications covered"),
        good.replace("0.95", "nan"),
        good.replace("0.95", "inf"),
        good.replace("0.95", "1.01"),
        good.replace("0.95", "-0.1"),
        good.replace("| 5 / 10 |", "| 10 / 5 |"),
        good.replace("| 0.03 / 0.05 |", "| 0.05 / 0.03 |"),
        good.replace("| 0.03 / 0.05 |", "| -0.03 / 0.05 |"),
        good.replace(row, "| Broad coverage | broken |"),
        good.replace("−20% to −40%", "−40% to −20%"),
    ]
    for bad in mutations:
        with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                           compounds.PERF: bad}) as root:
            ctx = _context(root, fix=True)
            compounds._wasm(ctx)
            ensure(bool(_findings_under(ctx, "K-111")), "bad model input must fail closed")
            ensure(not ctx.fixed, "bad model input must never rewrite derived results")


def _wasm_model_native_limit() -> None:
    raw = (_wasm_fixture()
           .replace("0.95 | 5 / 10 | 0.03 / 0.05", "1 | 5 / 10 | 0 / 0")
           .replace("0.99 | 5 / 10 | 0.02 / 0.05", "0 | 5 / 10 | 0 / 0"))
    with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                       compounds.PERF: raw}) as root:
        ctx = _context(root, fix=True)
        compounds._wasm(ctx)
        fixed = ctx.fixed[compounds.PERF]
        ensure("| Broad coverage | −80% to −90% | −0% to −0% | −20% to −40% |" in fixed,
               "full coverage without overhead must equal native, not erase hardware cost")
        ensure("| Very high coverage | −80% to −90% | −80% to −90% | −84% to −94% |" in fixed,
               "zero coverage must preserve interpreter cost and compound hardware cost")


def _wasm_scalar_fixture() -> str:
    return (
        "# Performance\n\n"
        "| General scalar | **−45% to −70%** | fixture |\n"
        "| Core µarch | Prepared Wasm scalar execution ([§14](../spec.md#14-userland)) | Substituted | "
        "**−1% to −2%** | fixture | notes |\n"
        "| Wasm scalar execution, unchanged Core 3.0 modules (conditional target) | "
        "**−1% to −2%** | fixture |\n\n"
        "<!-- wasm-scalar-inputs -->\n" + compounds.WASM_SCALAR_HEADER + "\n"
        "| 60 / 90 | 2 / 1.5 |\n<!-- /wasm-scalar-inputs -->\n")


def _wasm_scalar_comparator_and_repair() -> None:
    # Hand-computed independent cases: cap at native, no improvement, and a
    # changed native comparator. The reference already contains hardware cost.
    for raw, expected in (
        (_wasm_scalar_fixture(), "**−45% to −85%**"),
        (_wasm_scalar_fixture().replace("2 / 1.5", "1 / 1"), "**−60% to −90%**"),
        (_wasm_scalar_fixture().replace("−45% to −70%", "−20% to −40%"), "**−20% to −85%**"),
    ):
        with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                           compounds.PERF: raw}) as root:
            ctx = _context(root, fix=True)
            compounds._wasm_scalar(ctx)
            fixed = ctx.fixed[compounds.PERF]
            # Count only the two Wasm rows; the native band can match the result.
            rows = [line for line in fixed.splitlines() if "Wasm scalar" in line]
            ensure(len(rows) == 2 and all(expected in row for row in rows),
                   "both headlines must use the same comparator without a second hardware cost")
            ensure(raw.split("<!-- wasm-scalar-inputs -->")[1]
                   == fixed.split("<!-- wasm-scalar-inputs -->")[1],
                   "repair must preserve authored assumptions")
            (root / compounds.PERF).write_text(fixed, encoding="utf-8", newline="")
            again = _context(root, fix=True)
            compounds._wasm_scalar(again)
            ensure(not again.fixed and not _findings_under(again, "K-112"),
                   "scalar target repair must reach a fixpoint")


def _wasm_scalar_bad_inputs() -> None:
    raw = _wasm_scalar_fixture()
    row = "| 60 / 90 | 2 / 1.5 |"
    mutations = [raw.replace(row, value) for value in (
        "", row + "\n" + row, "| 90 / 60 | 2 / 1.5 |",
        "| 60 / 100 | 2 / 1.5 |", "| -1 / 90 | 2 / 1.5 |",
        "| 60 / 90 | 1.5 / 2 |", "| 60 / 90 | 2 / 0.9 |",
        "| nan / 90 | 2 / 1.5 |", "| 60 / 90 | inf / 1.5 |",
        "| 20 / 90 | 2 / 1.5 |", "| broken |",
    )]
    mutations += [
        raw.replace("<!-- /wasm-scalar-inputs -->", ""),
        raw + "<!-- wasm-scalar-inputs -->\n",
        raw.replace("| General scalar |", "| Lost comparator |"),
        raw.replace("−45% to −70%", "−70% to −45%"),
        raw.replace("Prepared Wasm scalar execution", "Lost headline"),
        raw.replace("(conditional target)", "(lost target)"),
        raw + raw,
    ]
    for bad in mutations:
        with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                           compounds.PERF: bad}) as root:
            ctx = _context(root, fix=True)
            compounds._wasm_scalar(ctx)
            ensure(bool(_findings_under(ctx, "K-112")) and not ctx.fixed,
                   "malformed scalar inputs or missing/duplicate sites must refuse repair")


def _k84_retired_holders_are_historical_only() -> None:
    registry = "# Rules\n\n| ~~K-999~~ | retired | n/a | Removed subject. |\n"
    for name, accepted in ((meta.LOG, True), (PLAN, False), ("docs/current.md", False)):
        files = {"docs/requirements-register.md": _REGISTER_MIN,
                 meta.RULES: registry, PLAN: "# Plan\n", meta.LOG: "# Log\n"}
        files[name] = "# Evidence\n\nLanded: Tier B under **K-999**.\n"
        with sandbox_tree(files) as root:
            ctx = _context(root)
            meta._landings(ctx, {"K-00"})
            found = _findings_under(ctx, "K-84")
            ensure(bool(found) != accepted,
                   f"retired holder acceptance must be scoped to the log: {name}: {found}")


def _k84_retirement_needs_an_unfenced_registry_row() -> None:
    for registry in ("# Rules\n", "# Rules\n\n```\n| ~~K-999~~ | retired | n/a | Gone. |\n```\n"):
        with sandbox_tree({"docs/requirements-register.md": _REGISTER_MIN,
                           meta.RULES: registry, PLAN: "# Plan\n",
                           meta.LOG: "# Log\n\nLanded: Tier B under **K-999**.\n"}) as root:
            ctx = _context(root)
            meta._landings(ctx, {"K-00"})
            ensure(bool(_findings_under(ctx, "K-84")),
                   "a historical citation needs a real retirement record")


def cases() -> list[Case]:
    return [
        Case("wasm-scalar-comparator-and-repair", _wasm_scalar_comparator_and_repair),
        Case("wasm-scalar-bad-inputs", _wasm_scalar_bad_inputs),
        Case("wasm-model-repair-and-comparator", _wasm_model_repair_and_comparator),
        Case("wasm-model-bad-inputs-refuse-repair", _wasm_model_bad_inputs_refuse_repair),
        Case("wasm-model-native-limit", _wasm_model_native_limit),
        Case("estimates-refused-edit-writes-nothing",
             _estimates_refused_edit_writes_nothing),
        Case("estimates-repair-reaches-fixpoint", _estimates_repair_reaches_fixpoint),
        Case("nested-estimates-use-explicit-leaves", _nested_estimates_use_explicit_leaves),
        Case("retained-estimates-are-scope-not-actuals", _retained_estimates_are_scope_not_actuals),
        Case("archived-estimate-preserves-scope-and-identity",
             _archived_estimate_preserves_scope_and_identity),
        Case("optional-work-never-enters-gates-by-default",
             _optional_work_never_enters_gates_by_default),
        Case("explicitly-deferred-checklist-leaves-leave-early-gates",
             _explicitly_deferred_checklist_leaves_leave_early_gates),
        Case("k96-record-is-held-total-in-both-directions",
             _k96_record_is_held_total_in_both_directions),
        Case("bindings-truncated-row-is-a-finding",
             _bindings_truncated_row_is_a_finding),
        Case("counts-overflow-is-a-finding", _counts_overflow_is_a_finding),
        Case("counts-multiline-prerequisites-keep-their-owner",
             _counts_multiline_prerequisites_keep_their_owner),
        Case("counts-removed-prerequisite-is-a-finding",
             _counts_removed_prerequisite_is_a_finding),
        Case("counts-unreadable-prerequisite-owner-is-not-repaired",
             _counts_unreadable_prerequisite_owner_is_not_repaired),
        Case("k81-historical-residue-is-scoped", _k81_historical_residue_is_scoped),
        Case("k81-unused-historical-residue-fails", _k81_unused_historical_residue_fails),
        Case("k81-historical-residue-cannot-exempt-table",
             _k81_historical_residue_cannot_exempt_table),
        Case("k81-historical-residue-requires-reason", _k81_historical_residue_requires_reason),
        Case("k81-moved-gitlink-is-quoted-apart-from-its-row",
             _k81_moved_gitlink_is_quoted_apart_from_its_row),
        Case("k81-generated-device-package-is-outside-the-window",
             _k81_generated_device_package_is_outside_the_window),
        Case("k81-name-candidates-keep-scan-decisions",
             _k81_name_candidates_keep_scan_decisions),
        Case("k81-compressed-text-keeps-decisions", _k81_compressed_text_keeps_decisions),
        Case("k116-consumed-bindings-are-held-whole-and-fail-closed",
             _k116_consumed_bindings_are_held_whole_and_fail_closed),
        Case("k116-moved-gitlink-is-quoted-apart-from-its-binding",
             _k116_moved_gitlink_is_quoted_apart_from_its_binding),
        Case("k88-device-register-stamp-is-held-whole-and-fail-closed",
             _k88_device_register_stamp_is_held_whole_and_fail_closed),
        Case("k88-device-register-moved-gitlink-is-quoted-apart-from-its-stamp",
             _k88_device_register_moved_gitlink_is_quoted_apart_from_its_stamp),
        Case("k88-device-register-is-decided-on-the-host-but-its-uart-values",
             _k88_device_register_is_decided_on_the_host_but_its_uart_values),
        Case("k88-foreign-library-is-a-finding", _k88_foreign_library_is_a_finding),
        Case("k84-retired-holders-are-historical-only", _k84_retired_holders_are_historical_only),
        Case("k84-retirement-needs-an-unfenced-registry-row",
             _k84_retirement_needs_an_unfenced_registry_row),
    ]
