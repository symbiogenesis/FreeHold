# SPDX-License-Identifier: Apache-2.0
"""Host tests for [vos/memplan.py](../vos/memplan.py) and [vos/cli/placement.py](../vos/cli/placement.py) against [proofs/MemoryPlan.v](../../proofs/MemoryPlan.v)."""

from collections.abc import MutableMapping
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from itertools import product
from typing import cast
from unittest.mock import patch

from tests.harness import Case, ensure, sandbox_tree
from vos import corpus as corpus_mod
from vos import memplan
from vos.cli import placement

# R-15-007c representable granule thresholds from `MemoryPlan.v`.
_GRANULES = ((1, 1), (127, 1), (128, 2), (129, 2), (192, 2), (384, 4), (512, 8), (1024, 16))

# Expected refusal checks per variant in `MemoryPlan.v`.
_REFUSALS = {
    "island_escaping_plan": ["containment_ok"],
    "island_underflow_plan": ["containment_ok"],
    "overlapping_live_plan": ["colouring_ok"],
    "unquantized_plan": ["slot_bases_quantized"],
    "off_by_one_plan": ["slot_bases_quantized"],
    "odd_base_plan": ["slot_bases_quantized"],
    "unquantized_length_plan": ["slot_lengths_quantized"],
    "interior_empty_region_plan": ["slot_bases_quantized", "slot_lengths_quantized"],
}

# Two-region toy fixture (one 64-byte island with overlapping 16-byte and 32-byte regions).
_TOY = """
Inductive RegionKind : Type :=
| ScalarWorkingSet
| BulkByVolume.

Definition placed_by_name (k : RegionKind) : option MemClass :=
  match k with
  | ScalarWorkingSet => Some FirstClass
  | BulkByVolume => Some SecondClass
  end.

Definition criterion_class (critical : bool) : MemClass :=
  if critical then FirstClass else SecondClass.

Definition toy_kinds : list RegionKind := cons ScalarWorkingSet (cons BulkByVolume nil).
Definition toy_critical : list bool := cons false (cons false nil).
Definition toy_lengths : list nat := cons 16 (cons 32 nil).
Definition toy_bases : list nat := cons 0 (cons 16 nil).
Definition toy_base_granules : list nat := cons 0 (cons 16 nil).
Definition toy_length_granules : list nat := cons 16 (cons 32 nil).
Definition toy_islands : list nat := cons 0 (cons 0 nil).
Definition toy_island_bases : list nat := cons 0 nil.
Definition toy_island_spans : list nat := cons 64 nil.
Definition toy_live_starts : list nat := cons 0 (cons 0 nil).
Definition toy_live_ends : list nat := cons 10 (cons 10 nil).
Definition toy_fetch_counts : list nat := cons 0 (cons 3 nil).
Definition toy_slots : list nat := cons 0 (cons 0 nil).
Definition toy_placed : list nat := cons 0 (cons 1 nil).
Definition toy_origin_regions : list nat := cons 1 nil.

Definition toy_kind_of (r : nat) : RegionKind := at_list toy_kinds r BulkByVolume.

Definition toy_cycle_critical (r : nat) : bool := at_list toy_critical r false.

Definition toy_class_of (r : nat) : MemClass :=
  match placed_by_name (toy_kind_of r) with
  | Some c => c
  | None => criterion_class (toy_cycle_critical r)
  end.

Definition build_plan (lengths bases bgran lgran slots : list nat)
                      (second : nat) : Plan := {|
  region_count := 2;
  kind_of := toy_kind_of;
  cycle_critical := toy_cycle_critical;
  class_of := toy_class_of;
  base_of := fun r => at_list bases r 0;
  length_of := fun r => at_list lengths r 0;
  live_from := fun r => at_list toy_live_starts r 0;
  live_to := fun r => at_list toy_live_ends r 0;
  base_granules := fun r => at_list bgran r 0;
  length_granules_of := fun r => at_list lgran r 0;
  island_of := fun r => at_list toy_islands r 0;
  island_base := fun i => at_list toy_island_bases i 0;
  island_span := fun i => at_list toy_island_spans i 0;
  first_fetch := 10;
  second_fetch := second;
  fetch_count := fun r => at_list toy_fetch_counts r 0;
  slot_of := fun r => at_list slots r 0;
  placed := toy_placed;
  origin_regions := toy_origin_regions;
  fixed_first_class := 8;
  first_budget := 64
|}.

Definition demo_plan : Plan :=
  build_plan toy_lengths toy_bases toy_base_granules toy_length_granules
             toy_slots 12.
"""


def _live() -> memplan.Source:
    return memplan.read(corpus_mod.find_root())


def _refused(text: str, why: str) -> None:
    try:
        memplan.parse(text)
    except memplan.PlanError:
        return
    raise AssertionError(why)


def _the_reader_reads_the_live_file() -> None:
    src = _live()
    plan = memplan.plan_of(src, memplan.STANDING)
    # `the_demo_plan_declares`, MemoryPlan.v
    ensure(plan.region_count == 8 and plan.first_fetch == 10 and plan.second_fetch == 15
           and plan.fixed_first_class == 1024 and plan.first_budget == 2048,
           f"the demo plan's declared literals are not what the .v states: {plan}")
    ensure(memplan.plan_of(src, "over_margin_plan").second_fetch == 16,
           "over_margin_plan moves the second class's constant by one and nothing else")
    ensure(set(memplan.LITERAL_FIELDS) == set(src.literals),
           f"every literal field of build_plan is read and no other: {src.literals}")
    ensure(len(plan.island_ids()) == 2, f"two islands: {plan.island_ids()}")
    ensure(all(len(t) == plan.region_count for t in (
        plan.kinds, plan.critical, plan.lengths, plan.bases, plan.live_starts,
        plan.live_ends, plan.base_granules, plan.length_granules, plan.islands,
        plan.fetch_counts, plan.slots)),
        "every per-region list of the demo plan carries exactly the roster")


def _a_shape_the_reader_does_not_read_is_refused() -> None:
    ensure(memplan.plan_of(memplan.parse(_TOY), "demo_plan").region_count == 2,
           "the toy must parse before its mutants can be refused")
    _refused(_TOY.replace("Definition toy_lengths : list nat := cons 16 (cons 32 nil).",
                          ""),
             "a list build_plan reads was absent and the reader did not refuse")
    _refused(_TOY.replace("cons 16 (cons 32 nil)", "cons 16 (cons 32)"),
             "a chain not ending in nil was read rather than refused")
    _refused(_TOY.replace("cons ScalarWorkingSet (cons BulkByVolume nil)",
                          "cons ScalarWorkingSet (cons Framebuffers nil)"),
             "a kind no constructor spells was read rather than refused")
    _refused(_TOY.replace("region_count := 2;", ""),
             "build_plan stating no region_count was read rather than refused")
    _refused(_TOY.replace("| BulkByVolume => Some SecondClass\n", ""),
             "placed_by_name deciding fewer kinds than the inductive carries was read")
    _refused(_TOY.replace("Definition demo_plan : Plan :=", "Definition other : Plan :="),
             "the standing plan absent was read rather than refused")
    # `app` of two lists is a shape the .v writes and the reader leaves unread, which
    # is a refusal only where build_plan reads such a list
    src = memplan.parse(_TOY + "\nDefinition joined : list nat := app toy_lengths toy_bases.\n")
    ensure(src.unread == ("joined",), f"an `app` list is named unread: {src.unread}")


def _refused_saying(text: str, said: str, why: str) -> None:
    try:
        memplan.parse(text)
    except memplan.PlanError as err:
        ensure(said in str(err), f"{why}: refused for another reason: {err}")
        return
    raise AssertionError(why)


# One variant beside the toy's standing plan, the shape every refusal below respells.
_VARIANT = ("Definition dear_plan : Plan :=\n"
            "  build_plan toy_lengths toy_bases toy_base_granules toy_length_granules\n"
            "             toy_slots 13.\n")


def _a_prefixed_declaration_is_read() -> None:
    # An attribute or a locality moves no value, so every head the reader reads takes
    # one, on its own line or the declaration's, and reads what the bare head would.
    for prefix, inductive in (("#[local] ", "Polymorphic "),
                              ("#[local]\n", "#[universes(polymorphic)]\n"),
                              ("Local ", "Private "),
                              ("Global ", "Cumulative Polymorphic "),
                              ("Program ", "#[universes(cumulative)] Polymorphic "),
                              ('#[program, deprecated(note="a ] b")] ', "")):
        text = (_TOY.replace("Definition ", prefix + "Definition ")
                .replace("Inductive ", inductive + "Inductive ") + prefix + _VARIANT)
        src = memplan.parse(text)
        ensure(src.plans.get("dear_plan") == (("toy_lengths", "toy_bases",
                                               "toy_base_granules", "toy_length_granules",
                                               "toy_slots"), 13)
               and src.nat_lists.get("toy_lengths") == (16, 32),
               f"under {prefix!r} a variant and a list are read as themselves: "
               f"{src.plans} {src.nat_lists}")
        ensure(src == memplan.parse(_TOY + _VARIANT),
               f"under {prefix!r} the reading is the bare file's")


def _a_declaration_under_the_shared_grammar_is_read() -> None:
    # The decorations are the shared lexer's, spelled as Rocq's lexer reads them: no
    # blank after a word or a string, a doubled quote in a quoted target, and a bullet
    # before a declaration inside a proof. Each moves no value.
    variant = (("toy_lengths", "toy_bases", "toy_base_granules", "toy_length_granules",
                "toy_slots"), 13)
    for prefix in ("Time#[local]", "Instructions\n", 'Redirect "a""b" ', 'Profile"p"',
                   "Timeout 5Local "):
        src = memplan.parse(_TOY + prefix + _VARIANT + prefix
                            + "Definition extra : list nat := cons 1 nil.\n")
        ensure(src.plans.get("dear_plan") == variant and src.nat_lists.get("extra") == (1,),
               f"under {prefix!r} a variant and a list are read as themselves: "
               f"{src.plans} {src.nat_lists}")
    src = memplan.parse(_TOY + "Lemma l : True.\nProof.\n- " + _VARIANT + "  exact I.\nQed.\n")
    ensure(src.plans.get("dear_plan") == variant,
           f"a variant after a bullet is read as itself: {src.plans}")


def _a_flag_before_a_brace_is_the_braces() -> None:
    # A bullet, a brace or a goal selector is a command of its own, and the locked
    # compiler runs `Fail }` and `Succeed {` as the brace's flag and keeps the declaration
    # after it, so that declaration is carried as itself.
    variant = (("toy_lengths", "toy_bases", "toy_base_granules", "toy_length_granules",
                "toy_slots"), 13)
    proof, tail = "Lemma l : True.\nProof.\n", "  exact I.\nQed.\n"
    for lead in ("Fail }\n", "Fail } ", "Succeed { ", "Succeed 1: {\n", "Fail\n}\n"):
        src = memplan.parse(_TOY + proof + lead + _VARIANT + tail)
        ensure(src.plans.get("dear_plan") == variant,
               f"after {lead!r} the variant was not carried: {src.plans}")
    # the control: a flag after a bullet is the declaration's, which it keeps nothing of
    _refused_saying(_TOY + proof + "- Succeed " + _VARIANT + tail,
                    "states dear_plan under `Succeed`", "a variant after `- Succeed` was carried")


def _a_declaration_the_reader_does_not_take_is_refused() -> None:
    # An indented head is in a `Module` or a `Section` the reader does not follow, and it
    # would leave the export a variant or a list short with nothing to notice it, so it
    # is refused by name.
    for respelled in ("  " + _VARIANT, _VARIANT.replace("dear_plan :", "dear_plan  :")):
        _refused_saying(_TOY + respelled, "builds dear_plan from build_plan where this "
                        "reader does not read it",
                        f"a variant spelled {respelled.splitlines()[0]!r} was dropped")
    # a control flag on the head's line or above it, however much blank space, comment
    # or attribute stands between them, leaves the head reading a declaration the file
    # does not keep, and the head refuses it by the flag
    for lead, flag in (("Fail ", "Fail"), ("Succeed#[local]", "Succeed"),
                       ("Time Fail ", "Fail"), ("Fail\n", "Fail"), ("Succeed\n", "Succeed"),
                       ("#[local]\nFail\n", "Fail"), ("Fail (* why. *)\n\n", "Fail")):
        _refused_saying(_TOY + lead + _VARIANT, f"states dear_plan under `{flag}`",
                        f"a variant under {lead!r} was carried")
        _refused_saying(_TOY + lead + "Definition extra : list nat := cons 1 nil.\n",
                        f"states extra under `{flag}`", f"a list under {lead!r} was read")
    # `Time` keeps what it times, so a variant under it is carried as itself
    src = memplan.parse(_TOY + "Time\n" + _VARIANT)
    ensure("dear_plan" in src.plans, f"a timed variant is a variant: {src.plans}")
    # the look-back runs to the full stop ending the sentence before, which a string's
    # full stop is not, and reads a flag however the decoration grammar spells it
    for lead, flag in (('Succeed #[deprecated(since="1", note="see x. y")]\n', "Succeed"),
                       ('Fail #[deprecated(since="1", note="a""b. c")]\n#[local]\n', "Fail"),
                       ('Profile"p"Succeed\n', "Succeed"), ('Redirect "a""b" Fail\n', "Fail")):
        _refused_saying(_TOY + lead + _VARIANT, f"states dear_plan under `{flag}`",
                        f"a variant under {lead!r} was carried")
    src = memplan.parse(_TOY + '#[deprecated(since="1", note="see x. y")]\n' + _VARIANT)
    ensure("dear_plan" in src.plans, f"a deprecated variant is a variant: {src.plans}")
    # the flag sharing its line with the full stop of the sentence before, which is where
    # the look-back starts: only a string-aware sentence end keeps the quoted full stop
    # from starting it at `y")]`, past the flag
    stopped, quoted = "Lemma l : True. Proof. exact I. Qed. ", '#[deprecated(note="x. y")]\n'
    _refused_saying(_TOY + stopped + "Succeed " + quoted + _VARIANT,
                    "states dear_plan under `Succeed`",
                    "a variant under a flag after a full stop was carried")
    src = memplan.parse(_TOY + stopped + quoted + _VARIANT)
    ensure("dear_plan" in src.plans, f"and with no flag it is carried: {src.plans}")


def _inline_lists_and_aliases_are_exported() -> None:
    src = _live()
    empty = memplan.plan_of(src, "interior_empty_region_plan")
    witness = memplan.plan_of(src, "witness_Plan")
    standing = memplan.plan_of(src, memplan.STANDING)
    ensure(empty.length_of(1) == 0 and empty.base_of(1) == 2049,
           "the interior empty region must preserve both inline arguments")
    ensure(witness == replace(standing, name="witness_Plan"),
           "the alias must resolve to the exact standing geometry and costs")
    variants = memplan.export(src)["variants"]
    ensure(variants["interior_empty_region_plan"][src.params[0]] == list(empty.lengths)
           and variants["interior_empty_region_plan"][src.params[1]] == list(empty.bases),
           "the export must include both inline lists")
    ensure(variants["witness_Plan"] == {
        **dict(zip(src.params, src.plans[memplan.STANDING][0], strict=True)),
        src.second: standing.second_fetch,
    }, "the exported alias must retain the standing plan's list references")

    for inline in ("(nil)", "(cons 0 nil)", "(cons 0 (nil))", "(cons 0 (cons 1 nil))"):
        text = _TOY + _VARIANT.replace("toy_lengths", inline)
        parsed = memplan.parse(text + "Definition alias : Plan := dear_plan.\n")
        ensure(parsed.plans["alias"] == parsed.plans["dear_plan"],
               f"an alias must preserve the literal list {inline}")
    for inline in ("(cons 0 (cons 1 nil)", "(cons 0 (cons 1 nil)))", "(cons 0 nil extra)",
                   "(cons -1 nil)", "(cons 0 (app toy_lengths nil))"):
        _refused(_TOY + _VARIANT.replace("toy_lengths", inline),
                 f"malformed or unsupported list {inline} was accepted")
    _refused_saying(_TOY + "Definition alias : Plan := missing_plan.\n",
                    "which is no earlier plan", "an undefined alias target was accepted")
    _refused_saying(_TOY + "Fail Definition alias : Plan := demo_plan.\n",
                    "states alias under `Fail`", "a voided alias was accepted")
    _refused_saying(_TOY + "Definition alias : Plan := other.demo_plan.\n",
                    "typed Plan value", "a qualified alias was silently dropped")
    commented = memplan.parse(_TOY + "(*\nDefinition alias : Plan := missing_plan.\n*)\n")
    ensure("alias" not in commented.plans, "an alias in a comment was carried")
    trailing_comment = memplan.parse(_TOY + _VARIANT.replace("13.", "13.(* comment *)"))
    ensure("dear_plan" in trailing_comment.plans, "a trailing comment hid the plan")
    _refused_saying(_TOY + "Definition untyped := build_plan (cons 0 nil)\n"
                           "  toy_bases toy_base_granules toy_length_granules toy_slots 13.\n",
                    "builds untyped from build_plan", "an untyped inline plan was dropped")


def _a_plan_completed_from_a_base_is_refused() -> None:
    # `{| demo_plan with second_fetch := 13 |}` is the variant above in 9.3's record
    # syntax, and it names none of the fields it copies. The field it assigns makes it a
    # plan with no type written, and a comment's `match` or full stop hides nothing.
    for spelled in ("Definition dear_plan : Plan :=\n",
                    "Definition dear_plan :=\n",
                    "Let dear_plan := (* see Q38. *)\n",
                    "Definition dear_plan (n : nat) : Plan :=\n"):
        _refused_saying(_TOY + spelled + "  {| demo_plan with second_fetch := 13 |}.\n",
                        "dear_plan completes a plan from a base with `with`",
                        f"a variant completed from a base under {spelled!r} was dropped")
    _refused_saying(_TOY + "Definition dear_plan : Plan :=\n"
                           "  {| demo_plan (* no match *) with second_fetch := 13 |}.\n",
                    "dear_plan completes a plan from a base with `with`",
                    "a comment's `match` hid a variant completed from a base")
    # nor does a string's full stop end the value early
    _refused_saying(_TOY + 'Definition dear_plan := let _ := "see x. y" in\n'
                           "  {| demo_plan with second_fetch := 13 |}.\n",
                    "dear_plan completes a plan from a base with `with`",
                    "a string's full stop hid a variant completed from a base")
    # an application of build_plan the head does not read for the same two reasons is
    # refused as unread rather than dropped
    for respelled in (_VARIANT.replace(" : Plan", ""),
                      _VARIANT.replace(":=\n", ":= (* see Q38. *)\n")):
        _refused_saying(_TOY + respelled, "builds dear_plan from build_plan where this "
                        "reader does not read it",
                        f"a variant spelled {respelled.splitlines()[0]!r} was dropped")
    # a record of another type completed from a base assigns no field of `Plan`
    src = memplan.parse(_TOY + "Definition near_holdings :=\n"
                               "  {| demo_holdings with domain_len := 3 |}.\n")
    ensure(set(src.plans) == {"demo_plan"}, f"another record is no plan: {src.plans}")
    _refused_saying(_TOY.replace("Plan := {|\n  region_count := 2;",
                                 "Plan := {| base_plan with\n  region_count := 2;"),
                    "build_plan completes its record from a base with `with`",
                    "build_plan completed from a base was read field by field")
    # a `match` accounts for its own `with`
    src = memplan.parse(_TOY + "Definition picked_plan (b : bool) : Plan :=\n"
                               "  match b with true => demo_plan\n"
                               "  | false => demo_plan end.\n")
    ensure(set(src.plans) == {"demo_plan"}, f"a match's `with` is read: {src.plans}")


def _the_granule_port_is_the_entry_s_own_figures() -> None:
    for length, expected in _GRANULES:
        got = memplan.representable_granule(length)
        ensure(got == expected,
               f"representable_granule {length} = {got}, the .v states {expected}")
    # Sail permits length 127 at an odd base, but length 128 needs an even base.
    toy = memplan.plan_of(memplan.parse(_TOY), "demo_plan")
    below = replace(toy, lengths=(127, 32), bases=(1, 16),
                    base_granules=(1, 16), length_granules=(127, 32))
    boundary = replace(below, lengths=(128, 32), length_granules=(64, 32))
    aligned = replace(boundary, bases=(2, 16))
    ensure(memplan.base_is_quantized(below, 0), "127-byte odd base is exact")
    ensure(not memplan.base_is_quantized(boundary, 0), "128-byte odd base must refuse")
    ensure(memplan.base_is_quantized(aligned, 0)
           and memplan.length_is_quantized(aligned, 0), "128-byte even base is exact")
    plan = memplan.plan_of(_live(), memplan.STANDING)
    for r in plan.regions():
        g = memplan.granule_of(plan, r)
        ensure(g * plan.base_granules_of(r) == plan.base_of(r),
               f"region {r}: granule {g} times the declared base count is not the base")
        ensure(g * plan.length_granules_of(r) == plan.length_of(r),
               f"region {r}: granule {g} times the declared length count is not the "
               f"length")


def _the_port_agrees_with_the_proof_file_on_every_plan() -> None:
    src = _live()
    for name in src.plans:
        plan = memplan.plan_of(src, name)
        got = memplan.refused_by(plan)
        ensure(got == _REFUSALS.get(name, []),
               f"{name}: the port refuses {got} where the .v decides "
               f"{_REFUSALS.get(name, [])}")
    shared = memplan.plan_of(src, "shared_slot_plan")
    overlapping = memplan.plan_of(src, "overlapping_live_plan")
    # reading 7 and the inversion gap f reports: the literal reading refuses the shared
    # slot and admits the overlapping one, and the reading taken answers the other way
    ensure(not memplan.literal_colouring_ok(shared)
           and memplan.literal_colouring_ok(overlapping),
           "the literal reading must refuse shared_slot_plan and admit "
           "overlapping_live_plan")
    ensure(not memplan.live_overlap(shared, 2, 4)
           and not memplan.slots_disjoint(shared, 2, 4),
           "regions 2 and 4 of shared_slot_plan share a slot over disjoint live ranges")
    ensure(not memplan.strict_colouring_ok(shared),
           "the strict reading refuses the shared slot outright")
    escaping = memplan.plan_of(src, "slot_escaping_plan")
    demo = memplan.plan_of(src, memplan.STANDING)
    # `the_demo_plan_charges_only_slots_the_frames_hold`: the charged rung has 3 slots
    ensure(memplan.slot_indices_held(demo, 3) and not memplan.slot_indices_held(escaping, 3),
           "slot_escaping_plan charges a slot index a three-slot frame does not carry")
    fast = memplan.plan_of(src, "fast_second_plan")
    ensure(not memplan.second_class_is_no_faster(fast)
           and memplan.worst_case_timing(fast) == 0,
           "a faster second class breaks the side condition and the delta truncates")
    ensure(memplan.worst_case_timing(demo) == 5
           and memplan.worst_case_timing(memplan.plan_of(src, "over_margin_plan")) == 6
           and memplan.worst_case_timing(memplan.plan_of(src, "flat_plan")) == 0,
           "the delta ladder reads the second class's constant and the fetch counts")
    # the origin roster is regions 1 and 2, of which region 2 is first-class at 32
    # bytes, so 1024 + 32 n fits a 2048 budget up to n = 32 and not at 33
    ensure(memplan.member_first_class_cost(demo) == 32
           and memplan.pool_fits(demo, 32) and not memplan.pool_fits(demo, 33),
           "pool_fits reads the origin roster's first-class bytes against the budget")


def _admission_cli_status_matches_verdict() -> None:
    for name, refused in [(memplan.STANDING, []), *_REFUSALS.items()]:
        output = StringIO()
        with redirect_stdout(output):
            code = placement.main(["admit", "--plan", name])
        ensure(code == (1 if refused else 0),
               f"{name}: admission exit status disagrees with its verdict: {output.getvalue()}")
        verdict = "refused by " + ", ".join(refused) if refused else "admitted"
        ensure(f"verdict: {verdict};" in output.getvalue(),
               f"{name}: admission diagnostic lost its exact refusal: {output.getvalue()}")


def _candidate_plans_share_fixed_source_facts() -> None:
    source = memplan.parse(_TOY)
    plan = memplan.plan_of(source, memplan.STANDING)
    moved = memplan.with_bases(plan, {1: 32})
    ensure(source.placed_by_name is plan.placed_by_name is moved.placed_by_name,
           "candidate plans should share the parsed class assignments")
    for facts in (source.placed_by_name, source.nat_lists, source.bool_lists,
                  source.kind_lists, source.literals, source.fields, source.plans):
        key = next(iter(facts))
        try:
            cast(MutableMapping[str, object], facts)[key] = None
        except TypeError:
            continue
        raise AssertionError(f"the parsed fact for {key} was mutable")


def _the_enumerator_is_complete_over_the_toy() -> None:
    plan = memplan.plan_of(memplan.parse(_TOY), "demo_plan")
    found = memplan.enumerate_island(plan, 0)
    # the standing bases' gcd is 16 and both granules are 1, so the step is 16 on both
    # and a 16-byte region has 4 bases in 64 bytes where a 32-byte one has 3; at every
    # byte, the finer grid the report counts and never walks, they have 49 and 33
    ensure(found.quantum == 16 and found.steps == (16, 16), f"the toy's grid: {found}")
    ensure(found.counts == (4, 3) and found.grid == 12, f"the toy's counts: {found}")
    ensure(found.granule_grid == 49 * 33, f"the finer grid is counted: {found}")
    ensure(found.pruned + found.leaves == found.grid,
           f"every grid point is decided, pruned or reached: {found}")
    # the two live ranges overlap, so the slots must be disjoint: the 16-byte region at
    # 0 leaves the 32-byte one 16 or 32, at 16 leaves it 32, at 32 leaves it 0, at 48
    # leaves it 0 and 16, which is six admitted points
    ensure(found.feasible == 6 and found.leaves == 6, f"six admitted: {found}")
    ensure(found.standing_admitted, "the standing toy plan is admitted")
    ensure(found.best is not None and found.best.score is not None
           and found.best.score.span_used == 48 and found.best.score.padding == 0,
           f"the best packs the two regions to 48 bytes: {found.best}")
    ensure(found.standing.span_used == 48 and found.standing.footprint == 48,
           f"the standing toy plan already packs tight: {found.standing}")
    capped = memplan.enumerate_island(plan, 0, max_leaves=2)
    ensure(capped.truncated and capped.leaves == 2,
           f"a capped walk says it was cut short: {capped}")


def _pruned_counts_match_unpruned_grids() -> None:
    toy = memplan.plan_of(memplan.parse(_TOY), memplan.STANDING)
    # A conflict in the first pair discards a whole suffix of the grid,
    # including zero completions when the last region cannot fit.
    for lengths in ((16, 32, 16), (16, 32, 16, 32), (16, 32, 80)):
        n = len(lengths)
        plan = replace(toy, region_count=n, lengths=lengths, length_granules=lengths,
                       live_ends=(10,) * n, placed=tuple(range(n)))
        regions, _, _, domains = memplan.candidate_grid(plan, 0)
        leaves = pruned = 0
        for bases in product(*domains):
            candidate = memplan.with_bases(plan, dict(zip(regions, bases, strict=True)))
            if memplan.colouring_ok(candidate):
                leaves += 1
            else:
                pruned += 1
        found = memplan.enumerate_island(plan, 0)
        ensure((found.leaves, found.pruned, found.grid) == (leaves, pruned, leaves + pruned),
               f"pruning lost or duplicated a grid point for lengths {lengths}: {found}")


def _the_score_reads_what_a_base_can_move() -> None:
    plan = memplan.plan_of(_live(), memplan.STANDING)
    first, second = plan.island_ids()
    s0, s1 = memplan.score(plan, first), memplan.score(plan, second)
    # island 0: slots 0..64, 64..96, 96..224, 224..416 with regions 2 and 4 never live
    # together, so the peak is 64 + 128 + 192; island 1: 1888 bytes end 16 short of the
    # island's top with a 16-byte gap before the last slot
    ensure((s0.footprint, s0.span_used, s0.unused_reservation, s0.padding)
           == (384, 416, 32, 0), f"island {first}: {s0}")
    ensure((s1.footprint, s1.span_used, s1.unused_reservation, s1.padding)
           == (1888, 1904, 16, 16), f"island {second}: {s1}")
    moved = memplan.with_bases(plan, {6: 192})
    ensure(memplan.score(moved, first).span_used == 384
           and memplan.footprint(moved, tuple(r for r in moved.regions()
                                              if moved.island_of(r) == first)) == 384,
           "moving a base moves the span and never the footprint")
    ensure(memplan.base_is_quantized(moved, 6),
           "a moved base states its granule count and the check multiplies it back")
    odd = memplan.with_bases(plan, {6: 225})
    ensure(not memplan.base_is_quantized(odd, 6),
           "a base off its granule is refused by the check and not rounded by the move")


def _the_export_is_the_tracked_artifact() -> None:
    root = corpus_mod.find_root()
    text = memplan.emit(root)
    ensure('"standing": "demo_plan"' in text and '"lists_unread"' in text,
           "the export names its standing plan and what it left unread")
    ensure(text == (root / memplan.ARTIFACT).read_text(encoding="utf-8", newline=""),
           f"the tracked {memplan.ARTIFACT} is not what this emitter writes; "
           f"regenerate it with `{memplan.REPAIR}`")
    ensure("\r" not in text and text.endswith("\n"), "LF throughout and one at the end")


def _check_reports_the_first_differing_byte_line() -> None:
    text = "first\nsecond\n"
    with (sandbox_tree({memplan.ARTIFACT: text}) as root,
          patch.object(corpus_mod, "find_root", return_value=root),
          patch.object(memplan, "emit", return_value=text)):
        path = root / memplan.ARTIFACT
        for data, status, message in (
            (text.encode("utf-8"), 0, "byte-identical"),
            (b"first\r\nsecond\n", 1, "line 1"),
            (b"first\nsecond", 1, "line 2"),
            (b"first\n\xff\n", 1, "line 2"),
            (b"first\nsecond\n\n", 1, "line 3"),
            (None, 1, "not in the working tree"),
        ):
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            with redirect_stdout(StringIO()) as output:
                code = placement.main(["check"])
            ensure(code == status and message in output.getvalue(), output.getvalue())


def cases() -> list[Case]:
    return [
        Case("the-reader-reads-the-live-file", _the_reader_reads_the_live_file),
        Case("a-shape-the-reader-does-not-read-is-refused",
             _a_shape_the_reader_does_not_read_is_refused),
        Case("a-prefixed-declaration-is-read", _a_prefixed_declaration_is_read),
        Case("a-declaration-under-the-shared-grammar-is-read",
             _a_declaration_under_the_shared_grammar_is_read),
        Case("a-flag-before-a-brace-is-the-braces", _a_flag_before_a_brace_is_the_braces),
        Case("a-declaration-the-reader-does-not-take-is-refused",
             _a_declaration_the_reader_does_not_take_is_refused),
        Case("inline-lists-and-aliases-are-exported", _inline_lists_and_aliases_are_exported),
        Case("a-plan-completed-from-a-base-is-refused",
             _a_plan_completed_from_a_base_is_refused),
        Case("the-granule-port-is-the-entrys-own-figures",
             _the_granule_port_is_the_entry_s_own_figures),
        Case("the-port-agrees-with-the-proof-file-on-every-plan",
             _the_port_agrees_with_the_proof_file_on_every_plan),
        Case("admission-cli-status-matches-verdict", _admission_cli_status_matches_verdict),
        Case("candidate-plans-share-fixed-source-facts", _candidate_plans_share_fixed_source_facts),
        Case("the-enumerator-is-complete-over-the-toy",
             _the_enumerator_is_complete_over_the_toy),
        Case("pruned-counts-match-unpruned-grids", _pruned_counts_match_unpruned_grids),
        Case("the-score-reads-what-a-base-can-move", _the_score_reads_what_a_base_can_move),
        Case("the-export-is-the-tracked-artifact", _the_export_is_the_tracked_artifact),
        Case("check-reports-first-differing-byte-line", _check_reports_the_first_differing_byte_line),
    ]
