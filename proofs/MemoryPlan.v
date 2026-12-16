(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   MemoryPlan.v

   Statement and reference model for the two-class static memory plan, its
   placement WCET delta, and its second-class domain provenance labels,
   expressed in [ApexTheorem.v](ApexTheorem.v)'s parameterized record style over
   [CyclicExecutive.v](CyclicExecutive.v) and [ProofSupport.v](ProofSupport.v).

   Governing obligations:
   - Whole-program slot plan and live-range coloring: compile-time allocation
     and free points (R-08-011), collapse of over-reservation toward the proven
     simultaneous peak (R-08-012), decidable interference side condition over
     overlapping live ranges (R-08-014), island containment (R-08-012c), and
     exhaustive physical-byte accounting (R-08-045).
   - Two static latency classes and placement WCET delta: two latency classes
     entering Section 11 as fixed read-latency constants with no cache,
     migration, tiering, or runtime promotion (R-15-164, R-15-247, R-15-247m;
     see [memory_class.sail](../model/model/core/memory_class.sail)); named
     region-kind placement and criterion-driven application-payload placement
     (R-15-247s); interpreter object arenas on the second class and interpreter
     body on the first class, raising the origin-pool ceiling `P` within the
     same first-class budget (R-14-009, R-14-010, R-14-015); and hard-task/hot
     code on the first class with an admission-visible WCET delta for
     second-class code charged into Section 11's interval arithmetic (R-11-006,
     R-11-009, R-11-015, R-11-015a, R-15-247j).
   - Capability-granule alignment: exact representability at R-15-007c's
     two-regime granule (byte-exact below 128 bytes, coarsest power of two
     within `length / 2^6` above 128 bytes; see
     [test_capability.sail](../model/model/unit_tests/test_capability.sail)),
     discharged against the slot plan and its composition-time `Narrowing`
     stride/offset geometry (R-15-007k).
   - Second-class domain provenance labels: every second-class power domain
     beside R-15-189f's power vector and R-15-189g's island containment is
     labeled `ImageDerived` or `SessionDerived` from the regions its declared
     extent meets, restricting `RETAINED` (R-15-247k) to image-derived domains
     (R-15-247t). Re-entry retention (R-15-190b) lives in
     [DischargeSequence.v](DischargeSequence.v) and reset-table release points
     (R-15-198a) live in [ResetTable.v](ResetTable.v).

   Key readings and open register boundaries:
   1. With every cache deleted (R-15-164), each class's fetch constant is its
      read-latency constant (`first_fetch`, `second_fetch`), and a region's
      placement delta is `fetches_of r * (second_fetch - first_fetch)`. Because
      natural subtraction truncates at zero and R-11-015a forbids unsupported
      tightening, `first_fetch <= second_fetch` is an explicit admission check.
   2. `placed_by_name` fixes the twenty region kinds named in R-15-247s and
      R-15-247j plus `InterpreterBody` (R-14-015); `ApplicationPayload` is
      placed by the composition's `cycle_critical` predicate (`FirstClass` when
      cycle-critical, `SecondClass` for bulk).
   3. Two regions may share a physical slot whenever their half-open live
      intervals `[live_from, live_to)` are disjoint (`NoInterference`,
      R-08-012, R-08-014).
   4. Above 128 bytes, `quantum` selects the coarsest power of two inside the
      `[length / 128, length / 64]` band (R-15-007c, R-15-007k); raw integer
      division (`192 / 64 = 3`) is refuted because non-power-of-two granules
      admit unrepresentable odd bases.
   5. Open boundaries remain with their register owners: closing the region-kind
      enumeration beyond the named floor (R-15-247s), deriving per-region fetch
      counts from executable control-flow paths (R-11-015, R-15-247j), and
      enumerating per-member origin-pool regions (R-14-009, R-14-015).

   Non-vacuity (R-05-163, R-05-165, R-05-166):
   - Every obligation is proved for the specification and refuted on generated
     and single-defect mutations following
     [SupervisionTree.v](SupervisionTree.v)'s family style: 256 class-assignment
     masks (`all_masks`), placement-list deletions and duplications (`drop_at`,
     `insert_at`), three nine-rung WCET delta ladders across frame slots, and
     single-defect plans isolating latency inversion, slot overlap, island
     escape, granule misalignment, and out-of-range slot indices.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-163 R-05-164 R-05-165 R-05-166 R-08-011 R-08-012 R-08-012c R-08-014
      R-08-045 R-09-019 R-10-001 R-11-006 R-11-009 R-11-015 R-11-015a R-11-020 R-14-009 R-14-010
      R-14-015 R-15-007c R-15-007k R-15-164 R-15-247 R-15-247j R-15-247k R-15-247m R-15-247r
      R-15-247s R-15-247t R-15-189e R-15-189f R-15-189g R-15-190a R-15-190b R-15-198a R-15-228
      R-15-228a R-18-004b
   SHA256: e077c1d13a501fe35cdd84ed4a084eb957a431baaef1a5e203e3dd5804fe35fc
   (*| END derived |*)
   ========================================================================= *)

Require ProofSupport.

Require Import CyclicExecutive.
From Stdlib Require Arith.PeanoNat.

(* -------------------------------------------------------------------------
   Shared collection implementations and compatibility lemmas live in
   ProofSupport. Numeric and domain-specific helpers remain local.
   ------------------------------------------------------------------------- *)

Definition any_of {A : Type} (p : A -> bool) (l : list A) : bool := @ProofSupport.any_of A p l.

Definition map_over {A B : Type} (f : A -> B) (l : list A) : list B := @ProofSupport.map_over A B f l.

Definition filter_of {A : Type} (p : A -> bool) (l : list A) : list A := @ProofSupport.filter_of A p l.

(* 0 through n-1, in that order: the index set the roster and the
   generators below range over. *)
Definition upto (n : nat) : list nat := @ProofSupport.upto n.

Definition before_last (n : nat) : nat := @ProofSupport.before_last n.

(* The nth member of a list, or the declared fallback past its end. What
   the fallback is for is reading a per-region declaration at an index the
   roster does not carry: R-08-045 charges every physical byte to a line
   item, so a region outside the roster declares nothing rather than
   declaring something arbitrary. *)
Fixpoint at_list {A : Type} (l : list A) (n : nat) (d : A) : A :=
  match l with
  | nil => d
  | cons x r => match n with 0 => x | S k => at_list r k d end
  end.

Definition occurrences (u : nat) (l : list nat) : nat :=
  ProofSupport.occurrences_by Nat.eqb u l.

(* Implication as a boolean, written out rather than taken from a library
   for the reason above. *)
Definition only_if (a b : bool) : bool := @ProofSupport.only_if a b.

Lemma andb_split : forall a b : bool, andb a b = true -> a = true /\ b = true.
Proof. exact ProofSupport.andb_split. Qed.

Lemma andb_join : forall a b : bool, a = true -> b = true -> andb a b = true.
Proof. exact ProofSupport.andb_join. Qed.

Lemma only_if_elim :
  forall a b : bool, only_if a b = true -> a = true -> b = true.
Proof. exact ProofSupport.only_if_elim. Qed.

(* And the other direction, which is what a completeness proof needs: a
   boolean implication holds wherever the implication does. *)
Lemma only_if_intro :
  forall a b : bool, (a = true -> b = true) -> only_if a b = true.
Proof.
  intros a b H. destruct a; simpl; [ exact (H eq_refl) | reflexivity ].
Qed.

Lemma all_of_const :
  forall (A : Type) (p : A -> bool) (l : list A),
    (forall x : A, p x = true) -> all_of p l = true.
Proof. exact ProofSupport.all_of_const. Qed.

Lemma all_of_app :
  forall (A : Type) (p : A -> bool) (l r : list A),
    all_of p (app l r) = true -> all_of p l = true /\ all_of p r = true.
Proof. exact ProofSupport.all_of_app. Qed.

Lemma all_of_app_join :
  forall (A : Type) (p : A -> bool) (l r : list A),
    all_of p l = true -> all_of p r = true -> all_of p (app l r) = true.
Proof. exact ProofSupport.all_of_app_join. Qed.

Lemma any_of_app_true :
  forall (A : Type) (p : A -> bool) (l r : list A),
    orb (any_of p l) (any_of p r) = true -> any_of p (app l r) = true.
Proof.
  intros A p l r. induction l as [ | x s IH ]; intros H.
  - exact H.
  - simpl in H. simpl. destruct (p x); [ reflexivity | exact (IH H) ].
Qed.

(* Reading a conjunction over an index set back at one of its members, and
   at one of its positions. The first is what lets an obligation over the
   roster be stated of an arbitrary region rather than only computed over
   a demo one; the second is what lets a generated family's fact be stated
   as a bounded quantifier over the index rather than only as the
   enumeration that decided it. *)
Lemma leb_split : forall v k : nat, Nat.leb v k = true -> Nat.ltb v k = true \/ v = k.
Proof. exact ProofSupport.nat_leb_split. Qed.

Lemma all_of_upto :
  forall (p : nat -> bool) (n v : nat),
    all_of p (upto n) = true -> Nat.ltb v n = true -> p v = true.
Proof. exact ProofSupport.all_of_upto. Qed.

(* And the same conjunction built rather than read, which is what turns a
   boolean check over the roster into a decision procedure for the
   obligation stated over it: with this direction and the one above, a
   check answering false refutes the property rather than reporting that
   the check moved. *)
Lemma ltb_succ_r : forall v k : nat, Nat.ltb v k = true -> Nat.ltb v (S k) = true.
Proof. intros v k. rewrite !PeanoNat.Nat.ltb_lt. apply PeanoNat.Nat.lt_lt_succ_r. Qed.

Lemma ltb_succ_diag : forall k : nat, Nat.ltb k (S k) = true.
Proof. intros k. apply PeanoNat.Nat.ltb_lt, PeanoNat.Nat.lt_succ_diag_r. Qed.

Lemma all_of_upto_intro :
  forall (p : nat -> bool) (n : nat),
    (forall v : nat, Nat.ltb v n = true -> p v = true) ->
    all_of p (upto n) = true.
Proof.
  intros p n. induction n as [ | k IH ]; intros H.
  - reflexivity.
  - apply (all_of_app_join nat p (upto k) (cons k nil)).
    + apply IH. intros v Hv. exact (H v (ltb_succ_r v k Hv)).
    + simpl. apply andb_join; [ exact (H k (ltb_succ_diag k)) | reflexivity ].
Qed.

Lemma any_of_upto_intro :
  forall (p : nat -> bool) (n v : nat),
    Nat.ltb v n = true -> p v = true -> any_of p (upto n) = true.
Proof.
  intros p n. induction n as [ | k IH ]; intros v Hv Hp.
  - discriminate Hv.
  - apply (any_of_app_true nat p (upto k) (cons k nil)).
    simpl in Hv. destruct (leb_split v k Hv) as [ Hlt | Heq ].
    + rewrite (IH v Hlt Hp). reflexivity.
    + rewrite <- Heq. simpl. rewrite Hp.
      destruct (any_of p (upto v)); reflexivity.
Qed.

Lemma all_of_at :
  forall (A : Type) (p : A -> bool) (l : list A) (d : A) (n : nat),
    all_of p l = true -> Nat.ltb n (count_of l) = true -> p (at_list l n d) = true.
Proof.
  intros A p l d. induction l as [ | x r IH ]; intros n Hall Hn.
  - discriminate Hn.
  - simpl in Hall. destruct (andb_split _ _ Hall) as [ Hx Hr ].
    destruct n as [ | k ]; simpl.
    + exact Hx.
    + simpl in Hn. exact (IH k Hr Hn).
Qed.

(* -------------------------------------------------------------------------
   Arithmetic adapters to Rocq Stdlib's PeanoNat.Nat theorems. The upstream
   proofs are by the Rocq Development Team, INRIA, CNRS and contributors;
   PeanoNat credits Evgeny Makarov (INRIA, 2007). Stdlib V9.2.0 is fixed by
   tools/opam/rocq.lock; source and licensing are recorded in
   docs/assurance/proof-reuse/foundations.md and THIRD-PARTY.md. No upstream source
   is copied here. R-05-163's native assumption audit follows these theorem
   references transitively, including dependencies outside the prelude.
   ------------------------------------------------------------------------- *)

Lemma add_0_r : forall n : nat, n + 0 = n.
Proof. exact PeanoNat.Nat.add_0_r. Qed.

Lemma add_succ_r : forall n m : nat, n + S m = S (n + m).
Proof. exact PeanoNat.Nat.add_succ_r. Qed.

Lemma add_comm : forall n m : nat, n + m = m + n.
Proof. exact PeanoNat.Nat.add_comm. Qed.

Lemma add_assoc : forall n m k : nat, n + (m + k) = n + m + k.
Proof. exact PeanoNat.Nat.add_assoc. Qed.

Lemma mul_add_distr_l : forall a b c : nat, a * (b + c) = a * b + a * c.
Proof. exact PeanoNat.Nat.mul_add_distr_l. Qed.

Lemma sub_diag : forall n : nat, n - n = 0.
Proof. exact PeanoNat.Nat.sub_diag. Qed.

Lemma sub_0_r : forall n : nat, n - 0 = n.
Proof. exact PeanoNat.Nat.sub_0_r. Qed.

Lemma mul_0_r : forall n : nat, n * 0 = 0.
Proof. exact PeanoNat.Nat.mul_0_r. Qed.

Lemma add_sub_cancel : forall n m : nat, Nat.leb n m = true -> n + (m - n) = m.
Proof.
  intros n m H. rewrite PeanoNat.Nat.add_comm.
  apply PeanoNat.Nat.sub_add, PeanoNat.Nat.leb_le. exact H.
Qed.

Lemma ltb_add_pos :
  forall n k : nat, Nat.ltb 0 k = true -> Nat.ltb n (n + k) = true.
Proof. intros n k. rewrite !PeanoNat.Nat.ltb_lt. apply PeanoNat.Nat.lt_add_pos_r. Qed.

Lemma leb_refl : forall n : nat, Nat.leb n n = true.
Proof. exact PeanoNat.Nat.leb_refl. Qed.

Lemma leb_trans :
  forall a b c : nat, Nat.leb a b = true -> Nat.leb b c = true -> Nat.leb a c = true.
Proof. exact ProofSupport.nat_leb_trans. Qed.

Lemma ltb_leb_false : forall n m : nat, Nat.ltb m n = true -> Nat.leb n m = false.
Proof. intros n m. rewrite PeanoNat.Nat.ltb_lt, PeanoNat.Nat.leb_gt. trivial. Qed.

Lemma leb_add_l : forall n k : nat, Nat.leb n (n + k) = true.
Proof. intros n k. apply PeanoNat.Nat.leb_le, PeanoNat.Nat.le_add_r. Qed.

Lemma leb_add_r : forall n k : nat, Nat.leb n (k + n) = true.
Proof. intros n k. apply PeanoNat.Nat.leb_le, PeanoNat.Nat.le_add_l. Qed.

Lemma add_le_mono :
  forall a b c d : nat,
    Nat.leb a b = true -> Nat.leb c d = true -> Nat.leb (a + c) (b + d) = true.
Proof. intros a b c d. rewrite !PeanoNat.Nat.leb_le. apply PeanoNat.Nat.add_le_mono. Qed.

Lemma mul_le_mono_l :
  forall a b c : nat, Nat.leb b c = true -> Nat.leb (a * b) (a * c) = true.
Proof. intros a b c. rewrite !PeanoNat.Nat.leb_le. apply PeanoNat.Nat.mul_le_mono_l. Qed.

Lemma eqb_true : forall n m : nat, Nat.eqb n m = true -> n = m.
Proof. intros n m. exact (proj1 (PeanoNat.Nat.eqb_eq n m)). Qed.

Lemma eqb_refl : forall n : nat, Nat.eqb n n = true.
Proof. exact PeanoNat.Nat.eqb_refl. Qed.

(* A refused comparison read the other way, which is what a search that
   stops needs: the step it declined is the step past its own bound. *)
Lemma leb_false_ltb : forall n m : nat, Nat.leb n m = false -> Nat.ltb m n = true.
Proof. intros n m. rewrite PeanoNat.Nat.leb_gt, PeanoNat.Nat.ltb_lt. trivial. Qed.

Lemma leb_succ_false : forall n : nat, Nat.leb (S n) n = false.
Proof. intros n. apply PeanoNat.Nat.leb_gt, PeanoNat.Nat.lt_succ_diag_r. Qed.

Lemma leb_mul_self :
  forall a x : nat, Nat.leb 1 a = true -> Nat.leb x (a * x) = true.
Proof.
  intros a x H. destruct a as [ | k ]; [ discriminate H | ].
  simpl. exact (leb_add_l x (k * x)).
Qed.

(* What a prefix leaves: a bound over a sum read as a bound over the tail,
   which is the arithmetic of an index past a band's own slots. *)
Lemma leb_sub_of_add :
  forall a b i : nat, Nat.leb (a + b) i = true -> Nat.leb b (i - a) = true.
Proof. intros a b i. rewrite !PeanoNat.Nat.leb_le. apply PeanoNat.Nat.le_add_le_sub_l. Qed.

Lemma count_of_app :
  forall (A : Type) (l r : list A),
    count_of (app l r) = count_of l + count_of r.
Proof. exact ProofSupport.count_of_app. Qed.

(* The helpers' own floors, so that the day one of them stops deciding is
   the day it says so. Each is a base case no other check below reaches. *)

Example the_empty_disjunction_fails : any_of (fun _ : nat => true) nil = false := eq_refl.

Example before_last_of_nothing : before_last 0 = 0 := eq_refl.

Example the_index_set_of_three : upto 3 = cons 0 (cons 1 (cons 2 nil)) := eq_refl.

Example the_fallback_past_the_end :
  at_list (cons 7 (cons 8 nil)) 0 3 = 7
  /\ at_list (cons 7 (cons 8 nil)) 1 3 = 8
  /\ at_list (cons 7 (cons 8 nil)) 2 3 = 3 := conj eq_refl (conj eq_refl eq_refl).

Example nothing_occurs_in_nothing :
  occurrences 1 nil = 0 /\ occurrences 1 (cons 1 (cons 2 (cons 1 nil))) = 2 :=
  conj eq_refl eq_refl.

Example a_filter_that_keeps_nothing :
  filter_of (fun _ : nat => false) (cons 1 (cons 2 nil)) = nil
  /\ filter_of (fun n => Nat.ltb 1 n) (cons 1 (cons 2 nil)) = cons 2 nil :=
  conj eq_refl eq_refl.

Example a_map_over_nothing : map_over S (nil : list nat) = nil := eq_refl.

Example only_if_is_implication :
  cons (only_if true true) (cons (only_if true false)
  (cons (only_if false true) (cons (only_if false false) nil)))
  = cons true (cons false (cons true (cons true nil))) := eq_refl.

(* =========================================================================
   The one closed enumeration, and the one that is not closed. The classes
   are closed because R-15-247 closes them at two. The region kinds are not:
   the two lists below are read from R-15-247s's own words term by term,
   R-14-015 adds the one kind neither list carries, and R-08-045's charge
   adds the term that entry answers by criterion rather than by name, but
   no entry says these are all the kinds a composition may place (gap a).
   So this inductive is the register's own names plus the by-criterion arm,
   and it carries no count.
   ========================================================================= *)

(* R-15-247's two static latency classes under one placement discipline.
   A second class is a second constant and not a hierarchy, so there is no
   third constructor and no ordering between these two. *)
Inductive MemClass : Type :=
| FirstClass    (* bespoke volatile 6T SRAM, the scalar working set and
                   every cycle-critical array                              *)
| SecondClass.  (* oxide-semiconductor 2T0C decks, bulk                    *)

(* R-15-247s's two lists, in that entry's own order and with its own terms,
   with R-15-247j's hard-task and hot code closing the first and R-14-015's
   arenas standing in the second; beside them the one kind R-14-015 places
   by name and neither list carries (reading 5); and last the term of
   R-08-045's charge that entry answers without naming, which is placed by
   criterion and not by name (reading 4). *)
Inductive RegionKind : Type :=
(* the first list *)
| ScalarWorkingSet
| CycleCriticalArray
| KernelObjects
| Stacks
| RegisterSaveAreas
| DmaWindows
| Rings
| GrantSlots
| QuarantineEntries
| RecoveryWorkspaces
| ServerScalarWorkingSets
| HardTaskAndHotCode           (* R-15-247j                                *)
(* the second list *)
| BulkByVolume
| Framebuffers
| Images
| VectorAndMatrixExtents
| InterpreterObjectArenas      (* R-14-015                                 *)
| MediaBuffers
| ColdStaticallyPlacedCode
| ModelWeights
(* named by R-14-015 and carried by neither list *)
| InterpreterBody
(* R-08-045's tenth charged term, placed by criterion and not by name *)
| ApplicationPayload.

Definition all_classes : list MemClass :=
  cons FirstClass (cons SecondClass nil).

(* R-15-247s's first list in that entry's own order, with R-15-247j's
   hard-task and hot code closing it. Twelve terms and not eleven: the
   servers' scalar working sets are the entry's eleventh. *)
Definition first_class_list : list RegionKind :=
  cons ScalarWorkingSet (cons CycleCriticalArray
  (cons KernelObjects (cons Stacks
  (cons RegisterSaveAreas (cons DmaWindows
  (cons Rings (cons GrantSlots
  (cons QuarantineEntries (cons RecoveryWorkspaces
  (cons ServerScalarWorkingSets (cons HardTaskAndHotCode nil))))))))))).

(* And its second list, with R-14-015's arenas standing in it. *)
Definition second_class_list : list RegionKind :=
  cons BulkByVolume (cons Framebuffers
  (cons Images (cons VectorAndMatrixExtents
  (cons InterpreterObjectArenas (cons MediaBuffers
  (cons ColdStaticallyPlacedCode (cons ModelWeights nil))))))).

Definition listed_kinds : list RegionKind :=
  app first_class_list second_class_list.

(* The kinds the register places by name, which is the two lists and
   R-14-015's interpreter body. The by-criterion term is deliberately not
   here: it is placed, and it is not placed by name. *)
Definition named_kinds : list RegionKind :=
  app listed_kinds (cons InterpreterBody nil).

(* Every kind this file can express. It is a floor and not a total, so
   nothing below counts it (gap a). *)
Definition all_kinds : list RegionKind :=
  app named_kinds (cons ApplicationPayload nil).

(* Which class the register itself puts each kind on, where it puts it by
   name (reading 4). This is a definition and not a field: R-15-247s places
   twenty of these by name and R-14-015 the twenty-first, so a composition
   choosing here would be a composition amending the register. The one term
   it does not name answers `None`, which is not an omission but that
   entry's own "answered without being named". *)
Definition placed_by_name (k : RegionKind) : option MemClass :=
  match k with
  | ScalarWorkingSet => Some FirstClass
  | CycleCriticalArray => Some FirstClass
  | KernelObjects => Some FirstClass
  | Stacks => Some FirstClass
  | RegisterSaveAreas => Some FirstClass
  | DmaWindows => Some FirstClass
  | Rings => Some FirstClass
  | GrantSlots => Some FirstClass
  | QuarantineEntries => Some FirstClass
  | RecoveryWorkspaces => Some FirstClass
  | ServerScalarWorkingSets => Some FirstClass
  | HardTaskAndHotCode => Some FirstClass
  | BulkByVolume => Some SecondClass
  | Framebuffers => Some SecondClass
  | Images => Some SecondClass
  | VectorAndMatrixExtents => Some SecondClass
  | InterpreterObjectArenas => Some SecondClass
  | MediaBuffers => Some SecondClass
  | ColdStaticallyPlacedCode => Some SecondClass
  | ModelWeights => Some SecondClass
  | InterpreterBody => Some FirstClass
  | ApplicationPayload => None
  end.

(* R-15-247s's criterion, as a criterion: ownership is no part of a latency
   criterion, so what decides an application payload's class is whether the
   part is cycle-critical, its cycle-critical part being carried by the
   scalar working set and every cycle-critical array the first list opens
   with and its bulk by the bulk by volume the second opens with. The
   judgment itself is the composition's and is a field of the plan. *)
Definition criterion_class (critical : bool) : MemClass :=
  if critical then FirstClass else SecondClass.

Definition class_eqb (c d : MemClass) : bool :=
  match c, d with
  | FirstClass, FirstClass => true
  | SecondClass, SecondClass => true
  | _, _ => false
  end.

Lemma class_eqb_refl : forall c : MemClass, class_eqb c c = true.
Proof. intros c. destruct c; reflexivity. Qed.

Lemma class_eqb_true : forall c d : MemClass, class_eqb c d = true -> c = d.
Proof.
  intros c d. destruct c; destruct d; intros H; try discriminate H; reflexivity.
Qed.

Definition kind_eqb (k j : RegionKind) : bool :=
  match k, j with
  | ScalarWorkingSet, ScalarWorkingSet => true
  | CycleCriticalArray, CycleCriticalArray => true
  | KernelObjects, KernelObjects => true
  | Stacks, Stacks => true
  | RegisterSaveAreas, RegisterSaveAreas => true
  | DmaWindows, DmaWindows => true
  | Rings, Rings => true
  | GrantSlots, GrantSlots => true
  | QuarantineEntries, QuarantineEntries => true
  | RecoveryWorkspaces, RecoveryWorkspaces => true
  | ServerScalarWorkingSets, ServerScalarWorkingSets => true
  | HardTaskAndHotCode, HardTaskAndHotCode => true
  | BulkByVolume, BulkByVolume => true
  | Framebuffers, Framebuffers => true
  | Images, Images => true
  | VectorAndMatrixExtents, VectorAndMatrixExtents => true
  | InterpreterObjectArenas, InterpreterObjectArenas => true
  | MediaBuffers, MediaBuffers => true
  | ColdStaticallyPlacedCode, ColdStaticallyPlacedCode => true
  | ModelWeights, ModelWeights => true
  | InterpreterBody, InterpreterBody => true
  | ApplicationPayload, ApplicationPayload => true
  | _, _ => false
  end.

Lemma kind_eqb_refl : forall k : RegionKind, kind_eqb k k = true.
Proof. intros k. destruct k; reflexivity. Qed.

Lemma kind_eqb_true : forall k j : RegionKind, kind_eqb k j = true -> k = j.
Proof.
  intros k j. destruct k; destruct j; intros H; try discriminate H; reflexivity.
Qed.

(* The counts, checked by conversion rather than claimed, each one a count
   the entry cited beside it closes outright in its own words. The day an
   entry moves a term across the boundary is the day one of them stops
   holding. There is deliberately no count over `all_kinds`: no entry
   closes that enumeration (gap a). *)
Example there_are_two_latency_classes : count_of all_classes = 2 := eq_refl.

Example the_first_list_names_twelve_kinds : count_of first_class_list = 12 := eq_refl.

Example the_second_list_names_eight_kinds : count_of second_class_list = 8 := eq_refl.

Example the_two_lists_name_twenty_kinds : count_of listed_kinds = 20 := eq_refl.

Example the_entries_place_twenty_one_kinds_by_name :
  count_of named_kinds = 21 := eq_refl.

(* The partition itself, computed rather than described: each of
   R-15-247s's two lists carries exactly the class that entry puts it on,
   read from the entry's own two lists and from no table over them. *)
Example the_first_list_is_all_first_class :
  all_of (fun k => if placed_by_name k is Some c
                   then class_eqb c FirstClass
                   else false) first_class_list = true := eq_refl.

Example the_second_list_is_all_second_class :
  all_of (fun k => if placed_by_name k is Some c
                   then class_eqb c SecondClass
                   else false) second_class_list = true := eq_refl.

(* The three placements the register makes by name outside R-15-247s's own
   two lists, so that a rewrite of any one of the three moves a conversion
   here rather than passing silently. *)
Example the_three_placements_named_by_their_own_entries :
  placed_by_name HardTaskAndHotCode = Some FirstClass
  /\ placed_by_name InterpreterObjectArenas = Some SecondClass
  /\ placed_by_name InterpreterBody = Some FirstClass :=
  conj eq_refl (conj eq_refl eq_refl).

(* Reading 5 as a computation rather than a remark: the kind R-14-015 places
   is the one the two lists do not carry, and the term R-08-045's charge
   names as the arenas is in the second list, so the criterion's closure
   clause reaches the arenas and not the body. *)
Example the_interpreter_body_is_in_neither_list :
  any_of (fun k => kind_eqb k InterpreterBody) listed_kinds = false
  /\ any_of (fun k => kind_eqb k InterpreterBody) named_kinds = true
  /\ any_of (fun k => kind_eqb k InterpreterObjectArenas) listed_kinds = true :=
  conj eq_refl (conj eq_refl eq_refl).

(* And reading 4's other half: the one term neither list names is the one
   the register places by criterion, and it is the only such term here. *)
Example one_kind_is_placed_by_criterion_and_not_by_name :
  any_of (fun k => kind_eqb k ApplicationPayload) named_kinds = false
  /\ count_of (filter_of (fun k => if placed_by_name k is Some _ then false else true)
                         all_kinds) = 1 := conj eq_refl eq_refl.

(* The entry's own sentence about where the criterion sends each half,
   taken as a conversion: a payload's cycle-critical part is carried by the
   kinds the first list opens with and its bulk by the kind the second opens
   with, so the criterion's two answers are those carriers' own classes. *)
Example the_criterion_agrees_with_the_carriers_the_entry_names :
  placed_by_name ScalarWorkingSet = Some (criterion_class true)
  /\ placed_by_name CycleCriticalArray = Some (criterion_class true)
  /\ placed_by_name BulkByVolume = Some (criterion_class false) :=
  conj eq_refl (conj eq_refl eq_refl).

(* =========================================================================
   The plan: everything the register leaves to composition. Fields rather
   than Parameters, because a top-level Parameter prints as an assumption
   and fails the R-05-163 gate.
   ========================================================================= *)

Record Plan : Type := {

  (* --- R-08-011's roster of placed regions. A region is an index below
         this count, the whole-program plan fixing the roster at
         composition exactly as it fixes each slot ------------------------ *)

  region_count : nat;
  kind_of : nat -> RegionKind;
  cycle_critical : nat -> bool; (* R-15-247s's criterion, per region
                                   (reading 4): the judgment the plan reads
                                   rather than assumes                     *)
  class_of : nat -> MemClass;   (* the plan's own assignment (reading 4)   *)

  (* --- R-08-011's slot assignment and R-08-012's live-range colouring:
         a base, a length, and the interval of R-08-011's event order
         that R-08-014's side condition is decided against --------------- *)

  base_of : nat -> nat;
  length_of : nat -> nat;
  live_from : nat -> nat;
  live_to : nat -> nat;

  (* --- R-15-007k's quantization, checked against the counts the plan
         declares (reading 8). The granule itself is not here: R-15-007c
         fixes it as a function of the object's length ------------------- *)

  base_granules : nat -> nat;
  length_granules_of : nat -> nat;

  (* --- R-08-012c's island containment, read from the bank/macro/tier to
         island map the plan consumes and never writes ------------------- *)

  island_of : nat -> nat;
  island_base : nat -> nat;
  island_span : nat -> nat;

  (* --- R-15-247's two per-class constants, each entering section 11 as
         one fixed latency constant, R-11-015's derived count of fetches a
         region's code costs, and the frame slot the region's code runs in,
         which is the slot its delta is charged to (readings 1 and 2) ----- *)

  first_fetch : nat;
  second_fetch : nat;
  fetch_count : nat -> nat;
  slot_of : nat -> nat;

  (* --- the plan's own placement list, which is what R-08-045's charge is
         read over: every region claimed by one line item and nothing
         claimed that the roster does not carry --------------------------- *)

  placed : list nat;

  (* --- R-14-009's pool of P identical origin compartments, R-14-010's
         ceiling over it, and R-18-004b's first-class budget the ceiling is
         scored against (gap d) ------------------------------------------- *)

  origin_regions : list nat;
  fixed_first_class : nat;
  first_budget : nat
}.

(* =========================================================================
   The class assignment (R-15-247, R-15-247j, R-14-015, R-15-247s).

   An assignment is stated as an arbitrary function from a region to a
   class, so a plan that places a region on the wrong class is expressible
   and the theorems below have something to exclude. What the register
   places by name it places by name, and what it answers by criterion the
   plan's own cycle-criticality judgment decides (reading 4).
   ========================================================================= *)

Definition Assignment : Type := nat -> MemClass.

Definition register_place (p : Plan) (r : nat) : MemClass :=
  if placed_by_name (p.(kind_of) r) is Some c then c
  else criterion_class (p.(cycle_critical) r).

Definition spec_assign (p : Plan) : Assignment := register_place p.

Definition places_ok (p : Plan) (a : Assignment) : bool :=
  all_of (fun r => class_eqb (a r) (register_place p r)) (upto p.(region_count)).

Definition PlacesAsTheRegisterPlaces (p : Plan) (a : Assignment) : Prop :=
  forall r : nat, Nat.ltb r p.(region_count) = true -> a r = register_place p r.

Lemma places_ok_sound :
  forall (p : Plan) (a : Assignment),
    places_ok p a = true -> PlacesAsTheRegisterPlaces p a.
Proof.
  intros p a H r Hr. unfold places_ok in H.
  exact (class_eqb_true _ _
           (all_of_upto (fun s => class_eqb (a s) (register_place p s))
                        p.(region_count) r H Hr)).
Qed.

(* S1 (R-15-247's placement discipline, R-15-247s's two lists and its
   criterion): the specification's assignment is the register's own
   placement read off each region's kind where the register names it and
   off the plan's cycle-criticality judgment where it does not, stated of
   an arbitrary plan rather than computed over a demo one. *)
(*| discharges: R-15-247, R-15-247s |*)
Theorem the_specification_places_as_the_register_places :
  forall p : Plan, PlacesAsTheRegisterPlaces p (spec_assign p).
Proof. intros p r _. reflexivity. Qed.

Theorem the_specification_assignment_passes_the_check :
  forall p : Plan, places_ok p (spec_assign p) = true.
Proof.
  intros p. unfold places_ok, spec_assign.
  apply all_of_const. intros r. apply class_eqb_refl.
Qed.

(* -------------------------------------------------------------------------
   The placements the register makes by name, stated apart from the whole
   assignment and apart from each other. They are separate obligations and
   not one stated three times: each is broken below by a construction that
   satisfies the others, and the whole assignment is broken by a
   construction that satisfies all of them.
   ------------------------------------------------------------------------- *)

Definition PlacesKindOn (p : Plan) (a : Assignment) (k : RegionKind)
                        (c : MemClass) : Prop :=
  forall r : nat,
    Nat.ltb r p.(region_count) = true ->
    kind_eqb (p.(kind_of) r) k = true -> a r = c.

(* R-15-247j: all section 11 hard-task code and all hot code on the first
   class. *)
Definition HardTaskCodeIsFirstClass (p : Plan) (a : Assignment) : Prop :=
  PlacesKindOn p a HardTaskAndHotCode FirstClass.

(* R-14-015: the arenas are second-class regions. *)
Definition ArenasAreSecondClass (p : Plan) (a : Assignment) : Prop :=
  PlacesKindOn p a InterpreterObjectArenas SecondClass.

(* R-14-015: and the interpreter body is first-class. *)
Definition TheInterpreterBodyIsFirstClass (p : Plan) (a : Assignment) : Prop :=
  PlacesKindOn p a InterpreterBody FirstClass.

(* R-15-247s's other half, which the plan reads rather than assumes: a term of
   R-08-045's charge the entry answers without naming is placed by criterion,
   so a region the register does not name lands where the composition's
   cycle-criticality judgment puts it and nowhere else. *)
Definition PlacesPayloadsByTheCriterion (p : Plan) (a : Assignment) : Prop :=
  forall r : nat,
    Nat.ltb r p.(region_count) = true ->
    placed_by_name (p.(kind_of) r) = None ->
    a r = criterion_class (p.(cycle_critical) r).

Lemma whole_placement_gives_each :
  forall (p : Plan) (a : Assignment) (k : RegionKind) (c : MemClass),
    PlacesAsTheRegisterPlaces p a -> placed_by_name k = Some c ->
    PlacesKindOn p a k c.
Proof.
  intros p a k c H Hk r Hr Hj.
  assert (Hi : p.(kind_of) r = k) by exact (kind_eqb_true _ _ Hj).
  rewrite (H r Hr). unfold register_place. rewrite Hi. rewrite Hk. reflexivity.
Qed.

(* S1a, S1b and S1c (R-15-247j, R-14-015): each of the three by-name
   placements follows from the whole assignment, and each is stated so that
   a construction breaking it alone can be exhibited. *)
(*| discharges: R-15-247j |*)
Theorem the_specification_places_hard_task_code_first :
  forall p : Plan, HardTaskCodeIsFirstClass p (spec_assign p).
Proof.
  intros p. exact (whole_placement_gives_each p (spec_assign p) HardTaskAndHotCode
                     FirstClass (the_specification_places_as_the_register_places p)
                     eq_refl).
Qed.

(*| discharges: R-14-015 |*)
Theorem the_specification_places_the_arenas_second :
  forall p : Plan, ArenasAreSecondClass p (spec_assign p).
Proof.
  intros p. exact (whole_placement_gives_each p (spec_assign p)
                     InterpreterObjectArenas SecondClass
                     (the_specification_places_as_the_register_places p) eq_refl).
Qed.

(*| discharges: R-14-015 |*)
Theorem the_specification_places_the_interpreter_body_first :
  forall p : Plan, TheInterpreterBodyIsFirstClass p (spec_assign p).
Proof.
  intros p. exact (whole_placement_gives_each p (spec_assign p) InterpreterBody
                     FirstClass (the_specification_places_as_the_register_places p)
                     eq_refl).
Qed.

(* S1d (R-15-247s's criterion clause): and the placement the register makes
   by criterion, stated of an arbitrary plan. *)
(*| discharges: R-15-247s |*)
Theorem the_specification_places_payloads_by_the_criterion :
  forall p : Plan, PlacesPayloadsByTheCriterion p (spec_assign p).
Proof.
  intros p r _ H. unfold spec_assign, register_place. rewrite H. reflexivity.
Qed.

(* -------------------------------------------------------------------------
   The mutations of an assignment a refutation needs, generated from a kind
   rather than authored per construction: everything the register places is
   placed as the register places it, except the one kind named, which is
   moved.
   ------------------------------------------------------------------------- *)

Definition demote (k : RegionKind) (p : Plan) : Assignment := fun r =>
  if kind_eqb (p.(kind_of) r) k then SecondClass else register_place p r.

Definition promote (k : RegionKind) (p : Plan) : Assignment := fun r =>
  if kind_eqb (p.(kind_of) r) k then FirstClass else register_place p r.

(* And the twins, stated of an arbitrary plan: moving one kind leaves every
   other by-name placement standing. *)
Lemma demote_keeps_other_placements :
  forall (p : Plan) (k j : RegionKind) (c : MemClass),
    kind_eqb j k = false -> placed_by_name j = Some c ->
    PlacesKindOn p (demote k p) j c.
Proof.
  intros p k j c Hjk Hj r _ Hr.
  assert (Hi : p.(kind_of) r = j) by exact (kind_eqb_true _ _ Hr).
  unfold demote. rewrite Hi. rewrite Hjk. unfold register_place.
  rewrite Hi. rewrite Hj. reflexivity.
Qed.

Lemma promote_keeps_other_placements :
  forall (p : Plan) (k j : RegionKind) (c : MemClass),
    kind_eqb j k = false -> placed_by_name j = Some c ->
    PlacesKindOn p (promote k p) j c.
Proof.
  intros p k j c Hjk Hj r _ Hr.
  assert (Hi : p.(kind_of) r = j) by exact (kind_eqb_true _ _ Hr).
  unfold promote. rewrite Hi. rewrite Hjk. unfold register_place.
  rewrite Hi. rewrite Hj. reflexivity.
Qed.

(* The construction R-15-247s excludes by name, and it is the one this file
   would ship if `cycle_critical` were a constructor rather than a judgment:
   a placement that reads the payload's name and puts every payload on one
   class whatever the criterion says. Ownership is no part of a latency
   criterion, and a placement by name is exactly the ownership reading. *)
Definition by_name_payload_assign (c : MemClass) (p : Plan) : Assignment := fun r =>
  if placed_by_name (p.(kind_of) r) is Some d then d else c.

(* Its twin: it agrees with the register on every kind the register names,
   so what refutes it is the criterion and not a mis-placement. *)
Theorem the_by_name_payload_placement_keeps_every_named_placement :
  forall (c : MemClass) (p : Plan) (k : RegionKind) (d : MemClass),
    placed_by_name k = Some d -> PlacesKindOn p (by_name_payload_assign c p) k d.
Proof.
  intros c p k d Hk r _ Hr.
  assert (Hi : p.(kind_of) r = k) by exact (kind_eqb_true _ _ Hr).
  unfold by_name_payload_assign. rewrite Hi. rewrite Hk. reflexivity.
Qed.

(* =========================================================================
   The class is decided once, at composition (R-15-247, R-15-247r).

   A placer is stated over an arbitrary runtime observation and required
   not to vary with it, which is "no cache, no migration, no tiering, no
   wake-on-access and no runtime promotion" as a property rather than as an
   absence. R-15-247r names the temptation and this is it excluded.
   ========================================================================= *)

Definition Observation : Type := nat -> nat.

Definition Placer : Type := Observation -> Assignment.

Definition spec_placer (p : Plan) : Placer := fun _ => spec_assign p.

Definition DecidedOnceAtComposition (pl : Placer) : Prop :=
  forall (o1 o2 : Observation) (r : nat), pl o1 r = pl o2 r.

(* S2 (R-15-247's own criterion: no instruction, no fault and no power
   transition moves a region across the boundary). *)
(*| discharges: R-15-247 |*)
Theorem the_specification_placer_is_decided_once :
  forall p : Plan, DecidedOnceAtComposition (spec_placer p).
Proof. intros p o1 o2 r. reflexivity. Qed.

(* The two constructions R-15-247 excludes, in each direction. The
   threshold is a parameter rather than a literal: a construction the
   register refuses still may not carry a magnitude this file invented. *)
Definition promoting_placer (p : Plan) (threshold : nat) : Placer := fun o r =>
  if Nat.ltb threshold (o r) then FirstClass else spec_assign p r.

Definition demoting_placer (p : Plan) (threshold : nat) : Placer := fun o r =>
  if Nat.ltb threshold (o r) then SecondClass else spec_assign p r.

(* =========================================================================
   The fetch constant and the placement delta (R-15-247j, R-15-247,
   R-15-164, R-11-015).

   Reading 1: with every cache deleted there is no instruction cache and
   nothing to amortize, so a fetch is a read of whichever class the code
   resides on, with no separate fetch constant to declare. Reading 2: what the
   placement multiplies is the count of fetches R-11-015's max-path sum already
   carries, so the delta is a product and not a per-region constant.
   ========================================================================= *)

Definition fetch_constant (p : Plan) (c : MemClass) : nat :=
  if c is FirstClass then p.(first_fetch) else p.(second_fetch).

Lemma fetch_constant_first :
  forall p : Plan, fetch_constant p FirstClass = p.(first_fetch).
Proof. intros p. reflexivity. Qed.

Lemma fetch_constant_second :
  forall p : Plan, fetch_constant p SecondClass = p.(second_fetch).
Proof. intros p. reflexivity. Qed.

(* R-15-247j's delta: what a region's placement costs over what the same
   code would cost on the first class. Reading 3: the difference truncates,
   so a composition declaring a faster second class carries no credit. *)
Definition placement_delta (p : Plan) (a : Assignment) (r : nat) : nat :=
  p.(fetch_count) r * (fetch_constant p (a r) - p.(first_fetch)).

Definition per_fetch_delta (p : Plan) (a : Assignment) (r : nat) : nat :=
  fetch_constant p (a r) - p.(first_fetch).

(* The declared side condition reading 3 names, stated of a plan rather
   than assumed of the machine, beside what it buys: under it the delta is
   faithful rather than truncated, the first-class constant plus the
   per-fetch delta being exactly the constant of the class the region sits
   on. Both are properties of an arbitrary plan, and a plan breaking the
   first and exhibiting the truncation that follows is below. *)
Definition SecondClassIsNoFaster (p : Plan) : Prop :=
  Nat.leb p.(first_fetch) p.(second_fetch) = true.

Definition DeltaIsFaithful (p : Plan) : Prop :=
  forall (a : Assignment) (r : nat),
    p.(first_fetch) + per_fetch_delta p a r = fetch_constant p (a r).

Theorem the_delta_is_faithful_under_the_side_condition :
  forall p : Plan, SecondClassIsNoFaster p -> DeltaIsFaithful p.
Proof.
  intros p H a r. unfold per_fetch_delta. destruct (a r).
  - rewrite (fetch_constant_first p). apply add_sub_cancel. apply leb_refl.
  - rewrite (fetch_constant_second p). apply add_sub_cancel. exact H.
Qed.

(* And the delta is that per-fetch quantity taken as many times as R-11-015's
   derivation counts a fetch (reading 2), stated as an identity so the two
   halves cannot drift. *)
Theorem the_delta_is_the_count_times_the_per_fetch_delta :
  forall (p : Plan) (a : Assignment) (r : nat),
    placement_delta p a r = p.(fetch_count) r * per_fetch_delta p a r.
Proof. intros p a r. reflexivity. Qed.

(* S3a (R-15-247j): first-class placement carries no delta at all, which is
   why the rule prices second-class code and says nothing about the first. *)
(*| discharges: R-15-247j |*)
Theorem the_first_class_carries_no_delta :
  forall (p : Plan) (a : Assignment) (r : nat),
    a r = FirstClass -> placement_delta p a r = 0.
Proof.
  intros p a r H. unfold placement_delta. rewrite H.
  rewrite (fetch_constant_first p). rewrite (sub_diag p.(first_fetch)).
  apply mul_0_r.
Qed.

(* S3b (R-15-247s): the boundary is latency-criticality and nothing else,
   so a composition whose two constants coincide carries no delta whatever
   the placement. What separates the classes in this arithmetic is the pair
   of constants and never the class's name. *)
Theorem equal_constants_carry_no_delta :
  forall (p : Plan) (a : Assignment) (r : nat),
    p.(second_fetch) = p.(first_fetch) -> placement_delta p a r = 0.
Proof.
  intros p a r H. unfold placement_delta.
  assert (Hc : fetch_constant p (a r) - p.(first_fetch) = 0).
  { destruct (a r).
    - rewrite (fetch_constant_first p). apply sub_diag.
    - rewrite (fetch_constant_second p). rewrite H. apply sub_diag. }
  rewrite Hc. apply mul_0_r.
Qed.

(* S3c (R-15-247j, R-11-015): the delta reads the placement and the count
   and nothing else, so two plans agreeing on the two class constants and
   on a region's fetch count charge that region alike under one
   assignment. Stated over an arbitrary delta, which is what makes the
   construction below a refutation rather than a remark. *)
Definition Delta : Type := Plan -> Assignment -> nat -> nat.

Definition DeltaReadsThePlacementAlone (d : Delta) : Prop :=
  forall (p q : Plan) (a b : Assignment) (r : nat),
    p.(first_fetch) = q.(first_fetch) ->
    p.(second_fetch) = q.(second_fetch) ->
    p.(fetch_count) r = q.(fetch_count) r ->
    a r = b r ->
    d p a r = d q b r.

(*| discharges: R-15-247j |*)
Theorem the_placement_delta_reads_the_placement_alone :
  DeltaReadsThePlacementAlone placement_delta.
Proof.
  intros p q a b r H1 H2 H3 H4. unfold placement_delta.
  rewrite H3. rewrite H4. destruct (b r).
  - rewrite (fetch_constant_first p). rewrite (fetch_constant_first q).
    rewrite H1. reflexivity.
  - rewrite (fetch_constant_second p). rewrite (fetch_constant_second q).
    rewrite H1. rewrite H2. reflexivity.
Qed.

(* The construction R-11-015 excludes, and it is the tempting one: a delta
   priced by the region's bytes rather than by the fetches the derivation
   counts. R-11-015 derives a bound as a max-path sum over the typed
   control-flow graph, so a byte-priced placement reads a quantity that
   derivation does not carry. *)
Definition length_scaled_delta : Delta := fun p a r =>
  p.(length_of) r * (fetch_constant p (a r) - p.(first_fetch)).

(* Its twins: it still charges nothing on the first class and nothing where
   the two constants coincide, so what refutes it is the quantity it reads
   and not a different arithmetic. *)
Theorem the_length_scaled_delta_charges_nothing_on_the_first_class :
  forall (p : Plan) (a : Assignment) (r : nat),
    a r = FirstClass -> length_scaled_delta p a r = 0.
Proof.
  intros p a r H. unfold length_scaled_delta. rewrite H.
  rewrite (fetch_constant_first p). rewrite (sub_diag p.(first_fetch)).
  apply mul_0_r.
Qed.

Theorem the_length_scaled_delta_charges_nothing_where_the_constants_agree :
  forall (p : Plan) (a : Assignment) (r : nat),
    p.(second_fetch) = p.(first_fetch) -> length_scaled_delta p a r = 0.
Proof.
  intros p a r H. unfold length_scaled_delta.
  assert (Hc : fetch_constant p (a r) - p.(first_fetch) = 0).
  { destruct (a r).
    - rewrite (fetch_constant_first p). apply sub_diag.
    - rewrite (fetch_constant_second p). rewrite H. apply sub_diag. }
  rewrite Hc. apply mul_0_r.
Qed.

(* =========================================================================
   The join: the delta as an input to section 11 admission (R-15-247j's
   acceptance clause, R-11-006, R-11-009).

   Charging a region's delta into the declared bound of the slot that
   region's code runs in is what makes the delta an input rather than a
   report: the check it enters is the interval arithmetic
   CyclicExecutive.v states, with R-11-009's partition-switch constant
   already inside it, so one unit more of delta moves `admits`. Which slot
   is a field, so a frame's reserved band is chargeable and not only its
   discretionary focus, and a construction that charges the focus whatever
   the region declares is refuted below.
   ========================================================================= *)

Definition charge_slot {T : Type} (d : nat) (s : Slot T) : Slot T :=
  Build_Slot T (slot_width s) (slot_offset s) (slot_bound s + d) (slot_period s)
             (slot_tenant s).

(* The structural argument is the list and not the index, which decides
   what charging past the end of a band does: it is the identity, so a
   slot index the frame does not carry absorbs the whole delta and the
   frame is admitted exactly as it would have been with no delta at all.
   That is a consequence and not a convenience. It is stated as one below
   (`a_slot_the_frame_does_not_carry_absorbs_the_whole_delta`), which is
   why the plan's slot index carries an obligation of its own (reading 11)
   rather than being a field a composition may declare freely: without it
   a plan opts out of R-15-247j's acceptance clause by declaring a number.
   The plan that does exactly that is refuted below. *)
Fixpoint charge_nth {T : Type} (i d : nat) (l : list (Slot T))
                    {struct l} : list (Slot T) :=
  match l with
  | nil => nil
  | cons s r =>
      match i with
      | 0 => cons (charge_slot d s) r
      | S k => cons s (charge_nth k d r)
      end
  end.

Definition charge_band_at {T : Type} (i d : nat) (b : Band T) : Band T :=
  match i with
  | 0 => Build_Band T (charge_slot d (band_focus b)) (band_background b)
  | S k => Build_Band T (band_focus b) (charge_nth k d (band_background b))
  end.

Definition charge_frame_at {T : Type} (i d : nat) (f : Frame T) : Frame T :=
  if Nat.ltb i (count_of (reserved_band f))
  then Build_Frame T (major_frame f) (phase_offset f)
         (charge_nth i d (reserved_band f)) (discretionary_band f)
  else Build_Frame T (major_frame f) (phase_offset f) (reserved_band f)
         (charge_band_at (i - count_of (reserved_band f)) d
                         (discretionary_band f)).

Lemma charge_nth_app_lt :
  forall (T : Type) (i d : nat) (l1 l2 : list (Slot T)),
    Nat.ltb i (count_of l1) = true ->
    charge_nth i d (app l1 l2) = app (charge_nth i d l1) l2.
Proof.
  intros T i d l1. revert i. induction l1 as [ | x r IH ]; intros i l2 H.
  - discriminate H.
  - destruct i as [ | k ].
    + reflexivity.
    + simpl in H. simpl. rewrite (IH k l2 H). reflexivity.
Qed.

Lemma charge_nth_app_ge :
  forall (T : Type) (i d : nat) (l1 l2 : list (Slot T)),
    Nat.ltb i (count_of l1) = false ->
    charge_nth i d (app l1 l2) = app l1 (charge_nth (i - count_of l1) d l2).
Proof.
  intros T i d l1. revert i. induction l1 as [ | x r IH ]; intros i l2 H.
  - simpl. rewrite (sub_0_r i). reflexivity.
  - destruct i as [ | k ].
    + discriminate H.
    + simpl in H. simpl. rewrite (IH k l2 H). reflexivity.
Qed.

Lemma band_slots_charge_at :
  forall (T : Type) (i d : nat) (b : Band T),
    band_slots (charge_band_at i d b) = charge_nth i d (band_slots b).
Proof. intros T i d b. destruct i as [ | k ]; reflexivity. Qed.

Lemma major_frame_charge_at :
  forall (T : Type) (i d : nat) (f : Frame T),
    major_frame (charge_frame_at i d f) = major_frame f.
Proof.
  intros T i d f. unfold charge_frame_at.
  destruct (Nat.ltb i (count_of (reserved_band f))); reflexivity.
Qed.

Lemma frame_slots_charge_at :
  forall (T : Type) (i d : nat) (f : Frame T),
    frame_slots (charge_frame_at i d f) = charge_nth i d (frame_slots f).
Proof.
  intros T i d f. unfold charge_frame_at, frame_slots.
  destruct (Nat.ltb i (count_of (reserved_band f))) eqn:E.
  - exact (eq_sym (charge_nth_app_lt T i d (reserved_band f)
             (band_slots (discretionary_band f)) E)).
  - rewrite (charge_nth_app_ge T i d (reserved_band f)
               (band_slots (discretionary_band f)) E).
    exact (f_equal (app (reserved_band f))
             (band_slots_charge_at T (i - count_of (reserved_band f)) d
                (discretionary_band f))).
Qed.

(* Charging past the last slot the frame carries, which is the identity:
   the delta lands nowhere and the frame is the frame. What makes this a
   hole rather than a convenience is that `slot_of` is the plan's own
   field, so a plan declaring a number no frame answers to is a plan whose
   delta is not an input to admission at all. *)
Lemma charge_nth_past_the_end :
  forall (T : Type) (i d : nat) (l : list (Slot T)),
    Nat.leb (count_of l) i = true -> charge_nth i d l = l.
Proof.
  intros T i d l. revert i. induction l as [ | x r IH ]; intros i H.
  - reflexivity.
  - destruct i as [ | k ]; [ discriminate H | ].
    simpl in H. simpl. rewrite (IH k H). reflexivity.
Qed.

Lemma charge_band_past_the_end :
  forall (T : Type) (i d : nat) (b : Band T),
    Nat.leb (count_of (band_slots b)) i = true -> charge_band_at i d b = b.
Proof.
  intros T i d b H. destruct b as [ fo bg ].
  destruct i as [ | k ]; simpl in H.
  - discriminate H.
  - simpl. rewrite (charge_nth_past_the_end T k d bg H). reflexivity.
Qed.

Lemma charge_frame_past_the_end :
  forall (T : Type) (i d : nat) (f : Frame T),
    Nat.leb (count_of (frame_slots f)) i = true -> charge_frame_at i d f = f.
Proof.
  intros T i d f H. unfold frame_slots in H.
  rewrite (count_of_app (Slot T) (reserved_band f)
             (band_slots (discretionary_band f))) in H.
  unfold charge_frame_at.
  destruct (Nat.ltb i (count_of (reserved_band f))) eqn:E.
  - assert (Hc : Nat.leb (count_of (reserved_band f)) i = true)
      by exact (leb_trans (count_of (reserved_band f))
                  (count_of (reserved_band f)
                   + count_of (band_slots (discretionary_band f))) i
                  (leb_add_l (count_of (reserved_band f))
                     (count_of (band_slots (discretionary_band f)))) H).
    rewrite (ltb_leb_false _ _ E) in Hc. discriminate Hc.
  - rewrite (charge_band_past_the_end T (i - count_of (reserved_band f)) d
               (discretionary_band f)
               (leb_sub_of_add (count_of (reserved_band f))
                  (count_of (band_slots (discretionary_band f))) i H)).
    destruct f as [ mf po rb db ]. reflexivity.
Qed.

(* The delta enters the bound and never the layout: charging moves no
   offset and no width, so R-15-247j's WCET delta cannot turn an admitted
   frame into an overlapping one and the only clause it can move is the one
   R-11-006 states over widths. *)
Lemma disjoint_from_charge_head :
  forall (T : Type) (d : nat) (s : Slot T) (l : list (Slot T)),
    disjoint_from (charge_slot d s) l = disjoint_from s l.
Proof.
  intros T d s l. induction l as [ | t r IH ].
  - reflexivity.
  - simpl. rewrite IH. reflexivity.
Qed.

Lemma disjoint_from_charge_nth :
  forall (T : Type) (i d : nat) (s : Slot T) (l : list (Slot T)),
    disjoint_from s (charge_nth i d l) = disjoint_from s l.
Proof.
  intros T i d s l. revert i. induction l as [ | x r IH ]; intros i.
  - reflexivity.
  - destruct i as [ | k ].
    + reflexivity.
    + simpl. rewrite (IH k). reflexivity.
Qed.

Lemma pairwise_disjoint_charge_nth :
  forall (T : Type) (i d : nat) (l : list (Slot T)),
    pairwise_disjoint (charge_nth i d l) = pairwise_disjoint l.
Proof.
  intros T i d l. revert i. induction l as [ | x r IH ]; intros i.
  - reflexivity.
  - destruct i as [ | k ]; simpl.
    + rewrite (disjoint_from_charge_head T d x r). reflexivity.
    + rewrite (disjoint_from_charge_nth T k d x r). rewrite (IH k). reflexivity.
Qed.

(* S4a (R-15-247j, R-11-006): the delta is a bound and not a relayout, at
   whichever slot it is charged to. *)
(*| discharges: R-15-247j |*)
Theorem charging_moves_no_offset_and_no_width :
  forall (T : Type) (i d : nat) (f : Frame T),
    pairwise_disjoint (frame_slots (charge_frame_at i d f))
    = pairwise_disjoint (frame_slots f).
Proof.
  intros T i d f. rewrite (frame_slots_charge_at T i d f).
  exact (pairwise_disjoint_charge_nth T i d (frame_slots f)).
Qed.

(* An admission is stated over an arbitrary composition, plan, assignment,
   region and frame, so a check that reports the delta beside its verdict
   rather than consuming it, and a check that charges it to the wrong slot,
   are both expressible. *)
Definition Admission : Type :=
  forall c : Composition, Plan -> Assignment -> nat -> Frame (Tenant c) -> bool.

Definition spec_admission : Admission := fun c p a r f =>
  admits c (charge_frame_at (p.(slot_of) r) (placement_delta p a r) f).

(* This is a one-region probe for the laws below. Whole-plan timing
   admission is plan_timing_admission, which accumulates all regions. *)

(* R-15-247j's own words read the other way: the delta computed, published
   beside the schedule, and not consumed. It is the construction that
   entry's acceptance clause excludes by name. *)
Definition reporting_admission : Admission := fun c _ _ _ f => admits c f.

(* And the construction that consumes the delta but charges it to a slot
   the region does not run in: the discretionary focus, whatever the plan
   declares. A frame's reserved band is where R-11-020 puts the identical
   band every rung shares, so a hard-task slot that lives there can never
   be charged at all under this reading. *)
Definition focus_charging_admission : Admission := fun c p a r f =>
  admits c (charge_frame_at (count_of (reserved_band f))
              (placement_delta p a r) f).

Definition CountsTheDelta (adm : Admission) : Prop :=
  forall (c : Composition) (p : Plan) (a : Assignment) (r : nat)
         (f : Frame (Tenant c)),
    admits c (charge_frame_at (p.(slot_of) r) (placement_delta p a r) f) = false ->
    adm c p a r f = false.

Definition ChargesTheRegionSOwnSlot (adm : Admission) : Prop :=
  forall (c : Composition) (p : Plan) (a : Assignment) (r : nat)
         (f : Frame (Tenant c)),
    adm c p a r f
    = admits c (charge_frame_at (p.(slot_of) r) (placement_delta p a r) f).

(* S4b (R-15-247j): the specification's admission refuses whatever the
   charged arithmetic refuses, which is the acceptance clause's "an input
   to section 11 admission rather than a report about it" as a property. *)
(*| discharges: R-15-247j |*)
Theorem the_specification_admission_counts_the_delta :
  CountsTheDelta spec_admission.
Proof. intros c p a r f H. exact H. Qed.

(* S4d (R-15-247j, R-11-020): and it is the check that charges the slot the
   region's code runs in, which is what ties a region index to a bound
   rather than to whichever slot the frame happens to open with. What the
   property decides is pointwise agreement with that check and not the slot
   alone, so it excludes every admission differing from it anywhere,
   `brittle_admission` included (limit i); what isolates the slot is the
   pair of witnesses beside the refutation below, which read one plan at
   the region's own slot and at the frame's focus. *)
(*| discharges: R-15-247j |*)
Theorem the_specification_admission_charges_the_region_s_own_slot :
  ChargesTheRegionSOwnSlot spec_admission.
Proof. intros c p a r f. reflexivity. Qed.

(* -------------------------------------------------------------------------
   Reading 11: which slot indices a plan may declare, and what happens where
   it declares one the frame does not carry.

   R-15-247j's acceptance clause makes the delta an input to section 11
   admission, and the arithmetic it is an input to is stated over the
   frame's own slot list. Charging past the end of that list is the
   identity, so a plan declaring an index past it is admitted exactly as
   the uncharged frame is: the delta is computed, lands nowhere, and the
   acceptance clause is opted out of by a self-declared number. The range
   is the frame's rather than the plan's, so the obligation is stated of a
   plan against a frame and is conjoined with R-08-045's charge below.
   ------------------------------------------------------------------------- *)

Definition slot_indices_held {T : Type} (p : Plan) (f : Frame T) : bool :=
  all_of (fun r => Nat.ltb (p.(slot_of) r) (count_of (frame_slots f)))
         (upto p.(region_count)).

Definition ChargesOnlySlotsTheFrameHolds {T : Type} (p : Plan)
                                         (f : Frame T) : Prop :=
  forall r : nat,
    Nat.ltb r p.(region_count) = true ->
    Nat.ltb (p.(slot_of) r) (count_of (frame_slots f)) = true.

Lemma slot_indices_held_sound :
  forall (T : Type) (p : Plan) (f : Frame T),
    slot_indices_held p f = true -> ChargesOnlySlotsTheFrameHolds p f.
Proof.
  intros T p f H r Hr. unfold slot_indices_held in H.
  exact (all_of_upto _ p.(region_count) r H Hr).
Qed.

Lemma slot_indices_held_complete :
  forall (T : Type) (p : Plan) (f : Frame T),
    ChargesOnlySlotsTheFrameHolds p f -> slot_indices_held p f = true.
Proof.
  intros T p f H. unfold slot_indices_held. apply all_of_upto_intro. exact H.
Qed.

(* S4e (R-15-247j's acceptance clause): the consequence stated, which is
   what makes the obligation above an obligation and not a tidiness. At a
   slot index the frame does not carry, the specification's own admission
   is the uncharged verdict whatever the delta, so one unit more of delta
   moves nothing and the input stops being an input. *)
Theorem a_slot_the_frame_does_not_carry_absorbs_the_whole_delta :
  forall (c : Composition) (p : Plan) (a : Assignment) (r : nat)
         (f : Frame (Tenant c)),
    Nat.leb (count_of (frame_slots f)) (p.(slot_of) r) = true ->
    spec_admission c p a r f = admits c f.
Proof.
  intros c p a r f H. unfold spec_admission.
  rewrite (charge_frame_past_the_end (Tenant c) (p.(slot_of) r)
             (placement_delta p a r) f H).
  reflexivity.
Qed.

(* And the general reason a reporting admission cannot count: it is a
   function of the frame alone, so it cannot depend on the plan at all.
   Stated over an arbitrary composition, plan and assignment, which is what
   makes the refutation below a witness rather than the whole content. *)
Definition IgnoresThePlan (adm : Admission) : Prop :=
  forall (c : Composition) (p q : Plan) (a b : Assignment) (r s : nat)
         (f : Frame (Tenant c)),
    adm c p a r f = adm c q b s f.

Theorem the_reporting_admission_ignores_the_plan :
  IgnoresThePlan reporting_admission.
Proof. intros c p q a b r s f. reflexivity. Qed.

(* The focus-charging construction's twin: wherever the plan does charge
   the region to the frame's focus, the two agree, so what refutes it is
   the slot it reads and not a different arithmetic. *)
Theorem the_focus_charging_admission_agrees_at_the_focus :
  forall (c : Composition) (p : Plan) (a : Assignment) (r : nat)
         (f : Frame (Tenant c)),
    p.(slot_of) r = count_of (reserved_band f) ->
    focus_charging_admission c p a r f = spec_admission c p a r f.
Proof.
  intros c p a r f H. unfold focus_charging_admission, spec_admission.
  rewrite H. reflexivity.
Qed.

(* -------------------------------------------------------------------------
   The second obligation, and it is a second one: a delta is a cost, so a
   smaller one never refuses more. Counting the delta and being monotone in
   it are separate, which the constructions below make machine-checked
   rather than asserted: the reporting admission is monotone and counts
   nothing, and the brittle one counts the delta and is not monotone.
   ------------------------------------------------------------------------- *)

(* The arithmetic of the bound clause, stated over the full boundary
   cost as an anonymous term rather than by name: R-11-009's boundary is
   BoundaryCost.v's and this file consumes the check that carries it
   without restating either. *)
Lemma charged_bound_mono :
  forall b d e sw x : nat,
    Nat.leb d e = true ->
    Nat.leb (b + e + x) sw = true ->
    Nat.leb (b + d + x) sw = true.
Proof.
  intros b d e sw x Hde H.
  apply (leb_trans (b + d + x) (b + e + x) sw); [ | exact H ].
  apply add_le_mono; [ | apply leb_refl ].
  apply add_le_mono; [ apply leb_refl | exact Hde ].
Qed.

Lemma slot_fits_charge_mono :
  forall (c : Composition) (mf d e : nat) (s : Slot (Tenant c)),
    Nat.leb d e = true ->
    slot_fits c mf (charge_slot e s) = true ->
    slot_fits c mf (charge_slot d s) = true.
Proof.
  intros c mf d e s Hde H. unfold slot_fits in H |- *. simpl in H |- *.
  destruct (andb_split _ _ H) as [ Hcases Hbody ].
  destruct (andb_split _ _ Hbody) as [ H1 H2 ].
  destruct (andb_split _ _ H2) as [ H3 H4 ].
  apply andb_join; [ exact Hcases | ].
  apply andb_join; [ exact H1 | ].
  apply andb_join; [ | exact H4 ].
  exact (charged_bound_mono (slot_bound s) d e (slot_width s) _ Hde H3).
Qed.

Lemma all_of_fits_charge_nth_mono :
  forall (c : Composition) (mf i d e : nat) (l : list (Slot (Tenant c))),
    Nat.leb d e = true ->
    all_of (slot_fits c mf) (charge_nth i e l) = true ->
    all_of (slot_fits c mf) (charge_nth i d l) = true.
Proof.
  intros c mf i d e l. revert i. induction l as [ | x r IH ]; intros i Hde H.
  - exact H.
  - destruct i as [ | k ]; simpl in H; simpl;
      destruct (andb_split _ _ H) as [ Hx Hr ].
    + apply andb_join; [ exact (slot_fits_charge_mono c mf d e x Hde Hx) | exact Hr ].
    + apply andb_join; [ exact Hx | exact (IH k Hde Hr) ].
Qed.

(* S4c (R-15-247j): a smaller delta is admitted wherever a larger one is,
   stated of an arbitrary composition, slot index and frame. This is what
   makes the margin below a margin rather than a coincidence. *)
Theorem a_smaller_delta_is_admitted_wherever_a_larger_one_is :
  forall (c : Composition) (i d e : nat) (f : Frame (Tenant c)),
    Nat.leb d e = true ->
    admits c (charge_frame_at i e f) = true ->
    admits c (charge_frame_at i d f) = true.
Proof.
  intros c i d e f Hde H. unfold admits in H |- *.
  rewrite (major_frame_charge_at (Tenant c) i e f) in H.
  rewrite (frame_slots_charge_at (Tenant c) i e f) in H.
  rewrite (major_frame_charge_at (Tenant c) i d f).
  rewrite (frame_slots_charge_at (Tenant c) i d f).
  destruct (andb_split _ _ H) as [ Hfits Hdisj ].
  apply andb_join.
  - exact (all_of_fits_charge_nth_mono c (major_frame f) i d e (frame_slots f)
             Hde Hfits).
  - rewrite (pairwise_disjoint_charge_nth (Tenant c) i d (frame_slots f)).
    rewrite (pairwise_disjoint_charge_nth (Tenant c) i e (frame_slots f)) in Hdisj.
    exact Hdisj.
Qed.

Definition MonotoneInTheDelta (adm : Admission) : Prop :=
  forall (c : Composition) (p : Plan) (a b : Assignment) (r : nat)
         (f : Frame (Tenant c)),
    Nat.leb (placement_delta p a r) (placement_delta p b r) = true ->
    adm c p b r f = true -> adm c p a r f = true.

Theorem the_specification_admission_is_monotone_in_the_delta :
  MonotoneInTheDelta spec_admission.
Proof.
  intros c p a b r f Hle H.
  exact (a_smaller_delta_is_admitted_wherever_a_larger_one_is c (p.(slot_of) r)
           (placement_delta p a r) (placement_delta p b r) f Hle H).
Qed.

(* The reporting admission is monotone and counts nothing, so monotonicity
   alone is not the obligation. *)
Theorem the_reporting_admission_is_monotone :
  MonotoneInTheDelta reporting_admission.
Proof. intros c p a b r f _ H. exact H. Qed.

(* And the focus-charging one is monotone too, so what separates it from
   the specification is the slot alone. *)
Theorem the_focus_charging_admission_is_monotone :
  MonotoneInTheDelta focus_charging_admission.
Proof.
  intros c p a b r f Hle H.
  exact (a_smaller_delta_is_admitted_wherever_a_larger_one_is c
           (count_of (reserved_band f))
           (placement_delta p a r) (placement_delta p b r) f Hle H).
Qed.

(* And a construction that counts the delta and is not monotone: it refuses
   a frame whose delta is zero, which is a first-class placement refused for
   having cost nothing. It satisfies CountsTheDelta because a conjunction
   refuses wherever its first conjunct does. *)
Definition brittle_admission : Admission := fun c p a r f =>
  andb (admits c (charge_frame_at (p.(slot_of) r) (placement_delta p a r) f))
       (Nat.ltb 0 (placement_delta p a r)).

Theorem the_brittle_admission_counts_the_delta :
  CountsTheDelta brittle_admission.
Proof.
  intros c p a r f H. unfold brittle_admission. rewrite H. reflexivity.
Qed.

(* =========================================================================
   Exact representability, discharged against the slot plan (R-15-007k) at
   R-15-007c's granule.

   Reading 8: the granule is not a declaration, and above the threshold it
   is a bound rather than a value. R-15-007c makes bounds byte-exact for
   objects below 128 bytes at any base and rounds the representable region
   outward above that at a granularity of *at worst* the length over 2^6,
   which bounds the encoding's granule without naming it, and fixes the
   exponent as the field the decoder derives the length mantissa's top bits
   from, which makes every granule the encoding can use a power of two.
   R-15-007k lays each object at *its representable alignment* and at a
   granule-quantized length and constrains a split of an array to that
   array's representable granule, so it is per region and it is the
   coarsest alignment the entry's bound admits: aligning finer than the
   encoding rounds admits a base the encoding cannot represent, and the
   entry states only the worst case, so the worst case is what the plan
   lays to. The quantum is therefore four clauses and not one equation,
   each a check a quantum can fail: byte-exact below the threshold; above
   it, no coarser than the length over 2^6 and coarse enough that doubling
   it would leave that bound; and, at every length, a power of two. What
   the plan declares is the two granule counts, and
   both equations are checks a plan can fail. Reading 9: a narrowable
   subobject's address is a composition-time slot base plus a
   composition-time offset plus a dynamic index times a composition-time
   stride, and its length is its type's.
   ========================================================================= *)

(* The encoding's own exponent, which is what a granule is a power of.
   R-15-007c fixes the exponent as the field that lets the top mantissa be
   stored in six bits and derived into eight, so the granule is 2^e and the
   doubling below is that exponent stepping rather than a magnitude this
   file chose. *)
Fixpoint pow2 (e : nat) : nat :=
  match e with 0 => 1 | S k => 2 * pow2 k end.

Lemma pow2_step : forall e : nat, pow2 (S e) = 2 * pow2 e.
Proof. intros e. reflexivity. Qed.

Lemma mul_two : forall x : nat, 2 * x = x + x.
Proof. intros x. simpl. rewrite (add_0_r x). reflexivity. Qed.

Lemma pow2_pos : forall e : nat, Nat.leb 1 (pow2 e) = true.
Proof.
  intros e. induction e as [ | k IH ].
  - reflexivity.
  - rewrite (pow2_step k).
    exact (leb_trans 1 (pow2 k) (2 * pow2 k) IH (leb_mul_self 2 (pow2 k) eq_refl)).
Qed.

(* Why the length is fuel enough for its own exponent search: a power of
   two outruns its exponent. *)
Lemma len_lt_pow2 : forall n : nat, Nat.ltb n (pow2 n) = true.
Proof.
  intros n. induction n as [ | k IH ].
  - reflexivity.
  - rewrite (pow2_step k). rewrite (mul_two (pow2 k)).
    exact (add_le_mono 1 (pow2 k) (S k) (pow2 k) (pow2_pos k) IH).
Qed.

(* Whether a number is a granule the encoding can align on, decided rather
   than asserted: the exponent of a power of two is smaller than the power,
   so the search range is the number itself. *)
Definition is_pow2 (n : nat) : bool :=
  any_of (fun e => Nat.eqb n (pow2 e)) (upto n).

Lemma a_power_of_two_is_recognized : forall e : nat, is_pow2 (pow2 e) = true.
Proof.
  intros e. unfold is_pow2.
  exact (any_of_upto_intro (fun x => Nat.eqb (pow2 e) (pow2 x)) (pow2 e) e
           (len_lt_pow2 e) (eqb_refl (pow2 e))).
Qed.

Example a_granule_the_encoding_can_align_on_and_two_it_cannot :
  is_pow2 1 = true /\ is_pow2 2 = true /\ is_pow2 3 = false
  /\ is_pow2 4 = true /\ is_pow2 6 = false /\ is_pow2 0 = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* The exponent search, which is R-15-007c's bound read as the bound it is:
   step while 2^6 times the next power of two still fits inside the length,
   and stop where it does not. The fuel is the length itself, which
   `len_lt_pow2` shows is past enough, and the step is bound once so the
   search costs one pass and not three. *)
Fixpoint granule_exponent (fuel len : nat) : nat :=
  match fuel with
  | 0 => 0
  | S f =>
      let e := granule_exponent f len in
      if Nat.leb (64 * (2 * pow2 e)) len then S e else e
  end.

Lemma granule_exponent_step :
  forall f len : nat,
    granule_exponent (S f) len
    = if Nat.leb (64 * (2 * pow2 (granule_exponent f len))) len
      then S (granule_exponent f len)
      else granule_exponent f len.
Proof. intros f len. reflexivity. Qed.

Example the_exponent_of_no_fuel : granule_exponent 0 1024 = 0 := eq_refl.

(* R-15-007c's own two figures, and this file's only two magnitudes from
   that entry: byte-exact below 128 bytes, and from that threshold the
   coarsest power of two whose 2^6 multiple still fits inside the length. *)
Definition representable_granule (len : nat) : nat :=
  if Nat.leb len 127 then 1 else pow2 (granule_exponent len len).

Definition Quantum : Type := nat -> nat.

Definition spec_quantum : Quantum := representable_granule.

Definition ByteExactBelowTheThreshold (q : Quantum) : Prop :=
  forall len : nat, Nat.leb len 127 = true -> q len = 1.

(* "At worst the length over 2^6", stated by multiplying the granule back
   rather than by dividing: a granule of which 2^6 fit inside the length is
   exactly a granule no coarser than the length over 2^6. *)
Definition NoCoarserThanTheLengthOverTheSixthPower (q : Quantum) : Prop :=
  forall len : nat, Nat.ltb 127 len = true -> Nat.leb (64 * q len) len = true.

(* And the other side of "lays each object at its representable
   alignment": the plan aligns to the worst case the entry admits, so
   doubling the granule would leave the bound. Without this clause a
   plan-wide granule of one byte satisfies the bound everywhere. *)
Definition TheCoarsestGranuleWithinThatBound (q : Quantum) : Prop :=
  forall len : nat,
    Nat.ltb 127 len = true -> Nat.ltb len (64 * (2 * q len)) = true.

(* And the clause the two bounds do not decide: the encoding's granule is a
   power of two, so a granule inside the bound that is not one is no
   alignment the encoding has. *)
Definition AlignsOnAPowerOfTwo (q : Quantum) : Prop :=
  forall len : nat, is_pow2 (q len) = true.

(*| discharges: R-15-007c |*)
Theorem the_specification_quantum_is_byte_exact_below_the_threshold :
  ByteExactBelowTheThreshold spec_quantum.
Proof.
  intros len H. unfold spec_quantum, representable_granule. rewrite H. reflexivity.
Qed.

Lemma granule_exponent_within_the_bound :
  forall fuel len : nat,
    Nat.ltb 127 len = true ->
    Nat.leb (64 * pow2 (granule_exponent fuel len)) len = true.
Proof.
  intros fuel. induction fuel as [ | f IH ]; intros len H.
  - exact (leb_trans 64 128 len eq_refl H).
  - rewrite (granule_exponent_step f len).
    destruct (Nat.leb (64 * (2 * pow2 (granule_exponent f len))) len) eqn:E.
    + exact E.
    + exact (IH len H).
Qed.

(* The search either stopped, which is the coarsest granule inside the
   bound, or it never stopped and its exponent is the whole fuel. *)
Lemma granule_exponent_stopped_or_unspent :
  forall fuel len : nat,
    Nat.ltb len (64 * (2 * pow2 (granule_exponent fuel len))) = true
    \/ granule_exponent fuel len = fuel.
Proof.
  intros fuel. induction fuel as [ | f IH ]; intros len.
  - right. reflexivity.
  - rewrite (granule_exponent_step f len).
    destruct (Nat.leb (64 * (2 * pow2 (granule_exponent f len))) len) eqn:E.
    + destruct (IH len) as [ Hlt | Heq ].
      * rewrite (ltb_leb_false _ _ Hlt) in E. discriminate E.
      * right. rewrite Heq. reflexivity.
    + left. exact (leb_false_ltb _ _ E).
Qed.

(*| discharges: R-15-007c |*)
Theorem the_specification_quantum_is_no_coarser_than_the_bound :
  NoCoarserThanTheLengthOverTheSixthPower spec_quantum.
Proof.
  intros len H. unfold spec_quantum, representable_granule.
  rewrite (ltb_leb_false len 127 H).
  exact (granule_exponent_within_the_bound len len H).
Qed.

(*| discharges: R-15-007c, R-15-007k |*)
Theorem the_specification_quantum_is_the_coarsest_within_that_bound :
  TheCoarsestGranuleWithinThatBound spec_quantum.
Proof.
  intros len H. unfold spec_quantum, representable_granule.
  rewrite (ltb_leb_false len 127 H).
  destruct (granule_exponent_stopped_or_unspent len len) as [ Hlt | Heq ].
  - exact Hlt.
  - assert (Hb : Nat.leb (64 * pow2 (granule_exponent len len)) len = true)
      by exact (granule_exponent_within_the_bound len len H).
    rewrite Heq in Hb.
    assert (Hs : Nat.leb (S len) len = true).
    { apply (leb_trans (S len) (64 * pow2 len) len); [ | exact Hb ].
      apply (leb_trans (S len) (pow2 len) (64 * pow2 len)).
      - exact (len_lt_pow2 len).
      - exact (leb_mul_self 64 (pow2 len) eq_refl). }
    rewrite (leb_succ_false len) in Hs. discriminate Hs.
Qed.

(*| discharges: R-15-007c |*)
Theorem the_specification_quantum_aligns_on_a_power_of_two :
  AlignsOnAPowerOfTwo spec_quantum.
Proof.
  intros len. unfold spec_quantum, representable_granule.
  destruct (Nat.leb len 127).
  - exact (a_power_of_two_is_recognized 0).
  - exact (a_power_of_two_is_recognized (granule_exponent len len)).
Qed.

(* The construction this file would ship if the granule were a field: one
   plan-wide quantity, whatever its magnitude. R-15-007c fixes the granule
   as a function of the length and a constant is a function of nothing, so
   no plan-wide granule is both byte-exact below the threshold and the
   coarsest inside the bound above it. It is the coarseness clause that
   refuses it: a plan-wide byte granule stays inside the bound everywhere,
   and is an alignment the encoding does not have at any length past it. *)
Definition flat_quantum (g : nat) : Quantum := fun _ => g.

Theorem no_plan_wide_granule_quantizes_as_the_encoding_does :
  forall g : nat,
    ByteExactBelowTheThreshold (flat_quantum g) ->
    TheCoarsestGranuleWithinThatBound (flat_quantum g) -> False.
Proof.
  intros g H1 H2.
  assert (Hlo : g = 1) by exact (H1 1 eq_refl).
  rewrite Hlo in H2. specialize (H2 129 eq_refl). cbv in H2. discriminate H2.
Qed.

(* And the same at one magnitude, with its twins: the byte-exact plan-wide
   granule keeps the regime below the threshold, stays inside the bound
   above it, and aligns on a power of two, so what refutes it is the
   coarseness alone. *)
Theorem the_byte_exact_plan_wide_granule_keeps_the_regime_it_does_not_break :
  ByteExactBelowTheThreshold (flat_quantum 1).
Proof. intros len _. reflexivity. Qed.

Theorem the_byte_exact_plan_wide_granule_keeps_the_bound_and_the_alignment :
  NoCoarserThanTheLengthOverTheSixthPower (flat_quantum 1)
  /\ AlignsOnAPowerOfTwo (flat_quantum 1).
Proof.
  split.
  - intros len H. exact (leb_trans 64 128 len eq_refl H).
  - intros len. exact (a_power_of_two_is_recognized 0).
Qed.

Theorem the_byte_exact_plan_wide_granule_is_refuted :
  ~ TheCoarsestGranuleWithinThatBound (flat_quantum 1).
Proof. intros H. specialize (H 129 eq_refl). cbv in H. discriminate H. Qed.

(* Extending the byte-exact regime through the threshold admits odd bases
   for 128-byte objects. It keeps the below-threshold clause, the upper
   granule bound and power-of-two alignment, but fails the coarseness
   clause at the first length whose encoding needs a two-byte granule. *)
Definition inclusive_threshold_quantum : Quantum := fun len =>
  if Nat.leb len 128 then 1 else representable_granule len.

Theorem the_inclusive_threshold_quantum_keeps_the_other_clauses :
  ByteExactBelowTheThreshold inclusive_threshold_quantum
  /\ NoCoarserThanTheLengthOverTheSixthPower inclusive_threshold_quantum
  /\ AlignsOnAPowerOfTwo inclusive_threshold_quantum.
Proof.
  split; [ | split ].
  - intros len H. unfold inclusive_threshold_quantum.
    rewrite (leb_trans len 127 128 H eq_refl). reflexivity.
  - intros len H. unfold inclusive_threshold_quantum.
    destruct (Nat.leb len 128).
    + exact (leb_trans 64 128 len eq_refl H).
    + exact (the_specification_quantum_is_no_coarser_than_the_bound len H).
  - intros len. unfold inclusive_threshold_quantum.
    destruct (Nat.leb len 128).
    + exact (a_power_of_two_is_recognized 0).
    + exact (the_specification_quantum_aligns_on_a_power_of_two len).
Qed.

Theorem the_inclusive_threshold_quantum_is_refuted :
  ~ TheCoarsestGranuleWithinThatBound inclusive_threshold_quantum.
Proof. intros H. specialize (H 128 eq_refl). cbv in H. discriminate H. Qed.

Example the_inclusive_threshold_quantum_breaks_at_the_threshold :
  inclusive_threshold_quantum 127 = 1
  /\ inclusive_threshold_quantum 128 = 1
  /\ representable_granule 127 = 1
  /\ representable_granule 128 = 2 :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* And the construction that rounds one exponent past the entry's bound:
   the granule the encoding aligns on, doubled. It keeps the regime below
   the threshold and it is a power of two, so what refutes it is the
   coarseness the entry bounds and nothing else. *)
Definition coarser_quantum : Quantum := fun len =>
  if Nat.leb len 127 then 1 else 2 * representable_granule len.

Theorem the_coarser_quantum_keeps_the_regime_below_and_the_alignment :
  ByteExactBelowTheThreshold coarser_quantum
  /\ AlignsOnAPowerOfTwo coarser_quantum.
Proof.
  split.
  - intros len H. unfold coarser_quantum. rewrite H. reflexivity.
  - intros len. unfold coarser_quantum, representable_granule.
    destruct (Nat.leb len 127).
    + exact (a_power_of_two_is_recognized 0).
    + exact (a_power_of_two_is_recognized (S (granule_exponent len len))).
Qed.

Theorem the_coarser_quantum_is_refuted :
  ~ NoCoarserThanTheLengthOverTheSixthPower coarser_quantum.
Proof. intros H. specialize (H 129 eq_refl). cbv in H. discriminate H. Qed.

Example the_coarser_quantum_rounds_one_exponent_past_the_bound :
  coarser_quantum 128 = 4 /\ coarser_quantum 129 = 4
  /\ coarser_quantum 192 = 4 /\ representable_granule 192 = 2 :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* And the construction the two bound clauses leave standing: a granule
   inside R-15-007c's own window at one length and the encoding's
   everywhere else. The window is half-open and wider than one value
   wherever the length over 2^6 is not itself a power of two, so what pins
   the granule inside it is the exponent and not the bound. The magnitude
   is not this file's: it is read off the entry's own division at a length
   the plan declares, below. *)
Definition granule_inside_the_window (at_length g : nat) : Quantum := fun len =>
  if Nat.eqb len at_length then g else representable_granule len.

Theorem a_granule_inside_the_window_keeps_both_bounds :
  forall at_length g : nat,
    Nat.ltb 127 at_length = true ->
    Nat.leb (64 * g) at_length = true ->
    Nat.ltb at_length (64 * (2 * g)) = true ->
    ByteExactBelowTheThreshold (granule_inside_the_window at_length g)
    /\ NoCoarserThanTheLengthOverTheSixthPower
         (granule_inside_the_window at_length g)
    /\ TheCoarsestGranuleWithinThatBound (granule_inside_the_window at_length g).
Proof.
  intros at_length g Ha Hlo Hhi. split; [ | split ].
  - intros len H. unfold granule_inside_the_window.
    destruct (Nat.eqb len at_length) eqn:E.
    + rewrite (eqb_true _ _ E) in H.
      rewrite (ltb_leb_false at_length 127 Ha) in H. discriminate H.
    + exact (the_specification_quantum_is_byte_exact_below_the_threshold len H).
  - intros len H. unfold granule_inside_the_window.
    destruct (Nat.eqb len at_length) eqn:E.
    + rewrite (eqb_true _ _ E). exact Hlo.
    + exact (the_specification_quantum_is_no_coarser_than_the_bound len H).
  - intros len H. unfold granule_inside_the_window.
    destruct (Nat.eqb len at_length) eqn:E.
    + rewrite (eqb_true _ _ E). exact Hhi.
    + exact (the_specification_quantum_is_the_coarsest_within_that_bound len H).
Qed.

Example the_two_regimes_meet_at_the_threshold :
  representable_granule 1 = 1
  /\ representable_granule 128 = 2
  /\ representable_granule 129 = 2
  /\ representable_granule 192 = 2
  /\ representable_granule 384 = 4
  /\ representable_granule 512 = 8
  /\ representable_granule 1024 = 16 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

(* Each region's own granule, which is that array's representable granule
   and not the plan's. *)
Definition granule_of (p : Plan) (r : nat) : nat :=
  representable_granule (p.(length_of) r).

(* R-15-007k's two obligations on the plan, each an equation the plan can
   fail: the slot base is laid at the region's representable alignment, and
   the length is granule-quantized. Both are checked by multiplying the
   declared count back rather than by a division (reading 8). *)
Definition base_is_quantized (p : Plan) (r : nat) : bool :=
  Nat.eqb (granule_of p r * p.(base_granules) r) (p.(base_of) r).

Definition length_is_quantized (p : Plan) (r : nat) : bool :=
  Nat.eqb (granule_of p r * p.(length_granules_of) r) (p.(length_of) r).

Definition slot_bases_quantized (p : Plan) : bool :=
  all_of (base_is_quantized p) (upto p.(region_count)).

Definition slot_lengths_quantized (p : Plan) : bool :=
  all_of (length_is_quantized p) (upto p.(region_count)).

Definition BasesAreRepresentablyAligned (p : Plan) : Prop :=
  forall r : nat, Nat.ltb r p.(region_count) = true ->
    granule_of p r * p.(base_granules) r = p.(base_of) r.

Definition LengthsAreGranuleQuantized (p : Plan) : Prop :=
  forall r : nat, Nat.ltb r p.(region_count) = true ->
    granule_of p r * p.(length_granules_of) r = p.(length_of) r.

Lemma slot_bases_quantized_sound :
  forall p : Plan, slot_bases_quantized p = true -> BasesAreRepresentablyAligned p.
Proof.
  intros p H r Hr. unfold slot_bases_quantized in H.
  exact (eqb_true _ _ (all_of_upto (base_is_quantized p) p.(region_count) r H Hr)).
Qed.

Lemma slot_lengths_quantized_sound :
  forall p : Plan, slot_lengths_quantized p = true -> LengthsAreGranuleQuantized p.
Proof.
  intros p H r Hr. unfold slot_lengths_quantized in H.
  exact (eqb_true _ _ (all_of_upto (length_is_quantized p) p.(region_count) r H Hr)).
Qed.

(* And both checks the other way, which is what makes a false check a
   refutation of the obligation rather than a report that the check moved:
   with soundness alone a plan the check refuses might still satisfy
   R-15-007k, and the theorems below would record a decision procedure's
   verdict instead of a violated obligation. *)
Lemma slot_bases_quantized_complete :
  forall p : Plan, BasesAreRepresentablyAligned p -> slot_bases_quantized p = true.
Proof.
  intros p H. unfold slot_bases_quantized. apply all_of_upto_intro.
  intros r Hr. unfold base_is_quantized. rewrite (H r Hr). apply eqb_refl.
Qed.

Lemma slot_lengths_quantized_complete :
  forall p : Plan, LengthsAreGranuleQuantized p -> slot_lengths_quantized p = true.
Proof.
  intros p H. unfold slot_lengths_quantized. apply all_of_upto_intro.
  intros r Hr. unfold length_is_quantized. rewrite (H r Hr). apply eqb_refl.
Qed.

Record Narrowing : Type := {
  at_region : nat;
  offset_granules : nat;
  stride_granules : nat;
  dyn_index : nat;
  length_granules : nat
}.

Definition narrowing_granules (p : Plan) (n : Narrowing) : nat :=
  p.(base_granules) n.(at_region)
  + n.(offset_granules) + n.(stride_granules) * n.(dyn_index).

Definition narrowing_base (p : Plan) (n : Narrowing) : nat :=
  p.(base_of) n.(at_region)
  + granule_of p n.(at_region)
    * (n.(offset_granules) + n.(stride_granules) * n.(dyn_index)).

(* R-15-007k's "that array's representable granule": a split of an array is
   constrained to the granule of the array it splits and not to a
   plan-wide one, which is what makes this projection read `at_region`. *)
Definition narrowing_length (p : Plan) (n : Narrowing) : nat :=
  granule_of p n.(at_region) * n.(length_granules).

(* What "exactly representable" means here: the narrowed base is a whole
   number of that array's granules, so a `csetbounds` at it rounds outward
   nowhere. *)
Definition Exact (p : Plan) (n : Narrowing) : Prop :=
  narrowing_base p n = granule_of p n.(at_region) * narrowing_granules p n.

(* S5a (R-15-007k): a quantized slot base narrows exactly at every dynamic
   index, which is that entry's "the residue class is known where the layout
   is decided even where the address is not known to the compartment
   holding it". Stated of an arbitrary plan, narrowing and index. *)
(*| discharges: R-15-007k |*)
Theorem a_quantized_slot_base_narrows_exactly :
  forall (p : Plan) (n : Narrowing),
    base_is_quantized p n.(at_region) = true -> Exact p n.
Proof.
  intros p n H. unfold Exact, narrowing_base, narrowing_granules.
  rewrite <- (eqb_true _ _ H).
  rewrite <- (mul_add_distr_l (granule_of p n.(at_region))
                (p.(base_granules) n.(at_region))
                (n.(offset_granules) + n.(stride_granules) * n.(dyn_index))).
  rewrite (add_assoc (p.(base_granules) n.(at_region)) n.(offset_granules)
             (n.(stride_granules) * n.(dyn_index))).
  reflexivity.
Qed.

(* The narrowing record's length half is structural, a length stated in
   granules being a granule multiple by construction. It is not the
   obligation: R-15-007k's "at a granule-quantized length" falls on the
   plan's own lengths, which is `LengthsAreGranuleQuantized` above and is a
   check a plan fails below. *)
Lemma a_narrowed_length_is_a_whole_number_of_granules :
  forall (p : Plan) (n : Narrowing),
    narrowing_length p n = granule_of p n.(at_region) * n.(length_granules).
Proof. intros p n. reflexivity. Qed.

Definition NarrowingCheck : Type := Plan -> Narrowing -> bool.

Definition spec_narrow_ok : NarrowingCheck :=
  fun p n => base_is_quantized p n.(at_region).

Definition AdmitsOnlyExactNarrowings (chk : NarrowingCheck) : Prop :=
  forall (p : Plan) (n : Narrowing), chk p n = true -> Exact p n.

(* S5c (R-15-007k): a `csetbounds` whose result rounds outward is a defect
   in the slot plan, so the check the plan carries admits only what is
   exact. *)
(*| discharges: R-15-007k |*)
Theorem the_specification_narrowing_check_admits_only_exact_narrowings :
  AdmitsOnlyExactNarrowings spec_narrow_ok.
Proof. intros p n H. exact (a_quantized_slot_base_narrows_exactly p n H). Qed.

(* The construction R-15-007k declines by name: a check that admits every
   narrowing and reports the rounding, which is what `CRAM` and `CRRL` are
   for and what an outward round would leak past a subobject. *)
Definition rounding_narrow_ok : NarrowingCheck := fun _ _ => true.

(* And one that rounds outward and accepts, which is the same declination
   read from the other side: it admits every narrowing whose base falls
   inside the granule the plan would have to round it up to. R-15-007c
   prices that round at one part in 64 of the length on each side, and
   R-15-007k's whole point is that it must be impossible rather than
   reported. It admits every narrowing the specification admits, so what
   refutes it is the acceptance and not a different arithmetic. *)
Definition within_one_granule_narrow_ok : NarrowingCheck := fun p n =>
  Nat.ltb (narrowing_base p n)
          (granule_of p n.(at_region) * narrowing_granules p n
           + granule_of p n.(at_region)).

Theorem the_within_one_granule_check_admits_what_the_specification_admits :
  forall (p : Plan) (n : Narrowing),
    Nat.ltb 0 (granule_of p n.(at_region)) = true ->
    spec_narrow_ok p n = true -> within_one_granule_narrow_ok p n = true.
Proof.
  intros p n Hg H. unfold within_one_granule_narrow_ok.
  rewrite (the_specification_narrowing_check_admits_only_exact_narrowings p n H).
  apply ltb_add_pos. exact Hg.
Qed.

Theorem the_rounding_check_admits_what_the_specification_admits :
  forall (p : Plan) (n : Narrowing),
    spec_narrow_ok p n = true -> rounding_narrow_ok p n = true.
Proof. intros p n _. reflexivity. Qed.

(* =========================================================================
   Island containment (R-08-012c).

   Every slot the plan assigns lies inside the region the owning island's
   root capability bounds, and the bank/macro/tier to island map is read and
   never written. A placement is stated as an arbitrary base function so an
   out-of-island one is expressible, and what the check must read is the
   plan's own bases rather than a report about them.
   ========================================================================= *)

Definition Placement : Type := nat -> nat.

Definition island_lo (p : Plan) (r : nat) : nat :=
  p.(island_base) (p.(island_of) r).

Definition island_hi (p : Plan) (r : nat) : nat :=
  p.(island_base) (p.(island_of) r) + p.(island_span) (p.(island_of) r).

Definition inside_island (p : Plan) (place : Placement) (r : nat) : bool :=
  andb (Nat.leb (island_lo p r) (place r))
       (Nat.leb (place r + p.(length_of) r) (island_hi p r)).

Definition containment_ok (p : Plan) (place : Placement) : bool :=
  all_of (inside_island p place) (upto p.(region_count)).

Definition StaysInsideItsIsland (p : Plan) (place : Placement) : Prop :=
  forall r : nat,
    Nat.ltb r p.(region_count) = true -> inside_island p place r = true.

Lemma containment_ok_sound :
  forall (p : Plan) (place : Placement),
    containment_ok p place = true -> StaysInsideItsIsland p place.
Proof.
  intros p place H r Hr. unfold containment_ok in H.
  exact (all_of_upto (inside_island p place) p.(region_count) r H Hr).
Qed.

Lemma containment_ok_complete :
  forall (p : Plan) (place : Placement),
    StaysInsideItsIsland p place -> containment_ok p place = true.
Proof.
  intros p place H. unfold containment_ok. apply all_of_upto_intro. exact H.
Qed.

Definition spec_placement (p : Plan) : Placement := p.(base_of).

Definition ChecksThePlanSOwnBases (place : Plan -> Placement) : Prop :=
  forall (p : Plan) (r : nat), place p r = p.(base_of) r.

Theorem the_specification_placement_is_the_plan_s_own_bases :
  ChecksThePlanSOwnBases spec_placement.
Proof. intros p r. reflexivity. Qed.

(* S6 (R-08-012c): the plan's own placement stays inside every island it
   places into, at both edges and over an arbitrary plan. An out-of-island
   placement has no capability derivation, so the obligation is on the base
   the plan actually assigns and both inequalities are load-bearing: the
   lower edge is refuted below by a plan that starts under its island. *)
(*| discharges: R-08-012c |*)
Theorem the_plan_s_own_placement_stays_inside_every_island :
  forall p : Plan,
    containment_ok p (spec_placement p) = true ->
    forall r : nat, Nat.ltb r p.(region_count) = true ->
      Nat.leb (island_lo p r) (p.(base_of) r) = true
      /\ Nat.leb (p.(base_of) r + p.(length_of) r) (island_hi p r) = true.
Proof.
  intros p H r Hr.
  exact (andb_split _ _ (containment_ok_sound p (spec_placement p) H r Hr)).
Qed.

(* The construction R-08-012c excludes: a placement that reports the
   island's own base wherever the plan's would escape, so containment holds
   of the report and not of the plan. *)
Definition clamped_placement (p : Plan) : Placement := fun r =>
  if inside_island p (spec_placement p) r then spec_placement p r else island_lo p r.

(* Its twin: wherever the plan does stay inside, the clamp is the plan's own
   base, so what refutes it is the escape it hides and not a different
   arithmetic. *)
Theorem the_clamped_placement_agrees_wherever_the_plan_stays_inside :
  forall (p : Plan) (r : nat),
    containment_ok p (spec_placement p) = true ->
    Nat.ltb r p.(region_count) = true ->
    clamped_placement p r = p.(base_of) r.
Proof.
  intros p r H Hr. unfold clamped_placement.
  rewrite (containment_ok_sound p (spec_placement p) H r Hr). reflexivity.
Qed.

(* =========================================================================
   The live-range colouring and its interference side condition (R-08-011,
   R-08-012, R-08-014).

   Reading 7: R-08-014's side condition is slot disjointness wherever live
   ranges *overlap*, and it is read here at that word, because R-08-012's
   collapse of over-reservation toward the proven simultaneous peak is
   exactly two disjoint live ranges sharing one slot. The inverted
   antecedent is carried below as a construction and shown to refuse that
   mechanism.
   ========================================================================= *)

Definition live_overlap (p : Plan) (r s : nat) : bool :=
  andb (Nat.ltb (p.(live_from) r) (p.(live_to) s))
       (Nat.ltb (p.(live_from) s) (p.(live_to) r)).

Definition slots_disjoint (p : Plan) (place : Placement) (r s : nat) : bool :=
  orb (Nat.leb (place r + p.(length_of) r) (place s))
      (Nat.leb (place s + p.(length_of) s) (place r)).

Definition colouring_ok (p : Plan) (place : Placement) : bool :=
  all_of (fun r =>
            all_of (fun s =>
                      only_if (andb (negb (Nat.eqb r s)) (live_overlap p r s))
                              (slots_disjoint p place r s))
                   (upto p.(region_count)))
         (upto p.(region_count)).

Definition NoInterference (p : Plan) (place : Placement) : Prop :=
  forall r s : nat,
    Nat.ltb r p.(region_count) = true ->
    Nat.ltb s p.(region_count) = true ->
    Nat.eqb r s = false ->
    live_overlap p r s = true ->
    slots_disjoint p place r s = true.

Lemma colouring_ok_sound :
  forall (p : Plan) (place : Placement),
    colouring_ok p place = true -> NoInterference p place.
Proof.
  intros p place H r s Hr Hs Hne Hov. unfold colouring_ok in H.
  assert (Hrow := all_of_upto _ p.(region_count) r H Hr). cbv beta in Hrow.
  assert (Hcell := all_of_upto _ p.(region_count) s Hrow Hs). cbv beta in Hcell.
  apply (only_if_elim _ _ Hcell).
  apply andb_join; [ rewrite Hne; reflexivity | exact Hov ].
Qed.

Lemma colouring_ok_complete :
  forall (p : Plan) (place : Placement),
    NoInterference p place -> colouring_ok p place = true.
Proof.
  intros p place H. unfold colouring_ok.
  apply all_of_upto_intro. intros r Hr.
  apply all_of_upto_intro. intros s Hs.
  apply only_if_intro. intros Hc.
  destruct (andb_split _ _ Hc) as [ Hne Hov ].
  apply (H r s Hr Hs); [ | exact Hov ].
  destruct (Nat.eqb r s); [ discriminate Hne | reflexivity ].
Qed.

(* The reading R-08-012 excludes, as a construction rather than as a remark:
   a colouring that requires disjointness outright refuses the mechanism the
   plan exists to use. *)
Definition strict_colouring_ok (p : Plan) (place : Placement) : bool :=
  all_of (fun r =>
            all_of (fun s => only_if (negb (Nat.eqb r s))
                                     (slots_disjoint p place r s))
                   (upto p.(region_count)))
         (upto p.(region_count)).

(* And R-08-014's antecedent inverted: slot disjointness over *disjoint*
   live ranges. It is the reading that entry's quantifier excludes, and it
   refuses the same mechanism from the other direction, demanding separate
   slots of exactly the pair R-08-012 exists to colour together. *)
Definition literal_colouring_ok (p : Plan) (place : Placement) : bool :=
  all_of (fun r =>
            all_of (fun s =>
                      only_if (andb (negb (Nat.eqb r s))
                                    (negb (live_overlap p r s)))
                              (slots_disjoint p place r s))
                   (upto p.(region_count)))
         (upto p.(region_count)).

(* =========================================================================
   R-08-045's charge over the placement list: every region claimed by one
   line item, and nothing claimed the roster does not carry. They are two
   conjuncts and not one, and a construction that satisfies the first and
   fails the second is exhibited below.
   ========================================================================= *)

(* A region of the roster is placed exactly once. The 1 is R-08-045's own
   arity: every physical byte is charged to one line item, so a region
   claimed twice and a region claimed by nothing are the same defect read in
   two directions. *)
Definition each_region_once (p : Plan) (l : list nat) : bool :=
  all_of (fun r => Nat.eqb (occurrences r l) 1) (upto p.(region_count)).

Definition no_stranger (p : Plan) (l : list nat) : bool :=
  all_of (fun r => Nat.ltb r p.(region_count)) l.

Definition plan_ok (p : Plan) (l : list nat) : bool :=
  andb (each_region_once p l) (no_stranger p l).

Definition ChargedExactlyOnce (p : Plan) (l : list nat) : Prop :=
  each_region_once p l = true /\ no_stranger p l = true.

Lemma plan_ok_sound :
  forall (p : Plan) (l : list nat), plan_ok p l = true -> ChargedExactlyOnce p l.
Proof.
  intros p l H. unfold plan_ok in H.
  destruct (andb_split _ _ H) as [ H1 H2 ]. exact (conj H1 H2).
Qed.

Lemma plan_ok_complete :
  forall (p : Plan) (l : list nat), ChargedExactlyOnce p l -> plan_ok p l = true.
Proof.
  intros p l [ H1 H2 ]. unfold plan_ok. apply andb_join; [ exact H1 | exact H2 ].
Qed.

(* And R-15-247j's acceptance clause joined to that charge (reading 11): a
   plan is well formed against the frame it is admitted into when every
   region is charged to one line item and every region's declared slot is
   one the frame carries. It is a conjunct rather than a check of its own
   because a plan satisfying the first and breaking the second passes every
   other check this file ships and still absorbs its own delta. *)
Definition plan_ok_against {T : Type} (p : Plan) (l : list nat)
                           (f : Frame T) : bool :=
  andb (plan_ok p l) (slot_indices_held p f).

Definition WellFormedAgainstTheFrame {T : Type} (p : Plan) (l : list nat)
                                     (f : Frame T) : Prop :=
  ChargedExactlyOnce p l /\ ChargesOnlySlotsTheFrameHolds p f.

Lemma plan_ok_against_sound :
  forall (T : Type) (p : Plan) (l : list nat) (f : Frame T),
    plan_ok_against p l f = true -> WellFormedAgainstTheFrame p l f.
Proof.
  intros T p l f H. unfold plan_ok_against in H.
  destruct (andb_split _ _ H) as [ H1 H2 ].
  exact (conj (plan_ok_sound p l H1) (slot_indices_held_sound T p f H2)).
Qed.

Lemma plan_ok_against_complete :
  forall (T : Type) (p : Plan) (l : list nat) (f : Frame T),
    WellFormedAgainstTheFrame p l f -> plan_ok_against p l f = true.
Proof.
  intros T p l f [ H1 H2 ]. unfold plan_ok_against.
  apply andb_join; [ exact (plan_ok_complete p l H1)
                   | exact (slot_indices_held_complete T p f H2) ].
Qed.

(* =========================================================================
   The origin pool and its ceiling (R-14-009, R-14-010, R-14-015,
   R-18-004b).

   R-14-015 books the consequence rather than leaving it implicit: moving
   the arenas raises the origin-pool ceiling *P* for the same first-class
   budget. Which regions a pool member owns is gap d, so the roster is a
   field; and the obligation is stated over an arbitrary population bound
   rather than proved of one definition, so a bound that reads the member
   cost and answers non-monotonically is refutable.
   ========================================================================= *)

Fixpoint bytes_on (p : Plan) (a : Assignment) (c : MemClass) (l : list nat) : nat :=
  match l with
  | nil => 0
  | cons r t =>
      (if class_eqb (a r) c then p.(length_of) r else 0) + bytes_on p a c t
  end.

Definition member_first_class_cost (p : Plan) (a : Assignment) : nat :=
  bytes_on p a FirstClass p.(origin_regions).

Definition PopulationBound : Type := Plan -> Assignment -> nat -> bool.

Definition pool_fits : PopulationBound := fun p a n =>
  Nat.leb (p.(fixed_first_class) + n * member_first_class_cost p a)
          p.(first_budget).

(* R-14-015's booked consequence as a property of an arbitrary bound: a
   cheaper member admits every population a dearer one admits, for the same
   budget, which is what makes the ceiling a function of the placement
   rather than of the class's name. *)
Definition MonotoneInTheMemberCost (bnd : PopulationBound) : Prop :=
  forall (p : Plan) (a b : Assignment) (n : nat),
    Nat.leb (member_first_class_cost p b) (member_first_class_cost p a) = true ->
    bnd p a n = true -> bnd p b n = true.

(* S8a: the specification's bound is that property. *)
(*| discharges: R-14-015 |*)
Theorem the_specification_bound_is_monotone_in_the_member_cost :
  MonotoneInTheMemberCost pool_fits.
Proof.
  intros p a b n Hle H. unfold pool_fits in H |- *.
  apply (leb_trans (p.(fixed_first_class) + n * member_first_class_cost p b)
                   (p.(fixed_first_class) + n * member_first_class_cost p a)
                   p.(first_budget)); [ | exact H ].
  apply add_le_mono; [ apply leb_refl | ].
  apply mul_le_mono_l. exact Hle.
Qed.

(* A bound that reads the member cost and is not monotone in it: it refuses
   a member costing nothing, which is a pool whose members hold no
   first-class bytes refused for holding none. *)
Definition brittle_bound : PopulationBound := fun p a n =>
  andb (pool_fits p a n) (Nat.ltb 0 (member_first_class_cost p a)).

(* Its twin: it refuses nothing the specification admits wherever the member
   costs something, so what refutes it is the floor and not the arithmetic. *)
Theorem the_brittle_bound_agrees_where_the_member_costs_something :
  forall (p : Plan) (a : Assignment) (n : nat),
    Nat.ltb 0 (member_first_class_cost p a) = true ->
    brittle_bound p a n = pool_fits p a n.
Proof.
  intros p a n H. unfold brittle_bound. rewrite H.
  destruct (pool_fits p a n); reflexivity.
Qed.

Lemma bytes_on_promote_ge :
  forall (p : Plan) (k : RegionKind) (l : list nat),
    Nat.leb (bytes_on p (spec_assign p) FirstClass l)
            (bytes_on p (promote k p) FirstClass l) = true.
Proof.
  intros p k l. induction l as [ | r t IH ].
  - reflexivity.
  - simpl. apply add_le_mono; [ | exact IH ].
    unfold promote, spec_assign.
    destruct (kind_eqb (p.(kind_of) r) k).
    + simpl. destruct (class_eqb (register_place p r) FirstClass).
      * apply leb_refl.
      * reflexivity.
    + apply leb_refl.
Qed.

Theorem promoting_a_kind_never_lowers_the_member_cost :
  forall (p : Plan) (k : RegionKind),
    Nat.leb (member_first_class_cost p (spec_assign p))
            (member_first_class_cost p (promote k p)) = true.
Proof.
  intros p k. unfold member_first_class_cost.
  exact (bytes_on_promote_ge p k p.(origin_regions)).
Qed.

(* S8b (R-14-015, R-14-009, R-14-010): the register's own placement admits
   every population a first-class placement of any one kind admits, which is
   "moving the arenas raises the origin-pool ceiling P for the same
   first-class budget" as a theorem over an arbitrary bound, kind, plan and
   population rather than as a remark. *)
(*| discharges: R-14-015 |*)
Theorem the_register_placement_admits_every_population_a_promotion_admits :
  forall (bnd : PopulationBound) (p : Plan) (k : RegionKind) (n : nat),
    MonotoneInTheMemberCost bnd ->
    bnd p (promote k p) n = true -> bnd p (spec_assign p) n = true.
Proof.
  intros bnd p k n Hm H.
  exact (Hm p (promote k p) (spec_assign p) n
           (promoting_a_kind_never_lowers_the_member_cost p k) H).
Qed.

(* =========================================================================
   The generators (R-05-166). A refutation is a seeded weakening the
   theorem must reject, so these produce families of them from the
   specification's own structure rather than a person authoring each. The
   theorems below quantify over the index; the Examples check each whole
   family by conversion and print nothing.
   ========================================================================= *)

(* Transpose the adjacent pair at n. Over the class vector this is two
   regions swapping classes, which is the placement error R-15-247j names;
   over the placement list it is a reordering no entry forbids (reading 6). *)
Definition swap_at {A : Type} (n : nat) (l : list A) : list A := @ProofSupport.swap_at A n l.

(* Delete the entry at n: over the placement list, a region of the roster
   no line item claims. *)
Definition drop_at {A : Type} (n : nat) (l : list A) : list A := @ProofSupport.drop_at A n l.

(* Place one region a second time: two line items claiming one region. *)
Definition insert_at {A : Type} (n : nat) (x : A) (l : list A) : list A := @ProofSupport.insert_at A n x l.

Definition transpositions {A : Type} (l : list A) : list (list A) :=
  @ProofSupport.transpositions A l.

Definition deletions {A : Type} (l : list A) : list (list A) :=
  @ProofSupport.deletions A l.

Definition duplications (l : list nat) : list (list nat) :=
  map_over (fun n => insert_at n 0 l) (upto (S (count_of l))).

(* Every assignment of the two classes across n regions, as a boolean
   enumeration over the roster: the class-assignment family, generated from
   the enumeration R-15-247 closes rather than authored. *)
Fixpoint all_masks (n : nat) : list (list MemClass) :=
  match n with
  | 0 => cons nil nil
  | S k =>
      app (map_over (fun m => cons FirstClass m) (all_masks k))
          (map_over (fun m => cons SecondClass m) (all_masks k))
  end.

Fixpoint mask_eqb (a b : list MemClass) : bool :=
  match a, b with
  | nil, nil => true
  | cons x r, cons y s => andb (class_eqb x y) (mask_eqb r s)
  | _, _ => false
  end.

(* A class vector read as an assignment. An index the vector does not carry
   reads the fallback, which is what makes a vector shorter than the roster
   a weakening rather than a silence. *)
Definition assignment_of (m : list MemClass) : Assignment :=
  fun r => at_list m r FirstClass.

(* The generators' own floors. *)
Example the_generators_on_a_short_list :
  swap_at 0 (cons 1 (cons 2 (cons 3 nil))) = cons 2 (cons 1 (cons 3 nil))
  /\ drop_at 1 (cons 1 (cons 2 (cons 3 nil))) = cons 1 (cons 3 nil)
  /\ insert_at 3 9 (cons 1 (cons 2 (cons 3 nil)))
     = cons 1 (cons 2 (cons 3 (cons 9 nil))) :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_generators_on_nothing :
  swap_at 0 (nil : list nat) = nil
  /\ drop_at 0 (nil : list nat) = nil
  /\ insert_at 1 9 (nil : list nat) = cons 9 nil :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_masks_of_two :
  all_masks 2
  = cons (cons FirstClass (cons FirstClass nil))
    (cons (cons FirstClass (cons SecondClass nil))
    (cons (cons SecondClass (cons FirstClass nil))
    (cons (cons SecondClass (cons SecondClass nil)) nil))) := eq_refl.

Example the_masks_of_nothing : all_masks 0 = cons nil nil := eq_refl.

Example mask_equality_is_pointwise :
  mask_eqb (cons FirstClass nil) (cons FirstClass nil) = true
  /\ mask_eqb (cons FirstClass nil) (cons SecondClass nil) = false
  /\ mask_eqb (cons FirstClass nil) nil = false
  /\ mask_eqb (cons FirstClass (cons SecondClass nil))
              (cons FirstClass (cons FirstClass nil)) = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example a_vector_shorter_than_the_roster_reads_the_fallback :
  assignment_of (cons SecondClass nil) 0 = SecondClass
  /\ assignment_of (cons SecondClass nil) 1 = FirstClass :=
  conj eq_refl eq_refl.

(* =========================================================================
   The demo plan, for R-05-165's uninhabited-domain mode and for the
   refutation witnesses. Eight regions across two islands: three code kinds
   and three data kinds the register places by name, and two application
   payloads the register places by criterion, one cycle-critical and one
   not, so the criterion decides rather than being assumed. The classes
   alternate, so every adjacent transposition of the class vector is a
   placement error; one second-class code region's delta sits exactly on the
   admission margin; and one pair of regions has disjoint live ranges, so
   that R-08-012's slot sharing is exhibited rather than described. Every
   figure below is an arbitrary witness value and carries no composition
   claim (gap g).
   ========================================================================= *)

Definition demo_kinds : list RegionKind :=
  cons HardTaskAndHotCode (cons InterpreterObjectArenas
  (cons ScalarWorkingSet (cons ColdStaticallyPlacedCode
  (cons InterpreterBody (cons ModelWeights
  (cons ApplicationPayload (cons ApplicationPayload nil))))))).

(* The composition's own cycle-criticality judgment, which the plan
   reads rather than assumes: one payload is cycle-critical and the other is
   bulk, and neither is decided by its name. *)
Definition demo_critical : list bool :=
  cons false (cons false (cons false (cons false
  (cons false (cons false (cons true (cons false nil))))))).

Definition demo_lengths : list nat :=
  cons 64 (cons 256 (cons 32 (cons 96
  (cons 128 (cons 512 (cons 192 (cons 1024 nil))))))).

(* Region 6 is laid at 224 and not at 225: its length is 192, its
   representable granule is therefore 2, and an odd base is no whole number
   of that granule (reading 8). The base a granule computed by division
   would have admitted there is carried below as `odd_base_plan`. *)
Definition demo_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 96 (cons 2400 (cons 224 (cons 2928 nil))))))).

Definition demo_base_granules : list nat :=
  cons 0 (cons 512 (cons 64 (cons 2304
  (cons 48 (cons 300 (cons 112 (cons 183 nil))))))).

Definition demo_length_granules : list nat :=
  cons 64 (cons 64 (cons 32 (cons 96
  (cons 64 (cons 64 (cons 96 (cons 64 nil))))))).

Definition demo_islands : list nat :=
  cons 0 (cons 1 (cons 0 (cons 1 (cons 0 (cons 1 (cons 0 (cons 1 nil))))))).

Definition demo_island_bases : list nat := cons 0 (cons 2048 nil).

Definition demo_island_spans : list nat := cons 1024 (cons 1904 nil).

Definition demo_live_starts : list nat :=
  cons 0 (cons 0 (cons 0 (cons 0 (cons 10 (cons 0 (cons 0 (cons 0 nil))))))).

Definition demo_live_ends : list nat :=
  cons 30 (cons 30 (cons 10 (cons 30 (cons 30 (cons 30 (cons 30 (cons 30 nil))))))).

Definition demo_fetch_counts : list nat :=
  cons 12 (cons 0 (cons 0 (cons 1 (cons 40 (cons 0 (cons 0 (cons 0 nil))))))).

(* Which frame slot each region's code runs in, and so which slot's declared
   bound its delta is charged to. Three distinct slots are declared, so that
   the index is a quantity the arithmetic reads rather than a constant: the
   hard-task region runs in the reserved band R-11-020 makes identical across
   rungs, the interpreter body in the background band, and everything else in
   the discretionary focus. *)
Definition demo_slots : list nat :=
  cons 0 (cons 1 (cons 1 (cons 1 (cons 2 (cons 1 (cons 1 (cons 1 nil))))))).

Definition demo_placed : list nat :=
  cons 0 (cons 1 (cons 2 (cons 3 (cons 4 (cons 5 (cons 6 (cons 7 nil))))))).

Definition demo_origin_regions : list nat := cons 1 (cons 2 nil).

Definition demo_kind_of (r : nat) : RegionKind := at_list demo_kinds r ModelWeights.

Definition demo_cycle_critical (r : nat) : bool := at_list demo_critical r false.

(* The plan's own class field, written out rather than referring to the
   record being built: it is the register's placement, by name where the
   register names and by criterion where it does not. *)
Definition demo_class_of (r : nat) : MemClass :=
  match placed_by_name (demo_kind_of r) with
  | Some c => c
  | None => criterion_class (demo_cycle_critical r)
  end.

(* The plan, with the quantities the variants below move taken as
   arguments: the lengths with their declared granule counts, the slot bases
   with theirs, the charged slots, and the second class's own constant.
   Everything else is one composition. *)
Definition build_plan (lengths bases bgran lgran slots : list nat)
                      (second : nat) : Plan := {|
  region_count := 8;
  kind_of := demo_kind_of;
  cycle_critical := demo_cycle_critical;
  class_of := demo_class_of;
  base_of := fun r => at_list bases r 0;
  length_of := fun r => at_list lengths r 0;
  live_from := fun r => at_list demo_live_starts r 0;
  live_to := fun r => at_list demo_live_ends r 0;
  base_granules := fun r => at_list bgran r 0;
  length_granules_of := fun r => at_list lgran r 0;
  island_of := fun r => at_list demo_islands r 0;
  island_base := fun i => at_list demo_island_bases i 0;
  island_span := fun i => at_list demo_island_spans i 0;
  first_fetch := 10;
  second_fetch := second;
  fetch_count := fun r => at_list demo_fetch_counts r 0;
  slot_of := fun r => at_list slots r 0;
  placed := demo_placed;
  origin_regions := demo_origin_regions;
  fixed_first_class := 1024;
  first_budget := 2048
|}.

Definition demo_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             demo_slots 15.

(* One unit more on the second class's own constant, and nothing else
   moved: the margin's other side. *)
Definition over_margin_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             demo_slots 16.

(* A composition whose two class constants coincide: R-15-247s's boundary
   is latency-criticality and nothing else, so this plan places exactly as
   the specification does and charges nothing for it. *)
Definition flat_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             demo_slots 10.

(* And one whose second class is dearer by exactly one, which is the delta
   ladder's first rung above zero. *)
Definition unit_delta_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             demo_slots 11.

(* A composition declaring a second class faster than the first, which is
   the side condition of reading 3 broken and the truncation it produces. *)
Definition fast_second_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             demo_slots 9.

(* R-08-012's collapse of over-reservation toward the proven simultaneous
   peak: two regions whose live ranges are disjoint share one slot. *)
Definition shared_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 64 (cons 2400 (cons 224 (cons 2928 nil))))))).

Definition shared_base_granules : list nat :=
  cons 0 (cons 512 (cons 64 (cons 2304
  (cons 32 (cons 300 (cons 112 (cons 183 nil))))))).

Definition shared_slot_plan : Plan :=
  build_plan demo_lengths shared_bases shared_base_granules demo_length_granules
             demo_slots 15.

(* And the same act where the live ranges do overlap, which is R-08-014's
   side condition broken. *)
Definition overlapping_bases : list nat :=
  cons 0 (cons 2048 (cons 32 (cons 2304
  (cons 96 (cons 2400 (cons 224 (cons 2928 nil))))))).

Definition overlapping_base_granules : list nat :=
  cons 0 (cons 512 (cons 32 (cons 2304
  (cons 48 (cons 300 (cons 112 (cons 183 nil))))))).

Definition overlapping_live_plan : Plan :=
  build_plan demo_lengths overlapping_bases overlapping_base_granules
             demo_length_granules demo_slots 15.

(* A slot that runs past the top of the region its owning island's root
   capability bounds (R-08-012c). *)
Definition escaping_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 960 (cons 2400 (cons 224 (cons 2928 nil))))))).

Definition escaping_base_granules : list nat :=
  cons 0 (cons 512 (cons 64 (cons 2304
  (cons 480 (cons 300 (cons 112 (cons 183 nil))))))).

Definition island_escaping_plan : Plan :=
  build_plan demo_lengths escaping_bases escaping_base_granules
             demo_length_granules demo_slots 15.

(* And one that starts below its island's own base, which is the other edge
   of R-08-012c's containment and the conjunct the escaping plan leaves
   untested. *)
Definition underflow_bases : list nat :=
  cons 0 (cons 2044 (cons 64 (cons 2304
  (cons 96 (cons 2400 (cons 224 (cons 2928 nil))))))).

Definition underflow_base_granules : list nat :=
  cons 0 (cons 511 (cons 64 (cons 2304
  (cons 48 (cons 300 (cons 112 (cons 183 nil))))))).

Definition island_underflow_plan : Plan :=
  build_plan demo_lengths underflow_bases underflow_base_granules
             demo_length_granules demo_slots 15.

(* A slot base that is not the granule count the plan declares for it, which
   is R-15-007k's defect in the slot plan. *)
Definition unquantized_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 96 (cons 2404 (cons 224 (cons 2928 nil))))))).

Definition unquantized_plan : Plan :=
  build_plan demo_lengths unquantized_bases demo_base_granules
             demo_length_granules demo_slots 15.

(* The same defect at exactly one granule, which is where a check that
   rounds outward and accepts stops accepting. *)
Definition off_by_one_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 96 (cons 2408 (cons 224 (cons 2928 nil))))))).

Definition off_by_one_plan : Plan :=
  build_plan demo_lengths off_by_one_bases demo_base_granules
             demo_length_granules demo_slots 15.

(* And the base the reading this file does not take would have admitted: a
   192-byte region laid at 225, which is three of the granules a division
   by 2^6 computes there and no whole number of the granule the encoding
   aligns on. Nothing else about the plan moves, and R-15-007c's own two
   figures are what refuse it (reading 8). *)
Definition odd_bases : list nat :=
  cons 0 (cons 2048 (cons 64 (cons 2304
  (cons 96 (cons 2400 (cons 225 (cons 2928 nil))))))).

Definition odd_base_granules : list nat :=
  cons 0 (cons 512 (cons 64 (cons 2304
  (cons 48 (cons 300 (cons 75 (cons 183 nil))))))).

Definition odd_base_plan : Plan :=
  build_plan demo_lengths odd_bases odd_base_granules demo_length_granules
             demo_slots 15.

(* A region whose declared length is not a whole number of its own
   representable granules, which is R-15-007k's other half broken: the
   length is 200 where that region's granule is 2. *)
Definition unquantized_lengths : list nat :=
  cons 64 (cons 256 (cons 32 (cons 96
  (cons 128 (cons 512 (cons 200 (cons 1024 nil))))))).

Definition unquantized_length_plan : Plan :=
  build_plan unquantized_lengths demo_bases demo_base_granules
             demo_length_granules demo_slots 15.

(* One region's declared length moved and nothing else: the length and the
   granule count that states it are one declaration, so both halves move
   together. It is what a delta priced by bytes rather than by fetches
   reads, and what the placement delta does not. *)
Definition shorter_lengths : list nat :=
  cons 64 (cons 256 (cons 32 (cons 64
  (cons 128 (cons 512 (cons 192 (cons 1024 nil))))))).

Definition shorter_length_granules : list nat :=
  cons 64 (cons 64 (cons 32 (cons 64
  (cons 64 (cons 64 (cons 96 (cons 64 nil))))))).

Definition shorter_region_plan : Plan :=
  build_plan shorter_lengths demo_bases demo_base_granules
             shorter_length_granules demo_slots 15.

(* And one region's charged slot moved, so that the delta of a second-class
   code region lands in the reserved band rather than in the discretionary
   focus. Nothing else about the plan differs. *)
Definition reserved_charged_slots : list nat :=
  cons 0 (cons 1 (cons 1 (cons 0 (cons 1 (cons 1 (cons 1 (cons 1 nil))))))).

Definition reserved_charged_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             reserved_charged_slots 15.

(* And the same region's charged slot moved once more, past the count of
   slots the frame carries (reading 11). It differs from the plan above in
   that one entry alone, so what the pair separates is an index the frame
   answers to from an index it does not. *)
Definition escaped_charged_slots : list nat :=
  cons 0 (cons 1 (cons 1 (cons 3 (cons 1 (cons 1 (cons 1 (cons 1 nil))))))).

Definition slot_escaping_plan : Plan :=
  build_plan demo_lengths demo_bases demo_base_granules demo_length_granules
             escaped_charged_slots 15.

(* A frame whose three slots have three different slacks, so that a delta
   charged to one is admitted where the same delta charged to another is
   refused and the slot index is a quantity rather than a coincidence. It is
   the rung CyclicExecutive.v composes with two declared in-slot bounds
   moved and no other field touched, which the comparison below states
   field by field against that file's own slots. *)
Definition tight_reserved : Slot bool := Build_Slot bool 60 0 39 100 true.

Definition slack_background : Slot bool := Build_Slot bool 50 150 27 100 true.

Definition charged_rung : Frame bool :=
  Build_Frame bool 200 0 (cons tight_reserved nil)
    (Build_Band bool focus_slot_a (cons slack_background nil)).

Example the_charged_rung_moves_two_declared_bounds_and_nothing_else :
  major_frame charged_rung = major_frame rung_a
  /\ phase_offset charged_rung = phase_offset rung_a
  /\ band_focus (discretionary_band charged_rung) = focus_slot_a
  /\ count_of (reserved_band charged_rung) = count_of (reserved_band rung_a)
  /\ slot_width tight_reserved = slot_width reserved_slot
  /\ slot_offset tight_reserved = slot_offset reserved_slot
  /\ slot_period tight_reserved = slot_period reserved_slot
  /\ slot_tenant tight_reserved = slot_tenant reserved_slot
  /\ Nat.ltb (slot_bound reserved_slot) (slot_bound tight_reserved) = true
  /\ slot_width slack_background = slot_width background_a
  /\ slot_offset slack_background = slot_offset background_a
  /\ slot_period slack_background = slot_period background_a
  /\ slot_tenant slack_background = slot_tenant background_a
  /\ Nat.ltb (slot_bound background_a) (slot_bound slack_background) = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))))))))).

(* -------------------------------------------------------------------------
   The demo's declared quantities, computed rather than described, so that a
   figure edited on one side of the file and read on the other is a failed
   conversion instead of a silent disagreement.
   ------------------------------------------------------------------------- *)

Example the_demo_plan_declares :
  demo_plan.(region_count) = 8
  /\ demo_plan.(first_fetch) = 10
  /\ demo_plan.(second_fetch) = 15
  /\ demo_plan.(fixed_first_class) = 1024
  /\ demo_plan.(first_budget) = 2048
  /\ over_margin_plan.(second_fetch) = 16
  /\ fast_second_plan.(second_fetch) = 9 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

Example the_demo_rosters :
  demo_plan.(placed)
    = cons 0 (cons 1 (cons 2 (cons 3 (cons 4 (cons 5 (cons 6 (cons 7 nil)))))))
  /\ demo_plan.(origin_regions) = cons 1 (cons 2 nil) :=
  conj eq_refl eq_refl.

Example the_demo_geometry :
  map_over demo_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 96 (cons 2400 (cons 224 (cons 2928 nil)))))))
  /\ map_over demo_plan.(length_of) (upto 8)
    = cons 64 (cons 256 (cons 32 (cons 96
      (cons 128 (cons 512 (cons 192 (cons 1024 nil)))))))
  /\ map_over demo_plan.(base_granules) (upto 8)
    = cons 0 (cons 512 (cons 64 (cons 2304
      (cons 48 (cons 300 (cons 112 (cons 183 nil)))))))
  /\ map_over demo_plan.(island_of) (upto 8)
    = cons 0 (cons 1 (cons 0 (cons 1 (cons 0 (cons 1 (cons 0 (cons 1 nil))))))) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* The granule is a function of the length and not a declaration, so it is
   read back over the roster rather than stated: three regions here are
   below the byte-exact threshold, one sits exactly on it, and four are
   above. Region 6 is where the two readings of R-15-007c differ, its
   granule being the coarsest power of two inside the entry's bound and not
   the bound itself (reading 8). *)
Example the_demo_granules_are_read_from_the_lengths :
  map_over (granule_of demo_plan) (upto 8)
  = cons 1 (cons 4 (cons 1 (cons 1 (cons 2 (cons 8 (cons 2 (cons 16 nil)))))))
  /\ map_over demo_plan.(length_granules_of) (upto 8)
    = cons 64 (cons 64 (cons 32 (cons 96
      (cons 64 (cons 64 (cons 96 (cons 64 nil))))))) :=
  conj eq_refl eq_refl.

Example the_demo_islands_and_lives :
  map_over demo_plan.(island_base) (upto 2) = cons 0 (cons 2048 nil)
  /\ map_over demo_plan.(island_span) (upto 2) = cons 1024 (cons 1904 nil)
  /\ map_over demo_plan.(live_from) (upto 8)
    = cons 0 (cons 0 (cons 0 (cons 0 (cons 10 (cons 0 (cons 0 (cons 0 nil)))))))
  /\ map_over demo_plan.(live_to) (upto 8)
    = cons 30 (cons 30 (cons 10 (cons 30
      (cons 30 (cons 30 (cons 30 (cons 30 nil))))))) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example the_demo_fetch_counts_and_slots :
  map_over demo_plan.(fetch_count) (upto 8)
    = cons 12 (cons 0 (cons 0 (cons 1 (cons 40 (cons 0 (cons 0 (cons 0 nil)))))))
  /\ map_over demo_plan.(slot_of) (upto 8)
    = cons 0 (cons 1 (cons 1 (cons 1 (cons 2 (cons 1 (cons 1 (cons 1 nil)))))))
  /\ map_over reserved_charged_plan.(slot_of) (upto 8)
    = cons 0 (cons 1 (cons 1 (cons 0 (cons 1 (cons 1 (cons 1 (cons 1 nil)))))))
  /\ map_over slot_escaping_plan.(slot_of) (upto 8)
    = cons 0 (cons 1 (cons 1 (cons 3 (cons 1 (cons 1 (cons 1 (cons 1 nil))))))) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* R-08-045's charge read at an index the roster does not carry: a region
   outside the roster declares nothing rather than declaring something
   arbitrary, which is what the fallbacks above are for. *)
Example nothing_is_declared_past_the_roster :
  demo_plan.(length_of) 8 = 0
  /\ demo_plan.(base_of) 8 = 0
  /\ demo_plan.(base_granules) 8 = 0
  /\ demo_plan.(length_granules_of) 8 = 0
  /\ demo_plan.(fetch_count) 8 = 0
  /\ demo_plan.(live_from) 8 = 0
  /\ demo_plan.(live_to) 8 = 0
  /\ demo_plan.(island_of) 8 = 0
  /\ demo_plan.(island_base) 2 = 0
  /\ demo_plan.(island_span) 2 = 0
  /\ demo_plan.(slot_of) 8 = 0
  /\ demo_cycle_critical 8 = false
  /\ demo_kind_of 8 = ModelWeights :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))))))))))).

(* Each variant plan below moves exactly one declared quantity of the
   specification's, which is what makes each refutation a single-defect
   witness rather than a different composition: the layout variants keep the
   second class's own constant where the specification puts it, and the
   constant variants keep the specification's every slot. *)
Example the_variant_plans_keep_the_class_constants :
  shared_slot_plan.(second_fetch) = 15
  /\ overlapping_live_plan.(second_fetch) = 15
  /\ island_escaping_plan.(second_fetch) = 15
  /\ island_underflow_plan.(second_fetch) = 15
  /\ unquantized_plan.(second_fetch) = 15
  /\ off_by_one_plan.(second_fetch) = 15
  /\ unquantized_length_plan.(second_fetch) = 15
  /\ shorter_region_plan.(second_fetch) = 15
  /\ reserved_charged_plan.(second_fetch) = 15
  /\ slot_escaping_plan.(second_fetch) = 15
  /\ odd_base_plan.(second_fetch) = 15
  /\ shared_slot_plan.(first_fetch) = 10
  /\ over_margin_plan.(first_fetch) = 10 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))))))))))).

Example the_constant_variants_keep_every_slot :
  map_over over_margin_plan.(base_of) (upto 8)
    = map_over demo_plan.(base_of) (upto 8)
  /\ map_over fast_second_plan.(base_of) (upto 8)
    = map_over demo_plan.(base_of) (upto 8)
  /\ map_over flat_plan.(base_of) (upto 8)
    = map_over demo_plan.(base_of) (upto 8) :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_layout_variants_each_move_one_base :
  map_over shared_slot_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 64 (cons 2400 (cons 224 (cons 2928 nil)))))))
  /\ map_over overlapping_live_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 32 (cons 2304
      (cons 96 (cons 2400 (cons 224 (cons 2928 nil)))))))
  /\ map_over island_escaping_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 960 (cons 2400 (cons 224 (cons 2928 nil)))))))
  /\ map_over island_underflow_plan.(base_of) (upto 8)
    = cons 0 (cons 2044 (cons 64 (cons 2304
      (cons 96 (cons 2400 (cons 224 (cons 2928 nil)))))))
  /\ map_over unquantized_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 96 (cons 2404 (cons 224 (cons 2928 nil)))))))
  /\ map_over off_by_one_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 96 (cons 2408 (cons 224 (cons 2928 nil)))))))
  /\ map_over odd_base_plan.(base_of) (upto 8)
    = cons 0 (cons 2048 (cons 64 (cons 2304
      (cons 96 (cons 2400 (cons 225 (cons 2928 nil)))))))
  /\ map_over odd_base_plan.(base_granules) (upto 8)
    = cons 0 (cons 512 (cons 64 (cons 2304
      (cons 48 (cons 300 (cons 75 (cons 183 nil))))))) :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))).

Example the_length_variants_each_move_one_length :
  map_over unquantized_length_plan.(length_of) (upto 8)
    = cons 64 (cons 256 (cons 32 (cons 96
      (cons 128 (cons 512 (cons 200 (cons 1024 nil)))))))
  /\ map_over shorter_region_plan.(length_of) (upto 8)
    = cons 64 (cons 256 (cons 32 (cons 64
      (cons 128 (cons 512 (cons 192 (cons 1024 nil)))))))
  /\ map_over unquantized_length_plan.(base_of) (upto 8)
    = map_over demo_plan.(base_of) (upto 8)
  /\ map_over shorter_region_plan.(base_of) (upto 8)
    = map_over demo_plan.(base_of) (upto 8) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* The kinds, the criticality judgment, and the classes the register puts
   them on. The vector alternates, which is what makes every adjacent
   transposition below a placement error rather than a no-op. *)
Definition spec_mask : list MemClass :=
  cons FirstClass (cons SecondClass (cons FirstClass (cons SecondClass
  (cons FirstClass (cons SecondClass (cons FirstClass (cons SecondClass nil))))))).

Example the_demo_kinds :
  map_over demo_kind_of (upto 8)
  = cons HardTaskAndHotCode (cons InterpreterObjectArenas
    (cons ScalarWorkingSet (cons ColdStaticallyPlacedCode
    (cons InterpreterBody (cons ModelWeights
    (cons ApplicationPayload (cons ApplicationPayload nil)))))))
  /\ map_over demo_cycle_critical (upto 8)
  = cons false (cons false (cons false (cons false
    (cons false (cons false (cons true (cons false nil))))))) :=
  conj eq_refl eq_refl.

Example the_demo_classes :
  map_over demo_plan.(class_of) (upto 8) = spec_mask := eq_refl.

Example the_demo_class_vector_alternates :
  spec_mask = cons FirstClass (cons SecondClass (cons FirstClass
    (cons SecondClass (cons FirstClass (cons SecondClass
    (cons FirstClass (cons SecondClass nil))))))) := eq_refl.

(* The criterion doing the deciding, computed: the two payload regions carry
   one kind between them and land on different classes, which is exactly the
   placement no constructor name could have made. *)
Example the_two_payloads_share_a_kind_and_differ_in_class :
  demo_kind_of 6 = demo_kind_of 7
  /\ placed_by_name (demo_kind_of 6) = None
  /\ register_place demo_plan 6 = FirstClass
  /\ register_place demo_plan 7 = SecondClass :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* -------------------------------------------------------------------------
   The specification's own verdicts, so that no obligation above is proved
   from a premise nothing satisfies.
   ------------------------------------------------------------------------- *)

Theorem the_demo_plan_places_as_the_register_places :
  PlacesAsTheRegisterPlaces demo_plan demo_plan.(class_of).
Proof. apply places_ok_sound. reflexivity. Qed.

Theorem the_demo_plan_places_its_payloads_by_the_criterion :
  PlacesPayloadsByTheCriterion demo_plan demo_plan.(class_of).
Proof.
  intros r Hr H.
  rewrite (the_demo_plan_places_as_the_register_places r Hr).
  unfold register_place. rewrite H. reflexivity.
Qed.

Example the_demo_plan_is_charged_exactly_once :
  plan_ok demo_plan demo_plan.(placed) = true := eq_refl.

Example the_demo_plan_colours_contains_and_quantizes :
  colouring_ok demo_plan (spec_placement demo_plan) = true
  /\ containment_ok demo_plan (spec_placement demo_plan) = true
  /\ slot_bases_quantized demo_plan = true
  /\ slot_lengths_quantized demo_plan = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Theorem the_demo_plan_has_no_interference :
  NoInterference demo_plan (spec_placement demo_plan).
Proof. apply colouring_ok_sound. reflexivity. Qed.

Theorem the_demo_plan_stays_inside_its_islands :
  StaysInsideItsIsland demo_plan (spec_placement demo_plan).
Proof. apply containment_ok_sound. reflexivity. Qed.

Theorem the_demo_plan_lays_every_base_at_its_representable_alignment :
  BasesAreRepresentablyAligned demo_plan.
Proof. apply slot_bases_quantized_sound. reflexivity. Qed.

Theorem the_demo_plan_quantizes_every_length :
  LengthsAreGranuleQuantized demo_plan.
Proof. apply slot_lengths_quantized_sound. reflexivity. Qed.

Theorem the_demo_plan_is_charged_once_per_region :
  ChargedExactlyOnce demo_plan demo_plan.(placed).
Proof. apply plan_ok_sound. reflexivity. Qed.

Example the_demo_plan_charges_only_slots_the_frames_hold :
  count_of (frame_slots charged_rung) = 3
  /\ slot_indices_held demo_plan charged_rung = true
  /\ slot_indices_held demo_plan rung_a = true
  /\ slot_indices_held reserved_charged_plan charged_rung = true
  /\ slot_indices_held slot_escaping_plan charged_rung = false
  /\ plan_ok_against demo_plan demo_plan.(placed) charged_rung = true
  /\ plan_ok_against slot_escaping_plan slot_escaping_plan.(placed) charged_rung
     = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

Theorem the_demo_plan_is_well_formed_against_the_charged_rung :
  WellFormedAgainstTheFrame demo_plan demo_plan.(placed) charged_rung.
Proof. apply (plan_ok_against_sound bool). reflexivity. Qed.

Theorem the_specification_declares_the_side_condition :
  SecondClassIsNoFaster demo_plan.
Proof. reflexivity. Qed.

Theorem a_plan_whose_classes_agree_declares_the_side_condition :
  SecondClassIsNoFaster flat_plan.
Proof. reflexivity. Qed.

Theorem the_demo_plan_charges_a_faithful_delta :
  DeltaIsFaithful demo_plan.
Proof.
  apply the_delta_is_faithful_under_the_side_condition.
  exact the_specification_declares_the_side_condition.
Qed.

Example a_plan_whose_classes_agree_charges_nothing :
  flat_plan.(second_fetch) = 10
  /\ map_over (placement_delta flat_plan flat_plan.(class_of)) (upto 8)
     = cons 0 (cons 0 (cons 0 (cons 0 (cons 0 (cons 0 (cons 0 (cons 0 nil)))))))
  /\ places_ok flat_plan flat_plan.(class_of) = true :=
  conj eq_refl (conj eq_refl eq_refl).

Theorem the_flat_plan_carries_no_delta :
  forall (a : Assignment) (r : nat), placement_delta flat_plan a r = 0.
Proof. intros a r. apply equal_constants_carry_no_delta. reflexivity. Qed.

Example the_unit_delta_plan_charges_one_fetch :
  unit_delta_plan.(second_fetch) = 11
  /\ placement_delta unit_delta_plan unit_delta_plan.(class_of) 3 = 1
  /\ per_fetch_delta unit_delta_plan unit_delta_plan.(class_of) 3 = 1 :=
  conj eq_refl (conj eq_refl eq_refl).

(* R-15-247j's delta over the whole roster: zero on every first-class
   region, and on the one second-class code region the product of its fetch
   count and the difference of the two class constants (reading 2). *)
Example the_demo_deltas :
  map_over (placement_delta demo_plan demo_plan.(class_of)) (upto 8)
  = cons 0 (cons 0 (cons 0 (cons 5 (cons 0 (cons 0 (cons 0 (cons 0 nil))))))) :=
  eq_refl.

Example the_delta_at_the_margin_and_one_unit_past_it :
  placement_delta demo_plan demo_plan.(class_of) 3 = 5
  /\ placement_delta over_margin_plan over_margin_plan.(class_of) 3 = 6 :=
  conj eq_refl eq_refl.

(* -------------------------------------------------------------------------
   The boundary witnesses. Every comparison the checks above make is read at
   the value where it decides, so a bound made strict or inclusive is a
   failed conversion here rather than a silence.
   ------------------------------------------------------------------------- *)

Example an_island_holds_a_slot_at_each_of_its_own_ends :
  inside_island demo_plan (spec_placement demo_plan) 1 = true
  /\ inside_island demo_plan (spec_placement demo_plan) 7 = true
  /\ demo_plan.(base_of) 1 = island_lo demo_plan 1
  /\ demo_plan.(base_of) 7 + demo_plan.(length_of) 7 = island_hi demo_plan 7
  /\ inside_island island_escaping_plan (spec_placement island_escaping_plan) 4
     = false
  /\ inside_island island_underflow_plan (spec_placement island_underflow_plan) 1
     = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

Example a_slot_ending_where_the_next_begins_is_disjoint :
  slots_disjoint demo_plan (spec_placement demo_plan) 0 2 = true
  /\ slots_disjoint demo_plan (spec_placement demo_plan) 2 4 = true
  /\ slots_disjoint overlapping_live_plan
       (spec_placement overlapping_live_plan) 0 2 = false :=
  conj eq_refl (conj eq_refl eq_refl).

Example a_live_range_ending_where_the_next_begins_does_not_overlap :
  live_overlap demo_plan 2 4 = false
  /\ live_overlap demo_plan 4 2 = false
  /\ live_overlap demo_plan 0 2 = true :=
  conj eq_refl (conj eq_refl eq_refl).

Example a_region_outside_the_roster_is_refused :
  no_stranger demo_plan (cons 7 nil) = true
  /\ no_stranger demo_plan (cons 8 nil) = false :=
  conj eq_refl eq_refl.

Example a_region_claimed_twice_is_refused :
  each_region_once demo_plan demo_placed = true
  /\ each_region_once demo_plan (app demo_placed (cons 0 nil)) = false :=
  conj eq_refl eq_refl.

Example a_quantized_base_and_one_that_is_not :
  base_is_quantized demo_plan 5 = true
  /\ base_is_quantized unquantized_plan 5 = false
  /\ slot_bases_quantized unquantized_plan = false
  /\ length_is_quantized demo_plan 6 = true
  /\ length_is_quantized unquantized_length_plan 6 = false
  /\ slot_lengths_quantized unquantized_length_plan = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* =========================================================================
   Family A: every assignment of the two classes across the roster.

   The enumeration is the register's own (R-15-247 closes the classes at
   two), so what is generated here is the whole space a composition could
   choose from, and exactly one member of it places as the register places,
   by name and by criterion together.
   ========================================================================= *)

Definition class_masks : list (list MemClass) := all_masks 8.

Definition mask_admitted (m : list MemClass) : bool :=
  places_ok demo_plan (assignment_of m).

Example the_class_assignment_family_size : count_of class_masks = 256 := eq_refl.

Example exactly_one_assignment_places_as_the_register_places :
  count_of (filter_of mask_admitted class_masks) = 1 := eq_refl.

Example the_one_admitted_assignment_is_the_register_s :
  filter_of mask_admitted class_masks = cons spec_mask nil := eq_refl.

Example every_assignment_but_the_register_s_is_refused :
  all_of (fun m => only_if (negb (mask_eqb m spec_mask)) (negb (mask_admitted m)))
         class_masks = true := eq_refl.

(* And the same content as a bounded quantifier over the index rather than
   as a computation over the 256 members the roster happens to have. *)
Theorem no_assignment_but_the_register_s_is_admitted :
  forall n : nat,
    Nat.ltb n 256 = true ->
    only_if (negb (mask_eqb (at_list class_masks n nil) spec_mask))
            (negb (mask_admitted (at_list class_masks n nil))) = true.
Proof.
  intros n H.
  exact (all_of_at (list MemClass)
           (fun m => only_if (negb (mask_eqb m spec_mask)) (negb (mask_admitted m)))
           class_masks nil n every_assignment_but_the_register_s_is_refused H).
Qed.

(* =========================================================================
   Family B: the adjacent transpositions of the class vector, which is
   reading 6's contrast and not a second refusal. Every member of it is a
   member of Family A, computed here rather than claimed, so what this
   family carries is the pairing with the placement-list transpositions
   below: the same generator run over the two lists answers oppositely.
   ========================================================================= *)

Definition mask_transpositions : list (list MemClass) := transpositions spec_mask.

Example the_mask_transposition_family_size :
  count_of mask_transpositions = 7 := eq_refl.

Example the_first_mask_transposition :
  at_list mask_transpositions 0 nil
  = cons SecondClass (cons FirstClass (cons FirstClass (cons SecondClass
    (cons FirstClass (cons SecondClass (cons FirstClass
    (cons SecondClass nil))))))) := eq_refl.

Example every_transposition_of_the_class_vector_is_one_of_the_assignments :
  all_of (fun m => any_of (mask_eqb m) class_masks) mask_transpositions = true :=
  eq_refl.

Example every_transposition_of_the_class_vector_is_refused :
  all_of (fun m => negb (mask_admitted m)) mask_transpositions = true := eq_refl.

Theorem no_transposed_class_vector_is_admitted :
  forall n : nat,
    Nat.ltb n 7 = true ->
    negb (mask_admitted (at_list mask_transpositions n nil)) = true.
Proof.
  intros n H.
  exact (all_of_at (list MemClass) (fun m => negb (mask_admitted m))
           mask_transpositions nil n
           every_transposition_of_the_class_vector_is_refused H).
Qed.

(* =========================================================================
   Family C: the deletions and the duplications of the placement list, which
   is R-08-045's charge broken in each direction, and the transpositions of
   the same list, which reading 6 says are not weakenings at all.
   ========================================================================= *)

Definition placement_deletions : list (list nat) := deletions demo_placed.

Definition placement_duplications : list (list nat) := duplications demo_placed.

Definition placement_transpositions : list (list nat) := transpositions demo_placed.

Example the_placement_family_sizes :
  count_of placement_deletions = 8
  /\ count_of placement_duplications = 9
  /\ count_of placement_transpositions = 7 :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_first_deletion_and_the_first_duplication :
  at_list placement_deletions 0 nil
    = cons 1 (cons 2 (cons 3 (cons 4 (cons 5 (cons 6 (cons 7 nil))))))
  /\ at_list placement_duplications 0 nil
    = cons 0 (cons 0 (cons 1 (cons 2 (cons 3 (cons 4 (cons 5 (cons 6
      (cons 7 nil))))))))
  /\ occurrences 0 (at_list placement_duplications 0 nil) = 2 :=
  conj eq_refl (conj eq_refl eq_refl).

Example every_deletion_leaves_a_region_unclaimed :
  all_of (fun w => negb (plan_ok demo_plan w)) placement_deletions = true := eq_refl.

Example every_duplication_claims_a_region_twice :
  all_of (fun w => negb (plan_ok demo_plan w)) placement_duplications = true :=
  eq_refl.

(* Reading 6 stated rather than left as a silence: no entry orders the
   placed regions, so a reordering of the placement list is refused by
   nothing, where the same generator over the class vector is refused
   everywhere. That pairing is what Family B carries. *)
Example no_transposition_of_the_placement_list_is_a_weakening :
  all_of (fun w => plan_ok demo_plan w) placement_transpositions = true := eq_refl.

Theorem no_deletion_of_the_placement_list_charges_every_region :
  forall n : nat,
    Nat.ltb n 8 = true ->
    negb (plan_ok demo_plan (at_list placement_deletions n nil)) = true.
Proof.
  intros n H.
  exact (all_of_at (list nat) (fun w => negb (plan_ok demo_plan w))
           placement_deletions nil n every_deletion_leaves_a_region_unclaimed H).
Qed.

Theorem no_duplication_of_the_placement_list_charges_a_region_once :
  forall n : nat,
    Nat.ltb n 9 = true ->
    negb (plan_ok demo_plan (at_list placement_duplications n nil)) = true.
Proof.
  intros n H.
  exact (all_of_at (list nat) (fun w => negb (plan_ok demo_plan w))
           placement_duplications nil n every_duplication_claims_a_region_twice H).
Qed.

(* And the transposition family as a bounded quantifier over its own index
   too, so that reading 6's second half is stated in the same form as its
   first and not only enumerated. *)
Theorem every_transposition_of_the_placement_list_is_charged_exactly_once :
  forall n : nat,
    Nat.ltb n 7 = true ->
    plan_ok demo_plan (at_list placement_transpositions n nil) = true.
Proof.
  intros n H.
  exact (all_of_at (list nat) (fun w => plan_ok demo_plan w)
           placement_transpositions nil n
           no_transposition_of_the_placement_list_is_a_weakening H).
Qed.

(* A construction the deletions and duplications do not reach, because both
   are decided by the first conjunct alone: a placement list that claims
   every region exactly once and also claims one the roster does not carry.
   R-08-045's charge is two obligations and this is the second one broken
   with the first standing. *)
Definition stranger_placement : list nat := app demo_placed (cons 8 nil).

Theorem the_stranger_placement_breaks_the_second_conjunct_alone :
  each_region_once demo_plan stranger_placement = true
  /\ no_stranger demo_plan stranger_placement = false
  /\ plan_ok demo_plan stranger_placement = false.
Proof. repeat split; reflexivity. Qed.

Theorem the_stranger_placement_is_refuted :
  ~ ChargedExactlyOnce demo_plan stranger_placement.
Proof. intros [ _ H ]. cbv in H. discriminate H. Qed.

(* The stranger read at the value where it decides: it is the roster's own
   count, which is the first index the roster does not carry, so a line item
   one lower is not a stranger at all and the second conjunct is a boundary
   rather than a blanket. *)
Example the_stranger_is_the_first_index_the_roster_does_not_carry :
  at_list stranger_placement (count_of demo_plan.(placed)) 0
    = demo_plan.(region_count)
  /\ count_of stranger_placement = S (count_of demo_plan.(placed))
  /\ no_stranger demo_plan (cons (before_last demo_plan.(region_count)) nil) = true
  /\ no_stranger demo_plan (cons demo_plan.(region_count) nil) = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   Family D: the delta at, below and above the admission margin.

   The ladder is generated over the delta itself and read through the
   admission check CyclicExecutive.v states, so what it reports is where
   R-11-006's interval arithmetic stops closing. It is read at the slot the
   region declares and over a frame whose three slots have three margins, so
   which region the ladder is about is a quantity too: the same ladder over
   the interpreter body's slot stops three rungs earlier.
   ========================================================================= *)

Definition margin_ladder : list bool :=
  map_over (fun d => admits demo_composition
                       (charge_frame_at (demo_plan.(slot_of) 3) d charged_rung))
           (upto 9).

Example the_margin_ladder :
  margin_ladder
  = cons true (cons true (cons true (cons true (cons true (cons true
    (cons false (cons false (cons false nil)))))))) := eq_refl.

(* The same generator over the slot a different region declares, which is
   what makes the region index of a ladder a quantity: the interpreter
   body's code runs in the background band, whose margin is three. *)
Example the_background_slot_s_ladder_stops_earlier :
  map_over (fun d => admits demo_composition
                       (charge_frame_at (demo_plan.(slot_of) 4) d charged_rung))
           (upto 9)
  = cons true (cons true (cons true (cons true (cons false (cons false
    (cons false (cons false (cons false nil)))))))) := eq_refl.

Theorem every_delta_at_or_below_the_margin_is_admitted :
  forall n : nat, Nat.ltb n 6 = true -> at_list margin_ladder n false = true.
Proof.
  intros n. destruct n as [ | [ | [ | [ | [ | [ | k ] ] ] ] ] ]; intros H;
    first [ reflexivity | discriminate H ].
Qed.

Theorem no_delta_past_the_margin_is_admitted :
  forall n : nat,
    Nat.leb 6 n = true -> Nat.ltb n 9 = true ->
    at_list margin_ladder n false = false.
Proof.
  intros n. destruct n as [ | [ | [ | [ | [ | [ | [ | [ | [ | k ] ] ] ] ] ] ] ] ];
    intros H1 H2; first [ reflexivity | discriminate H1 | discriminate H2 ].
Qed.

(* And the join itself: one unit more on the second class's own constant,
   with the plan otherwise unmoved, turns an admitted frame into a refused
   one. R-15-247j's delta is an input to section 11 admission and not a
   report about it, and this is that sentence machine-checked against the
   check R-11-006 owns. *)
Example one_unit_of_placement_delta_decides :
  spec_admission demo_composition demo_plan demo_plan.(class_of) 3 rung_a = true
  /\ spec_admission demo_composition over_margin_plan over_margin_plan.(class_of) 3
       rung_a = false :=
  conj eq_refl eq_refl.

(* The reserved band is chargeable and has a margin of its own, which is
   what makes the slot a field rather than a constant: at the composed
   geometry the reserved slot admits one unit and refuses two where the
   focus admits five and refuses six. *)
Example the_reserved_band_slot_carries_a_charge :
  admits demo_composition charged_rung = true
  /\ admits demo_composition (charge_frame_at 0 1 charged_rung) = true
  /\ admits demo_composition (charge_frame_at 0 2 charged_rung) = false
  /\ admits demo_composition (charge_frame_at 1 5 charged_rung) = true
  /\ admits demo_composition (charge_frame_at 1 6 charged_rung) = false
  /\ admits demo_composition (charge_frame_at 2 3 charged_rung) = true
  /\ admits demo_composition (charge_frame_at 2 4 charged_rung) = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

(* And the same ladder read at the slot a plan declares rather than at an
   index: charging the region's own slot on a frame whose reserved band is
   the tight one gives a margin of one where the discretionary focus gives
   five, so which slot the delta lands in is a quantity the arithmetic
   reads. *)
Definition reserved_ladder : list bool :=
  map_over (fun d => admits demo_composition
                       (charge_frame_at (reserved_charged_plan.(slot_of) 3) d
                          charged_rung))
           (upto 9).

Example the_reserved_ladder :
  reserved_ladder
  = cons true (cons true (cons false (cons false (cons false (cons false
    (cons false (cons false (cons false nil)))))))) := eq_refl.

Theorem the_reserved_slot_s_margin_is_one :
  forall n : nat,
    Nat.ltb n 9 = true -> at_list reserved_ladder n false = Nat.ltb n 2.
Proof.
  intros n. destruct n as [ | [ | [ | [ | [ | [ | [ | [ | [ | k ] ] ] ] ] ] ] ] ];
    intros H; first [ reflexivity | discriminate H ].
Qed.

(* =========================================================================
   Refutation witnesses over the class assignment (R-05-166). Each is an
   alternative construction no index above generates, and each is shown to
   satisfy the obligations it does not break, so what refutes it is the
   named defect rather than the shape of the construction.
   ========================================================================= *)

Example the_demo_class_field_is_the_register_placement :
  map_over demo_plan.(class_of) (upto 8)
  = map_over (spec_assign demo_plan) (upto 8) := eq_refl.

Definition hard_task_demoted : Assignment := demote HardTaskAndHotCode demo_plan.

Definition arenas_promoted : Assignment := promote InterpreterObjectArenas demo_plan.

Definition body_demoted : Assignment := demote InterpreterBody demo_plan.

Definition scalar_demoted : Assignment := demote ScalarWorkingSet demo_plan.

(* R-15-247j's own sentence broken: hard-task code on the second class. *)
Theorem the_demoted_hard_task_code_is_refuted :
  ~ HardTaskCodeIsFirstClass demo_plan hard_task_demoted.
Proof.
  intros H. specialize (H 0 eq_refl eq_refl). cbv in H. discriminate H.
Qed.

Theorem the_demoted_hard_task_code_keeps_the_other_two_placements :
  ArenasAreSecondClass demo_plan hard_task_demoted
  /\ TheInterpreterBodyIsFirstClass demo_plan hard_task_demoted.
Proof.
  unfold hard_task_demoted.
  repeat split; apply demote_keeps_other_placements; reflexivity.
Qed.

(* R-14-015's first half broken: the arenas on the first class. *)
Theorem the_promoted_arenas_are_refuted :
  ~ ArenasAreSecondClass demo_plan arenas_promoted.
Proof.
  intros H. specialize (H 1 eq_refl eq_refl). cbv in H. discriminate H.
Qed.

Theorem the_promoted_arenas_keep_the_other_two_placements :
  HardTaskCodeIsFirstClass demo_plan arenas_promoted
  /\ TheInterpreterBodyIsFirstClass demo_plan arenas_promoted.
Proof.
  unfold arenas_promoted.
  repeat split; apply promote_keeps_other_placements; reflexivity.
Qed.

(* R-14-015's second half broken: the interpreter body on the second class,
   which is the dispatch loop that entry calls the worst tenant a bulk fetch
   constant could have. *)
Theorem the_demoted_interpreter_body_is_refuted :
  ~ TheInterpreterBodyIsFirstClass demo_plan body_demoted.
Proof.
  intros H. specialize (H 4 eq_refl eq_refl). cbv in H. discriminate H.
Qed.

Theorem the_demoted_interpreter_body_keeps_the_other_two_placements :
  HardTaskCodeIsFirstClass demo_plan body_demoted
  /\ ArenasAreSecondClass demo_plan body_demoted.
Proof.
  unfold body_demoted.
  repeat split; apply demote_keeps_other_placements; reflexivity.
Qed.

(* And the construction that separates the whole placement discipline from
   the three placements the register makes by name: a scalar working set on
   the second class breaks R-15-247s and breaks none of the three, and its
   fetch count is zero, so the admission arithmetic does not see it either.
   The placement rule and the delta are two obligations. *)
Theorem the_demoted_scalar_working_set_keeps_all_three_named_placements :
  HardTaskCodeIsFirstClass demo_plan scalar_demoted
  /\ ArenasAreSecondClass demo_plan scalar_demoted
  /\ TheInterpreterBodyIsFirstClass demo_plan scalar_demoted.
Proof.
  unfold scalar_demoted.
  repeat split; apply demote_keeps_other_placements; reflexivity.
Qed.

Theorem the_demoted_scalar_working_set_is_refuted :
  ~ PlacesAsTheRegisterPlaces demo_plan scalar_demoted.
Proof.
  intros H. specialize (H 2 eq_refl). cbv in H. discriminate H.
Qed.

Example the_demoted_scalar_working_set_moves_no_delta :
  placement_delta demo_plan scalar_demoted 2 = 0
  /\ spec_admission demo_composition demo_plan scalar_demoted 2 rung_a
     = spec_admission demo_composition demo_plan demo_plan.(class_of) 2 rung_a :=
  conj eq_refl eq_refl.

(* The construction R-15-247s excludes by name rather than by criterion:
   application payloads placed on one class whatever their cycle-criticality.
   It is refuted at whichever class it names, because the composed roster
   carries one payload of each criticality, and it keeps every by-name
   placement the register makes. *)
Definition payloads_named_second : Assignment :=
  by_name_payload_assign SecondClass demo_plan.

Definition payloads_named_first : Assignment :=
  by_name_payload_assign FirstClass demo_plan.

Theorem no_by_name_payload_placement_places_by_the_criterion :
  forall c : MemClass,
    ~ PlacesPayloadsByTheCriterion demo_plan (by_name_payload_assign c demo_plan).
Proof.
  intros c H. destruct c.
  - specialize (H 7 eq_refl eq_refl). cbv in H. discriminate H.
  - specialize (H 6 eq_refl eq_refl). cbv in H. discriminate H.
Qed.

Theorem the_by_name_payload_placements_keep_the_three_named_placements :
  HardTaskCodeIsFirstClass demo_plan payloads_named_second
  /\ ArenasAreSecondClass demo_plan payloads_named_second
  /\ TheInterpreterBodyIsFirstClass demo_plan payloads_named_second
  /\ HardTaskCodeIsFirstClass demo_plan payloads_named_first
  /\ ArenasAreSecondClass demo_plan payloads_named_first
  /\ TheInterpreterBodyIsFirstClass demo_plan payloads_named_first.
Proof.
  unfold payloads_named_second, payloads_named_first.
  repeat split; apply the_by_name_payload_placement_keeps_every_named_placement;
    reflexivity.
Qed.

Example the_by_name_payload_placement_differs_at_one_payload :
  map_over payloads_named_second (upto 8)
  = cons FirstClass (cons SecondClass (cons FirstClass (cons SecondClass
    (cons FirstClass (cons SecondClass (cons SecondClass
    (cons SecondClass nil)))))))
  /\ map_over payloads_named_first (upto 8)
  = cons FirstClass (cons SecondClass (cons FirstClass (cons SecondClass
    (cons FirstClass (cons SecondClass (cons FirstClass
    (cons FirstClass nil)))))))
  /\ places_ok demo_plan payloads_named_second = false
  /\ places_ok demo_plan payloads_named_first = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* The two demotions the arithmetic does see, which is the other half of the
   separation: the same act on a region with a fetch count is refused by
   R-11-006's own check, and the hard-task one is refused in the reserved
   band rather than in the focus. *)
Example the_demoted_hard_task_code_is_refused_by_the_arithmetic :
  placement_delta demo_plan hard_task_demoted 0 = 60
  /\ demo_plan.(slot_of) 0 = 0
  /\ spec_admission demo_composition demo_plan hard_task_demoted 0 rung_a = false :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_demoted_interpreter_body_is_refused_by_the_arithmetic :
  placement_delta demo_plan body_demoted 4 = 200
  /\ spec_admission demo_composition demo_plan body_demoted 4 rung_a = false :=
  conj eq_refl eq_refl.

(* =========================================================================
   Refutation witnesses over the placer (R-15-247, R-15-247r).
   ========================================================================= *)

Definition obs_quiet : Observation := fun _ => 0.

Definition obs_hot : Observation := fun _ => 9.

Example the_probe_observations :
  obs_quiet 0 = 0 /\ obs_hot 0 = 9 /\ obs_quiet 5 = 0 :=
  conj eq_refl (conj eq_refl eq_refl).

(* Runtime promotion: under load a bulk region becomes first-class. This is
   the hierarchy R-15-247 refuses and the feedback loop R-15-247r names by
   its temptation. *)
Theorem the_promoting_placer_is_refuted :
  ~ DecidedOnceAtComposition (promoting_placer demo_plan 0).
Proof.
  intros H. specialize (H obs_quiet obs_hot 1). cbv in H. discriminate H.
Qed.

(* And the same act downward, so the obligation excludes migration in both
   directions rather than promotion alone. *)
Theorem the_demoting_placer_is_refuted :
  ~ DecidedOnceAtComposition (demoting_placer demo_plan 0).
Proof.
  intros H. specialize (H obs_quiet obs_hot 0). cbv in H. discriminate H.
Qed.

(* Each keeps a placement the other breaks, so what refutes both is the
   runtime dependence and not a mis-placement. *)
Theorem the_promoting_placer_still_places_hard_task_code_first :
  forall o : Observation,
    HardTaskCodeIsFirstClass demo_plan (promoting_placer demo_plan 0 o).
Proof.
  intros o r _ Hk. unfold promoting_placer.
  destruct (Nat.ltb 0 (o r)).
  - reflexivity.
  - unfold spec_assign, register_place. rewrite (kind_eqb_true _ _ Hk). reflexivity.
Qed.

Theorem the_demoting_placer_still_places_the_arenas_second :
  forall o : Observation,
    ArenasAreSecondClass demo_plan (demoting_placer demo_plan 0 o).
Proof.
  intros o r _ Hk. unfold demoting_placer.
  destruct (Nat.ltb 0 (o r)).
  - reflexivity.
  - unfold spec_assign, register_place. rewrite (kind_eqb_true _ _ Hk). reflexivity.
Qed.

Example the_promoting_placer_agrees_where_nothing_is_observed :
  promoting_placer demo_plan 0 obs_quiet 1 = SecondClass
  /\ promoting_placer demo_plan 0 obs_hot 1 = FirstClass
  /\ demoting_placer demo_plan 0 obs_quiet 0 = FirstClass
  /\ demoting_placer demo_plan 0 obs_hot 0 = SecondClass :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   Refutation witnesses over the delta and the side condition it declares
   (R-15-247j, R-11-015, R-11-015a).
   ========================================================================= *)

(* A composition declaring a second class faster than the first: the side
   condition of reading 3 broken, and the truncation that follows. Nat's
   difference truncates at zero, so the plan charges nothing for a placement
   that is in fact cheaper, which is a tightening R-11-015a makes fail
   admission rather than ship. *)
Theorem a_faster_second_class_is_refuted :
  ~ SecondClassIsNoFaster fast_second_plan.
Proof. intros H. cbv in H. discriminate H. Qed.

Theorem the_faster_second_class_plan_truncates_its_delta :
  ~ DeltaIsFaithful fast_second_plan.
Proof.
  intros H. specialize (H (spec_assign fast_second_plan) 3). cbv in H.
  discriminate H.
Qed.

Example the_truncation_the_faster_second_class_produces :
  fetch_constant fast_second_plan SecondClass = 9
  /\ fast_second_plan.(first_fetch) = 10
  /\ per_fetch_delta fast_second_plan (spec_assign fast_second_plan) 3 = 0
  /\ placement_delta fast_second_plan (spec_assign fast_second_plan) 3 = 0 :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* Its twin: everything else about the plan stands, so what refutes it is
   the declared constant and not a broken layout. *)
Theorem the_faster_second_class_plan_keeps_everything_else :
  places_ok fast_second_plan fast_second_plan.(class_of) = true
  /\ colouring_ok fast_second_plan (spec_placement fast_second_plan) = true
  /\ containment_ok fast_second_plan (spec_placement fast_second_plan) = true
  /\ slot_bases_quantized fast_second_plan = true
  /\ slot_lengths_quantized fast_second_plan = true
  /\ plan_ok fast_second_plan fast_second_plan.(placed) = true.
Proof.
  repeat split; reflexivity.
Qed.

(* And a delta that reads a quantity R-11-015's derivation does not carry:
   the region's bytes rather than its fetches. Two plans agreeing on both
   class constants, on the region's fetch count and on its placement charge
   it differently, which is the property broken. *)
Theorem the_length_scaled_delta_is_refuted :
  ~ DeltaReadsThePlacementAlone length_scaled_delta.
Proof.
  intros H.
  specialize (H demo_plan shorter_region_plan demo_plan.(class_of)
                shorter_region_plan.(class_of) 3 eq_refl eq_refl eq_refl eq_refl).
  cbv in H. discriminate H.
Qed.

(* Its twin: the shorter plan is a plan, so the quantity the byte-priced
   delta reads is a declared length like any other and not a defect. Its
   lengths are still granule-quantized, its bases still representably
   aligned, and its colouring, containment and placement all stand. *)
Theorem the_shorter_region_plan_keeps_everything_else :
  slot_bases_quantized shorter_region_plan = true
  /\ slot_lengths_quantized shorter_region_plan = true
  /\ colouring_ok shorter_region_plan (spec_placement shorter_region_plan) = true
  /\ containment_ok shorter_region_plan (spec_placement shorter_region_plan) = true
  /\ places_ok shorter_region_plan shorter_region_plan.(class_of) = true.
Proof.
  repeat split; reflexivity.
Qed.

Example the_two_plans_the_length_scaled_delta_separates :
  demo_plan.(fetch_count) 3 = shorter_region_plan.(fetch_count) 3
  /\ demo_plan.(class_of) 3 = shorter_region_plan.(class_of) 3
  /\ placement_delta demo_plan demo_plan.(class_of) 3
     = placement_delta shorter_region_plan shorter_region_plan.(class_of) 3
  /\ length_scaled_delta demo_plan demo_plan.(class_of) 3 = 480
  /\ length_scaled_delta shorter_region_plan shorter_region_plan.(class_of) 3
     = 320 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* =========================================================================
   Refutation witnesses over admission (R-15-247j's acceptance clause).
   ========================================================================= *)

Theorem the_reporting_admission_is_refuted :
  ~ CountsTheDelta reporting_admission.
Proof.
  intros H.
  specialize (H demo_composition over_margin_plan over_margin_plan.(class_of) 3
                rung_a eq_refl).
  cbv in H. discriminate H.
Qed.

Example the_reporting_admission_agrees_where_the_delta_is_zero :
  reporting_admission demo_composition demo_plan demo_plan.(class_of) 1 rung_a
    = spec_admission demo_composition demo_plan demo_plan.(class_of) 1 rung_a
  /\ reporting_admission demo_composition over_margin_plan
       over_margin_plan.(class_of) 3 rung_a = true :=
  conj eq_refl eq_refl.

Theorem the_brittle_admission_is_refuted :
  ~ MonotoneInTheDelta brittle_admission.
Proof.
  intros H.
  specialize (H demo_composition demo_plan (fun _ => FirstClass)
                demo_plan.(class_of) 3 rung_a eq_refl eq_refl).
  cbv in H. discriminate H.
Qed.

Example the_brittle_admission_refuses_a_costless_placement :
  brittle_admission demo_composition demo_plan demo_plan.(class_of) 3 rung_a = true
  /\ brittle_admission demo_composition demo_plan demo_plan.(class_of) 1 rung_a
     = false
  /\ brittle_admission demo_composition unit_delta_plan
       unit_delta_plan.(class_of) 3 rung_a = true :=
  conj eq_refl (conj eq_refl eq_refl).

(* And the construction that charges the discretionary focus whatever the
   region declares. On a frame whose reserved slot has less slack than its
   focus, a region charged to the reserved band is admitted by this check
   and refused by the arithmetic that reads the region's own slot, so a
   reserved-band hard-task slot is never charged at all under it. *)
Theorem the_focus_charging_admission_is_refuted :
  ~ ChargesTheRegionSOwnSlot focus_charging_admission.
Proof.
  intros H.
  specialize (H demo_composition reserved_charged_plan
                reserved_charged_plan.(class_of) 3 charged_rung).
  cbv in H. discriminate H.
Qed.

Theorem the_focus_charging_admission_does_not_count_the_delta :
  ~ CountsTheDelta focus_charging_admission.
Proof.
  intros H.
  specialize (H demo_composition reserved_charged_plan
                reserved_charged_plan.(class_of) 3 charged_rung eq_refl).
  cbv in H. discriminate H.
Qed.

Example the_slot_the_mischarge_misses :
  reserved_charged_plan.(slot_of) 3 = 0
  /\ count_of (reserved_band charged_rung) = 1
  /\ placement_delta reserved_charged_plan reserved_charged_plan.(class_of) 3 = 5
  /\ spec_admission demo_composition reserved_charged_plan
       reserved_charged_plan.(class_of) 3 charged_rung = false
  /\ focus_charging_admission demo_composition reserved_charged_plan
       reserved_charged_plan.(class_of) 3 charged_rung = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Example the_focus_charging_admission_agrees_on_the_demo_plan :
  focus_charging_admission demo_composition demo_plan demo_plan.(class_of) 3 rung_a
  = spec_admission demo_composition demo_plan demo_plan.(class_of) 3 rung_a :=
  eq_refl.

(* And the construction that opts out of R-15-247j's acceptance clause
   without naming a different check at all: a plan that declares, for one
   region, a slot index the frame does not carry (reading 11). Charging
   past the frame's last slot is the identity, so the delta is computed,
   lands nowhere, and the verdict is the uncharged one. It differs from the
   reserved-charged plan in that one index and in nothing else, so what the
   pair separates is an index the frame answers to from an index it does
   not. *)
Theorem the_slot_escaping_plan_is_refuted :
  ~ ChargesOnlySlotsTheFrameHolds slot_escaping_plan charged_rung.
Proof.
  intros H.
  assert (Hs : slot_indices_held slot_escaping_plan charged_rung = true)
    by exact (slot_indices_held_complete bool slot_escaping_plan charged_rung H).
  cbv in Hs. discriminate Hs.
Qed.

(* Its twin: every other region is charged to a slot the frame does carry,
   and every other check the file ships stands, so what refutes it is the
   one index. *)
Theorem the_slot_escaping_plan_keeps_everything_else :
  plan_ok slot_escaping_plan slot_escaping_plan.(placed) = true
  /\ places_ok slot_escaping_plan slot_escaping_plan.(class_of) = true
  /\ colouring_ok slot_escaping_plan (spec_placement slot_escaping_plan) = true
  /\ containment_ok slot_escaping_plan (spec_placement slot_escaping_plan) = true
  /\ slot_bases_quantized slot_escaping_plan = true
  /\ slot_lengths_quantized slot_escaping_plan = true.
Proof.
  repeat split; reflexivity.
Qed.

Example the_one_region_the_escaping_plan_charges_nowhere :
  map_over (fun r => Nat.ltb (slot_escaping_plan.(slot_of) r)
                             (count_of (frame_slots charged_rung)))
           (upto 8)
  = cons true (cons true (cons true (cons false (cons true (cons true
    (cons true (cons true nil)))))))
  /\ slot_escaping_plan.(slot_of) 3 = 3
  /\ reserved_charged_plan.(slot_of) 3 = 0 :=
  conj eq_refl (conj eq_refl eq_refl).

(* The consequence at the composed geometry: the same delta, the same
   frame, and a verdict that flips because the index names no slot. *)
Theorem the_escaped_slot_absorbs_its_whole_delta :
  forall a : Assignment,
    spec_admission demo_composition slot_escaping_plan a 3 charged_rung
    = admits demo_composition charged_rung.
Proof.
  intros a.
  exact (a_slot_the_frame_does_not_carry_absorbs_the_whole_delta demo_composition
           slot_escaping_plan a 3 charged_rung eq_refl).
Qed.

Example the_verdict_the_escaped_slot_flips :
  placement_delta slot_escaping_plan slot_escaping_plan.(class_of) 3 = 5
  /\ placement_delta reserved_charged_plan reserved_charged_plan.(class_of) 3 = 5
  /\ spec_admission demo_composition reserved_charged_plan
       reserved_charged_plan.(class_of) 3 charged_rung = false
  /\ spec_admission demo_composition slot_escaping_plan
       slot_escaping_plan.(class_of) 3 charged_rung = true
  /\ admits demo_composition charged_rung = true
  /\ charge_frame_at (slot_escaping_plan.(slot_of) 3) 5 charged_rung
     = charged_rung :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* =========================================================================
   Refutation witnesses over the narrowing check and the quantum
   (R-15-007k, R-15-007c).
   ========================================================================= *)

Definition inner_narrowing : Narrowing :=
  {| at_region := 5; offset_granules := 0; stride_granules := 1;
     dyn_index := 1; length_granules := 1 |}.

Example the_narrowing_the_plan_admits :
  granule_of demo_plan 5 = 8
  /\ narrowing_base demo_plan inner_narrowing = 2408
  /\ narrowing_granules demo_plan inner_narrowing = 301
  /\ narrowing_length demo_plan inner_narrowing = 8
  /\ spec_narrow_ok demo_plan inner_narrowing = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Theorem the_specification_narrowing_is_exact :
  Exact demo_plan inner_narrowing.
Proof.
  apply the_specification_narrowing_check_admits_only_exact_narrowings.
  reflexivity.
Qed.

(* The same narrowing over a slot base the plan did not lay at that array's
   representable alignment: the base is 2404 where a whole number of
   granules would be 2400, so the derived region rounds outward. R-15-007k
   makes that a defect in the slot plan and not a runtime event. *)
Theorem the_unquantized_slot_base_rounds_outward :
  ~ Exact unquantized_plan inner_narrowing.
Proof. intros H. cbv in H. discriminate H. Qed.

Example the_rounding_the_unquantized_base_produces :
  narrowing_base unquantized_plan inner_narrowing = 2412
  /\ granule_of unquantized_plan 5
     * narrowing_granules unquantized_plan inner_narrowing = 2408 :=
  conj eq_refl eq_refl.

Theorem the_rounding_narrowing_check_is_refuted :
  ~ AdmitsOnlyExactNarrowings rounding_narrow_ok.
Proof.
  intros H. specialize (H unquantized_plan inner_narrowing eq_refl).
  cbv in H. discriminate H.
Qed.

Theorem the_within_one_granule_check_is_refuted :
  ~ AdmitsOnlyExactNarrowings within_one_granule_narrow_ok.
Proof.
  intros H. specialize (H unquantized_plan inner_narrowing eq_refl).
  cbv in H. discriminate H.
Qed.

(* Its own boundary, which is what makes the check a rounding rather than a
   blanket acceptance: a base exactly one granule above the count the plan
   declares is refused, and one anywhere below that is admitted. *)
Example the_rounding_check_stops_at_one_granule :
  within_one_granule_narrow_ok demo_plan inner_narrowing = true
  /\ within_one_granule_narrow_ok unquantized_plan inner_narrowing = true
  /\ within_one_granule_narrow_ok off_by_one_plan inner_narrowing = false
  /\ narrowing_base off_by_one_plan inner_narrowing = 2416
  /\ granule_of off_by_one_plan 5
     * narrowing_granules off_by_one_plan inner_narrowing = 2408 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* R-15-007k's length half, refuted of a plan rather than made true by
   construction: a region declared 200 bytes long where its own
   representable granule is 2 is not laid at a granule-quantized length,
   and everything else about the plan stands. *)
Theorem the_unquantized_length_plan_is_refuted :
  ~ LengthsAreGranuleQuantized unquantized_length_plan.
Proof.
  intros H. specialize (H 6 eq_refl). cbv in H. discriminate H.
Qed.

Theorem the_unquantized_length_plan_keeps_everything_else :
  slot_lengths_quantized unquantized_length_plan = false
  /\ slot_bases_quantized unquantized_length_plan = true
  /\ colouring_ok unquantized_length_plan (spec_placement unquantized_length_plan)
     = true
  /\ containment_ok unquantized_length_plan (spec_placement unquantized_length_plan)
     = true
  /\ places_ok unquantized_length_plan unquantized_length_plan.(class_of) = true.
Proof.
  repeat split; reflexivity.
Qed.

Example the_granule_the_unquantized_length_would_need :
  granule_of unquantized_length_plan 6 = 2
  /\ unquantized_length_plan.(length_of) 6 = 200
  /\ granule_of unquantized_length_plan 6
     * unquantized_length_plan.(length_granules_of) 6 = 192 :=
  conj eq_refl (conj eq_refl eq_refl).

(* =========================================================================
   Reading 8's own witness, and the one this file's granule turns on
   (R-15-007c, R-15-007k).

   At the demo roster's 192-byte region the entry's bound leaves two
   granules open and its exponent leaves one. The division by 2^6 computes
   the other, which satisfies both bound clauses and is no alignment the
   encoding has; the alignment clause alone refuses it, and the base it
   would have admitted is refused with it.
   ========================================================================= *)

Definition the_divided_granule_at_the_payload : Quantum :=
  granule_inside_the_window (demo_plan.(length_of) 6)
                            (Nat.div (demo_plan.(length_of) 6) 64).

(* Its twins, and they are the whole point of the construction: it is
   byte-exact below the threshold, it is no coarser than the length over
   2^6, and it is the coarsest inside that bound, so what refutes it is the
   exponent and not an arithmetic the entry does not state. *)
Theorem the_divided_granule_keeps_every_bound_clause :
  ByteExactBelowTheThreshold the_divided_granule_at_the_payload
  /\ NoCoarserThanTheLengthOverTheSixthPower the_divided_granule_at_the_payload
  /\ TheCoarsestGranuleWithinThatBound the_divided_granule_at_the_payload.
Proof.
  exact (a_granule_inside_the_window_keeps_both_bounds
           (demo_plan.(length_of) 6) (Nat.div (demo_plan.(length_of) 6) 64)
           eq_refl eq_refl eq_refl).
Qed.

Theorem the_divided_granule_is_refuted :
  ~ AlignsOnAPowerOfTwo the_divided_granule_at_the_payload.
Proof.
  intros H. specialize (H (demo_plan.(length_of) 6)). cbv in H. discriminate H.
Qed.

Example the_window_the_two_bound_clauses_leave_open :
  demo_plan.(length_of) 6 = 192
  /\ Nat.div (demo_plan.(length_of) 6) 64 = 3
  /\ the_divided_granule_at_the_payload 192 = 3
  /\ spec_quantum 192 = 2
  /\ granule_of demo_plan 6 = 2 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* And the base that granule would have admitted, refuted of the plan that
   lays it: 225 is a whole number of threes and no whole number of twos.
   The check deciding it is complete as well as sound, so this is
   R-15-007k's obligation refused rather than a decision procedure
   answering false. *)
Theorem the_odd_base_plan_is_refuted :
  ~ BasesAreRepresentablyAligned odd_base_plan.
Proof.
  intros H.
  assert (Hq : slot_bases_quantized odd_base_plan = true)
    by exact (slot_bases_quantized_complete odd_base_plan H).
  cbv in Hq. discriminate Hq.
Qed.

Theorem the_odd_base_plan_keeps_everything_else :
  slot_bases_quantized odd_base_plan = false
  /\ slot_lengths_quantized odd_base_plan = true
  /\ colouring_ok odd_base_plan (spec_placement odd_base_plan) = true
  /\ containment_ok odd_base_plan (spec_placement odd_base_plan) = true
  /\ places_ok odd_base_plan odd_base_plan.(class_of) = true
  /\ plan_ok odd_base_plan odd_base_plan.(placed) = true.
Proof.
  repeat split; reflexivity.
Qed.

Example the_odd_base_is_no_whole_number_of_its_own_granule :
  odd_base_plan.(base_of) 6 = 225
  /\ odd_base_plan.(base_granules) 6 = 75
  /\ granule_of odd_base_plan 6 = 2
  /\ granule_of odd_base_plan 6 * odd_base_plan.(base_granules) 6 = 150
  /\ base_is_quantized odd_base_plan 6 = false
  /\ demo_plan.(base_of) 6 = 224
  /\ base_is_quantized demo_plan 6 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

(* =========================================================================
   Refutation witnesses over the layout (R-08-012, R-08-012c, R-08-014).
   ========================================================================= *)

(* A slot that runs past the top of the region its owning island's root
   capability bounds. Its colouring, its charge and its class assignment are
   all unmoved, so what refutes it is the containment alone. *)
Theorem the_island_escaping_plan_is_refuted :
  containment_ok island_escaping_plan (spec_placement island_escaping_plan) = false
  /\ Nat.leb (island_lo island_escaping_plan 4)
             (spec_placement island_escaping_plan 4) = true
  /\ Nat.leb (spec_placement island_escaping_plan 4
              + island_escaping_plan.(length_of) 4)
             (island_hi island_escaping_plan 4) = false
  /\ colouring_ok island_escaping_plan (spec_placement island_escaping_plan) = true
  /\ slot_bases_quantized island_escaping_plan = true
  /\ places_ok island_escaping_plan island_escaping_plan.(class_of) = true.
Proof.
  repeat split; reflexivity.
Qed.

(* And the obligation itself refused, which is what the containment check
   being complete as well as sound buys: a false check would otherwise
   record that a decision procedure moved. *)
Theorem the_island_escaping_plan_leaves_its_island :
  ~ StaysInsideItsIsland island_escaping_plan (spec_placement island_escaping_plan).
Proof.
  intros H.
  assert (Hc : containment_ok island_escaping_plan
                 (spec_placement island_escaping_plan) = true)
    by exact (containment_ok_complete island_escaping_plan
                (spec_placement island_escaping_plan) H).
  cbv in Hc. discriminate Hc.
Qed.

(* And one that starts below its island's own base, which is the other
   conjunct of R-08-012c's containment and the one the escaping plan leaves
   standing. Without it a plan could open under its island and pass. *)
Theorem the_island_underflow_plan_is_refuted :
  containment_ok island_underflow_plan (spec_placement island_underflow_plan) = false
  /\ Nat.leb (island_lo island_underflow_plan 1)
             (spec_placement island_underflow_plan 1) = false
  /\ Nat.leb (spec_placement island_underflow_plan 1
              + island_underflow_plan.(length_of) 1)
             (island_hi island_underflow_plan 1) = true
  /\ colouring_ok island_underflow_plan (spec_placement island_underflow_plan) = true
  /\ slot_bases_quantized island_underflow_plan = true
  /\ places_ok island_underflow_plan island_underflow_plan.(class_of) = true.
Proof.
  repeat split; reflexivity.
Qed.

Theorem the_island_underflow_plan_leaves_its_island :
  ~ StaysInsideItsIsland island_underflow_plan
      (spec_placement island_underflow_plan).
Proof.
  intros H.
  assert (Hc : containment_ok island_underflow_plan
                 (spec_placement island_underflow_plan) = true)
    by exact (containment_ok_complete island_underflow_plan
                (spec_placement island_underflow_plan) H).
  cbv in Hc. discriminate Hc.
Qed.

(* And the placement that would hide either of them: a report that clamps an
   escaping base back into its island contains where the plan does not. *)
Theorem the_clamped_placement_is_refuted :
  ~ ChecksThePlanSOwnBases clamped_placement.
Proof.
  intros H. specialize (H island_escaping_plan 4). cbv in H. discriminate H.
Qed.

Theorem the_clamped_placement_contains_what_the_plan_does_not :
  containment_ok island_escaping_plan (clamped_placement island_escaping_plan) = true
  /\ containment_ok island_underflow_plan (clamped_placement island_underflow_plan)
     = true
  /\ containment_ok island_escaping_plan (spec_placement island_escaping_plan)
     = false.
Proof. repeat split; reflexivity. Qed.

Theorem the_clamped_placement_agrees_on_the_demo_plan :
  forall r : nat,
    Nat.ltb r demo_plan.(region_count) = true ->
    clamped_placement demo_plan r = demo_plan.(base_of) r.
Proof.
  intros r Hr.
  exact (the_clamped_placement_agrees_wherever_the_plan_stays_inside demo_plan r
           eq_refl Hr).
Qed.

(* Two regions live at once in one slot: R-08-014's side condition broken,
   with the containment, the quantization and the assignment unmoved. *)
Theorem the_overlapping_live_plan_is_refuted :
  colouring_ok overlapping_live_plan (spec_placement overlapping_live_plan) = false
  /\ containment_ok overlapping_live_plan (spec_placement overlapping_live_plan)
     = true
  /\ slot_bases_quantized overlapping_live_plan = true
  /\ places_ok overlapping_live_plan overlapping_live_plan.(class_of) = true.
Proof. repeat split; reflexivity. Qed.

Theorem the_overlapping_live_plan_interferes :
  ~ NoInterference overlapping_live_plan (spec_placement overlapping_live_plan).
Proof.
  intros H.
  assert (Hc : colouring_ok overlapping_live_plan
                 (spec_placement overlapping_live_plan) = true)
    by exact (colouring_ok_complete overlapping_live_plan
                (spec_placement overlapping_live_plan) H).
  cbv in Hc. discriminate Hc.
Qed.

(* A slot base that is not the granule count the plan declares for it, with
   everything else standing. *)
Theorem the_unquantized_plan_is_refuted :
  slot_bases_quantized unquantized_plan = false
  /\ colouring_ok unquantized_plan (spec_placement unquantized_plan) = true
  /\ containment_ok unquantized_plan (spec_placement unquantized_plan) = true
  /\ places_ok unquantized_plan unquantized_plan.(class_of) = true.
Proof. repeat split; reflexivity. Qed.

Theorem the_unquantized_plan_lays_a_base_off_its_own_granule :
  ~ BasesAreRepresentablyAligned unquantized_plan.
Proof.
  intros H.
  assert (Hq : slot_bases_quantized unquantized_plan = true)
    by exact (slot_bases_quantized_complete unquantized_plan H).
  cbv in Hq. discriminate Hq.
Qed.

(* And the plan that is admitted rather than refuted: two regions whose live
   ranges are disjoint share one slot, which is R-08-012's collapse of
   over-reservation toward the proven simultaneous peak (reading 7). *)
Theorem the_shared_slot_plan_is_admitted :
  colouring_ok shared_slot_plan (spec_placement shared_slot_plan) = true
  /\ slots_disjoint shared_slot_plan (spec_placement shared_slot_plan) 2 4 = false
  /\ containment_ok shared_slot_plan (spec_placement shared_slot_plan) = true
  /\ slot_bases_quantized shared_slot_plan = true.
Proof. repeat split; reflexivity. Qed.

Theorem the_shared_slot_plan_has_no_interference :
  NoInterference shared_slot_plan (spec_placement shared_slot_plan).
Proof. apply colouring_ok_sound. reflexivity. Qed.

(* The two colourings that refuse the mechanism, one from each side. The
   strict one demands disjointness outright; the literal one inverts
   R-08-014's antecedent to disjointness over *disjoint* live ranges, which
   demands separate slots of exactly the pair R-08-012 exists to colour
   together. Both agree with the specification's colouring on a plan that
   shares no slot, so what separates them is the sharing and not a different
   arithmetic. *)
Theorem the_strict_colouring_refuses_the_mechanism :
  strict_colouring_ok demo_plan (spec_placement demo_plan) = true
  /\ colouring_ok shared_slot_plan (spec_placement shared_slot_plan) = true
  /\ strict_colouring_ok shared_slot_plan (spec_placement shared_slot_plan)
     = false.
Proof. repeat split; reflexivity. Qed.

Theorem the_literal_reading_of_the_side_condition_refuses_the_mechanism :
  literal_colouring_ok demo_plan (spec_placement demo_plan) = true
  /\ literal_colouring_ok shared_slot_plan (spec_placement shared_slot_plan)
     = false
  /\ colouring_ok shared_slot_plan (spec_placement shared_slot_plan) = true.
Proof. repeat split; reflexivity. Qed.

(* And it admits exactly what the reading taken refuses, which is the other
   half of why the entry's literal words cannot be meant: two regions live at
   once in one slot pass the literal side condition, because their live
   ranges are not disjoint and so the literal antecedent never fires on
   them. The two readings are not a stronger and a weaker check but opposite
   ones. *)
Theorem the_literal_reading_admits_what_the_side_condition_must_refuse :
  literal_colouring_ok overlapping_live_plan (spec_placement overlapping_live_plan)
    = true
  /\ colouring_ok overlapping_live_plan (spec_placement overlapping_live_plan)
    = false.
Proof. split; reflexivity. Qed.

(* And the two readings answer oppositely on exactly the sharing pair, which
   is what makes the inversion a reading rather than a transcription. *)
Example the_two_readings_differ_at_the_shared_pair :
  live_overlap shared_slot_plan 2 4 = false
  /\ slots_disjoint shared_slot_plan (spec_placement shared_slot_plan) 2 4 = false
  /\ live_overlap shared_slot_plan 0 2 = true
  /\ slots_disjoint shared_slot_plan (spec_placement shared_slot_plan) 0 2 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   The origin pool's ceiling (R-14-015, R-14-009, R-14-010, R-18-004b).
   ========================================================================= *)

Example the_member_cost_under_each_placement :
  member_first_class_cost demo_plan demo_plan.(class_of) = 32
  /\ member_first_class_cost demo_plan arenas_promoted = 288
  /\ member_first_class_cost demo_plan (fun _ => SecondClass) = 0 :=
  conj eq_refl (conj eq_refl eq_refl).

(* The consequence R-14-015 books, computed: for one first-class budget the
   ceiling P is 3 with the arenas on the first class and 32 with them on the
   second. Nothing else about the plan moves. *)
Example the_origin_pool_ceiling_rises_when_the_arenas_move :
  pool_fits demo_plan arenas_promoted 3 = true
  /\ pool_fits demo_plan arenas_promoted 4 = false
  /\ pool_fits demo_plan demo_plan.(class_of) 32 = true
  /\ pool_fits demo_plan demo_plan.(class_of) 33 = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Theorem the_demo_pool_survives_every_promotion :
  forall (k : RegionKind) (n : nat),
    pool_fits demo_plan (promote k demo_plan) n = true ->
    pool_fits demo_plan (spec_assign demo_plan) n = true.
Proof.
  intros k n.
  exact (the_register_placement_admits_every_population_a_promotion_admits
           pool_fits demo_plan k n
           the_specification_bound_is_monotone_in_the_member_cost).
Qed.

(* And the bound that reads the member cost and is not monotone in it: a
   pool whose members hold no first-class bytes is refused for holding none,
   so the ceiling stops being a function of the budget. It counts the member
   cost, which is why monotonicity is a second obligation. *)
Theorem the_brittle_bound_is_refuted :
  ~ MonotoneInTheMemberCost brittle_bound.
Proof.
  intros H.
  specialize (H demo_plan demo_plan.(class_of) (fun _ => SecondClass) 32
                eq_refl eq_refl).
  cbv in H. discriminate H.
Qed.

Example the_brittle_bound_refuses_a_costless_member :
  brittle_bound demo_plan demo_plan.(class_of) 32 = true
  /\ brittle_bound demo_plan (fun _ => SecondClass) 32 = false
  /\ pool_fits demo_plan (fun _ => SecondClass) 32 = true :=
  conj eq_refl (conj eq_refl eq_refl).

Theorem the_brittle_bound_agrees_on_the_demo_placement :
  forall n : nat, brittle_bound demo_plan demo_plan.(class_of) n
                  = pool_fits demo_plan demo_plan.(class_of) n.
Proof.
  intros n.
  exact (the_brittle_bound_agrees_where_the_member_costs_something demo_plan
           demo_plan.(class_of) n eq_refl).
Qed.

(* -------------------------------------------------------------------------
   R-05-166's inhabitation witnesses: one closed definition per record this
   file's statements quantify over, named for that record and ascribed at it.
   The prover decides inhabitation by type-checking the ascription, so
   `run.py proofs` reads a name rather than approximating a type judgement.
   A record this file reaches through a Require is witnessed in the file that
   declares it.
   ------------------------------------------------------------------------- *)

(* Whole-plan timing admission. The charged roster is derived from the
   region count, not supplied by the caller. The declared placement list
   must nevertheless enumerate it exactly once, and every slot must exist.
   Other geometric and memory-budget checks remain separate obligations. *)
Fixpoint sum_slot_deltas (p : Plan) (a : Assignment) (slot : nat)
                        (regions : list nat) : nat :=
  match regions with
  | nil => 0
  | cons r rest =>
      (if Nat.eqb (p.(slot_of) r) slot then placement_delta p a r else 0)
      + sum_slot_deltas p a slot rest
  end.

Definition slot_delta (p : Plan) (a : Assignment) (slot : nat) : nat :=
  sum_slot_deltas p a slot (upto p.(region_count)).

Lemma sum_slot_deltas_app : forall p a slot left right,
  sum_slot_deltas p a slot (app left right) =
  sum_slot_deltas p a slot left + sum_slot_deltas p a slot right.
Proof.
  intros p a slot left. induction left as [|r rest IH]; intros right.
  - reflexivity.
  - simpl. rewrite IH. apply add_assoc.
Qed.

Fixpoint charge_slots_from {T : Type} (p : Plan) (a : Assignment)
                          (slot : nat) (slots : list (Slot T)) : list (Slot T) :=
  match slots with
  | nil => nil
  | cons s rest => cons (charge_slot (slot_delta p a slot) s)
                       (charge_slots_from p a (S slot) rest)
  end.

Definition charge_plan {T : Type} (p : Plan) (a : Assignment)
                       (f : Frame T) : Frame T :=
  let focus_index := count_of (reserved_band f) in
  Build_Frame T (major_frame f) (phase_offset f)
    (charge_slots_from p a 0 (reserved_band f))
    (Build_Band T
      (charge_slot (slot_delta p a focus_index) (band_focus (discretionary_band f)))
      (charge_slots_from p a (S focus_index) (band_background (discretionary_band f)))).

Lemma charge_slots_from_app : forall (T : Type) p a slot (left right : list (Slot T)),
  charge_slots_from p a slot (app left right) =
  app (charge_slots_from p a slot left)
      (charge_slots_from p a (slot + count_of left) right).
Proof.
  intros T p a slot left. revert slot.
  induction left as [|s rest IH]; intros slot right.
  - simpl. rewrite add_0_r. reflexivity.
  - simpl. rewrite IH. rewrite add_succ_r. reflexivity.
Qed.

Theorem frame_slots_charge_plan : forall (T : Type) p a (f : Frame T),
  frame_slots (charge_plan p a f) = charge_slots_from p a 0 (frame_slots f).
Proof.
  intros T p a f. unfold frame_slots, charge_plan, band_slots. simpl.
  rewrite charge_slots_from_app. reflexivity.
Qed.

Definition plan_timing_admission (c : Composition) (p : Plan) (a : Assignment)
                                 (f : Frame (Tenant c)) : bool :=
  andb (plan_ok_against p p.(placed) f)
    (andb (places_ok p a) (admits c (charge_plan p a f))).

Theorem plan_timing_admission_sound : forall c p a f,
  plan_timing_admission c p a f = true ->
  WellFormedAgainstTheFrame p p.(placed) f /\
  PlacesAsTheRegisterPlaces p a /\
  all_of (slot_fits c (major_frame f))
         (charge_slots_from p a 0 (frame_slots f)) = true /\
  pairwise_disjoint (charge_slots_from p a 0 (frame_slots f)) = true.
Proof.
  intros c p a f H. unfold plan_timing_admission in H.
  destruct (andb_split _ _ H) as [Hplan Hrest].
  destruct (andb_split _ _ Hrest) as [Hplaces Hadmits].
  unfold admits in Hadmits. rewrite frame_slots_charge_plan in Hadmits.
  change (major_frame (charge_plan p a f)) with (major_frame f) in Hadmits.
  exact (conj (plan_ok_against_sound _ p p.(placed) f Hplan)
    (conj (places_ok_sound p a Hplaces) (andb_split _ _ Hadmits))).
Qed.

(* Two regions each add six ticks. Both isolated probes fit a ten-tick
   spare budget; their combined twelve ticks must be refused. *)
Definition aggregate_demo_plan (latency second_slot : nat) (roster : list nat) : Plan :=
  {| region_count := 2; kind_of := fun _ => ColdStaticallyPlacedCode;
     cycle_critical := fun _ => false; class_of := fun _ => SecondClass;
     base_of := fun r => r * 8; length_of := fun _ => 8;
     live_from := fun _ => 0; live_to := fun _ => 1;
     base_granules := fun r => r; length_granules_of := fun _ => 1;
     island_of := fun _ => 0; island_base := fun _ => 0; island_span := fun _ => 16;
     first_fetch := 10; second_fetch := latency; fetch_count := fun _ => 1;
     slot_of := fun r => if r is 0 then 1 else second_slot;
     placed := roster; origin_regions := nil; fixed_first_class := 0; first_budget := 0 |}.

Definition aggregate_demo_frame : Frame bool :=
  Build_Frame bool 200 0 (cons (Build_Slot bool 60 0 30 100 true) nil)
    (Build_Band bool (Build_Slot bool 90 60 60 100 false) (cons background_a nil)).

Example isolated_probes_miss_the_combined_overrun :
  let p := aggregate_demo_plan 16 1 (cons 0 (cons 1 nil)) in
  spec_admission demo_composition p (spec_assign p) 0 aggregate_demo_frame = true /\
  spec_admission demo_composition p (spec_assign p) 1 aggregate_demo_frame = true /\
  slot_delta p (spec_assign p) 1 = 12 /\
  plan_timing_admission demo_composition p (spec_assign p) aggregate_demo_frame = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example combined_delta_accepts_the_exact_budget :
  let p := aggregate_demo_plan 15 1 (cons 0 (cons 1 nil)) in
  slot_delta p (spec_assign p) 1 = 10 /\
  plan_timing_admission demo_composition p (spec_assign p) aggregate_demo_frame = true :=
  conj eq_refl eq_refl.

Example separate_slots_receive_their_own_totals :
  let p := aggregate_demo_plan 16 0 (cons 0 (cons 1 nil)) in
  slot_delta p (spec_assign p) 0 = 6 /\ slot_delta p (spec_assign p) 1 = 6 /\
  plan_timing_admission demo_composition p (spec_assign p) aggregate_demo_frame = true :=
  conj eq_refl (conj eq_refl eq_refl).

Example an_omitted_region_cannot_evade_timing_admission :
  let p := aggregate_demo_plan 15 1 (cons 0 nil) in
  plan_timing_admission demo_composition p (spec_assign p) aggregate_demo_frame = false := eq_refl.

Example a_nonexistent_slot_cannot_evade_timing_admission :
  let p := aggregate_demo_plan 15 3 (cons 0 (cons 1 nil)) in
  plan_timing_admission demo_composition p (spec_assign p) aggregate_demo_frame = false := eq_refl.

(* =========================================================================
   R-15-247t's label and R-15-189f's power vector.

   R-15-247t labels every second-class domain image-derived or
   session-derived and makes the label a total function of this plan
   beside the power vector: an image-derived domain holds extents of the
   content-addressed image alone, delegated without the capability-store
   permission so that no granule of it carries a set validity tag, and a
   session-derived domain holds what running compartments write. RETAINED
   (R-15-247k) is available to the first kind alone, and that entry's own
   acceptance clause names where a vector breaking it is refused: the pass
   that checks R-15-189g's containment, which is the same on-device pass
   this file's slot disjointness is decided by.

   R-15-189f fixes the vector's shape. Composition emits, per global mode,
   one {ON, RETAINED, OFF} entry per gating domain, a total function of
   the static memory plan, the bank/macro/tier to island map, and the
   mode's resident island set. `PowerVector` below is that schema with the
   label as a declared field of it.

   What is stated here is the label in the declared schema and the
   composition checks that read it, with the admitted case computed and
   two seeded cases refused. The label is a declared field a composition
   may get wrong exactly as `class_of` is, and the next section derives it
   for every second-class domain from the regions its declared extent
   meets and holds the declared field against the derivation, as
   `class_of` is held against `register_place`. Nothing
   here computes a retention decision; which domains a re-entry keeps is
   R-15-190b's, stated in [DischargeSequence.v](DischargeSequence.v).

   Readings this section takes, each a reviewable judgment:

   v1. The vector is indexed by mode and by domain, which is R-15-189f's
       own shape, and `PowerState` carries those three states and no
       fourth. The rosters are counts with total functions over them, on
       the same ground the Plan record's rosters are, so a domain is an
       index below `domain_count` and a mode one below `mode_count`.
   v2. Residency is read here and never constrained. R-15-189f makes the
       mode's resident island set an input to the vector and R-15-228a
       makes the island map an input to the plan, so `island_resident` and
       `domain_island` are fields the checks read and no check below
       decides either. R-15-189g's containment is the pass these checks
       ride, not a property this section restates.
   v3. The narrow check and the whole rule are two obligations, and the
       first is strictly weaker. `session_retention_ok` is the sentence
       R-15-247t's acceptance clause states, a session-derived domain
       marked RETAINED in a mode its island is not resident in;
       `label_vector_ok` additionally fixes ON exactly in the resident
       modes and OFF in every other, so it refuses a session-derived
       domain RETAINED even where its island is resident. The implication
       one way is proved and a vector satisfying the narrow check and
       breaking the whole rule is exhibited, so the two are ordered rather
       than one stated twice.
   ========================================================================= *)

Inductive DomainLabel : Type :=
| ImageDerived    (* R-15-247t: extents of the content-addressed image alone,
                     tag-free by delegation                                   *)
| SessionDerived. (* R-15-247t: what running compartments write, the KV cache,
                     framebuffers, decoded media, interpreter arenas          *)

Inductive PowerState : Type :=
| DomainOn
| DomainRetained
| DomainOff.

Record PowerVector : Type := {

  (* --- the two rosters R-15-189f indexes by (reading v1) -------------- *)

  domain_count : nat;
  mode_count : nat;

  (* --- R-15-247t's label, one per gating domain ---------------------- *)

  label_of : nat -> DomainLabel;

  (* --- the island a domain is bound to and each mode's resident island
         set, both read and never written here (reading v2) ------------- *)

  domain_island : nat -> nat;
  island_resident : nat -> nat -> bool;

  (* --- R-15-189f's entry per mode per domain ------------------------- *)

  power_of : nat -> nat -> PowerState
}.

Definition session_derived (v : PowerVector) (d : nat) : bool :=
  if v.(label_of) d is ImageDerived then false else true.

Definition retained_here (v : PowerVector) (mode d : nat) : bool :=
  if v.(power_of) mode d is DomainRetained then true else false.

Definition on_here (v : PowerVector) (mode d : nat) : bool :=
  if v.(power_of) mode d is DomainOn then true else false.

Definition off_here (v : PowerVector) (mode d : nat) : bool :=
  if v.(power_of) mode d is DomainOff then true else false.

Definition resident_here (v : PowerVector) (mode d : nat) : bool :=
  v.(island_resident) mode (v.(domain_island) d).

(* The narrow check, in R-15-247t's own words: a vector marking a
   session-derived domain RETAINED in a mode its island is not resident in
   is rejected. *)
Definition session_retention_ok (v : PowerVector) : bool :=
  all_of (fun mode =>
            all_of (fun d =>
                      only_if (andb (session_derived v d)
                                    (negb (resident_here v mode d)))
                              (negb (retained_here v mode d)))
                   (upto v.(domain_count)))
         (upto v.(mode_count)).

(* And the whole rule the same entry states: a session-derived domain is ON
   in the modes its owning island is resident in and OFF in every other, so
   RETAINED is available to image-derived domains alone (reading v3). *)
Definition label_vector_ok (v : PowerVector) : bool :=
  all_of (fun mode =>
            all_of (fun d =>
                      only_if (session_derived v d)
                              (if resident_here v mode d
                               then on_here v mode d
                               else off_here v mode d))
                   (upto v.(domain_count)))
         (upto v.(mode_count)).

Definition RetainsNoSessionDerivedDomainOutsideResidency (v : PowerVector) : Prop :=
  forall mode d : nat,
    Nat.ltb mode v.(mode_count) = true ->
    Nat.ltb d v.(domain_count) = true ->
    session_derived v d = true ->
    resident_here v mode d = false ->
    retained_here v mode d = false.

Definition SessionDomainIsOnExactlyWhenResident (v : PowerVector) : Prop :=
  forall mode d : nat,
    Nat.ltb mode v.(mode_count) = true ->
    Nat.ltb d v.(domain_count) = true ->
    session_derived v d = true ->
    (if resident_here v mode d then on_here v mode d else off_here v mode d) = true.

Lemma negb_gives_false : forall b : bool, negb b = true -> b = false.
Proof. intros b H. destruct b; [ discriminate H | reflexivity ]. Qed.

Lemma false_gives_negb : forall b : bool, b = false -> negb b = true.
Proof. intros b H. rewrite H. reflexivity. Qed.

Lemma off_is_not_retained :
  forall (v : PowerVector) (mode d : nat),
    off_here v mode d = true -> retained_here v mode d = false.
Proof.
  intros v mode d H. unfold off_here in H. unfold retained_here.
  destruct (v.(power_of) mode d); [ discriminate H | discriminate H | reflexivity ].
Qed.

(* V1 (R-15-247t): the check decides the obligation, so a vector the check
   admits retains no session-derived domain outside its island's
   residency. *)
(*| discharges: R-15-247t |*)
Lemma session_retention_ok_sound :
  forall v : PowerVector,
    session_retention_ok v = true ->
    RetainsNoSessionDerivedDomainOutsideResidency v.
Proof.
  intros v H mode d Hm Hd Hs Hr. unfold session_retention_ok in H.
  assert (Hrow := all_of_upto _ v.(mode_count) mode H Hm). cbv beta in Hrow.
  assert (Hcell := all_of_upto _ v.(domain_count) d Hrow Hd). cbv beta in Hcell.
  apply negb_gives_false. apply (only_if_elim _ _ Hcell).
  rewrite Hs. rewrite Hr. reflexivity.
Qed.

(* And the other direction, which is what makes a false answer a refutation
   of the vector rather than a report that the check moved. *)
(*| discharges: R-15-247t |*)
Lemma session_retention_ok_complete :
  forall v : PowerVector,
    RetainsNoSessionDerivedDomainOutsideResidency v ->
    session_retention_ok v = true.
Proof.
  intros v H. unfold session_retention_ok.
  apply all_of_upto_intro. intros mode Hm. cbv beta.
  apply all_of_upto_intro. intros d Hd. cbv beta.
  apply only_if_intro. intros Ha.
  destruct (andb_split _ _ Ha) as [ Hs Hnr ].
  apply false_gives_negb.
  exact (H mode d Hm Hd Hs (negb_gives_false _ Hnr)).
Qed.

(* V2 (R-15-247t, R-15-189f): the whole rule's check decides its own
   obligation the same way. *)
(*| discharges: R-15-247t, R-15-189f |*)
Lemma label_vector_ok_sound :
  forall v : PowerVector,
    label_vector_ok v = true -> SessionDomainIsOnExactlyWhenResident v.
Proof.
  intros v H mode d Hm Hd Hs. unfold label_vector_ok in H.
  assert (Hrow := all_of_upto _ v.(mode_count) mode H Hm). cbv beta in Hrow.
  assert (Hcell := all_of_upto _ v.(domain_count) d Hrow Hd). cbv beta in Hcell.
  exact (only_if_elim _ _ Hcell Hs).
Qed.

(* V3 (R-15-247t): the whole rule carries the narrow check, at every
   vector, which is reading v3's ordering proved rather than asserted. *)
(*| discharges: R-15-247t |*)
Theorem the_whole_rule_carries_the_narrow_check :
  forall v : PowerVector,
    label_vector_ok v = true -> session_retention_ok v = true.
Proof.
  intros v H. apply session_retention_ok_complete.
  intros mode d Hm Hd Hs Hr.
  assert (Hc := label_vector_ok_sound v H mode d Hm Hd Hs).
  rewrite Hr in Hc. simpl in Hc. exact (off_is_not_retained v mode d Hc).
Qed.

(* -------------------------------------------------------------------------
   One composition and two seeded ones. Three domains and two modes are
   what distinguish the cases the clauses turn on: an image-derived domain
   on an island resident in both modes, a session-derived domain on an
   island resident in the first mode alone, and a second image-derived
   domain on that same non-resident island, which is R-15-190a's retention
   case beside R-15-247t's discharge case at the same residency. The
   vectors carry no composition claim; they are witness values.
   ------------------------------------------------------------------------- *)

Definition bound_labels (d : nat) : DomainLabel :=
  match d with 0 => ImageDerived | 1 => SessionDerived | _ => ImageDerived end.

Definition bound_island_of_domain (d : nat) : nat :=
  if d is 0 then 0 else 1.

Definition resident_islands (mode island : nat) : bool :=
  if mode is 0 then true
  else if island is 0 then true else false.

(* The vector composition emits: both image-derived domains kept, the one
   on the non-resident island RETAINED (R-15-190a's default on the second
   class), and the session-derived one ON where its island is resident and
   OFF where it is not (R-15-247t). *)
Definition composed_vector_power (mode d : nat) : PowerState :=
  if mode is 0 then DomainOn
  else match d with
       | 0 => DomainOn
       | 1 => DomainOff
       | _ => DomainRetained
       end.

(* The first seeded vector: the session-derived domain kept RETAINED in the
   mode that leaves its island non-resident, which is the plaintext KV
   cache riding a lock R-09-019 states as keys-not-resident. *)
Definition retaining_vector_power (mode d : nat) : PowerState :=
  if mode is 0 then DomainOn else DomainRetained.

(* The second: the session-derived domain RETAINED in a mode its island
   *is* resident in, which the narrow check admits and the whole rule
   refuses (reading v3). *)
Definition resident_retaining_vector_power (mode d : nat) : PowerState :=
  if mode is 0 then (if d is 1 then DomainRetained else DomainOn)
  else match d with
       | 0 => DomainOn
       | 1 => DomainOff
       | _ => DomainRetained
       end.

Definition composed_vector : PowerVector := {|
  domain_count := 3;
  mode_count := 2;
  label_of := bound_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := composed_vector_power
|}.

Definition retaining_vector : PowerVector := {|
  domain_count := 3;
  mode_count := 2;
  label_of := bound_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := retaining_vector_power
|}.

Definition resident_retaining_vector : PowerVector := {|
  domain_count := 3;
  mode_count := 2;
  label_of := bound_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := resident_retaining_vector_power
|}.

(* V4 (R-15-247t, R-15-189f): the composed vector is admitted by both
   checks, computed rather than claimed. *)
(*| discharges: R-15-247t, R-15-189f |*)
Example the_composed_vector_is_admitted :
  session_retention_ok composed_vector = true
  /\ label_vector_ok composed_vector = true := conj eq_refl eq_refl.

(* V5 (R-15-247t): and the seeded one is refused by both, which is the
   composition check refusing a plan that retains a session-derived domain
   outside its island's residency. *)
(*| discharges: R-15-247t |*)
Example a_retained_session_derived_domain_is_refused :
  session_retention_ok retaining_vector = false
  /\ label_vector_ok retaining_vector = false := conj eq_refl eq_refl.

(* V6 (R-15-247t): the two checks are not one. The second seeded vector
   satisfies the narrow one and breaks the whole rule, so the implication
   proved above is strict and neither check is the other under a different
   name. *)
(*| discharges: R-15-247t |*)
Example the_whole_rule_refuses_what_the_narrow_check_admits :
  session_retention_ok resident_retaining_vector = true
  /\ label_vector_ok resident_retaining_vector = false := conj eq_refl eq_refl.

(* V7 (R-05-165, R-05-166): the obligations at the property level, so
   neither check is decided against a property nothing satisfies and
   neither is one everything satisfies. *)
(*| discharges: R-15-247t |*)
Theorem the_composed_vector_meets_the_obligation :
  RetainsNoSessionDerivedDomainOutsideResidency composed_vector
  /\ SessionDomainIsOnExactlyWhenResident composed_vector.
Proof.
  split.
  - exact (session_retention_ok_sound composed_vector eq_refl).
  - exact (label_vector_ok_sound composed_vector eq_refl).
Qed.

(*| discharges: R-15-247t |*)
Theorem the_retaining_vector_breaks_the_obligation :
  ~ RetainsNoSessionDerivedDomainOutsideResidency retaining_vector.
Proof.
  intros H. specialize (H 1 1 eq_refl eq_refl eq_refl eq_refl). discriminate H.
Qed.

(* And the label decides something rather than refusing retention outright
   (R-15-190a): the image-derived domain on the same non-resident island as
   the session-derived one is RETAINED in exactly the mode where the
   session-derived one must be OFF, and both checks admit it. The two
   domains differ in the label and in nothing else the checks read, which
   is what makes the label load-bearing here. *)
(*| discharges: R-15-247t, R-15-190a |*)
Example the_image_derived_domain_may_be_retained_outside_residency :
  session_derived composed_vector 2 = false
  /\ session_derived composed_vector 1 = true
  /\ resident_here composed_vector 1 2 = false
  /\ resident_here composed_vector 1 1 = false
  /\ retained_here composed_vector 1 2 = true
  /\ off_here composed_vector 1 1 = true
  /\ session_retention_ok composed_vector = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl))))).

(* =========================================================================
   R-15-247t's label derived from what each second-class domain holds.

   The section above carries the label as a declared field of the vector
   and holds the vector against it, so a composition declaring a domain
   image-derived while that domain holds the KV cache passes both of its
   checks. R-15-247t says what the label is a function of: the static
   memory plan beside the vector, an image-derived domain holding extents
   of the content-addressed image alone (R-10-001), each delegated without
   the capability-store permission, and a session-derived domain holding
   what running compartments write. This section derives each second-class
   domain's label from the regions its declared extent meets, refuses a
   vector whose declared label differs, and refuses declared extents that
   leave a second-class region held by no domain. The checks above then
   read a label derived from what the composition declares of each region
   and of each domain's extent rather than a label it declares directly.
   Whether those declarations are true is not decided here: the extents
   are read off R-15-228's map (h1), and the provenance of a region whose
   kind the register does not name is declared (h2).

   Readings this section takes, each a reviewable judgment:

   h1. A domain holds a region when their extents meet. R-15-189e makes
       the gating domain a macro or tier and R-15-228's map places it, so
       `domain_lo` and `domain_len` read each domain's extent off that map,
       and a region of the plan's roster is held by every domain its slot
       overlaps: a region straddling two domains is held by both rather
       than by neither. The extents are declared inputs. The map is read
       here and never constrained, on reading v2's ground, and the one
       fact about the extents held against the roster is h6's coverage.
       The vector's `domain_island` is a second reading of the same map
       and is not held against the regions' `island_of` here, because
       R-15-189e lets a macro shared at bank granularity be bound to
       several islands, which one island per domain cannot state; that
       agreement is the map's own statement.
   h2. The kind decides where the register names the content, and the
       region's provenance decides where it does not. R-15-247t names
       framebuffers, decoded media and interpreter arenas as what running
       compartments write, and `named_session_kind` is those three kinds of
       the roster, media buffers standing for decoded media; a region of one
       of them holds session content whatever else is declared of it. The
       KV cache and base-image blocks, which the same entry also names, are
       no kind of the roster: both are bulk by volume, and the KV cache is
       equally a vector or matrix extent or an application payload, so for
       every other kind the region's own provenance decides. `from_image`
       says the region holds an extent of the content-addressed image and
       nothing a running compartment computed, whoever writes that extent
       back after an OFF (R-15-190a returns data extents through their
       owners' capabilities, and R-15-190b has the loader fill them on a
       chain execution), and `cap_store_granted` says a capability delegated
       to it carries the capability-store permission. A region holds image
       content alone when it is of no named session kind, is from the image,
       and is delegated without that permission; every other region holds
       session content.
       The two provenance facts are declared per region, which is where the
       plan fixes each object, and not per domain, which is the declaration
       this section replaces. They are declarations the derivation trusts:
       a region of a kind R-15-247t does not name, declared from the image
       and delegated without the permission, holds image content here
       whatever it holds on the device, so the KV cache declared as a bulk
       image extent is admitted as one. Which plan fact decides the label
       for those kinds is not fixed by the register (reported).
   h3. One region of session content makes its domain session-derived.
       R-15-247t's image-derived domain holds image extents *alone*, so a
       domain holding both kinds of content is session-derived.
   h4. The derivation is total and reads no runtime state, which is
       R-15-247t's first acceptance clause: `derived_label` is a function of
       the plan, the holdings and the domain index alone.
   h5. The label is the second class's. R-15-247t labels every second-class
       domain and names no label for the first class, and R-15-190a gives
       the first class its own retention rule, every first-class macro and
       tier collapsed outright outside standby's live set. A domain is second class here when its
       extent meets a region the plan's `class_of` places on the second
       class. The check and the obligation read only those domains; a
       first-class domain's declared label is left to the declaration, and
       the derivation's total value there is not read. A domain meeting
       regions of both classes is read as second class and derived over
       every region it holds, which errs toward session-derived; whether
       such a domain can exist is R-15-189e's, the gating domain being a
       macro or tier, and the map's.
   h6. Every second-class region is held. A region no declared extent
       meets constrains nothing the derivation reads, so with the label
       check alone an extent declared short of its region would leave both
       the derivation and the obligation vacuous there, and a domain holding
       no second-class region is outside the label (h5). `holdings_cover_ok`
       refuses declared extents leaving a second-class region held by no
       domain of the vector. Whether each extent is the one the map grants,
       and so whether the domain holding a region is the one that gates it,
       is the map's.

   What the refutations are. Three alternative derivations, each dropping
   one input of `holds_session_content`, and each shown to admit a vector
   the specification refuses on a holdings record that differs from the
   demo's in exactly one field of one region: the kind alone misses the KV
   cache, provenance alone misses arenas declared as image extents, and a
   derivation blind to the delegation misses model weights delegated with
   the capability-store permission. Each keeps what it does not drop, which
   is shown beside it. Beside them, the scope of h5 is separated by a
   vector the label check admits and the whole-roster comparison refuses,
   and the coverage of h6 by holdings whose one extent is declared empty,
   which the label check admits and the coverage check refuses. These are
   this section's constructions and are not among the header's count,
   which is the plan's.
   ========================================================================= *)

Record DomainHoldings : Type := {

  (* --- each gating domain's extent, read off R-15-228's map (reading
         h1) ------------------------------------------------------------- *)

  domain_lo : nat -> nat;
  domain_len : nat -> nat;

  (* --- per region, the provenance R-15-247t decides the label by where
         the region's kind does not (reading h2) ------------------------- *)

  from_image : nat -> bool;
  cap_store_granted : nat -> bool
}.

Definition held_by (p : Plan) (h : DomainHoldings) (d r : nat) : bool :=
  andb (Nat.ltb 0 (h.(domain_len) d))
       (andb (Nat.ltb 0 (p.(length_of) r))
             (andb (Nat.ltb (p.(base_of) r) (h.(domain_lo) d + h.(domain_len) d))
                   (Nat.ltb (h.(domain_lo) d) (p.(base_of) r + p.(length_of) r)))).

(* Empty half-open intervals meet nothing, including when their endpoints
   stand strictly inside the other interval. *)
Lemma an_empty_domain_holds_no_region :
  forall (p : Plan) (h : DomainHoldings) (d r : nat),
    h.(domain_len) d = 0 -> held_by p h d r = false.
Proof. intros p h d r H. unfold held_by. rewrite H. reflexivity. Qed.

Lemma an_empty_region_is_held_by_no_domain :
  forall (p : Plan) (h : DomainHoldings) (d r : nat),
    p.(length_of) r = 0 -> held_by p h d r = false.
Proof.
  intros p h d r H. unfold held_by. rewrite H.
  destruct (Nat.ltb 0 (h.(domain_len) d)); reflexivity.
Qed.

(* Reading h5: the label's scope, read from the plan's own class field. *)
Definition second_class_region (p : Plan) (r : nat) : bool :=
  if p.(class_of) r is FirstClass then false else true.

Definition second_class_domain (p : Plan) (h : DomainHoldings) (d : nat) : bool :=
  any_of (fun r => andb (held_by p h d r) (second_class_region p r))
         (upto p.(region_count)).

(* R-15-247t's own examples of what running compartments write, as kinds of
   the roster (reading h2). *)
Definition named_session_kind (k : RegionKind) : bool :=
  match k with
  | Framebuffers => true
  | MediaBuffers => true
  | InterpreterObjectArenas => true
  | _ => false
  end.

Definition holds_session_content (p : Plan) (h : DomainHoldings) (r : nat) : bool :=
  orb (named_session_kind (p.(kind_of) r))
      (orb (negb (h.(from_image) r)) (h.(cap_store_granted) r)).

Definition taints (p : Plan) (h : DomainHoldings) (d r : nat) : bool :=
  andb (held_by p h d r) (holds_session_content p h r).

(* Reading h3: one held region of session content decides the domain. *)
Definition derived_label (p : Plan) (h : DomainHoldings) (d : nat) : DomainLabel :=
  if any_of (taints p h d) (upto p.(region_count))
  then SessionDerived else ImageDerived.

Definition label_eqb (a b : DomainLabel) : bool :=
  match a, b with
  | ImageDerived, ImageDerived => true
  | SessionDerived, SessionDerived => true
  | _, _ => false
  end.

Lemma label_eqb_refl : forall a : DomainLabel, label_eqb a a = true.
Proof. intros a. destruct a; reflexivity. Qed.

Lemma label_eqb_true : forall a b : DomainLabel, label_eqb a b = true -> a = b.
Proof.
  intros a b. destruct a; destruct b; intros H; try discriminate H; reflexivity.
Qed.

(* The composition check: every second-class domain's declared label is the
   one its holdings derive (reading h5). *)
Definition label_derived_ok (p : Plan) (h : DomainHoldings) (v : PowerVector) : bool :=
  all_of (fun d => only_if (second_class_domain p h d)
                           (label_eqb (v.(label_of) d) (derived_label p h d)))
         (upto v.(domain_count)).

Definition LabelIsDerived (p : Plan) (h : DomainHoldings) (v : PowerVector) : Prop :=
  forall d : nat,
    Nat.ltb d v.(domain_count) = true ->
    second_class_domain p h d = true ->
    v.(label_of) d = derived_label p h d.

(* And the coverage check: every second-class region is held by some domain
   of the vector (reading h6). *)
Definition holdings_cover_ok (p : Plan) (h : DomainHoldings) (v : PowerVector) : bool :=
  all_of (fun r => only_if (second_class_region p r)
                           (any_of (fun d => held_by p h d r) (upto v.(domain_count))))
         (upto p.(region_count)).

Definition HoldingsCoverTheSecondClass
           (p : Plan) (h : DomainHoldings) (v : PowerVector) : Prop :=
  forall r : nat,
    Nat.ltb r p.(region_count) = true ->
    second_class_region p r = true ->
    exists d : nat, Nat.ltb d v.(domain_count) = true /\ held_by p h d r = true.

(* The obligation R-15-247t states of what a domain holds rather than of
   what it is declared: no domain holding a second-class region of session
   content is RETAINED in a mode its island is not resident in. *)
Definition RetainsNoSessionContentOutsideResidency
           (p : Plan) (h : DomainHoldings) (v : PowerVector) : Prop :=
  forall mode d r : nat,
    Nat.ltb mode v.(mode_count) = true ->
    Nat.ltb d v.(domain_count) = true ->
    Nat.ltb r p.(region_count) = true ->
    second_class_region p r = true ->
    held_by p h d r = true ->
    holds_session_content p h r = true ->
    resident_here v mode d = false ->
    retained_here v mode d = false.

(* D1 (R-15-247t): the check decides its obligation in both directions. *)
(*| discharges: R-15-247t |*)
Lemma label_derived_ok_sound :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    label_derived_ok p h v = true -> LabelIsDerived p h v.
Proof.
  intros p h v H d Hd Hsc. unfold label_derived_ok in H.
  assert (Hc := all_of_upto _ v.(domain_count) d H Hd). cbv beta in Hc.
  exact (label_eqb_true _ _ (only_if_elim _ _ Hc Hsc)).
Qed.

(*| discharges: R-15-247t |*)
Lemma label_derived_ok_complete :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    LabelIsDerived p h v -> label_derived_ok p h v = true.
Proof.
  intros p h v H. unfold label_derived_ok.
  apply all_of_upto_intro. intros d Hd. cbv beta.
  apply only_if_intro. intros Hsc.
  rewrite (H d Hd Hsc). apply label_eqb_refl.
Qed.

(* A disjunction over the roster read back at one of its members, the
   direction `any_of_upto_intro` does not give. *)
Lemma any_of_app_split :
  forall (A : Type) (p : A -> bool) (l r : list A),
    any_of p (app l r) = true -> any_of p l = true \/ any_of p r = true.
Proof.
  intros A p l r. induction l as [ | x s IH ]; intros H.
  - right. exact H.
  - simpl in H. destruct (p x) eqn:E.
    + left. simpl. rewrite E. reflexivity.
    + destruct (IH H) as [ Hl | Hr ].
      * left. simpl. rewrite E. exact Hl.
      * right. exact Hr.
Qed.

Lemma any_of_upto_elim :
  forall (p : nat -> bool) (n : nat),
    any_of p (upto n) = true -> exists v : nat, Nat.ltb v n = true /\ p v = true.
Proof.
  intros p n. induction n as [ | k IH ]; intros H.
  - discriminate H.
  - destruct (any_of_app_split nat p (upto k) (cons k nil) H) as [ Hl | Hr ].
    + destruct (IH Hl) as [ v [ Hv Hp ] ].
      exists v. split; [ exact (ltb_succ_r v k Hv) | exact Hp ].
    + exists k. split; [ exact (ltb_succ_diag k) | ].
      simpl in Hr. destruct (p k); [ reflexivity | discriminate Hr ].
Qed.

(* D1b (R-15-247t): the coverage check decides its obligation in both
   directions. *)
(*| discharges: R-15-247t |*)
Lemma holdings_cover_ok_sound :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    holdings_cover_ok p h v = true -> HoldingsCoverTheSecondClass p h v.
Proof.
  intros p h v H r Hr Hsc. unfold holdings_cover_ok in H.
  assert (Hc := all_of_upto _ p.(region_count) r H Hr). cbv beta in Hc.
  exact (any_of_upto_elim _ v.(domain_count) (only_if_elim _ _ Hc Hsc)).
Qed.

(*| discharges: R-15-247t |*)
Lemma holdings_cover_ok_complete :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    HoldingsCoverTheSecondClass p h v -> holdings_cover_ok p h v = true.
Proof.
  intros p h v H. unfold holdings_cover_ok.
  apply all_of_upto_intro. intros r Hr. cbv beta.
  apply only_if_intro. intros Hsc.
  destruct (H r Hr Hsc) as [ d [ Hd Hheld ] ].
  exact (any_of_upto_intro (fun d => held_by p h d r) v.(domain_count) d Hd Hheld).
Qed.

(* A domain holding a second-class region is in the label's scope. *)
Lemma a_second_class_holding_is_in_scope :
  forall (p : Plan) (h : DomainHoldings) (d r : nat),
    Nat.ltb r p.(region_count) = true ->
    second_class_region p r = true ->
    held_by p h d r = true ->
    second_class_domain p h d = true.
Proof.
  intros p h d r Hr Hsc Hheld. unfold second_class_domain.
  apply (any_of_upto_intro _ p.(region_count) r Hr).
  cbv beta. rewrite Hheld. exact Hsc.
Qed.

Lemma a_tainted_domain_derives_session :
  forall (p : Plan) (h : DomainHoldings) (d r : nat),
    Nat.ltb r p.(region_count) = true -> taints p h d r = true ->
    derived_label p h d = SessionDerived.
Proof.
  intros p h d r Hr Ht. unfold derived_label.
  rewrite (any_of_upto_intro (taints p h d) p.(region_count) r Hr Ht).
  reflexivity.
Qed.

(* D2 (R-15-247t): the load-bearing one. A vector whose labels the
   holdings derive and which passes the narrow retention check retains no
   domain holding second-class session content outside its island's
   residency, whatever the composition would have declared of the label;
   what it declared of the extents and the provenance is read (h1, h2). *)
(*| discharges: R-15-247t |*)
Theorem the_derived_label_keeps_session_content_out_of_retention :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    label_derived_ok p h v = true ->
    session_retention_ok v = true ->
    RetainsNoSessionContentOutsideResidency p h v.
Proof.
  intros p h v Hl Hs mode d r Hm Hd Hr Hsc Hheld Hsess Hres.
  assert (Ht : taints p h d r = true).
  { unfold taints. rewrite Hheld. exact Hsess. }
  assert (Hin := a_second_class_holding_is_in_scope p h d r Hr Hsc Hheld).
  assert (HS : session_derived v d = true).
  { unfold session_derived. rewrite (label_derived_ok_sound p h v Hl d Hd Hin).
    rewrite (a_tainted_domain_derives_session p h d r Hr Ht). reflexivity. }
  exact (session_retention_ok_sound v Hs mode d Hm Hd HS Hres).
Qed.

(* D2b (R-15-247t): and with the coverage check the obligation is not met
   by leaving a region unheld. Every second-class region of session
   content sits in a domain of the vector, and every domain holding it is
   declared session-derived, so the narrow check above governs it. *)
(*| discharges: R-15-247t |*)
Theorem every_session_region_sits_in_a_declared_session_domain :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector) (r : nat),
    holdings_cover_ok p h v = true ->
    label_derived_ok p h v = true ->
    Nat.ltb r p.(region_count) = true ->
    second_class_region p r = true ->
    holds_session_content p h r = true ->
    (exists d : nat, Nat.ltb d v.(domain_count) = true /\ held_by p h d r = true)
    /\ (forall d : nat,
          Nat.ltb d v.(domain_count) = true -> held_by p h d r = true ->
          v.(label_of) d = SessionDerived).
Proof.
  intros p h v r Hc Hl Hr Hsc Hsess. split.
  - exact (holdings_cover_ok_sound p h v Hc r Hr Hsc).
  - intros d Hd Hheld.
    assert (Ht : taints p h d r = true).
    { unfold taints. rewrite Hheld. exact Hsess. }
    rewrite (label_derived_ok_sound p h v Hl d Hd
               (a_second_class_holding_is_in_scope p h d r Hr Hsc Hheld)).
    exact (a_tainted_domain_derives_session p h d r Hr Ht).
Qed.

(* -------------------------------------------------------------------------
   The demo plan's eight regions held by four domains: island 0's macro
   holding the four first-class regions, which puts it outside the label
   (reading h5), and island 1's three second-class domains holding the
   arenas alone, the cold code with the model weights, and the bulk
   application payload. The code kinds, the model weights and the bulk
   payload are declared extents of the image; the arenas, the scalar
   working set and the cycle-critical payload are written by running
   compartments. The extents and the provenance are witness values and
   carry no composition claim.
   ------------------------------------------------------------------------- *)

Definition demo_domain_lo (d : nat) : nat :=
  match d with 0 => 0 | 1 => 2048 | 2 => 2304 | _ => 2912 end.

Definition demo_domain_len (d : nat) : nat :=
  match d with 0 => 1024 | 1 => 256 | 2 => 608 | _ => 1040 end.

Definition demo_from_image (r : nat) : bool :=
  match r with
  | 0 => true | 1 => false | 2 => false | 3 => true
  | 4 => true | 5 => true | 6 => false | _ => true
  end.

Definition demo_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := demo_domain_len;
  from_image := demo_from_image;
  cap_store_granted := fun _ => false
|}.

(* The holdings the refutations read, each differing from the demo's in
   one field of one region. The bulk payload written at run time is the KV
   cache; the arenas declared as image extents are a provenance the kind
   contradicts; and the model weights delegated with the capability-store
   permission are image content a tag may be set in. *)
Definition kv_cache_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := demo_domain_len;
  from_image := fun r => if r is 7 then false else demo_from_image r;
  cap_store_granted := fun _ => false
|}.

Definition arenas_as_image_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := demo_domain_len;
  from_image := fun r => if r is 1 then true else demo_from_image r;
  cap_store_granted := fun _ => false
|}.

Definition cap_store_weights_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := demo_domain_len;
  from_image := demo_from_image;
  cap_store_granted := fun r => if r is 5 then true else false
|}.

(* And the holdings the coverage check reads: the arenas' domain declared
   with an empty extent, so that no domain holds the arenas (reading h6). *)
Definition unheld_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := fun d => if d is 1 then 0 else demo_domain_len d;
  from_image := demo_from_image;
  cap_store_granted := fun _ => false
|}.

(* And island 0's first-class macro declared with an empty extent, which
   leaves only first-class regions unheld (reading h5). *)
Definition macro_unheld_holdings : DomainHoldings := {|
  domain_lo := demo_domain_lo;
  domain_len := fun d => if d is 0 then 0 else demo_domain_len d;
  from_image := demo_from_image;
  cap_store_granted := fun _ => false
|}.

(* An empty domain strictly inside the arenas still holds no byte of them.
   The ordinary endpoint inequalities alone would count it as a holding. *)
Definition interior_empty_holdings : DomainHoldings := {| unheld_holdings with
  domain_lo := fun d => if d is 1 then 2049 else demo_domain_lo d;
  from_image := demo_from_image;
  cap_store_granted := fun _ => false
|}.

(* The dual geometry: a zero-length arenas region strictly inside its
   domain. This is a malformed plan used only to test interval emptiness. *)
Definition interior_empty_region_plan : Plan :=
  build_plan
    (cons 64 (cons 0 (cons 32 (cons 96
      (cons 128 (cons 512 (cons 192 (cons 1024 nil))))))))
    (cons 0 (cons 2049 (cons 64 (cons 2304
      (cons 96 (cons 2400 (cons 224 (cons 2928 nil))))))))
    demo_base_granules demo_length_granules demo_slots 15.

Definition derived_demo_labels (d : nat) : DomainLabel :=
  match d with 0 => SessionDerived | 1 => SessionDerived | _ => ImageDerived end.

(* The vector the holdings admit: island 0's domain ON in both modes, the
   arenas' domain OFF where island 1 is not resident, and the two
   image-derived domains RETAINED there (R-15-190a's default). *)
Definition held_vector_power (mode d : nat) : PowerState :=
  if mode is 0 then DomainOn
  else match d with 0 => DomainOn | 1 => DomainOff | _ => DomainRetained end.

(* The arenas' domain declared image-derived and RETAINED where its island
   is not resident: the declaration a composition may get wrong. *)
Definition mislabelled_labels (d : nat) : DomainLabel :=
  if d is 0 then SessionDerived else ImageDerived.

Definition all_retained_power (mode d : nat) : PowerState :=
  if mode is 0 then DomainOn
  else if d is 0 then DomainOn else DomainRetained.

Definition held_vector : PowerVector := {|
  domain_count := 4;
  mode_count := 2;
  label_of := derived_demo_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := held_vector_power
|}.

Definition mislabelled_vector : PowerVector := {|
  domain_count := 4;
  mode_count := 2;
  label_of := mislabelled_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := all_retained_power
|}.

(* The labels right and the arenas RETAINED anyway. *)
Definition retaining_held_vector : PowerVector := {|
  domain_count := 4;
  mode_count := 2;
  label_of := derived_demo_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := all_retained_power
|}.

(* D3 (R-15-247t): which regions each domain holds, computed, so the
   derivation reads a geometry and not a constant. Island 0's macro holds
   the four first-class regions and no other, and each of island 1's
   domains holds second-class regions alone. *)
(*| discharges: R-15-247t |*)
Example the_demo_domains_hold_the_regions_their_extents_meet :
  map_over (held_by demo_plan demo_holdings 0) (upto 8)
  = cons true (cons false (cons true (cons false
    (cons true (cons false (cons true (cons false nil)))))))
  /\ map_over (held_by demo_plan demo_holdings 1) (upto 8)
  = cons false (cons true (cons false (cons false
    (cons false (cons false (cons false (cons false nil)))))))
  /\ map_over (held_by demo_plan demo_holdings 2) (upto 8)
  = cons false (cons false (cons false (cons true
    (cons false (cons true (cons false (cons false nil)))))))
  /\ map_over (held_by demo_plan demo_holdings 3) (upto 8)
  = cons false (cons false (cons false (cons false
    (cons false (cons false (cons false (cons true nil))))))) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* The scope and the derived labels of the three second-class domains. The
   derivation is total and reads island 0's macro too, the scalar working
   set making it session-derived there; no check reads that value (h5). *)
(*| discharges: R-15-247t |*)
Example the_demo_domains_derive_their_labels :
  map_over (second_class_domain demo_plan demo_holdings) (upto 4)
  = cons false (cons true (cons true (cons true nil)))
  /\ map_over (second_class_region demo_plan) (upto 8)
  = cons false (cons true (cons false (cons true
    (cons false (cons true (cons false (cons true nil)))))))
  /\ derived_label demo_plan demo_holdings 1 = SessionDerived
  /\ derived_label demo_plan demo_holdings 2 = ImageDerived
  /\ derived_label demo_plan demo_holdings 3 = ImageDerived
  /\ derived_label demo_plan demo_holdings 0 = SessionDerived
  /\ holds_session_content demo_plan demo_holdings 0 = false
  /\ holds_session_content demo_plan demo_holdings 2 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))).

(* D4 (R-15-247t, R-15-189f): the admitted vector, by the derivation, by the
   coverage check and by both checks of the section above. *)
(*| discharges: R-15-247t, R-15-189f |*)
Example the_held_vector_is_admitted :
  label_derived_ok demo_plan demo_holdings held_vector = true
  /\ holdings_cover_ok demo_plan demo_holdings held_vector = true
  /\ session_retention_ok held_vector = true
  /\ label_vector_ok held_vector = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(*| discharges: R-15-247t |*)
Theorem the_held_vector_meets_the_content_obligation :
  RetainsNoSessionContentOutsideResidency demo_plan demo_holdings held_vector.
Proof.
  exact (the_derived_label_keeps_session_content_out_of_retention
           demo_plan demo_holdings held_vector eq_refl eq_refl).
Qed.

(* D5 (R-15-247t): the declaration a composition may get wrong. Both checks
   that read the declared label admit the mislabelled vector, and the
   derivation refuses it; the vector breaks the content obligation, so the
   declared-label checks alone do not carry it. *)
(*| discharges: R-15-247t |*)
Example a_mislabelled_domain_passes_the_declared_checks_and_is_refused :
  session_retention_ok mislabelled_vector = true
  /\ label_vector_ok mislabelled_vector = true
  /\ holdings_cover_ok demo_plan demo_holdings mislabelled_vector = true
  /\ label_derived_ok demo_plan demo_holdings mislabelled_vector = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(*| discharges: R-15-247t |*)
Theorem the_mislabelled_vector_breaks_the_content_obligation :
  ~ RetainsNoSessionContentOutsideResidency demo_plan demo_holdings mislabelled_vector.
Proof.
  intros H.
  specialize (H 1 1 1 eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl).
  discriminate H.
Qed.

(* D6 (R-15-247t): and a vector whose labels are right and which retains
   the arenas' domain outside its island's residency is refused by the
   narrow check, the derivation admitting its labels. *)
(*| discharges: R-15-247t |*)
Example a_retained_session_content_domain_is_refused :
  label_derived_ok demo_plan demo_holdings retaining_held_vector = true
  /\ holdings_cover_ok demo_plan demo_holdings retaining_held_vector = true
  /\ session_retention_ok retaining_held_vector = false :=
  conj eq_refl (conj eq_refl eq_refl).

(*| discharges: R-15-247t |*)
Theorem the_retaining_held_vector_breaks_the_content_obligation :
  ~ RetainsNoSessionContentOutsideResidency demo_plan demo_holdings retaining_held_vector.
Proof.
  intros H.
  specialize (H 1 1 1 eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl).
  discriminate H.
Qed.

(* D10 (R-15-247t): the arenas' extent declared empty. No domain holds the
   arenas, so the arenas' domain holds no second-class region and leaves
   the label's scope: the mislabelled vector is admitted by the label check
   and by both checks of the section above, and the content obligation
   holds of it vacuously. The coverage check refuses it, and the holdings
   break the coverage obligation. *)
(*| discharges: R-15-247t |*)
Example an_unheld_region_passes_the_label_check_and_is_refused :
  label_derived_ok demo_plan unheld_holdings mislabelled_vector = true
  /\ session_retention_ok mislabelled_vector = true
  /\ label_vector_ok mislabelled_vector = true
  /\ second_class_domain demo_plan unheld_holdings 1 = false
  /\ any_of (fun d => held_by demo_plan unheld_holdings d 1) (upto 4) = false
  /\ holdings_cover_ok demo_plan unheld_holdings mislabelled_vector = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* The empty extent is refused at an interior point as well as at the
   region's boundary. The nonempty original remains a holding. *)
(*| discharges: R-15-247t |*)
Example an_interior_empty_domain_cannot_supply_coverage :
  interior_empty_holdings.(domain_len) 1 = 0
  /\ Nat.ltb (demo_plan.(base_of) 1) (interior_empty_holdings.(domain_lo) 1) = true
  /\ Nat.ltb (interior_empty_holdings.(domain_lo) 1)
             (demo_plan.(base_of) 1 + demo_plan.(length_of) 1) = true
  /\ held_by demo_plan interior_empty_holdings 1 1 = false
  /\ any_of (fun d => held_by demo_plan interior_empty_holdings d 1) (upto 4) = false
  /\ holdings_cover_ok demo_plan interior_empty_holdings held_vector = false
  /\ held_by demo_plan demo_holdings 1 1 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl))))).

Example an_interior_empty_region_is_not_held :
  interior_empty_region_plan.(length_of) 1 = 0
  /\ Nat.ltb (demo_holdings.(domain_lo) 1)
             (interior_empty_region_plan.(base_of) 1) = true
  /\ Nat.ltb (interior_empty_region_plan.(base_of) 1)
             (demo_holdings.(domain_lo) 1 + demo_holdings.(domain_len) 1) = true
  /\ held_by interior_empty_region_plan demo_holdings 1 1 = false
  /\ held_by demo_plan demo_holdings 1 1 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Theorem the_unheld_arenas_meet_the_content_obligation_vacuously :
  RetainsNoSessionContentOutsideResidency demo_plan unheld_holdings mislabelled_vector.
Proof.
  exact (the_derived_label_keeps_session_content_out_of_retention
           demo_plan unheld_holdings mislabelled_vector eq_refl eq_refl).
Qed.

(*| discharges: R-15-247t |*)
Theorem the_unheld_arenas_break_the_coverage_obligation :
  ~ HoldingsCoverTheSecondClass demo_plan unheld_holdings mislabelled_vector.
Proof.
  intros H.
  assert (Hc := holdings_cover_ok_complete demo_plan unheld_holdings mislabelled_vector H).
  cbv in Hc. discriminate Hc.
Qed.

(* -------------------------------------------------------------------------
   The three alternative derivations, each dropping one input of
   `holds_session_content`.
   ------------------------------------------------------------------------- *)

Definition label_from (session : bool) : DomainLabel :=
  if session then SessionDerived else ImageDerived.

(* The kind alone: session-derived exactly where a held region is of a kind
   R-15-247t names. *)
Definition kind_only_label (p : Plan) (h : DomainHoldings) (d : nat) : DomainLabel :=
  label_from (any_of (fun r => andb (held_by p h d r) (named_session_kind (p.(kind_of) r)))
                     (upto p.(region_count))).

(* The provenance alone: the kind's veto dropped. *)
Definition provenance_only_label (p : Plan) (h : DomainHoldings) (d : nat) : DomainLabel :=
  label_from (any_of (fun r => andb (held_by p h d r)
                                    (orb (negb (h.(from_image) r)) (h.(cap_store_granted) r)))
                     (upto p.(region_count))).

(* Blind to the delegation: the capability-store permission dropped. *)
Definition delegation_blind_label (p : Plan) (h : DomainHoldings) (d : nat) : DomainLabel :=
  label_from (any_of (fun r => andb (held_by p h d r)
                                    (orb (named_session_kind (p.(kind_of) r))
                                         (negb (h.(from_image) r))))
                     (upto p.(region_count))).

(* A derivation's labels compared with the declared ones over the same
   scope the specification's check reads (reading h5). *)
Definition labels_agree (p : Plan) (h : DomainHoldings) (derive : nat -> DomainLabel)
           (v : PowerVector) : bool :=
  all_of (fun d => only_if (second_class_domain p h d) (label_eqb (v.(label_of) d) (derive d)))
         (upto v.(domain_count)).

(* The specification's check is this comparison at its own derivation. *)
Lemma the_specification_check_is_the_comparison_at_its_derivation :
  forall (p : Plan) (h : DomainHoldings) (v : PowerVector),
    label_derived_ok p h v = labels_agree p h (derived_label p h) v.
Proof. intros p h v. reflexivity. Qed.

(* The labels the kind alone reads off the demo plan: every domain but the
   arenas' image-derived, with the power of the held vector. *)
Definition kind_read_vector : PowerVector := {|
  domain_count := 4;
  mode_count := 2;
  label_of := bound_labels;
  domain_island := bound_island_of_domain;
  island_resident := resident_islands;
  power_of := held_vector_power
|}.

(* D11 (R-15-247t, R-15-190a): the label is the second class's. The vector
   declaring island 0's first-class macro image-derived is admitted, the
   check not reading that domain. The whole-roster comparison refuses it
   for the scalar working set and the cycle-critical payload the macro
   holds, and would so put R-15-247t's discharge on first-class macros,
   which R-15-190a gives a retention rule of their own. The coverage check
   reads the second class alone in the same way: the macro declared with
   an empty extent leaves the four first-class regions unheld and is not
   refused here. *)
(*| discharges: R-15-247t |*)
Example the_first_class_macro_is_outside_the_label :
  second_class_domain demo_plan demo_holdings 0 = false
  /\ label_derived_ok demo_plan demo_holdings kind_read_vector = true
  /\ holdings_cover_ok demo_plan demo_holdings kind_read_vector = true
  /\ label_eqb (kind_read_vector.(label_of) 0) (derived_label demo_plan demo_holdings 0)
     = false
  /\ any_of (held_by demo_plan macro_unheld_holdings 0) (upto 8) = false
  /\ holdings_cover_ok demo_plan macro_unheld_holdings held_vector = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* D7 (R-15-247t): the kind alone misses the KV cache. The bulk payload
   written at run time makes its domain session-derived, the kind-only
   derivation reads it image-derived and admits a vector retaining it where
   island 1 is not resident, and that vector breaks the obligation. *)
(*| discharges: R-15-247t |*)
Example the_kind_only_derivation_misses_the_kv_cache :
  derived_label demo_plan kv_cache_holdings 3 = SessionDerived
  /\ kind_only_label demo_plan kv_cache_holdings 3 = ImageDerived
  /\ labels_agree demo_plan kv_cache_holdings
                  (kind_only_label demo_plan kv_cache_holdings) kind_read_vector = true
  /\ session_retention_ok kind_read_vector = true
  /\ label_derived_ok demo_plan kv_cache_holdings kind_read_vector = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(*| discharges: R-15-247t |*)
Theorem the_kv_cache_retained_breaks_the_content_obligation :
  ~ RetainsNoSessionContentOutsideResidency demo_plan kv_cache_holdings kind_read_vector.
Proof.
  intros H.
  specialize (H 1 3 7 eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl).
  discriminate H.
Qed.

(* Its twin: the kind alone keeps the named kinds' veto, refusing the
   mislabelled arenas on the demo's own holdings. *)
Example the_kind_only_derivation_keeps_the_named_kinds :
  kind_only_label demo_plan demo_holdings 1 = SessionDerived
  /\ labels_agree demo_plan demo_holdings (kind_only_label demo_plan demo_holdings)
                  mislabelled_vector = false :=
  conj eq_refl eq_refl.

(* D8 (R-15-247t): provenance alone misses arenas declared as image
   extents, admitting the mislabelled vector the specification refuses. *)
(*| discharges: R-15-247t |*)
Example the_provenance_only_derivation_misses_the_named_arenas :
  derived_label demo_plan arenas_as_image_holdings 1 = SessionDerived
  /\ provenance_only_label demo_plan arenas_as_image_holdings 1 = ImageDerived
  /\ labels_agree demo_plan arenas_as_image_holdings
                  (provenance_only_label demo_plan arenas_as_image_holdings)
                  mislabelled_vector = true
  /\ session_retention_ok mislabelled_vector = true
  /\ label_derived_ok demo_plan arenas_as_image_holdings mislabelled_vector = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(*| discharges: R-15-247t |*)
Theorem the_arenas_as_image_break_the_content_obligation :
  ~ RetainsNoSessionContentOutsideResidency demo_plan arenas_as_image_holdings
      mislabelled_vector.
Proof.
  intros H.
  specialize (H 1 1 1 eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl).
  discriminate H.
Qed.

(* Its twin: provenance alone keeps the provenance, catching the KV cache. *)
Example the_provenance_only_derivation_keeps_the_provenance :
  provenance_only_label demo_plan kv_cache_holdings 3 = SessionDerived := eq_refl.

(* D9 (R-15-247t): a derivation blind to the delegation misses model
   weights delegated with the capability-store permission, admitting the
   held vector that retains them. *)
(*| discharges: R-15-247t |*)
Example the_delegation_blind_derivation_misses_the_store_permission :
  derived_label demo_plan cap_store_weights_holdings 2 = SessionDerived
  /\ delegation_blind_label demo_plan cap_store_weights_holdings 2 = ImageDerived
  /\ labels_agree demo_plan cap_store_weights_holdings
                  (delegation_blind_label demo_plan cap_store_weights_holdings)
                  held_vector = true
  /\ label_derived_ok demo_plan cap_store_weights_holdings held_vector = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(*| discharges: R-15-247t |*)
Theorem the_store_permitted_weights_break_the_content_obligation :
  ~ RetainsNoSessionContentOutsideResidency demo_plan cap_store_weights_holdings
      held_vector.
Proof.
  intros H.
  specialize (H 1 2 5 eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl eq_refl).
  discriminate H.
Qed.

(* Its twin: blind to the delegation, it keeps both the kind and the
   provenance. *)
Example the_delegation_blind_derivation_keeps_the_kind_and_the_provenance :
  delegation_blind_label demo_plan kv_cache_holdings 3 = SessionDerived
  /\ delegation_blind_label demo_plan arenas_as_image_holdings 1 = SessionDerived :=
  conj eq_refl eq_refl.

Definition witness_Narrowing : Narrowing := inner_narrowing.
Definition witness_Plan : Plan := demo_plan.
Definition witness_PowerVector : PowerVector := composed_vector.
Definition witness_DomainHoldings : DomainHoldings := demo_holdings.

(* R-05-164: `run.py proofs` audits the complete native inventory. *)
