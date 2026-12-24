(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   ElasticDomain.v

   Specification model of the elastic-domain contract (`CJ-ELASTIC`):
   - Domain envelope and confinement (R-07-032, R-07-036, R-07-037e,
     R-07-037f, R-07-037i, R-08-047a), consuming
     [CyclicExecutive.v](CyclicExecutive.v#Frame) for slot geometry and
     [MemoryPlan.v](MemoryPlan.v#MemClass) for per-class pool extents.
   - EEVDF dispatch over rational virtual time, tentative-yield reply,
     boundary rule, and intra-slot step extending
     [PartitionContext.v](PartitionContext.v#Rotation) with inter-application
     zeroization (R-07-014a, R-07-014c, R-07-027a, R-07-031b, R-07-037b,
     R-07-037c, R-07-037d, R-07-037g).
   - Share-bound and lag analysis across served-time and slot-time bases,
     including idle-tail accounting (R-11-006c, R-17-007b) and counterexamples
     showing the omission of the sink reaction and EEVDF leave adjustments.
   - Poll-site placement on loop back-edges and recursive entries, reaction
     cost bounds, and switch-requested sink obligations (R-05-102, R-07-037h).
   - Pool-service chunk disjointness, size-class exactness, zeroed handoff,
     revocation-gated reuse, heap per-allocation narrowing, and domain
     capability confinement (R-08-006, R-08-007a, R-08-047b, R-08-047c,
     R-08-047d, R-08-047e, R-12-007, R-15-007c, R-15-007k).

   All composition quantities are record fields (R-05-163), paired with
   concrete witnesses and distinguishing refutations (R-05-165, R-05-166).
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-102 R-05-163 R-05-165 R-05-166 R-07-014a R-07-014c R-07-027a R-07-031b
      R-07-032 R-07-036 R-07-037b R-07-037c R-07-037d R-07-037e R-07-037f R-07-037g R-07-037h
      R-07-037i R-08-006 R-08-007a R-08-047a R-08-047b R-08-047c R-08-047d R-08-047e R-11-006c
      R-12-007 R-15-007c R-15-007k R-17-007b
   SHA256: 30e3aaa2790c2d48826dadc74dc995ae89a9d78ab732efd90aaf924f407cfd58
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import Bool List Arith Lia QArith Qabs Lqa.
Require Import PartitionContext.
Require Import CyclicExecutive.
Require Import MemoryPlan.

Local Open Scope nat_scope.

(* -------------------------------------------------------------------------
   Helpers. The list and arithmetic helpers CyclicExecutive.v and
   MemoryPlan.v define (all_of, any_of, upto, all_of_upto,
   any_of_upto_intro) are consumed, not restated.
   ------------------------------------------------------------------------- *)

Definition qn (n : nat) : Q := inject_Z (Z.of_nat n).

Definition qltb (x y : Q) : bool := negb (Qle_bool y x).

Lemma qltb_lt : forall x y : Q, qltb x y = true -> (x < y)%Q.
Proof.
  intros x y H. unfold qltb in H. apply Qnot_le_lt. intros Hle.
  apply Qle_bool_iff in Hle. rewrite Hle in H. discriminate H.
Qed.

Lemma lt_qltb : forall x y : Q, (x < y)%Q -> qltb x y = true.
Proof.
  intros x y H. unfold qltb. destruct (Qle_bool y x) eqn:E; [ | reflexivity ].
  apply Qle_bool_iff in E. exfalso. exact (Qlt_not_le x y H E).
Qed.

Fixpoint sum_list (l : list nat) : nat :=
  match l with nil => 0 | cons x r => x + sum_list r end.

Fixpoint sum_nat (f : nat -> nat) (l : list nat) : nat :=
  match l with nil => 0 | cons x r => f x + sum_nat f r end.

Fixpoint max_over (f : nat -> nat) (l : list nat) : nat :=
  match l with nil => 0 | cons x r => Nat.max (f x) (max_over f r) end.

Fixpoint mem_nat (x : nat) (l : list nat) : bool :=
  match l with nil => false | cons y r => Nat.eqb x y || mem_nat x r end.

Lemma mem_nat_in : forall x l, mem_nat x l = true -> In x l.
Proof.
  intros x l. induction l as [ | y r IH ]; intros H.
  - discriminate H.
  - simpl in H. apply orb_true_iff in H. destruct H as [ H | H ].
    + left. apply Nat.eqb_eq in H. symmetry. exact H.
    + right. exact (IH H).
Qed.

Lemma all_of_in : forall (A : Type) (p : A -> bool) (l : list A) (x : A),
  all_of p l = true -> In x l -> p x = true.
Proof.
  intros A p l x. induction l as [ | y r IH ]; intros H Hin.
  - destruct Hin.
  - simpl in H. apply andb_prop in H. destruct H as [ Hy Hr ].
    destruct Hin as [ Heq | Hin ].
    + subst y. exact Hy.
    + exact (IH Hr Hin).
Qed.

Lemma any_of_in : forall (A : Type) (p : A -> bool) (l : list A),
  any_of p l = true -> exists x, In x l /\ p x = true.
Proof.
  intros A p l. induction l as [ | y r IH ]; intros H.
  - discriminate H.
  - simpl in H. apply orb_true_iff in H. destruct H as [ H | H ].
    + exists y. split; [ left; reflexivity | exact H ].
    + destruct (IH H) as [ x [ Hx Hp ] ]. exists x. split; [ right; exact Hx | exact Hp ].
Qed.

Lemma in_upto : forall n v : nat, v < n -> In v (upto n).
Proof.
  intros n. induction n as [ | k IH ]; intros v H.
  - lia.
  - simpl. apply in_or_app. destruct (Nat.eq_dec v k) as [ Heq | Hne ].
    + right. left. symmetry. exact Heq.
    + left. apply IH. lia.
Qed.

Lemma upto_in : forall n v : nat, In v (upto n) -> v < n.
Proof.
  intros n. induction n as [ | k IH ]; intros v H.
  - destruct H.
  - simpl in H. apply in_app_or in H. destruct H as [ H | [ H | [] ] ].
    + specialize (IH v H). lia.
    + lia.
Qed.

Lemma mod_through_a_multiple : forall a b g : nat,
  a mod b = 0 -> b mod g = 0 -> a mod g = 0.
Proof.
  intros a b g Ha Hb.
  apply Nat.Div0.mod_divides in Ha. apply Nat.Div0.mod_divides in Hb.
  destruct Ha as [ c1 Ha ]. destruct Hb as [ c2 Hb ]. subst a. subst b.
  apply Nat.Div0.mod_divides. exists (c2 * c1). lia.
Qed.

(* =========================================================================
   S1. The envelope (R-07-037e, R-07-037f, R-07-037i, R-08-047a).
   ========================================================================= *)

(* R-07-037f's named kinds. The three shapes that generate the list, two
   labels served, a deadline owed, a platform secret held, are manifest
   declarations below, so a component the list does not name is placed by
   the same test. *)
Inductive FixedKind : Type :=
| KernelPath | RootOfTrust | CryptoCore | SentinelOrWatchdog | LinkStack
| PowerboxOrTrustedPath | LockStatePath | AdmissionChecker
| IntegrityReaderOrTransactor | StorageServer | SupervisionTreeNode
| DeviceDriver.

(* What R-07-037f's acceptance says a manifest declares: the labels a
   component serves, the deadlines it owes, the secret classes it holds
   and the device authority it carries, beside the application whose
   manifest places it and the label it carries. *)
Record Manifest : Type := {
  mf_app : nat;
  mf_label : nat;
  mf_labels_served : nat;
  mf_owes_deadline : bool;
  mf_holds_secret : bool;
  mf_device_authority : bool;
  mf_kind : option FixedKind
}.

Definition fixed_tier_shape (m : Manifest) : bool :=
  Nat.leb 2 (mf_labels_served m) || mf_owes_deadline m || mf_holds_secret m.

Definition fixed_tier (m : Manifest) : bool :=
  fixed_tier_shape m || mf_device_authority m
  || (if mf_kind m is Some _ then true else false).

(* The composition-fixed envelope. The slots are the frame's and are read
   through Global below; the grants and endpoints are S9's edges. *)
Record Domain : Type := {
  dom_label : nat;
  dom_members : list nat;
  dom_manifest : nat -> Manifest;
  dom_cores : list nat;
  dom_dormant : nat -> nat -> bool;
  dom_extent : MemClass -> nat * nat
}.

Definition member_admitted (d : Domain) (m : nat) : bool :=
  Nat.eqb (mf_label (dom_manifest d m)) (dom_label d)
  && negb (fixed_tier (dom_manifest d m))
  && any_of (dom_dormant d m) (dom_cores d).

(* R-08-047a's second acceptance: each class's extent is its own constant,
   so the two classes neither borrow from nor overlap each other. *)
Definition extents_separate (d : Domain) : bool :=
  let (b1, s1) := dom_extent d FirstClass in
  let (b2, s2) := dom_extent d SecondClass in
  Nat.leb (b1 + s1) b2 || Nat.leb (b2 + s2) b1.

Definition envelope_admits (d : Domain) : bool :=
  all_of (member_admitted d) (dom_members d) && extents_separate d.

Definition EveryMemberCarriesTheLabel (d : Domain) : Prop :=
  forall m, In m (dom_members d) -> mf_label (dom_manifest d m) = dom_label d.

Definition NoMemberIsFixedTier (d : Domain) : Prop :=
  forall m, In m (dom_members d) -> fixed_tier (dom_manifest d m) = false.

(*| discharges: R-07-037e, R-07-037f |*)
Theorem an_admitted_envelope_has_one_label_and_no_fixed_tier_member :
  forall d : Domain, envelope_admits d = true ->
    EveryMemberCarriesTheLabel d /\ NoMemberIsFixedTier d.
Proof.
  intros d H. unfold envelope_admits in H. apply andb_prop in H.
  destruct H as [ Hm _ ].
  split; intros m Hin; pose proof (all_of_in _ _ _ _ Hm Hin) as Hok;
    unfold member_admitted in Hok; apply andb_prop in Hok;
    destruct Hok as [ Hok _ ]; apply andb_prop in Hok; destruct Hok as [ Hl Hf ].
  - apply Nat.eqb_eq. exact Hl.
  - apply negb_true_iff. exact Hf.
Qed.

(* R-07-037i: a launch activates a dormant context the composition placed
   for an enumerated member on one of the domain's cores, and never
   creates one. *)
Definition launch_ok (d : Domain) (m core : nat) : bool :=
  mem_nat m (dom_members d) && mem_nat core (dom_cores d) && dom_dormant d m core.

Definition ActivatesOnlyPlaced (d : Domain) (launch : nat -> nat -> bool) : Prop :=
  forall m core, launch m core = true ->
    In m (dom_members d) /\ In core (dom_cores d) /\ dom_dormant d m core = true.

(*| discharges: R-07-037i |*)
Theorem launch_activates_only_placed_contexts :
  forall d : Domain, ActivatesOnlyPlaced d (launch_ok d).
Proof.
  intros d m core H. unfold launch_ok in H.
  apply andb_prop in H. destruct H as [ H Hd ]. apply andb_prop in H.
  destruct H as [ Hm Hc ].
  split; [ exact (mem_nat_in _ _ Hm) | split; [ exact (mem_nat_in _ _ Hc) | exact Hd ] ].
Qed.

(* =========================================================================
   S3. The dispatch state and the declarations (R-07-037g, R-07-027a,
   R-07-037h, R-11-006c). Stated before S2 because S2's Global carries it.
   ========================================================================= *)

(* R-07-037g's fourth acceptance: per member its active bit, weight,
   request, eligible time and virtual deadline in its own placed context,
   the weight and request being the composition's declarations below, and
   its pending component (R-07-037c), which decides whether it competes. *)
Record PcFields : Type := {
  pc_active : bool;
  pc_pending : bool;
  pc_eligible : Q;
  pc_deadline : Q
}.

(* Per domain and core: the virtual time and the focus index, held in the
   session manager's context. *)
Record DState : Type := {
  ds_vtime : Q;
  ds_focus : option nat;
  ds_member : nat -> PcFields
}.

(* The composition's declarations for one domain on one core. Members are
   the indices below dc_count, whose order is the fixed tie order
   (reading 2). The call bound is R-07-037h's definition, the call
   interval plus one yield bound, and is derived rather than declared. *)
Record Decl : Type := {
  dc_count : nat;
  dc_weight : nat -> nat;
  dc_request : nat -> nat;
  dc_focus_weight : nat;
  dc_focus_request : nat;
  dc_call_interval : nat;
  dc_yield_bound : nat;
  dc_step : nat;                 (* the intra-slot step with its clear     *)
  dc_widths : list nat;          (* the domain's slot widths on this core  *)
  dc_app : nat -> nat;           (* each member's application manifest     *)
  dc_machine : Machine           (* PartitionContext.v's platform terms    *)
}.

Definition call_bound (d : Decl) : nat := dc_call_interval d + dc_yield_bound d.

(* R-07-037g: one call bound, one yield bound for the sink, and the step. *)
Definition boundary_need (d : Decl) : nat :=
  call_bound d + dc_yield_bound d + dc_step d.

Definition boundary_ok (d : Decl) (rem : nat) : bool := Nat.leb (boundary_need d) rem.

(* Admission's side of the rule: positive weights, R-11-006c's shortest
   domain slot fitting the boundary, and R-07-037g's clear charged in the
   per-visit step. *)
Definition decl_admits (d : Decl) : bool :=
  all_of (fun i => Nat.ltb 0 (dc_weight d i)) (upto (dc_count d))
  && Nat.ltb 0 (dc_focus_weight d)
  && all_of (fun w => Nat.leb (boundary_need d) w) (dc_widths d)
  && Nat.leb (vmclear_cost (dc_machine d)) (dc_step d).

Definition is_focus (s : DState) (i : nat) : bool :=
  if ds_focus s is Some f then Nat.eqb f i else false.

(* The focused member takes the composition's focus weight and request. *)
Definition eff_weight (d : Decl) (s : DState) (i : nat) : nat :=
  if is_focus s i then dc_focus_weight d else dc_weight d i.

Definition eff_request (d : Decl) (s : DState) (i : nat) : nat :=
  if is_focus s i then dc_focus_request d else dc_request d i.

(* A member competes while it is live and its pending component shows
   work; one that yields with nothing pending leaves (reading 5). *)
Definition competing (d : Decl) (s : DState) (i : nat) : bool :=
  Nat.ltb i (dc_count d) && pc_active (ds_member s i) && pc_pending (ds_member s i).

Definition total_weight (d : Decl) (s : DState) : nat :=
  sum_nat (fun j => if competing d s j then eff_weight d s j else 0) (upto (dc_count d)).

Definition eligible (d : Decl) (s : DState) (i : nat) : bool :=
  competing d s i && Qle_bool (pc_eligible (ds_member s i)) (ds_vtime s).

Definition deadline_of (s : DState) (i : nat) : Q := pc_deadline (ds_member s i).

(* The EEVDF order: an earlier virtual deadline, or the same one and an
   earlier place in the fixed order. *)
Definition preferred (s : DState) (i j : nat) : bool :=
  qltb (deadline_of s i) (deadline_of s j)
  || (Qeq_bool (deadline_of s i) (deadline_of s j) && Nat.leb i j).

(* R-07-037g's selection, stated as a relation: the chosen member is
   eligible and preferred to every eligible member. *)
Definition Selects (d : Decl) (s : DState) (i : nat) : Prop :=
  eligible d s i = true /\ forall j, eligible d s j = true -> preferred s i j = true.

Lemma preferred_refl : forall s i, preferred s i i = true.
Proof.
  intros s i. unfold preferred. rewrite Qeq_bool_refl, Nat.leb_refl.
  apply orb_true_r.
Qed.

Lemma preferred_total : forall s i j, preferred s i j = false -> preferred s j i = true.
Proof.
  intros s i j H. unfold preferred in *.
  apply orb_false_iff in H. destruct H as [ Hlt Heq ].
  unfold qltb in Hlt. apply negb_false_iff in Hlt. apply Qle_bool_iff in Hlt.
  apply Qle_lteq in Hlt. destruct Hlt as [ Hlt | Hq ].
  - rewrite (lt_qltb _ _ Hlt). reflexivity.
  - assert (Hb : Qeq_bool (deadline_of s i) (deadline_of s j) = true).
    { apply Qeq_bool_iff. apply Qeq_sym. exact Hq. }
    rewrite Hb in Heq. simpl in Heq.
    apply orb_true_intro. right. apply andb_true_intro. split.
    + apply Qeq_bool_iff. exact Hq.
    + apply Nat.leb_le. apply Nat.leb_gt in Heq. lia.
Qed.

Lemma preferred_trans : forall s i j k,
  preferred s i j = true -> preferred s j k = true -> preferred s i k = true.
Proof.
  intros s i j k Hij Hjk. unfold preferred in *.
  apply orb_true_iff in Hij. apply orb_true_iff in Hjk.
  destruct Hij as [ Hij | Hij ]; destruct Hjk as [ Hjk | Hjk ].
  - apply orb_true_intro. left. apply lt_qltb.
    exact (Qlt_trans _ _ _ (qltb_lt _ _ Hij) (qltb_lt _ _ Hjk)).
  - apply andb_prop in Hjk. destruct Hjk as [ Hq _ ]. apply Qeq_bool_iff in Hq.
    apply orb_true_intro. left. apply lt_qltb.
    apply (Qlt_le_trans _ (deadline_of s j) _ (qltb_lt _ _ Hij)).
    apply Qle_lteq. right. exact Hq.
  - apply andb_prop in Hij. destruct Hij as [ Hq _ ]. apply Qeq_bool_iff in Hq.
    apply orb_true_intro. left. apply lt_qltb.
    apply (Qle_lt_trans _ (deadline_of s j) _).
    + apply Qle_lteq. right. exact Hq.
    + exact (qltb_lt _ _ Hjk).
  - apply andb_prop in Hij. destruct Hij as [ Hq1 Hl1 ].
    apply andb_prop in Hjk. destruct Hjk as [ Hq2 Hl2 ].
    apply Qeq_bool_iff in Hq1. apply Qeq_bool_iff in Hq2.
    apply orb_true_intro. right. apply andb_true_intro. split.
    + apply Qeq_bool_iff. exact (Qeq_trans _ _ _ Hq1 Hq2).
    + apply Nat.leb_le. apply Nat.leb_le in Hl1. apply Nat.leb_le in Hl2. lia.
Qed.

(* Reference selection over the enumeration. *)
Fixpoint best (d : Decl) (s : DState) (l : list nat) (acc : option nat) : option nat :=
  match l with
  | nil => acc
  | cons j r =>
      if eligible d s j
      then match acc with
           | None => best d s r (Some j)
           | Some i => if preferred s i j then best d s r (Some i) else best d s r (Some j)
           end
      else best d s r acc
  end.

Definition select (d : Decl) (s : DState) : option nat := best d s (upto (dc_count d)) None.

Lemma eligible_competing : forall d s j, eligible d s j = true -> competing d s j = true.
Proof.
  intros d s j H. unfold eligible in H. apply andb_prop in H. destruct H as [ H _ ]. exact H.
Qed.

Lemma competing_lt : forall d s j, competing d s j = true -> j < dc_count d.
Proof.
  intros d s j H. unfold competing in H. apply andb_prop in H. destruct H as [ H _ ].
  apply andb_prop in H. destruct H as [ H _ ]. apply Nat.ltb_lt. exact H.
Qed.

Lemma best_spec : forall d s l acc i,
  best d s l acc = Some i ->
  (forall a, acc = Some a -> eligible d s a = true) ->
  eligible d s i = true
  /\ (forall a, acc = Some a -> preferred s i a = true)
  /\ (forall j, In j l -> eligible d s j = true -> preferred s i j = true).
Proof.
  intros d s l. induction l as [ | j r IH ]; intros acc i H Hacc.
  - simpl in H. subst acc. split; [ exact (Hacc i eq_refl) | split ].
    + intros a Ha. injection Ha as Ha. subst a. apply preferred_refl.
    + intros x [].
  - simpl in H. destruct (eligible d s j) eqn:Ej.
    + destruct acc as [ a | ].
      * destruct (preferred s a j) eqn:Paj.
        -- destruct (IH (Some a) i H Hacc) as [ Hi [ Ha Hr ] ].
           split; [ exact Hi | split; [ exact Ha | ] ].
           intros x Hx Ex. destruct Hx as [ Hx | Hx ].
           ++ subst x. exact (preferred_trans s i a j (Ha a eq_refl) Paj).
           ++ exact (Hr x Hx Ex).
        -- assert (Hj : forall b, Some j = Some b -> eligible d s b = true).
           { intros b Hb. congruence. }
           destruct (IH (Some j) i H Hj) as [ Hi [ Hjp Hr ] ].
           split; [ exact Hi | split ].
           ++ intros b Hb. injection Hb as Hb. subst b.
              exact (preferred_trans s i j a (Hjp j eq_refl) (preferred_total s a j Paj)).
           ++ intros x Hx Ex. destruct Hx as [ Hx | Hx ].
              ** subst x. exact (Hjp j eq_refl).
              ** exact (Hr x Hx Ex).
      * assert (Hj : forall b, Some j = Some b -> eligible d s b = true).
        { intros b Hb. congruence. }
        destruct (IH (Some j) i H Hj) as [ Hi [ Hjp Hr ] ].
        split; [ exact Hi | split ].
        -- intros b Hb. discriminate Hb.
        -- intros x Hx Ex. destruct Hx as [ Hx | Hx ].
           ++ subst x. exact (Hjp j eq_refl).
           ++ exact (Hr x Hx Ex).
    + destruct (IH acc i H Hacc) as [ Hi [ Ha Hr ] ].
      split; [ exact Hi | split; [ exact Ha | ] ].
      intros x Hx Ex. destruct Hx as [ Hx | Hx ].
      * subst x. rewrite Ej in Ex. discriminate Ex.
      * exact (Hr x Hx Ex).
Qed.

Lemma best_none : forall d s l acc,
  best d s l acc = None -> acc = None /\ forall j, In j l -> eligible d s j = false.
Proof.
  intros d s l. induction l as [ | j r IH ]; intros acc H.
  - simpl in H. split; [ exact H | intros x [] ].
  - simpl in H. destruct (eligible d s j) eqn:Ej.
    + destruct acc as [ a | ].
      * destruct (preferred s a j); destruct (IH _ H) as [ Hc _ ]; discriminate Hc.
      * destruct (IH _ H) as [ Hc _ ]. discriminate Hc.
    + destruct (IH acc H) as [ Ha Hr ]. split; [ exact Ha | ].
      intros x Hx. destruct Hx as [ Hx | Hx ]; [ subst x; exact Ej | exact (Hr x Hx) ].
Qed.

(*| discharges: R-07-037g |*)
Theorem select_is_the_eevdf_choice :
  forall d s i, select d s = Some i -> Selects d s i.
Proof.
  intros d s i H. unfold select in H.
  assert (Hn : forall a, (None : option nat) = Some a -> eligible d s a = true).
  { intros a Ha. discriminate Ha. }
  destruct (best_spec d s _ None i H Hn) as [ Hi [ _ Hr ] ].
  split; [ exact Hi | ].
  intros j Ej. apply Hr; [ | exact Ej ].
  apply in_upto. exact (competing_lt d s j (eligible_competing d s j Ej)).
Qed.

(*| discharges: R-07-037g |*)
Theorem select_idles_only_when_nothing_is_eligible :
  forall d s, select d s = None -> forall j, eligible d s j = false.
Proof.
  intros d s H j. destruct (eligible d s j) eqn:Ej; [ | reflexivity ].
  destruct (best_none d s _ None H) as [ _ Hr ].
  pose proof (Hr j (in_upto _ _ (competing_lt d s j (eligible_competing d s j Ej)))) as Hf.
  rewrite Ej in Hf. discriminate Hf.
Qed.

Theorem a_selection_exists_whenever_a_member_is_eligible :
  forall d s j, eligible d s j = true -> exists i, Selects d s i.
Proof.
  intros d s j Ej. destruct (select d s) as [ i | ] eqn:E.
  - exists i. apply select_is_the_eevdf_choice. exact E.
  - pose proof (select_idles_only_when_nothing_is_eligible d s E j) as Hf.
    rewrite Ej in Hf. discriminate Hf.
Qed.

(* =========================================================================
   S2. Confinement of the runtime choices (R-07-037e, R-07-037g,
   R-07-032, R-07-036).
   ========================================================================= *)

(* A core's state split at the domain's edge: the composed frame, with the
   domain one tenant of it (CyclicExecutive.v), the domain's own label
   state, and every other label's state. *)
Record Global : Type := {
  g_frame : Frame nat;
  g_domain : DState;
  g_others : nat -> nat
}.

Definition ReadsOnlyItsLabel {X : Type} (choice : Global -> X) : Prop :=
  forall g1 g2 : Global, g_domain g1 = g_domain g2 -> choice g1 = choice g2.

Definition spec_choice (d : Decl) (g : Global) : option nat := select d (g_domain g).

(*| discharges: R-07-037g |*)
Theorem the_dispatch_reads_only_its_label :
  forall d : Decl, ReadsOnlyItsLabel (spec_choice d).
Proof. intros d g1 g2 H. unfold spec_choice. rewrite H. reflexivity. Qed.

(* The construction R-07-037g's first acceptance excludes: a dispatch that
   defers to another label's activity. *)
Definition leaky_choice (d : Decl) (g : Global) : option nat :=
  if Nat.eqb (g_others g 0) 0 then select d (g_domain g) else None.

Definition DomainStep : Type := Global -> Global -> Prop.

Definition MovesNothingOutside (step : DomainStep) : Prop :=
  forall g g', step g g' -> g_frame g' = g_frame g /\ g_others g' = g_others g.

(* Any transition of the domain's own state, lifted: definitional on this
   side, its content being the refutation below. *)
Definition within_the_envelope (t : DState -> DState -> Prop) : DomainStep :=
  fun g g' => t (g_domain g) (g_domain g') /\ g_frame g' = g_frame g
              /\ g_others g' = g_others g.

Theorem every_domain_transition_stays_inside :
  forall t, MovesNothingOutside (within_the_envelope t).
Proof. intros t g g' [ _ [ Hf Ho ] ]. split; assumption. Qed.

(* A frame with the domain (tenant 7) and one other tenant (3), and the
   runtime width choice R-07-032's second acceptance names as a finding. *)
Definition env_domain_slot (w : nat) : Slot nat := Build_Slot nat w 0 0 100 7.
Definition env_other_slot : Slot nat := Build_Slot nat 40 40 0 100 3.

Definition env_frame (w : nat) : Frame nat :=
  Build_Frame nat 100 0 nil (Build_Band nat (env_domain_slot w) (cons env_other_slot nil)).

Definition widening_step : DomainStep := fun g g' =>
  g_frame g' = env_frame 50 /\ g_domain g' = g_domain g /\ g_others g' = g_others g.

Definition quiet_member : PcFields :=
  {| pc_active := false; pc_pending := false; pc_eligible := 0%Q; pc_deadline := 0%Q |}.

Definition quiet_state : DState :=
  {| ds_vtime := 0%Q; ds_focus := None; ds_member := fun _ => quiet_member |}.

Definition env_before : Global :=
  {| g_frame := env_frame 40; g_domain := quiet_state; g_others := fun _ => 0 |}.

Definition env_after : Global :=
  {| g_frame := env_frame 50; g_domain := quiet_state; g_others := fun _ => 0 |}.

Theorem a_runtime_width_choice_moves_another_tenant_s_instant :
  slot_index_at (frame_slots (env_frame 40)) 0 45 = Some 1
  /\ slot_index_at (frame_slots (env_frame 50)) 0 45 = Some 0
  /\ widening_step env_before env_after
  /\ ~ MovesNothingOutside widening_step.
Proof.
  assert (Hstep : widening_step env_before env_after).
  { split; [ reflexivity | split; reflexivity ]. }
  split; [ reflexivity | split; [ reflexivity | split; [ exact Hstep | ] ] ].
  intros H. destruct (H env_before env_after Hstep) as [ Hf _ ].
  assert (Hi : slot_index_at (frame_slots (g_frame env_after)) 0 45
               = slot_index_at (frame_slots (g_frame env_before)) 0 45).
  { rewrite Hf. reflexivity. }
  simpl in Hi. discriminate Hi.
Qed.

(* =========================================================================
   S3, continued. The tentative-yield reply, the boundary rule, the
   charge, and one dispatch (R-07-037g, R-07-031b, R-07-037h).
   ========================================================================= *)

Inductive Reply : Type := Continue | SwitchRequested.

(* Virtual time advanced by u units of service over the competing set. *)
Definition advance (d : Decl) (s : DState) (u : nat) : DState :=
  {| s with ds_vtime := Qplus (ds_vtime s) (Qdiv (qn u) (qn (total_weight d s))) |}.

Definition earlier_eligible (d : Decl) (s : DState) (i : nat) : bool :=
  any_of (fun j => negb (Nat.eqb j i) && eligible d s j
                   && qltb (deadline_of s j) (deadline_of s i))
         (upto (dc_count d)).

(* Invocation (iii) with its tentative flag: continue while the running
   member's request lasts, no eligible member has an earlier virtual
   deadline, and the boundary test passes; switch-requested otherwise.
   The boundary test is a parameter so the constructions that weaken it can
   be stated beside the rule (reading 3). *)
Definition reply_with (bok : nat -> bool) (d : Decl) (s : DState) (i used rem : nat) : Reply :=
  if Nat.ltb used (eff_request d s i)
     && negb (earlier_eligible d (advance d s used) i) && bok rem
  then Continue else SwitchRequested.

Definition reply (d : Decl) (s : DState) (i used rem : nat) : Reply :=
  reply_with (boundary_ok d) d s i used rem.

Definition set_member (s : DState) (i : nat) (f : PcFields) : DState :=
  {| s with ds_member := fun j => if Nat.eqb j i then f else ds_member s j |}.

(* The published per-request rule at a real yield: virtual time advances
   by the service over the competing weight, the member's eligible time by
   its service over its weight, and its next deadline is one request past
   that. A yield with nothing pending leaves the competing set, with no
   virtual-time adjustment for the lag it leaves with (reading 5, F3). *)
Definition charge (d : Decl) (s : DState) (i u : nat) (pending : bool) : DState :=
  let w := qn (eff_weight d s i) in
  let ve := Qplus (pc_eligible (ds_member s i)) (Qdiv (qn u) w) in
  set_member (advance d s u) i
    {| (ds_member s i) with pc_pending := pending;
       pc_eligible := ve; pc_deadline := Qplus ve (Qdiv (qn (eff_request d s i)) w) |}.

(* One dispatch (reading 4). *)
Record Run : Type := {
  run_member : nat;
  run_gaps : list nat;
  run_sink : option nat;
  run_pending : bool
}.

Definition sink_len (r : Run) : nat := match run_sink r with None => 0 | Some k => k end.

Definition run_service (r : Run) : nat := sum_list (run_gaps r) + sink_len r.

(* The member side is what R-07-037h's checker admits: no gap between
   invocations longer than the call bound, and a sink no longer than
   sink_bound, the yield bound for a checked member. *)
Fixpoint calls_with (bok : nat -> bool) (sink_bound : nat) (d : Decl) (s : DState)
    (i rem used : nat) (gaps : list nat) (sink : option nat) : Prop :=
  match gaps with
  | nil => False
  | cons g rest =>
      g <= call_bound d /\
      match rest with
      | nil =>
          match sink with
          | None => True
          | Some k => reply_with bok d s i (used + g) (rem - (used + g)) = SwitchRequested
                      /\ k <= sink_bound
          end
      | cons _ _ =>
          reply_with bok d s i (used + g) (rem - (used + g)) = Continue
          /\ calls_with bok sink_bound d s i rem (used + g) rest sink
      end
  end.

Definition RunConformsWith (bok : nat -> bool) (sink_bound : nat) (d : Decl)
    (s : DState) (rem : nat) (r : Run) : Prop :=
  Selects d s (run_member r) /\ bok rem = true
  /\ calls_with bok sink_bound d s (run_member r) rem 0 (run_gaps r) (run_sink r).

Definition RunConforms (d : Decl) (s : DState) (rem : nat) (r : Run) : Prop :=
  RunConformsWith (boundary_ok d) (dc_yield_bound d) d s rem r.

(* The boundary rule's purpose, as a property of a kernel test and a sink
   bound: every conforming dispatch ends, sink and step included, before
   the slot boundary, so the timer never cuts a member. *)
Definition NeverCuts (bok : nat -> bool) (sink_bound : nat) (d : Decl) : Prop :=
  forall s rem r, RunConformsWith bok sink_bound d s rem r -> run_service r + dc_step d <= rem.

Lemma calls_fit : forall d s i rem gaps used sink,
  used + boundary_need d <= rem ->
  calls_with (boundary_ok d) (dc_yield_bound d) d s i rem used gaps sink ->
  used + sum_list gaps + (match sink with None => 0 | Some k => k end) + dc_step d <= rem.
Proof.
  intros d s i rem gaps. induction gaps as [ | g rest IH ]; intros used sink Hroom H.
  - destruct H.
  - destruct H as [ Hg Hrest ].
    destruct rest as [ | g2 rest2 ].
    + unfold boundary_need, call_bound in *. simpl.
      destruct sink as [ k | ].
      * destruct Hrest as [ _ Hk ]. lia.
      * lia.
    + destruct Hrest as [ Hc Hcall ].
      assert (Hb : boundary_ok d (rem - (used + g)) = true).
      { unfold reply_with in Hc.
        destruct (Nat.ltb (used + g) (eff_request d s i)
                  && negb (earlier_eligible d (advance d s (used + g)) i)
                  && boundary_ok d (rem - (used + g))) eqn:E; [ | discriminate Hc ].
        apply andb_prop in E. destruct E as [ _ E ]. exact E. }
      unfold boundary_ok in Hb. apply Nat.leb_le in Hb.
      assert (Hroom2 : used + g + boundary_need d <= rem).
      { unfold boundary_need, call_bound in *. lia. }
      specialize (IH (used + g) sink Hroom2 Hcall).
      simpl sum_list. simpl sum_list in IH. lia.
Qed.

(*| discharges: R-07-037g |*)
Theorem the_boundary_rule_leaves_no_member_cut :
  forall d : Decl, NeverCuts (boundary_ok d) (dc_yield_bound d) d.
Proof.
  intros d s rem r [ _ [ Hb Hc ] ]. unfold boundary_ok in Hb. apply Nat.leb_le in Hb.
  assert (H0 : 0 + boundary_need d <= rem) by lia.
  pose proof (calls_fit d s (run_member r) rem (run_gaps r) 0 (run_sink r) H0 Hc) as H.
  unfold run_service, sink_len. lia.
Qed.

(* A member that invokes (iii) tentatively after an unanswered
   switch-requested is enacted as a real yield, so even an unchecked member
   stops within one call bound of the reply. That is the backstop, and
   stated with the backstop's bound in place of the yield bound it does not
   keep the boundary (backstop_alone_cuts below). *)
Theorem the_backstop_bounds_an_unchecked_sink :
  forall d s rem r, RunConformsWith (boundary_ok d) (call_bound d) d s rem r ->
    run_service r <= rem + dc_call_interval d.
Proof.
  intros d s rem r [ _ [ Hb Hc ] ]. unfold boundary_ok in Hb. apply Nat.leb_le in Hb.
  assert (Hgen : forall gaps used sink,
    used + boundary_need d <= rem ->
    calls_with (boundary_ok d) (call_bound d) d s (run_member r) rem used gaps sink ->
    used + sum_list gaps + (match sink with None => 0 | Some k => k end)
      <= rem + dc_call_interval d).
  { intros gaps. induction gaps as [ | g rest IH ]; intros used sink Hroom H.
    - destruct H.
    - destruct H as [ Hg Hrest ]. destruct rest as [ | g2 rest2 ].
      + unfold boundary_need, call_bound in *. simpl.
        destruct sink as [ k | ]; [ destruct Hrest as [ _ Hk ]; lia | lia ].
      + destruct Hrest as [ Hcn Hcall ].
        assert (Hb2 : boundary_ok d (rem - (used + g)) = true).
        { unfold reply_with in Hcn.
          destruct (Nat.ltb (used + g) (eff_request d s (run_member r))
                    && negb (earlier_eligible d (advance d s (used + g)) (run_member r))
                    && boundary_ok d (rem - (used + g))) eqn:E; [ | discriminate Hcn ].
          apply andb_prop in E. destruct E as [ _ E ]. exact E. }
        unfold boundary_ok in Hb2. apply Nat.leb_le in Hb2.
        assert (Hroom2 : used + g + boundary_need d <= rem).
        { unfold boundary_need, call_bound in *. lia. }
        specialize (IH (used + g) sink Hroom2 Hcall).
        simpl sum_list. simpl sum_list in IH. lia. }
  assert (H0 : 0 + boundary_need d <= rem) by lia.
  pose proof (Hgen (run_gaps r) 0 (run_sink r) H0 Hc) as H.
  unfold run_service, sink_len. lia.
Qed.

(* =========================================================================
   S4. The intra-slot step (R-07-037g, R-07-037b, R-07-037c, R-07-037d,
   R-07-014a, R-07-014c).
   ========================================================================= *)

Definition elastic_performs (same_app : bool) (a : Action) : bool :=
  match a with
  | Restore => true
  | FenceT => false
  | Vmclear => negb same_app
  | OppRelock => false
  end.

(* PartitionContext.v's rotation, plus the clear of the zeroize class
   whenever the two members belong to different applications (reading 7). *)
Definition ElasticStep (m : Machine) (same_app : bool) : Step m := fun succ pre post =>
  Rotation m succ pre post
  /\ (if same_app then True
      else forall c, csr_nameable m c = true -> csr_zeroized m c = true ->
                     ctx_csr post c = zero_word m).

Theorem a_cross_application_step_clears_the_zeroize_class :
  forall m : Machine, RestoresNameableCsrs m (ElasticStep m false).
Proof.
  intros m succ pre post [ [ _ [ Hr _ ] ] Hz ] c Hn.
  destruct (csr_zeroized m c) eqn:E.
  - exact (Hz c Hn E).
  - exact (Hr c Hn E).
Qed.

Theorem a_cross_application_step_leaves_no_residue :
  forall m : Machine, rotation_swaps_pending m = true -> NoResidue m (ElasticStep m false).
Proof.
  intros m Hswap succ pre1 post1 pre2 post2 H1 H2.
  pose proof (a_cross_application_step_clears_the_zeroize_class m succ pre1 post1 H1) as C1.
  pose proof (a_cross_application_step_clears_the_zeroize_class m succ pre2 post2 H2) as C2.
  destruct H1 as [ [ Hr1 [ _ Hp1 ] ] _ ]. destruct H2 as [ [ Hr2 [ _ Hp2 ] ] _ ].
  rewrite Hswap in Hp1, Hp2.
  split; [ | split ].
  - intros r Hr. rewrite (Hr1 r Hr), (Hr2 r Hr). reflexivity.
  - intros c Hc. rewrite (C1 c Hc), (C2 c Hc). reflexivity.
  - rewrite Hp1, Hp2. reflexivity.
Qed.

Theorem a_same_application_step_is_the_rotation :
  forall (m : Machine) succ pre post,
    ElasticStep m true succ pre post <-> Rotation m succ pre post.
Proof.
  intros m succ pre post. split.
  - intros [ H _ ]. exact H.
  - intros H. split; [ exact H | exact I ].
Qed.

Theorem the_clear_costs_one_vmclear_and_nothing_else :
  forall m : Machine,
    constants_paid m (elastic_performs false) = vmclear_cost m
    /\ constants_paid m (elastic_performs true) = 0.
Proof. intros m. unfold constants_paid. simpl. split; lia. Qed.

(* The cross-application step is satisfiable at every machine: the
   partition switch's canonical post-state meets it. *)
Theorem a_cross_application_step_is_satisfiable :
  forall (m : Machine) succ pre, ElasticStep m false succ pre (canonical_post m succ).
Proof.
  intros m succ pre. split.
  - apply switch_discharges_every_rotation_obligation. apply switch_is_satisfiable.
  - intros c _ Hz. cbn. rewrite Hz. reflexivity.
Qed.

(* R-07-037g's "whenever the outgoing and incoming members belong to
   different applications' manifests", read off the declaration: the step
   from member i to member j is the clearing one exactly when their
   applications differ. *)
Definition same_application (d : Decl) (i j : nat) : bool := Nat.eqb (dc_app d i) (dc_app d j).

Definition step_between (d : Decl) (i j : nat) : Step (dc_machine d) :=
  ElasticStep (dc_machine d) (same_application d i j).

Definition performs_between (d : Decl) (i j : nat) : Action -> bool :=
  elastic_performs (same_application d i j).

(*| discharges: R-07-037g |*)
Theorem a_step_between_applications_clears_the_zeroize_class :
  forall d i j, dc_app d i <> dc_app d j ->
    RestoresNameableCsrs (dc_machine d) (step_between d i j).
Proof.
  intros d i j H. unfold step_between, same_application.
  rewrite (proj2 (Nat.eqb_neq _ _) H).
  apply a_cross_application_step_clears_the_zeroize_class.
Qed.

(*| discharges: R-07-037g |*)
Theorem a_step_between_applications_leaves_no_residue :
  forall d i j, dc_app d i <> dc_app d j -> rotation_swaps_pending (dc_machine d) = true ->
    NoResidue (dc_machine d) (step_between d i j).
Proof.
  intros d i j H Hswap. unfold step_between, same_application.
  rewrite (proj2 (Nat.eqb_neq _ _) H).
  exact (a_cross_application_step_leaves_no_residue _ Hswap).
Qed.

(*| discharges: R-07-037g |*)
Theorem a_step_between_applications_costs_one_vmclear :
  forall d i j,
    constants_paid (dc_machine d) (performs_between d i j)
    = if same_application d i j then 0 else vmclear_cost (dc_machine d).
Proof.
  intros d i j. unfold performs_between.
  destruct (same_application d i j);
    [ exact (proj2 (the_clear_costs_one_vmclear_and_nothing_else _))
    | exact (proj1 (the_clear_costs_one_vmclear_and_nothing_else _)) ].
Qed.

Theorem a_step_inside_one_application_is_the_rotation :
  forall d i j succ pre post, dc_app d i = dc_app d j ->
    (step_between d i j succ pre post <-> Rotation (dc_machine d) succ pre post).
Proof.
  intros d i j succ pre post H. unfold step_between, same_application.
  rewrite H, Nat.eqb_refl. apply a_same_application_step_is_the_rotation.
Qed.

(* The declaration's member i is the envelope's i-th enumerated member,
   of the application its manifest names. *)
Definition decl_enumerates (dom : Domain) (d : Decl) : bool :=
  Nat.eqb (dc_count d) (length (dom_members dom))
  && all_of (fun i => Nat.eqb (dc_app d i) (mf_app (dom_manifest dom (nth i (dom_members dom) 0))))
            (upto (dc_count d)).

(* A kernel that saves the zeroize class across the switch and restores it
   for the incoming member, which R-07-037g's third acceptance excludes. *)
Definition saving_step (m : Machine) : Step m := fun succ pre post =>
  Rotation m succ pre post
  /\ forall c, csr_nameable m c = true -> csr_zeroized m c = true ->
               ctx_csr post c = ctx_csr succ c.

Theorem a_rotation_across_applications_leaves_vector_state_standing :
  Rotation demo_rotation_swaps demo_succ demo_succ unzeroed_post
  /\ ~ ElasticStep demo_rotation_swaps false demo_succ demo_succ unzeroed_post.
Proof.
  split.
  - apply (proj1 rotation_omits_the_zeroize_at_state_level).
  - intros [ _ Hz ]. specialize (Hz true eq_refl eq_refl). cbv in Hz. discriminate Hz.
Qed.

Theorem a_kernel_saving_vector_state_is_refuted :
  saving_step demo_rotation_swaps demo_succ demo_succ unzeroed_post
  /\ ~ ElasticStep demo_rotation_swaps false demo_succ demo_succ unzeroed_post
  /\ ~ RestoresNameableCsrs demo_rotation_swaps (saving_step demo_rotation_swaps).
Proof.
  assert (Hs : saving_step demo_rotation_swaps demo_succ demo_succ unzeroed_post).
  { split.
    - apply (proj1 rotation_omits_the_zeroize_at_state_level).
    - intros c _ _. reflexivity. }
  split; [ exact Hs | split ].
  - exact (proj2 a_rotation_across_applications_leaves_vector_state_standing).
  - intros H. specialize (H demo_succ demo_succ unzeroed_post Hs true eq_refl).
    cbv in H. discriminate H.
Qed.

(* =========================================================================
   S5. The share bound (R-07-037g, R-11-006c).
   ========================================================================= *)

(* A stretch of the domain's time on its core: the member served, or none
   for an intra-slot step or an idle stretch, its length, and each
   member's weight share of the competing set during it. *)
Record Stint : Type := {
  st_served : option nat;
  st_len : nat;
  st_share : nat -> Q
}.

Definition share_of (d : Decl) (s : DState) (i : nat) : Q :=
  if competing d s i then Qdiv (qn (eff_weight d s i)) (qn (total_weight d s)) else 0%Q.

Definition stint_of_run (d : Decl) (s : DState) (r : Run) : Stint :=
  {| st_served := Some (run_member r); st_len := run_service r; st_share := share_of d s |}.

Definition step_stint (d : Decl) (s : DState) : Stint :=
  {| st_served := None; st_len := dc_step d; st_share := share_of d s |}.

Definition idle_stint (d : Decl) (s : DState) (rem : nat) : Stint :=
  {| st_served := None; st_len := rem; st_share := share_of d s |}.

(* Reading 6: whether the stretches no member is served in, the intra-slot
   steps and the idle tails, are part of "the domain's time on its
   core". *)
Inductive TimeBase : Type := ServedTime | SlotTime.

Definition accrues (tb : TimeBase) (st : Stint) : bool :=
  match st_served st, tb with
  | Some _, _ => true
  | None, SlotTime => true
  | None, ServedTime => false
  end.

Definition stint_lag (tb : TimeBase) (i : nat) (st : Stint) : Q :=
  Qminus (if accrues tb st then Qmult (st_share st i) (qn (st_len st)) else 0%Q)
         (if st_served st is Some j then (if Nat.eqb j i then qn (st_len st) else 0%Q)
          else 0%Q).

(* Service lag (reading 5): entitlement accrued while competing, less
   service received. *)
Fixpoint lag (tb : TimeBase) (i : nat) (l : list Stint) : Q :=
  match l with nil => 0%Q | cons st r => Qplus (stint_lag tb i st) (lag tb i r) end.

(* A join, a launch, a close, a reweight or a focus change, enacted at a
   dispatch point: the new live and pending bits and the focus the session
   manager's request cell names, every member placed at the eligible time
   its preserved lag fixes (reading 5). *)
Definition relaunch (live pend : nat -> bool) (f : option nat) (s : DState) : DState :=
  {| s with ds_focus := f;
     ds_member := fun j => {| (ds_member s j) with pc_active := live j;
                              pc_pending := pend j |} |}.

Definition rebalance (d : Decl) (s : DState) (past : list Stint)
    (live pend : nat -> bool) (f : option nat) : DState :=
  let s1 := relaunch live pend f s in
  {| s1 with ds_focus := f;
     ds_member := fun j =>
       let w := qn (eff_weight d s1 j) in
       let ve := Qminus (ds_vtime s1) (Qdiv (lag ServedTime j past) w) in
       {| pc_active := live j; pc_pending := pend j; pc_eligible := ve;
          pc_deadline := Qplus ve (Qdiv (qn (eff_request d s1 j)) w) |} |}.

(* A dispatch point may add work and name a focus inside the enumeration;
   it may not take pending work from a member it keeps live, and only a
   live member can be pending. *)
Definition rebalance_ok (d : Decl) (s : DState) (live pend : nat -> bool) (f : option nat) : bool :=
  all_of (fun j => implb (pc_pending (ds_member s j) && live j) (pend j)
                   && implb (pend j) (live j)) (upto (dc_count d))
  && (if f is Some j then Nat.ltb j (dc_count d) else true).

Inductive DStep : Type :=
| DSlot (w : nat)
| DRebalance (live pend : nat -> bool) (f : option nat)
| DRun (r : Run)
| DIdle.

Record Config : Type := {
  cf_state : DState;
  cf_rem : nat;
  cf_past : list Stint
}.

Definition exec (d : Decl) (c : Config) (st : DStep) : Config :=
  match st with
  | DSlot w => {| c with cf_rem := w |}
  | DRebalance live pend f =>
      {| c with cf_state := rebalance d (cf_state c) (cf_past c) live pend f |}
  | DRun r =>
      {| cf_state := charge d (cf_state c) (run_member r) (run_service r) (run_pending r);
         cf_rem := cf_rem c - (run_service r + dc_step d);
         cf_past := cf_past c ++ cons (stint_of_run d (cf_state c) r)
                                      (cons (step_stint d (cf_state c)) nil) |}
  | DIdle =>
      {| c with cf_rem := 0;
         cf_past := cf_past c ++ cons (idle_stint d (cf_state c) (cf_rem c)) nil |}
  end.

(* The core idles to the boundary only when nothing is eligible or the
   boundary rule forbids a dispatch. *)
Definition idle_permitted (d : Decl) (s : DState) (rem : nat) : bool :=
  if select d s is None then true else negb (boundary_ok d rem).

Definition step_ok (d : Decl) (c : Config) (st : DStep) : Prop :=
  match st with
  | DSlot w => cf_rem c = 0 /\ mem_nat w (dc_widths d) = true
  | DRebalance live pend f => rebalance_ok d (cf_state c) live pend f = true
  | DRun r => RunConforms d (cf_state c) (cf_rem c) r
  | DIdle => idle_permitted d (cf_state c) (cf_rem c) = true
  end.

Fixpoint Conforming (d : Decl) (c : Config) (steps : list DStep) : Prop :=
  match steps with
  | nil => True
  | cons st rest => step_ok d c st /\ Conforming d (exec d c st) rest
  end.

Fixpoint exec_all (d : Decl) (c : Config) (steps : list DStep) : Config :=
  match steps with nil => c | cons st rest => exec_all d (exec d c st) rest end.

Definition start (s : DState) : Config := {| cf_state := s; cf_rem := 0; cf_past := nil |}.

(* A declared start: virtual time zero and every competing member at zero
   lag with its first request's deadline. *)
Definition fresh (d : Decl) (s : DState) : bool :=
  Qeq_bool (ds_vtime s) 0
  && all_of (fun i => implb (competing d s i)
                        (Qeq_bool (pc_eligible (ds_member s i)) 0
                         && Qeq_bool (pc_deadline (ds_member s i))
                              (Qdiv (qn (eff_request d s i)) (qn (eff_weight d s i)))))
            (upto (dc_count d)).

(* Every stint boundary of every conforming trace, the first n stints
   being the history up to the n-th boundary; between two boundaries a lag
   is linear in time, so the boundaries bound every instant. *)
Definition LagBounded (tb : TimeBase) (d : Decl) (B : Q) : Prop :=
  forall (s0 : DState) (steps : list DStep),
    fresh d s0 = true -> Conforming d (start s0) steps ->
    forall i, Nat.ltb i (dc_count d) = true ->
      forall n, (Qabs (lag tb i (firstn n (cf_past (exec_all d (start s0) steps)))) <= B)%Q.

(* The interval half: a member's shortfall against its weight's share
   over the stretch between two stint boundaries. *)
Definition ShortfallBounded (tb : TimeBase) (d : Decl) (B : Q) : Prop :=
  forall (s0 : DState) (steps : list DStep),
    fresh d s0 = true -> Conforming d (start s0) steps ->
    forall i, Nat.ltb i (dc_count d) = true ->
      forall n1 n2, n1 <= n2 ->
        (lag tb i (firstn n2 (cf_past (exec_all d (start s0) steps)))
         - lag tb i (firstn n1 (cf_past (exec_all d (start s0) steps))) <= 2 * B)%Q.

Definition max_request (d : Decl) : nat :=
  Nat.max (dc_focus_request d) (max_over (dc_request d) (upto (dc_count d))).

(* R-07-037g's second acceptance, word for word: the largest declared
   request plus one call bound, and twice that over any interval. *)
Definition register_lag_bound (d : Decl) : Q := qn (max_request d + call_bound d).

Definition ShareBound (tb : TimeBase) (d : Decl) : Prop :=
  LagBounded tb d (register_lag_bound d) /\ ShortfallBounded tb d (register_lag_bound d).

(* The figure F1 points at, named and not adopted. *)
Definition sink_inclusive_lag_bound (d : Decl) : Q :=
  qn (max_request d + call_bound d + dc_yield_bound d).

Lemma conforming_app : forall d c pre mid,
  Conforming d c (pre ++ mid) -> Conforming d c pre.
Proof.
  intros d c pre. revert c. induction pre as [ | st rest IH ]; intros c mid H.
  - exact I.
  - simpl in H. destruct H as [ Hs Hr ]. split; [ exact Hs | exact (IH _ mid Hr) ].
Qed.

Theorem an_instant_bound_bounds_every_interval :
  forall tb d B, LagBounded tb d B -> ShortfallBounded tb d B.
Proof.
  intros tb d B H s0 steps Hf Hc i Hi n1 n2 _.
  pose proof (H s0 steps Hf Hc i Hi n2) as Hend.
  pose proof (H s0 steps Hf Hc i Hi n1) as Hstart.
  apply Qabs_Qle_condition in Hend. apply Qabs_Qle_condition in Hstart.
  destruct Hend, Hstart. lra.
Qed.

(* Instant lag bounds carry the interval share bound. *)
Theorem the_share_bound_is_its_instant_half :
  forall tb d, LagBounded tb d (register_lag_bound d) -> ShareBound tb d.
Proof.
  intros tb d H. split; [ exact H | exact (an_instant_bound_bounds_every_interval tb d _ H) ].
Qed.

(* F1: weights 1 and 9, requests 1, call bound 3. The heavy member wins the
   first deadline, uses its request, then yields pending and becomes
   ineligible. The light member runs to a switch-requested reply and sinks
   for one yield bound. Both lags reach 22/5 under the published rules. *)

Definition fields (a p : bool) (ve vd : Q) : PcFields :=
  {| pc_active := a; pc_pending := p; pc_eligible := ve; pc_deadline := vd |}.

Definition cx_decl : Decl := {|
  dc_count := 2;
  dc_weight := fun i => if Nat.eqb i 0 then 1 else 9;
  dc_request := fun _ => 1;
  dc_focus_weight := 1;
  dc_focus_request := 1;
  dc_call_interval := 1;
  dc_yield_bound := 2;
  dc_step := 5;
  dc_widths := cons 100 nil;
  dc_app := fun i => i;
  dc_machine := demo_rotation_swaps
|}.

Definition cx_start : DState := {|
  ds_vtime := 0%Q;
  ds_focus := None;
  ds_member := fun i => if Nat.eqb i 0 then fields true true 0 1 else fields true true 0 (1 # 9)
|}.

Definition cx_heavy : Run :=
  {| run_member := 1; run_gaps := cons 1 nil; run_sink := Some 0; run_pending := true |}.

Definition cx_light : Run :=
  {| run_member := 0; run_gaps := cons 3 nil; run_sink := Some 2; run_pending := true |}.

Definition cx_steps : list DStep := cons (DSlot 100) (cons (DRun cx_heavy) (cons (DRun cx_light) nil)).

Example cx_is_admitted : decl_admits cx_decl = true := eq_refl.
Example cx_starts_fresh : fresh cx_decl cx_start = true := eq_refl.

Theorem cx_trace_conforms : Conforming cx_decl (start cx_start) cx_steps.
Proof.
  split; [ split; reflexivity | ].
  split.
  - split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. split; [ unfold call_bound; simpl; lia | split; [ reflexivity | lia ] ].
  - split; [ | exact I ].
    split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. split; [ unfold call_bound; simpl; lia | split; [ reflexivity | lia ] ].
Qed.

Example cx_lags :
  Qeq_bool (lag ServedTime 0 (cf_past (exec_all cx_decl (start cx_start) cx_steps))) (-22 # 5) = true
  /\ Qeq_bool (lag ServedTime 1 (cf_past (exec_all cx_decl (start cx_start) cx_steps))) (22 # 5) = true
  /\ Qeq_bool (lag SlotTime 1 (cf_past (exec_all cx_decl (start cx_start) cx_steps))) (67 # 5) = true
  /\ Qeq_bool (register_lag_bound cx_decl) 4 = true
  /\ Qle_bool (Qabs (lag ServedTime 0 (cf_past (exec_all cx_decl (start cx_start) cx_steps))))
       (sink_inclusive_lag_bound cx_decl) = true
  /\ Qle_bool (Qabs (lag ServedTime 1 (cf_past (exec_all cx_decl (start cx_start) cx_steps))))
       (sink_inclusive_lag_bound cx_decl) = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

(* The whole history is the first 100 stints of a trace this short. *)
Theorem the_register_s_lag_bound_is_refuted :
  ~ LagBounded ServedTime cx_decl (register_lag_bound cx_decl).
Proof.
  intros H.
  pose proof (H cx_start cx_steps eq_refl cx_trace_conforms 0 eq_refl 100) as Hb.
  apply Qle_bool_iff in Hb.
  assert (E : Qle_bool (Qabs (lag ServedTime 0
                         (firstn 100 (cf_past (exec_all cx_decl (start cx_start) cx_steps)))))
                       (register_lag_bound cx_decl) = false) by reflexivity.
  rewrite E in Hb. discriminate Hb.
Qed.

(* Over slot time the two steps accrue entitlement as well, and the heavy
   member's lag leaves the bound further. *)
Theorem the_register_s_lag_bound_is_refuted_over_slot_time :
  ~ LagBounded SlotTime cx_decl (register_lag_bound cx_decl).
Proof.
  intros H.
  pose proof (H cx_start cx_steps eq_refl cx_trace_conforms 1 eq_refl 100) as Hb.
  apply Qle_bool_iff in Hb.
  assert (E : Qle_bool (Qabs (lag SlotTime 1
                         (firstn 100 (cf_past (exec_all cx_decl (start cx_start) cx_steps)))))
                       (register_lag_bound cx_decl) = false) by reflexivity.
  rewrite E in Hb. discriminate Hb.
Qed.

(* Consequently the share bound without the sink term is refuted at either
   time base. *)
Theorem the_register_s_share_bound_is_refuted :
  ~ ShareBound ServedTime cx_decl /\ ~ ShareBound SlotTime cx_decl.
Proof.
  split; intros [ H _ ].
  - exact (the_register_s_lag_bound_is_refuted H).
  - exact (the_register_s_lag_bound_is_refuted_over_slot_time H).
Qed.

(* F2: one member, request 1, call bound 3, step 5, slot 12. Each slot
   serves 3 units, spends 5 in the step, and idles 4. Lag grows by 9 per
   slot under slot-time accounting and stays zero under served-time
   accounting. *)

Definition tail_decl : Decl := {|
  dc_count := 1;
  dc_weight := fun _ => 1;
  dc_request := fun _ => 1;
  dc_focus_weight := 1;
  dc_focus_request := 1;
  dc_call_interval := 1;
  dc_yield_bound := 2;
  dc_step := 5;
  dc_widths := cons 12 nil;
  dc_app := fun i => i;
  dc_machine := demo_rotation_swaps
|}.

Definition solo_start : DState :=
  {| ds_vtime := 0%Q; ds_focus := None; ds_member := fun _ => fields true true 0 1 |}.

Definition tail_run : Run :=
  {| run_member := 0; run_gaps := cons 3 nil; run_sink := Some 0; run_pending := true |}.

Definition tail_steps : list DStep :=
  cons (DSlot 12) (cons (DRun tail_run) (cons DIdle
  (cons (DSlot 12) (cons (DRun tail_run) (cons DIdle nil))))).

Example tail_is_admitted : decl_admits tail_decl = true := eq_refl.
Example tail_starts_fresh : fresh tail_decl solo_start = true := eq_refl.

Theorem tail_trace_conforms : Conforming tail_decl (start solo_start) tail_steps.
Proof.
  split; [ split; reflexivity | ].
  split.
  - split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. split; [ unfold call_bound; simpl; lia | split; [ reflexivity | lia ] ].
  - split; [ reflexivity | ].
    split; [ split; reflexivity | ].
    split.
    + split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
      simpl. split; [ unfold call_bound; simpl; lia | split; [ reflexivity | lia ] ].
    + split; [ reflexivity | exact I ].
Qed.

(* The stints are the two slots' served 3, step 5 and idle 4: 24 units of
   slot time, 6 of them served. *)
Example tail_lags :
  map st_len (cf_past (exec_all tail_decl (start solo_start) tail_steps)) = 3 :: 5 :: 4 :: 3 :: 5 :: 4 :: nil
  /\ Qeq_bool (lag SlotTime 0 (cf_past (exec_all tail_decl (start solo_start) tail_steps))) 18 = true
  /\ Qeq_bool (lag ServedTime 0 (cf_past (exec_all tail_decl (start solo_start) tail_steps))) 0 = true
  /\ Qeq_bool (register_lag_bound tail_decl) 4 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Theorem the_slot_time_reading_is_refuted :
  ~ LagBounded SlotTime tail_decl (register_lag_bound tail_decl).
Proof.
  intros H.
  pose proof (H solo_start tail_steps eq_refl tail_trace_conforms 0 eq_refl 100) as Hb.
  apply Qle_bool_iff in Hb.
  assert (E : Qle_bool (Qabs (lag SlotTime 0
                         (firstn 100 (cf_past (exec_all tail_decl (start solo_start) tail_steps)))))
                       (register_lag_bound tail_decl) = false) by reflexivity.
  rewrite E in Hb. discriminate Hb.
Qed.

(* F3: two weight-1 members request 10. Member 0 runs four call bounds plus
   its sink and moves ahead of virtual time; member 1 serves one unit then
   leaves with service owed. Without the leave adjustment (reading 5),
   member 0 remains ineligible and the core idles despite pending work. The
   adjustment restores eligibility and separates accounting lag from
   service lag. *)

Definition wc_decl : Decl := {|
  dc_count := 2;
  dc_weight := fun _ => 1;
  dc_request := fun _ => 10;
  dc_focus_weight := 1;
  dc_focus_request := 10;
  dc_call_interval := 1;
  dc_yield_bound := 2;
  dc_step := 5;
  dc_widths := cons 100 nil;
  dc_app := fun i => i;
  dc_machine := demo_rotation_swaps
|}.

Definition wc_start : DState :=
  {| ds_vtime := 0%Q; ds_focus := None; ds_member := fun _ => fields true true 0 10 |}.

Definition wc_first : Run :=
  {| run_member := 0; run_gaps := cons 3 (cons 3 (cons 3 (cons 3 nil)));
     run_sink := Some 2; run_pending := true |}.

Definition wc_second : Run :=
  {| run_member := 1; run_gaps := cons 1 nil; run_sink := None; run_pending := false |}.

Definition wc_steps : list DStep :=
  cons (DSlot 100) (cons (DRun wc_first) (cons (DRun wc_second)
  (cons DIdle (cons (DSlot 100) (cons DIdle nil))))).

Definition IdlesOnlyWithoutWork (d : Decl) : Prop :=
  forall (s0 : DState) (steps : list DStep),
    fresh d s0 = true -> Conforming d (start s0) steps ->
    forall j, competing d (cf_state (exec_all d (start s0) steps)) j = true ->
      boundary_ok d (cf_rem (exec_all d (start s0) steps)) = true ->
      select d (cf_state (exec_all d (start s0) steps)) <> None.

Definition wc_prefix : list DStep :=
  cons (DSlot 100) (cons (DRun wc_first) (cons (DRun wc_second) nil)).

Example wc_is_admitted : decl_admits wc_decl = true := eq_refl.
Example wc_starts_fresh : fresh wc_decl wc_start = true := eq_refl.

Theorem wc_trace_conforms : Conforming wc_decl (start wc_start) wc_steps.
Proof.
  split; [ split; reflexivity | ].
  split.
  - split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. unfold call_bound. simpl.
    split; [ lia | split; [ reflexivity | ] ].
    split; [ lia | split; [ reflexivity | ] ].
    split; [ lia | split; [ reflexivity | ] ].
    split; [ lia | split; [ reflexivity | lia ] ].
  - split.
    + split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
      simpl. unfold call_bound. simpl. split; [ lia | exact I ].
    + split; [ reflexivity | ].
      split; [ split; reflexivity | ].
      split; [ reflexivity | exact I ].
Qed.

Theorem wc_prefix_conforms : Conforming wc_decl (start wc_start) wc_prefix.
Proof.
  exact (conforming_app wc_decl (start wc_start) wc_prefix
           (cons DIdle (cons (DSlot 100) (cons DIdle nil))) wc_trace_conforms).
Qed.

Example wc_starves_member_0 :
  competing wc_decl (cf_state (exec_all wc_decl (start wc_start) wc_prefix)) 0 = true
  /\ boundary_ok wc_decl (cf_rem (exec_all wc_decl (start wc_start) wc_prefix)) = true
  /\ select wc_decl (cf_state (exec_all wc_decl (start wc_start) wc_prefix)) = None
  /\ select wc_decl (cf_state (exec_all wc_decl (start wc_start) wc_steps)) = None
  /\ Qle_bool (Qabs (lag ServedTime 0 (cf_past (exec_all wc_decl (start wc_start) wc_steps))))
       (register_lag_bound wc_decl) = true
  /\ Qle_bool (Qabs (lag ServedTime 1 (cf_past (exec_all wc_decl (start wc_start) wc_steps))))
       (register_lag_bound wc_decl) = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

Theorem a_leave_without_the_published_adjustment_is_not_work_conserving :
  ~ IdlesOnlyWithoutWork wc_decl.
Proof.
  intros H.
  destruct wc_starves_member_0 as [ Hc [ Hb [ Hs _ ] ] ].
  exact (H wc_start wc_prefix eq_refl wc_prefix_conforms 0 Hc Hb Hs).
Qed.

(* The published rule's accounting lag, and its leave: virtual time
   advanced by the leaving member's accounting lag over the weight that
   still competes. Named to exhibit F3 and not adopted: charge applies no
   such adjustment (reading 5). *)
Definition accounting_lag (d : Decl) (s : DState) (i : nat) : Q :=
  Qmult (qn (eff_weight d s i)) (Qminus (ds_vtime s) (pc_eligible (ds_member s i))).

Definition published_leave (d : Decl) (s : DState) (j : nat) : DState :=
  {| s with ds_vtime := Qplus (ds_vtime s) (Qdiv (accounting_lag d s j) (qn (total_weight d s))) |}.

(* At the leave, both lags agree for every member; after the published
   adjustment member 0 is selected at once, its accounting lag is 0, and
   its service lag is still -13/2. *)
Example the_published_leave_separates_accounting_from_service_lag :
  let c := exec_all wc_decl (start wc_start) wc_prefix in
  let s' := published_leave wc_decl (cf_state c) 1 in
  Qeq_bool (accounting_lag wc_decl (cf_state c) 0) (lag ServedTime 0 (cf_past c)) = true
  /\ Qeq_bool (accounting_lag wc_decl (cf_state c) 1) (lag ServedTime 1 (cf_past c)) = true
  /\ Qeq_bool (accounting_lag wc_decl (cf_state c) 1) (13 # 2) = true
  /\ select wc_decl (cf_state c) = None
  /\ select wc_decl s' = Some 0
  /\ Qeq_bool (accounting_lag wc_decl s' 0) 0 = true
  /\ Qeq_bool (lag ServedTime 0 (cf_past c)) (-13 # 2) = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl))))).

(* -------------------------------------------------------------------------
   The boundary rule's refutations: a kernel whose test is one call bound,
   a kernel with no test, and the backstop standing in for the checked
   sink. Each lets a conforming run end past the slot boundary.
   ------------------------------------------------------------------------- *)

Definition thin_boundary (d : Decl) (rem : nat) : bool := Nat.leb (call_bound d) rem.

Definition no_boundary (rem : nat) : bool := true.

Definition cut_decl : Decl := {|
  dc_count := 1;
  dc_weight := fun _ => 1;
  dc_request := fun _ => 10;
  dc_focus_weight := 1;
  dc_focus_request := 10;
  dc_call_interval := 1;
  dc_yield_bound := 2;
  dc_step := 5;
  dc_widths := cons 12 nil;
  dc_app := fun i => i;
  dc_machine := demo_rotation_swaps
|}.

Definition cut_start : DState :=
  {| ds_vtime := 0%Q; ds_focus := None; ds_member := fun _ => fields true true 0 10 |}.

Definition cut_sinking : Run :=
  {| run_member := 0; run_gaps := cons 3 nil; run_sink := Some 2; run_pending := true |}.

Definition cut_continuing : Run :=
  {| run_member := 0; run_gaps := cons 3 (cons 3 nil); run_sink := None; run_pending := true |}.

Definition cut_backstopped : Run :=
  {| run_member := 0; run_gaps := cons 3 nil; run_sink := Some 3; run_pending := true |}.

Theorem a_call_bound_test_cuts_a_member_mid_sink :
  RunConformsWith (thin_boundary cut_decl) (dc_yield_bound cut_decl) cut_decl cut_start 3 cut_sinking
  /\ run_service cut_sinking + dc_step cut_decl > 3
  /\ ~ NeverCuts (thin_boundary cut_decl) (dc_yield_bound cut_decl) cut_decl.
Proof.
  assert (Hr : RunConformsWith (thin_boundary cut_decl) (dc_yield_bound cut_decl)
                 cut_decl cut_start 3 cut_sinking).
  { split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. split; [ unfold call_bound; simpl; lia | split; [ reflexivity | lia ] ]. }
  split; [ exact Hr | split; [ simpl; lia | ] ].
  intros H. specialize (H cut_start 3 cut_sinking Hr). simpl in H. lia.
Qed.

Theorem dropping_the_boundary_rule_cuts_a_member :
  RunConformsWith no_boundary (dc_yield_bound cut_decl) cut_decl cut_start 3 cut_continuing
  /\ ~ NeverCuts no_boundary (dc_yield_bound cut_decl) cut_decl.
Proof.
  assert (Hr : RunConformsWith no_boundary (dc_yield_bound cut_decl)
                 cut_decl cut_start 3 cut_continuing).
  { split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. unfold call_bound. simpl.
    split; [ lia | split; [ reflexivity | split; [ lia | exact I ] ] ]. }
  split; [ exact Hr | ].
  intros H. specialize (H cut_start 3 cut_continuing Hr). simpl in H. lia.
Qed.

Theorem the_backstop_alone_cuts_a_member :
  RunConformsWith (boundary_ok cut_decl) (call_bound cut_decl) cut_decl cut_start 10 cut_backstopped
  /\ ~ NeverCuts (boundary_ok cut_decl) (call_bound cut_decl) cut_decl.
Proof.
  assert (Hr : RunConformsWith (boundary_ok cut_decl) (call_bound cut_decl)
                 cut_decl cut_start 10 cut_backstopped).
  { split; [ apply select_is_the_eevdf_choice; reflexivity | split; [ reflexivity | ] ].
    simpl. unfold call_bound. simpl. split; [ lia | split; [ reflexivity | lia ] ]. }
  split; [ exact Hr | ].
  intros H. specialize (H cut_start 10 cut_backstopped Hr). simpl in H. lia.
Qed.

(* The dispatch that reads outside state, refuted at F1's declaration. *)
Definition leak_calm : Global :=
  {| g_frame := env_frame 40; g_domain := cx_start; g_others := fun _ => 0 |}.

Definition leak_busy : Global :=
  {| g_frame := env_frame 40; g_domain := cx_start; g_others := fun _ => 1 |}.

Theorem a_dispatch_reading_another_label_is_refuted :
  leaky_choice cx_decl leak_calm = Some 1
  /\ leaky_choice cx_decl leak_busy = None
  /\ ~ ReadsOnlyItsLabel (leaky_choice cx_decl).
Proof.
  split; [ reflexivity | split; [ reflexivity | ] ].
  intros H. specialize (H leak_calm leak_busy eq_refl).
  assert (E : leaky_choice cx_decl leak_calm = Some 1) by reflexivity.
  assert (F : leaky_choice cx_decl leak_busy = None) by reflexivity.
  rewrite E, F in H. discriminate H.
Qed.

(* Admission refuses a domain slot narrower than the boundary's need and a
   step that does not carry the clear. *)
Example admission_refuses_a_narrow_slot_and_an_uncharged_clear :
  decl_admits {| dc_count := 1; dc_weight := fun _ => 1; dc_request := fun _ => 1;
                 dc_focus_weight := 1; dc_focus_request := 1; dc_call_interval := 1;
                 dc_yield_bound := 2; dc_step := 5; dc_widths := cons 9 nil;
                 dc_app := fun i => i; dc_machine := demo_rotation_swaps |} = false
  /\ decl_admits {| dc_count := 1; dc_weight := fun _ => 1; dc_request := fun _ => 1;
                    dc_focus_weight := 1; dc_focus_request := 1; dc_call_interval := 1;
                    dc_yield_bound := 2; dc_step := 4; dc_widths := cons 12 nil;
                    dc_app := fun i => i; dc_machine := demo_rotation_swaps |} = false :=
  conj eq_refl eq_refl.

(* =========================================================================
   S6. The yield-bound obligation (R-07-037h).
   ========================================================================= *)

Record Cfg : Type := {
  cfg_edge : nat -> nat -> bool;
  cfg_back : nat -> nat -> bool;
  cfg_recursive_entry : nat -> bool;
  cfg_poll : nat -> bool;
  cfg_yield : nat -> bool;       (* poll sites whose invocation is a real yield *)
  cfg_sink : nat -> bool;        (* blocks a switch-requested return enters     *)
  cfg_entry : nat;
  cfg_exit : nat -> bool;
  cfg_cost : nat -> nat
}.

Fixpoint chain (g : Cfg) (x : nat) (l : list nat) : bool :=
  match l with nil => true | cons y r => cfg_edge g x y && chain g y r end.

(* A reaction runs from the entry or a poll site through blocks that carry
   none, and ends either at the entry of the next poll site, whose block
   the next reaction counts, or at the end of an exit block, which it
   counts (reading 8). *)
Definition Reaction (g : Cfg) (from : nat) (inner : list nat) (to : nat) : Prop :=
  (Nat.eqb from (cfg_entry g) || cfg_poll g from) = true
  /\ all_of (fun v => negb (cfg_poll g v)) inner = true
  /\ chain g from (inner ++ cons to nil) = true
  /\ cfg_poll g to = true.

Definition ExitReaction (g : Cfg) (from : nat) (inner : list nat) : Prop :=
  (Nat.eqb from (cfg_entry g) || cfg_poll g from) = true
  /\ all_of (fun v => negb (cfg_poll g v)) inner = true
  /\ chain g from inner = true
  /\ cfg_exit g (last inner from) = true.

Definition reaction_cost (g : Cfg) (from : nat) (inner : list nat) : nat :=
  cfg_cost g from + sum_list (map (cfg_cost g) inner).

Definition PollsEveryBackEdge (g : Cfg) : Prop :=
  forall u v, cfg_back g u v = true -> cfg_poll g v = true.

Definition PollsEveryRecursiveEntry (g : Cfg) : Prop :=
  forall v, cfg_recursive_entry g v = true -> cfg_poll g v = true.

Definition ReactionsWithin (g : Cfg) (Y : nat) : Prop :=
  (forall from inner to, Reaction g from inner to -> reaction_cost g from inner <= Y)
  /\ (forall from inner, ExitReaction g from inner -> reaction_cost g from inner <= Y).

(* Every poll-free prefix from a switch-requested return must continue,
   cannot exit, and may reach only a real yield as its first poll. A finite
   bound on prefix length rules out infinite paths even at zero cost.
   ReactionsWithin bounds the cost of the containing reaction. *)
Definition SinkPath (g : Cfg) (v : nat) (inner : list nat) : Prop :=
  cfg_sink g v = true /\ cfg_poll g v = false /\ chain g v inner = true
  /\ all_of (fun u => negb (cfg_poll g u)) inner = true.

Definition SinkYieldsAt (g : Cfg) (v : nat) : Prop :=
  (cfg_poll g v = true -> cfg_yield g v = true)
  /\ (exists bound, forall inner, SinkPath g v inner ->
        cfg_exit g (last inner v) = false
        /\ length inner <= bound
        /\ (exists w, cfg_edge g (last inner v) w = true)
        /\ forall w, cfg_edge g (last inner v) w = true -> cfg_poll g w = true ->
                     cfg_yield g w = true).

Definition SinksYieldWithinOneReaction (g : Cfg) : Prop :=
  forall v, cfg_sink g v = true -> SinkYieldsAt g v.

(* Reaction costs alone can miss a prefix ending at a dangling block.
   Check every start and every edge target, including disconnected code. *)
Definition NoDeadEnds (g : Cfg) : Prop :=
  forall v, (v = cfg_entry g \/ cfg_poll g v = true \/ exists u, cfg_edge g u v = true) ->
            cfg_exit g v = false -> exists w, cfg_edge g v w = true.

Definition YieldBoundAdmits (g : Cfg) (Y : nat) : Prop :=
  PollsEveryBackEdge g /\ PollsEveryRecursiveEntry g /\ ReactionsWithin g Y
  /\ NoDeadEnds g /\ SinksYieldWithinOneReaction g.

Lemma sum_list_app : forall l r, sum_list (l ++ r) = sum_list l + sum_list r.
Proof.
  intros l r. induction l as [ | x l IH ]; [ reflexivity | ].
  simpl. rewrite IH. lia.
Qed.

Lemma chain_app : forall g x l r, chain g x (l ++ r) = true -> chain g x l = true.
Proof.
  intros g x l. revert x. induction l as [ | y l IH ]; intros x r H.
  - reflexivity.
  - simpl in H. apply andb_prop in H. destruct H as [ Hxy H ].
    simpl. apply andb_true_intro. split; [ exact Hxy | exact (IH y r H) ].
Qed.

(* Every poll-free path from any block within Y, whatever its ends: a
   sufficient condition the small graphs below are checked by. *)
Definition PathsWithin (g : Cfg) (Y : nat) : Prop :=
  forall from inner, chain g from inner = true ->
    all_of (fun v => negb (cfg_poll g v)) inner = true -> reaction_cost g from inner <= Y.

Lemma paths_within_reactions : forall g Y, PathsWithin g Y -> ReactionsWithin g Y.
Proof.
  intros g Y H. split.
  - intros from inner to [ _ [ Hi [ Hc _ ] ] ].
    exact (H from inner (chain_app g from inner _ Hc) Hi).
  - intros from inner [ _ [ Hi [ Hc _ ] ] ]. exact (H from inner Hc Hi).
Qed.

Lemma path_head : forall g from x rest,
  chain g from (cons x rest) = true ->
  all_of (fun v => negb (cfg_poll g v)) (cons x rest) = true ->
  cfg_edge g from x = true /\ cfg_poll g x = false.
Proof.
  intros g from x rest Hc Hi. simpl in Hc, Hi.
  apply andb_prop in Hc. destruct Hc as [ Hfx _ ].
  apply andb_prop in Hi. destruct Hi as [ Hx _ ].
  split; [ exact Hfx | apply negb_true_iff; exact Hx ].
Qed.

Lemma path_pair : forall g from x y rest,
  chain g from (cons x (cons y rest)) = true ->
  all_of (fun v => negb (cfg_poll g v)) (cons x (cons y rest)) = true ->
  cfg_edge g x y = true /\ cfg_poll g x = false /\ cfg_poll g y = false.
Proof.
  intros g from x y rest Hc Hi. simpl in Hc, Hi.
  apply andb_prop in Hc. destruct Hc as [ _ Hc ].
  apply andb_prop in Hc. destruct Hc as [ Hxy _ ].
  apply andb_prop in Hi. destruct Hi as [ Hx Hi ].
  apply andb_prop in Hi. destruct Hi as [ Hy _ ].
  split; [ exact Hxy | split; apply negb_true_iff; assumption ].
Qed.

(* A loop: entry 0, header 1 carrying a tentative poll site, body 2 and
   exit 3, and the header's switch-requested branch: sink 4, then a real
   yield at the poll site 5, resuming at the header. *)
Definition loop_edge (u v : nat) : bool :=
  match u, v with
  | 0, 1 => true | 1, 2 => true | 2, 1 => true | 1, 3 => true
  | 1, 4 => true | 4, 5 => true | 5, 1 => true
  | _, _ => false
  end.

Definition loop_back (u v : nat) : bool :=
  match u, v with 2, 1 => true | 5, 1 => true | _, _ => false end.

Definition loop_cost (v : nat) : nat :=
  match v with 0 => 2 | 1 => 1 | 2 => 5 | 4 => 2 | _ => 1 end.

Definition loop_cfg : Cfg := {|
  cfg_edge := loop_edge; cfg_back := loop_back; cfg_recursive_entry := fun _ => false;
  cfg_poll := fun v => Nat.eqb v 1 || Nat.eqb v 5; cfg_yield := fun v => Nat.eqb v 5;
  cfg_sink := fun v => Nat.eqb v 4; cfg_entry := 0; cfg_exit := fun v => Nat.eqb v 3;
  cfg_cost := loop_cost
|}.

(* The same loop with its poll sites removed. *)
Definition unpolled_cfg : Cfg := {|
  cfg_edge := loop_edge; cfg_back := loop_back; cfg_recursive_entry := fun _ => false;
  cfg_poll := fun _ => false; cfg_yield := fun _ => false; cfg_sink := fun _ => false;
  cfg_entry := 0; cfg_exit := fun v => Nat.eqb v 3; cfg_cost := loop_cost
|}.

Lemma loop_paths_within : PathsWithin loop_cfg 6.
Proof.
  intros from inner Hc Hi. unfold reaction_cost.
  destruct inner as [ | x [ | y rest ] ].
  - destruct from as [ | [ | [ | [ | [ | from ] ] ] ] ]; cbn; lia.
  - destruct (path_head _ _ _ _ Hc Hi) as [ Hfx Hx ].
    destruct from as [ | [ | [ | [ | [ | [ | from ] ] ] ] ] ];
      destruct x as [ | [ | [ | [ | [ | [ | x ] ] ] ] ] ];
      cbn in Hfx, Hx |- *; try discriminate Hfx; try discriminate Hx; lia.
  - destruct (path_pair _ _ _ _ _ Hc Hi) as [ Hxy [ Hx Hy ] ].
    destruct x as [ | [ | [ | [ | [ | [ | x ] ] ] ] ] ];
      destruct y as [ | [ | [ | [ | [ | [ | y ] ] ] ] ] ];
      cbn in Hxy, Hx, Hy; try discriminate Hxy; try discriminate Hx; discriminate Hy.
Qed.

Lemma loop_sinks_yield : SinksYieldWithinOneReaction loop_cfg.
Proof.
  intros v Hs. cbn in Hs. apply Nat.eqb_eq in Hs. subst v. split.
  - discriminate.
  - exists 0. intros inner [ _ [ _ [ Hc Hi ] ] ].
    destruct inner as [ | x rest ].
    + split; [ reflexivity | ]. split; [ reflexivity | ]. split; [ exists 5; reflexivity | ].
      intros w Hw Hp.
      destruct w as [ | [ | [ | [ | [ | [ | w ] ] ] ] ] ];
        cbn in Hw, Hp |- *; try discriminate Hw; try discriminate Hp; reflexivity.
    + exfalso. destruct (path_head _ _ _ _ Hc Hi) as [ Hx4 Hx ].
      destruct x as [ | [ | [ | [ | [ | [ | x ] ] ] ] ] ];
        cbn in Hx4, Hx; try discriminate Hx4; discriminate Hx.
Qed.

Lemma loop_has_no_dead_ends : NoDeadEnds loop_cfg.
Proof.
  intros v Hv Hexit.
  destruct v as [ | [ | [ | [ | [ | [ | v ] ] ] ] ] ].
  - exists 1. reflexivity.
  - exists 2. reflexivity.
  - exists 1. reflexivity.
  - discriminate Hexit.
  - exists 5. reflexivity.
  - exists 1. reflexivity.
  - destruct Hv as [E|[E|[u E]]]; try discriminate E.
    destruct u as [ | [ | [ | [ | [ | [ | u ] ] ] ] ] ]; discriminate E.
Qed.

Theorem the_polled_loop_is_admitted_at_its_longest_reaction :
  YieldBoundAdmits loop_cfg 6.
Proof.
  split; [ | split; [ | split ] ].
  - intros u v H.
    destruct u as [ | [ | [ | [ | [ | [ | u ] ] ] ] ] ]; destruct v as [ | [ | v ] ];
      cbn in H; try discriminate H; reflexivity.
  - intros v H. cbn in H. discriminate H.
  - apply paths_within_reactions. exact loop_paths_within.
  - exact (conj loop_has_no_dead_ends loop_sinks_yield).
Qed.

(* A reaction above the declared bound is refused. *)
Theorem a_reaction_above_the_bound_is_refused : ~ YieldBoundAdmits loop_cfg 5.
Proof.
  intros [ _ [ _ [ [ H _ ] _ ] ] ].
  assert (Hr : Reaction loop_cfg 1 (cons 2 nil) 1).
  { split; [ reflexivity | split; [ reflexivity | split; reflexivity ] ]. }
  specialize (H 1 (cons 2 nil) 1 Hr). unfold reaction_cost in H. cbn in H. lia.
Qed.

(* An exit block's cost is in the reaction that reaches it: entry 0 falls
   through to exit block 1, of cost 100, with no poll site, so that one
   reaction costs 101 and no smaller yield bound admits the graph. *)
Definition costly_exit_cfg : Cfg := {|
  cfg_edge := fun u v => Nat.eqb u 0 && Nat.eqb v 1;
  cfg_back := fun _ _ => false; cfg_recursive_entry := fun _ => false;
  cfg_poll := fun _ => false; cfg_yield := fun _ => false; cfg_sink := fun _ => false;
  cfg_entry := 0; cfg_exit := fun v => Nat.eqb v 1;
  cfg_cost := fun v => if Nat.eqb v 1 then 100 else 1
|}.

Theorem an_exit_block_s_cost_is_counted :
  ExitReaction costly_exit_cfg 0 (cons 1 nil)
  /\ reaction_cost costly_exit_cfg 0 (cons 1 nil) = 101
  /\ forall Y, Y < 101 -> ~ YieldBoundAdmits costly_exit_cfg Y.
Proof.
  assert (Hr : ExitReaction costly_exit_cfg 0 (cons 1 nil)).
  { split; [ reflexivity | split; [ reflexivity | split; reflexivity ] ]. }
  split; [ exact Hr | split; [ reflexivity | ] ].
  intros Y HY [ _ [ _ [ [ _ H ] _ ] ] ].
  specialize (H 0 (cons 1 nil) Hr). cbn in H. lia.
Qed.

(* The switch-requested branch looping back to the tentative poll site
   without yielding: every back-edge is polled and every reaction is
   within the loop's bound, so only the sink's obligation refuses it. *)
Definition unyielding_edge (u v : nat) : bool :=
  match u, v with
  | 0, 1 => true | 1, 2 => true | 2, 1 => true | 1, 3 => true
  | 1, 4 => true | 4, 1 => true
  | _, _ => false
  end.

Definition unyielding_back (u v : nat) : bool :=
  match u, v with 2, 1 => true | 4, 1 => true | _, _ => false end.

Definition unyielding_cfg : Cfg := {|
  cfg_edge := unyielding_edge; cfg_back := unyielding_back; cfg_recursive_entry := fun _ => false;
  cfg_poll := fun v => Nat.eqb v 1; cfg_yield := fun _ => false;
  cfg_sink := fun v => Nat.eqb v 4; cfg_entry := 0; cfg_exit := fun v => Nat.eqb v 3;
  cfg_cost := loop_cost
|}.

Lemma unyielding_paths_within : PathsWithin unyielding_cfg 6.
Proof.
  intros from inner Hc Hi. unfold reaction_cost.
  destruct inner as [ | x [ | y rest ] ].
  - destruct from as [ | [ | [ | [ | [ | from ] ] ] ] ]; cbn; lia.
  - destruct (path_head _ _ _ _ Hc Hi) as [ Hfx Hx ].
    destruct from as [ | [ | [ | [ | [ | [ | from ] ] ] ] ] ];
      destruct x as [ | [ | [ | [ | [ | [ | x ] ] ] ] ] ];
      cbn in Hfx, Hx |- *; try discriminate Hfx; try discriminate Hx; lia.
  - destruct (path_pair _ _ _ _ _ Hc Hi) as [ Hxy [ Hx Hy ] ].
    destruct x as [ | [ | [ | [ | [ | [ | x ] ] ] ] ] ];
      destruct y as [ | [ | [ | [ | [ | [ | y ] ] ] ] ] ];
      cbn in Hxy, Hx, Hy; try discriminate Hxy; try discriminate Hx; discriminate Hy.
Qed.

Theorem a_sink_that_does_not_yield_is_refused :
  PollsEveryBackEdge unyielding_cfg /\ PollsEveryRecursiveEntry unyielding_cfg
  /\ ReactionsWithin unyielding_cfg 6
  /\ ~ SinksYieldWithinOneReaction unyielding_cfg
  /\ ~ YieldBoundAdmits unyielding_cfg 6.
Proof.
  assert (Hn : ~ SinksYieldWithinOneReaction unyielding_cfg).
  { intros Hs. destruct (Hs 4 eq_refl) as [ _ [ bound H ] ].
    assert (Hp : SinkPath unyielding_cfg 4 nil).
    { split; [ reflexivity | split; [ reflexivity | split; reflexivity ] ]. }
    destruct (H nil Hp) as [ _ [ _ [ _ Hw ] ] ].
    specialize (Hw 1 eq_refl eq_refl). cbn in Hw. discriminate Hw. }
  split; [ | split; [ | split; [ | split ] ] ].
  - intros u v H.
    destruct u as [ | [ | [ | [ | [ | u ] ] ] ] ]; destruct v as [ | [ | v ] ];
      cbn in H; try discriminate H; reflexivity.
  - intros v H. cbn in H. discriminate H.
  - apply paths_within_reactions. exact unyielding_paths_within.
  - exact Hn.
  - intros [ _ [ _ [ _ [ _ H ] ] ] ]. exact (Hn H).
Qed.

Definition dead_end_sink : Cfg :=
  {| unyielding_cfg with
     cfg_edge := fun u v => negb (Nat.eqb u 4) && unyielding_edge u v;
     cfg_back := fun u v => Nat.eqb u 2 && Nat.eqb v 1 |}.

Example a_sink_without_a_successor_is_refused :
  ~ SinksYieldWithinOneReaction dead_end_sink.
Proof.
  intro Hs.
  destruct (Hs 4 eq_refl) as [ _ [ bound H ] ].
  destruct (H nil ltac:(repeat split; reflexivity)) as [ _ [ _ [ [ w Hw ] _ ] ] ].
  discriminate Hw.
Qed.

Example one_yielding_branch_cannot_hide_a_dead_end :
  let g := {| loop_cfg with
              cfg_edge := fun u v => loop_edge u v || (Nat.eqb u 4 && Nat.eqb v 6) |} in
  cfg_edge g 4 5 = true /\ cfg_yield g 5 = true /\ ~ SinksYieldWithinOneReaction g.
Proof.
  split; [ reflexivity | ]. split; [ reflexivity | ]. intro Hs.
  destruct (Hs 4 eq_refl) as [ _ [ bound H ] ].
  destruct (H (cons 6 nil) ltac:(repeat split; reflexivity)) as [ _ [ _ [ [ w Hw ] _ ] ] ].
  discriminate Hw.
Qed.

Example an_ordinary_dead_end_is_refused :
  forall Y, ~ YieldBoundAdmits {| dead_end_sink with cfg_sink := fun _ => false |} Y.
Proof.
  intros Y [ _ [ _ [ _ [ H _ ] ] ] ].
  destruct (H 4 (or_intror (or_intror (ex_intro _ 1 eq_refl))) eq_refl) as [ w Hw ].
  discriminate Hw.
Qed.

Definition spinning_sink : Cfg :=
  {| dead_end_sink with
     cfg_edge := fun u v => if Nat.eqb u 4 then Nat.eqb v 4 else unyielding_edge u v |}.

Example an_unmarked_poll_free_cycle_cannot_trap_a_sink :
  forall Y, ~ YieldBoundAdmits spinning_sink Y.
Proof.
  intros Y [ _ [ _ [ _ [ _ Hs ] ] ] ].
  destruct (Hs 4 eq_refl) as [ _ [ bound H ] ].
  assert (Hpath : forall n, SinkPath spinning_sink 4 (repeat 4 n)).
  { induction n as [|n IH]; [ repeat split; reflexivity | ].
    destruct IH as [ _ [ _ [ Hc Hi ] ] ]. repeat split; assumption. }
  destruct (H _ (Hpath (S bound))) as [ _ [ Hle _ ] ].
  rewrite repeat_length in Hle. lia.
Qed.

Fixpoint pump (k : nat) : list nat :=
  match k with 0 => nil | S j => cons 2 (cons 1 (pump j)) end.

Lemma pump_chain : forall k, chain unpolled_cfg 1 (pump k ++ cons 3 nil) = true.
Proof. intros k. induction k as [ | j IH ]; [ reflexivity | simpl; exact IH ]. Qed.

Lemma pump_cost : forall k, sum_list (map (cfg_cost unpolled_cfg) (pump k)) = 6 * k.
Proof.
  intros k. induction k as [ | j IH ]; [ reflexivity | ].
  change (sum_list (map (cfg_cost unpolled_cfg) (pump (S j))))
    with (5 + (1 + sum_list (map (cfg_cost unpolled_cfg) (pump j)))).
  rewrite IH. lia.
Qed.

(* A back-edge without a poll site is refused, and at every bound: the loop
   pumps a reaction to the exit past any yield bound whatever. *)
Theorem an_unpolled_back_edge_admits_no_yield_bound :
  ~ PollsEveryBackEdge unpolled_cfg /\ forall Y, ~ ReactionsWithin unpolled_cfg Y.
Proof.
  split.
  - intros H. specialize (H 2 1 eq_refl). discriminate H.
  - intros Y [ _ H ].
    assert (Hr : ExitReaction unpolled_cfg 0 (cons 1 (pump Y ++ cons 3 nil))).
    { split; [ reflexivity | split; [ | split ] ].
      - apply all_of_const. intros v. reflexivity.
      - simpl. exact (pump_chain Y).
      - change (cons 1 (pump Y ++ cons 3 nil)) with (cons 1 (pump Y) ++ cons 3 nil).
        rewrite last_last. reflexivity. }
    specialize (H 0 _ Hr).
    unfold reaction_cost in H.
    change (2 + (1 + sum_list (map (cfg_cost unpolled_cfg) (pump Y ++ cons 3 nil))) <= Y) in H.
    rewrite map_app, sum_list_app, pump_cost in H. lia.
Qed.

(* R-07-037h's counter: a poll site invokes (iii) once the cost since the
   last invocation reaches the call interval. The gaps between invocations
   of an execution whose every reaction is within the yield bound are within
   the call bound, which is why the call bound is the interval plus one
   yield bound. *)
Fixpoint invocation_gaps (interval acc : nat) (reactions : list nat) : list nat :=
  match reactions with
  | nil => nil
  | cons r rest =>
      if Nat.leb interval (acc + r)
      then cons (acc + r) (invocation_gaps interval 0 rest)
      else invocation_gaps interval (acc + r) rest
  end.

Lemma invocation_gaps_bounded : forall I Y reactions acc,
  acc <= I -> all_of (fun r => Nat.leb r Y) reactions = true ->
  forall g, In g (invocation_gaps I acc reactions) -> g <= I + Y.
Proof.
  intros I Y reactions. induction reactions as [ | r rest IH ]; intros acc Hacc Hall g Hg.
  - destruct Hg.
  - simpl in Hall. apply andb_prop in Hall. destruct Hall as [ Hr Hrest ].
    apply Nat.leb_le in Hr. simpl in Hg.
    destruct (Nat.leb I (acc + r)) eqn:E.
    + destruct Hg as [ Hg | Hg ].
      * subst g. lia.
      * apply (IH 0); [ lia | exact Hrest | exact Hg ].
    + apply Nat.leb_gt in E. apply (IH (acc + r)); [ lia | exact Hrest | exact Hg ].
Qed.

(*| discharges: R-07-037h |*)
Theorem the_counter_bounds_every_path_between_invocations :
  forall (d : Decl) reactions,
    all_of (fun r => Nat.leb r (dc_yield_bound d)) reactions = true ->
    forall g, In g (invocation_gaps (dc_call_interval d) 0 reactions) -> g <= call_bound d.
Proof.
  intros d reactions Hall g Hg. unfold call_bound.
  exact (invocation_gaps_bounded _ _ reactions 0 (Nat.le_0_l _) Hall g Hg).
Qed.

(* A counter compiled at twice the interval admits a longer path. *)
Example a_miscompiled_counter_exceeds_the_call_bound :
  mem_nat 5 (invocation_gaps 4 0 (cons 2 (cons 1 (cons 2 nil)))) = true
  /\ Nat.ltb (2 + 2) 5 = true := conj eq_refl eq_refl.

(* The counter at a declaration: a call interval of 4 and a yield bound of
   2, so a call bound of 6. Reactions of 2, 1 and 2 accumulate to an
   invocation after 5, inside the bound the theorem gives. *)
Definition counter_decl : Decl := {|
  dc_count := 1;
  dc_weight := fun _ => 1;
  dc_request := fun _ => 10;
  dc_focus_weight := 1;
  dc_focus_request := 10;
  dc_call_interval := 4;
  dc_yield_bound := 2;
  dc_step := 5;
  dc_widths := cons 20 nil;
  dc_app := fun i => i;
  dc_machine := demo_rotation_swaps
|}.

Example the_counter_at_a_declaration :
  all_of (fun r => Nat.leb r (dc_yield_bound counter_decl)) (2 :: 1 :: 2 :: 2 :: 1 :: 2 :: nil) = true
  /\ invocation_gaps (dc_call_interval counter_decl) 0 (2 :: 1 :: 2 :: 2 :: 1 :: 2 :: nil) = 5 :: 5 :: nil
  /\ call_bound counter_decl = 6
  /\ decl_admits counter_decl = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   S7. The pool service's four guarantees (R-08-047b, R-08-006, R-08-007a,
   R-15-007c, R-15-007k).
   ========================================================================= *)

Record SizeClass : Type := { sc_length : nat; sc_align : nat }.

(* R-15-007k's table obligation: the class's length and its alignment are
   whole multiples of the granule R-15-007c fixes for that length, so a
   class-aligned base narrows exactly with no runtime rounding. *)
Definition class_exact (c : SizeClass) : bool :=
  let g := representable_granule (sc_length c) in
  Nat.ltb 0 (sc_length c) && Nat.ltb 0 (sc_align c)
  && Nat.eqb (sc_length c mod g) 0 && Nat.eqb (sc_align c mod g) 0.

Record Cap : Type := { cap_base : nat; cap_length : nat; cap_store : bool }.

(* The observable history (reading 9): a grant hands a holder a chunk of a
   class at a base with a capability; a release returns one; a member's
   store writes a byte; the service zeroes a range; R-08-006's barrier
   completes; a sweep pass begins and ends. *)
Inductive AllocEvent : Type :=
| Grant (holder cls base : nat) (cap : Cap)
| Release (base cls : nat)
| Write (addr value : nat)
| Zero (base len : nat)
| BarrierDone
| SweepBegin
| SweepEnd.

(* Where grants are drawn from: a domain's pool, or one member's chunk. *)
Record Arena : Type := {
  ar_base : nat;
  ar_span : nat;
  ar_classes : list SizeClass;
  ar_initial : nat -> nat
}.

Definition class_len (a : Arena) (cls : nat) : nat :=
  if nth_error (ar_classes a) cls is Some c then sc_length c else 0.

Definition overlaps (b1 l1 b2 l2 : nat) : bool := Nat.ltb b1 (b2 + l2) && Nat.ltb b2 (b1 + l1).

Definition is_release_of (b : nat) (e : option AllocEvent) : bool :=
  if e is Some (Release b' _) then Nat.eqb b b' else false.

Definition released_between (h : list AllocEvent) (b p q : nat) : bool :=
  any_of (fun k => Nat.ltb p k && Nat.ltb k q && is_release_of b (nth_error h k)) (upto q).

(* (i) Chunks live at the same time are disjoint. *)
Definition disjoint_at (a : Arena) (h : list AllocEvent) (q : nat) : bool :=
  if nth_error h q is Some (Grant _ c2 b2 _)
  then all_of (fun p => if nth_error h p is Some (Grant _ c1 b1 _)
                        then released_between h b1 p q
                             || negb (overlaps b1 (class_len a c1) b2 (class_len a c2))
                        else true) (upto q)
  else true.

Definition LiveChunksDisjoint (a : Arena) (h : list AllocEvent) : Prop :=
  forall q, Nat.ltb q (length h) = true -> disjoint_at a h q = true.

(* (ii) A chunk's capability is bounded exactly to it, at a class of the
   table, aligned to the class, inside the arena. *)
Definition grant_exact (a : Arena) (e : AllocEvent) : bool :=
  if e is Grant _ cls b k
  then (if nth_error (ar_classes a) cls is Some c
        then class_exact c && Nat.eqb (b mod sc_align c) 0
             && Nat.eqb (cap_base k) b && Nat.eqb (cap_length k) (sc_length c)
             && Nat.leb (ar_base a) b && Nat.leb (b + sc_length c) (ar_base a + ar_span a)
        else false)
  else true.

Definition exact_at (a : Arena) (h : list AllocEvent) (q : nat) : bool :=
  if nth_error h q is Some e then grant_exact a e else true.

Definition BoundedExactly (a : Arena) (h : list AllocEvent) : Prop :=
  forall q, Nat.ltb q (length h) = true -> exact_at a h q = true.

(* (iii) A chunk is zeroed before it is handed out. *)
Definition apply_event (m : nat -> nat) (e : AllocEvent) : nat -> nat :=
  match e with
  | Write addr v => fun x => if Nat.eqb x addr then v else m x
  | Zero b l => fun x => if Nat.leb b x && Nat.ltb x (b + l) then 0 else m x
  | _ => m
  end.

Definition memory_before (a : Arena) (h : list AllocEvent) (q : nat) : nat -> nat :=
  fold_left apply_event (firstn q h) (ar_initial a).

Definition zeroed_at (a : Arena) (h : list AllocEvent) (q : nat) : bool :=
  if nth_error h q is Some (Grant _ c b _)
  then all_of (fun off => Nat.eqb (memory_before a h q (b + off)) 0) (upto (class_len a c))
  else true.

Definition ZeroedAtHandoff (a : Arena) (h : list AllocEvent) : Prop :=
  forall q, Nat.ltb q (length h) = true -> zeroed_at a h q = true.

(* (iv) A released chunk's bytes return to service only after R-08-006's
   barrier and a whole sweep pass begun after that barrier (R-08-007a). *)
Definition is_barrier (e : option AllocEvent) : bool :=
  if e is Some BarrierDone then true else false.
Definition is_sweep_begin (e : option AllocEvent) : bool :=
  if e is Some SweepBegin then true else false.
Definition is_sweep_end (e : option AllocEvent) : bool :=
  if e is Some SweepEnd then true else false.

Definition begun_between (h : list AllocEvent) (sp ep : nat) : bool :=
  any_of (fun k => Nat.ltb sp k && Nat.ltb k ep && is_sweep_begin (nth_error h k)) (upto ep).

Definition gate_passed (h : list AllocEvent) (p q : nat) : bool :=
  any_of (fun bp => Nat.ltb p bp && is_barrier (nth_error h bp) &&
    any_of (fun sp => Nat.ltb bp sp && is_sweep_begin (nth_error h sp) &&
      any_of (fun ep => Nat.ltb sp ep && is_sweep_end (nth_error h ep)
                        && negb (begun_between h sp ep)) (upto q))
      (upto q)) (upto q).

Definition reuse_ok_at (a : Arena) (h : list AllocEvent) (q : nat) : bool :=
  if nth_error h q is Some (Grant _ c2 b2 _)
  then all_of (fun p => if nth_error h p is Some (Release b1 c1)
                        then negb (overlaps b1 (class_len a c1) b2 (class_len a c2))
                             || gate_passed h p q
                        else true) (upto q)
  else true.

Definition ReusedOnlyAfterTheSweep (a : Arena) (h : list AllocEvent) : Prop :=
  forall q, Nat.ltb q (length h) = true -> reuse_ok_at a h q = true.

Definition PoolGuarantees (a : Arena) (h : list AllocEvent) : Prop :=
  LiveChunksDisjoint a h /\ BoundedExactly a h /\ ZeroedAtHandoff a h
  /\ ReusedOnlyAfterTheSweep a h.

(* What each guarantee says about bytes, capabilities and positions. *)

(*| discharges: R-08-047b |*)
Theorem live_chunks_share_no_byte :
  forall a h, LiveChunksDisjoint a h ->
  forall p q w1 c1 b1 k1 w2 c2 b2 k2 x,
    p < q -> q < length h ->
    nth_error h p = Some (Grant w1 c1 b1 k1) -> nth_error h q = Some (Grant w2 c2 b2 k2) ->
    released_between h b1 p q = false ->
    ~ (b1 <= x < b1 + class_len a c1 /\ b2 <= x < b2 + class_len a c2).
Proof.
  intros a h H p q w1 c1 b1 k1 w2 c2 b2 k2 x Hpq Hq Ep Eq Hrel [ Hx1 Hx2 ].
  assert (Hql : Nat.ltb q (length h) = true) by (apply Nat.ltb_lt; exact Hq).
  pose proof (H q Hql) as Hd. unfold disjoint_at in Hd. rewrite Eq in Hd.
  assert (Hpl : Nat.ltb p q = true) by (apply Nat.ltb_lt; exact Hpq).
  pose proof (all_of_upto _ q p Hd Hpl) as Hp. simpl in Hp. rewrite Ep in Hp.
  rewrite Hrel in Hp. simpl in Hp. apply negb_true_iff in Hp.
  unfold overlaps in Hp. apply andb_false_iff in Hp.
  destruct Hp as [ Hp | Hp ]; apply Nat.ltb_ge in Hp; lia.
Qed.

(*| discharges: R-08-047b, R-15-007k |*)
Theorem an_exact_grant_needs_no_rounding :
  forall a w cls b k, grant_exact a (Grant w cls b k) = true ->
    exists c, nth_error (ar_classes a) cls = Some c
      /\ cap_base k = b /\ cap_length k = sc_length c
      /\ b mod representable_granule (sc_length c) = 0
      /\ sc_length c mod representable_granule (sc_length c) = 0.
Proof.
  intros a w cls b k H. unfold grant_exact in H.
  destruct (nth_error (ar_classes a) cls) as [ c | ] eqn:E; [ | discriminate H ].
  exists c. split; [ reflexivity | ].
  apply andb_prop in H. destruct H as [ H _ ].
  apply andb_prop in H. destruct H as [ H _ ].
  apply andb_prop in H. destruct H as [ H Hlen ].
  apply andb_prop in H. destruct H as [ H Hbase ].
  apply andb_prop in H. destruct H as [ Hc Hal ].
  unfold class_exact in Hc. cbv zeta in Hc.
  apply andb_prop in Hc. destruct Hc as [ Hc Hag ].
  apply andb_prop in Hc. destruct Hc as [ _ Hlg ].
  apply Nat.eqb_eq in Hal. apply Nat.eqb_eq in Hbase. apply Nat.eqb_eq in Hlen.
  apply Nat.eqb_eq in Hag. apply Nat.eqb_eq in Hlg.
  split; [ exact Hbase | split; [ exact Hlen | split ] ].
  - exact (mod_through_a_multiple b (sc_align c) _ Hal Hag).
  - exact Hlg.
Qed.

(*| discharges: R-08-047b |*)
Theorem every_byte_is_zero_at_handoff :
  forall a h, ZeroedAtHandoff a h ->
  forall q w c b k x, q < length h -> nth_error h q = Some (Grant w c b k) ->
    b <= x < b + class_len a c -> memory_before a h q x = 0.
Proof.
  intros a h H q w c b k x Hq Eq Hx.
  assert (Hql : Nat.ltb q (length h) = true) by (apply Nat.ltb_lt; exact Hq).
  pose proof (H q Hql) as Hz. unfold zeroed_at in Hz. rewrite Eq in Hz.
  assert (Ho : Nat.ltb (x - b) (class_len a c) = true) by (apply Nat.ltb_lt; lia).
  pose proof (all_of_upto _ _ (x - b) Hz Ho) as Hb. simpl in Hb.
  apply Nat.eqb_eq in Hb. replace (b + (x - b)) with x in Hb by lia. exact Hb.
Qed.

(*| discharges: R-08-047b, R-08-007a |*)
Theorem a_passed_gate_is_a_barrier_then_a_whole_sweep_begun_after_it :
  forall h p q, gate_passed h p q = true ->
    exists bp sp ep, p < bp /\ bp < sp /\ sp < ep /\ ep < q
      /\ nth_error h bp = Some BarrierDone
      /\ nth_error h sp = Some SweepBegin
      /\ nth_error h ep = Some SweepEnd
      /\ begun_between h sp ep = false.
Proof.
  intros h p q H.
  destruct (any_of_in _ _ _ H) as [ bp [ Hbp Hb ] ].
  apply andb_prop in Hb. destruct Hb as [ Hb Hs ]. apply andb_prop in Hb.
  destruct Hb as [ Hpb Hbar ].
  destruct (any_of_in _ _ _ Hs) as [ sp [ Hsp Hs2 ] ].
  apply andb_prop in Hs2. destruct Hs2 as [ Hs2 He ]. apply andb_prop in Hs2.
  destruct Hs2 as [ Hbs Hbeg ].
  destruct (any_of_in _ _ _ He) as [ ep [ Hep He2 ] ].
  apply andb_prop in He2. destruct He2 as [ He2 Hnb ]. apply andb_prop in He2.
  destruct He2 as [ Hse Hend ].
  exists bp, sp, ep.
  apply Nat.ltb_lt in Hpb. apply Nat.ltb_lt in Hbs. apply Nat.ltb_lt in Hse.
  apply upto_in in Hep.
  split; [ exact Hpb | split; [ exact Hbs | split; [ exact Hse | split; [ exact Hep | ] ] ] ].
  unfold is_barrier in Hbar. unfold is_sweep_begin in Hbeg. unfold is_sweep_end in Hend.
  split; [ destruct (nth_error h bp) as [ [ ] | ]; try discriminate Hbar; reflexivity | ].
  split; [ destruct (nth_error h sp) as [ [ ] | ]; try discriminate Hbeg; reflexivity | ].
  split; [ destruct (nth_error h ep) as [ [ ] | ]; try discriminate Hend; reflexivity | ].
  apply negb_true_iff. exact Hnb.
Qed.

(* A pool extent of 1024 bytes at 1024 with two classes, bytes before the
   history set to 9 so that the zeroing is what zeroes them. *)
Definition pool_arena : Arena := {|
  ar_base := 1024; ar_span := 1024;
  ar_classes := cons {| sc_length := 64; sc_align := 64 |}
                 (cons {| sc_length := 256; sc_align := 256 |} nil);
  ar_initial := fun _ => 9
|}.

Definition chunk_cap (b l : nat) : Cap := {| cap_base := b; cap_length := l; cap_store := true |}.

(* Member 1 takes a chunk, member 2 the next, member 1 writes and releases,
   the barrier completes, a sweep runs, the service zeroes the chunk and
   hands it to member 2. *)
Definition good_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 64)
  :: Zero 1088 64 :: Grant 2 0 1088 (chunk_cap 1088 64)
  :: Write 1028 7 :: Release 1024 0
  :: BarrierDone :: SweepBegin :: SweepEnd
  :: Zero 1024 64 :: Grant 2 0 1024 (chunk_cap 1024 64) :: nil.

(* Each guarantee is a property at every position of the history; at a
   concrete history it is decided by computing the check at every position
   below its length. *)
Ltac by_check :=
  let q := fresh "q" in let Hq := fresh "Hq" in
  intros q Hq; refine (all_of_upto _ _ q _ Hq); reflexivity.

Theorem the_pool_history_keeps_all_four_guarantees : PoolGuarantees pool_arena good_history.
Proof.
  split; [ | split; [ | split ] ]; by_check.
Qed.

(* (c) Two live chunks sharing a byte: member 2 is handed member 1's live
   chunk. Its capability is exact, the bytes are zeroed and nothing was
   released, so the other three guarantees hold. *)
Definition shared_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 64)
  :: Zero 1024 64 :: Grant 2 0 1024 (chunk_cap 1024 64) :: nil.

Theorem two_live_chunks_sharing_a_byte_are_refuted :
  ~ LiveChunksDisjoint pool_arena shared_history
  /\ BoundedExactly pool_arena shared_history
  /\ ZeroedAtHandoff pool_arena shared_history
  /\ ReusedOnlyAfterTheSweep pool_arena shared_history.
Proof.
  split; [ | split; [ | split ]; by_check ].
  intros H. specialize (H 3 eq_refl). discriminate H.
Qed.

(* (d) A chunk wider than its allocation: the first grant's capability
   covers twice its class. *)
Definition wide_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 128)
  :: Zero 1088 64 :: Grant 2 0 1088 (chunk_cap 1088 64)
  :: Write 1028 7 :: Release 1024 0
  :: BarrierDone :: SweepBegin :: SweepEnd
  :: Zero 1024 64 :: Grant 2 0 1024 (chunk_cap 1024 64) :: nil.

Theorem a_chunk_wider_than_its_allocation_is_refuted :
  LiveChunksDisjoint pool_arena wide_history
  /\ ~ BoundedExactly pool_arena wide_history
  /\ ZeroedAtHandoff pool_arena wide_history
  /\ ReusedOnlyAfterTheSweep pool_arena wide_history.
Proof.
  split; [ by_check | split; [ | split; by_check ] ].
  intros H. specialize (H 1 eq_refl). discriminate H.
Qed.

(* (e) A chunk handed out unzeroed: the reuse skips the zeroing, so member
   2 receives member 1's byte. *)
Definition unzeroed_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 64)
  :: Zero 1088 64 :: Grant 2 0 1088 (chunk_cap 1088 64)
  :: Write 1028 7 :: Release 1024 0
  :: BarrierDone :: SweepBegin :: SweepEnd
  :: Grant 2 0 1024 (chunk_cap 1024 64) :: nil.

Theorem a_chunk_handed_out_unzeroed_is_refuted :
  LiveChunksDisjoint pool_arena unzeroed_history
  /\ BoundedExactly pool_arena unzeroed_history
  /\ ~ ZeroedAtHandoff pool_arena unzeroed_history
  /\ ReusedOnlyAfterTheSweep pool_arena unzeroed_history
  /\ memory_before pool_arena unzeroed_history 9 1028 = 7.
Proof.
  split; [ by_check | split; [ by_check | split ] ].
  - intros H. specialize (H 9 eq_refl). discriminate H.
  - split; [ by_check | reflexivity ].
Qed.

(* (f) A chunk reused ahead of the sweep: the grant precedes the sweep's
   end. *)
Definition early_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 64)
  :: Zero 1088 64 :: Grant 2 0 1088 (chunk_cap 1088 64)
  :: Write 1028 7 :: Release 1024 0
  :: BarrierDone :: SweepBegin
  :: Zero 1024 64 :: Grant 2 0 1024 (chunk_cap 1024 64) :: SweepEnd :: nil.

Theorem a_chunk_reused_ahead_of_the_sweep_is_refuted :
  LiveChunksDisjoint pool_arena early_history
  /\ BoundedExactly pool_arena early_history
  /\ ZeroedAtHandoff pool_arena early_history
  /\ ~ ReusedOnlyAfterTheSweep pool_arena early_history.
Proof.
  split; [ by_check | split; [ by_check | split ] ].
  - by_check.
  - intros H. specialize (H 9 eq_refl). discriminate H.
Qed.

(* And the order R-08-007a names: a sweep begun before the barrier does not
   count, even when it ends after it. *)
Definition presweep_history : list AllocEvent :=
  Zero 1024 64 :: Grant 1 0 1024 (chunk_cap 1024 64)
  :: Zero 1088 64 :: Grant 2 0 1088 (chunk_cap 1088 64)
  :: Write 1028 7 :: Release 1024 0
  :: SweepBegin :: BarrierDone :: SweepEnd
  :: Zero 1024 64 :: Grant 2 0 1024 (chunk_cap 1024 64) :: nil.

Theorem a_sweep_begun_before_the_barrier_is_refuted :
  LiveChunksDisjoint pool_arena presweep_history
  /\ BoundedExactly pool_arena presweep_history
  /\ ZeroedAtHandoff pool_arena presweep_history
  /\ ~ ReusedOnlyAfterTheSweep pool_arena presweep_history.
Proof.
  split; [ by_check | split; [ by_check | split ] ].
  - by_check.
  - intros H. specialize (H 10 eq_refl). discriminate H.
Qed.

(* R-15-007k's refusal at the table: a class whose length is off its own
   granule, and one whose alignment is. *)
Example the_table_refuses_classes_that_would_round :
  representable_granule 129 = 2
  /\ class_exact {| sc_length := 129; sc_align := 2 |} = false
  /\ class_exact {| sc_length := 256; sc_align := 2 |} = false
  /\ class_exact {| sc_length := 256; sc_align := 256 |} = true :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   S8. The heap library's narrowing (R-08-047b's third acceptance).
   ========================================================================= *)

(* One level down, a member's own chunk is the arena and each allocation a
   grant: every returned capability is narrowed exactly to its allocation
   at a class of the same composition-fixed table, live allocations are
   disjoint, and reuse inside the chunk meets the same gate. *)
Definition HeapNarrows (a : Arena) (h : list AllocEvent) : Prop :=
  BoundedExactly a h /\ LiveChunksDisjoint a h /\ ReusedOnlyAfterTheSweep a h.

Definition chunk_arena : Arena := {|
  ar_base := 2048; ar_span := 256;
  ar_classes := cons {| sc_length := 16; sc_align := 16 |}
                 (cons {| sc_length := 32; sc_align := 32 |} nil);
  ar_initial := fun _ => 0
|}.

Definition heap_history : list AllocEvent :=
  Grant 1 0 2048 (chunk_cap 2048 16) :: Grant 1 1 2080 (chunk_cap 2080 32)
  :: Release 2048 0 :: BarrierDone :: SweepBegin :: SweepEnd
  :: Grant 1 0 2048 (chunk_cap 2048 16) :: nil.

Theorem the_heap_history_narrows_every_allocation : HeapNarrows chunk_arena heap_history.
Proof. split; [ | split ]; by_check. Qed.

(* An allocator returning a capability wider than its allocation, one
   handing application code the chunk-wide capability, and one drawing an
   allocation from outside the table. *)
Definition wider_allocation : list AllocEvent :=
  Grant 1 0 2048 (chunk_cap 2048 32) :: nil.

Definition chunk_wide_allocation : list AllocEvent :=
  Grant 1 0 2048 (chunk_cap 2048 256) :: nil.

Definition untabled_allocation : list AllocEvent :=
  Grant 1 5 2048 (chunk_cap 2048 16) :: nil.

Theorem every_non_narrowing_allocator_is_refuted :
  ~ HeapNarrows chunk_arena wider_allocation
  /\ ~ HeapNarrows chunk_arena chunk_wide_allocation
  /\ ~ HeapNarrows chunk_arena untabled_allocation.
Proof.
  split; [ | split ]; intros [ H _ ]; specialize (H 0 eq_refl); discriminate H.
Qed.

(* =========================================================================
   S9. Capability confinement (R-08-047c, R-12-007).
   ========================================================================= *)

Inductive EdgeKind : Type :=
| RingEdge
| RegisterEndpoint (cap_slot tagged : bool)
| SharedWindow (store_cap : bool)
| SentryInto
| DeviceWindow.

(* Reading 10. *)
Definition carries (k : EdgeKind) : bool :=
  match k with
  | RingEdge => false
  | RegisterEndpoint slot tagged => slot || tagged
  | SharedWindow store => store
  | SentryInto => true
  | DeviceWindow => true
  end.

Record Edge : Type := { e_from : nat; e_to : nat; e_kind : EdgeKind }.

(* The composed distribution around one domain: which partitions are its
   members, the declared edges, each listed in the direction a capability
   can travel along it (reading 10), and the pool extent. *)
Record Distribution : Type := {
  cd_in_domain : nat -> bool;
  cd_edges : list Edge;
  cd_pool_base : nat;
  cd_pool_span : nat
}.

Definition pool_derived (cd : Distribution) (k : Cap) : bool :=
  Nat.leb (cd_pool_base cd) (cap_base k) && Nat.ltb (cap_base k) (cd_pool_base cd + cd_pool_span cd).

Definition leaves (cd : Distribution) (e : Edge) : bool :=
  cd_in_domain cd (e_from e) && negb (cd_in_domain cd (e_to e)).

(* R-08-047c, decided against the composition: no edge leaving the domain
   can carry a capability. Edges into it are unconstrained here: the
   authority they bring in is not pool-derived, and its revocation is
   R-08-047c's second acceptance's. *)
Definition edges_confine (cd : Distribution) : bool :=
  all_of (fun e => negb (leaves cd e && carries (e_kind e))) (cd_edges cd).

Definition Holdings : Type := list (nat * Cap).

Definition PoolConfined (cd : Distribution) (hs : Holdings) : Prop :=
  forall h k, In (h, k) hs -> pool_derived cd k = true -> cd_in_domain cd h = true.

(* A capability copied along a declared edge that can carry one. *)
Inductive Transfer (cd : Distribution) : Holdings -> Holdings -> Prop :=
| transfer_along : forall hs e k,
    In e (cd_edges cd) -> carries (e_kind e) = true -> In (e_from e, k) hs ->
    Transfer cd hs (cons (e_to e, k) hs).

Inductive Reach (cd : Distribution) : Holdings -> Holdings -> Prop :=
| reach_here : forall hs, Reach cd hs hs
| reach_step : forall hs hs' hs'', Transfer cd hs hs' -> Reach cd hs' hs'' -> Reach cd hs hs''.

(*| discharges: R-08-047c |*)
Theorem confinement_survives_every_transfer :
  forall cd hs hs', edges_confine cd = true -> PoolConfined cd hs -> Reach cd hs hs' ->
    PoolConfined cd hs'.
Proof.
  intros cd hs hs' Hok Hc Hr. induction Hr as [ hs | hs hs' hs'' Ht Hr IH ].
  - exact Hc.
  - apply IH. destruct Ht as [ hs e k He Hcarry Hin ].
    intros h k' Hin' Hpool. destruct Hin' as [ Heq | Hin' ].
    + injection Heq as Hh Hk. subst h. subst k'.
      pose proof (Hc (e_from e) k Hin Hpool) as Hfrom.
      pose proof (all_of_in _ _ _ _ Hok He) as Hedge. simpl in Hedge.
      rewrite Hcarry in Hedge. rewrite andb_true_r in Hedge.
      apply negb_true_iff in Hedge. unfold leaves in Hedge. rewrite Hfrom in Hedge.
      destruct (cd_in_domain cd (e_to e)); [ reflexivity | discriminate Hedge ].
    + exact (Hc h k' Hin' Hpool).
Qed.

(* So every holder a revocation sweep over the pool must reach is a member,
   and the sweep runs over the domain's own footprint. *)
Theorem the_pool_s_holders_are_the_domain_s_footprint :
  forall cd hs0 hs, edges_confine cd = true -> PoolConfined cd hs0 -> Reach cd hs0 hs ->
    forall h k, In (h, k) hs -> pool_derived cd k = true -> cd_in_domain cd h = true.
Proof.
  intros cd hs0 hs Hok Hc Hr. exact (confinement_survives_every_transfer cd hs0 hs Hok Hc Hr).
Qed.

(* Partitions 0 (the pool service), 1 and 2 are the domain; 9 is a
   fixed-tier server. The pool service holds the root; member 1 a chunk.
   The sealed distribution's edges out of the domain carry nothing; its
   last edge brings capabilities in, which R-08-047c permits. *)
Definition pool_root : Cap := chunk_cap 1024 1024.
Definition member_chunk : Cap := chunk_cap 1024 64.

Definition initial_holdings : Holdings := cons (0, pool_root) (cons (1, member_chunk) nil).

Definition sealed_distribution : Distribution := {|
  cd_in_domain := fun p => Nat.ltb p 3;
  cd_edges := {| e_from := 1; e_to := 9; e_kind := RingEdge |}
              :: {| e_from := 1; e_to := 9; e_kind := RegisterEndpoint false false |}
              :: {| e_from := 9; e_to := 1; e_kind := SharedWindow false |}
              :: {| e_from := 1; e_to := 9; e_kind := SharedWindow false |}
              :: {| e_from := 1; e_to := 2; e_kind := RegisterEndpoint true true |}
              :: {| e_from := 9; e_to := 1; e_kind := RegisterEndpoint true true |} :: nil;
  cd_pool_base := 1024; cd_pool_span := 1024
|}.

Theorem the_sealed_distribution_confines_the_pool :
  edges_confine sealed_distribution = true
  /\ PoolConfined sealed_distribution initial_holdings
  /\ Reach sealed_distribution initial_holdings (cons (2, member_chunk) initial_holdings)
  /\ PoolConfined sealed_distribution (cons (2, member_chunk) initial_holdings).
Proof.
  assert (Hc : PoolConfined sealed_distribution initial_holdings).
  { intros h k Hin _. destruct Hin as [ Hin | [ Hin | [] ] ];
      injection Hin as Hh _; subst h; reflexivity. }
  assert (Hr : Reach sealed_distribution initial_holdings (cons (2, member_chunk) initial_holdings)).
  { apply (reach_step _ _ (cons (2, member_chunk) initial_holdings)); [ | apply reach_here ].
    apply (transfer_along sealed_distribution initial_holdings
             {| e_from := 1; e_to := 2; e_kind := RegisterEndpoint true true |} member_chunk).
    - simpl. right. right. right. right. left. reflexivity.
    - reflexivity.
    - simpl. right. left. reflexivity. }
  split; [ reflexivity | split; [ exact Hc | split; [ exact Hr | ] ] ].
  exact (confinement_survives_every_transfer sealed_distribution _ _ eq_refl Hc Hr).
Qed.

(* (g) A pool capability held outside the domain: an endpoint with a
   capability slot to the fixed-tier server, and, separately, an inbound
   surface carrying capability-store permission, listed from the member
   that can store into it (reading 10). *)
Definition slotted_distribution : Distribution := {|
  cd_in_domain := fun p => Nat.ltb p 3;
  cd_edges := {| e_from := 1; e_to := 9; e_kind := RegisterEndpoint true false |} :: nil;
  cd_pool_base := 1024; cd_pool_span := 1024
|}.

Definition storable_surface : Distribution := {|
  cd_in_domain := fun p => Nat.ltb p 3;
  cd_edges := {| e_from := 1; e_to := 9; e_kind := SharedWindow true |} :: nil;
  cd_pool_base := 1024; cd_pool_span := 1024
|}.

Theorem a_pool_capability_held_outside_the_domain_is_refuted :
  edges_confine slotted_distribution = false
  /\ PoolConfined slotted_distribution initial_holdings
  /\ Reach slotted_distribution initial_holdings (cons (9, member_chunk) initial_holdings)
  /\ ~ PoolConfined slotted_distribution (cons (9, member_chunk) initial_holdings)
  /\ edges_confine storable_surface = false
  /\ Reach storable_surface initial_holdings (cons (9, member_chunk) initial_holdings)
  /\ ~ PoolConfined storable_surface (cons (9, member_chunk) initial_holdings).
Proof.
  assert (Hc : PoolConfined slotted_distribution initial_holdings).
  { intros h k Hin _. destruct Hin as [ Hin | [ Hin | [] ] ];
      injection Hin as Hh _; subst h; reflexivity. }
  assert (Hr1 : Reach slotted_distribution initial_holdings (cons (9, member_chunk) initial_holdings)).
  { apply (reach_step _ _ (cons (9, member_chunk) initial_holdings)); [ | apply reach_here ].
    apply (transfer_along slotted_distribution initial_holdings
             {| e_from := 1; e_to := 9; e_kind := RegisterEndpoint true false |} member_chunk).
    - left. reflexivity.
    - reflexivity.
    - right. left. reflexivity. }
  assert (Hr2 : Reach storable_surface initial_holdings (cons (9, member_chunk) initial_holdings)).
  { apply (reach_step _ _ (cons (9, member_chunk) initial_holdings)); [ | apply reach_here ].
    apply (transfer_along storable_surface initial_holdings
             {| e_from := 1; e_to := 9; e_kind := SharedWindow true |} member_chunk).
    - left. reflexivity.
    - reflexivity.
    - right. left. reflexivity. }
  split; [ reflexivity | split; [ exact Hc | split; [ exact Hr1 | split ] ] ].
  - intros H. specialize (H 9 member_chunk (or_introl eq_refl) eq_refl). discriminate H.
  - split; [ reflexivity | split; [ exact Hr2 | ] ].
    intros H. specialize (H 9 member_chunk (or_introl eq_refl) eq_refl). discriminate H.
Qed.

(* =========================================================================
   The envelope's refutations and its admitted instance.
   ========================================================================= *)

Definition plain_manifest (app label : nat) : Manifest := {|
  mf_app := app; mf_label := label; mf_labels_served := 1; mf_owes_deadline := false;
  mf_holds_secret := false; mf_device_authority := false; mf_kind := None
|}.

Definition demo_domain : Domain := {|
  dom_label := 3;
  dom_members := cons 0 (cons 1 nil);
  dom_manifest := fun m => plain_manifest m 3;
  dom_cores := cons 0 nil;
  dom_dormant := fun m c => Nat.ltb m 2 && Nat.eqb c 0;
  dom_extent := fun c => if c is FirstClass then (0, 1024) else (1024, 2048)
|}.

Theorem the_demo_envelope_is_admitted :
  envelope_admits demo_domain = true
  /\ EveryMemberCarriesTheLabel demo_domain /\ NoMemberIsFixedTier demo_domain.
Proof.
  assert (H : envelope_admits demo_domain = true) by reflexivity.
  split; [ exact H | exact (an_admitted_envelope_has_one_label_and_no_fixed_tier_member _ H) ].
Qed.

(* A second label inside one domain. *)
Definition two_label_domain : Domain := {|
  dom_label := 3;
  dom_members := cons 0 (cons 1 nil);
  dom_manifest := fun m => plain_manifest m (if Nat.eqb m 1 then 4 else 3);
  dom_cores := cons 0 nil;
  dom_dormant := fun m c => Nat.ltb m 2 && Nat.eqb c 0;
  dom_extent := fun c => if c is FirstClass then (0, 1024) else (1024, 2048)
|}.

(* A member holding device authority, which R-07-037f keeps fixed-tier. *)
Definition driver_domain : Domain := {|
  dom_label := 3;
  dom_members := cons 0 (cons 1 nil);
  dom_manifest := fun m =>
    {| mf_app := m; mf_label := 3; mf_labels_served := 1; mf_owes_deadline := false;
       mf_holds_secret := false; mf_device_authority := Nat.eqb m 1; mf_kind := None |};
  dom_cores := cons 0 nil;
  dom_dormant := fun m c => Nat.ltb m 2 && Nat.eqb c 0;
  dom_extent := fun c => if c is FirstClass then (0, 1024) else (1024, 2048)
|}.

(* Both classes over one extent. *)
Definition shared_extent_domain : Domain := {|
  dom_label := 3;
  dom_members := cons 0 (cons 1 nil);
  dom_manifest := fun m => plain_manifest m 3;
  dom_cores := cons 0 nil;
  dom_dormant := fun m c => Nat.ltb m 2 && Nat.eqb c 0;
  dom_extent := fun _ => (0, 1024)
|}.

Theorem the_envelope_refuses_what_r_07_037e_names :
  envelope_admits two_label_domain = false
  /\ ~ EveryMemberCarriesTheLabel two_label_domain
  /\ envelope_admits driver_domain = false
  /\ ~ NoMemberIsFixedTier driver_domain
  /\ envelope_admits shared_extent_domain = false.
Proof.
  split; [ reflexivity | split; [ | split; [ reflexivity | split; [ | reflexivity ] ] ] ].
  - intros H. specialize (H 1 (or_intror (or_introl eq_refl))). discriminate H.
  - intros H. specialize (H 1 (or_intror (or_introl eq_refl))). discriminate H.
Qed.

(* A launch that creates: it activates any identity it is asked for,
   including one the composition never enumerated. *)
Definition creating_launch (m core : nat) : bool := true.

Theorem a_launch_that_creates_is_refuted :
  ~ ActivatesOnlyPlaced demo_domain creating_launch.
Proof.
  intros H. destruct (H 5 0 eq_refl) as [ Hin _ ].
  destruct Hin as [ Hin | [ Hin | [] ] ]; discriminate Hin.
Qed.

(* The specification's launch at the demonstration envelope: a placed
   member launches on the domain's core, and an unenumerated identity or a
   core outside the envelope does not. *)
Example a_placed_member_launches :
  launch_ok demo_domain 0 0 = true /\ launch_ok demo_domain 1 0 = true
  /\ launch_ok demo_domain 5 0 = false /\ launch_ok demo_domain 0 1 = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* F1's declaration enumerates the demonstration envelope, whose two
   members belong to different applications, so the step between them is
   the clearing one, and it is inhabited. *)
Theorem the_demo_members_step_across_applications :
  decl_enumerates demo_domain cx_decl = true
  /\ mf_app (dom_manifest demo_domain 0) <> mf_app (dom_manifest demo_domain 1)
  /\ dc_app cx_decl 0 <> dc_app cx_decl 1
  /\ step_between cx_decl 0 1 demo_succ demo_succ (canonical_post demo_rotation_swaps demo_succ)
  /\ RestoresNameableCsrs (dc_machine cx_decl) (step_between cx_decl 0 1)
  /\ constants_paid (dc_machine cx_decl) (performs_between cx_decl 0 1) = 5.
Proof.
  assert (Hd : dc_app cx_decl 0 <> dc_app cx_decl 1) by (cbn; discriminate).
  split; [ reflexivity | split; [ cbn; discriminate | split; [ exact Hd | split ] ] ].
  - exact (a_cross_application_step_is_satisfiable demo_rotation_swaps demo_succ demo_succ).
  - split; [ exact (a_step_between_applications_clears_the_zeroize_class cx_decl 0 1 Hd) | ].
    reflexivity.
Qed.

(* R-05-166 inhabitation witnesses for local records. Imported records are
   witnessed in their defining modules. *)

Definition witness_Manifest : Manifest := plain_manifest 0 3.
Definition witness_Domain : Domain := demo_domain.
Definition witness_PcFields : PcFields := fields true true 0 1.
Definition witness_DState : DState := cx_start.
Definition witness_Decl : Decl := cx_decl.
Definition witness_Global : Global := leak_calm.
Definition witness_Run : Run := cx_light.
Definition witness_Stint : Stint := idle_stint cx_decl cx_start 4.
Definition witness_Config : Config := start cx_start.
Definition witness_Cfg : Cfg := loop_cfg.
Definition witness_SizeClass : SizeClass := {| sc_length := 64; sc_align := 64 |}.
Definition witness_Cap : Cap := member_chunk.
Definition witness_Arena : Arena := pool_arena.
Definition witness_Edge : Edge := {| e_from := 1; e_to := 9; e_kind := RingEdge |}.
Definition witness_Distribution : Distribution := sealed_distribution.

(* R-05-163: `run.py proofs` audits the complete native inventory. *)
