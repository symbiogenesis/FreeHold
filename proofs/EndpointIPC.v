(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   EndpointIPC.v

   Specification model of endpoint/notification IPC and the kernel object
   inventory:
   - Five-invocation ABI surface grouped into four categories under a dozen
     entries (R-07-031, R-07-031a, R-07-031b), three object classes beside
     two non-object tables with reply-by-badge and no reply object (R-07-027,
     R-07-027a, R-07-028, R-15-007, R-15-007n).
   - Synchronous rendezvous-or-refusal endpoints with explicit capability
     transfer, no runtime minting, no kernel-held wait queues, and no
     submission-queue opcode surface (R-04-008, R-07-021, R-07-029,
     R-07-029a, R-07-030, R-07-035, R-07-037a, R-07-042, R-08-004c,
     R-08-004d, R-08-008, R-11-006, R-11-010, R-17-030x, R-18-034).
   - Memory-mapped interrupt-send stores and interrupt-receive loads with a
     coalescible notification hint and arm-recheck-sleep ordering (R-07-039,
     R-08-032, R-12-096).
   - Intra-slot rotation, pending-bit swap vs. static partition, and in-domain
     residue (R-07-037b, R-07-037c, R-07-037d, R-07-044, R-11-023, R-11-024,
     R-11-026, R-15-220; see [PartitionContext.v](PartitionContext.v) and
     [CyclicExecutive.v](CyclicExecutive.v)).

   Parameterized composition choices (gaps a..j): (a) badge bit width; (b)
   refusal cause enumeration; (c) per-invocation refusal arm and cost; (d)
   ABI numbering assignment; (e) re-offer count and spacing; (f) notification
   word granularity; (g) endpoint readiness granularity; (h) demo composition
   magnitudes; (i) trap carrier for schedule transitions; (j) per-class
   create/derive/revoke subset.

   All composition parameters are `Machine` fields (R-05-163, R-05-164), with
   concrete witnesses and generated refutation families (R-05-165, R-05-166).
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-04-008 R-05-163 R-05-164 R-05-165 R-05-166 R-07-021 R-07-027 R-07-027a
      R-07-028 R-07-029 R-07-029a R-07-030 R-07-031 R-07-031a R-07-031b R-07-035 R-07-037a
      R-07-037b R-07-037c R-07-037d R-07-039 R-07-042 R-07-044 R-08-004c R-08-004d R-08-008
      R-08-032 R-11-006 R-11-010 R-11-023 R-11-024 R-11-026 R-12-096 R-15-007 R-15-007n R-15-220
      R-17-030x R-18-034
   SHA256: bdbd83131211abe1f3680ec6bdb75117af43d062f4cbfebdf1964a5a6e204e9c
   (*| END derived |*)
   ========================================================================= *)

(* -------------------------------------------------------------------------
   Shared collection implementations and compatibility lemmas live in
   ProofSupport. Numeric and domain-specific helpers remain local.
   ------------------------------------------------------------------------- *)

Require ProofSupport.

Definition all_of {A : Type} (p : A -> bool) (l : list A) : bool := @ProofSupport.all_of A p l.

Definition any_of {A : Type} (p : A -> bool) (l : list A) : bool := @ProofSupport.any_of A p l.

Definition count_of {A : Type} (l : list A) : nat := @ProofSupport.count_of A l.

Definition map_over {A B : Type} (f : A -> B) (l : list A) : list B := @ProofSupport.map_over A B f l.

Definition filter_of {A : Type} (p : A -> bool) (l : list A) : list A := @ProofSupport.filter_of A p l.

Definition head_or {A : Type} (l : list A) (d : A) : A :=
  match l with nil => d | cons x _ => x end.

(* 0 through n-1, in that order: the index set the generators below range
   over. *)
Definition upto (n : nat) : list nat := @ProofSupport.upto n.

Definition before_last (n : nat) : nat := @ProofSupport.before_last n.

(* Implication as a boolean, written out rather than taken from a library
   for the reason above. *)
Definition only_if (a b : bool) : bool := @ProofSupport.only_if a b.

(* Agreement of two booleans, which is what a pointwise equality of two
   bit maps is checked with below. *)
Definition same_bool (a b : bool) : bool := if a then b else negb b.

(* Halving, parity and bit extraction, which is how a boolean enumeration
   over a finite set is indexed by a number rather than authored. *)
Fixpoint halve (n : nat) : nat :=
  match n with 0 => 0 | S 0 => 0 | S (S k) => S (halve k) end.

Fixpoint oddb (n : nat) : bool :=
  match n with 0 => false | S 0 => true | S (S k) => oddb k end.

Fixpoint bit_at (i : nat) (n : nat) : bool :=
  match i with 0 => oddb n | S k => bit_at k (halve n) end.

(* The size of a bit space of a declared width. The badge's width is gap a,
   so this is stated of an arbitrary width and instantiated nowhere. *)
Fixpoint two_pow (n : nat) : nat :=
  match n with 0 => 1 | S k => two_pow k + two_pow k end.

Lemma andb_split : forall a b : bool, andb a b = true -> a = true /\ b = true.
Proof. exact ProofSupport.andb_split. Qed.

Lemma andb_join : forall a b : bool, a = true -> b = true -> andb a b = true.
Proof. exact ProofSupport.andb_join. Qed.

Lemma only_if_elim :
  forall a b : bool, only_if a b = true -> a = true -> b = true.
Proof. exact ProofSupport.only_if_elim. Qed.

Lemma nat_eqb_refl : forall n : nat, Nat.eqb n n = true.
Proof. exact ProofSupport.nat_eqb_refl. Qed.

Lemma nat_eqb_true : forall a b : nat, Nat.eqb a b = true -> a = b.
Proof. exact ProofSupport.nat_eqb_true. Qed.

Lemma nat_leb_refl : forall n : nat, Nat.leb n n = true.
Proof. exact ProofSupport.nat_leb_refl. Qed.

Lemma nat_leb_succ : forall n : nat, Nat.leb n (S n) = true.
Proof. exact ProofSupport.nat_leb_succ. Qed.

Lemma all_of_app :
  forall (A : Type) (p : A -> bool) (l r : list A),
    all_of p (app l r) = true -> all_of p l = true /\ all_of p r = true.
Proof. exact ProofSupport.all_of_app. Qed.

Lemma all_of_app_intro :
  forall (A : Type) (p : A -> bool) (l r : list A),
    all_of p l = true -> all_of p r = true -> all_of p (app l r) = true.
Proof. exact ProofSupport.all_of_app_join. Qed.

Lemma all_of_map :
  forall (A B : Type) (p : B -> bool) (f : A -> B) (l : list A),
    all_of (fun x => p (f x)) l = true -> all_of p (map_over f l) = true.
Proof.
  intros A B p f l H. unfold all_of, map_over. rewrite (ProofSupport.all_of_map A B p f l). exact H.
Qed.

Lemma count_of_app :
  forall (A : Type) (l r : list A),
    count_of (app l r) = Nat.add (count_of l) (count_of r).
Proof. exact ProofSupport.count_of_app. Qed.

Lemma count_of_map :
  forall (A B : Type) (f : A -> B) (l : list A),
    count_of (map_over f l) = count_of l.
Proof. exact ProofSupport.count_of_map. Qed.

Lemma leb_split : forall v k : nat, Nat.leb v k = true -> Nat.ltb v k = true \/ v = k.
Proof. exact ProofSupport.nat_leb_split. Qed.

Lemma all_of_upto :
  forall (p : nat -> bool) (n v : nat),
    all_of p (upto n) = true -> Nat.ltb v n = true -> p v = true.
Proof. exact ProofSupport.all_of_upto. Qed.

(* The helpers' own floors, so that the day one of them stops deciding is
   the day it says so. Each is a base case no other check below reaches. *)
Example the_empty_conjunction_holds : all_of (fun _ : nat => false) nil = true := eq_refl.

Example the_empty_disjunction_fails : any_of (fun _ : nat => true) nil = false := eq_refl.

Example nothing_has_length_zero : count_of (nil : list nat) = 0 := eq_refl.

Example the_head_of_nothing_is_the_fallback : head_or (nil : list nat) 7 = 7 := eq_refl.

Example before_last_of_nothing : before_last 0 = 0 := eq_refl.

Example the_index_set_of_three : upto 3 = cons 0 (cons 1 (cons 2 nil)) := eq_refl.

Example only_if_is_implication :
  cons (only_if true true) (cons (only_if true false)
  (cons (only_if false true) (cons (only_if false false) nil)))
  = cons true (cons false (cons true (cons true nil))) := eq_refl.

Example same_bool_is_agreement :
  cons (same_bool true true) (cons (same_bool true false)
  (cons (same_bool false true) (cons (same_bool false false) nil)))
  = cons true (cons false (cons false (cons true nil))) := eq_refl.

Example halving_and_parity :
  map_over halve (upto 8) = cons 0 (cons 0 (cons 1 (cons 1 (cons 2 (cons 2
    (cons 3 (cons 3 nil)))))))
  /\ map_over oddb (upto 8) = cons false (cons true (cons false (cons true
    (cons false (cons true (cons false (cons true nil))))))) :=
  conj eq_refl eq_refl.

Example the_bits_of_a_mask :
  map_over (fun i => bit_at i 13) (upto 4)
  = cons true (cons false (cons true (cons true nil)))
  /\ map_over (fun i => bit_at i 0) (upto 4)
  = cons false (cons false (cons false (cons false nil))) :=
  conj eq_refl eq_refl.

Example the_powers_of_two :
  map_over two_pow (upto 6)
  = cons 1 (cons 2 (cons 4 (cons 8 (cons 16 (cons 32 nil))))) := eq_refl.

(* =========================================================================
   The closed enumerations, and only these. Each is closed because the
   register itself closes it: a further inductive here would be this file
   inventing an enumeration where the register leaves a composition, which
   is exactly the line a statement artifact does not cross.
   ========================================================================= *)

(* R-07-031b's five invocations, in that entry's own order (i) to (v). Each
   is an act a principal requests by trapping in with an ABI number the
   frozen surface assigns. *)
Inductive Invocation : Type :=
| Send                         (* R-07-029, refusing under R-07-029a       *)
| Receive                      (* R-07-029, refusing under R-07-029a       *)
| PollSiteYield                (* R-07-037b's rotation-advancing yield     *)
| GrantRedeem                  (* R-08-004c's unseal for the call's length *)
| Revoke.                      (* R-08-008's principal-requested trigger   *)

(* R-07-031a's four ABI groups, in that entry's own order. The notification
   group is one of the four and is empty, which is R-07-031b's result and
   not an omission (reading 4). *)
Inductive AbiGroup : Type :=
| EndpointGroup
| NotificationGroup
| PartitionContextGroup
| RevocationGroup.

(* What a design could name inside this kernel. The first three are
   R-07-027a's object classes, the next two are the tables that entry
   places beside them and calls not objects, and the last is the class the
   same entry refuses: it is here so that a construction spending it can be
   exhibited and refused rather than being merely unwritten (reading 7). *)
Inductive Nameable : Type :=
| NEndpoint
| NNotification
| NPartitionContext
| NGrantTable                  (* R-08-004d, outside the restored classes *)
| NScheduleTable               (* R-11-024's rung change swaps it         *)
| NReplyObject.                (* R-07-027a: no reply object survives     *)

(* The three acts a capability-designated object could be subject to, which
   is the sentence R-07-027a makes of the two tables: no capability names
   either and neither is created, derived or revoked. *)
Inductive Lifecycle : Type := LCreate | LDerive | LRevoke.

(* Every act this file distinguishes, whether or not the ABI numbers it.
   The five numbered ones come first and in R-07-031b's order, so the
   filter below and the map over the invocation list are the same list.
   The rest are named by the entries that exclude them. *)
Inductive Act : Type :=
| ASend
| AReceive
| AYield
| AGrantRedeem
| ARevoke
| ANotifySignal                (* R-08-032: a store to an interrupt file  *)
| ANotifyReceive               (* R-07-039: ordinary loads at poll sites  *)
| AGrantMint                   (* R-08-004c: composition-time, not a request *)
| AFocusRebind                 (* R-11-023: the kernel enacts, at a frame *)
| ARungSelect                  (* R-11-024: likewise                      *)
| ASuspend                     (* R-11-026: likewise                      *)
| ASynchronousException        (* R-07-021: a kernel entry, not an invocation *)
| ARetype                      (* R-07-031a MUST NOT                      *)
| ACapSpaceOp                  (* R-07-031a MUST NOT                      *)
| ADerivationTreeOp            (* R-07-031a MUST NOT                      *)
| ASubmissionQueueOpcode       (* R-07-030 MUST NOT                       *)
| AReplyInvocation.            (* R-07-027a's fifth ABI group, not taken  *)

Definition all_invocations : list Invocation :=
  cons Send (cons Receive (cons PollSiteYield (cons GrantRedeem
  (cons Revoke nil)))).

Definition all_groups : list AbiGroup :=
  cons EndpointGroup (cons NotificationGroup (cons PartitionContextGroup
  (cons RevocationGroup nil))).

Definition all_nameable : list Nameable :=
  cons NEndpoint (cons NNotification (cons NPartitionContext
  (cons NGrantTable (cons NScheduleTable (cons NReplyObject nil))))).

Definition all_lifecycles : list Lifecycle :=
  cons LCreate (cons LDerive (cons LRevoke nil)).

(* Written as three segments joined rather than as one seventeen-deep
   nesting: the first is the numbered five in R-07-031b's order, the second
   is what the register excludes for a reason of its own, and the third is
   what a MUST NOT deletes. *)
Definition numbered_acts : list Act :=
  cons ASend (cons AReceive (cons AYield (cons AGrantRedeem
  (cons ARevoke nil)))).

Definition unnumbered_acts : list Act :=
  cons ANotifySignal (cons ANotifyReceive (cons AGrantMint
  (cons AFocusRebind (cons ARungSelect (cons ASuspend
  (cons ASynchronousException nil)))))).

Definition deleted_acts : list Act :=
  cons ARetype (cons ACapSpaceOp (cons ADerivationTreeOp
  (cons ASubmissionQueueOpcode (cons AReplyInvocation nil)))).

Definition all_acts : list Act :=
  app numbered_acts (app unnumbered_acts deleted_acts).

(* The counts the register closes, checked by conversion rather than
   claimed. The day an entry admits a sixth invocation or a fourth object
   class is the day one of them stops holding. *)
Example there_are_five_invocations : count_of all_invocations = 5 := eq_refl.

Example there_are_four_abi_groups : count_of all_groups = 4 := eq_refl.

(* R-07-031's *under a dozen*, with the margin that bound is for. *)
Example five_sits_under_a_dozen_with_margin :
  Nat.ltb (count_of all_invocations) 12 = true := eq_refl.

Definition inv_eqb (i j : Invocation) : bool :=
  match i, j with
  | Send, Send => true
  | Receive, Receive => true
  | PollSiteYield, PollSiteYield => true
  | GrantRedeem, GrantRedeem => true
  | Revoke, Revoke => true
  | _, _ => false
  end.

Lemma inv_eqb_refl : forall i : Invocation, inv_eqb i i = true.
Proof. intros i. destruct i; reflexivity. Qed.

Lemma inv_eqb_true : forall i j : Invocation, inv_eqb i j = true -> i = j.
Proof.
  intros i j H. destruct i, j; try discriminate H; reflexivity.
Qed.

Definition group_eqb (a b : AbiGroup) : bool :=
  match a, b with
  | EndpointGroup, EndpointGroup => true
  | NotificationGroup, NotificationGroup => true
  | PartitionContextGroup, PartitionContextGroup => true
  | RevocationGroup, RevocationGroup => true
  | _, _ => false
  end.

Definition nameable_eqb (a b : Nameable) : bool :=
  match a, b with
  | NEndpoint, NEndpoint => true
  | NNotification, NNotification => true
  | NPartitionContext, NPartitionContext => true
  | NGrantTable, NGrantTable => true
  | NScheduleTable, NScheduleTable => true
  | NReplyObject, NReplyObject => true
  | _, _ => false
  end.

Definition lifecycle_eqb (a b : Lifecycle) : bool :=
  match a, b with
  | LCreate, LCreate => true
  | LDerive, LDerive => true
  | LRevoke, LRevoke => true
  | _, _ => false
  end.

Definition act_eqb (a b : Act) : bool :=
  match a, b with
  | ASend, ASend => true
  | AReceive, AReceive => true
  | AYield, AYield => true
  | AGrantRedeem, AGrantRedeem => true
  | ARevoke, ARevoke => true
  | ANotifySignal, ANotifySignal => true
  | ANotifyReceive, ANotifyReceive => true
  | AGrantMint, AGrantMint => true
  | AFocusRebind, AFocusRebind => true
  | ARungSelect, ARungSelect => true
  | ASuspend, ASuspend => true
  | ASynchronousException, ASynchronousException => true
  | ARetype, ARetype => true
  | ACapSpaceOp, ACapSpaceOp => true
  | ADerivationTreeOp, ADerivationTreeOp => true
  | ASubmissionQueueOpcode, ASubmissionQueueOpcode => true
  | AReplyInvocation, AReplyInvocation => true
  | _, _ => false
  end.

(* Each equality is reflexive on its own carrier and separates every other
   pair, checked as two conversions apiece: the first reads the diagonal
   and the second reads everything off it. All five are here rather than the
   four the obligations below happen to read, because a diagonal no statement
   reads is a constructor whose case can be turned false with nothing
   noticing, which is what a seeded population reports as a survivor. *)
Example the_five_equalities_are_reflexive :
  all_of (fun i => inv_eqb i i) all_invocations = true
  /\ all_of (fun g => group_eqb g g) all_groups = true
  /\ all_of (fun c => nameable_eqb c c) all_nameable = true
  /\ all_of (fun op => lifecycle_eqb op op) all_lifecycles = true
  /\ all_of (fun a => act_eqb a a) all_acts = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Example the_five_equalities_separate_every_other_pair :
  all_of (fun i => Nat.eqb (count_of (filter_of (inv_eqb i) all_invocations)) 1)
         all_invocations = true
  /\ all_of (fun g => Nat.eqb (count_of (filter_of (group_eqb g) all_groups)) 1)
         all_groups = true
  /\ all_of (fun c => Nat.eqb (count_of (filter_of (nameable_eqb c) all_nameable)) 1)
         all_nameable = true
  /\ all_of (fun op => Nat.eqb (count_of (filter_of (lifecycle_eqb op)
                                                    all_lifecycles)) 1)
         all_lifecycles = true
  /\ all_of (fun a => Nat.eqb (count_of (filter_of (act_eqb a) all_acts)) 1)
         all_acts = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* =========================================================================
   The four groups over the five members (R-07-031a, R-07-031b).
   ========================================================================= *)

Definition group_of (i : Invocation) : AbiGroup :=
  match i with
  | Send => EndpointGroup
  | Receive => EndpointGroup
  | PollSiteYield => PartitionContextGroup
  | GrantRedeem => RevocationGroup
  | Revoke => RevocationGroup
  end.

Definition members_of (g : AbiGroup) : list Invocation :=
  filter_of (fun i => group_eqb (group_of i) g) all_invocations.

(* The census, computed rather than described. The notification group's
   zero is the whole of reading 4: it is what filtering returns, not a
   claim this file makes about a group it left out. *)
Example the_group_census :
  map_over (fun g => count_of (members_of g)) all_groups
  = cons 2 (cons 0 (cons 1 (cons 2 nil))) := eq_refl.

Example the_notification_group_is_empty : members_of NotificationGroup = nil := eq_refl.

Example the_endpoint_group_is_the_send_and_the_receive :
  members_of EndpointGroup = cons Send (cons Receive nil)
  /\ members_of PartitionContextGroup = cons PollSiteYield nil
  /\ members_of RevocationGroup = cons GrantRedeem (cons Revoke nil) :=
  conj eq_refl (conj eq_refl eq_refl).

(* Every member is in one of the four groups and the four cover the five,
   so the grouping neither drops a member nor invents a fifth group. *)
Example the_four_groups_cover_the_five_members :
  count_of (app (members_of EndpointGroup)
           (app (members_of NotificationGroup)
           (app (members_of PartitionContextGroup)
                (members_of RevocationGroup)))) = 5 := eq_refl.

(* Reading 4 as an obligation over an arbitrary grouping rather than as a
   conversion over the one this file writes. R-07-031b's second accept clause
   is that the notification group is empty and that the emptiness is a
   result: both halves are memory operations, so neither is a member of the
   invocation type at all and no member of that type can be filed under the
   notification group. Stated of an arbitrary grouping so that a grouping
   that files one there is exhibitable and can be refused, which is what the
   conversion above could not be. *)
Definition Grouping : Type := Invocation -> AbiGroup.

Definition census (g : Grouping) (a : AbiGroup) : nat :=
  count_of (filter_of (fun i => group_eqb (g i) a) all_invocations).

Definition TheNotificationGroupIsEmpty (g : Grouping) : Prop :=
  forall i : Invocation, group_eqb (g i) NotificationGroup = false.

(* R-07-031b's four-way assignment transcribed member by member as that entry
   states it, rather than by pointing at `group_of`'s body: *Endpoint: (i)
   send and (ii) receive. Notification: none. Partition-context: (iii) the
   poll-site yield. Revocation: (iv) grant redeem and (v) revoke.* This
   replaces a coverage clause that decided nothing: a census summing the four
   filters over a five-member list answers five for every total function
   whatever, including the one that files all five under the notification
   group, so it was true of every grouping and refutable by none. *)
Definition AssignsTheGroupsTheEntryAssigns (g : Grouping) : Prop :=
  g Send = EndpointGroup
  /\ g Receive = EndpointGroup
  /\ g PollSiteYield = PartitionContextGroup
  /\ g GrantRedeem = RevocationGroup
  /\ g Revoke = RevocationGroup.

(* S9a and S9b (R-07-031a, R-07-031b). *)
(*| discharges: R-07-031a, R-07-031b |*)
Theorem the_specification_grouping_leaves_the_notification_group_empty :
  TheNotificationGroupIsEmpty group_of.
Proof. intros i. destruct i; reflexivity. Qed.

(*| discharges: R-07-031a, R-07-031b |*)
Theorem the_specification_grouping_makes_the_entrys_assignment :
  AssignsTheGroupsTheEntryAssigns group_of.
Proof. exact (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))). Qed.

(* S9c: and the emptiness is a consequence of that assignment rather than a
   clause beside it, which is R-07-031b's *the notification group is empty,
   and that is a result rather than an omission* derived instead of restated.
   A grouping that makes the entry's assignment cannot file anything under the
   notification group, because the entry's assignment names a group for every
   one of the five and names that group for none of them. *)
(*| discharges: R-07-031b |*)
Theorem the_entrys_assignment_empties_the_notification_group :
  forall g : Grouping,
    AssignsTheGroupsTheEntryAssigns g -> TheNotificationGroupIsEmpty g.
Proof.
  intros g [ H1 [ H2 [ H3 [ H4 H5 ] ] ] ] i.
  destruct i; [ rewrite H1 | rewrite H2 | rewrite H3 | rewrite H4
              | rewrite H5 ]; reflexivity.
Qed.

(* =========================================================================
   Which acts the ABI numbers, and which merely trap (R-07-031b's first
   accept clause, R-07-021, R-07-030, R-07-031a).
   ========================================================================= *)

Definition act_of (i : Invocation) : Act :=
  match i with
  | Send => ASend
  | Receive => AReceive
  | PollSiteYield => AYield
  | GrantRedeem => AGrantRedeem
  | Revoke => ARevoke
  end.

Definition numbered_act (a : Act) : bool :=
  match a with
  | ASend => true
  | AReceive => true
  | AYield => true
  | AGrantRedeem => true
  | ARevoke => true
  | _ => false
  end.

(* R-07-031b's own criterion for what may take a number, stated over the
   closed invocation type rather than over `numbered_act`'s own body: an act
   may be numbered exactly where it is the act of one of the five that entry
   closes the list at, and an act outside those five is an amendment under
   R-18-034 rather than an extension of the freeze. Everything below that
   asks *what may be numbered* asks it of this, because an obligation written
   against `numbered_act` would be an implication from a hypothesis to itself
   and would hold of any body whatever, including one that numbered an act
   the entry excludes. *)
Definition is_the_act_of_an_invocation (a : Act) : bool :=
  any_of (fun i => act_eqb (act_of i) a) all_invocations.

(* What R-07-031a's three MUST NOTs, R-07-030's one and R-07-027a's untaken
   fifth group delete, as a boolean: these acts are not on the surface the
   frozen ABI specifies at all, so no admissible trap surface carries one. *)
Definition deleted_act (a : Act) : bool :=
  any_of (fun d => act_eqb d a) deleted_acts.

Example the_numbered_acts_are_exactly_the_five_invocations :
  filter_of numbered_act all_acts = map_over act_of all_invocations := eq_refl.

(* The criterion and this file's numbering agree at every act, which is what
   makes the discharge below a discharge: a `numbered_act` edited to admit a
   sixth act moves one side of this conversion and not the other. *)
Example the_criterion_and_the_specification_numbering_agree_everywhere :
  all_of (fun a => same_bool (is_the_act_of_an_invocation a) (numbered_act a))
         all_acts = true := eq_refl.

Example the_deleted_acts_take_no_number :
  filter_of deleted_act all_acts = deleted_acts
  /\ all_of (fun a => negb (is_the_act_of_an_invocation a)) deleted_acts = true
  := conj eq_refl eq_refl.

(* R-07-031b excludes schedule transitions from the ABI number set but
   leaves their trap transport open (gap i). The trap surface is therefore
   a parameter. Both values below satisfy the fixed criterion; choosing how
   focus rebinding (R-11-023), rung selection (R-11-024), or suspension
   (R-11-026) reaches the kernel remains separate work. *)

Definition TrapSurface : Type := Act -> bool.

(* Clause by clause with the entry that fixes each. The three schedule
   transitions appear in no clause, which is gap i stated as an absence
   rather than described. *)
Definition AdmissibleTrapSurface (t : TrapSurface) : Prop :=
  (forall i : Invocation, t (act_of i) = true)
  /\ t ASynchronousException = true
  /\ t ANotifySignal = false
  /\ t ANotifyReceive = false
  /\ t AGrantMint = false
  /\ (forall a : Act, deleted_act a = true -> t a = false).

(* The value this file's own reading takes: R-07-021 admits a synchronous
   exception as a kernel entry and no entry calls a fault an invocation, so
   on this reading the trap surface is the five plus one. It is a value of
   the parameter and not the parameter. *)
Definition traps_act (a : Act) : bool :=
  match a with
  | ASend => true
  | AReceive => true
  | AYield => true
  | AGrantRedeem => true
  | ARevoke => true
  | ASynchronousException => true
  | _ => false
  end.

(* And the value the other answer to gap i takes: the compositor's request
   carried by a syscall, so the three schedule transitions trap without
   taking a number. R-11-023 has the kernel *enact* and the compositor
   *request*, and a request has to arrive somehow. *)
Definition traps_with_the_schedule_transitions (a : Act) : bool :=
  orb (traps_act a)
      (orb (act_eqb a AFocusRebind)
           (orb (act_eqb a ARungSelect) (act_eqb a ASuspend))).

(* S-i and S-i-a: both are admissible, which is the gap made checkable
   rather than asserted. *)
Theorem the_files_own_trap_surface_is_admissible :
  AdmissibleTrapSurface traps_act.
Proof.
  refine (conj _ (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl _))))).
  - intros i. destruct i; reflexivity.
  - intros a H. destruct a; first [ discriminate H | reflexivity ].
Qed.

Theorem the_syscall_carried_trap_surface_is_admissible :
  AdmissibleTrapSurface traps_with_the_schedule_transitions.
Proof.
  refine (conj _ (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl _))))).
  - intros i. destruct i; reflexivity.
  - intros a H. destruct a; first [ discriminate H | reflexivity ].
Qed.

(* And the criterion does exclude something, which is what makes admitting
   two values a result rather than the absence of a test. Three surfaces are
   refused, one per clause the register fixes, each shown to meet the clauses
   it does not break, so what refuses each is the named clause and not the
   shape of the construction. Without these the parameter would be a
   parameter over everything and gap i would be reported wider than the
   register leaves it. *)

(* R-07-031b's first clause: an invocation is requested by trapping in, so a
   poll-site yield carried by a memory write instead is not an invocation on
   any admissible surface. *)
Definition the_polled_yield_surface (a : Act) : bool :=
  andb (traps_act a) (negb (act_eqb a AYield)).

Theorem the_polled_yield_surface_is_inadmissible :
  ~ AdmissibleTrapSurface the_polled_yield_surface
  /\ the_polled_yield_surface ASynchronousException = true
  /\ the_polled_yield_surface ANotifySignal = false
  /\ the_polled_yield_surface AGrantMint = false
  /\ (forall a : Act, deleted_act a = true ->
        the_polled_yield_surface a = false).
Proof.
  refine (conj _ (conj eq_refl (conj eq_refl (conj eq_refl _)))).
  - intros [ H _ ]. discriminate (H PollSiteYield).
  - intros a H. destruct a; first [ discriminate H | reflexivity ].
Qed.

(* R-08-032's clause: the signal is a store to an interrupt file, so a
   surface on which it traps is refused whatever it does elsewhere. It meets
   every other clause, the receive included. *)
Definition the_trapping_signal_surface (a : Act) : bool :=
  orb (traps_act a) (act_eqb a ANotifySignal).

Theorem the_trapping_signal_surface_is_inadmissible :
  ~ AdmissibleTrapSurface the_trapping_signal_surface
  /\ (forall i : Invocation, the_trapping_signal_surface (act_of i) = true)
  /\ the_trapping_signal_surface ASynchronousException = true
  /\ the_trapping_signal_surface ANotifyReceive = false
  /\ the_trapping_signal_surface AGrantMint = false.
Proof.
  split; [ intros [ _ [ _ [ H _ ] ] ]; discriminate H | ].
  split; [ intros i; destruct i; reflexivity | ].
  split; [ reflexivity | split; reflexivity ].
Qed.

(* R-07-030's and R-07-031a's clause, at the trap level rather than at the
   numbering: a deleted surface is not on the surface the frozen ABI
   specifies at all, so it cannot trap either. This one meets the first five
   clauses outright. *)
Definition the_trapping_opcode_surface (a : Act) : bool :=
  orb (traps_act a) (act_eqb a ASubmissionQueueOpcode).

Theorem the_trapping_opcode_surface_is_inadmissible :
  ~ AdmissibleTrapSurface the_trapping_opcode_surface
  /\ (forall i : Invocation, the_trapping_opcode_surface (act_of i) = true)
  /\ the_trapping_opcode_surface ASynchronousException = true
  /\ the_trapping_opcode_surface ANotifySignal = false
  /\ the_trapping_opcode_surface ANotifyReceive = false
  /\ the_trapping_opcode_surface AGrantMint = false.
Proof.
  refine (conj _ (conj _ (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))))).
  - intros [ _ [ _ [ _ [ _ [ _ H ] ] ] ] ].
    discriminate (H ASubmissionQueueOpcode eq_refl).
  - intros i. destruct i; reflexivity.
Qed.

(* The three refused surfaces beside the two admitted ones, act by act, so
   the clause each breaks is on the line rather than inferred from it. *)
Example the_refused_surfaces_each_move_one_act :
  filter_of (fun a => negb (same_bool (traps_act a)
                                      (the_polled_yield_surface a))) all_acts
  = cons AYield nil
  /\ filter_of (fun a => negb (same_bool (traps_act a)
                                         (the_trapping_signal_surface a))) all_acts
  = cons ANotifySignal nil
  /\ filter_of (fun a => negb (same_bool (traps_act a)
                                         (the_trapping_opcode_surface a))) all_acts
  = cons ASubmissionQueueOpcode nil :=
  conj eq_refl (conj eq_refl eq_refl).

(* And nothing above chooses between the two admitted values: they differ on
   exactly the three acts gap i is about and agree on the other fourteen. *)
Example the_two_admissible_surfaces_differ_on_the_schedule_transitions_alone :
  filter_of (fun a => negb (same_bool (traps_act a)
                                      (traps_with_the_schedule_transitions a)))
            all_acts
  = cons AFocusRebind (cons ARungSelect (cons ASuspend nil)) := eq_refl.

Example the_trap_surface_is_six_or_nine :
  count_of (filter_of traps_act all_acts) = 6
  /\ count_of (filter_of traps_with_the_schedule_transitions all_acts) = 9 :=
  conj eq_refl eq_refl.

(* Reading 3 restated under the parameter, and this is what it still claims:
   the trap-shaped cut over-collects, by the exception surface alone on one
   value and by the exception surface and the three schedule transitions on
   the other. Which of the two the machine has is gap i; that the cut
   over-collects is invariant under the answer, and that invariance is what
   makes *what the ABI numbers* the decidable cut. *)
Example the_trap_cut_over_collects_by_the_exception_surface :
  filter_of (fun a => andb (traps_act a) (negb (numbered_act a))) all_acts
  = cons ASynchronousException nil := eq_refl.

Example the_syscall_carried_cut_over_collects_by_four :
  filter_of (fun a => andb (traps_with_the_schedule_transitions a)
                           (negb (numbered_act a))) all_acts
  = cons AFocusRebind (cons ARungSelect (cons ASuspend
    (cons ASynchronousException nil))) := eq_refl.

Example nothing_the_abi_numbers_fails_to_trap :
  filter_of (fun a => andb (numbered_act a) (negb (traps_act a))) all_acts
  = nil
  /\ filter_of (fun a => andb (numbered_act a)
                              (negb (traps_with_the_schedule_transitions a)))
               all_acts = nil := conj eq_refl eq_refl.

(* S-i-b: every admissible trap surface numbers every invocation, and none of
   them is the ABI's cut. The witness is the exception surface, which every
   admissible value carries and the criterion excludes from the numbering, so
   neither result turns on how gap i is answered. *)
(*| discharges: R-07-031b |*)
Theorem every_admissible_trap_surface_carries_the_exception :
  forall t : TrapSurface, AdmissibleTrapSurface t ->
    t ASynchronousException = true
    /\ is_the_act_of_an_invocation ASynchronousException = false.
Proof. intros t [ _ [ H _ ] ]. exact (conj H eq_refl). Qed.

Theorem no_admissible_trap_surface_traps_a_notification_half :
  forall t : TrapSurface, AdmissibleTrapSurface t ->
    t ANotifySignal = false /\ t ANotifyReceive = false.
Proof. intros t [ _ [ _ [ H1 [ H2 _ ] ] ] ]. exact (conj H1 H2). Qed.

(* One candidate two entries already decide, and three the register decides
   only halfway. R-08-004c puts the grant mint at composition time, so it is
   not a principal's request at all and neither traps nor takes a number.
   R-07-031b decides of the three schedule transitions that they take no
   number and leaves what carries the compositor's request owed at R-11-023,
   so the trap column below is the parameter's and not a judgment taken
   here. *)
Example the_grant_mint_neither_traps_nor_takes_a_number :
  numbered_act AGrantMint = false
  /\ is_the_act_of_an_invocation AGrantMint = false
  /\ traps_act AGrantMint = false
  /\ traps_with_the_schedule_transitions AGrantMint = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Definition schedule_transitions : list Act :=
  cons AFocusRebind (cons ARungSelect (cons ASuspend nil)).

Example the_schedule_transitions_take_no_number_on_either_surface :
  all_of (fun a => negb (numbered_act a)) schedule_transitions = true
  /\ all_of (fun a => negb (is_the_act_of_an_invocation a))
            schedule_transitions = true
  /\ map_over traps_act schedule_transitions
     = cons false (cons false (cons false nil))
  /\ map_over traps_with_the_schedule_transitions schedule_transitions
     = cons true (cons true (cons true nil)) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* R-07-031a's three MUST NOTs and R-07-030's one, in the same shape: the
   surface the frozen ABI specifies carries no retype, no capability-space
   and no derivation-tree invocation, and no submission-queue opcode
   dispatch re-enters privileged code. *)
Example the_deleted_surfaces_take_no_number :
  all_of (fun a => negb (numbered_act a))
         (cons ARetype (cons ACapSpaceOp (cons ADerivationTreeOp
         (cons ASubmissionQueueOpcode (cons AReplyInvocation nil)))))
  = true := eq_refl.

(* Both halves of a notification take no number, which is the mechanism
   under reading 4: R-08-032 makes the signal a store and R-07-039 makes
   the receive ordinary loads, so neither is a kernel entry at all. *)
Example neither_notification_half_traps_or_takes_a_number :
  all_of (fun a => andb (negb (numbered_act a)) (negb (traps_act a)))
         (cons ANotifySignal (cons ANotifyReceive nil)) = true
  /\ all_of (fun a => andb (negb (is_the_act_of_an_invocation a))
                           (negb (traps_with_the_schedule_transitions a)))
            (cons ANotifySignal (cons ANotifyReceive nil)) = true :=
  conj eq_refl eq_refl.

(* =========================================================================
   The surviving object inventory (R-07-027, R-07-027a, R-08-004d).
   ========================================================================= *)

Definition is_object (c : Nameable) : bool :=
  match c with
  | NEndpoint => true
  | NNotification => true
  | NPartitionContext => true
  | NGrantTable => false
  | NScheduleTable => false
  | NReplyObject => false
  end.

Definition is_table (c : Nameable) : bool :=
  match c with
  | NGrantTable => true
  | NScheduleTable => true
  | _ => false
  end.

Definition object_classes : list Nameable := filter_of is_object all_nameable.

Definition kernel_tables : list Nameable := filter_of is_table all_nameable.

(* R-07-027a's own arithmetic, computed: three object classes, two tables
   beside them, and one nameable that is neither because that entry refuses
   it. *)
Example the_inventory_is_three_classes_and_two_tables :
  count_of object_classes = 3
  /\ count_of kernel_tables = 2
  /\ object_classes = cons NEndpoint (cons NNotification
       (cons NPartitionContext nil))
  /\ kernel_tables = cons NGrantTable (cons NScheduleTable nil) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example a_table_is_not_an_object_and_a_reply_object_is_neither :
  all_of (fun c => negb (is_object c)) kernel_tables = true
  /\ is_object NReplyObject = false
  /\ is_table NReplyObject = false := conj eq_refl (conj eq_refl eq_refl).

Fixpoint occurrences_nm (c : Nameable) (l : list Nameable) : nat :=
  match l with
  | nil => 0
  | cons x r => if nameable_eqb c x then S (occurrences_nm c r) else occurrences_nm c r
  end.

(* A candidate inventory passes on two counts and they are separate: it
   names nothing but an object class, and it names each of R-07-027a's
   three exactly once. A construction below breaks each alone. *)
Definition inventory_ok (l : list Nameable) : bool :=
  andb (all_of is_object l)
       (all_of (fun c => Nat.eqb (occurrences_nm c l) 1) object_classes).

Definition InventoryIsClosedAtThree (l : list Nameable) : Prop :=
  all_of is_object l = true
  /\ all_of (fun c => Nat.eqb (occurrences_nm c l) 1) object_classes = true.

Lemma inventory_ok_sound :
  forall l : list Nameable, inventory_ok l = true -> InventoryIsClosedAtThree l.
Proof.
  intros l H. unfold inventory_ok in H. exact (andb_split _ _ H).
Qed.

Lemma inventory_ok_complete :
  forall l : list Nameable, InventoryIsClosedAtThree l -> inventory_ok l = true.
Proof. intros l [ H1 H2 ]. apply andb_join; [ exact H1 | exact H2 ]. Qed.

Definition spec_inventory : list Nameable := object_classes.

(* S1 (R-07-027a): the composed inventory passes both conjuncts. *)
(*| discharges: R-07-027a |*)
Theorem the_specification_inventory_is_closed :
  InventoryIsClosedAtThree spec_inventory.
Proof. apply inventory_ok_sound. reflexivity. Qed.

(* =========================================================================
   What a capability may designate, and what has no lifecycle
   (R-07-027, R-07-027a, R-08-004d, R-11-024).
   ========================================================================= *)

Definition Designation : Type := nat -> Nameable.

Definition DesignatesOnlyObjects (d : Designation) : Prop :=
  forall c : nat, is_object (d c) = true.

Definition spec_designation : Designation := fun _ => NEndpoint.

(* S2 (R-07-027a): no capability names a table. *)
(*| discharges: R-07-027a |*)
Theorem the_specification_designation_names_only_objects :
  DesignatesOnlyObjects spec_designation.
Proof. intros c. reflexivity. Qed.

Definition Lifecycles : Type := Nameable -> Lifecycle -> bool.

(* One value of a map the register does not fix. Which of the three acts each
   object class has is gap j; nothing below reads this map beyond the two
   obligations, and a map answering true at one cell discharges them as well
   as this one does, which `revoke_only_lifecycle` is here to show. *)
Definition spec_lifecycles : Lifecycles := fun c _ => is_object c.

Definition revoke_only_lifecycle : Lifecycles := fun c op =>
  andb (is_object c) (lifecycle_eqb op LRevoke).

(* R-07-027a's second sentence, which is the whole of what that entry states
   about a lifecycle: neither table is created, derived or revoked. Stated of
   an arbitrary map so that one admitting a table can be exhibited. *)
Definition NoTableHasALifecycle (f : Lifecycles) : Prop :=
  forall (c : Nameable) (op : Lifecycle), is_table c = true -> f c op = false.

(* R-07-027a distinguishes lifecycle-bearing capability classes from the
   two tables, but does not assign every lifecycle act to every class (gap
   j). R-07-031a removes derivation-tree invocation, and R-07-031b's five
   operations include neither create nor derive. The predicate requires the
   distinction without inventing a lifecycle schedule; a map that refuses
   everything fails it. *)
Definition DistinguishesTheClassesFromTheTables (f : Lifecycles) : Prop :=
  exists (c : Nameable) (op : Lifecycle), is_object c = true /\ f c op = true.

(* S3 and S4 (R-07-027a, R-08-004d). *)
(*| discharges: R-07-027a, R-08-004d |*)
Theorem the_specification_gives_no_table_a_lifecycle :
  NoTableHasALifecycle spec_lifecycles.
Proof.
  intros c op H. destruct c; try discriminate H; reflexivity.
Qed.

(*| discharges: R-07-027a |*)
Theorem the_specification_distinguishes_the_classes_from_the_tables :
  DistinguishesTheClassesFromTheTables spec_lifecycles.
Proof. exists NEndpoint. exists LRevoke. exact (conj eq_refl eq_refl). Qed.

(* S4a: and the two obligations do not decide gap j, which is why it is
   reported rather than closed. A map that admits one act of one class
   discharges both exactly as the map above does, so nothing below tells the
   two apart and a later entry fixing the acts instantiates a choice rather
   than amending a statement. *)
Theorem the_revoke_only_lifecycle_discharges_both :
  NoTableHasALifecycle revoke_only_lifecycle
  /\ DistinguishesTheClassesFromTheTables revoke_only_lifecycle.
Proof.
  split.
  - intros c op H. destruct c; try discriminate H; reflexivity.
  - exists NEndpoint. exists LRevoke. exact (conj eq_refl eq_refl).
Qed.

Example the_two_lifecycle_maps_disagree_where_no_obligation_reads :
  map_over (spec_lifecycles NEndpoint) all_lifecycles
  = cons true (cons true (cons true nil))
  /\ map_over (revoke_only_lifecycle NEndpoint) all_lifecycles
  = cons false (cons false (cons true nil))
  /\ map_over (spec_lifecycles NGrantTable) all_lifecycles
  = cons false (cons false (cons false nil))
  /\ map_over (revoke_only_lifecycle NGrantTable) all_lifecycles
  = cons false (cons false (cons false nil)) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   The return path (R-07-027a's second and third accept clauses, R-04-008,
   R-15-007, R-07-035).

   A synchronous server names its caller by the badge the invocation
   carries and replies by an ordinary send. That is stated as four
   obligations over an arbitrary return path rather than as one, because
   the arms R-07-027a records break different ones and a single obligation
   would not say which.
   ========================================================================= *)

Record ReturnPath : Type := {
  rp_classes : list Nameable;    (* the object classes the path spends     *)
  rp_otypes : nat;               (* R-15-007's object types it spends      *)
  rp_mints : bool;               (* whether the kernel mints at runtime    *)
  rp_act : Act                   (* the act the reply is                   *)
}.

Definition SpendsNoObjectClass (p : ReturnPath) : Prop := p.(rp_classes) = nil.

Definition SpendsNoObjectType (p : ReturnPath) : Prop := Nat.eqb p.(rp_otypes) 0 = true.

Definition MintsNothingAtRuntime (p : ReturnPath) : Prop := p.(rp_mints) = false.

Definition RepliesByAnAdmittedInvocation (p : ReturnPath) : Prop :=
  numbered_act p.(rp_act) = true.

(* R-07-027a's arm taken: the badge names the caller and the reply is an
   ordinary send to the capability that badge designates. *)
Definition badge_return : ReturnPath :=
  {| rp_classes := nil; rp_otypes := 0; rp_mints := false; rp_act := ASend |}.

(* S5 through S8 (R-07-027a, R-04-008, R-15-007). *)
(*| discharges: R-07-027a, R-04-008 |*)
Theorem the_badge_return_path_discharges_all_four :
  SpendsNoObjectClass badge_return
  /\ SpendsNoObjectType badge_return
  /\ MintsNothingAtRuntime badge_return
  /\ RepliesByAnAdmittedInvocation badge_return.
Proof. exact (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))). Qed.

(* =========================================================================
   The frozen surface: where a member stands in the numbered sequence, and
   what the sequence has to be (R-07-031a, R-07-031b).
   ========================================================================= *)

Fixpoint pos_inv (i : Invocation) (l : list Invocation) : option nat :=
  match l with
  | nil => None
  | cons x r =>
      if inv_eqb i x then Some 0
      else match pos_inv i r with Some k => Some (S k) | None => None end
  end.

Fixpoint nth_inv (l : list Invocation) (n : nat) : option Invocation :=
  match l, n with
  | nil, _ => None
  | cons x _, 0 => Some x
  | cons _ r, S k => nth_inv r k
  end.

Fixpoint occurrences_inv (i : Invocation) (l : list Invocation) : nat :=
  match l with
  | nil => 0
  | cons x r => if inv_eqb i x then S (occurrences_inv i r) else occurrences_inv i r
  end.

Definition spec_surface : list Invocation := all_invocations.

(* Reading 2: the check is over membership and not over order, so a
   permutation of the sequence is still the frozen surface and only a
   deletion or a duplication is refused. *)
Definition frozen_surface (l : list Invocation) : bool :=
  all_of (fun i => Nat.eqb (occurrences_inv i l) 1) all_invocations.

Definition IsTheFrozenSurface (l : list Invocation) : Prop :=
  forall i : Invocation, Nat.eqb (occurrences_inv i l) 1 = true.

(* Completeness is proved once; checker semantics do not depend on roster order. *)
Lemma all_invocations_complete : ProofSupport.CompleteRoster all_invocations.
Proof. intros i. destruct i; simpl; auto 8. Qed.

Lemma frozen_surface_spec : forall l : list Invocation,
  frozen_surface l = true <-> IsTheFrozenSurface l.
Proof.
  intros l. exact (ProofSupport.all_of_complete_roster Invocation
    all_invocations all_invocations_complete
    (fun i => Nat.eqb (occurrences_inv i l) 1)).
Qed.

Lemma frozen_surface_sound :
  forall l : list Invocation, frozen_surface l = true -> IsTheFrozenSurface l.
Proof. intros l. exact (proj1 (frozen_surface_spec l)). Qed.

(* And the other direction, without which `frozen_surface w = false` says
   nothing about the obligation and every refusal below would be a refusal of
   the decision procedure rather than of what it decides. *)
Lemma frozen_surface_complete :
  forall l : list Invocation, IsTheFrozenSurface l -> frozen_surface l = true.
Proof. intros l. exact (proj2 (frozen_surface_spec l)). Qed.

(* The contrapositive, which is the shape every refusal below is stated in:
   a sequence the check refuses is not the frozen surface. *)
Lemma frozen_surface_refusal :
  forall l : list Invocation, frozen_surface l = false -> ~ IsTheFrozenSurface l.
Proof.
  intros l H C. rewrite (frozen_surface_complete l C) in H. discriminate H.
Qed.

(* S9 (R-07-031a, R-07-031b): the composed surface numbers each of the five
   exactly once. *)
(*| discharges: R-07-031a, R-07-031b |*)
Theorem the_specification_surface_is_the_frozen_one :
  IsTheFrozenSurface spec_surface.
Proof. apply frozen_surface_sound. reflexivity. Qed.

(* R-07-031b fixes the operation set but leaves its numbering sequence open
   (gap d). index_in is parameterized by a sequence; index_of uses this
   file's chosen sequence. The general theorem covers any frozen surface,
   including the transposed witness. *)

Definition index_in (l : list Invocation) (i : Invocation) : nat :=
  match pos_inv i l with
  | Some k => k
  | None => count_of l
  end.

Definition index_of (i : Invocation) : nat := index_in spec_surface i.

Example the_invocation_indices :
  map_over index_of all_invocations
  = cons 0 (cons 1 (cons 2 (cons 3 (cons 4 nil)))) := eq_refl.

Example a_number_past_the_surface_dispatches_to_nothing :
  nth_inv spec_surface 5 = None /\ nth_inv spec_surface 0 = Some Send
  /\ nth_inv spec_surface 4 = Some Revoke :=
  conj eq_refl (conj eq_refl eq_refl).

(* The number determines the member, over an arbitrary sequence: this is
   what makes *dispatched by that number* a property rather than an
   intention, and it holds of any sequence at all rather than only of one
   that passes the surface check. *)
Lemma pos_inv_nth :
  forall (l : list Invocation) (i : Invocation) (k : nat),
    pos_inv i l = Some k -> nth_inv l k = Some i.
Proof.
  intros l. induction l as [ | x r IH ]; intros i k H.
  - discriminate H.
  - simpl in H. destruct (inv_eqb i x) eqn:E.
    + injection H as Hk. rewrite <- Hk, (inv_eqb_true i x E). reflexivity.
    + destruct (pos_inv i r) as [ j | ] eqn:F; [ | discriminate H ].
      injection H as Hk. rewrite <- Hk. exact (IH i j F).
Qed.

(* S10 (R-07-031b): two members with the same number are the same member. *)
(*| discharges: R-07-031b |*)
Theorem the_number_determines_the_invocation :
  forall (l : list Invocation) (i j : Invocation) (k : nat),
    pos_inv i l = Some k -> pos_inv j l = Some k -> i = j.
Proof.
  intros l i j k Hi Hj.
  pose proof (pos_inv_nth l j k Hj) as Aj.
  rewrite (pos_inv_nth l i k Hi) in Aj. injection Aj as Aj. exact Aj.
Qed.

(* S10a: and the other half, without which *dispatched by that number* would
   be a property of this file's sequence rather than of a frozen surface.
   Every member of every frozen surface has a number in it and that number
   dispatches back to it, so what gap d leaves open is which assignment a
   composition freezes and not whether there is one. *)
Lemma pos_inv_of_an_occurrence :
  forall (l : list Invocation) (i : Invocation),
    Nat.eqb (occurrences_inv i l) 0 = false ->
    exists k : nat, pos_inv i l = Some k.
Proof.
  intros l. induction l as [ | x r IH ]; intros i H.
  - discriminate H.
  - simpl in H |- *. destruct (inv_eqb i x) eqn:E.
    + exists 0. reflexivity.
    + destruct (IH i H) as [ k Hk ]. rewrite Hk. exists (S k). reflexivity.
Qed.

(*| discharges: R-07-031b |*)
Theorem every_frozen_surface_numbers_every_member :
  forall l : list Invocation, IsTheFrozenSurface l ->
    forall i : Invocation,
      exists k : nat, pos_inv i l = Some k /\ nth_inv l k = Some i.
Proof.
  intros l H i.
  assert (Ho : Nat.eqb (occurrences_inv i l) 0 = false).
  { rewrite (nat_eqb_true _ _ (H i)). reflexivity. }
  destruct (pos_inv_of_an_occurrence l i Ho) as [ k Hk ].
  exists k. exact (conj Hk (pos_inv_nth l i k Hk)).
Qed.

(* =========================================================================
   Dispatch by the number and by nothing else (R-07-031b, R-07-030).

   A dispatcher is stated over an arbitrary observation of the caller and
   required not to vary with it, which is what *dispatched by that number*
   is as a property; and it is what a submission-queue opcode surface
   fails, R-07-030 refusing exactly the opcode read out of memory.
   ========================================================================= *)

Definition Observation : Type := nat -> nat.

Definition Dispatcher : Type := Observation -> nat -> option Invocation.

(* Dispatch is stated relative to a sequence for gap d's reason: which
   sequence a composition freezes is open, so the property is proved of the
   dispatcher any sequence induces and `spec_dispatch` is that dispatcher at
   the one sequence this file writes down. *)
Definition dispatch_of (l : list Invocation) : Dispatcher :=
  fun _ n => nth_inv l n.

Definition spec_dispatch : Dispatcher := dispatch_of spec_surface.

Definition DispatchesByTheNumberAlone (d : Dispatcher) : Prop :=
  forall (o1 o2 : Observation) (n : nat), d o1 n = d o2 n.

(* S11 (R-07-031b, R-07-030), of every sequence and then of this one. *)
(*| discharges: R-07-031b, R-07-030 |*)
Theorem every_surface_dispatches_by_the_number_alone :
  forall l : list Invocation, DispatchesByTheNumberAlone (dispatch_of l).
Proof. intros l o1 o2 n. reflexivity. Qed.

(*| discharges: R-07-031b, R-07-030 |*)
Theorem the_specification_dispatches_by_the_number_alone :
  DispatchesByTheNumberAlone spec_dispatch.
Proof. exact (every_surface_dispatches_by_the_number_alone spec_surface). Qed.

(* =========================================================================
   The generators over an invocation sequence (R-05-166). A refutation is a
   seeded weakening the theorem must reject, so these three produce
   families of them from the specification's own sequence rather than a
   person authoring each. Two families are refused and one is not, and the
   contrast is reading 2 made checkable.
   ========================================================================= *)

Fixpoint drop_at_inv (n : nat) (l : list Invocation) : list Invocation :=
  match n, l with
  | 0, cons _ r => r
  | 0, nil => nil
  | S k, cons a r => cons a (drop_at_inv k r)
  | S _, nil => nil
  end.

Fixpoint insert_at_inv (n : nat) (i : Invocation) (l : list Invocation)
  : list Invocation :=
  match n, l with
  | 0, _ => cons i l
  | S k, cons a r => cons a (insert_at_inv k i r)
  | S _, nil => cons i nil
  end.

Fixpoint swap_at_inv (n : nat) (l : list Invocation) : list Invocation :=
  match n, l with
  | 0, cons a (cons b r) => cons b (cons a r)
  | 0, _ => l
  | S k, cons a r => cons a (swap_at_inv k r)
  | S _, nil => nil
  end.

Definition deletions_inv (l : list Invocation) : list (list Invocation) :=
  map_over (fun n => drop_at_inv n l) (upto (count_of l)).

Definition insertions_inv (l : list Invocation) : list (list Invocation) :=
  map_over (fun n => insert_at_inv n Send l) (upto (S (count_of l))).

Definition transpositions_inv (l : list Invocation) : list (list Invocation) :=
  map_over (fun n => swap_at_inv n l) (upto (before_last (count_of l))).

Definition refused_weakenings (l : list Invocation) : list (list Invocation) :=
  app (deletions_inv l) (insertions_inv l).

(* The generic facts behind the three families, stated over an arbitrary
   sequence and an arbitrary index rather than over the five: an insertion
   adds one occurrence, a deletion never adds one, and a transposition
   moves none at all. *)
Lemma occurrences_of_insert :
  forall (n : nat) (i : Invocation) (l : list Invocation),
    occurrences_inv i (insert_at_inv n i l) = S (occurrences_inv i l).
Proof.
  intros n. induction n as [ | k IH ]; intros i l.
  - simpl. rewrite (inv_eqb_refl i). reflexivity.
  - destruct l as [ | a r ].
    + simpl. rewrite (inv_eqb_refl i). reflexivity.
    + simpl. rewrite (IH i r). destruct (inv_eqb i a); reflexivity.
Qed.

Lemma occurrences_of_drop :
  forall (n : nat) (i : Invocation) (l : list Invocation),
    Nat.leb (occurrences_inv i (drop_at_inv n l)) (occurrences_inv i l) = true.
Proof.
  intros n. induction n as [ | k IH ]; intros i l.
  - destruct l as [ | a r ]; [ reflexivity | ].
    simpl. destruct (inv_eqb i a).
    + apply nat_leb_succ.
    + apply nat_leb_refl.
  - destruct l as [ | a r ]; [ reflexivity | ].
    simpl. destruct (inv_eqb i a); exact (IH i r).
Qed.

Lemma occurrences_of_swap :
  forall (n : nat) (i : Invocation) (l : list Invocation),
    occurrences_inv i (swap_at_inv n l) = occurrences_inv i l.
Proof.
  intros n. induction n as [ | k IH ]; intros i l.
  - destruct l as [ | a [ | b r ] ]; try reflexivity.
    simpl. destruct (inv_eqb i a); destruct (inv_eqb i b); reflexivity.
  - destruct l as [ | a r ]; [ reflexivity | ].
    simpl. rewrite (IH i r). reflexivity.
Qed.

(* S12: a transposition of any sequence at any index is still the frozen
   surface, because the check reads occurrences and a transposition moves
   none. Stated over an arbitrary sequence, which is what makes the
   admitted family a result rather than a computation over four members. *)
Theorem no_transposition_leaves_the_frozen_surface :
  forall (n : nat) (l : list Invocation),
    frozen_surface l = true -> frozen_surface (swap_at_inv n l) = true.
Proof.
  intros n l H. unfold frozen_surface, all_invocations. simpl.
  repeat rewrite (occurrences_of_swap n). exact H.
Qed.

(* S12a: and an insertion of a member the sequence already carries is never
   the frozen surface, for the same reason read the other way. *)
Theorem no_insertion_of_a_present_member_is_the_frozen_surface :
  forall (n : nat) (i : Invocation) (l : list Invocation),
    Nat.eqb (occurrences_inv i l) 1 = true ->
    Nat.eqb (occurrences_inv i (insert_at_inv n i l)) 1 = false.
Proof.
  intros n i l H. rewrite (occurrences_of_insert n i l).
  rewrite (nat_eqb_true _ _ H). reflexivity.
Qed.

(* S12b: the same two at the level of the obligation rather than of the
   check, which the completeness lemma above is what makes available. A
   transposition of a frozen surface is one, and an insertion of a member it
   already carries is not, stated of `IsTheFrozenSurface` and so of what
   R-07-031b obliges rather than of the boolean this file computes it
   with. *)
Theorem no_transposition_leaves_the_frozen_surface_obligation :
  forall (n : nat) (l : list Invocation),
    IsTheFrozenSurface l -> IsTheFrozenSurface (swap_at_inv n l).
Proof.
  intros n l H i. rewrite (occurrences_of_swap n i l). exact (H i).
Qed.

Theorem no_insertion_of_a_present_member_meets_the_obligation :
  forall (n : nat) (i : Invocation) (l : list Invocation),
    IsTheFrozenSurface l -> ~ IsTheFrozenSurface (insert_at_inv n i l).
Proof.
  intros n i l H C.
  pose proof (no_insertion_of_a_present_member_is_the_frozen_surface n i l (H i))
    as Hb.
  rewrite (C i) in Hb. discriminate Hb.
Qed.

(* Gap d as a conversion rather than a remark: the same five members, a
   different assignment of numbers to them, and both sequences the frozen
   surface. What this file's own `index_of` reads off is therefore a choice
   it makes and not a fact it reads, which is what gap d says and what the
   permutation-invariance of the check alone did not reach. *)
Example a_transposed_surface_assigns_different_numbers :
  map_over (index_in (swap_at_inv 0 spec_surface)) all_invocations
  = cons 1 (cons 0 (cons 2 (cons 3 (cons 4 nil))))
  /\ map_over (index_in spec_surface) all_invocations
  = cons 0 (cons 1 (cons 2 (cons 3 (cons 4 nil))))
  /\ frozen_surface (swap_at_inv 0 spec_surface) = true
  /\ dispatch_of (swap_at_inv 0 spec_surface) (fun _ => 0) 0 = Some Receive
  /\ dispatch_of spec_surface (fun _ => 0) 0 = Some Send :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* =========================================================================
   The machine: everything the register leaves to composition. Fields
   rather than Parameters, because a top-level Parameter prints as an
   assumption and fails the R-05-163 gate.
   ========================================================================= *)

Record Machine : Type := {

  (* --- R-04-008's composition-fixed roster, and the endpoints over it --- *)

  partition_count : nat;
  endpoint_count : nat;

  (* --- R-07-031's medium: registers plus capability slots, and nothing
         else. Both budgets are the composition's ---------------------- *)

  word_count : nat;
  slot_count : nat;

  (* --- gap a: how wide the badge R-07-027a names the caller by is, and
         which field of R-15-007's frozen 64 carries it, is owed at
         R-07-031. Everything below quantifies over this --------------- *)

  badge_width : nat;

  (* --- R-07-029a's *within the invocation's own bounded cost*, per
         member, and what a refusal costs of it (gap c) ---------------- *)

  invocation_cost : Invocation -> nat;
  refusal_cost : Invocation -> nat;

  (* --- R-07-037b's same-label group: membership and order are
         composition constants, and R-07-037d makes the label the
         composer's obligation ---------------------------------------- *)

  group_members : list nat;
  label : nat -> nat;

  (* --- R-07-044's disjunction, and the interrupt file R-08-032 stores
         into and R-07-039 reads at poll sites ------------------------- *)

  pending_arm : bool;
  pending : nat -> nat -> bool;
  pending_width : nat
}.

(* -------------------------------------------------------------------------
   The demo machine, for R-05-165's uninhabited-domain mode and for the
   refutation witnesses. Three members of one label in a rotation, a fourth
   partition of another label so a mixed group is exhibitable, four
   endpoints so the readiness family is sixteen states, and a badge three
   bits wide so the badge space is eight. Every figure is an arbitrary
   witness value and carries no composition claim (gap h).
   ------------------------------------------------------------------------- *)

Definition demo_cost (i : Invocation) : nat :=
  match i with
  | Send => 4
  | Receive => 4
  | PollSiteYield => 2
  | GrantRedeem => 6
  | Revoke => 9
  end.

Definition demo_refusal (i : Invocation) : nat :=
  match i with
  | Send => 1
  | Receive => 1
  | PollSiteYield => 1
  | GrantRedeem => 2
  | Revoke => 2
  end.

Definition demo : Machine := {|
  partition_count := 4;
  endpoint_count := 4;
  word_count := 4;
  slot_count := 2;
  badge_width := 3;
  invocation_cost := demo_cost;
  refusal_cost := demo_refusal;
  group_members := cons 0 (cons 1 (cons 2 nil));
  label := fun u => if Nat.ltb u 3 then 0 else 1;
  pending_arm := true;
  pending := fun s b => Nat.eqb s b;
  pending_width := 3
|}.

(* The same composition on the other arm of R-07-044's disjunction: the
   pending bits are statically identity-partitioned rather than swapped, so
   no swap exists for R-07-037c to constrain. *)
Definition demo_static : Machine := {|
  partition_count := 4;
  endpoint_count := 4;
  word_count := 4;
  slot_count := 2;
  badge_width := 3;
  invocation_cost := demo_cost;
  refusal_cost := demo_refusal;
  group_members := cons 0 (cons 1 (cons 2 nil));
  label := fun u => if Nat.ltb u 3 then 0 else 1;
  pending_arm := false;
  pending := fun s b => Nat.eqb s b;
  pending_width := 3
|}.

(* The demo's declared quantities, computed rather than described, so that
   a figure edited on one side of the file and read on the other is a
   failed conversion instead of a silent disagreement. *)
Example the_demo_machine_declares :
  demo.(partition_count) = 4
  /\ demo.(endpoint_count) = 4
  /\ demo.(word_count) = 4
  /\ demo.(slot_count) = 2
  /\ demo.(badge_width) = 3
  /\ demo.(pending_width) = 3
  /\ demo.(pending_arm) = true
  /\ demo.(group_members) = cons 0 (cons 1 (cons 2 nil)) :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl)))))).

Example the_demo_costs :
  map_over demo.(invocation_cost) all_invocations
  = cons 4 (cons 4 (cons 2 (cons 6 (cons 9 nil))))
  /\ map_over demo.(refusal_cost) all_invocations
  = cons 1 (cons 1 (cons 1 (cons 2 (cons 2 nil)))) := conj eq_refl eq_refl.

Example the_demo_labels :
  map_over demo.(label) (upto 4) = cons 0 (cons 0 (cons 0 (cons 1 nil)))
  := eq_refl.

Example the_demo_interrupt_file :
  map_over (fun s => map_over (demo.(pending) s) (upto 3)) (upto 3)
  = cons (cons true (cons false (cons false nil)))
    (cons (cons false (cons true (cons false nil)))
    (cons (cons false (cons false (cons true nil))) nil)) := eq_refl.

(* The two machines are one composition on the two arms of R-07-044's
   disjunction, so every other field has to be read back as equal: an arm
   that also moved a budget would make the comparison below a comparison of
   two compositions rather than of two arms. This is also the inhabitation
   witness R-05-166 asks of the one obligation below that carries a
   hypothesis, `SwapsWhereASwapExists`, whose arm is `demo`'s. *)
Example the_two_pending_arms_differ :
  demo.(pending_arm) = true /\ demo_static.(pending_arm) = false :=
  conj eq_refl eq_refl.

Example the_static_arm_moves_nothing_but_the_arm :
  demo_static.(partition_count) = 4
  /\ demo_static.(endpoint_count) = 4
  /\ demo_static.(word_count) = 4
  /\ demo_static.(slot_count) = 2
  /\ demo_static.(badge_width) = 3
  /\ demo_static.(pending_width) = 3
  /\ demo_static.(group_members) = cons 0 (cons 1 (cons 2 nil)) :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl eq_refl))))).

Example the_static_arm_declares_the_same_labels_and_costs :
  map_over demo_static.(label) (upto 4) = cons 0 (cons 0 (cons 0 (cons 1 nil)))
  /\ map_over demo_static.(invocation_cost) all_invocations
     = cons 4 (cons 4 (cons 2 (cons 6 (cons 9 nil))))
  /\ map_over demo_static.(refusal_cost) all_invocations
     = cons 1 (cons 1 (cons 1 (cons 2 (cons 2 nil))))
  /\ map_over (fun s => map_over (demo_static.(pending) s) (upto 3)) (upto 3)
     = cons (cons true (cons false (cons false nil)))
       (cons (cons false (cons true (cons false nil)))
       (cons (cons false (cons false (cons true nil))) nil)) :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* =========================================================================
   The message medium (R-07-029, R-07-031) and the badge (gap a).
   ========================================================================= *)

(* R-07-031's own sentence: registers plus capability slots, and no third
   component. Nothing here is typed structured data, and the payload's
   meaning is not modelled at all: what the entry fixes is the medium. The
   two components are written at `list nat` rather than behind an
   abbreviation for the reason the badge generator states: an abbreviation
   is opaque to the syntactic matching a rewrite does. *)
Record Message : Type := {
  msg_regs : list nat;         (* R-07-031's registers        *)
  msg_caps : list nat          (* R-07-031's capability slots *)
}.

Definition message_ok (m : Machine) (msg : Message) : bool :=
  andb (Nat.leb (count_of msg.(msg_regs)) m.(word_count))
       (Nat.leb (count_of msg.(msg_caps)) m.(slot_count)).

Definition CarriesNoBulkData (m : Machine) (msg : Message) : Prop :=
  message_ok m msg = true.

(* The badge is a bit list of the declared width, because the width is the
   gap: a later entry fixing it instantiates `badge_width` rather than
   amending anything below (reading 8). *)
Definition Badge : Type := list bool.

Definition badge_ok (m : Machine) (b : Badge) : bool :=
  Nat.eqb (count_of b) m.(badge_width).

(* Written at `list (list bool)` rather than at `list Badge`: the two are
   convertible and only one of them lets a rewrite over `count_of` find its
   own subterm, an abbreviation being opaque to syntactic matching. *)
Fixpoint badges (w : nat) : list (list bool) :=
  match w with
  | 0 => cons nil nil
  | S k => app (map_over (cons true) (badges k)) (map_over (cons false) (badges k))
  end.

(* S13 (R-07-031, R-15-007, gap a): every badge the generator produces at a
   width has that width, stated of an arbitrary width. *)
Theorem every_generated_badge_has_the_declared_width :
  forall w : nat, all_of (fun b => Nat.eqb (count_of b) w) (badges w) = true.
Proof.
  intros w. induction w as [ | k IH ].
  - reflexivity.
  - simpl. apply all_of_app_intro; apply all_of_map; exact IH.
Qed.

(* S13a: and the badge space is two to the declared width, which is the
   quantity gap a leaves open and which every statement below is stated
   over rather than around. *)
Theorem the_badge_space_is_two_to_the_declared_width :
  forall w : nat, count_of (badges w) = two_pow w.
Proof.
  intros w. induction w as [ | k IH ].
  - reflexivity.
  - simpl. rewrite count_of_app, count_of_map, count_of_map, IH. reflexivity.
Qed.

(* =========================================================================
   The endpoint transfer (R-07-029, R-07-029a, R-07-037a, R-17-030x).

   An endpoint holds readiness and not a queue (reading 5), so its state is
   a predicate on the endpoint and the outcome of an offer is decided by
   that predicate alone. The kernel record below carries a parked list, a
   wait predicate and a runnable predicate the specification never touches;
   they are here so that the three constructions R-07-029a excludes are
   expressible and can be refused one obligation each (reading 12).
   ========================================================================= *)

Definition Readiness : Type := nat -> bool.

Record Offer : Type := {
  offer_from : nat;
  offer_at : nat;
  offer_carries : Message;
  offer_badge : Badge          (* R-07-027a's caller name, gap a wide *)
}.

(* R-07-029a's own vocabulary: the transfer either rendezvouses, in which
   case the message crosses at that instant, or it refuses, in which case
   nothing does. The refusal is a case rather than a value the caller may
   ignore, and gap b records that no entry enumerates its causes. *)
Inductive Outcome : Type :=
| Transferred (msg : Message)
| Refused.

Definition delivered (o : Outcome) : option Message :=
  match o with Transferred msg => Some msg | Refused => None end.

Definition is_refused (o : Outcome) : bool :=
  match o with Transferred _ => false | Refused => true end.

Record Parked : Type := {
  parked_from : nat;
  parked_at : nat
}.

Record Kernel : Type := {
  held : list Parked;          (* R-07-029a: there is no such queue      *)
  waiting : nat -> bool;       (* R-07-029a: no wait state either        *)
  runnable : nat -> bool       (* and no act that resumes another        *)
}.

(* The kernel state the specification starts from and never moves off:
   nothing parked, nobody waiting, everybody dispatchable. Its three fields
   are read back below rather than described, so a figure edited here and
   relied on there is a failed conversion. *)
Definition empty_kernel : Kernel :=
  {| held := nil; waiting := fun _ => false; runnable := fun _ => true |}.

Example the_probe_kernel_holds_nothing :
  held empty_kernel = nil
  /\ waiting empty_kernel 0 = false
  /\ waiting empty_kernel 3 = false
  /\ runnable empty_kernel 0 = true
  /\ runnable empty_kernel 3 = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Definition Transfer : Type := Kernel -> Readiness -> Offer -> prod Kernel Outcome.

Definition after (t : Transfer) (k : Kernel) (st : Readiness) (o : Offer) : Kernel :=
  fst (t k st o).

Definition said (t : Transfer) (k : Kernel) (st : Readiness) (o : Offer) : Outcome :=
  snd (t k st o).

Definition spec_transfer : Transfer := fun k st o =>
  pair k (if st o.(offer_at) then Transferred o.(offer_carries) else Refused).

(* The five obligations R-07-029a and R-07-037a put on a transfer, stated
   apart because a construction below breaks each of them alone. *)
Definition RefusesWithNoReadyPeer (t : Transfer) : Prop :=
  forall (k : Kernel) (st : Readiness) (o : Offer),
    st o.(offer_at) = false -> said t k st o = Refused.

Definition RendezvousWithAReadyPeer (t : Transfer) : Prop :=
  forall (k : Kernel) (st : Readiness) (o : Offer),
    st o.(offer_at) = true -> said t k st o = Transferred o.(offer_carries).

Definition ParksNothing (t : Transfer) : Prop :=
  forall (k : Kernel) (st : Readiness) (o : Offer),
    held k = nil -> held (after t k st o) = nil.

Definition LeavesNoPartitionWaiting (t : Transfer) : Prop :=
  forall (k : Kernel) (st : Readiness) (o : Offer) (p : nat),
    waiting k p = false -> waiting (after t k st o) p = false.

Definition ResumesNoPartition (t : Transfer) : Prop :=
  forall (k : Kernel) (st : Readiness) (o : Offer) (p : nat),
    runnable (after t k st o) p = runnable k p.

(* S14 through S18 (R-07-029, R-07-029a, R-07-037a). *)
(*| discharges: R-07-029, R-07-029a |*)
Theorem the_specification_refuses_with_no_ready_peer :
  RefusesWithNoReadyPeer spec_transfer.
Proof. intros k st o H. unfold said, spec_transfer. rewrite H. reflexivity. Qed.

(*| discharges: R-07-029, R-07-029a |*)
Theorem the_specification_rendezvous_with_a_ready_peer :
  RendezvousWithAReadyPeer spec_transfer.
Proof. intros k st o H. unfold said, spec_transfer. rewrite H. reflexivity. Qed.

(*| discharges: R-07-029a |*)
Theorem the_specification_parks_nothing : ParksNothing spec_transfer.
Proof. intros k st o H. unfold after, spec_transfer. exact H. Qed.

(*| discharges: R-07-029a, R-07-037a |*)
Theorem the_specification_leaves_no_partition_waiting :
  LeavesNoPartitionWaiting spec_transfer.
Proof. intros k st o p H. unfold after, spec_transfer. exact H. Qed.

(*| discharges: R-07-029a |*)
Theorem the_specification_resumes_no_partition :
  ResumesNoPartition spec_transfer.
Proof. intros k st o p. unfold after, spec_transfer. reflexivity. Qed.

(* S19: the outcome is exactly the readiness bit, over an arbitrary
   readiness state and an arbitrary offer. This is what the generated
   sixteen-state family below is an instance of rather than a substitute
   for. *)
(*| discharges: R-07-029a |*)
Theorem the_outcome_is_the_readiness_bit :
  forall (k : Kernel) (st : Readiness) (o : Offer),
    is_refused (said spec_transfer k st o) = negb (st o.(offer_at)).
Proof.
  intros k st o. unfold said, spec_transfer.
  destruct (st o.(offer_at)); reflexivity.
Qed.

(* Reading 6: *typed* is read as nothing crossing on the refusal arm, so
   the property is stated over an arbitrary carrier and an arbitrary
   delivery reading of it, and the status-word construction below is what
   that excludes. *)
Definition CarriesNothingWhereNothingCrossed
           (T : Type) (deliv : T -> option Message)
           (run : Readiness -> Offer -> T) : Prop :=
  forall (st : Readiness) (o : Offer),
    st o.(offer_at) = false -> deliv (run st o) = None.

Definition spec_run (st : Readiness) (o : Offer) : Outcome :=
  said spec_transfer empty_kernel st o.

(* S20 (R-07-029a's typed refusal). *)
(*| discharges: R-07-029a |*)
Theorem the_specification_carries_nothing_where_nothing_crossed :
  CarriesNothingWhereNothingCrossed Outcome delivered spec_run.
Proof.
  intros st o H. unfold spec_run, said, spec_transfer. rewrite H. reflexivity.
Qed.

(* R-07-029a's Fail-closed clause: a refusal costs the caller its own
   invocation and never the core's slot, so the refusal cost is stated of
   an arbitrary cost function and bounded by the invocation's own. *)
Definition RefusalCostsItsOwnInvocation (m : Machine) (c : Invocation -> nat) : Prop :=
  forall i : Invocation, Nat.leb (c i) (m.(invocation_cost) i) = true.

(* S21 (R-07-029a, R-11-006). *)
Theorem the_specification_refusal_costs_its_own_invocation :
  RefusalCostsItsOwnInvocation demo demo.(refusal_cost).
Proof. intros i. destruct i; reflexivity. Qed.

(* The bound's own boundary, and it is a reading rather than a detail:
   R-07-029a puts the refusal *within the invocation's own bounded cost*,
   which admits a refusal that spends the whole of it and never more. This
   file takes that weaker reading, which is the one the entry's words
   carry; a statement refusing the boundary would be deciding what the
   register left open, and it is what separates *within* from *below*. *)
Definition boundary_refusal (m : Machine) (i : Invocation) : nat :=
  m.(invocation_cost) i.

Theorem the_refusal_that_spends_its_whole_invocation_is_admitted :
  RefusalCostsItsOwnInvocation demo (boundary_refusal demo).
Proof. intros i. unfold boundary_refusal. apply nat_leb_refl. Qed.

Example the_boundary_refusal_spends_exactly_its_invocation :
  map_over (boundary_refusal demo) all_invocations
  = cons 4 (cons 4 (cons 2 (cons 6 (cons 9 nil))))
  /\ Nat.ltb (boundary_refusal demo Send) (demo.(invocation_cost) Send) = false :=
  conj eq_refl eq_refl.

(* =========================================================================
   The re-offer (R-07-029a's third accept clause, R-07-042, R-11-010).

   A caller that must wait re-offers at its next visit, so the statement
   that matters is over an arbitrary sequence of offers: whatever a
   composition does, the kernel is holding nothing at the end of it. That
   is the latency landing in buffer depth rather than in kernel state.
   ========================================================================= *)

Fixpoint run_offers (t : Transfer) (k : Kernel) (st : Readiness)
                    (l : list Offer) : Kernel :=
  match l with
  | nil => k
  | cons o r => run_offers t (after t k st o) st r
  end.

(* S22 (R-07-029a, R-11-010): stated of an arbitrary transfer that parks
   nothing and an arbitrary offer sequence, so it is a property of the
   discipline rather than a computation over one witness. *)
(*| discharges: R-07-029a |*)
Theorem no_sequence_of_re_offers_parks_anything :
  forall (t : Transfer), ParksNothing t ->
    forall (k : Kernel) (st : Readiness) (l : list Offer),
      held k = nil -> held (run_offers t k st l) = nil.
Proof.
  intros t Hp k st l. generalize dependent k.
  induction l as [ | o r IH ]; intros k H.
  - exact H.
  - simpl. exact (IH (after t k st o) (Hp k st o H)).
Qed.

(* S22a (R-17-030x): the fail-closed seam read as a statement. A partition
   that is never ready holds a standing denial of transfer against every
   peer that offers to it, for as long as it stays unready, so every
   outcome of an arbitrary offer sequence into an unready endpoint set is a
   refusal. *)
Fixpoint outcomes_of (t : Transfer) (k : Kernel) (st : Readiness)
                     (l : list Offer) : list Outcome :=
  match l with
  | nil => nil
  | cons o r => cons (said t k st o) (outcomes_of t (after t k st o) st r)
  end.

(*| discharges: R-17-030x |*)
Theorem an_unready_peer_refuses_every_offer_in_a_sequence :
  forall (t : Transfer), RefusesWithNoReadyPeer t ->
    forall (st : Readiness), (forall e : nat, st e = false) ->
      forall (k : Kernel) (l : list Offer),
        all_of is_refused (outcomes_of t k st l) = true.
Proof.
  intros t Hr st Hst k l. generalize dependent k.
  induction l as [ | o s IH ]; intros k.
  - reflexivity.
  - simpl. rewrite (Hr k st o (Hst o.(offer_at))). exact (IH (after t k st o)).
Qed.

(* =========================================================================
   The explicit capability transfer (R-07-029, R-04-008).

   Three obligations over an arbitrary grant, and the three are genuinely
   separate: a construction below satisfies any two and breaks the third.
   ========================================================================= *)

Definition Holdings : Type := nat -> bool.

Definition carried (msg : Message) (c : nat) : bool :=
  any_of (fun s => Nat.eqb s c) msg.(msg_caps).

Definition Grant : Type := Message -> Holdings -> Holdings.

Definition spec_grant : Grant := fun msg h c => orb (h c) (carried msg c).

Definition MintsNothing (g : Grant) : Prop :=
  forall (msg : Message) (h : Holdings) (c : nat),
    g msg h c = true -> orb (h c) (carried msg c) = true.

Definition GrantsEverythingNamed (g : Grant) : Prop :=
  forall (msg : Message) (h : Holdings) (c : nat),
    carried msg c = true -> g msg h c = true.

Definition TransfersOnlyWhatIsNamed (g : Grant) : Prop :=
  forall (msg : Message) (h : Holdings) (c : nat),
    carried msg c = false -> g msg h c = h c.

(* S23 through S25 (R-07-029, R-04-008). *)
(*| discharges: R-04-008 |*)
Theorem the_specification_grant_mints_nothing : MintsNothing spec_grant.
Proof. intros msg h c H. exact H. Qed.

(*| discharges: R-07-029 |*)
Theorem the_specification_grant_grants_everything_named :
  GrantsEverythingNamed spec_grant.
Proof.
  intros msg h c H. unfold spec_grant. rewrite H.
  destruct (h c); reflexivity.
Qed.

(*| discharges: R-07-029, R-04-008 |*)
Theorem the_specification_grant_transfers_only_what_is_named :
  TransfersOnlyWhatIsNamed spec_grant.
Proof.
  intros msg h c H. unfold spec_grant. rewrite H.
  destruct (h c); reflexivity.
Qed.

(* =========================================================================
   The notification path (R-07-031b, R-08-032, R-07-039, R-12-096).

   Both halves are memory operations, which is why the notification group
   is empty (reading 4): the signal is a store to an interrupt file and the
   receive is ordinary loads at poll sites. What is owed here is not an
   object representation but the two properties R-12-096 states of the
   word, and the recheck it states of the consumer.
   ========================================================================= *)

Inductive NotifyHalf : Type := NotifySignal | NotifyReceive.

Definition all_halves : list NotifyHalf :=
  cons NotifySignal (cons NotifyReceive nil).

Inductive Medium : Type := ByStore | ByLoad.

Definition medium_of (h : NotifyHalf) : Medium :=
  match h with NotifySignal => ByStore | NotifyReceive => ByLoad end.

Definition act_of_half (h : NotifyHalf) : Act :=
  match h with NotifySignal => ANotifySignal | NotifyReceive => ANotifyReceive end.

Example both_halves_are_memory_operations :
  map_over medium_of all_halves = cons ByStore (cons ByLoad nil)
  /\ all_of (fun h => negb (numbered_act (act_of_half h))) all_halves = true
  /\ all_of (fun h => negb (traps_act (act_of_half h))) all_halves = true :=
  conj eq_refl (conj eq_refl eq_refl).

(* R-12-096: the word is a binary armed state with a defined reset, and no
   notification counter exists. The two are separate obligations and each
   is stated over an arbitrary carrier so a construction can break one and
   keep the other. *)
Definition Coalescing (T : Type) (sig : T -> T) : Prop :=
  forall w : T, sig (sig w) = sig w.

Definition ResetIsDefined (T : Type) (armedp : T -> bool) (rst : T -> T) : Prop :=
  forall w : T, armedp (rst w) = false.

Definition armed_of (b : bool) : bool := b.

Definition spec_signal (b : bool) : bool := true.

Definition spec_reset (b : bool) : bool := false.

(* S26 and S27 (R-12-096). *)
(*| discharges: R-12-096 |*)
Theorem the_specification_signal_coalesces : Coalescing bool spec_signal.
Proof. intros w. reflexivity. Qed.

(*| discharges: R-12-096 |*)
Theorem the_specification_reset_is_defined :
  ResetIsDefined bool armed_of spec_reset.
Proof. intros w. reflexivity. Qed.

Example the_word_is_binary :
  spec_signal false = true /\ spec_signal true = true
  /\ spec_reset true = false /\ spec_reset false = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* R-12-096's protocol: the indices are the source of truth, the consumer
   drains, arms its word, re-reads the producer index, and sleeps only if
   the recheck still shows no work. A decider reads the two observations,
   and the two obligations over it are separate. *)
Record Ring : Type := {
  produced : nat;
  consumed : nat
}.

Definition has_work (r : Ring) : bool := Nat.ltb r.(consumed) r.(produced).

Definition Decider : Type := Ring -> Ring -> bool.

Definition spec_decide : Decider := fun before now =>
  andb (negb (has_work before)) (negb (has_work now)).

Definition RechecksAfterArming (d : Decider) : Prop :=
  forall b n : Ring, has_work n = true -> d b n = false.

Definition YieldsOnlyOnAnEmptyDrain (d : Decider) : Prop :=
  forall b n : Ring, has_work b = true -> d b n = false.

(* S28 and S29 (R-12-096, R-07-029a). *)
(*| discharges: R-12-096 |*)
Theorem the_specification_decider_rechecks_after_arming :
  RechecksAfterArming spec_decide.
Proof.
  intros b n H. unfold spec_decide. rewrite H.
  destruct (has_work b); reflexivity.
Qed.

(*| discharges: R-12-096 |*)
Theorem the_specification_decider_yields_only_on_an_empty_drain :
  YieldsOnlyOnAnEmptyDrain spec_decide.
Proof. intros b n H. unfold spec_decide. rewrite H. reflexivity. Qed.

(* R-07-029a's ruling on R-12-096's verb: *sleep* is the poll-site yield,
   which is a synchronous invocation that advances the composition-fixed
   rotation and returns. It is nowhere a block, and it is one of the five
   rather than a sixth. *)
Definition sleep_invocation : Invocation := PollSiteYield.

Example the_sleep_the_consumer_reaches_is_the_poll_site_yield :
  sleep_invocation = PollSiteYield
  /\ numbered_act (act_of sleep_invocation) = true
  /\ group_of sleep_invocation = PartitionContextGroup :=
  conj eq_refl (conj eq_refl eq_refl).

(* =========================================================================
   The rotation (R-07-037b, R-07-037c, R-07-037d, R-07-044).

   Two obligations over one rotation, answered in opposite directions
   (reading 9): the pending component is delivery and is swapped, and the
   zeroize class is confidentiality and is admitted in domain. They are
   stated apart and each construction below is shown to satisfy the other.
   ========================================================================= *)

Fixpoint rotate_from (l : list nat) (u : nat) (wrap : nat) : nat :=
  match l with
  | nil => wrap
  | cons x r => if Nat.eqb x u then head_or r wrap else rotate_from r u wrap
  end.

Definition advance (m : Machine) (u : nat) : nat :=
  rotate_from m.(group_members) u (head_or m.(group_members) u).

Definition Advancer : Type := Observation -> nat -> nat.

Definition spec_advance (m : Machine) : Advancer := fun _ u => advance m u.

(* R-07-037b's *composition-fixed rotation*: the successor does not vary
   with anything observed at run time. *)
Definition IsCompositionFixedRotation (a : Advancer) : Prop :=
  forall (o1 o2 : Observation) (u : nat), a o1 u = a o2 u.

(* S30 (R-07-037b). *)
(*| discharges: R-07-037b |*)
Theorem the_specification_rotation_is_composition_fixed :
  forall m : Machine, IsCompositionFixedRotation (spec_advance m).
Proof. intros m o1 o2 u. reflexivity. Qed.

Example the_rotation_wraps_over_the_group :
  map_over (advance demo) demo.(group_members) = cons 1 (cons 2 (cons 0 nil))
  := eq_refl.

(* -------------------------------------------------------------------------
   R-07-037c: the pending component is swapped exactly as the switch does,
   on the arm of R-07-044's disjunction where a swap exists at all.
   ------------------------------------------------------------------------- *)

Definition Delivery : Type := nat -> nat -> nat -> bool.

Definition spec_delivery (m : Machine) : Delivery :=
  fun _ succ b => m.(pending) succ b.

(* R-07-044's purpose clause, which is owed on both arms of its disjunction
   and delivered by a different mechanism on each: no interrupt state is
   hidden or shared across a partition boundary, so a member begins its
   reaction seeing its own pending bits and no other member's. It carries no
   hypothesis, and that is the repair: written with `pending_arm = true` in
   front it says nothing at all on the static arm, where R-05-165's first
   mode makes it true of every delivery whatever. *)
Definition SeesItsOwnPendingOnly (m : Machine) (d : Delivery) : Prop :=
  forall p s b : nat, d p s b = m.(pending) s b.

(* R-07-037c's own verb, scoped as that entry scopes it, *on the arm of
   R-07-044's disjunction where a swap exists at all*. Its hypothesis is
   inhabited, `demo` being the witness R-05-166 asks for, and it is empty on
   the other arm by construction, which is stated below rather than left to
   be found. *)
Definition SwapsWhereASwapExists (m : Machine) (d : Delivery) : Prop :=
  m.(pending_arm) = true -> forall p s b : nat, d p s b = m.(pending) s b.

Definition DoesNotVaryWithThePredecessor (d : Delivery) : Prop :=
  forall p q s b : nat, d p s b = d q s b.

(* The inhabitation witness R-05-166 asks of that hypothesis is
   `the_two_pending_arms_differ` above, which reads both arms back off the two
   demo machines; it is cited here rather than restated, one conversion being
   enough to carry one fact. *)

(* S31, S31a and S32 (R-07-037c, R-07-044). *)
(*| discharges: R-07-044 |*)
Theorem the_specification_delivery_sees_its_own_pending_only :
  forall m : Machine, SeesItsOwnPendingOnly m (spec_delivery m).
Proof. intros m p s b. reflexivity. Qed.

(*| discharges: R-07-037c |*)
Theorem the_specification_delivery_swaps_where_a_swap_exists :
  forall m : Machine, SwapsWhereASwapExists m (spec_delivery m).
Proof. intros m _ p s b. reflexivity. Qed.

(*| discharges: R-07-037c |*)
Theorem the_specification_delivery_does_not_vary_with_the_predecessor :
  forall m : Machine, DoesNotVaryWithThePredecessor (spec_delivery m).
Proof. intros m p q s b. reflexivity. Qed.

(* S32a: seeing only the successor's own pending bits implies predecessor
   independence. The converse fails for head_member_delivery. The clauses
   are ordered obligations, so only this direction has a separating
   witness. *)
Theorem seeing_its_own_pending_entails_predecessor_independence :
  forall (m : Machine) (d : Delivery),
    SeesItsOwnPendingOnly m d -> DoesNotVaryWithThePredecessor d.
Proof.
  intros m d H p q s b. rewrite (H p s b). rewrite (H q s b). reflexivity.
Qed.

(* R-07-037c also requires pending bits to survive until the next dispatch.
   Delivery cannot express updates, so the model adds per-member files and
   a dispatch step. Preservation by other members' steps implies
   restoration over any dispatch sequence; two alternatives refute it. *)

Definition Files : Type := nat -> nat -> bool.

Definition Step : Type := nat -> nat -> Files -> Files.

(* The specification's step: the member being dispatched reacts, writing
   whatever its reaction writes into its own file, and the step touches no
   other member's. The reaction is arbitrary because what a reaction writes
   is not this entry's subject. *)
Definition step_of (react : nat -> nat -> bool) : Step :=
  fun _ s f u b => if Nat.eqb u s then react u b else f u b.

Definition LeavesEveryOtherMembersBitsAlone (st : Step) : Prop :=
  forall (p s u b : nat) (f : Files),
    Nat.eqb u s = false -> st p s f u b = f u b.

Fixpoint run_dispatches (st : Step) (f : Files) (pred : nat) (l : list nat)
  : Files :=
  match l with
  | nil => f
  | cons s r => run_dispatches st (st pred s f) s r
  end.

(*| discharges: R-07-037c, R-07-044 |*)
Theorem the_specification_step_leaves_every_other_members_bits_alone :
  forall react : nat -> nat -> bool,
    LeavesEveryOtherMembersBitsAlone (step_of react).
Proof. intros react p s u b f H. unfold step_of. rewrite H. reflexivity. Qed.

(* S31c (R-07-037c's second conjunct): the bits a member leaves are the bits
   it finds, across any sequence of dispatches that does not name it. Stated
   of an arbitrary step meeting the clause above and of an arbitrary
   sequence, so it is a property of the discipline and not of one trace. *)
(*| discharges: R-07-037c |*)
Theorem the_bits_a_member_leaves_are_restored_at_its_next_dispatch :
  forall st : Step, LeavesEveryOtherMembersBitsAlone st ->
    forall (l : list nat) (u : nat),
      all_of (fun s => negb (Nat.eqb u s)) l = true ->
      forall (f : Files) (pred b : nat),
        run_dispatches st f pred l u b = f u b.
Proof.
  intros st Hs l. induction l as [ | x r IH ]; intros u Hu f pred b.
  - reflexivity.
  - simpl in Hu. destruct (Nat.eqb u x) eqn:E.
    + discriminate Hu.
    + simpl. rewrite (IH u Hu (st pred x f) x b). exact (Hs pred x u b f E).
Qed.

(* -------------------------------------------------------------------------
   R-07-037d: the members of one group share a confidentiality domain, so a
   member may begin its reaction on the zeroize-class state a sibling left.
   The reviewable obligation is on the composer, and it is a different
   obligation from the one above.
   ------------------------------------------------------------------------- *)

Definition SameLabelGroup (m : Machine) (g : list nat) : bool :=
  all_of (fun u => Nat.eqb (m.(label) u) (m.(label) (head_or g u))) g.

Definition ResidueIsInDomain (m : Machine) (g : list nat) : Prop :=
  SameLabelGroup m g = true.

Lemma all_of_member :
  forall (p : nat -> bool) (l : list nat) (u : nat),
    all_of p l = true -> any_of (fun x => Nat.eqb x u) l = true -> p u = true.
Proof.
  intros p l. induction l as [ | x r IH ]; intros u Ha Ho.
  - discriminate Ho.
  - simpl in Ha. destruct (andb_split _ _ Ha) as [ Hx Hr ].
    simpl in Ho. destruct (Nat.eqb x u) eqn:E.
    + rewrite <- (nat_eqb_true x u E). exact Hx.
    + exact (IH u Hr Ho).
Qed.

(* S33 (R-07-037d): in an admissible group every observation of a sibling's
   residue is an observation inside one label, stated of an arbitrary group
   and an arbitrary label assignment. *)
(*| discharges: R-07-037d |*)
Theorem an_admissible_group_keeps_the_residue_in_domain :
  forall (m : Machine) (g : list nat) (u v : nat),
    SameLabelGroup m g = true ->
    any_of (fun x => Nat.eqb x u) g = true ->
    any_of (fun x => Nat.eqb x v) g = true ->
    m.(label) u = m.(label) v.
Proof.
  intros m g u v Hg Hu Hv.
  pose proof (all_of_member _ g u Hg Hu) as Au.
  pose proof (all_of_member _ g v Hg Hv) as Av.
  destruct g as [ | x r ]; [ discriminate Hu | ].
  rewrite (nat_eqb_true _ _ Au), (nat_eqb_true _ _ Av). reflexivity.
Qed.

(* R-07-037d's third accept clause, which is the permissive reading's own
   limit: no member may assume the residue is any particular sibling's. An
   inference is stated as a partial map from a member to the sibling it
   claims left the residue, and the specification names none. *)
Definition Inference : Type := nat -> option nat.

Definition spec_inference : Inference := fun _ => None.

Definition ClaimsNoParticularSibling (f : Inference) : Prop :=
  forall s : nat, f s = None.

(* S34 (R-07-037d). *)
(*| discharges: R-07-037d |*)
Theorem the_specification_claims_no_particular_sibling :
  ClaimsNoParticularSibling spec_inference.
Proof. intros s. reflexivity. Qed.

(* And why the claim would be wrong and not merely unlicensed: the residue
   at a class is whatever the last member to touch that class left, so a
   member that touched nothing leaves its predecessor's predecessor's
   value standing. The trace below computes that. *)
Definition Residue : Type := nat -> nat.

Definition leaves (writer : nat) (touches : nat -> bool) (r : Residue) : Residue :=
  fun c => if touches c then writer else r c.

(* =========================================================================
   The generated families (R-05-166). Each is produced from the
   specification's own structure rather than authored member by member,
   every member is decided as one conversion, and the family fact is stated
   again as a quantifier over the index so that a family is refused for a
   reason rather than by a computation over the members it happens to have.
   ========================================================================= *)

(* -------------------------------------------------------------------------
   Family 1: every boolean enumeration over the closed invocation set. The
   five members give 32 predicates and exactly one of them is the frozen
   surface, which is R-07-031a's *the surface the frozen ABI specifies* as
   a computation.
   ------------------------------------------------------------------------- *)

Definition admits_of_mask (n : nat) : Invocation -> bool :=
  fun i => bit_at (index_of i) n.

Definition surface_mask_ok (n : nat) : bool :=
  all_of (admits_of_mask n) all_invocations.

Definition all_masks : list nat := upto (two_pow (count_of all_invocations)).

Example there_are_thirty_two_boolean_enumerations :
  count_of all_masks = 32 := eq_refl.

(* One conversion refusing thirty-one and admitting one. *)
Example only_the_full_enumeration_is_the_frozen_surface :
  filter_of surface_mask_ok all_masks = cons 31 nil := eq_refl.

(* S35: the same content as a quantifier over the index. The 31 is two to
   the five less one, and the five is R-07-031b's. *)
Theorem no_proper_boolean_enumeration_is_the_frozen_surface :
  forall n : nat, Nat.ltb n 31 = true -> surface_mask_ok n = false.
Proof.
  intros n H. do 31 (destruct n as [ | n ]; [ reflexivity | ]). discriminate H.
Qed.

Example the_full_enumeration_admits_every_member :
  all_of (admits_of_mask 31) all_invocations = true
  /\ map_over (admits_of_mask 30) all_invocations
     = cons false (cons true (cons true (cons true (cons true nil)))) :=
  conj eq_refl eq_refl.

(* -------------------------------------------------------------------------
   Family 2: deletions, insertions and transpositions over the numbered
   sequence. Two families are refused and one is not, and that contrast is
   reading 2 machine-checked rather than argued.
   ------------------------------------------------------------------------- *)

Example the_deletions_of_the_surface :
  deletions_inv spec_surface
  = cons (cons Receive (cons PollSiteYield (cons GrantRedeem (cons Revoke nil))))
    (cons (cons Send (cons PollSiteYield (cons GrantRedeem (cons Revoke nil))))
    (cons (cons Send (cons Receive (cons GrantRedeem (cons Revoke nil))))
    (cons (cons Send (cons Receive (cons PollSiteYield (cons Revoke nil))))
    (cons (cons Send (cons Receive (cons PollSiteYield (cons GrantRedeem nil))))
     nil)))) := eq_refl.

Example the_generated_weakening_family_size :
  count_of (refused_weakenings spec_surface) = 11
  /\ count_of (deletions_inv spec_surface) = 5
  /\ count_of (insertions_inv spec_surface) = 6
  /\ count_of (transpositions_inv spec_surface) = 4 :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* S36: every deletion and every insertion is refused, as one conversion. *)
Example every_generated_weakening_is_refused :
  all_of (fun w => negb (frozen_surface w)) (refused_weakenings spec_surface)
  = true := eq_refl.

(* S36a: and per family, so a family that stopped biting is visible rather
   than absorbed by the conjunction above. *)
Example every_deletion_leaves_a_member_unnumbered :
  all_of (fun w => negb (frozen_surface w)) (deletions_inv spec_surface)
  = true := eq_refl.

Example every_insertion_numbers_a_member_twice :
  all_of (fun w => negb (frozen_surface w)) (insertions_inv spec_surface)
  = true := eq_refl.

(* S36b: and the family that is not refused, which is the whole of reading
   2. A permutation of the sequence is still the frozen surface because
   R-07-031b fixes the set and leaves the numbers to the composition
   (gap d). *)
Example every_transposition_is_still_a_frozen_surface :
  all_of frozen_surface (transpositions_inv spec_surface) = true := eq_refl.

Example the_transpositions_of_the_surface :
  transpositions_inv spec_surface
  = cons (cons Receive (cons Send (cons PollSiteYield (cons GrantRedeem
      (cons Revoke nil)))))
    (cons (cons Send (cons PollSiteYield (cons Receive (cons GrantRedeem
      (cons Revoke nil)))))
    (cons (cons Send (cons Receive (cons GrantRedeem (cons PollSiteYield
      (cons Revoke nil)))))
    (cons (cons Send (cons Receive (cons PollSiteYield (cons Revoke
      (cons GrantRedeem nil))))) nil))) := eq_refl.

(* The three families as quantifiers over the index. *)
Theorem no_deletion_is_the_frozen_surface :
  forall n : nat, Nat.ltb n 5 = true ->
    frozen_surface (drop_at_inv n spec_surface) = false.
Proof.
  intros n. destruct n as [ | [ | [ | [ | [ | n ] ] ] ] ];
    intros H; first [ reflexivity | discriminate H ].
Qed.

Theorem no_insertion_is_the_frozen_surface :
  forall n : nat, Nat.ltb n 6 = true ->
    frozen_surface (insert_at_inv n Send spec_surface) = false.
Proof.
  intros n. destruct n as [ | [ | [ | [ | [ | [ | n ] ] ] ] ] ];
    intros H; first [ reflexivity | discriminate H ].
Qed.

Theorem every_transposition_index_is_still_the_frozen_surface :
  forall n : nat, frozen_surface (swap_at_inv n spec_surface) = true.
Proof.
  intros n. apply (no_transposition_leaves_the_frozen_surface n spec_surface).
  reflexivity.
Qed.

(* And the three families again against `IsTheFrozenSurface` rather than
   against the boolean that decides it, which is what completeness buys: a
   deletion and an insertion are refused by the obligation R-07-031b states
   and not only by this file's decision procedure, and a transposition meets
   it. Without this every refusal above would be a refutation of
   `frozen_surface` and the central Prop of this section would have none. *)
Theorem no_deletion_meets_the_frozen_surface_obligation :
  forall n : nat, Nat.ltb n 5 = true ->
    ~ IsTheFrozenSurface (drop_at_inv n spec_surface).
Proof.
  intros n H. apply frozen_surface_refusal.
  exact (no_deletion_is_the_frozen_surface n H).
Qed.

Theorem no_insertion_meets_the_frozen_surface_obligation :
  forall n : nat, Nat.ltb n 6 = true ->
    ~ IsTheFrozenSurface (insert_at_inv n Send spec_surface).
Proof.
  intros n H. apply frozen_surface_refusal.
  exact (no_insertion_is_the_frozen_surface n H).
Qed.

Theorem every_transposition_meets_the_frozen_surface_obligation :
  forall n : nat, IsTheFrozenSurface (swap_at_inv n spec_surface).
Proof.
  intros n. apply (no_transposition_leaves_the_frozen_surface_obligation n).
  exact the_specification_surface_is_the_frozen_one.
Qed.

(* -------------------------------------------------------------------------
   Family 3: every peer readiness state of a four-endpoint machine, and the
   family of transfers that cross to an unready peer below an index.
   ------------------------------------------------------------------------- *)

Definition probe_message : Message :=
  {| msg_regs := cons 0 (cons 1 nil); msg_caps := cons 7 nil |}.

Definition probe_badge : Badge := cons true (cons false (cons true nil)).

Definition offer_into (e : nat) : Offer :=
  {| offer_from := 0; offer_at := e; offer_carries := probe_message;
     offer_badge := probe_badge |}.

Example the_probe_message_and_the_probe_badge :
  probe_message.(msg_regs) = cons 0 (cons 1 nil)
  /\ probe_message.(msg_caps) = cons 7 nil
  /\ probe_badge = cons true (cons false (cons true nil))
  /\ badge_ok demo probe_badge = true
  /\ map_over offer_at (cons (offer_into 0) (cons (offer_into 3) nil))
     = cons 0 (cons 3 nil) :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

Definition readiness_of (n : nat) : Readiness := fun e => bit_at e n.

Fixpoint bools_eqb (l r : list bool) : bool :=
  match l, r with
  | nil, nil => true
  | cons a s, cons b t => andb (same_bool a b) (bools_eqb s t)
  | _, _ => false
  end.

(* The row comparison's own floor: it agrees only where every position
   agrees and only where the two rows are the same length, so a family
   conversion below decides all four endpoints rather than one of them. *)
Example bools_eqb_decides_position_by_position :
  bools_eqb nil nil = true
  /\ bools_eqb (cons true nil) (cons true nil) = true
  /\ bools_eqb (cons true nil) (cons false nil) = false
  /\ bools_eqb (cons true (cons false nil)) (cons true (cons true nil)) = false
  /\ bools_eqb nil (cons true nil) = false
  /\ bools_eqb (cons true nil) nil = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))).

Definition outcome_row (n : nat) : list bool :=
  map_over (fun e => negb (is_refused (said spec_transfer empty_kernel
                                            (readiness_of n) (offer_into e))))
           (upto demo.(endpoint_count)).

Definition readiness_row (n : nat) : list bool :=
  map_over (fun e => readiness_of n e) (upto demo.(endpoint_count)).

Example there_are_sixteen_readiness_states :
  count_of (upto (two_pow demo.(endpoint_count))) = 16 := eq_refl.

(* S37: over every one of the sixteen readiness states of the demo machine,
   the transfer rendezvouses exactly where the peer is ready and refuses
   exactly where it is not. One conversion over the whole family. *)
Example the_rendezvous_or_refusal_family_agrees_with_the_readiness_state :
  all_of (fun n => bools_eqb (outcome_row n) (readiness_row n))
         (upto (two_pow demo.(endpoint_count))) = true := eq_refl.

(* S37a: the same content over an arbitrary readiness index and an
   arbitrary endpoint, which is stronger than the enumeration and is what
   makes the enumeration a check rather than the claim. *)
Theorem every_readiness_state_decides_the_outcome :
  forall n e : nat,
    is_refused (said spec_transfer empty_kernel (readiness_of n) (offer_into e))
    = negb (bit_at e n).
Proof.
  intros n e.
  exact (the_outcome_is_the_readiness_bit empty_kernel (readiness_of n)
                                          (offer_into e)).
Qed.

(* The family of transfers that cross to an unready peer at every endpoint
   below an index: `optimistic_at 0` is the specification's own behaviour
   and every later member breaks R-07-029a. *)
Definition optimistic_at (k : nat) : Transfer := fun kn st o =>
  pair kn (if orb (st o.(offer_at)) (Nat.ltb o.(offer_at) k)
           then Transferred o.(offer_carries) else Refused).

Definition refuses_where_unready (t : Transfer) : bool :=
  all_of (fun e => is_refused (said t empty_kernel (fun _ => false)
                                    (offer_into e)))
         (upto demo.(endpoint_count)).

Example the_optimistic_family_is_refused_from_its_first_member :
  map_over (fun k => refuses_where_unready (optimistic_at k))
           (upto (S demo.(endpoint_count)))
  = cons true (cons false (cons false (cons false (cons false nil))))
  := eq_refl.

Theorem no_optimistic_transfer_refuses_where_the_peer_is_unready :
  forall k : nat, Nat.ltb 0 k = true -> Nat.ltb k 5 = true ->
    refuses_where_unready (optimistic_at k) = false.
Proof.
  intros k. destruct k as [ | [ | [ | [ | [ | k ] ] ] ] ];
    intros H1 H2; first [ reflexivity | discriminate H1 | discriminate H2 ].
Qed.

(* -------------------------------------------------------------------------
   Family 4: deletions and insertions over the object inventory. The two
   conjuncts of `inventory_ok` are shown separate by two families, one
   breaking each.
   ------------------------------------------------------------------------- *)

Fixpoint drop_at_nm (n : nat) (l : list Nameable) : list Nameable :=
  match n, l with
  | 0, cons _ r => r
  | 0, nil => nil
  | S k, cons a r => cons a (drop_at_nm k r)
  | S _, nil => nil
  end.

Fixpoint insert_at_nm (n : nat) (c : Nameable) (l : list Nameable)
  : list Nameable :=
  match n, l with
  | 0, _ => cons c l
  | S k, cons a r => cons a (insert_at_nm k c r)
  | S _, nil => cons c nil
  end.

Definition inventory_deletions : list (list Nameable) :=
  map_over (fun n => drop_at_nm n spec_inventory) (upto (count_of spec_inventory)).

Definition inventory_insertions_of (c : Nameable) : list (list Nameable) :=
  map_over (fun n => insert_at_nm n c spec_inventory)
           (upto (S (count_of spec_inventory))).

Example the_inventory_family_sizes :
  count_of inventory_deletions = 3
  /\ count_of (inventory_insertions_of NReplyObject) = 4 := conj eq_refl eq_refl.

(* S38: every deletion is refused, and it is refused by the occurrence
   conjunct while the object conjunct still holds. *)
Example every_inventory_deletion_leaves_a_class_unnamed :
  all_of (fun l => andb (all_of is_object l)
                        (negb (all_of (fun c => Nat.eqb (occurrences_nm c l) 1)
                                      object_classes)))
         inventory_deletions = true := eq_refl.

(* S38a: a fourth class that is a table breaks the object conjunct and
   leaves the occurrence conjunct standing, which is the other half of the
   separation. *)
Example an_inserted_table_breaks_only_the_object_conjunct :
  all_of (fun l => andb (negb (all_of is_object l))
                        (all_of (fun c => Nat.eqb (occurrences_nm c l) 1)
                                object_classes))
         (inventory_insertions_of NGrantTable) = true := eq_refl.

(* S38b: and R-07-027a's own refused class, which breaks the same conjunct
   for the same reason: a reply object is not an object class. *)
Example an_inserted_reply_object_breaks_only_the_object_conjunct :
  all_of (fun l => andb (negb (all_of is_object l))
                        (all_of (fun c => Nat.eqb (occurrences_nm c l) 1)
                                object_classes))
         (inventory_insertions_of NReplyObject) = true := eq_refl.

(* S38c: a duplicated class breaks the occurrence conjunct alone. *)
Example a_duplicated_class_breaks_only_the_occurrence_conjunct :
  all_of (fun l => andb (all_of is_object l)
                        (negb (all_of (fun c => Nat.eqb (occurrences_nm c l) 1)
                                      object_classes)))
         (inventory_insertions_of NEndpoint) = true := eq_refl.

Example every_inventory_weakening_is_refused :
  all_of (fun l => negb (inventory_ok l))
         (app inventory_deletions
              (app (inventory_insertions_of NGrantTable)
                   (app (inventory_insertions_of NReplyObject)
                        (inventory_insertions_of NEndpoint)))) = true := eq_refl.

Theorem no_inventory_deletion_is_closed :
  forall n : nat, Nat.ltb n 3 = true ->
    inventory_ok (drop_at_nm n spec_inventory) = false.
Proof.
  intros n. destruct n as [ | [ | [ | n ] ] ];
    intros H; first [ reflexivity | discriminate H ].
Qed.

Theorem no_fourth_class_is_closed :
  forall n : nat, Nat.ltb n 4 = true ->
    inventory_ok (insert_at_nm n NReplyObject spec_inventory) = false.
Proof.
  intros n. destruct n as [ | [ | [ | [ | n ] ] ] ];
    intros H; first [ reflexivity | discriminate H ].
Qed.

(* And both families again against the obligation rather than against the
   boolean that decides it, which `inventory_ok_complete` is what makes
   available. Without this the two theorems above would refute a decision
   procedure and `InventoryIsClosedAtThree` would carry no refutation, which
   is the shape the frozen surface's own families are held to. *)
Lemma inventory_refusal :
  forall l : list Nameable,
    inventory_ok l = false -> ~ InventoryIsClosedAtThree l.
Proof.
  intros l H C. rewrite (inventory_ok_complete l C) in H. discriminate H.
Qed.

Theorem no_inventory_deletion_meets_the_obligation :
  forall n : nat, Nat.ltb n 3 = true ->
    ~ InventoryIsClosedAtThree (drop_at_nm n spec_inventory).
Proof.
  intros n H. apply inventory_refusal. exact (no_inventory_deletion_is_closed n H).
Qed.

Theorem no_fourth_class_meets_the_obligation :
  forall n : nat, Nat.ltb n 4 = true ->
    ~ InventoryIsClosedAtThree (insert_at_nm n NReplyObject spec_inventory).
Proof.
  intros n H. apply inventory_refusal. exact (no_fourth_class_is_closed n H).
Qed.

(* -------------------------------------------------------------------------
   Family 5: the badge space at the declared width and at its neighbours.
   Gap a is why this is a family rather than a figure.
   ------------------------------------------------------------------------- *)

Example the_badges_of_width_two :
  badges 2 = cons (cons true (cons true nil))
             (cons (cons true (cons false nil))
             (cons (cons false (cons true nil))
             (cons (cons false (cons false nil)) nil))) := eq_refl.

Example there_are_eight_badges_at_the_declared_width :
  count_of (badges demo.(badge_width)) = 8 := eq_refl.

Example every_badge_of_the_declared_width_is_admitted :
  all_of (badge_ok demo) (badges demo.(badge_width)) = true := eq_refl.

Example no_badge_of_a_neighbouring_width_is_admitted :
  all_of (fun b => negb (badge_ok demo b))
         (app (badges 2) (badges 4)) = true := eq_refl.

(* =========================================================================
   Refutation witnesses over the frozen surface (R-05-166, R-07-031a,
   R-07-031b, R-07-030). Each is an alternative construction no index above
   generates, and each is shown to satisfy the obligations it does not
   break, so what refutes it is the named defect rather than the shape of
   the construction.
   ========================================================================= *)

Definition Numbering : Type := Act -> bool.

Definition NumbersEveryInvocation (f : Numbering) : Prop :=
  forall i : Invocation, f (act_of i) = true.

(* Stated against R-07-031b's own criterion for what may be numbered and not
   against `numbered_act`'s body. The second reading would be an implication
   from a hypothesis to itself: true of any body whatever, including one that
   numbered an act the entry excludes, and so a discharge of nothing. Written
   this way a `numbered_act` that admitted a sixth act fails it. *)
Definition NumbersNothingElse (f : Numbering) : Prop :=
  forall a : Act, is_the_act_of_an_invocation a = false -> f a = false.

(*| discharges: R-07-031b |*)
Theorem the_specification_numbering_discharges_both :
  NumbersEveryInvocation numbered_act /\ NumbersNothingElse numbered_act.
Proof.
  split.
  - intros i. destruct i; reflexivity.
  - intros a H. destruct a; first [ discriminate H | reflexivity ].
Qed.

(* The trap-shaped cut, which is the reading R-07-031b's first accept clause
   refuses. It is stated of every admissible trap surface rather than of the
   one value this file names, so the result does not turn on how gap i is
   answered: whatever carries the compositor's request, the exception surface
   traps and the criterion excludes it from the numbering, so no admissible
   trap surface is the ABI's cut. That is reading 3 under the parameter, and
   it is what reading 3 still claims. *)
Theorem no_admissible_trap_surface_is_the_abi_cut :
  forall t : TrapSurface, AdmissibleTrapSurface t ->
    NumbersEveryInvocation t /\ ~ NumbersNothingElse t.
Proof.
  intros t A. destruct A as [ Hi [ Hx _ ] ].
  split.
  - intros i. exact (Hi i).
  - intros H. rewrite (H ASynchronousException eq_refl) in Hx. discriminate Hx.
Qed.

Theorem the_trap_shaped_cut_over_collects :
  NumbersEveryInvocation traps_act /\ ~ NumbersNothingElse traps_act.
Proof.
  exact (no_admissible_trap_surface_is_the_abi_cut traps_act
           the_files_own_trap_surface_is_admissible).
Qed.

Theorem the_syscall_carried_cut_over_collects :
  NumbersEveryInvocation traps_with_the_schedule_transitions
  /\ ~ NumbersNothingElse traps_with_the_schedule_transitions.
Proof.
  exact (no_admissible_trap_surface_is_the_abi_cut
           traps_with_the_schedule_transitions
           the_syscall_carried_trap_surface_is_admissible).
Qed.

(* A numbering that gives the schedule transitions ABI numbers, which is the
   other half of gap i and the half the register does close: whatever carries
   the compositor's request, R-07-031b's cut is what the ABI numbers and a
   focus rebinding is not one of the five. It numbers every invocation, so
   what refutes it is the three added acts. *)
Definition schedule_numbering : Numbering := fun a =>
  orb (numbered_act a) (any_of (fun s => act_eqb s a) schedule_transitions).

Theorem the_schedule_numbering_is_refuted :
  NumbersEveryInvocation schedule_numbering
  /\ ~ NumbersNothingElse schedule_numbering.
Proof.
  split.
  - intros i. destruct i; reflexivity.
  - intros H. discriminate (H AFocusRebind eq_refl).
Qed.

(* And a numbering that gives a notification half a number, which is reading
   4 refuted rather than computed: R-08-032 makes the signal a store and
   R-07-039 makes the receive ordinary loads, so neither is an act a
   principal requests by trapping in and the criterion excludes both. A
   construction that numbers one is the shape the emptiness of the
   notification group had no refutation of. *)
Definition notification_numbering : Numbering := fun a =>
  orb (numbered_act a)
      (orb (act_eqb a ANotifySignal) (act_eqb a ANotifyReceive)).

Theorem the_notification_numbering_is_refuted :
  NumbersEveryInvocation notification_numbering
  /\ ~ NumbersNothingElse notification_numbering.
Proof.
  split.
  - intros i. destruct i; reflexivity.
  - intros H. discriminate (H ANotifySignal eq_refl).
Qed.

Example the_two_added_numberings_agree_with_the_specification_elsewhere :
  filter_of (fun a => negb (same_bool (numbered_act a) (schedule_numbering a)))
            all_acts
  = cons AFocusRebind (cons ARungSelect (cons ASuspend nil))
  /\ filter_of (fun a => negb (same_bool (numbered_act a)
                                         (notification_numbering a))) all_acts
  = cons ANotifySignal (cons ANotifyReceive nil) := conj eq_refl eq_refl.

(* An io_uring-style surface: a submission-queue opcode given a number, so
   an opcode dispatch re-enters privileged code. It numbers the five
   correctly, which is what makes the added opcode and not a different
   table the thing R-07-030 refuses. *)
Definition iouring_numbering : Numbering := fun a =>
  orb (numbered_act a) (act_eqb a ASubmissionQueueOpcode).

Theorem the_iouring_numbering_is_refuted :
  NumbersEveryInvocation iouring_numbering /\ ~ NumbersNothingElse iouring_numbering.
Proof.
  split.
  - intros i. destruct i; reflexivity.
  - intros H. discriminate (H ASubmissionQueueOpcode eq_refl).
Qed.

(* R-07-027a's first arm not taken: a fifth ABI group carrying a reply act.
   It breaks the same clause and nothing else, which is what makes it an
   amendment under R-18-034 rather than an extension of the freeze. *)
Definition fifth_group_numbering : Numbering := fun a =>
  orb (numbered_act a) (act_eqb a AReplyInvocation).

Theorem the_fifth_group_numbering_is_refuted :
  NumbersEveryInvocation fifth_group_numbering
  /\ ~ NumbersNothingElse fifth_group_numbering.
Proof.
  split.
  - intros i. destruct i; reflexivity.
  - intros H. discriminate (H AReplyInvocation eq_refl).
Qed.

(* And the other side of the separation: a surface that numbers nothing but
   the five and drops one of them satisfies the second clause outright and
   breaks the first, so the two are not one obligation stated twice. *)
Definition short_numbering : Numbering := fun a =>
  andb (numbered_act a) (negb (act_eqb a ARevoke)).

Theorem the_short_numbering_drops_a_member :
  ~ NumbersEveryInvocation short_numbering /\ NumbersNothingElse short_numbering.
Proof.
  split.
  - intros H. discriminate (H Revoke).
  - intros a H. destruct a; first [ discriminate H | reflexivity ].
Qed.

(* Reading 4's own refutation, which the census could not be: a grouping that
   files the poll-site yield under the notification group, on the reading
   that a yield is a partition waiting for one. It agrees with the
   specification on the other four members and still covers the five, so what
   refutes it is the member it files and not a different table. *)
Definition notifying_grouping : Grouping := fun i =>
  match i with PollSiteYield => NotificationGroup | _ => group_of i end.

Theorem the_notifying_grouping_fills_the_notification_group :
  ~ TheNotificationGroupIsEmpty notifying_grouping
  /\ ~ AssignsTheGroupsTheEntryAssigns notifying_grouping.
Proof.
  split.
  - intros H. discriminate (H PollSiteYield).
  - intros [ _ [ _ [ H _ ] ] ]. discriminate H.
Qed.

(* And it breaks the entry's assignment at the one member it moves, meeting
   the other four clauses, so what refutes it is that member and not a
   different table. *)
Theorem the_notifying_grouping_keeps_the_four_clauses_it_does_not_break :
  notifying_grouping Send = EndpointGroup
  /\ notifying_grouping Receive = EndpointGroup
  /\ notifying_grouping GrantRedeem = RevocationGroup
  /\ notifying_grouping Revoke = RevocationGroup.
Proof. exact (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))). Qed.

(* The grouping the coverage clause could not refuse, kept as the witness of
   why it could not: it files every one of the five under the group
   R-07-031b says is empty, and the census the withdrawn clause summed still
   answers five of it. *)
Definition all_notification_grouping : Grouping := fun _ => NotificationGroup.

Theorem the_all_notification_grouping_is_refuted :
  ~ TheNotificationGroupIsEmpty all_notification_grouping
  /\ ~ AssignsTheGroupsTheEntryAssigns all_notification_grouping.
Proof.
  split.
  - intros H. discriminate (H Send).
  - intros [ H _ ]. discriminate H.
Qed.

Example the_withdrawn_coverage_clause_answered_five_of_it :
  count_of (app (filter_of (fun i => group_eqb (all_notification_grouping i)
                                                EndpointGroup) all_invocations)
           (app (filter_of (fun i => group_eqb (all_notification_grouping i)
                                                NotificationGroup) all_invocations)
           (app (filter_of (fun i => group_eqb (all_notification_grouping i)
                                                PartitionContextGroup) all_invocations)
                (filter_of (fun i => group_eqb (all_notification_grouping i)
                                                RevocationGroup) all_invocations)))) = 5
  /\ census all_notification_grouping NotificationGroup = 5 :=
  conj eq_refl eq_refl.

Example the_notifying_grouping_moves_one_member_and_one_census :
  map_over (fun i => same_bool (group_eqb (notifying_grouping i) (group_of i))
                               true) all_invocations
  = cons true (cons true (cons false (cons true (cons true nil))))
  /\ map_over (census notifying_grouping) all_groups
     = cons 2 (cons 1 (cons 0 (cons 2 nil)))
  /\ map_over (census group_of) all_groups
     = cons 2 (cons 0 (cons 1 (cons 2 nil))) :=
  conj eq_refl (conj eq_refl eq_refl).

(* A dispatcher that reads its opcode out of memory rather than out of the
   trap's own number: R-07-030's submission-queue surface as a
   construction. *)
Definition submission_queue_dispatch : Dispatcher := fun o n =>
  nth_inv spec_surface (o n).

Definition quiet_memory : Observation := fun _ => 0.

Definition loaded_memory : Observation := fun _ => 4.

Theorem the_submission_queue_dispatch_is_refuted :
  ~ DispatchesByTheNumberAlone submission_queue_dispatch.
Proof.
  intros H. discriminate (H quiet_memory loaded_memory 0).
Qed.

(* And it agrees with the specification wherever the memory happens to hold
   the number, so what refutes it is the read and not a different table. *)
Example the_submission_queue_dispatch_agrees_where_the_memory_agrees :
  submission_queue_dispatch (fun n => n) 2 = spec_dispatch quiet_memory 2
  /\ submission_queue_dispatch quiet_memory 2 = Some Send
  /\ submission_queue_dispatch loaded_memory 2 = Some Revoke
  /\ quiet_memory 2 = 0 /\ loaded_memory 2 = 4 :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* =========================================================================
   Refutation witnesses over the inventory (R-07-027a, R-08-004d).
   ========================================================================= *)

Definition table_designation : Designation := fun c =>
  if Nat.eqb c 3 then NGrantTable else NEndpoint.

Theorem the_table_designation_is_refuted :
  ~ DesignatesOnlyObjects table_designation.
Proof. intros H. discriminate (H 3). Qed.

(* And it names an object at every other index, so what refutes it is the
   one edge R-08-004d places outside the object classes. *)
Example the_table_designation_names_objects_everywhere_else :
  all_of (fun c => is_object (table_designation c)) (cons 0 (cons 1 (cons 2 nil)))
  = true /\ is_object (table_designation 3) = false := conj eq_refl eq_refl.

(* A lifecycle map that lets the schedule table be revoked, which is what
   R-11-024's rung change would be if the table were an object. *)
Definition table_lifecycle : Lifecycles := fun c op =>
  orb (is_object c) (nameable_eqb c NScheduleTable).

Theorem the_table_lifecycle_is_refuted :
  ~ NoTableHasALifecycle table_lifecycle
  /\ DistinguishesTheClassesFromTheTables table_lifecycle.
Proof.
  split.
  - intros H. discriminate (H NScheduleTable LRevoke eq_refl).
  - exists NEndpoint. exists LRevoke. exact (conj eq_refl eq_refl).
Qed.

(* And the other side of that separation: a map that admits nothing keeps
   every table out and draws no distinction at all, so the two clauses are
   separate obligations and the second is what refuses this construction. *)
Definition frozen_lifecycle : Lifecycles := fun _ _ => false.

Theorem the_frozen_lifecycle_states_nothing :
  NoTableHasALifecycle frozen_lifecycle
  /\ ~ DistinguishesTheClassesFromTheTables frozen_lifecycle.
Proof.
  split.
  - intros c op H. reflexivity.
  - intros [ c [ op [ _ H ] ] ]. discriminate H.
Qed.

(* =========================================================================
   Refutation witnesses over the return path (R-07-027a, R-04-008,
   R-15-007, R-07-035).

   Four constructions, four clauses, and each construction satisfies the
   three it does not break: that is what makes *no reply object survives* a
   refutation of something rather than the absence of a constructor.
   ========================================================================= *)

Definition reply_object_return : ReturnPath :=
  {| rp_classes := cons NReplyObject nil; rp_otypes := 0; rp_mints := false;
     rp_act := ASend |}.

Theorem the_reply_object_return_spends_a_class :
  ~ SpendsNoObjectClass reply_object_return
  /\ SpendsNoObjectType reply_object_return
  /\ MintsNothingAtRuntime reply_object_return
  /\ RepliesByAnAdmittedInvocation reply_object_return.
Proof.
  split; [ intros H; discriminate H | ].
  split; [ reflexivity | split; reflexivity ].
Qed.

(* R-07-027a's second arm not taken: a one-shot linear reply capability
   sealed with an object type the kernel mints at runtime. It spends no
   object class, so what refutes it is the type and the mint. *)
Definition sealed_reply_return : ReturnPath :=
  {| rp_classes := nil; rp_otypes := 1; rp_mints := true; rp_act := ASend |}.

Theorem the_sealed_reply_return_spends_a_type_and_mints :
  SpendsNoObjectClass sealed_reply_return
  /\ ~ SpendsNoObjectType sealed_reply_return
  /\ ~ MintsNothingAtRuntime sealed_reply_return
  /\ RepliesByAnAdmittedInvocation sealed_reply_return.
Proof.
  split; [ reflexivity | ].
  split; [ intros H; discriminate H | ].
  split; [ intros H; discriminate H | reflexivity ].
Qed.

(* The two clauses that construction breaks are separate, and this is what
   shows it: a sealed reply capability minted at composition time spends
   the object type and mints nothing at runtime. *)
Definition composition_sealed_return : ReturnPath :=
  {| rp_classes := nil; rp_otypes := 1; rp_mints := false; rp_act := ASend |}.

Theorem the_composition_sealed_return_separates_the_type_from_the_mint :
  SpendsNoObjectClass composition_sealed_return
  /\ ~ SpendsNoObjectType composition_sealed_return
  /\ MintsNothingAtRuntime composition_sealed_return
  /\ RepliesByAnAdmittedInvocation composition_sealed_return.
Proof.
  split; [ reflexivity | ].
  split; [ intros H; discriminate H | split; reflexivity ].
Qed.

(* And the fifth-group arm again, from the return path's side: it spends no
   class, no type and no runtime mint, and replies by an act the frozen
   surface does not number. *)
Definition fifth_group_return : ReturnPath :=
  {| rp_classes := nil; rp_otypes := 0; rp_mints := false;
     rp_act := AReplyInvocation |}.

Theorem the_fifth_group_return_replies_by_an_unnumbered_act :
  SpendsNoObjectClass fifth_group_return
  /\ SpendsNoObjectType fifth_group_return
  /\ MintsNothingAtRuntime fifth_group_return
  /\ ~ RepliesByAnAdmittedInvocation fifth_group_return.
Proof.
  split; [ reflexivity | ].
  split; [ reflexivity | ].
  split; [ reflexivity | intros H; discriminate H ].
Qed.

(* R-07-027a's own ground for the badge arm being available at all: with no
   blocking call there is no parked request for a reply object to
   represent. The specification parks nothing at any offer sequence, which
   is what leaves the reply object with nothing to stand for. *)
Definition three_offers : list Offer :=
  cons (offer_into 0) (cons (offer_into 1) (cons (offer_into 2) nil)).

Example the_specification_parks_nothing_across_a_re_offer_sequence :
  count_of (held (run_offers spec_transfer empty_kernel (fun _ => false)
                             three_offers)) = 0 := eq_refl.

(* The four return paths read back field by field, and the offer sequence
   read back endpoint by endpoint, so a figure the refutations above turn
   on is a conversion here rather than a number nothing checks. *)
Example the_four_return_paths_declare :
  map_over rp_otypes (cons badge_return (cons reply_object_return
    (cons sealed_reply_return (cons composition_sealed_return
    (cons fifth_group_return nil)))))
  = cons 0 (cons 0 (cons 1 (cons 1 (cons 0 nil))))
  /\ map_over rp_mints (cons badge_return (cons reply_object_return
    (cons sealed_reply_return (cons composition_sealed_return
    (cons fifth_group_return nil)))))
  = cons false (cons false (cons true (cons false (cons false nil))))
  /\ map_over rp_act (cons badge_return (cons reply_object_return
    (cons sealed_reply_return (cons composition_sealed_return
    (cons fifth_group_return nil)))))
  = cons ASend (cons ASend (cons ASend (cons ASend
    (cons AReplyInvocation nil))))
  /\ reply_object_return.(rp_classes) = cons NReplyObject nil :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example the_re_offer_sequence_visits_three_endpoints :
  map_over offer_at three_offers = cons 0 (cons 1 (cons 2 nil))
  /\ count_of three_offers = 3 := conj eq_refl eq_refl.

(* =========================================================================
   Refutation witnesses over the transfer (R-07-029, R-07-029a, R-07-037a).

   Five obligations and five constructions, each breaking exactly one: that
   is what makes reading 12 a result rather than a modelling preference.
   ========================================================================= *)

(* An endpoint that parks the offer it cannot satisfy, which is the
   blocked-partition queue R-07-029a says does not exist. It refuses
   correctly, leaves nobody waiting and resumes nobody, so what refutes it
   is the kernel state it accumulates. *)
Definition queueing_transfer : Transfer := fun k st o =>
  if st o.(offer_at)
  then pair k (Transferred o.(offer_carries))
  else pair {| held := cons {| parked_from := o.(offer_from);
                               parked_at := o.(offer_at) |} (held k);
               waiting := waiting k; runnable := runnable k |} Refused.

Theorem the_queueing_transfer_parks_a_request :
  RefusesWithNoReadyPeer queueing_transfer
  /\ RendezvousWithAReadyPeer queueing_transfer
  /\ ~ ParksNothing queueing_transfer
  /\ LeavesNoPartitionWaiting queueing_transfer
  /\ ResumesNoPartition queueing_transfer.
Proof.
  split; [ intros k st o H; unfold said, queueing_transfer; rewrite H;
           reflexivity | ].
  split; [ intros k st o H; unfold said, queueing_transfer; rewrite H;
           reflexivity | ].
  split.
  - intros H. discriminate (H empty_kernel (fun _ => false) (offer_into 0) eq_refl).
  - split.
    + intros k st o p H. unfold after, queueing_transfer.
      destruct (st o.(offer_at)); exact H.
    + intros k st o p. unfold after, queueing_transfer.
      destruct (st o.(offer_at)); reflexivity.
Qed.

(* And the queue grows with the offer sequence, which is the cost
   R-07-029a's third accept clause puts in buffer depth instead: three
   re-offers into an unready endpoint leave three parked requests. *)
Example the_queueing_kernel_grows_with_the_offer_sequence :
  count_of (held (run_offers queueing_transfer empty_kernel (fun _ => false)
                             three_offers)) = 3 := eq_refl.

(* A send that leaves its caller in a kernel-held wait: R-07-029a's *no
   wait state in the partition context* and R-07-037a's *no blocking call*.
   It parks nothing and resumes nobody. *)
Definition blocking_transfer : Transfer := fun k st o =>
  if st o.(offer_at)
  then pair k (Transferred o.(offer_carries))
  else pair {| held := held k;
               waiting := fun p => orb (waiting k p) (Nat.eqb p o.(offer_from));
               runnable := runnable k |} Refused.

Theorem the_blocking_transfer_leaves_its_caller_waiting :
  RefusesWithNoReadyPeer blocking_transfer
  /\ ParksNothing blocking_transfer
  /\ ~ LeavesNoPartitionWaiting blocking_transfer
  /\ ResumesNoPartition blocking_transfer.
Proof.
  split; [ intros k st o H; unfold said, blocking_transfer; rewrite H;
           reflexivity | ].
  split.
  - intros k st o H. unfold after, blocking_transfer.
    destruct (st o.(offer_at)); exact H.
  - split.
    + intros H.
      discriminate (H empty_kernel (fun _ => false) (offer_into 0) 0 eq_refl).
    + intros k st o p. unfold after, blocking_transfer.
      destruct (st o.(offer_at)); reflexivity.
Qed.

(* A kernel act that resumes a partition on another partition's behalf,
   which R-07-029a's third sentence refuses by name. It parks nothing and
   leaves nobody waiting, so the wake is what refutes it. *)
Definition waking_transfer : Transfer := fun k st o =>
  pair {| held := held k; waiting := waiting k;
          runnable := fun p => andb (runnable k p) (negb (Nat.eqb p o.(offer_at))) |}
       (if st o.(offer_at) then Transferred o.(offer_carries) else Refused).

Theorem the_waking_transfer_moves_another_partition :
  RefusesWithNoReadyPeer waking_transfer
  /\ ParksNothing waking_transfer
  /\ LeavesNoPartitionWaiting waking_transfer
  /\ ~ ResumesNoPartition waking_transfer.
Proof.
  split; [ intros k st o H; unfold said, waking_transfer; rewrite H;
           reflexivity | ].
  split; [ intros k st o H; unfold after, waking_transfer; exact H | ].
  split.
  - intros k st o p H. unfold after, waking_transfer. exact H.
  - intros H. discriminate (H empty_kernel (fun _ => false) (offer_into 0) 0).
Qed.

(* An endpoint that never rendezvouses at all: it satisfies every other
   clause, so the refusal discipline alone does not make a transfer, which
   is why R-07-029a's rendezvous half is stated in its own right. *)
Definition deaf_transfer : Transfer := fun k _ _ => pair k Refused.

Theorem the_deaf_transfer_never_rendezvouses :
  RefusesWithNoReadyPeer deaf_transfer
  /\ ~ RendezvousWithAReadyPeer deaf_transfer
  /\ ParksNothing deaf_transfer
  /\ LeavesNoPartitionWaiting deaf_transfer
  /\ ResumesNoPartition deaf_transfer.
Proof.
  split; [ intros k st o H; reflexivity | ].
  split.
  - intros H. discriminate (H empty_kernel (fun _ => true) (offer_into 0) eq_refl).
  - split; [ intros k st o H; exact H | ].
    split; [ intros k st o p H; exact H | intros k st o p; reflexivity ].
Qed.

(* And the first member of the optimistic family read as a construction
   rather than as a family index: it crosses to a peer that is not ready,
   which is the one thing R-07-029a's first sentence forbids. *)
Theorem the_optimistic_transfer_crosses_to_an_unready_peer :
  ~ RefusesWithNoReadyPeer (optimistic_at 1)
  /\ RendezvousWithAReadyPeer (optimistic_at 1)
  /\ ParksNothing (optimistic_at 1)
  /\ ResumesNoPartition (optimistic_at 1).
Proof.
  split.
  - intros H. discriminate (H empty_kernel (fun _ => false) (offer_into 0) eq_refl).
  - split.
    + intros k st o H. unfold said, optimistic_at. rewrite H. reflexivity.
    + split; [ intros k st o H; exact H | intros k st o p; reflexivity ].
Qed.

(* R-07-029a's typed refusal against a status word: a result that carries
   the message buffer whatever it reports, so a caller that ignores the
   flag reads a message that did not cross. It reports the refusal
   correctly, which is what makes the medium and not the flag the defect
   (reading 6). *)
Record StatusResult : Type := {
  status_ok : bool;
  status_buffer : Message
}.

Definition status_delivered (r : StatusResult) : option Message :=
  Some r.(status_buffer).

Definition status_run (st : Readiness) (o : Offer) : StatusResult :=
  {| status_ok := st o.(offer_at); status_buffer := o.(offer_carries) |}.

Theorem the_status_word_carries_what_did_not_cross :
  ~ CarriesNothingWhereNothingCrossed StatusResult status_delivered status_run.
Proof.
  intros H. discriminate (H (fun _ => false) (offer_into 0) eq_refl).
Qed.

Example the_status_word_reports_the_refusal_correctly :
  status_ok (status_run (fun _ => false) (offer_into 0)) = false
  /\ status_ok (status_run (fun _ => true) (offer_into 0)) = true :=
  conj eq_refl eq_refl.

(* And the specification on the same two readiness states, so the
   obligation above is not proved from a premise nothing satisfies: it
   delivers on one and delivers nothing on the other. *)
Example the_specification_delivers_on_one_state_and_not_the_other :
  delivered (spec_run (fun _ => true) (offer_into 0)) = Some probe_message
  /\ delivered (spec_run (fun _ => false) (offer_into 0)) = None :=
  conj eq_refl eq_refl.

(* A refusal that costs more than the invocation it belongs to, which is
   R-07-029a's Fail-closed clause read backwards: the caller's refusal
   spends the core's slot instead of its own invocation. It is bounded for
   the yield, so what refutes it is the send. *)
Definition retrying_refusal (i : Invocation) : nat :=
  match i with
  | Send => 9
  | Receive => 9
  | PollSiteYield => 1
  | GrantRedeem => 2
  | Revoke => 2
  end.

Theorem the_retrying_refusal_is_refuted :
  ~ RefusalCostsItsOwnInvocation demo retrying_refusal.
Proof. intros H. discriminate (H Send). Qed.

Example the_retrying_refusal_is_still_bounded_for_the_yield :
  Nat.leb (retrying_refusal PollSiteYield) (demo.(invocation_cost) PollSiteYield)
  = true
  /\ Nat.leb (retrying_refusal Send) (demo.(invocation_cost) Send) = false :=
  conj eq_refl eq_refl.

Example the_retrying_refusal_costs :
  map_over retrying_refusal all_invocations
  = cons 9 (cons 9 (cons 1 (cons 2 (cons 2 nil))))
  /\ map_over (fun i => Nat.leb (retrying_refusal i) (demo.(invocation_cost) i))
              all_invocations
  = cons false (cons false (cons true (cons true (cons true nil)))) :=
  conj eq_refl eq_refl.

(* =========================================================================
   Refutation witnesses over the capability transfer (R-07-029, R-04-008).
   ========================================================================= *)

(* A grant that hands the receiver a capability the message does not name,
   on the ground that a server needs to be reachable. It grants everything
   named, so what refutes it is the mint. *)
Definition ambient_grant : Grant := fun msg h c =>
  orb (orb (h c) (carried msg c)) (Nat.eqb c 0).

Theorem the_ambient_grant_mints :
  ~ MintsNothing ambient_grant /\ GrantsEverythingNamed ambient_grant.
Proof.
  split.
  - intros H.
    discriminate (H {| msg_regs := nil; msg_caps := nil |} (fun _ => false) 0 eq_refl).
  - intros msg h c H. unfold ambient_grant. rewrite H.
    destruct (h c); reflexivity.
Qed.

(* A grant that hands over nothing: it mints nothing and transfers only
   what is named, and it never transfers what is named, so the three
   clauses are not one clause stated three ways. *)
Definition stingy_grant : Grant := fun _ h c => h c.

Theorem the_stingy_grant_transfers_nothing :
  MintsNothing stingy_grant
  /\ ~ GrantsEverythingNamed stingy_grant
  /\ TransfersOnlyWhatIsNamed stingy_grant.
Proof.
  split.
  - intros msg h c H. unfold stingy_grant in H. rewrite H. reflexivity.
  - split.
    + intros H.
      discriminate (H {| msg_regs := nil; msg_caps := cons 7 nil |}
                      (fun _ => false) 7 eq_refl).
    + intros msg h c H. reflexivity.
Qed.

(* A grant that replaces the receiver's holdings with the message's rather
   than adding to them: it mints nothing and grants everything named, and
   it moves a slot the message does not name. That is what shows the third
   clause is strictly stronger than the first rather than the same one. *)
Definition replacing_grant : Grant := fun msg _ c => carried msg c.

Theorem the_replacing_grant_moves_what_is_not_named :
  MintsNothing replacing_grant
  /\ GrantsEverythingNamed replacing_grant
  /\ ~ TransfersOnlyWhatIsNamed replacing_grant.
Proof.
  split.
  - intros msg h c H. unfold replacing_grant in H. rewrite H.
    destruct (h c); reflexivity.
  - split.
    + intros msg h c H. exact H.
    + intros H.
      discriminate (H {| msg_regs := nil; msg_caps := nil |} (fun _ => true) 7
                      eq_refl).
Qed.

(* =========================================================================
   Refutation witnesses over the medium (R-07-029, R-07-031).
   ========================================================================= *)

Fixpoint bulk (n : nat) : list nat :=
  match n with 0 => nil | S k => cons k (bulk k) end.

Lemma bulk_length : forall n : nat, count_of (bulk n) = n.
Proof.
  intros n. induction n as [ | k IH ].
  - reflexivity.
  - simpl. rewrite IH. reflexivity.
Qed.

Definition bulk_message (n : nat) : Message :=
  {| msg_regs := bulk n; msg_caps := nil |}.

(* S39 (R-07-029, R-07-031): the kernel carries control and never bulk
   data, stated of an arbitrary machine and an arbitrary payload size
   rather than of one witness. High-throughput I/O rides a user-level ring
   because this bound refuses it here. *)
(*| discharges: R-07-029, R-07-031 |*)
Theorem no_bulk_payload_crosses_the_kernel :
  forall (m : Machine) (n : nat),
    Nat.leb n m.(word_count) = false -> message_ok m (bulk_message n) = false.
Proof.
  intros m n H. unfold message_ok, bulk_message. simpl.
  rewrite bulk_length. rewrite H. reflexivity.
Qed.

(* S39a: the same bound read as R-07-029's own sentence, that the kernel
   carries control and never bulk data. The predicate is proved of a
   message inside the budget and refuted of one past it, so it decides
   rather than restating `message_ok`. *)
Theorem the_specification_medium_carries_no_bulk_data :
  CarriesNoBulkData demo probe_message.
Proof. reflexivity. Qed.

Theorem a_payload_past_the_budget_carries_bulk_data :
  ~ CarriesNoBulkData demo (bulk_message 5).
Proof. intros H. discriminate H. Qed.

Example the_medium_admits_a_message_at_the_budget_and_refuses_one_past_it :
  message_ok demo (bulk_message 4) = true
  /\ message_ok demo (bulk_message 5) = false
  /\ message_ok demo probe_message = true :=
  conj eq_refl (conj eq_refl eq_refl).

Example the_slot_budget_binds_beside_the_register_budget :
  message_ok demo {| msg_regs := nil; msg_caps := cons 1 (cons 2 nil) |} = true
  /\ message_ok demo {| msg_regs := nil;
                        msg_caps := cons 1 (cons 2 (cons 3 nil)) |} = false :=
  conj eq_refl eq_refl.

(* =========================================================================
   Refutation witnesses over the notification path (R-12-096, R-08-032,
   R-07-039).
   ========================================================================= *)

(* A notification counter, which R-12-096 says does not exist: signalling
   twice leaves a different state from signalling once, so a hint stops
   being coalescible. It has a defined reset, so what refutes it is the
   counter and not the reset. *)
Definition counting_armed (n : nat) : bool := Nat.ltb 0 n.

Definition counting_signal (n : nat) : nat := S n.

Definition counting_reset (n : nat) : nat := 0.

Theorem the_counting_signal_does_not_coalesce :
  ~ Coalescing nat counting_signal
  /\ ResetIsDefined nat counting_armed counting_reset.
Proof.
  split.
  - intros H. discriminate (H 0).
  - intros w. reflexivity.
Qed.

Example the_counter_separates_two_signals_from_one :
  counting_signal (counting_signal 0) = 2 /\ counting_signal 0 = 1
  /\ spec_signal (spec_signal false) = spec_signal false :=
  conj eq_refl (conj eq_refl eq_refl).

(* The counting word's own armed reading, so that *armed* means the same
   thing on both carriers: any count above zero is armed, and the reset
   lands on the one value that is not. *)
Example the_counting_word_is_armed_above_zero :
  map_over counting_armed (upto 4)
  = cons false (cons true (cons true (cons true nil)))
  /\ counting_reset 3 = 0 := conj eq_refl eq_refl.

(* And the other side of the separation: a reset that leaves the word as it
   found it coalesces perfectly and has no defined reset at all, so the two
   obligations R-12-096 states of the word are separate. *)
Definition identity_reset (b : bool) : bool := b.

Theorem the_identity_reset_is_undefined :
  Coalescing bool spec_signal /\ ~ ResetIsDefined bool armed_of identity_reset.
Proof.
  split.
  - intros w. reflexivity.
  - intros H. discriminate (H true).
Qed.

(* The lost wakeup: a consumer that decides on its pre-arming read alone
   and never re-reads the producer index. It never yields over work its
   drain already saw, which is what makes the missing recheck and not the
   decision rule the defect. *)
Definition naive_decide : Decider := fun before _ => negb (has_work before).

Theorem the_naive_decider_loses_a_wakeup :
  ~ RechecksAfterArming naive_decide
  /\ YieldsOnlyOnAnEmptyDrain naive_decide.
Proof.
  split.
  - intros H.
    discriminate (H {| produced := 2; consumed := 2 |}
                    {| produced := 3; consumed := 2 |} eq_refl).
  - intros b n H. unfold naive_decide. rewrite H. reflexivity.
Qed.

(* And a consumer that reads only after arming yields over work its own
   drain already saw, which is the other clause broken alone. *)
Definition post_only_decide : Decider := fun _ now => negb (has_work now).

Theorem the_post_only_decider_yields_over_a_drained_ring :
  RechecksAfterArming post_only_decide
  /\ ~ YieldsOnlyOnAnEmptyDrain post_only_decide.
Proof.
  split.
  - intros b n H. unfold post_only_decide. rewrite H. reflexivity.
  - intros H.
    discriminate (H {| produced := 3; consumed := 2 |}
                    {| produced := 2; consumed := 2 |} eq_refl).
Qed.

Example the_decider_truth_table :
  spec_decide {| produced := 2; consumed := 2 |} {| produced := 2; consumed := 2 |}
    = true
  /\ spec_decide {| produced := 2; consumed := 2 |}
                 {| produced := 3; consumed := 2 |} = false
  /\ spec_decide {| produced := 3; consumed := 2 |}
                 {| produced := 2; consumed := 2 |} = false
  /\ spec_decide {| produced := 3; consumed := 2 |}
                 {| produced := 3; consumed := 2 |} = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

Example the_ring_indices_are_the_source_of_truth :
  has_work {| produced := 2; consumed := 2 |} = false
  /\ has_work {| produced := 3; consumed := 2 |} = true
  /\ has_work {| produced := 2; consumed := 3 |} = false :=
  conj eq_refl (conj eq_refl eq_refl).

(* =========================================================================
   Refutation witnesses over the rotation (R-07-037b, R-07-037c,
   R-07-037d, R-07-044).
   ========================================================================= *)

(* The no-swap rotation distinguishes R-07-044's two arms. With one live
   file, the successor receives the predecessor's pending bits. With
   statically partitioned files, no swap is needed and delivery matches the
   specification. This second verdict does not establish that files are
   unshared. *)
Definition unswapped_delivery (m : Machine) : Delivery :=
  fun pred succ b =>
    if m.(pending_arm) then m.(pending) pred b else m.(pending) succ b.

Theorem the_unswapped_delivery_is_refuted_on_the_swap_arm :
  ~ SeesItsOwnPendingOnly demo (unswapped_delivery demo)
  /\ ~ SwapsWhereASwapExists demo (unswapped_delivery demo)
  /\ ~ DoesNotVaryWithThePredecessor (unswapped_delivery demo).
Proof.
  split; [ intros H; discriminate (H 0 1 1) | ].
  split; [ intros H; discriminate (H eq_refl 0 1 1) | ].
  intros H. discriminate (H 0 1 1 1).
Qed.

(* On the static arm, unswapped_delivery reduces to spec_delivery.
   SeesItsOwnPendingOnly quantifies pending away and cannot
   express whether files are shared. R-07-044's sharing prohibition is
   tested separately, on both arms, by sharing_step and
   LeavesEveryOtherMembersBitsAlone. *)
Theorem the_unswapped_delivery_is_admitted_on_the_static_arm :
  SeesItsOwnPendingOnly demo_static (unswapped_delivery demo_static)
  /\ DoesNotVaryWithThePredecessor (unswapped_delivery demo_static).
Proof.
  split; [ intros p s b; reflexivity | intros p q s b; reflexivity ].
Qed.

(* The reach of that admission, proved rather than described: it is the whole
   static arm and not this machine. A theorem shipped without this beside it
   would read as a property of `demo_static` that some other static machine
   might fail, and none can. *)
Theorem the_static_arm_admits_the_construction_of_every_machine :
  forall m : Machine, m.(pending_arm) = false ->
    SeesItsOwnPendingOnly m (unswapped_delivery m)
    /\ DoesNotVaryWithThePredecessor (unswapped_delivery m).
Proof.
  intros m H. split.
  - intros p s b. unfold unswapped_delivery. rewrite H. reflexivity.
  - intros p q s b. unfold unswapped_delivery. rewrite H. reflexivity.
Qed.

(* And the two coincide on that arm as functions, which is the same fact read
   from the other side and is what makes the admission uninformative about
   sharing. *)
Theorem the_construction_is_the_specification_on_the_static_arm :
  forall m : Machine, m.(pending_arm) = false ->
    forall p s b : nat, unswapped_delivery m p s b = spec_delivery m p s b.
Proof.
  intros m H p s b. unfold unswapped_delivery, spec_delivery.
  rewrite H. reflexivity.
Qed.

(* Why the observable above carries no hypothesis, stated rather than left to
   be discovered: R-07-037c scopes its verb to the arm where a swap exists,
   so on the other arm the guarded clause is discharged by every delivery
   whatever. That is R-05-165's first mode exhibited on purpose, and a file
   shipping only the guarded clause would be shipping an empty statement over
   half of R-07-044's disjunction. *)
Theorem the_guarded_clause_is_empty_on_the_static_arm :
  forall d : Delivery, SwapsWhereASwapExists demo_static d.
Proof. intros d H. discriminate H. Qed.

(* R-07-037c's own accept clause as a computation, and the arm as a column
   beside it: the same successor reached from two different predecessors sees
   two different files on the swap arm and one file on the static arm. *)
Example the_unswapped_rotation_is_predecessor_dependent :
  unswapped_delivery demo 0 2 0 = true
  /\ unswapped_delivery demo 1 2 0 = false
  /\ unswapped_delivery demo_static 0 2 0 = false
  /\ unswapped_delivery demo_static 1 2 0 = false
  /\ unswapped_delivery demo 1 0 0 = false
  /\ unswapped_delivery demo_static 1 0 0 = true
  /\ spec_delivery demo 0 2 0 = false
  /\ spec_delivery demo 1 2 0 = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl)))))).

(* A rotation that hands every member the group head's pending bits: it does
   not vary with the predecessor, and it is still not the member's own. That
   is the one direction in which the two clauses come apart, the other being
   closed by the entailment above. *)
Definition head_member_delivery (m : Machine) : Delivery :=
  fun _ succ b => m.(pending) (head_or m.(group_members) succ) b.

Theorem the_head_member_delivery_separates_the_two_clauses :
  ~ SeesItsOwnPendingOnly demo (head_member_delivery demo)
  /\ DoesNotVaryWithThePredecessor (head_member_delivery demo).
Proof.
  split.
  - intros H. discriminate (H 0 1 1).
  - intros p q s b. reflexivity.
Qed.

(* R-07-044's *hidden or shared* at the level of state: one file the whole
   group reads, so a member's reaction overwrites every sibling's bits. It
   hands the dispatched member exactly what the specification's step hands
   it, which is what makes the sharing and not the reaction the defect. *)
Definition sharing_step (react : nat -> nat -> bool) : Step :=
  fun _ _ _ u b => react u b.

Theorem the_sharing_step_overwrites_a_sibling :
  ~ LeavesEveryOtherMembersBitsAlone (sharing_step (fun _ _ => false)).
Proof.
  intros H. discriminate (H 0 1 2 0 (fun _ _ => true) eq_refl).
Qed.

Example the_sharing_step_agrees_on_the_member_it_dispatches :
  sharing_step (fun _ _ => false) 0 1 (fun _ _ => true) 1 0
  = step_of (fun _ _ => false) 0 1 (fun _ _ => true) 1 0 := eq_refl.

(* And the construction R-07-037c's second conjunct is about by name: a step
   that clears the predecessor's file as it leaves, so the bits a member
   leaves are not the bits it finds at its next dispatch. It delivers the
   dispatched member its own reaction, so what refutes it is the restoration
   and not the delivery. *)
Definition clearing_step (react : nat -> nat -> bool) : Step :=
  fun p s f u b =>
    if Nat.eqb u s then react u b else if Nat.eqb u p then false else f u b.

Theorem the_clearing_step_loses_what_a_member_left :
  ~ LeavesEveryOtherMembersBitsAlone (clearing_step (fun _ _ => false)).
Proof.
  intros H. discriminate (H 0 1 0 0 (fun _ _ => true) eq_refl).
Qed.

Example the_round_trip_restores_under_one_step_and_not_the_other :
  run_dispatches (step_of (fun _ _ => false)) (fun _ _ => true) 0
                 (cons 1 (cons 2 nil)) 0 0 = true
  /\ run_dispatches (clearing_step (fun _ _ => false)) (fun _ _ => true) 0
                    (cons 1 (cons 2 nil)) 0 0 = false
  /\ run_dispatches (sharing_step (fun _ _ => false)) (fun _ _ => true) 0
                    (cons 1 (cons 2 nil)) 0 0 = false :=
  conj eq_refl (conj eq_refl eq_refl).

(* A rotation that skips a member with nothing to do, which is the runtime
   decision R-07-037b's *no runtime decision* refuses. It agrees with the
   composition-fixed order wherever nothing is observed, so what refutes it
   is the read. *)
Definition work_stealing_advance (m : Machine) : Advancer := fun obs u =>
  if Nat.ltb 0 (obs u) then advance m (advance m u) else advance m u.

Theorem the_work_stealing_rotation_is_refuted :
  ~ IsCompositionFixedRotation (work_stealing_advance demo).
Proof.
  intros H. discriminate (H (fun _ => 0) (fun _ => 1) 0).
Qed.

Example the_work_stealing_rotation_agrees_where_nothing_is_observed :
  work_stealing_advance demo (fun _ => 0) 0 = advance demo 0
  /\ work_stealing_advance demo (fun _ => 1) 0 = 2 := conj eq_refl eq_refl.

(* R-07-037d as a constraint on the composer: a group whose members do not
   share a label is not a candidate at any cadence, because the rotation's
   omission of the eager zeroize would then be an observation across a
   label boundary. *)
Definition mixed_group : list nat := cons 0 (cons 3 nil).

Theorem the_mixed_label_group_is_refused :
  ~ ResidueIsInDomain demo mixed_group.
Proof. intros H. discriminate H. Qed.

Theorem the_composed_group_is_admissible :
  ResidueIsInDomain demo demo.(group_members).
Proof. reflexivity. Qed.

Example the_mixed_group_names_a_partition_of_another_label :
  mixed_group = cons 0 (cons 3 nil)
  /\ map_over demo.(label) mixed_group = cons 0 (cons 1 nil) :=
  conj eq_refl eq_refl.

Example the_mixed_group_crosses_a_label_boundary :
  demo.(label) 0 = 0 /\ demo.(label) 3 = 1
  /\ SameLabelGroup demo demo.(group_members) = true
  /\ SameLabelGroup demo mixed_group = false :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* R-07-037d's third accept clause: a member that infers which sibling left
   the residue. It is refused, and the residue trace below is why it would
   also be wrong: at a class the predecessor did not touch, the value
   standing there is an earlier member's. *)
Definition predecessor_inference : Inference := fun s => Some s.

Theorem the_predecessor_inference_is_refuted :
  ~ ClaimsNoParticularSibling predecessor_inference.
Proof. intros H. discriminate (H 0). Qed.

Definition base_residue : Residue := fun _ => 0.

Definition touches_the_first_class (c : nat) : bool := Nat.eqb c 0.

Definition after_the_second_member : Residue :=
  leaves 1 touches_the_first_class base_residue.

Example the_residue_is_not_the_predecessors_at_an_untouched_class :
  after_the_second_member 0 = 1
  /\ after_the_second_member 1 = 0
  /\ after_the_second_member 2 = 0 := conj eq_refl (conj eq_refl eq_refl).

(* And the twin: the inference is right about the class the predecessor did
   touch, so what refutes it is the untouched class rather than the
   rotation order, which is composition-fixed and known. *)
Example the_inference_is_right_where_the_predecessor_wrote :
  Nat.eqb (after_the_second_member 0) 1 = true
  /\ Nat.eqb (after_the_second_member 1) 1 = false := conj eq_refl eq_refl.

(* -------------------------------------------------------------------------
   R-05-166's inhabitation witnesses: one closed definition per record this
   file's statements quantify over, named for that record and ascribed at it.
   The prover decides inhabitation by type-checking the ascription, so
   `run.py proofs` reads a name rather than approximating a type judgement.
   A record this file reaches through a Require is witnessed in the file that
   declares it.
   ------------------------------------------------------------------------- *)

Definition witness_Kernel : Kernel := empty_kernel.
Definition witness_Machine : Machine := demo.
Definition witness_Offer : Offer := offer_into 0.

(* R-05-164: `run.py proofs` audits the complete native inventory. *)
