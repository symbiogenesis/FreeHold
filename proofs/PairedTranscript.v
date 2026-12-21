(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   R-09-006d and R-12-032b: distribution of the
   [ideal paired transcript](../docs/implementation/contracts/paired-inbox.md#ideal-channel-observations).
   Uniform, separate pad and authentication coins at every opportunity.
   Each transcript occurs once per complete coin assignment producing it.
   The controller may adapt to all earlier frames. Public decisions and
   disclosures must be functions of public inputs and that history. The
   private choice between a real message and cover can differ freely.

   Tag projection sees the public history, slot, ciphertext and fresh
   authentication material. Authenticity and endpoint custody are premises
   of the ideal channel. This theorem does not implement authentication.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-09-006d R-12-032b
   SHA256: 9e08ac8e1ddc49b34b06906948b21e52c72d58a6ffb4b3fdbad84cdda9b42741
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import Arith List Bool Permutation Strings.Byte.
Require Import PairedInbox.
Import ListNotations.

Definition Bits := list bool.

(* Draws are enumerated by ordered independent binary choices. *)
Fixpoint draws (width : nat) : list Bits :=
  match width with
  | 0 => [[]]
  | S n => map (cons false) (draws n) ++ map (cons true) (draws n)
  end.

(* The pad's full width is consumed, including the zero suffix. *)
Fixpoint mask (message pad : Bits) : Bits :=
  match message with
  | [] => pad
  | b :: rest =>
      match pad with
      | [] => []
      | k :: ks => xorb b k :: mask rest ks
      end
  end.

Lemma draw_count : forall n, length (draws n) = 2 ^ n.
Proof.
  induction n as [|n IH].
  - reflexivity.
  - change (length (map (cons false) (draws n) ++ map (cons true) (draws n)) = 2 ^ S n).
    rewrite length_app, (length_map (cons false)), (length_map (cons true)).
    change (length (draws n) + length (draws n) = 2 ^ n + (2 ^ n + 0)).
    now rewrite IH, Nat.add_0_r.
Qed.

Lemma fixed_width : forall message pad, length (mask message pad) = length pad.
Proof.
  induction message as [|b rest IH]; intros [|k ks]; cbn [length mask]; auto.
Qed.

(* Each bit either preserves or exchanges the two equiprobable branches.
   This proves equality with multiplicities, including for the empty cover. *)
Lemma uniform_mask :
  forall n message, Permutation (map (mask message) (draws n)) (draws n).
Proof.
  induction n as [|n IH]; intros [|b rest].
  - reflexivity.
  - reflexivity.
  - change (Permutation (map (fun k : Bits => k) (draws (S n))) (draws (S n))).
    rewrite map_id. reflexivity.
  - pose proof (Permutation_map (cons true) (IH rest)) as Ht.
    pose proof (Permutation_map (cons false) (IH rest)) as Hf.
    rewrite map_map in Ht, Hf.
    cbn [draws]. rewrite map_app, !map_map.
    destruct b.
    + eapply Permutation_trans.
      * exact (Permutation_app Ht Hf).
      * apply Permutation_app_comm.
    + exact (Permutation_app Hf Ht).
Qed.

Lemma bind_permutation :
  forall {X Y : Type} (xs ys : list X) (f g : X -> list Y),
    Permutation xs ys ->
    (forall x, Permutation (f x) (g x)) ->
    Permutation (flat_map f xs) (flat_map g ys).
Proof.
  intros X Y xs ys f g Hxy Hfg.
  transitivity (flat_map f ys).
  - exact (Permutation_flat_map f Hxy).
  - clear Hxy. induction ys as [|y rest IH].
    + reflexivity.
    + cbn [flat_map]. apply Permutation_app; auto.
Qed.

Lemma bind_length :
  forall {X Y : Type} (xs : list X) (f : X -> list Y) n,
    (forall x, length (f x) = n) ->
    length (flat_map f xs) = length xs * n.
Proof.
  intros X Y xs f n H. induction xs as [|x rest IH].
  - reflexivity.
  - cbn [flat_map length Nat.mul]. now rewrite length_app, H, IH.
Qed.

Inductive Slot : Type := Data | Receipt | Query | Status.
Definition Tick := (bool * Slot)%type.
Definition Documents := (Document * Document)%type.

Definition service_window : list Tick :=
  [(false, Data); (true, Data); (false, Receipt); (true, Receipt);
   (false, Query); (true, Query); (false, Status); (true, Status)].

Definition operation (slot : Slot) : nat :=
  match slot with Data => 1 | Receipt => 2 | Query => 3 | Status => 4 end.

Definition width (capacity : nat) (slot : Slot) : nat :=
  104 + match slot with Data => 8 * capacity | _ => 0 end.

Fixpoint big_endian (n value : nat) : Bits :=
  match n with
  | 0 => []
  | S k => Nat.testbit value k :: big_endian k value
  end.

Definition byte_bits (b : Byte.byte) : Bits := big_endian 8 (Byte.to_nat b).

Definition message (slot : Slot) (d : Document) : Bits :=
  let body := match slot with Data => content d | _ => [] end in
  big_endian 8 (operation slot) ++ big_endian 64 (snapshot_id (request d)) ++
  big_endian 32 (length body) ++ flat_map byte_bits body.

Lemma field_width : forall n x, length (big_endian n x) = n.
Proof. induction n; intros; cbn [length big_endian]; auto. Qed.

Lemma bounded_body :
  forall capacity slot d,
    length (content d) <= capacity -> length (message slot d) <= width capacity slot.
Proof.
  intros capacity slot d H. unfold message, width.
  rewrite !length_app, !field_width.
  rewrite (bind_length _ byte_bits 8) by (intro b; apply field_width).
  destruct slot; try solve [apply Nat.le_refl].
  change (104 + length (content d) * 8 <= 104 + 8 * capacity).
  rewrite Nat.mul_comm. apply Nat.add_le_mono_l. now apply Nat.mul_le_mono_l.
Qed.

(* Snapshot IDs travel only in the protected body. *)
Definition scope (d : Document) : Request :=
  let r := request d in
  Build_Request (sender_device r) (sender_principal r) (sender_image r)
    (receiver_device r) (receiver_principal r) (receiver_image r)
    (inbox_id r) (enrollment_epoch r) 0.

Inductive Mode : Type := Transmit | Silence | AbortWindow | Reset.

Inductive Observation : Type :=
| Setup (forward reverse : Request) (public_input : Bits)
| Wire (at_slot : Tick) (metadata ciphertext tag : Bits)
| Gap (at_slot : Tick) (how : Mode) (metadata : Bits)
| Finish (metadata : Bits).

Definition History := list Observation.

(* Histories are newest first. A public decision can include any active
   interference and authorized feedback since the previous observation. *)
Record Public : Type := {
  initial : Bits;
  choose : History -> Tick -> Mode * Bits;
  project_tag : History -> Tick -> Bits -> Bits -> Bits;
  finish : History -> Bits
}.

Record Private : Type := {
  documents : Documents;
  is_cover : History -> Tick -> bool
}.

Definition payload (p : Private) (h : History) (tick : Tick) : Bits :=
  if is_cover p h tick then []
  else message (snd tick)
         (if fst tick then snd (documents p) else fst (documents p)).

Definition visible (c : Public) (h : History) (tick : Tick) (cipher coins : Bits)
  : Observation :=
  let '(how, metadata) := choose c h tick in
  match how with
  | Transmit => Wire tick metadata cipher (project_tag c h tick cipher coins)
  | _ => Gap tick how metadata
  end.

Definition next_views (capacity tag_bits : nat) (c : Public) (p : Private)
    (h : History) (tick : Tick) : list Observation :=
  flat_map (fun cipher => map (visible c h tick cipher) (draws tag_bits))
    (map (mask (payload p h tick)) (draws (width capacity (snd tick)))).

Fixpoint extend (capacity tag_bits : nat) (c : Public) (p : Private)
    (ticks : list Tick) (h : History) : list History :=
  match ticks with
  | [] => [Finish (finish c h) :: h]
  | tick :: rest =>
      flat_map (fun seen => extend capacity tag_bits c p rest (seen :: h))
        (next_views capacity tag_bits c p h tick)
  end.

Definition opening (c : Public) (p : Private) : History :=
  [Setup (scope (fst (documents p))) (scope (snd (documents p))) (initial c)].

Definition views (capacity tag_bits : nat) (c : Public) (p : Private)
    (ticks : list Tick) : list History :=
  extend capacity tag_bits c p ticks (opening c p).

Fixpoint random_bits (capacity tag_bits : nat) (ticks : list Tick) : nat :=
  match ticks with
  | [] => 0
  | tick :: rest =>
      (width capacity (snd tick) + tag_bits) + random_bits capacity tag_bits rest
  end.

(* Every trace has the same number of draws, even after abort or reset.
   Silent slots count unused independent coins but reveal none of them. *)
Theorem exact_sample_space :
  forall capacity tag_bits c p ticks h,
    length (extend capacity tag_bits c p ticks h) = 2 ^ random_bits capacity tag_bits ticks.
Proof.
  intros capacity tag_bits c p ticks. induction ticks as [|tick rest IH]; intro h.
  - reflexivity.
  - cbn [extend random_bits]. rewrite (bind_length _ _ _ (fun seen => IH (seen :: h))).
    unfold next_views.
    rewrite (bind_length _ _ (2 ^ tag_bits)) by
      (intro cipher; rewrite length_map; apply draw_count).
    now rewrite length_map, draw_count, !Nat.pow_add_r.
Qed.

Theorem adaptive_channel_permutation :
  forall capacity tag_bits c left right ticks h,
    Permutation (extend capacity tag_bits c left ticks h)
                (extend capacity tag_bits c right ticks h).
Proof.
  intros capacity tag_bits c left right ticks.
  induction ticks as [|tick rest IH]; intro h.
  - reflexivity.
  - cbn [extend]. apply bind_permutation.
    + unfold next_views. apply bind_permutation.
      * eapply Permutation_trans.
        -- apply uniform_mask.
        -- symmetry. apply uniform_mask.
      * intro cipher. reflexivity.
    + intro seen. apply IH.
Qed.

(* Integer event count and denominator. The common denominator stays exact,
   even for a decision testing the entire joint history. *)
Definition weight (test : History -> bool) (outcomes : list History) : nat * nat :=
  (length (flat_map (fun h => if test h then [tt] else []) outcomes), length outcomes).

Theorem equal_event_weights :
  forall capacity tag_bits c left right ticks test,
    opening c left = opening c right ->
    weight test (views capacity tag_bits c left ticks) =
    weight test (views capacity tag_bits c right ticks).
Proof.
  intros capacity tag_bits c left right ticks test H.
  unfold views. rewrite H.
  pose proof (adaptive_channel_permutation capacity tag_bits c left right ticks
                (opening c right)) as Hp.
  unfold weight. f_equal.
  - apply Permutation_length. apply bind_permutation.
    + exact Hp.
    + intros. reflexivity.
  - now apply Permutation_length.
Qed.

Theorem paired_window_equality :
  forall tag_bits c left right test,
    opening c left = opening c right ->
    weight test (views 65536 tag_bits c left service_window) =
    weight test (views 65536 tag_bits c right service_window).
Proof. intros. apply equal_event_weights. assumption. Qed.

Definition witness_Public : Public :=
  {| initial := [false];
     choose := fun h _ =>
       match h with
       | Wire _ _ (true :: _) _ :: _ => (Reset, [])
       | Gap _ Reset _ :: _ => (AbortWindow, [])
       | Gap _ AbortWindow _ :: _ => (Silence, [])
       | _ => (Transmit, [])
       end;
     project_tag := fun _ _ _ coins => coins;
     finish := fun _ => [] |}.

Definition backward : Document :=
  Build_Document (Build_Request 2 22 222 1 11 111 3 5 7) [Byte.x01].

Definition witness_Private : Private :=
  Build_Private (witness_Document, backward) (fun _ _ => false).

Definition alternative : Private :=
  Build_Private
    (Build_Document (Build_Request 1 11 111 2 22 222 4 5 9) [Byte.x00], backward)
    (fun _ tick => match snd tick with Receipt | Query => true | _ => false end).

Example different_payloads_same_scope :
  opening witness_Public witness_Private = opening witness_Public alternative /\
  length (content (fst (documents witness_Private))) <>
    length (content (fst (documents alternative))) /\
  payload witness_Private [] (false, Receipt) <> payload alternative [] (false, Receipt).
Proof. split; [reflexivity | split; discriminate]. Qed.

Example adaptive_gap :
  visible witness_Public [Wire (false, Data) [] [true] []] (true, Data) [] [] =
    Gap (true, Data) Reset [].
Proof. reflexivity. Qed.

Definition disclosed (h : History) : bool :=
  match h with Finish [true] :: _ => true | _ => false end.

Example public_outcomes_matter :
  let different := Build_Public (initial witness_Public) (choose witness_Public)
                      (project_tag witness_Public) (fun _ => [true]) in
  weight disclosed (views 0 0 witness_Public witness_Private []) = (0, 1) /\
  weight disclosed (views 0 0 different witness_Private []) = (1, 1).
Proof. split; reflexivity. Qed.
