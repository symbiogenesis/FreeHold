(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   RasterExport.v

   R-12-081d, R-12-081c and R-05-156f at the
   [bounded raster handoff](../components/trusted-screen/README.md#bounded-raster-handoff).
   The input is the entire source. A shared format check precedes two
   independent ways to crop and composite. Only the approved RGB image
   passes to the encoder. The endpoint is a resolved authority, distinct
   from the binding supplied by the caller.

   The event semantics covers the modeled service and its helpers. Matching
   these operations to the C implementation, installed capabilities and all
   observations of the linked program requires a separate refinement.
   Closed examples exercise authorization and refusal (R-05-166).
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-156f R-05-166 R-12-081c R-12-081d
   SHA256: a85f602f36433b1f83864dcdca7571505a60535bccb00a69033a5d14a28d74c2
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import Bool List Arith Lia.
Import ListNotations.

Record Crop := crop {
  left_edge : nat; top_edge : nat; columns : nat; rows : nat
}.

Record RGB := rgb { red : nat; green : nat; blue : nat }.

Record Raster := raster {
  width : nat; height : nat; pixels : list RGB
}.

Record Layout := layout {
  across : nat; down : nat; from_right : bool; from_bottom : bool;
  samples : list nat
}.

Definition fits (w h : nat) :=
  (1 <=? w) && (w <=? 64) && (1 <=? h) && (h <=? 64).

Definition parse (source : list nat) (c : Crop) : option Layout :=
  match source with
  | skip :: 0 :: 2 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 ::
    w :: 0 :: h :: 0 :: 32 :: flags :: body =>
      let rightward := (flags =? 8) || (flags =? 40) in
      let leftward := (flags =? 24) || (flags =? 56) in
      let bottom := (flags =? 8) || (flags =? 24) in
      let extent := skip + 4 * w * h in
      if (rightward || leftward) && fits w h && fits (columns c) (rows c) &&
         (left_edge c + columns c <=? w) && (top_edge c + rows c <=? h) &&
         (extent <=? length body) && (length body <=? extent + 256) &&
         forallb (fun b => b <=? 255) source
      then Some (layout w h leftward bottom (firstn (4 * w * h) (skipn skip body)))
      else None
  | _ => None
  end.

(* Straight opacity over white, rounded once in the stored code space.
   The implementation subtracts missing ink from white. *)
Definition over_white (code alpha : nat) :=
  255 - alpha + (alpha * code + 127) / 255.
Definition subtract_ink (code alpha : nat) :=
  255 - ((255 - code) * alpha + 127) / 255.

Lemma same_rounding : forall code alpha,
  code <= 255 -> alpha <= 255 ->
  subtract_ink code alpha = over_white code alpha.
Proof.
  intros code alpha C A.
  unfold subtract_ink, over_white.
  pose proof (Nat.div_mod (alpha * code + 127) 255 ltac:(lia)).
  pose proof (Nat.mod_upper_bound (alpha * code + 127) 255 ltac:(lia)).
  pose proof (Nat.div_mod ((255 - code) * alpha + 127) 255 ltac:(lia)).
  pose proof (Nat.mod_upper_bound ((255 - code) * alpha + 127) 255 ltac:(lia)).
  assert (alpha * code + (255 - code) * alpha = 255 * alpha) by nia.
  lia.
Qed.

Definition at_byte (im : Layout) (offset : nat) :=
  Nat.min 255 (nth offset (samples im) 0).

Definition composite (blend : nat -> nat -> nat) (im : Layout) (y x : nat) :=
  let offset := 4 * (across im * y + x) in
  let channel := fun i => blend (at_byte im (offset + i)) (at_byte im (offset + 3)) in
  rgb (channel 2) (channel 1) (channel 0).

Lemma composite_agrees : forall im y x,
  composite subtract_ink im y x = composite over_white im y x.
Proof.
  intros. unfold composite. f_equal; apply same_rounding; apply Nat.le_min_l.
Qed.

Definition orient (backward : bool) (extent i : nat) :=
  if backward then extent - 1 - i else i.

(* Normalize the full axes, then slice out the rectangle. *)
Definition axis (backward : bool) (extent : nat) :=
  if backward then rev (seq 0 extent) else seq 0 extent.

Definition window (backward : bool) (extent start count : nat) :=
  firstn count (skipn start (axis backward extent)).

Definition visible (im : Layout) (c : Crop) :=
  let xs := window (from_right im) (across im) (left_edge c) (columns c) in
  let ys := window (from_bottom im) (down im) (top_edge c) (rows c) in
  raster (columns c) (rows c)
    (flat_map (fun y => map (composite over_white im y) xs) ys).

(* Visit only the selected pixels, translating each coordinate as it is read. *)
Definition draw (im : Layout) (c : Crop) :=
  raster (columns c) (rows c)
    (flat_map (fun y => map (fun x => composite subtract_ink im
       (orient (from_bottom im) (down im) y) (orient (from_right im) (across im) x))
       (seq (left_edge c) (columns c))) (seq (top_edge c) (rows c))).

Lemma normalized_axis : forall b extent,
  axis b extent = map (orient b extent) (seq 0 extent).
Proof.
  intros [|] extent; unfold axis, orient.
  - induction extent as [|n IH]; [reflexivity|].
    rewrite seq_S at 1. rewrite rev_app_distr, IH.
    change (n :: map (fun i => n - 1 - i) (seq 0 n) =
            (S n - 1 - 0) :: map (fun i => S n - 1 - i) (seq 1 n)).
    f_equal; [lia|].
    rewrite <- (seq_shift n 0), map_map. apply map_ext. intros. lia.
  - symmetry. apply map_id.
Qed.

Lemma window_coordinates : forall b extent start count,
  start + count <= extent ->
  window b extent start count = map (orient b extent) (seq start count).
Proof.
  intros b extent start count H.
  unfold window. rewrite normalized_axis, skipn_map, firstn_map.
  rewrite skipn_seq, Nat.add_0_l.
  replace (extent - start) with (count + (extent - start - count)) by lia.
  rewrite seq_app, firstn_app, length_seq, Nat.sub_diag, firstn_0, app_nil_r.
  rewrite firstn_all2 by (rewrite length_seq; lia). reflexivity.
Qed.

Theorem independent_projection : forall im c,
  left_edge c + columns c <= across im ->
  top_edge c + rows c <= down im -> draw im c = visible im c.
Proof.
  intros im c Hx Hy. unfold draw, visible.
  rewrite !window_coordinates by assumption.
  f_equal. induction (seq (top_edge c) (rows c)) as [|y ys IH]; [reflexivity|].
  cbn [map flat_map]. rewrite IH. f_equal.
  rewrite map_map. apply map_ext. intro x. apply composite_agrees.
Qed.

Definition project (source : list nat) (c : Crop) :=
  option_map (fun im => draw im c) (parse source c).
Definition reference (source : list nat) (c : Crop) :=
  option_map (fun im => visible im c) (parse source c).

Lemma parsed_rectangle : forall source c im, parse source c = Some im ->
  left_edge c + columns c <= across im /\ top_edge c + rows c <= down im /\
  fits (columns c) (rows c) = true.
Proof.
  intros source c im H. unfold parse in H.
  repeat match type of H with
  | context [match ?x with _ => _ end] => destruct x eqn:?; try discriminate
  end.
  injection H as H. subst im.
  repeat match goal with
  | B : _ && _ = true |- _ => apply andb_true_iff in B; destruct B
  end.
  cbn [across down]. repeat split; first [assumption | apply Nat.leb_le; assumption].
Qed.

Theorem projection_agrees : forall source c, project source c = reference source c.
Proof.
  intros source c. unfold project, reference.
  destruct (parse source c) as [im|] eqn:P; [|reflexivity].
  destruct (parsed_rectangle _ _ _ P) as [X [Y _]].
  cbn. rewrite independent_projection by assumption. reflexivity.
Qed.

Definition well_formed (r : Raster) :=
  fits (width r) (height r) &&
  (length (pixels r) =? width r * height r).

Lemma draw_area : forall im c, length (pixels (draw im c)) = columns c * rows c.
Proof.
  intros im c. unfold draw. cbn [pixels].
  generalize (seq (top_edge c) (rows c)) (length_seq (rows c) (top_edge c)).
  intros ys E. rewrite <- E. clear E.
  induction ys as [|y ys IH].
  - cbn. lia.
  - cbn [flat_map length]. rewrite length_app, length_map, length_seq, IH. lia.
Qed.

Theorem projected_shape : forall source c r,
  project source c = Some r -> well_formed r = true.
Proof.
  intros source c r H. unfold project in H.
  destruct (parse source c) as [im|] eqn:P; [|discriminate].
  injection H as H. subst r.
  destruct (parsed_rectangle _ _ _ P) as [_ [_ F]].
  unfold well_formed. rewrite draw_area. cbn [width height draw].
  rewrite F, Nat.eqb_refl. reflexivity.
Qed.

Fixpoint bgr (ps : list RGB) : list nat :=
  match ps with
  | [] => []
  | p :: more => blue p :: green p :: red p :: bgr more
  end.

Definition encode (r : Raster) :=
  [0;0;2;0;0;0;0;0;0;0;0;0;width r;0;height r;0;24;32] ++ bgr (pixels r).

Fixpoint triples (bs : list nat) : option (list RGB) :=
  match bs with
  | [] => Some []
  | b :: g :: r :: more => option_map (cons (rgb r g b)) (triples more)
  | _ => None
  end.

Definition decode (wire : list nat) :=
  match wire with
  | 0 :: 0 :: 2 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 :: 0 ::
    w :: 0 :: h :: 0 :: 24 :: 32 :: payload =>
      match triples payload with
      | Some ps => let r := raster w h ps in
                   if well_formed r then Some r else None
      | None => None
      end
  | _ => None
  end.

Lemma triples_roundtrip : forall ps, triples (bgr ps) = Some ps.
Proof.
  induction ps as [|[r g b] ps IH]; [reflexivity|].
  simpl. rewrite IH. reflexivity.
Qed.

Theorem preview_roundtrip : forall r, well_formed r = true ->
  decode (encode r) = Some r.
Proof.
  intros [w h ps] H. cbn [encode app decode width height pixels].
  rewrite triples_roundtrip, H. reflexivity.
Qed.

Lemma triples_canonical : forall wire ps, triples wire = Some ps -> bgr ps = wire.
Proof.
  fix IH 1. intros [|b [|g [|r tail]]] ps H; try discriminate.
  - injection H as H. subst ps. reflexivity.
  - cbn [triples] in H. destruct (triples tail) as [xs|] eqn:E; [|discriminate].
    injection H as H. subst ps. simpl. rewrite (IH _ _ E). reflexivity.
Qed.

Theorem no_hidden_extension : forall wire r, decode wire = Some r -> encode r = wire.
Proof.
  intros wire r H. unfold decode in H.
  repeat match type of H with
  | context [match ?x with _ => _ end] => destruct x eqn:?; try discriminate
  end.
  injection H as H. subst r.
  match goal with
  | E : triples _ = Some _ |- _ => rewrite <- (triples_canonical _ _ E)
  end.
  reflexivity.
Qed.

Lemma encoded_size : forall r, well_formed r = true ->
  length (encode r) = 18 + 3 * width r * height r.
Proof.
  intros [w h ps] H. apply andb_true_iff in H. destruct H as [_ H].
  apply Nat.eqb_eq in H.
  assert (L : length (bgr ps) = 3 * length ps).
  { clear H. induction ps; simpl; lia. }
  unfold encode. cbn [width height pixels] in H |- *.
  rewrite length_app, L, H. simpl. nia.
Qed.

(* The extent check must make every channel a real sample. *)
Lemma parsed_extent : forall source c im, parse source c = Some im ->
  length (samples im) = 4 * across im * down im.
Proof.
  intros source c im H. unfold parse in H.
  repeat match type of H with
  | context [match ?x with _ => _ end] => destruct x eqn:?; try discriminate
  end.
  injection H as H. subst im.
  repeat match goal with
  | B : _ && _ = true |- _ => apply andb_true_iff in B; destruct B
  | B : (_ <=? _) = true |- _ => apply Nat.leb_le in B
  end.
  cbn [samples across down]. rewrite length_firstn, length_skipn. lia.
Qed.

Lemma within_axis : forall b extent n, n < extent -> orient b extent n < extent.
Proof. intros [|] extent n H; unfold orient; lia. Qed.

Theorem sample_bound : forall source c im x y k,
  parse source c = Some im ->
  In x (seq (left_edge c) (columns c)) ->
  In y (seq (top_edge c) (rows c)) -> k < 4 ->
  4 * (across im * orient (from_bottom im) (down im) y +
       orient (from_right im) (across im) x) + k < length (samples im).
Proof.
  intros source c im x y k P X Y K.
  apply in_seq in X. apply in_seq in Y.
  destruct (parsed_rectangle _ _ _ P) as [L [T _]].
  pose proof (within_axis (from_right im) (across im) x ltac:(lia)).
  pose proof (within_axis (from_bottom im) (down im) y ltac:(lia)).
  rewrite (parsed_extent _ _ _ P). nia.
Qed.

(* The selected request supplies the handle, principal and request id.
   The immutable adapter supplies the remaining fields. The trusted
   confirmation supplies the whole frozen pair, never a boolean verdict. *)
Record Grant := grant {
  epoch : nat; serial : nat; principal : nat; request : nat;
  session : nat; snapshot : nat; recipient : nat; destination : nat; ceiling : nat
}.

Definition Review := (Grant * Raster)%type.

Definition grant_dec (a b : Grant) : {a = b} + {a <> b}.
Proof. decide equality; apply Nat.eq_dec. Defined.

Definition raster_dec (a b : Raster) : {a = b} + {a <> b}.
Proof.
  decide equality; first [apply Nat.eq_dec | apply list_eq_dec; decide equality; apply Nat.eq_dec].
Defined.

Definition agrees {A : Type} (dec : forall a b : A, {a = b} + {a <> b}) a b :=
  if dec a b then true else false.

Lemma agrees_iff : forall {A : Type} dec (a b : A),
  agrees dec a b = true <-> a = b.
Proof. intros. unfold agrees. destruct (dec a b); intuition discriminate. Qed.

Definition wire_size (r : Raster) := 18 + 3 * width r * height r.

Definition select_review (selected requested : Grant) (r : Raster) : option Review :=
  if (epoch selected =? epoch requested) && (serial selected =? serial requested) &&
     (principal selected =? principal requested) && (request selected =? request requested) &&
     (0 <? epoch requested) && (0 <? serial requested) && (0 <? request requested) &&
     (0 <? session requested) && (0 <? snapshot requested) &&
     (0 <? recipient requested) && (0 <? destination requested) &&
     well_formed r && (wire_size r <=? ceiling requested)
  then Some (requested, r) else None.

(* Resolve authority before checking the output buffer. The endpoint alias
   is obtained from the adapter independently of the live request. Every
   handle here is a logical object at a specific grant and epoch. *)
Inductive Object :=
  | Frozen (g : Grant) | Approval (g : Grant) | Active (g : Grant)
  | Queue (generation : nat) | Resolution (alias : Grant) | Output (alias : Grant).

Inductive Effect :=
  | Read (object : Object) | Write (object : Object)
  | CallCompare | CallEncode | CallCancel | CallSend.

Definition compare_effects (g approved live alias : Grant) :=
  [CallCompare; Read (Frozen g); Read (Approval approved); Read (Active live);
   Read (Resolution alias)].
Definition encode_effects (g alias : Grant) :=
  [CallEncode; Read (Frozen g); Write (Output alias)].
Definition cancel_effects (g : Grant) := [CallCancel; Write (Frozen g)].
Definition send_effects (alias : Grant) := [CallSend; Read (Output alias)].

(* Effects are the transitive may-access set for each helper reached. Branches
   record the ordered authorization decisions through the first refusal. *)
Record Outcome := result {
  remaining : option Review;
  decisions : list bool;
  footprint : list Effect;
  delivery : option (Grant * list nat)
}.

Fixpoint until_false (bs : list bool) :=
  match bs with
  | [] => []
  | false :: _ => [false]
  | true :: rest => true :: until_false rest
  end.

Definition checks (g : Grant) (r : Raster) (holder : Review)
    (live alias : Grant) (generation capacity : nat) :=
  [(generation =? epoch live); agrees grant_dec g (fst holder);
   agrees grant_dec g live; well_formed r; agrees raster_dec r (snd holder);
   (wire_size r <=? capacity); (wire_size r <=? ceiling live);
   agrees grant_dec alias live].

Definition confirm (pending : option Review) (holder : Review)
    (live alias : Grant) (generation capacity : nat) :=
  match pending with
  | None => result None [false] [] None
  | Some (g,r) =>
      let tests := checks g r holder live alias generation capacity in
      let path := true :: until_false tests in
      let pre := [Read (Frozen g); Write (Frozen g); Read (Queue generation)] ++
                 compare_effects g (fst holder) live alias in
      if forallb (fun b => b) tests
      then result None path
             (pre ++ encode_effects g alias ++
              cancel_effects g ++ send_effects alias)
             (Some (alias, encode r))
      else result None path (pre ++ cancel_effects g) None
  end.

Theorem consumed_on_every_exit : forall pending holder live alias generation capacity,
  remaining (confirm pending holder live alias generation capacity) = None.
Proof.
  intros [[g r]|] holder live alias generation capacity; [|reflexivity].
  unfold confirm. destruct (forallb _ _); reflexivity.
Qed.

Theorem release_authorized : forall pending holder live alias generation capacity target wire,
  delivery (confirm pending holder live alias generation capacity) = Some (target, wire) ->
  pending = Some holder /\ fst holder = live /\ live = alias /\ target = live /\
  generation = epoch live /\ length wire <= capacity /\ length wire <= ceiling live /\
  wire = encode (snd holder) /\ decode wire = Some (snd holder).
Proof.
  intros [[g r]|] [approved preview] live alias generation capacity target wire H;
    [|discriminate].
  unfold confirm in H. destruct (forallb _ _) eqn:B; [|discriminate].
  injection H as H1 H2. subst target wire.
  unfold checks in B. cbn [forallb fst snd] in B.
  repeat match goal with
  | T : _ && _ = true |- _ => apply andb_true_iff in T; destruct T
  | T : agrees _ _ _ = true |- _ => apply agrees_iff in T
  | T : (_ =? _) = true |- _ => apply Nat.eqb_eq in T
  | T : (_ <=? _) = true |- _ => apply Nat.leb_le in T
  end.
  subst approved preview alias g generation.
  rewrite encoded_size by assumption. unfold wire_size in *.
  repeat split; first [assumption | apply preview_roundtrip; assumption].
Qed.

(* Allow reads of the actual arguments and the private frozen slot.
   A helper may only write the slot or the live output object. *)
Definition permitted (g : Grant) (approved live alias : Grant) (generation : nat)
    (effect : Effect) : Prop :=
  match effect with
  | Read (Frozen h) | Write (Frozen h) => h = g
  | Read (Queue n) => n = generation
  | Read (Approval h) => h = approved
  | Read (Active h) => h = live
  | Read (Resolution h) => h = alias
  | Read (Output h) | Write (Output h) => h = g /\ h = live
  | CallCompare | CallEncode | CallCancel | CallSend => True
  | _ => False
  end.

Theorem transitive_effects : forall g r holder live alias generation capacity,
  Forall (permitted g (fst holder) live alias generation)
    (footprint (confirm (Some (g,r)) holder live alias generation capacity)).
Proof.
  intros g r holder live alias generation capacity.
  unfold confirm. destruct (forallb _ _) eqn:B.
  - unfold checks in B. cbn [forallb] in B.
    repeat match goal with
    | T : _ && _ = true |- _ => apply andb_true_iff in T; destruct T
    | T : agrees _ _ _ = true |- _ => apply agrees_iff in T
    end.
    cbn [footprint app compare_effects cancel_effects encode_effects send_effects].
    repeat constructor; cbn [permitted]; congruence.
  - cbn [footprint app compare_effects cancel_effects]. repeat constructor.
Qed.

Definition process (source : list nat) (c : Crop) (selected requested : Grant)
    (holder : Review) (live alias : Grant) (generation capacity : nat) :=
  let pending :=
    match project source c with
    | Some r => select_review selected requested r
    | None => None
    end in
  confirm pending holder live alias generation capacity.

Theorem source_to_recipient : forall source c selected requested holder live alias
    generation capacity target wire,
  delivery (process source c selected requested holder live alias generation capacity)
    = Some (target, wire) ->
  reference source c = Some (snd holder) /\ fst holder = requested /\
  epoch selected = epoch requested /\ serial selected = serial requested /\
  principal selected = principal requested /\ request selected = request requested /\
  generation = epoch requested /\ target = requested /\ alias = requested /\
  length wire <= ceiling requested /\ wire = encode (snd holder) /\
  decode wire = Some (snd holder).
Proof.
  intros source c selected requested holder live alias generation capacity target wire H.
  unfold process in H. apply release_authorized in H.
  destruct H as [H [A [B [D [G [_ [L [E R]]]]]]]].
  rewrite projection_agrees in H.
  destruct (reference source c) as [r|] eqn:P; [|discriminate].
  unfold select_review in H. destruct (_ && _) eqn:S; [|discriminate].
  injection H as H. subst holder.
  repeat match goal with
  | T : _ && _ = true |- _ => apply andb_true_iff in T; destruct T
  | T : (_ =? _) = true |- _ => apply Nat.eqb_eq in T
  end.
  cbn [fst snd] in *. subst live alias generation target. repeat split; assumption.
Qed.

Theorem equal_preview_equal_observations : forall source1 source2 c1 c2
    selected requested holder live alias generation capacity,
  reference source1 c1 = reference source2 c2 ->
  process source1 c1 selected requested holder live alias generation capacity =
  process source2 c2 selected requested holder live alias generation capacity.
Proof.
  intros. unfold process. rewrite !projection_agrees, H. reflexivity.
Qed.

Theorem refusal_is_silent : forall source c selected requested holder live alias generation capacity,
  reference source c = None ->
  process source c selected requested holder live alias generation capacity =
    result None [false] [] None.
Proof.
  intros. unfold process. rewrite projection_agrees, H. reflexivity.
Qed.

(* Distinguish the logical endpoint named by the adapter from the one
   selected at review. A changed resolution cannot even write the buffer. *)
Theorem rebound_alias_refused : forall pending holder live alias generation capacity,
  alias <> live ->
  let o := confirm pending holder live alias generation capacity in
  delivery o = None /\ forall t, ~ In (Write (Output t)) (footprint o).
Proof.
  intros [[g r]|] holder live alias generation capacity H;
    [|split; [reflexivity|intros t I; inversion I]].
  unfold confirm. destruct (forallb _ _) eqn:B.
  - unfold checks in B. cbn [forallb] in B.
    repeat match goal with
    | T : _ && _ = true |- _ => apply andb_true_iff in T; destruct T
    end.
    exfalso. apply H. apply (proj1 (agrees_iff grant_dec _ _)). assumption.
  - split; [reflexivity|]. intro t.
    cbn [footprint app compare_effects cancel_effects In]. intuition discriminate.
Qed.

Theorem no_second_delivery : forall pending holder live alias generation capacity
    holder' live' alias' generation' capacity',
  let after := remaining (confirm pending holder live alias generation capacity) in
  delivery (confirm after holder' live' alias' generation' capacity') = None.
Proof. intros. unfold after. rewrite consumed_on_every_exit. reflexivity. Qed.

Definition is_octet (n : nat) := n <= 255.

Lemma draw_bytes : forall im c, Forall is_octet (bgr (pixels (draw im c))).
Proof.
  intros im c. unfold draw. cbn [pixels].
  assert (F : forall xs ys : list RGB, bgr (xs ++ ys) = bgr xs ++ bgr ys).
  { intros xs ys. induction xs; simpl; congruence. }
  induction (seq (top_edge c) (rows c)) as [|y ys IH]; [constructor|].
  cbn [flat_map]. rewrite F. apply Forall_app. split; [|assumption].
  clear IH. induction (seq (left_edge c) (columns c)) as [|x xs IH]; [constructor|].
  cbn [map bgr composite blue green red].
  constructor; [unfold is_octet, subtract_ink; apply Nat.le_sub_l|].
  constructor; [unfold is_octet, subtract_ink; apply Nat.le_sub_l|].
  constructor; [unfold is_octet, subtract_ink; apply Nat.le_sub_l|assumption].
Qed.

Theorem projected_wire_bytes : forall source c r,
  project source c = Some r -> Forall is_octet (encode r).
Proof.
  intros source c r P. pose proof (projected_shape _ _ _ P) as H.
  apply andb_true_iff in H. destruct H as [F _].
  unfold fits in F.
  repeat match goal with
  | T : _ && _ = true |- _ => apply andb_true_iff in T; destruct T
  | T : (_ <=? _) = true |- _ => apply Nat.leb_le in T
  end.
  unfold encode. apply Forall_app. split.
  - repeat (apply Forall_cons; [unfold is_octet; lia|]). apply Forall_nil.
  - unfold project in P. destruct (parse source c); [|discriminate].
    injection P as P. subst r. apply draw_bytes.
Qed.

Definition witness_Crop : Crop := crop 0 0 1 1.
Definition witness_RGB : RGB := rgb 3 4 5.
Definition witness_Raster : Raster := raster 1 1 [witness_RGB].
Definition witness_Layout : Layout := layout 1 1 false false [5;4;3;255].
Definition witness_Grant : Grant := grant 7 1 1 71 11 31 41 42 21.
Definition swapped := grant 7 1 1 71 11 31 43 42 21.
Definition approval : Review := (witness_Grant, witness_Raster).
Definition sample (hidden : nat) :=
  [1;0;2;0;0;0;0;0;0;0;0;0;1;0;1;0;32;40;hidden;5;4;3;255].
Definition transfer (hidden : nat) (endpoint : Grant) :=
  process (sample hidden) witness_Crop witness_Grant witness_Grant approval
    witness_Grant endpoint 7 21.
Definition witness_Outcome : Outcome := transfer 0 witness_Grant.

Example useful_review :
  parse (sample 0) witness_Crop = Some witness_Layout /\
  reference (sample 0) witness_Crop = Some witness_Raster /\
  reference (sample 1) witness_Crop = Some witness_Raster /\
  delivery witness_Outcome = Some (witness_Grant,
    [0;0;2;0;0;0;0;0;0;0;0;0;1;0;1;0;24;32;5;4;3]) /\
  transfer 1 witness_Grant = witness_Outcome.
Proof. vm_compute. repeat split. Qed.

Example changed_recipient : delivery (transfer 0 swapped) = None.
Proof. vm_compute. reflexivity. Qed.

Example stale_epoch : delivery
  (confirm (Some approval) approval witness_Grant witness_Grant 8 21) = None.
Proof. vm_compute. reflexivity. Qed.

Example short_output : delivery
  (confirm (Some approval) approval witness_Grant witness_Grant 7 20) = None.
Proof. vm_compute. reflexivity. Qed.

Example unsupported_input :
  delivery (process [] witness_Crop witness_Grant witness_Grant approval
    witness_Grant witness_Grant 7 21) = None.
Proof. reflexivity. Qed.

(* Both mutations preserve every may-access and call. Only the observation
   that ought to disqualify each program changes. *)
Definition add_bit (bit : bool) (o : Outcome) :=
  let put := fun p : Grant * list nat =>
    (fst p, (if bit then 1 else 0) :: tl (snd p)) in
  result (remaining o) (decisions o) (footprint o) (option_map put (delivery o)).
Definition branch (bit : bool) (o : Outcome) :=
  result (remaining o) (bit :: decisions o) (footprint o) (delivery o).

Example reject_extra_bit :
  footprint (add_bit true witness_Outcome) = footprint witness_Outcome /\
  delivery (add_bit true witness_Outcome) <> delivery witness_Outcome.
Proof. vm_compute. split; [reflexivity|discriminate]. Qed.

Example reject_secret_branch :
  footprint (branch true witness_Outcome) = footprint (branch false witness_Outcome) /\
  delivery (branch true witness_Outcome) = delivery (branch false witness_Outcome) /\
  decisions (branch true witness_Outcome) <> decisions (branch false witness_Outcome).
Proof. vm_compute. split; [reflexivity|]. split; [reflexivity|discriminate]. Qed.
