(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   JointDisclosure.v

   R-05-156c and R-05-156d for the deterministic functional dependencies
   and joint prefix budgets in the
   [finite checker](../tools/vos/disclosure_history.py#check_histories).
   One population fixes the public schedule and initial observer information.
   Replay takes permitted packets and stamps as input. The schedule check
   binds them to scoped arrivals and the [raster model](RasterExport.v#transfer)
   (R-05-166). Admission of the schedule and completeness of the declared
   population remain external.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-156c R-05-156d R-05-166
   SHA256: e82724ebc422783e15fe21d8bf3d2cbd9aeff4dff2c4797a81e43b64829fc21c
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import Bool List Arith Lia.
Require RasterExport.
Import ListNotations.

Definition Values := list nat.
Definition Packet := option (RasterExport.Grant * Values).
Definition Stamps := list (nat * nat * nat).
Definition Release := (Packet * Stamps)%type.
Definition Protected := (nat * nat * nat * nat * bool)%type.

Record Observation := observe {
  requests : Values;
  packet : Packet;
  stamps : Stamps;
  metadata : Values;
  protected : Protected
}.

Definition History := list Observation.
Definition Row := (History * Observation)%type.
Definition Input := (Values * Packet * Stamps)%type.
Definition input (o : Observation) : Input := (requests o, packet o, stamps o).
Definition license (o : Observation) : Release := (packet o, stamps o).

Definition EqDec (A : Type) := forall a b : A, {a = b} + {a <> b}.

Definition values_dec : EqDec Values := list_eq_dec Nat.eq_dec.
Definition packet_dec : EqDec Packet.
Proof.
  unfold EqDec, Packet. decide equality. decide equality;
    first [apply values_dec | apply RasterExport.grant_dec].
Defined.
Definition stamps_dec : EqDec Stamps.
Proof.
  unfold Stamps, EqDec. apply list_eq_dec. repeat decide equality.
Defined.
Definition protected_dec : EqDec Protected.
Proof. unfold EqDec, Protected. repeat decide equality. Defined.
Definition observation_dec : EqDec Observation.
Proof.
  unfold EqDec. decide equality; first [apply packet_dec | apply stamps_dec |
    apply values_dec | apply protected_dec].
Defined.
Definition history_dec : EqDec History := list_eq_dec observation_dec.
Definition input_dec : EqDec Input.
Proof.
  unfold EqDec, Input. decide equality; [apply stamps_dec|].
  decide equality; first [apply values_dec|apply packet_dec].
Defined.

(* The three keys use the same prefixes as the host tables. Key length
   identifies the public slot. No observer action sees the current packet. *)
Definition past (r : Row) := fst r.
Definition inputs (r : Row) := map input (fst r) ++ [input (snd r)].
Definition actions (r : Row) := map requests (fst r) ++ [requests (snd r)].

Fixpoint transitions (before trace : History) : list Row :=
  match trace with
  | [] => []
  | o :: tail => (before, o) :: transitions (before ++ [o]) tail
  end.

Definition rows (population : list History) := flat_map (transitions []) population.

Lemma transition_collected : forall before pre o rest,
  In (before ++ pre, o) (transitions before (pre ++ o :: rest)).
Proof.
  intros before pre. revert before. induction pre as [|a tail IH]; intros before o rest.
  - rewrite app_nil_r. left. reflexivity.
  - right. specialize (IH (before ++ [a]) o rest).
    rewrite <- app_assoc in IH. exact IH.
Qed.

Definition lookup {K V : Type} (keys : EqDec K) (key : Row -> K) (value : Observation -> V)
    (fallback : V) (table : list Row) (query : K) : V :=
  match find (fun row => if keys (key row) query then true else false) table with
  | Some row => value (snd row)
  | None => fallback
  end.

Record Simulator := simulator {
  ask : History -> Values;
  describe : list Input -> Values;
  platform : list Values -> Protected
}.

Definition build (population : list History) : Simulator :=
  let table := rows population in
  simulator
    (lookup history_dec past requests [] table)
    (lookup (list_eq_dec input_dec) inputs metadata [] table)
    (lookup (list_eq_dec values_dec) actions protected (0,0,0,0,true) table).

Definition fits_row (s : Simulator) (r : Row) :=
  RasterExport.agrees values_dec (ask s (past r)) (requests (snd r)) &&
  RasterExport.agrees values_dec (describe s (inputs r)) (metadata (snd r)) &&
  RasterExport.agrees protected_dec (platform s (actions r)) (protected (snd r)).

Definition coherent (population : list History) :=
  forallb (fits_row (build population)) (rows population).

(* Each simulator component receives exactly its own public or previously
   disclosed inputs, even for an adaptive observer. *)
Definition step (s : Simulator) (before : History) (out : Release) :=
  let q := ask s before in
  observe q (fst out) (snd out)
    (describe s (map input before ++ [(q, fst out, snd out)]))
    (platform s (map requests before ++ [q])).

Fixpoint replay (s : Simulator) (before : History) (stream : list Release) : History :=
  match stream with
  | [] => before
  | out :: more => replay s (before ++ [step s before out]) more
  end.

Lemma fit_step : forall s before o,
  fits_row s (before, o) = true -> step s before (license o) = o.
Proof.
  intros s before [q p ts m f] E.
  unfold fits_row in E.
  rewrite !andb_true_iff, !RasterExport.agrees_iff in E.
  destruct E as [[A B] C].
  unfold past, inputs, actions in *. cbn [fst snd requests metadata protected input packet stamps] in *.
  unfold input at 2 in B. cbn [requests packet stamps] in B.
  change (observe (ask s before) p ts
    (describe s (map input before ++ [(ask s before,p,ts)]))
    (platform s (map requests before ++ [ask s before])) = observe q p ts m f).
  rewrite A. f_equal; assumption.
Qed.

Lemma replay_prefix_from : forall s trace before rest,
  Forall (fun r => fits_row s r = true) (transitions before (trace ++ rest)) ->
  replay s before (map license trace) = before ++ trace.
Proof.
  intros s trace. induction trace as [|o tail IH]; intros before rest E.
  - rewrite app_nil_r. reflexivity.
  - cbn [app transitions] in E. apply Forall_cons_iff in E. destruct E as [H T].
    cbn [map replay]. rewrite (fit_step _ _ _ H), (IH _ rest T), <- app_assoc.
    reflexivity.
Qed.

Theorem causal_replay : forall population pre rest,
  coherent population = true -> In (pre ++ rest) population ->
  replay (build population) [] (map license pre) = pre.
Proof.
  intros population pre rest C I.
  change (replay (build population) [] (map license pre) = [] ++ pre).
  apply (replay_prefix_from _ _ _ rest).
  unfold coherent in C. rewrite forallb_forall in C. rewrite Forall_forall.
  intros r R. apply C. apply in_flat_map. exists (pre ++ rest). auto.
Qed.

Theorem equal_permitted_equal_view : forall population a b tail_a tail_b,
  coherent population = true ->
  In (a ++ tail_a) population -> In (b ++ tail_b) population ->
  map packet a = map packet b -> map stamps a = map stamps b -> a = b.
Proof.
  intros population a b ta tb C A B P T.
  assert (E : forall h, map license h = combine (map packet h) (map stamps h)).
  { intros h. induction h as [|o h IH]; [reflexivity|]. cbn [map combine].
    rewrite IH. reflexivity. }
  assert (Eq : map license a = map license b) by (rewrite !E, P, T; reflexivity).
  rewrite <- (causal_replay _ _ _ C A), <- (causal_replay _ _ _ C B), Eq. reflexivity.
Qed.

(* This stronger platform obligation fixes requests but does not fix
   the contents or times legitimately revealed to the recipient. *)
Lemma platform_rule : forall population pre o tail,
  coherent population = true -> In (pre ++ o :: tail) population ->
  platform (build population) (map requests pre ++ [requests o]) = protected o.
Proof.
  intros population pre o tail C I.
  unfold coherent in C. rewrite forallb_forall in C.
  assert (R : In (pre, o) (rows population)).
  { apply in_flat_map. exists (pre ++ o :: tail). split; [assumption|].
    apply (transition_collected [] pre o tail). }
  specialize (C _ R). unfold fits_row in C.
  apply andb_true_iff in C. destruct C as [_ C]. apply RasterExport.agrees_iff in C. exact C.
Qed.

Theorem actions_determine_platform : forall population a b ta tb,
  coherent population = true ->
  In (a ++ ta) population -> In (b ++ tb) population ->
  map requests a = map requests b -> map protected a = map protected b.
Proof.
  intros population a. induction a as [|o a IH] using rev_ind;
    intros b ta tb C A B E.
  - destruct b; [reflexivity|discriminate].
  - destruct (rev b) as [|p r] eqn:R.
    + apply (f_equal (@rev Observation)) in R. rewrite rev_involutive in R.
      subst b. rewrite map_app in E. apply (f_equal (@length Values)) in E.
      rewrite length_app in E. cbn in E. lia.
    + apply (f_equal (@rev Observation)) in R. rewrite rev_involutive in R.
      cbn [rev] in R. subst b.
      rewrite !map_app in E |- *. rewrite <- app_assoc in A, B.
      cbn [map] in E |- *. apply app_inj_tail in E. destruct E as [Q D].
      rewrite (IH (rev r) (o :: ta) (p :: tb) C A B Q).
      rewrite <- (platform_rule _ a o ta C A), <- (platform_rule _ (rev r) p tb C B).
      rewrite Q, D. reflexivity.
Qed.

(* Covers all distributions represented by a finite list of weighted atoms.
   Keep the weights in place and the entire view together, so correlations
   with authorized content and duplicate traces survive the transformation. *)
Theorem joint_distribution : forall (Weight : Type) population n
    (atoms : list (Weight * History)),
  coherent population = true ->
  (forall w h, In (w,h) atoms -> In h population) ->
  map (fun atom => (fst atom, replay (build population) []
     (map license (firstn n (snd atom))))) atoms =
  map (fun atom => (fst atom, firstn n (snd atom))) atoms.
Proof.
  intros Weight population n atoms C A. apply map_ext_in. intros [w h] H.
  cbn [fst snd]. f_equal.
  apply (causal_replay _ _ (skipn n h) C). rewrite firstn_skipn. apply (A w h H).
Qed.

Definition support {A : Type} (dec : EqDec A) (xs : list A) := length (nodup dec xs).
Definition transcript_dec := list_eq_dec stamps_dec.

Definition prefixes (population : list History) (n : nat) := map (firstn n) population.
Definition transcripts (population : list History) (n : nat) :=
  map (map stamps) (prefixes population n).
Definition lifetime (population : list History) (n : nat) :=
  support transcript_dec (transcripts population n).
Definition interval (population : list History) (n start : nat) :=
  support transcript_dec (map (skipn start) (transcripts population n)).

(* With earlier releases fixed, a new interval bounds how many different
   complete views can extend the past, for each permitted payload sequence. *)
Theorem interval_coalition_bound : forall population n start selected content prior,
  coherent population = true ->
  incl selected (prefixes population n) ->
  (forall h, In h selected -> map packet h = content) ->
  (forall h, In h selected -> firstn start (map stamps h) = prior) ->
  support history_dec selected <= interval population n start.
Proof.
  intros population n start selected content prior C I P T.
  pose (restore := fun ts => replay (build population) [] (combine content (prior ++ ts))).
  unfold interval, support.
  rewrite <- (length_map restore
      (nodup transcript_dec (map (skipn start) (transcripts population n)))).
  apply NoDup_incl_length; [apply NoDup_nodup|].
  intros h H. apply nodup_In in H.
  apply in_map_iff. exists (skipn start (map stamps h)). split.
  - unfold restore. rewrite <- (T h H), firstn_skipn, <- (P h H).
    assert (L : combine (map packet h) (map stamps h) = map license h).
    { clear H. induction h as [|a h IH]; [reflexivity|].
      cbn [map combine]. rewrite IH. reflexivity. }
    rewrite L. specialize (I h H). apply in_map_iff in I. destruct I as [t [E A]].
    subst h. apply (causal_replay _ _ (skipn n t) C). rewrite firstn_skipn. assumption.
  - apply nodup_In. apply in_map. apply in_map. apply I. assumption.
Qed.

(* At a fixed permitted payload history the number of distinct complete
   observer views is bounded by the joint time transcript support. *)
Theorem coalition_bound : forall population n selected content,
  coherent population = true ->
  incl selected (prefixes population n) ->
  (forall h, In h selected -> map packet h = content) ->
  support history_dec selected <= lifetime population n.
Proof.
  intros population n selected content C I P.
  assert (B : interval population n 0 = lifetime population n).
  { unfold interval, lifetime. change (support transcript_dec
        (map (fun h => h) (transcripts population n)) = support transcript_dec (transcripts population n)).
    rewrite map_id. reflexivity. }
  rewrite <- B.
  apply (interval_coalition_bound population n 0 selected content [] C I P).
  intros h H. reflexivity.
Qed.

Lemma cartesian_length : forall (A B : Type) (xs : list A) (ys : list B),
  length (list_prod xs ys) = length xs * length ys.
Proof.
  intros A B xs ys. induction xs as [|x xs IH]; [reflexivity|].
  cbn [list_prod]. rewrite length_app, length_map, IH. reflexivity.
Qed.

(* This inequality allows arbitrary correlation across the boundary.
   A repeat can cost less than multiplying the two support sizes. *)
Theorem joint_support_composes : forall population n start,
  start <= n ->
  lifetime population n <= lifetime population start * interval population n start.
Proof.
  intros population n start S.
  unfold lifetime, interval, support.
  rewrite <- cartesian_length.
  pose (join := fun p : list Stamps * list Stamps => fst p ++ snd p).
  rewrite <- (length_map join (list_prod _ _)).
  apply NoDup_incl_length; [apply NoDup_nodup|].
  intros ts H. apply nodup_In in H.
  apply in_map_iff. exists (firstn start ts, skipn start ts). split.
  - apply firstn_skipn.
  - apply in_prod; apply nodup_In.
    + unfold transcripts, prefixes in *. apply in_map_iff in H.
      destruct H as [h [E H]]. apply in_map_iff in H. destruct H as [t [D H]].
      subst h ts. rewrite firstn_map, firstn_firstn, (Nat.min_l _ _ S).
      apply in_map. apply in_map. assumption.
    + apply in_map. assumption.
Qed.

Theorem bit_limits_compose : forall population n start prior fresh,
  start <= n ->
  lifetime population start <= 2 ^ prior ->
  interval population n start <= 2 ^ fresh ->
  lifetime population n <= 2 ^ (prior + fresh).
Proof.
  intros population n start prior fresh S L F. rewrite Nat.pow_add_r.
  eapply Nat.le_trans; [apply (joint_support_composes _ _ _ S)|].
  apply Nat.mul_le_mono; assumption.
Qed.

(* Check the lifetime independently at every slot. An interval boundary
   changes only the suffix observed by the second check. *)
Definition within (population : list History) (life fresh n start : nat) :=
  (lifetime population n <=? 2 ^ life) && (interval population n start <=? 2 ^ fresh).

Definition all_limits (population : list History) (life fresh : nat) (starts : list nat) :=
  forallb (fun n => within population life fresh (S n) (nth n starts 0)) (seq 0 (length starts)).

Theorem every_prefix : forall population life fresh starts n,
  coherent population = true ->
  all_limits population life fresh starts = true ->
  n < length starts ->
  interval population (S n) (nth n starts 0) <= 2 ^ fresh /\
  lifetime population (S n) <= 2 ^ life /\
  forall selected content, incl selected (prefixes population (S n)) ->
    (forall h, In h selected -> map packet h = content) ->
    support history_dec selected <= 2 ^ life.
Proof.
  intros population life fresh starts n C B H.
  unfold all_limits in B. rewrite forallb_forall in B.
  specialize (B n ltac:(apply in_seq; lia)). unfold within in B.
  rewrite andb_true_iff, !Nat.leb_le in B. destruct B as [L F].
  split; [exact F|]. split; [exact L|].
  intros selected content I P. eapply Nat.le_trans; [|exact L].
  apply (coalition_bound population _ selected content C I P).
Qed.

(* Prove that the executable lookups decide exactly the three relational
   obligations. Taking the first matching row cannot conceal conflicting
   answers from another input world. *)
Definition functional {K V : Type} (table : list Row) (key : Row -> K)
    (value : Observation -> V) :=
  forall a b, In a table -> In b table -> key a = key b ->
      value (snd a) = value (snd b).

Lemma lookup_exact : forall {K V : Type} dec key value (fallback : V) table r,
  functional (K:=K) table key value -> In r table ->
  lookup dec key value fallback table (key r) = value (snd r).
Proof.
  intros K V dec key value fallback table r F R. unfold lookup.
  destruct (find _ _) as [row|] eqn:E.
  - apply find_some in E. destruct E as [I X].
    destruct (dec (key row) (key r)) as [H|H]; [apply (F _ _ I R H)|discriminate].
  - apply (find_none _ _ E) in R. destruct (dec (key r) (key r)); congruence.
Qed.

Theorem exact_dependencies : forall population,
  coherent population = true <->
  functional (rows population) past requests /\
  functional (rows population) inputs metadata /\
  functional (rows population) actions protected.
Proof.
  intros population. unfold coherent. rewrite forallb_forall. split.
  - intros C.
    assert (F : forall r, In r (rows population) ->
      (ask (build population) (past r) = requests (snd r) /\
       describe (build population) (inputs r) = metadata (snd r)) /\
       platform (build population) (actions r) = protected (snd r)).
    { intros r R. specialize (C r R). unfold fits_row in C.
      rewrite !andb_true_iff, !RasterExport.agrees_iff in C. assumption. }
    unfold functional. repeat split; intros a b A B E;
      destruct (F _ A) as [[? ?] ?]; destruct (F _ B) as [[? ?] ?]; congruence.
  - intros [Q [M P]] r I. unfold fits_row.
    rewrite !andb_true_iff, !RasterExport.agrees_iff.
    cbn [ask describe platform build]. repeat split; apply lookup_exact; assumption.
Qed.

(* Timing rights apply to one occurrence at a public slot. Preserve
   silence by keeping an empty stamp list in its original slot. *)
Record Right := right {
  site : nat; observer : nat; resolution : nat; first : nat; last : nat
}.

Definition Arrivals := list (option nat).

Definition disclose_one (events : Arrivals) (scope : Right) : option Stamps :=
  if (0 <? observer scope) && (0 <? resolution scope) && (first scope <=? last scope)
  then match nth_error events (site scope) with
       | Some None => Some []
       | Some (Some t) =>
           if (first scope <=? t) && (t <=? last scope)
           then Some [(site scope, observer scope, t / resolution scope)]
           else None
       | None => None
       end
  else None.

Fixpoint disclose (events : Arrivals) (rights : list Right) : option Stamps :=
  match rights with
  | [] => Some []
  | r :: more =>
     match disclose_one events r, disclose events more with
     | Some stamp, Some rest => Some (stamp ++ rest)
     | _, _ => None
     end
  end.

Theorem licensed_occurrence : forall events rights ts s recipient bucket,
  disclose events rights = Some ts -> In (s,recipient,bucket) ts ->
  exists r t, In r rights /\ site r = s /\ observer r = recipient /\
    nth_error events s = Some (Some t) /\ first r <= t /\ t <= last r /\
    0 < resolution r /\ bucket = t / resolution r.
Proof.
  intros events rights. induction rights as [|r more IH]; intros ts s recipient bucket E I.
  - injection E as E. subst ts. inversion I.
  - cbn [disclose] in E.
    destruct (disclose_one events r) as [head|] eqn:H; [|discriminate].
    destruct (disclose events more) as [tail|] eqn:T; [|discriminate].
    injection E as E. subst ts. apply in_app_iff in I. destruct I as [I|I].
    + unfold disclose_one in H. destruct (_ && _) eqn:V; [|discriminate].
      destruct (nth_error events (site r)) as [[t|]|] eqn:A; try discriminate.
      * destruct ((first r <=? t) && (t <=? last r)) eqn:F; [|discriminate].
        inversion H; subst head.
        destruct I as [I|I]; [|inversion I]. injection I as S D B.
        subst s recipient bucket.
        rewrite andb_true_iff, !Nat.leb_le in F.
        rewrite !andb_true_iff, !Nat.ltb_lt in V.
        exists r, t. repeat split; first [left; reflexivity|assumption|tauto].
      * inversion H; subst head. inversion I.
    + destruct (IH _ _ _ _ eq_refl I) as [r' [t [L R]]].
      exists r', t. split; [right; exact L|exact R].
Qed.

Record Slot := slot {
  generation : nat;
  service_interval : nat;
  permit : option RasterExport.Grant;
  rights : list Right
}.

(* Use the actual modeled handoff. A scheduled delivery cannot be replaced
   by silence on failed confirmation. Queue selection, approval and endpoint
   resolution are assumed to have supplied exactly this grant. *)
Definition slot_release (r : RasterExport.Raster) (s : Slot) (events : Arrivals)
    : option Release :=
  match disclose events (rights s) with
  | None => None
  | Some ts =>
    match permit s with
    | None => Some (None, ts)
    | Some g =>
      let pending := RasterExport.select_review g g r in
      let o := RasterExport.confirm pending (g,r) g g (generation s) (RasterExport.ceiling g) in
      match RasterExport.delivery o with
      | None => None
      | Some p => Some (Some p, ts)
      end
    end
  end.

Theorem exact_content : forall r s events g wire ts,
  slot_release r s events = Some (Some (g,wire),ts) ->
  permit s = Some g /\ RasterExport.epoch g = generation s /\
  wire = RasterExport.encode r /\ RasterExport.decode wire = Some r /\
  disclose events (rights s) = Some ts.
Proof.
  intros r s events g wire ts E. unfold slot_release in E.
  destruct (disclose events (rights s)) as [timing|] eqn:T; [|discriminate].
  destruct (permit s) as [owner|] eqn:P; [|discriminate].
  destruct (RasterExport.delivery _) as [[h bs]|] eqn:D; [|discriminate].
  injection E as H W A. subst h bs timing.
  apply RasterExport.release_authorized in D.
  cbn [fst snd] in D. destruct D as [_ [_ [_ [G [F [_ [_ [B C]]]]]]]].
  subst owner. repeat split; congruence.
Qed.

Fixpoint agrees_with_schedule (r : RasterExport.Raster) (slots : list Slot)
    (events : list Arrivals) (trace : History) : bool :=
  match slots, events, trace with
  | [], [], [] => true
  | s :: ss, a :: aa, o :: more =>
     match slot_release r s a with
     | Some (p,ts) =>
        RasterExport.agrees packet_dec p (packet o) &&
        RasterExport.agrees stamps_dec ts (stamps o) &&
        agrees_with_schedule r ss aa more
     | None => false
     end
  | _, _, _ => false
  end.

Definition scheduled (source : list nat) (c : RasterExport.Crop) (slots : list Slot)
    (events : list Arrivals) (trace : History) :=
  match RasterExport.project source c with
  | None => false
  | Some r => agrees_with_schedule r slots events trace
  end.

Theorem scheduled_projection : forall r slots events trace n s a o,
  agrees_with_schedule r slots events trace = true ->
  nth_error slots n = Some s -> nth_error events n = Some a ->
  nth_error trace n = Some o ->
  slot_release r s a = Some (license o).
Proof.
  intros r slots. induction slots as [|head ss IH]; intros events trace n s a o H S A O.
  - destruct n; discriminate.
  - destruct events as [|now aa]; [discriminate|].
    destruct trace as [|obs tail]; [discriminate|].
    cbn [agrees_with_schedule] in H.
    destruct (slot_release r head now) as [[p ts]|] eqn:E; [|discriminate].
    rewrite !andb_true_iff, !RasterExport.agrees_iff in H. destruct H as [[P T] H].
    destruct n as [|i].
    + injection S as S. injection A as A. injection O as O. subst head now obs p ts. exact E.
    + exact (IH _ _ i _ _ _ H S A O).
Qed.


(* This finite crossing takes a nonempty roster of distinct worlds, with
   one total trace supplied for each. World enumeration remains external. *)
Definition World := (Values * RasterExport.Crop * list Arrivals)%type.
Definition Cases := list (World * History).

Definition world_dec : EqDec World.
Proof. unfold EqDec, World, Arrivals, Values. repeat decide equality. Defined.
Definition handle_dec : EqDec (nat * nat).
Proof. unfold EqDec. repeat decide equality. Defined.

Definition distinct {A : Type} (dec : EqDec A) (items : list A) :=
  length (nodup dec items) =? length items.

Definition valid_grant (s : Slot) (g : RasterExport.Grant) :=
  (RasterExport.epoch g =? generation s) &&
  forallb (Nat.ltb 0) [RasterExport.serial g; RasterExport.request g;
    RasterExport.session g; RasterExport.snapshot g; RasterExport.recipient g;
    RasterExport.destination g; RasterExport.ceiling g].

Definition handles (s : Slot) :=
  match permit s with
  | Some g => [(RasterExport.epoch g, RasterExport.serial g)]
  | None => []
  end.

Fixpoint ordered (epoch prior : nat) (slots : list Slot) : bool :=
  match slots with
  | [] => true
  | s :: ss =>
    (epoch <=? generation s) && (prior <=? service_interval s) &&
    (match permit s with Some g => valid_grant s g | None => true end) &&
    distinct handle_dec (map (fun r => (site r, observer r)) (rights s)) &&
    ordered (generation s) (service_interval s) ss
  end.

Definition padding := observe [] None [] [] (0,0,0,0,true).

Fixpoint terminated (done : bool) (trace : History) : bool :=
  match trace with
  | [] => true
  | o :: tail =>
      (negb done || RasterExport.agrees observation_dec o padding) &&
      terminated (snd (protected o)) tail
  end.

Fixpoint boundaries (index start prior : nat) (slots : list Slot) : list nat :=
  match slots with
  | [] => []
  | s :: ss =>
     let next := if service_interval s =? prior then start else index in
     next :: boundaries (S index) next (service_interval s) ss
  end.

Lemma horizon : forall slots i start prior,
  length (boundaries i start prior slots) = length slots.
Proof.
  intros slots. induction slots as [|s ss IH]; intros i start prior; [reflexivity|].
  cbn [boundaries length]. now rewrite IH.
Qed.

Definition checked (slots : list Slot) (entry : World * History) :=
  let '(raw,c,arrivals) := fst entry in
  scheduled raw c slots arrivals (snd entry) && terminated false (snd entry).

Definition accepts (slots : list Slot) (cases : Cases) (life fresh : nat) :=
  (0 <? length slots) && (0 <? length cases) &&
  distinct world_dec (map fst cases) && ordered 1 0 slots &&
  distinct handle_dec (flat_map handles slots) &&
  forallb (checked slots) cases && coherent (map snd cases) &&
  all_limits (map snd cases) life fresh (boundaries 0 0 0 slots).

Theorem accepted_prefix : forall slots cases life fresh n,
  accepts slots cases life fresh = true -> n < length slots ->
  let population := map snd cases in
  interval population (S n) (nth n (boundaries 0 0 0 slots) 0) <= 2 ^ fresh /\
  lifetime population (S n) <= 2 ^ life /\
  forall selected content, incl selected (prefixes population (S n)) ->
    (forall h, In h selected -> map packet h = content) ->
    support history_dec selected <= 2 ^ life.
Proof.
  intros slots cases life fresh n E H. unfold accepts in E.
  apply andb_true_iff in E. destruct E as [P B].
  apply andb_true_iff in P. destruct P as [_ C].
  apply every_prefix; [assumption|assumption|]. rewrite horizon. assumption.
Qed.

Theorem accepted_replay : forall slots cases life fresh raw c arrivals pre tail,
  accepts slots cases life fresh = true -> In ((raw,c,arrivals),pre ++ tail) cases ->
  (exists r, RasterExport.project raw c = Some r /\
             agrees_with_schedule r slots arrivals (pre ++ tail) = true) /\
  replay (build (map snd cases)) [] (map license pre) = pre.
Proof.
  intros slots cases life fresh raw c arrivals pre tail E I.
  unfold accepts in E. rewrite !andb_true_iff in E.
  destruct E as [[[P V] C] B].
  split.
  - rewrite forallb_forall in V. specialize (V _ I).
    cbn [checked fst snd] in V. apply andb_true_iff in V. destruct V as [V _].
    unfold scheduled in V. destruct (RasterExport.project raw c) as [r|]; [|discriminate].
    exists r. auto.
  - apply (causal_replay _ _ tail C). apply in_map_iff.
    exists ((raw,c,arrivals),pre ++ tail). auto.
Qed.

Definition witness_Observation : Observation := observe [] None [] [] (5,1,0,0,false).
Definition witness_Simulator : Simulator := build [[witness_Observation]].
Definition witness_Right : Right := right 0 41 10 10 29.
Definition witness_Slot : Slot := slot 7 0 (Some RasterExport.witness_Grant) [witness_Right].

Definition notice (n : nat) := observe [] (RasterExport.delivery RasterExport.witness_Outcome)
   [(0,41,n)] [5] (5,1,0,0,false).
Definition ending (n : nat) := observe [5] None [(0,41,n)] [] (5,1,0,1,true).
Definition schedule := [slot 7 0 None []; witness_Slot; slot 8 1 None [witness_Right]].
Definition trial (a b : nat) : World * History :=
  ((RasterExport.sample 0, RasterExport.witness_Crop,
    [[None]; [Some (10*a)]; [Some (10*b)]]),
   [witness_Observation; notice a; ending b]).
Definition batch := [trial 1 1; trial 1 2; trial 2 1; trial 2 2].

Example useful :
  accepts schedule batch 2 1 = true /\
  accepts schedule batch 1 1 = false /\
  accepts schedule batch 2 0 = false /\
  lifetime (map snd batch) 3 = 4 /\ interval (map snd batch) 3 2 = 2.
Proof. vm_compute. repeat split. Qed.

Example distinguishing :
  coherent [[witness_Observation]; [observe [] None [] [1] (5,1,0,0,false)]] = false /\
  coherent [[notice 1]; [observe [] None [] [] (5,1,1,0,false)]] = false /\
  coherent [[notice 1]; [observe [1] None [] [] (5,1,0,0,false)]] = false /\
  disclose [Some 30] [witness_Right] = None /\
  slot_release RasterExport.witness_Raster
    (slot 8 1 (Some RasterExport.witness_Grant) []) [] = None.
Proof. vm_compute. repeat split. Qed.
