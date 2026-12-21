(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   Local delivery after appraisal (R-12-032).

   The [local delivery checkpoint](../docs/implementation/attested-tls-protocol.md#local-delivery-checkpoint)
   assumes one protected cell per connection. Operations serialize, the clock
   is monotone and the vault cannot roll back. Only the trusted owner supplies
   the current authenticated grant, advances its epoch before reuse, and
   maintains a distinct, allocated destination. Canonicality checks and digest
   computation are parameters. Byte strings are lists of abstract octets.

   The cell starts with [appraisal](AttestedCustodyBridge.v#concrete_decide).
   A staged session is an immutable snapshot for rechecking the
   [fetch predicate](AttestedCustodyBridge.v#concrete_fetch_one), with no
   remaining issue capability. A publication is a protected local write.
   Clearing a cell models logical cancellation. Memory erasure, transport,
   peer behavior, durable replay and correspondence with C remain separate.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-12-032
   SHA256: 5faa090d31c35109c1b5f8dec985a11bac8c83087a7e405eecac6a9954972cca
   (*| END derived |*)
   ========================================================================= *)

Require AttestedSession.
Require Import AttestedCustodyBridge.
From Stdlib Require Import List Bool Arith.
Import ListNotations.

Record DeliveryGrant : Type := {
  grant_connection : nat;
  grant_lifecycle : nat;
  grant_recipient : nat;
  grant_destination : nat;
  grant_epoch : nat;
  grant_deadline : nat;
  grant_request : list nat;
  grant_manifest : list nat;
  grant_digest : nat
}.

Record DeliveryReply : Type := {
  reply_success : bool;
  reply_identity : list nat;
  reply_payload : list nat
}.

Record DeliveryView : Type := {
  live_vault : ConcreteVault;
  live_endpoint : ConcreteContextHandle;
  live_time : nat;
  live_grant : option DeliveryGrant;
  destination_bytes : option (list nat)
}.

Definition grant_dec : forall a b : DeliveryGrant, {a = b} + {a <> b}.
Proof. repeat decide equality. Defined.

Definition reply_dec : forall a b : DeliveryReply, {a = b} + {a <> b}.
Proof. repeat decide equality. Defined.

Definition endpoint_dec : forall a b : ConcreteContextHandle, {a = b} + {a <> b}.
Proof. repeat decide equality. Defined.

Definition matches {A : Type} (dec : forall a b : A, {a = b} + {a <> b})
    (a b : A) : bool := if dec a b then true else false.

Lemma matches_exact : forall A dec (a b : A), matches dec a b = true -> a = b.
Proof. intros A dec a b. unfold matches. destruct (dec a b); congruence. Qed.

Definition authenticated (d : DeliveryView) (g : DeliveryGrant) : bool :=
  match live_grant d with
  | Some current => matches grant_dec current g
  | None => false
  end.

Lemma authenticated_exact : forall d g,
  authenticated d g = true -> live_grant d = Some g.
Proof.
  intros d g. unfold authenticated. destruct (live_grant d); [|discriminate].
  intro H. apply matches_exact in H. now subst.
Qed.

Definition Publication := (nat * nat * list nat)%type.

Definition publish (g : DeliveryGrant) (r : DeliveryReply) : Publication :=
  (grant_recipient g, grant_destination g, reply_payload r).

Inductive DeliveryCell : Type :=
| Approved (session : ConcreteSession)
| Staged (session : ConcreteSession) (grant : DeliveryGrant) (reply : DeliveryReply)
| Spent.

Definition approve (v : ConcreteVault) (app : ConcreteAppraiser)
    (waiting : ConcreteSession) (now : nat) (e : ConcreteWireEvidence) : DeliveryCell :=
  match concrete_decide v app waiting now (Some e) with
  | (cs, true) => Approved cs
  | (_, false) => Spent
  end.

Inductive DeliveryCommand : Type :=
| Issue (d : DeliveryView) (g : DeliveryGrant) (r : DeliveryReply)
| Deliver (d : DeliveryView) (g : DeliveryGrant) (r : DeliveryReply)
| Cancel.

Section LocalDelivery.

Variable canonical_request : DeliveryGrant -> bool.
Variable canonical_reply : DeliveryReply -> bool.
Variable digest : list nat -> nat.

Definition verified (g : DeliveryGrant) (r : DeliveryReply) : bool :=
  canonical_reply r && reply_success r &&
  matches (list_eq_dec Nat.eq_dec) (reply_identity r) (grant_request g) &&
  (digest (reply_payload r) =? grant_digest g).

Definition allowed (cs : ConcreteSession) (d : DeliveryView)
    (g : DeliveryGrant) (r : DeliveryReply) : bool :=
  let v := live_vault d in
  matches endpoint_dec (live_endpoint d) (cs_bound_handle cs) &&
  (grant_connection g =? ch_context_id (cs_bound_handle cs)) &&
  (grant_lifecycle g =? cv_epoch v) &&
  (live_time d <? cs_pending_deadline cs) &&
  (live_time d <? grant_deadline g) &&
  canonical_request g &&
  snd (concrete_fetch_one v (cc_profile (cv_config v)) cs
    (length (grant_request g)) (length (grant_manifest g)) (length (reply_payload r))
    (authenticated d g) (verified g r)).

Definition live_authority (cs : ConcreteSession) (d : DeliveryView)
    (g : DeliveryGrant) (r : DeliveryReply) : Prop :=
  let v := live_vault d in
  let p := cc_profile (cv_config v) in
  live_endpoint d = cs_bound_handle cs /\
  resolve_context_handle v (cs_bound_handle cs) = Some (cs_bound_slot cs) /\
  slot_active (cs_bound_slot cs) = true /\
  slot_retired (cs_bound_slot cs) = false /\
  slot_key_exposed (cs_bound_slot cs) = false /\
  cs_phase cs = AttestedSession.Open /\ cs_attested_open cs = true /\
  grant_connection g = ch_context_id (cs_bound_handle cs) /\
  grant_lifecycle g = cv_epoch v /\ cs_bound_epoch cs = cv_epoch v /\
  live_time d < cs_pending_deadline cs /\ live_time d < grant_deadline g /\
  live_grant d = Some g /\ canonical_request g = true /\
  length (grant_request g) <= AttestedSession.request_bound p /\
  length (grant_manifest g) <= AttestedSession.manifest_bound p /\
  length (reply_payload r) <= AttestedSession.object_bound p /\
  canonical_reply r = true /\ reply_success r = true /\
  reply_identity r = grant_request g /\
  digest (reply_payload r) = grant_digest g.

Lemma fetch_resolves : forall v p cs i m o a b,
  snd (concrete_fetch_one v p cs i m o a b) = true ->
  cs_bound_epoch cs = cv_epoch v /\
  resolve_context_handle v (cs_bound_handle cs) = Some (cs_bound_slot cs).
Proof.
  intros v p cs i m o a b H. unfold concrete_fetch_one in H.
  destruct (cs_phase cs), (cs_attested_open cs),
           (resolve_context_handle v (cs_bound_handle cs)) as [s|]; try discriminate.
  match type of H with context [if ?guard then _ else _] => destruct guard eqn:G end;
    [|discriminate].
  repeat rewrite andb_true_iff in G. destruct G as [[He Hs] _].
  apply context_slot_eqb_eq in Hs. apply Nat.eqb_eq in He. now subst.
Qed.

Theorem allowed_is_safe : forall (cs : ConcreteSession) (d : DeliveryView)
    (g : DeliveryGrant) (r : DeliveryReply),
  allowed cs d g r = true -> live_authority cs d g r.
Proof.
  intros cs d g r H. unfold allowed in H. repeat rewrite andb_true_iff in H.
  destruct H as [[[[[[Hend Hid] Hlife] Hsession] Hgrant] Hreq] Hfetch].
  apply matches_exact in Hend. apply Nat.eqb_eq in Hid, Hlife.
  apply Nat.ltb_lt in Hsession, Hgrant.
  destruct (fetch_resolves _ _ _ _ _ _ _ _ Hfetch) as [Hepoch Hres].
  destruct (resolved_slot_is_usable _ _ _ Hres) as [_ [Hactive [Hret [Hkey _]]]].
  destruct (concrete_fetch_one _ _ _ _ _ _ _ _) as [closed ok] eqn:F in Hfetch.
  destruct (concrete_fetch_one_refines _ _ _ _ _ _ _ _ _ _ F) as [_ [_ [Hok _]]].
  destruct (Hok Hfetch) as [Hphase [Hopen Habs]].
  destruct (AttestedSession.fetch_requires_authentication_bounds_and_verified_content
              _ _ _ _ _ _ _ Habs) as [_ [Hi [Hm [Ho [Ha Hb]]]]].
  apply authenticated_exact in Ha. unfold verified in Hb.
  repeat rewrite andb_true_iff in Hb. destruct Hb as [[[Hcanon Hstatus] Hobj] Hd].
  apply matches_exact in Hobj. apply Nat.eqb_eq in Hd.
  unfold live_authority. repeat split; assumption.
Qed.

Definition step (cell : DeliveryCell) (command : DeliveryCommand)
    : DeliveryCell * option Publication :=
  match cell, command with
  | Approved cs, Issue d g r =>
      if allowed cs d g r then (Staged cs g r, None) else (Spent, None)
  | Staged _ _ _, Issue _ _ _ => (cell, None)
  | Staged cs g r, Deliver d presented response =>
      match destination_bytes d with
      | Some _ => (Spent, None)
      | None =>
          if matches grant_dec presented g && matches reply_dec response r &&
             allowed cs d g r
          then (Spent, Some (publish g r))
          else (Spent, None)
      end
  | _, _ => (Spent, None)
  end.

Lemma delivery_safe : forall cs g r d presented response next write,
  step (Staged cs g r) (Deliver d presented response) = (next, Some write) ->
  next = Spent /\ destination_bytes d = None /\ presented = g /\ response = r /\
  live_authority cs d g r /\ write = publish g r.
Proof.
  intros cs g r d presented response next write H. cbn [step] in H.
  destruct (destination_bytes d); [discriminate|].
  destruct (matches grant_dec presented g && matches reply_dec response r &&
            allowed cs d g r) eqn:G; [|discriminate].
  inversion H; subst. repeat rewrite andb_true_iff in G.
  destruct G as [[Hg Hr] Ha]. apply matches_exact in Hg, Hr.
  subst. split; [reflexivity|]. split; [reflexivity|]. split; [reflexivity|].
  split; [reflexivity|]. split; [now apply allowed_is_safe|reflexivity].
Qed.

Definition after_delivery (cell : DeliveryCell) (d : DeliveryView)
    (g : DeliveryGrant) (r : DeliveryReply) : option (list nat) :=
  match snd (step cell (Deliver d g r)) with
  | None => destination_bytes d
  | Some (_, _, bytes) => Some bytes
  end.

Theorem refusal_preserves_destination : forall cell d g r,
  (destination_bytes d <> None \/ snd (step cell (Deliver d g r)) = None) ->
  after_delivery cell d g r = destination_bytes d.
Proof.
  intros cell d g r [H|H]; unfold after_delivery.
  - destruct cell; unfold step; try reflexivity.
    destruct (destination_bytes d); [reflexivity|now exfalso].
  - now rewrite H.
Qed.

Theorem issue_consumes_approval : forall cell d g r cs,
  fst (step cell (Issue d g r)) <> Approved cs.
Proof.
  intros [old|old grant reply|] d g r cs; cbn [step fst]; try discriminate.
  destruct (allowed old d g r); discriminate.
Qed.

Theorem every_delivery_consumes_staging : forall cell d a b,
  fst (step cell (Deliver d a b)) = Spent.
Proof.
  intros [cs|cs g r|] d a b; unfold step; try reflexivity.
  destruct (destination_bytes d); [reflexivity|].
  destruct (matches grant_dec a g && matches reply_dec b r && allowed cs d g r);
    reflexivity.
Qed.

Theorem stale_authority_cannot_publish : forall cs g r d a b,
  (live_endpoint d <> cs_bound_handle cs \/
   live_grant d <> Some g \/
   grant_deadline g <= live_time d \/
   cs_pending_deadline cs <= live_time d \/
   (exists cfg fresh,
      concrete_reconnect (live_vault d) cs (live_endpoint d) cfg = (fresh, true))) ->
  step (Staged cs g r) (Deliver d a b) = (Spent, None).
Proof.
  intros cs g r d a b H.
  pose proof (every_delivery_consumes_staging (Staged cs g r) d a b) as T.
  destruct (step (Staged cs g r) (Deliver d a b)) as [next output] eqn:E.
  cbn [fst] in T. subst next. destruct output as [w|]; [|reflexivity].
  destruct (delivery_safe _ _ _ _ _ _ _ _ E) as (_ & _ & _ & _ & Safe & _).
  destruct Safe as (Hend & Hres & _ & _ & _ & _ & _ & _ & _ & _ & Htime & Hexp & Hg & _).
  exfalso. destruct H as [H|[H|[H|[H|[cfg [fresh H]]]]]].
  - exact (H Hend).
  - exact (H Hg).
  - exact (Nat.lt_irrefl _ (Nat.lt_le_trans _ _ _ Hexp H)).
  - exact (Nat.lt_irrefl _ (Nat.lt_le_trans _ _ _ Htime H)).
  - unfold concrete_reconnect in H. rewrite Hend, Hres, Nat.eqb_refl in H.
    cbn [negb] in H. rewrite andb_false_r in H. discriminate.
Qed.

Theorem invalidation_consumes_issue : forall cs d g r,
  resolve_context_handle (live_vault d) (cs_bound_handle cs) = None ->
  step (Approved cs) (Issue d g r) = (Spent, None).
Proof.
  intros cs d g r H. cbn [step]. destruct (allowed cs d g r) eqn:E; [|reflexivity].
  destruct (allowed_is_safe _ _ _ _ E) as [_ [Hres _]]. congruence.
Qed.

Theorem invalidation_refuses_delivery : forall cs g r d presented response,
  resolve_context_handle (live_vault d) (cs_bound_handle cs) = None ->
  step (Staged cs g r) (Deliver d presented response) = (Spent, None).
Proof.
  intros cs g r d presented response H.
  assert (A : allowed cs d g r = false).
  { destruct (allowed cs d g r) eqn:E; [|reflexivity].
    destruct (allowed_is_safe _ _ _ _ E) as [_ [Hres _]]. congruence. }
  cbn [step]. destruct (destination_bytes d); [reflexivity|].
  now rewrite A, andb_false_r.
Qed.

Corollary revoked_context_cannot_publish : forall old cs g r d presented response,
  let h := cs_bound_handle cs in
  let v := live_vault d in
  (teardown_context old h = Some v \/
   expose_context_key old h = Some v \/
   (v = advance_lifecycle old /\ ch_epoch h <= cv_epoch old) \/
   (exists s generation, resolve_context_handle old h = Some s /\
       v = retire_unit_generation old (slot_unit s) generation)) ->
  step (Staged cs g r) (Deliver d presented response) = (Spent, None).
Proof.
  intros old cs g r d presented response h v H.
  apply invalidation_refuses_delivery. change (resolve_context_handle v h = None).
  destruct H as [Ht|[He|[[Hv Hepoch]|[s [gen [Hs Hv]]]]]].
  - exact (teardown_invalidates_handle old h v Ht).
  - exact (expose_key_invalidates_handle old h v He).
  - rewrite Hv. now apply advance_lifecycle_invalidates_all_handles.
  - rewrite Hv. exact (retire_unit_generation_invalidates_unit_handles old _ gen h s Hs eq_refl).
Qed.

Fixpoint writes (cell : DeliveryCell) (commands : list DeliveryCommand) : list Publication :=
  match commands with
  | [] => []
  | c :: rest =>
      let '(next, event) := step cell c in
      match event with
      | Some w => w :: writes next rest
      | None => writes next rest
      end
  end.

Lemma spent_is_terminal : forall commands, writes Spent commands = [].
Proof. induction commands as [|c rest IH]; [reflexivity|]. destruct c; exact IH. Qed.

Theorem cancel_is_terminal : forall cell commands, writes cell (Cancel :: commands) = [].
Proof. intros cell commands. destruct cell; apply spent_is_terminal. Qed.

Theorem at_most_one_local_write : forall commands cell, length (writes cell commands) <= 1.
Proof.
  induction commands as [|c rest IH]; intros cell; [apply Nat.le_0_l|].
  cbn [writes]. destruct (step cell c) as [next [w|]] eqn:E; [|apply IH].
  destruct cell as [cs|cs g r|], c as [d a b|d a b|]; try discriminate.
  - cbn [step] in E. destruct (allowed cs d a b); discriminate.
  - destruct (delivery_safe _ _ _ _ _ _ _ _ E) as [H _]. subst next.
    rewrite spent_is_terminal. apply Nat.le_refl.
Qed.

Lemma staged_origin : forall commands cs g r w,
  In w (writes (Staged cs g r) commands) ->
  exists d, destination_bytes d = None /\ live_authority cs d g r /\
            w = publish g r /\ In (Deliver d g r) commands.
Proof.
  induction commands as [|c rest IH]; intros cs g r w H; [contradiction|].
  destruct c as [d a b|d a b|].
  - cbn [writes step] in H.
    destruct (IH _ _ _ _ H) as [at_delivery [Hd [Ha [Hw Hin]]]].
    exists at_delivery. split; [exact Hd|]. split; [exact Ha|].
    split; [exact Hw|now right].
  - cbn [writes] in H.
    destruct (step (Staged cs g r) (Deliver d a b)) as [next [output|]] eqn:E.
    + destruct (delivery_safe _ _ _ _ _ _ _ _ E) as [N [D [A [B [Safe W]]]]].
      subst. rewrite spent_is_terminal in H. destruct H as [Eq|[]].
      exists d. split; [exact D|]. split; [exact Safe|]. split; [symmetry; exact Eq|now left].
    + pose proof (every_delivery_consumes_staging (Staged cs g r) d a b) as T.
      rewrite E in T. cbn [fst] in T. subst next.
      rewrite spent_is_terminal in H. contradiction.
  - rewrite cancel_is_terminal in H. contradiction.
Qed.

Theorem every_write_follows_appraisal_and_authorized_issue :
  forall v app waiting now e commands w,
  In w (writes (approve v app waiting now e) commands) ->
  exists cs first last g r rest,
    concrete_decide v app waiting now (Some e) = (cs, true) /\
    commands = Issue first g r :: rest /\ In (Deliver last g r) rest /\
    live_authority cs first g r /\ live_authority cs last g r /\
    destination_bytes last = None /\ w = publish g r.
Proof.
  intros v app waiting now e commands w H. unfold approve in H.
  destruct (concrete_decide v app waiting now (Some e)) as [cs [|]] eqn:E;
    [|rewrite spent_is_terminal in H; contradiction].
  destruct commands as [|[d g r|d g r|] rest]; cbn [writes step] in H;
    try contradiction; try (rewrite spent_is_terminal in H; contradiction).
  destruct (allowed cs d g r) eqn:A; [|rewrite spent_is_terminal in H; contradiction].
  destruct (staged_origin _ _ _ _ _ H) as [last [D [Safe [W Hin]]]].
  exists cs, d, last, g, r, rest. split; [reflexivity|]. split; [reflexivity|].
  split; [exact Hin|]. split; [now apply allowed_is_safe|].
  split; [exact Safe|]. now split.
Qed.

Lemma approval_preserves_binding : forall v app waiting now e cs,
  concrete_decide v app waiting now (Some e) = (cs, true) ->
  cs_bound_handle cs = cs_bound_handle waiting /\
  cs_bound_slot cs = cs_bound_slot waiting /\
  cs_pending_deadline cs = cs_pending_deadline waiting.
Proof.
  intros v app waiting now e cs H. unfold concrete_decide in H.
  destruct (cs_phase waiting), (resolve_context_handle v (cs_bound_handle waiting));
    try discriminate.
  match type of H with context [if ?guard then _ else _] => destruct guard end;
    [|discriminate].
  inversion H. repeat split; reflexivity.
Qed.

(* These are the hypotheses of
   [session agreement](AttestedCustodyBridge.v#concrete_decide_establishes_session_agreement).
   They pertain to the appraised endpoint, before any attempt to fetch. *)
Definition session_premises (v : ConcreteVault) (app : ConcreteAppraiser)
    (waiting : ConcreteSession) ledger custody (signing_keys_intact : Prop) : Prop :=
  AttestedSession.ExporterSecurity custody /\
  AttestedSession.EvidenceAuthenticity (ca_auth app) ledger signing_keys_intact /\
  signing_keys_intact /\
  AttestedSession.LocalContextIntegrity (ca_profile app) ledger (cv_measured v) (cv_aliases v) /\
  AttestedSession.UncompromisedSessionKeys custody ledger (refine_slot v (cs_bound_slot waiting)) /\
  AttestedSession.AuthenticatedUnitPseudonyms (cv_aliases v) /\
  AttestedSession.UnitEnrollment (ca_policy app) (refine_slot v (cs_bound_slot waiting)) (cv_aliases v) /\
  AttestedSession.PendingBinding (ca_profile app) (ca_policy app) (refine_session v waiting).

Theorem local_write_has_session_agreement :
  forall v app waiting now e commands w ledger custody signing_keys_intact,
  session_premises v app waiting ledger custody signing_keys_intact ->
  In w (writes (approve v app waiting now e) commands) ->
  exists event last g r,
    In event ledger /\
    AttestedSession.issued_evidence event = refine_evidence e /\
    AttestedSession.SameKeyHolder (AttestedSession.issuer_context event)
                                  (refine_slot v (cs_bound_slot waiting)) /\
    cv_measured v (slot_unit (cs_bound_slot waiting)) = Some (cwe_generation e) /\
    AttestedSession.approved_generation (ca_policy app) (cwe_generation e) = true /\
    In (Deliver last g r) commands /\
    live_endpoint last = cs_bound_handle waiting /\
    resolve_context_handle (live_vault last) (live_endpoint last) = Some (cs_bound_slot waiting) /\
    live_time last < cs_pending_deadline waiting /\
    live_grant last = Some g /\ w = publish g r.
Proof.
  intros v app waiting now e commands w ledger custody keys
    (Hex & Hauth & Hsign & Hlocal & Hkeys & Halias & Henroll & Hpend) H.
  destruct (every_write_follows_appraisal_and_authorized_issue _ _ _ _ _ _ _ H)
    as (cs & first & last & g & r & rest & E & C & D & _ & Safe & _ & W).
  destruct (concrete_decide_establishes_session_agreement v app waiting now e cs
              ledger custody keys Hex Hauth Hsign Hlocal Hkeys Halias Henroll Hpend E)
    as (event & Hin & Heq & Hholder & Hmeasure & Happroved & _).
  destruct (approval_preserves_binding _ _ _ _ _ _ E) as [Hh [Hs Hd]].
  destruct Safe as (Hend & Hres & _ & _ & _ & _ & _ & _ & _ & _ & Htime & _ & Hg & _).
  exists event, last, g, r. split; [exact Hin|]. split; [exact Heq|].
  split; [exact Hholder|]. split; [exact Hmeasure|]. split; [exact Happroved|].
  split; [rewrite C; now right|]. rewrite Hend, <- Hh, <- Hs, <- Hd.
  repeat split; assumption.
Qed.

End LocalDelivery.

(* Inhabited execution with one authentic issuance. Retain the post-quote
   vault, including the spent context and charged credential. *)
Record DeliveryFixture : Type := {
  fixture_vault : ConcreteVault;
  fixture_waiting : ConcreteSession;
  fixture_evidence : ConcreteWireEvidence;
  fixture_event : AttestedSession.Issuance
}.

Definition exchange : option DeliveryFixture :=
  match concrete_session_open bridge_vault_populated h_ctx_a bridge_config_digest with
  | None => None
  | Some fresh =>
      match concrete_begin_appraisal bridge_vault_populated bridge_app_sw fresh 6 1 10 with
      | None => None
      | Some (v, waiting, challenge) =>
          match concrete_quote v h_cred_a h_ctx_a (AttestedSession.example_request false) challenge with
          | None => None
          | Some (wire, event, charged) =>
              Some {| fixture_vault := charged; fixture_waiting := waiting;
                      fixture_evidence := wire; fixture_event := event |}
          end
      end
  end.

Definition witness_DeliveryFixture : DeliveryFixture :=
  match exchange with
  | Some f => f
  | None => {| fixture_vault := witness_ConcreteVault; fixture_waiting := witness_ConcreteSession;
               fixture_evidence := witness_ConcreteWireEvidence;
               fixture_event := AttestedSession.witness_Issuance |}
  end.

Definition delivery_vault := fixture_vault witness_DeliveryFixture.
Definition delivery_waiting := fixture_waiting witness_DeliveryFixture.
Definition delivery_ledger := [fixture_event witness_DeliveryFixture].
Definition delivery_app : ConcreteAppraiser :=
  {| ca_profile := ca_profile bridge_app_sw; ca_policy := ca_policy bridge_app_sw;
     ca_hmac_key := ca_hmac_key bridge_app_sw;
     ca_expected_config_digest := ca_expected_config_digest bridge_app_sw;
     ca_auth := AttestedSession.ledger_authentic delivery_ledger |}.

Definition example_approval :=
  approve delivery_vault delivery_app delivery_waiting 2 (fixture_evidence witness_DeliveryFixture).

Definition single_holder (ctx : AttestedSession.ProtectedContext) :=
  ctx = refine_slot delivery_vault (cs_bound_slot delivery_waiting).

Theorem session_premises_inhabited :
  exchange = Some witness_DeliveryFixture /\
  session_premises delivery_vault delivery_app delivery_waiting delivery_ledger single_holder True.
Proof.
  split; [reflexivity|]. unfold session_premises.
  split.
  - intros a b _ _ Ha Hb _. unfold single_holder in Ha, Hb. subst a b.
    unfold AttestedSession.SameKeyHolder. repeat split.
  - split; [apply AttestedSession.ledger_authenticity_is_inhabited|].
    split; [exact I|]. split.
    + intros event [Heq|[]]. subst event. repeat split; reflexivity.
    + split.
      * split; [reflexivity|]. intros event [Heq|[]]. subst event. reflexivity.
      * split; [apply AttestedSession.example_unit_aliases_are_authenticated_and_distinct|].
        split; [discriminate|].
        unfold AttestedSession.PendingBinding. split; [reflexivity|].
        split; [reflexivity|]. split; [reflexivity|exact (Nat.lt_0_succ 5)].
Qed.

Definition fixture_grant (epoch : nat) (manifest : list nat) : DeliveryGrant :=
  {| grant_connection := 1; grant_lifecycle := 1; grant_recipient := 3;
     grant_destination := 8; grant_epoch := epoch; grant_deadline := 7;
     grant_request := [4]; grant_manifest := manifest; grant_digest := 11 |}.

Definition witness_DeliveryGrant : DeliveryGrant := fixture_grant 2 [5].
Definition witness_DeliveryReply : DeliveryReply :=
  {| reply_success := true; reply_identity := [4]; reply_payload := [5; 6] |}.

Definition fixture_view (h : ConcreteContextHandle) (time : nat) (grant : DeliveryGrant)
    : DeliveryView :=
  {| live_vault := delivery_vault; live_endpoint := h; live_time := time;
     live_grant := Some grant; destination_bytes := None |}.

Definition witness_DeliveryView : DeliveryView := fixture_view h_ctx_a 3 witness_DeliveryGrant.

(* Fixture checks only. The equal-sum substitution isolates exact reply comparison. *)
Definition fixture_writes :=
  writes (fun g => negb (length (grant_request g) =? 0))
         (fun r => negb (length (reply_payload r) =? 0))
         (fold_right Nat.add 0) example_approval.

Definition first_issue := Issue witness_DeliveryView witness_DeliveryGrant witness_DeliveryReply.
Definition release_at (h : ConcreteContextHandle) (t : nat) (current : DeliveryGrant) :=
  Deliver (fixture_view h t current) witness_DeliveryGrant witness_DeliveryReply.
Definition on_time := release_at h_ctx_a 4 witness_DeliveryGrant.

Example one_write_despite_duplicate_calls :
  fixture_writes [first_issue; first_issue; on_time; on_time] = [(3, 8, [5; 6])].
Proof. reflexivity. Qed.

Example invalid_first_attempt_consumes_approval :
  fixture_writes [Issue witness_DeliveryView (fixture_grant 2 [6]) witness_DeliveryReply;
                  first_issue; on_time] = [].
Proof. reflexivity. Qed.

Example delivery_substitutions_and_revocation_refused :
  fixture_writes [first_issue; release_at h_ctx_a_conc 4 witness_DeliveryGrant] = [] /\
  fixture_writes [first_issue; release_at h_ctx_a 4 (fixture_grant 3 [5])] = [] /\
  fixture_writes [first_issue; release_at h_ctx_a 4 (fixture_grant 2 [6])] = [] /\
  fixture_writes [first_issue; release_at h_ctx_a 7 witness_DeliveryGrant] = [] /\
  fixture_writes [first_issue; Cancel; on_time] = [] /\
  fixture_writes [first_issue;
    Deliver (fixture_view h_ctx_a 4 witness_DeliveryGrant) witness_DeliveryGrant
            {| reply_success := true; reply_identity := [4]; reply_payload := [6; 5] |};
    on_time] = [].
Proof. repeat split; reflexivity. Qed.
