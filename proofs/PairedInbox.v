(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   The [receiver projection](../docs/implementation/contracts/paired-inbox.md#receiver-proof-boundary)
   for R-09-006d and R-12-032b. One reservation and publication namespace
   per direction and epoch. Commit is an atomic seal of the inbox object and
   duplicate record. Recovery reads only the protected head. Retirement
   preserves the object but disables answers and all writes in that namespace.

   The authentication result is an input. At most one publication and
   prior commitment for every success hold even with arbitrary such inputs.
   Only the conditional theorem relates accepted content to a sender's
   authorized release. No implementation or cryptographic claim is made.
   The R-05-166 witnesses include a failing provenance premise.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-166 R-09-006d R-12-032b
   SHA256: e55a4972416ed00c2d7d2bf21c916972d9b49de38cf53f5150ce2be014077003
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import Arith List.
Import ListNotations.

Record Request : Type := {
  sender_device : nat;
  sender_principal : nat;
  sender_image : nat;
  receiver_device : nat;
  receiver_principal : nat;
  receiver_image : nat;
  inbox_id : nat;
  enrollment_epoch : nat;
  snapshot_id : nat
}.

Definition same_request : forall x y : Request, {x = y} + {x <> y}.
Proof. decide equality; apply Nat.eq_dec. Defined.

Record Document : Type := {
  request : Request;
  content : list Byte.byte
}.

Inductive Receiver : Type :=
| Fresh
| Reserved
| Staged (d : Document)
| Committed (d : Document)
| Closed
| Retired (d : Document).

Inductive Action : Type :=
| Reserve
| Deliver (authenticated : bool) (d : Document)
| Publish
| Restart
| Deadline
| Revoke
| Fence
| Ask (r : Request).

Inductive Effect : Type :=
| Write (d : Document)
| Success (r : Request).

(* Effects are newest first. Neither the transition guard nor the reply
   generator consults this proof-only history. Ask models a receipt request
   or an authenticated status query, including arbitrary repetitions. *)
Definition Cursor := (Receiver * list Effect)%type.

Definition step (admitted : Request) (op : Action) (c : Cursor) : Cursor :=
  let '(s, h) := c in
  match op, s with
  | Reserve, Fresh => (Reserved, h)
  | Deliver true d, Reserved =>
      if same_request (request d) admitted then (Staged d, h) else (Closed, h)
  | Deliver false _, Reserved => (Closed, h)
  | Publish, Staged d => (Committed d, Write d :: h)
  | Restart, Reserved | Restart, Staged _ => (Closed, h)
  | Deadline, Fresh | Deadline, Reserved | Deadline, Staged _ => (Closed, h)
  | Revoke, Committed d | Fence, Committed d => (Retired d, h)
  | Revoke, Retired _ | Fence, Retired _ => c
  | Revoke, _ | Fence, _ => (Closed, h)
  | Ask r, Committed d =>
      if same_request r (request d) then (s, Success r :: h) else c
  | _, _ => c
  end.

Fixpoint run (admitted : Request) (ops : list Action) (c : Cursor) : Cursor :=
  match ops with
  | [] => c
  | op :: tail => run admitted tail (step admitted op c)
  end.

Definition replay (admitted : Request) (ops : list Action) : Cursor :=
  run admitted ops (Fresh, []).

Definition inbox (s : Receiver) : list Document :=
  match s with
  | Committed d | Retired d => [d]
  | _ => []
  end.

Fixpoint writes (h : list Effect) : list Document :=
  match h with
  | [] => []
  | Write d :: tail => d :: writes tail
  | Success _ :: tail => writes tail
  end.

(* Acknowledging before the durable transition fails even if the exact
   requested document is committed later in the same execution. *)
Fixpoint prior_commits (h : list Effect) : Prop :=
  match h with
  | [] => True
  | Write _ :: tail => prior_commits tail
  | Success r :: tail =>
      (exists d, writes tail = [d] /\ request d = r) /\ prior_commits tail
  end.

Definition issued (origin : Document -> Prop) (op : Action) : Prop :=
  match op with
  | Deliver true d => origin d
  | _ => True
  end.

Definition bound (origin : Document -> Prop) (admitted : Request) (s : Receiver) : Prop :=
  match s with
  | Staged d | Committed d | Retired d => origin d /\ request d = admitted
  | _ => True
  end.

Definition invariant (origin : Document -> Prop) (admitted : Request) (c : Cursor) : Prop :=
  let '(s, h) := c in
  writes h = inbox s /\ bound origin admitted s /\ prior_commits h.

Lemma step_preserves :
  forall origin admitted op c,
    issued origin op ->
    invariant origin admitted c ->
    invariant origin admitted (step admitted op c).
Proof.
  intros origin admitted op [s h] Hissued [Hw [Hb Hr]].
  destruct op as [|[] d| | | | | |r]; destruct s as [| | staged | durable | | archived];
    cbn [step issued invariant writes inbox bound prior_commits] in *;
    try solve [exact (conj Hw (conj Hb Hr)) | exact (conj Hw (conj I Hr))].
  - destruct (same_request (request d) admitted) as [Heq | Hne].
    + exact (conj Hw (conj (conj Hissued Heq) Hr)).
    + exact (conj Hw (conj I Hr)).
  - split.
    + now rewrite Hw.
    + exact (conj Hb Hr).
  - destruct (same_request r (request durable)) as [Heq | Hne].
    + split.
      * exact Hw.
      * split.
        -- exact Hb.
        -- split.
           ++ exists durable. exact (conj Hw (eq_sym Heq)).
           ++ exact Hr.
    + exact (conj Hw (conj Hb Hr)).
Qed.

Lemma run_preserves :
  forall origin admitted ops c,
    Forall (issued origin) ops ->
    invariant origin admitted c ->
    invariant origin admitted (run admitted ops c).
Proof.
  intros origin admitted ops. induction ops as [|op tail IH]; intros c Hi Hc.
  - exact Hc.
  - inversion Hi; subst. apply IH.
    + assumption.
    + apply step_preserves; assumption.
Qed.

Theorem publication_and_reply_safety :
  forall admitted ops,
    let '(s, h) := replay admitted ops in
    length (writes h) <= 1 /\ writes h = inbox s /\ prior_commits h.
Proof.
  intros admitted ops.
  assert (Hall : Forall (issued (fun _ => True)) ops).
  { apply Forall_forall. intros op _. destruct op as [|[] d| | | | | |r]; exact I. }
  pose proof (run_preserves _ admitted ops (Fresh, []) Hall
                (conj eq_refl (conj I I))) as H.
  unfold replay. destruct (run admitted ops (Fresh, [])) as [s h].
  destruct H as [Hw [_ Hr]]. split.
  - rewrite Hw. destruct s; cbn; auto.
  - exact (conj Hw Hr).
Qed.

Theorem committed_exact_release :
  forall approved admitted ops,
    Forall (issued (fun d => d = approved)) ops ->
    let '(s, h) := replay admitted ops in
    writes h = inbox s /\ (writes h = [] \/
      (writes h = [approved] /\ request approved = admitted)).
Proof.
  intros approved admitted ops Hi.
  pose proof (run_preserves _ admitted ops (Fresh, []) Hi
                (conj eq_refl (conj I I))) as H.
  unfold replay. destruct (run admitted ops (Fresh, [])) as [s h].
  destruct H as [Hw [Hb _]]. split.
  - exact Hw.
  - rewrite Hw. destruct s; try solve [left; reflexivity].
    all: destruct Hb as [-> Hreq]; right; split; [reflexivity | exact Hreq].
Qed.

Definition witness_Request : Request :=
  Build_Request 1 11 111 2 22 222 4 5 6.
Definition witness_Document : Document :=
  Build_Document witness_Request [Byte.x4f; Byte.x4b].
Definition wrong_inbox : Request :=
  Build_Request 1 11 111 2 22 222 9 5 6.
Definition changed : Document :=
  Build_Document witness_Request [Byte.x58].

Definition successful_run : list Action :=
  [Reserve; Deliver true witness_Document; Publish; Restart; Ask witness_Request;
   Fence; Reserve; Deliver true witness_Document; Publish; Ask witness_Request].

Example lost_receipt_reconciles_once :
  Forall (issued (fun d => d = witness_Document)) successful_run /\
  replay witness_Request successful_run =
    (Retired witness_Document, [Success witness_Request; Write witness_Document]).
Proof. split; [repeat constructor | reflexivity]. Qed.

Example reject_premature_success :
  ~ prior_commits [Write witness_Document; Success witness_Request].
Proof. intros [[d [H _]] _]. discriminate. Qed.

Example wrong_destination_cannot_publish :
  replay wrong_inbox successful_run = (Closed, []).
Proof. reflexivity. Qed.

Example no_late_publication :
  forall stop, In stop [Restart; Deadline; Revoke; Fence] ->
    replay witness_Request
      [Reserve; Deliver true witness_Document; stop; Publish; Ask witness_Request] =
    (Closed, []).
Proof.
  intros stop [<- | [<- | [<- | [<- | []]]]]; reflexivity.
Qed.

Example failed_authentication_consumes_the_attempt :
  replay witness_Request [Reserve; Deliver false changed;
      Deliver true witness_Document; Publish] = (Closed, []).
Proof. reflexivity. Qed.

Example rebound_content_violates_provenance :
  ~ issued (fun d => d = witness_Document) (Deliver true changed) /\
  replay witness_Request [Reserve; Deliver true changed; Publish] =
    (Committed changed, [Write changed]).
Proof. split; [discriminate | reflexivity]. Qed.
