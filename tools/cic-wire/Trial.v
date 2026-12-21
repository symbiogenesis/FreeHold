(* SPDX-License-Identifier: Apache-2.0 *)
(* The [resource trial](../../docs/assurance/cic-checker-qualification.md#native-wire-differential)
   supplies measured charges. This proof checks their sequential composition. *)
From Stdlib Require Import Arith.PeanoNat NArith Lia.
Require Import resource_credits.
Import ResourceCredits.

Definition trial (decode pass : N) :=
  OpSeq (OpTick (N.to_nat decode))
        (OpSeq (OpTick (N.to_nat pass)) (OpTick (N.to_nat pass))).

Lemma spend (n : nat) : CreditJudg n (OpTick n) 0.
Proof.
  rewrite <- (Nat.add_0_r n) at 1.
  apply CJ_Tick.
Qed.

Theorem paid_trial (decode pass total : N) :
  (decode + (pass + pass))%N = total ->
  (0 <? total)%N = true ->
  CreditJudg (N.to_nat total) (trial decode pass) 0 /\
  N.to_nat total >= op_steps (trial decode pass) + 0 /\
  ~ CreditJudg (Nat.pred (N.to_nat total)) (trial decode pass) 0.
Proof.
  intros measured positive.
  assert (funded : CreditJudg (N.to_nat total) (trial decode pass) 0).
  { rewrite <- measured, !N2Nat.inj_add.
    exact (credit_split _ _ _ _ _ _ (spend (N.to_nat decode))
      (credit_split _ _ _ _ _ _ (spend (N.to_nat pass)) (spend (N.to_nat pass)))). }
  split. exact funded.
  split. exact (credit_soundness _ _ _ funded).
  intros short.
  pose proof (credit_soundness _ _ _ short) as bound.
  unfold trial in bound. cbn [op_steps] in bound.
  apply N.ltb_lt in positive. lia.
Qed.
