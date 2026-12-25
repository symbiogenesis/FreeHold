(* SPDX-License-Identifier: Apache-2.0 *)

(* Run the application itself through Simple IO's interpreter so that it
   has to carry the universe instance into the extracted definition. *)
From SimpleIO Require Import SimpleIO.
From Stdlib Require Import String.
Open Scope string_scope.

Polymorphic Definition emit_sample@{u}
    (A : Type@{u}) (emit : A -> IO unit) (value : A) : IO unit :=
  emit value.

RunIO (emit_sample string print_endline "polymorphic extraction passed").

(* Both ranges exceed an OCaml word. Exercise the release's extraction
   of subtraction and the two signed integer representations on draws. *)
From QuickChick Require Import QuickChick.
From Stdlib Require Import Arith ZArith.
Extract Constant RandomQC.newRandomSeed => "(Random.State.make [|20261224|])".
Extract Constant defNumTests => "32".

Definition extracted_arithmetic (k : nat) (n : N) (z : Z) : bool :=
  andb (Nat.eqb (Nat.sub k (S k)) 0)
    (andb (Z.eqb (Z.of_hex_int (Z.to_hex_int z)) z)
          (Z.eqb (Z.of_num_int (Z.to_num_int (Z.of_N n))) (Z.of_N n))).

QuickChick (forAll (choose (1%nat, 23%nat)) (fun k =>
            forAll (choose (0%N, N.pow 2 80)) (fun n =>
            forAll (choose (Z.opp (Z.pow 2 80), Z.pow 2 80))
                   (extracted_arithmetic k n)))).
