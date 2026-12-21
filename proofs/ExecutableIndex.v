(* SPDX-License-Identifier: Apache-2.0 *)
(* =========================================================================
   ExecutableIndex.v

   Executable copy-on-write B+ tree index over a bounded arena, corresponding
   to [JournalIndex.v](JournalIndex.v)'s ordered-association-list L1 `Index`
   (`look`, `ins`, `sorted`) under R-10-002, R-10-003, and R-10-004.

   Scope and relation to sibling storage proofs:
   - Implements the plain copy-on-write B+ tree fallback admitted by R-10-004:
     key and separator routing, lookup (`lookup` and `seek`), insertion with
     replacement, lazy copy-on-write deletion (`del`, `delete_gate`),
     sorted-batch updates (`insert_batch_gate`), canonical history-independent
     compaction (`compact_gate`), leaf and internal splitting, copy-on-write
     path allocation (R-10-010), and post-write structural and depth-balance
     verification.
   - B^epsilon buffered-update message logs (`blook`, `plain_look`, `flush` in
     [JournalIndex.v](JournalIndex.v)), L0 transaction recovery
     ([StorageRecovery.v](StorageRecovery.v), [StorageBridge.v](StorageBridge.v),
     R-10-002a, R-10-036), L2 snapshot-versioned keys (R-10-005), and whole-stack
     composition outside the trust base (R-10-009) are separate obligations.

   Arena, structural admission, and balance:
   - Nodes reside in an append-only `Arena` bounded by `arena_cap` in
     `Geometry`; `alloc` appends at the next address and returns `None` when
     capacity is exhausted, never overwriting or wrapping around (R-10-010).
   - `spans` checks that all reachable addresses lie within `arena` and
     terminate within the caller's walk bound (excluding cycles). `admitted`
     adds `node_fits` (occupancy at most `fan` and one separator fewer than
     children), sorted leaves within bounds, and child range invariants.
   - `well_formed` strengthens `admitted` with strict separator monotonicity so
     that splits never produce empty separator intervals (`an_admitted_input_the_check_refuses`).
   - `published` requires `well_formed` ordering, equal leaf depth, and height
     and arena size within the declared bounds. `insert_gate` checks it on the
     new root. `read_gate` checks the height ceiling and follows one key's path
     through the caller's published root.
   - `seek` distinguishes a path refusal (`None`) from a key miss (`Some None`).
     `lookup` returns `None` in both cases.

   Non-vacuity (R-05-163, R-05-164, R-05-165, R-05-166):
   - The index contracts use an abstract `KeyAlgebra` and `Geometry`. Concrete
     examples exercise leaf and root splits, replacement, equal leaf depth,
     and refusal of skew, duplicate separators, exhausted bounds and cycles.
   (*| BEGIN derived: cited entries |*)
   Owner: docs/requirements-register.md
   Requirements: R-05-163 R-05-164 R-05-165 R-05-166 R-10-002 R-10-002a R-10-003 R-10-004
      R-10-005 R-10-009 R-10-010 R-10-036
   SHA256: 7591d59468b4ea580bb4638d10e36ef1de5570b315c2046cc3b9c69ed5fdd290
   (*| END derived |*)
   ========================================================================= *)

From Stdlib Require Import List Bool Arith Lia.
Require Import JournalIndex.
Import ListNotations.

(* -------------------------------------------------------------------------
   List lemmas for [JournalIndex's `take`](JournalIndex.v#take) and
   [`drop`](JournalIndex.v#drop), used by the arena walks and node splits.
   ------------------------------------------------------------------------- *)

Lemma all_of_drop :
  forall (A : Type) (p : A -> bool) (n : nat) (l : list A),
    all_of p l = true -> all_of p (drop n l) = true.
Proof.
  intros A p n. induction n as [ | m IH ]; intros l H.
  - exact H.
  - destruct l as [ | x r ]; [ reflexivity | ].
    simpl in H. apply andb_true_iff in H as [ _ Hr ]. simpl. exact (IH r Hr).
Qed.

Lemma take_app_exact :
  forall (A : Type) (l r : list A) (n : nat), length l = n -> take n (l ++ r) = l.
Proof.
  intros A l. induction l as [ | x s IH ]; intros r n H.
  - simpl in H. rewrite <- H. reflexivity.
  - destruct n as [ | m ]; [ discriminate H | ].
    simpl in H. injection H as H. simpl. rewrite (IH r m H). reflexivity.
Qed.

Lemma drop_after :
  forall (A : Type) (l r : list A) (x : A) (n : nat),
    length l = n -> drop (S n) (l ++ x :: r) = r.
Proof.
  intros A l. induction l as [ | y s IH ]; intros r x n H.
  - simpl in H. rewrite <- H. reflexivity.
  - destruct n as [ | m ]; [ discriminate H | ].
    simpl in H. injection H as H. simpl. exact (IH r x m H).
Qed.

(* Floor division by two. The bounds below justify the node split index. *)
Fixpoint halve (n : nat) : nat :=
  match n with
  | 0 => 0
  | S 0 => 0
  | S (S m) => S (halve m)
  end.

Lemma halve_bounds : forall n : nat, halve n <= n /\ halve (S n) <= n.
Proof.
  intros n. induction n as [ | m [ IH1 IH2 ] ].
  - split; reflexivity.
  - split; [ lia | ]. simpl. apply le_n_S. exact IH1.
Qed.

Lemma halve_lt : forall n : nat, 0 < n -> halve n < n.
Proof.
  intros n H. destruct n as [ | m ]; [ lia | ].
  pose proof (proj2 (halve_bounds m)) as H2. lia.
Qed.

Lemma halve_pos : forall n : nat, 1 < n -> 0 < halve n.
Proof.
  intros n H. destruct n as [ | a ]; [ lia | ].
  destruct a as [ | b ]; [ lia | ]. simpl. lia.
Qed.

(* =========================================================================
   The geometry: every magnitude the register leaves to composition, as a
   field rather than as a literal, on JournalIndex.v's own convention.
   ========================================================================= *)

Record Geometry : Type := {
  (* The arena's declared node capacity. An allocation past it is a refusal
     and never a wraparound, which is what `alloc` below decides. *)
  arena_cap : nat;

  (* The maximum entries a leaf holds and the maximum children an internal
     node names. R-10-003 fixes no node capacity, so this is a field; the
     register states no minimum, so none is checked (JournalIndex.v gap b). *)
  fan : nat;

  (* The composition's height ceiling. Walks recurse on the caller's bound
     to terminate on deep or cyclic references. insert_gate and read_gate
     reject bounds or returned heights above this ceiling. *)
  depth : nat
}.

(* The two floors a split needs: a fanout below two cannot be halved into two
   non-empty nodes, and an arena of no blocks holds no root. *)
Definition geometry_ok (g : Geometry) : bool :=
  andb (Nat.leb 2 (fan g)) (Nat.leb 1 (arena_cap g)).

(* =========================================================================
   The node and the arena.

   A node is a leaf when it names no child: its entries are then the ordered
   association list JournalIndex.v's L1 Index already is, so a leaf's logical
   content is that file's own type and a leaf insertion is that file's own
   `ins`. An internal node carries separators and children and no entries.
   ========================================================================= *)

Record ENode (ka : KeyAlgebra) : Type := {
  en_entries : Index ka;
  en_seps : list (Key ka);
  en_kids : list nat
}.

Arguments en_entries {ka} _.
Arguments en_seps {ka} _.
Arguments en_kids {ka} _.

Definition Arena (ka : KeyAlgebra) : Type := list (ENode ka).

Definition leaf_of (ka : KeyAlgebra) (ix : Index ka) : ENode ka :=
  {| en_entries := ix; en_seps := nil; en_kids := nil |}.

Definition branch_of (ka : KeyAlgebra) (ss : list (Key ka)) (cs : list nat)
  : ENode ka :=
  {| en_entries := nil; en_seps := ss; en_kids := cs |}.

(* R-10-010's copy-on-write allocation, read as an arena discipline: a node is
   appended at a fresh address and no address already handed out is rewritten,
   so a retained root keeps every node it reaches. Exhaustion is a refusal. *)
Definition alloc (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                 (nd : ENode ka) : option (prod nat (Arena ka)) :=
  if Nat.ltb (length ar) (arena_cap g)
  then Some (pair (length ar) (app ar (cons nd nil)))
  else None.

(* =========================================================================
   Keys, bounds and routing.
   ========================================================================= *)

Definition key_lt (ka : KeyAlgebra) (a b : Key ka) : bool :=
  andb (key_leb ka a b) (negb (key_eqb ka a b)).

Definition Bound (ka : KeyAlgebra) : Type := option (Key ka).

Definition above (ka : KeyAlgebra) (lo : Bound ka) (k : Key ka) : bool :=
  match lo with None => true | Some l => key_leb ka l k end.

Definition below (ka : KeyAlgebra) (hi : Bound ka) (k : Key ka) : bool :=
  match hi with None => true | Some h => key_lt ka k h end.

Definition within (ka : KeyAlgebra) (lo hi : Bound ka) (k : Key ka) : bool :=
  andb (above ka lo k) (below ka hi k).

Definition entries_within (ka : KeyAlgebra) (lo hi : Bound ka)
                          (ix : Index ka) : bool :=
  all_of (fun e => within ka lo hi (fst e)) ix.

Definition keys_below (ka : KeyAlgebra) (k : Key ka) (ix : Index ka) : bool :=
  all_of (fun e => key_lt ka (fst e) k) ix.

Definition keys_above (ka : KeyAlgebra) (k : Key ka) (ix : Index ka) : bool :=
  all_of (fun e => key_lt ka k (fst e)) ix.

(* Separator routing: a child at index i holds the keys at or above its own
   left separator and strictly below the next one, so the walk steps right
   while the separator is at or below the query. *)
Fixpoint route (ka : KeyAlgebra) (k : Key ka) (ss : list (Key ka)) : nat :=
  match ss with
  | nil => 0
  | cons s rest => if key_leb ka s k then S (route ka k rest) else 0
  end.

(* Structural admission: spans rejects out-of-arena addresses and paths
   longer than its walk bound, including cycles. It mirrors
   JournalIndex.v's bounded_tree. Operations do not check spans on input;
   theorems assume it, and the writer checks it through admitted on output. *)

Fixpoint spans (ka : KeyAlgebra) (ar : Arena ka) (fuel b : nat) : bool :=
  match nth_error ar b with
  | None => false
  | Some nd =>
      if en_kids nd is nil then true
      else match fuel with
           | 0 => false
           | S f => all_of (spans ka ar f) (en_kids nd)
           end
  end.

(* The occupancy shape R-10-003 leaves to composition: a ceiling and no
   floor, one separator fewer than children, and no node that is both. *)
Definition node_fits (ka : KeyAlgebra) (g : Geometry) (nd : ENode ka) : bool :=
  if en_kids nd is nil
  then andb (Nat.leb (length (en_entries nd)) (fan g))
            (Nat.eqb (length (en_seps nd)) 0)
  else andb (Nat.leb (length (en_kids nd)) (fan g))
       (andb (Nat.eqb (length (en_kids nd)) (S (length (en_seps nd))))
             (Nat.eqb (length (en_entries nd)) 0)).

(* The separators of one node, read as the chain of bounds they cut the
   node's range into: each is inside the node's own range and no earlier one
   is above a later one. *)
Fixpoint rising (ka : KeyAlgebra) (lo : Bound ka) (ss : list (Key ka))
                (hi : Bound ka) : bool :=
  match ss with
  | nil => true
  | cons s rest => andb (within ka lo hi s) (rising ka (Some s) rest hi)
  end.

(* The children against that same chain: child i is admitted between
   separator i and separator i+1, the first between `lo` and the first
   separator and the last between the last separator and `hi`. A child count
   that is not one more than the separator count is refused here. *)
Fixpoint chain (ka : KeyAlgebra)
               (rec : Bound ka -> Bound ka -> nat -> bool)
               (lo : Bound ka) (ss : list (Key ka)) (cs : list nat)
               (hi : Bound ka) : bool :=
  match ss, cs with
  | nil, cons c nil => rec lo hi c
  | cons s st, cons c ct =>
      andb (rec lo (Some s) c) (chain ka rec (Some s) st ct hi)
  | _, _ => false
  end.

(* The full admission predicate: `spans`'s three refusals, the occupancy
   ceiling, and the key order this index is an index for. *)
Fixpoint admitted (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                  (fuel : nat) (lo hi : Bound ka) (b : nat) : bool :=
  match nth_error ar b with
  | None => false
  | Some nd =>
      andb (node_fits ka g nd)
        (if en_kids nd is nil
         then andb (sorted ka (en_entries nd))
                   (entries_within ka lo hi (en_entries nd))
         else match fuel with
              | 0 => false
              | S f =>
                  andb (rising ka lo (en_seps nd) hi)
                       (chain ka (admitted ka g ar f) lo (en_seps nd)
                              (en_kids nd) hi)
              end)
  end.

(* The arena's own ceiling, which `alloc` keeps and nothing else may break. *)
Definition arena_ok (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) : bool :=
  Nat.leb (length ar) (arena_cap g).

(* =========================================================================
   The two read operations: what the tree answers, and what it represents.
   ========================================================================= *)

Fixpoint lookup (ka : KeyAlgebra) (ar : Arena ka) (fuel b : nat)
                (k : Key ka) : option nat :=
  match nth_error ar b with
  | None => None
  | Some nd =>
      if en_kids nd is nil then look ka k (en_entries nd)
      else match fuel with
           | 0 => None
           | S f =>
               match nth_error (en_kids nd) (route ka k (en_seps nd)) with
               | None => None
               | Some c => lookup ka ar f c k
               end
           end
  end.

(* Flatten the subtree into JournalIndex.v's logical Index. Refused nodes
   contribute no entries, so correctness statements require spans or
   admitted. *)
Fixpoint flatten (ka : KeyAlgebra) (ar : Arena ka) (fuel b : nat)
  : Index ka :=
  match nth_error ar b with
  | None => nil
  | Some nd =>
      if en_kids nd is nil then en_entries nd
      else match fuel with
           | 0 => nil
           | S f => flat_map (flatten ka ar f) (en_kids nd)
           end
  end.

(* =========================================================================
   The write operation: copy-on-write insertion with replacement, leaf and
   internal split, and a bounded arena.

   A call answers with the address of the node that replaces the one it was
   given and, where that node overflowed, the separator promoted to the
   parent beside the address of its right half.
   ========================================================================= *)

Definition Grown (ka : KeyAlgebra) : Type :=
  prod nat (option (prod (Key ka) nat)).

(* The parent's rebuilt separator and child lists: the routed child's address
   is replaced, and a promoted separator is spliced in beside its right half.
   Nothing the parent already named is rewritten in place. *)
Definition splice (ka : KeyAlgebra) (j a : nat)
                  (sp : option (prod (Key ka) nat))
                  (ss : list (Key ka)) (cs : list nat)
  : prod (list (Key ka)) (list nat) :=
  match sp with
  | None => pair ss (app (take j cs) (cons a (drop (S j) cs)))
  | Some (pair s r) =>
      pair (app (take j ss) (cons s (drop j ss)))
           (app (take j cs) (cons a (cons r (drop (S j) cs))))
  end.

Definition head_key (ka : KeyAlgebra) (ix : Index ka) : option (Key ka) :=
  match ix with nil => None | cons e _ => Some (fst e) end.

(* One leaf, published whole or split in two. *)
Definition publish_leaf (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                        (ix : Index ka)
  : option (prod (Arena ka) (Grown ka)) :=
  if Nat.leb (length ix) (fan g)
  then match alloc ka g ar (leaf_of ka ix) with
       | None => None
       | Some (pair a ar1) => Some (pair ar1 (pair a None))
       end
  else
    let n := halve (length ix) in
    match head_key ka (drop n ix) with
    | None => None
    | Some s =>
        match alloc ka g ar (leaf_of ka (take n ix)) with
        | None => None
        | Some (pair al ar1) =>
            match alloc ka g ar1 (leaf_of ka (drop n ix)) with
            | None => None
            | Some (pair ap ar2) => Some (pair ar2 (pair al (Some (pair s ap))))
            end
        end
    end.

(* One internal node, published whole or split in two, the separator at the
   cut promoted to the caller. *)
Definition publish_branch (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                          (ss : list (Key ka)) (cs : list nat)
  : option (prod (Arena ka) (Grown ka)) :=
  if Nat.leb (length cs) (fan g)
  then match alloc ka g ar (branch_of ka ss cs) with
       | None => None
       | Some (pair a ar1) => Some (pair ar1 (pair a None))
       end
  else
    let n := halve (length cs) in
    match nth_error ss (Nat.pred n) with
    | None => None
    | Some s =>
        match alloc ka g ar (branch_of ka (take (Nat.pred n) ss) (take n cs)) with
        | None => None
        | Some (pair al ar1) =>
            match alloc ka g ar1 (branch_of ka (drop n ss) (drop n cs)) with
            | None => None
            | Some (pair ap ar2) => Some (pair ar2 (pair al (Some (pair s ap))))
            end
        end
    end.

(* A publication has six semantic cases. The two successful cases expose only
   its allocation steps and split result; each refusal names the first step
   that cannot proceed. No tree invariant is required by this interface. *)
Inductive PublicationCase (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
    (whole left right : ENode ka) (fits : bool) (cut : option (Key ka))
    : option (prod (Arena ka) (Grown ka)) -> Prop :=
| PublicationWhole : forall a ar1,
    fits = true -> alloc ka g ar whole = Some (pair a ar1) ->
    PublicationCase ka g ar whole left right fits cut
      (Some (pair ar1 (pair a None)))
| PublicationWholeRefused :
    fits = true -> alloc ka g ar whole = None ->
    PublicationCase ka g ar whole left right fits cut None
| PublicationCutAbsent :
    fits = false -> cut = None ->
    PublicationCase ka g ar whole left right fits cut None
| PublicationLeftRefused : forall s,
    fits = false -> cut = Some s -> alloc ka g ar left = None ->
    PublicationCase ka g ar whole left right fits cut None
| PublicationRightRefused : forall s al ar1,
    fits = false -> cut = Some s ->
    alloc ka g ar left = Some (pair al ar1) -> alloc ka g ar1 right = None ->
    PublicationCase ka g ar whole left right fits cut None
| PublicationSplit : forall s al ar1 ap ar2,
    fits = false -> cut = Some s ->
    alloc ka g ar left = Some (pair al ar1) ->
    alloc ka g ar1 right = Some (pair ap ar2) ->
    PublicationCase ka g ar whole left right fits cut
      (Some (pair ar2 (pair al (Some (pair s ap))))).

Lemma publication_cases : forall ka g ar whole left right fits cut,
  PublicationCase ka g ar whole left right fits cut
    (if fits then
       match alloc ka g ar whole with
       | None => None
       | Some (pair a ar1) => Some (pair ar1 (pair a None))
       end
     else match cut with
          | None => None
          | Some s =>
              match alloc ka g ar left with
              | None => None
              | Some (pair al ar1) =>
                  match alloc ka g ar1 right with
                  | None => None
                  | Some (pair ap ar2) =>
                      Some (pair ar2 (pair al (Some (pair s ap))))
                  end
              end
          end).
Proof.
  intros ka g ar whole left right fits cut. destruct fits.
  - destruct (alloc ka g ar whole) as [[a ar1]|] eqn:E.
    + apply PublicationWhole; [reflexivity | exact E].
    + apply PublicationWholeRefused; [reflexivity | exact E].
  - destruct cut as [s|].
    + destruct (alloc ka g ar left) as [[al ar1]|] eqn:El.
      * destruct (alloc ka g ar1 right) as [[ap ar2]|] eqn:Er.
        -- eapply PublicationSplit; [reflexivity | reflexivity | exact El | exact Er].
        -- eapply PublicationRightRefused;
             [reflexivity | reflexivity | exact El | exact Er].
      * eapply PublicationLeftRefused; [reflexivity | reflexivity | exact El].
    + apply PublicationCutAbsent; reflexivity.
Qed.

Lemma publication_case_result : forall ka g ar whole left right fits cut result,
  PublicationCase ka g ar whole left right fits cut result ->
  (if fits then
     match alloc ka g ar whole with
     | None => None
     | Some (pair a ar1) => Some (pair ar1 (pair a None))
     end
   else match cut with
        | None => None
        | Some s =>
            match alloc ka g ar left with
            | None => None
            | Some (pair al ar1) =>
                match alloc ka g ar1 right with
                | None => None
                | Some (pair ap ar2) =>
                    Some (pair ar2 (pair al (Some (pair s ap))))
                end
            end
        end) = result.
Proof.
  intros ka g ar whole left right fits cut result H.
  destruct H as [a ar1 Hf Ea | Hf Ea | Hf Ec | s Hf Ec El |
                 s al ar1 Hf Ec El Er | s al ar1 ap ar2 Hf Ec El Er];
    rewrite Hf.
  - rewrite Ea. reflexivity.
  - rewrite Ea. reflexivity.
  - rewrite Ec. reflexivity.
  - rewrite Ec, El. reflexivity.
  - rewrite Ec, El, Er. reflexivity.
  - rewrite Ec, El, Er. reflexivity.
Qed.

Lemma publish_leaf_cases : forall ka g ar ix result,
  publish_leaf ka g ar ix = result <->
  PublicationCase ka g ar (leaf_of ka ix)
    (leaf_of ka (take (halve (length ix)) ix))
    (leaf_of ka (drop (halve (length ix)) ix))
    (Nat.leb (length ix) (fan g))
    (head_key ka (drop (halve (length ix)) ix)) result.
Proof.
  intros ka g ar ix result. split; intro H.
  - rewrite <- H. unfold publish_leaf. apply publication_cases.
  - unfold publish_leaf. exact (publication_case_result _ _ _ _ _ _ _ _ _ H).
Qed.

Lemma publish_branch_cases : forall ka g ar ss cs result,
  publish_branch ka g ar ss cs = result <->
  PublicationCase ka g ar (branch_of ka ss cs)
    (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                  (take (halve (length cs)) cs))
    (branch_of ka (drop (halve (length cs)) ss) (drop (halve (length cs)) cs))
    (Nat.leb (length cs) (fan g))
    (nth_error ss (Nat.pred (halve (length cs)))) result.
Proof.
  intros ka g ar ss cs result. split; intro H.
  - rewrite <- H. unfold publish_branch. apply publication_cases.
  - unfold publish_branch. exact (publication_case_result _ _ _ _ _ _ _ _ _ H).
Qed.

Fixpoint insert (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                (fuel b : nat) (k : Key ka) (v : nat)
  : option (prod (Arena ka) (Grown ka)) :=
  match nth_error ar b with
  | None => None
  | Some nd =>
      if en_kids nd is nil then publish_leaf ka g ar (ins ka k v (en_entries nd))
      else match fuel with
           | 0 => None
           | S f =>
               let j := route ka k (en_seps nd) in
               match nth_error (en_kids nd) j with
               | None => None
               | Some c =>
                   match insert ka g ar f c k v with
                   | None => None
                   | Some (pair ar1 (pair a sp)) =>
                       match splice ka j a sp (en_seps nd) (en_kids nd) with
                       | pair ss' cs' => publish_branch ka g ar1 ss' cs'
                       end
                   end
               end
           end
  end.

(* What a grown result represents and answers, read as the concatenation of
   its halves: the caller either keeps one node or holds two beneath a
   separator it is about to place. *)
Definition flatten_grown (ka : KeyAlgebra) (ar : Arena ka) (fuel : nat)
                         (gr : Grown ka) : Index ka :=
  match gr with
  | pair a None => flatten ka ar fuel a
  | pair a (Some (pair _ r)) =>
      app (flatten ka ar fuel a) (flatten ka ar fuel r)
  end.

(* The read a parent makes of a result it has not yet placed: the promoted
   separator routes it, exactly as it will once the parent holds it. *)
Definition lookup_grown (ka : KeyAlgebra) (ar : Arena ka) (fuel : nat)
                        (gr : Grown ka) (k : Key ka) : option nat :=
  match gr with
  | pair a None => lookup ka ar fuel a k
  | pair a (Some (pair s r)) =>
      if key_leb ka s k then lookup ka ar fuel r k else lookup ka ar fuel a k
  end.

Definition admitted_grown (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                          (fuel : nat) (lo hi : Bound ka)
                          (gr : Grown ka) : bool :=
  match gr with
  | pair a None => admitted ka g ar fuel lo hi a
  | pair a (Some (pair s r)) =>
      andb (within ka lo hi s)
      (andb (admitted ka g ar fuel lo (Some s) a)
            (admitted ka g ar fuel (Some s) hi r))
  end.

(* The fail-closed discipline this file ships: the structural and order
   admission is re-decided on the published result, and a result that does
   not decide true is refused rather than returned. *)
Definition insert_checked (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                          (fuel : nat) (lo hi : Bound ka) (b : nat)
                          (k : Key ka) (v : nat)
  : option (prod (Arena ka) (Grown ka)) :=
  match insert ka g ar fuel b k v with
  | None => None
  | Some (pair ar' gr) =>
      if andb (arena_ok ka g ar') (admitted_grown ka g ar' fuel lo hi gr)
      then Some (pair ar' gr) else None
  end.

(* The root, which is the one node with no parent to take a promoted
   separator: a split there publishes a new root one level deeper, and the
   height that walk needs comes back with it. *)
Definition insert_root (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                       (fuel : nat) (lo hi : Bound ka) (b : nat)
                       (k : Key ka) (v : nat)
  : option (prod (Arena ka) (prod nat nat)) :=
  match insert_checked ka g ar fuel lo hi b k v with
  | None => None
  | Some (pair ar' (pair a None)) => Some (pair ar' (pair a fuel))
  | Some (pair ar' (pair a (Some (pair s r)))) =>
      match alloc ka g ar' (branch_of ka (cons s nil) (cons a (cons r nil))) with
      | None => None
      | Some (pair nr ar'') =>
          if andb (arena_ok ka g ar'')
                  (admitted ka g ar'' (S fuel) lo hi nr)
          then Some (pair ar'' (pair nr (S fuel))) else None
      end
  end.

(* =========================================================================
   Addresses, and the frame the append-only arena gives.
   ========================================================================= *)

Lemma nth_error_app_l :
  forall (A : Type) (l e : list A) (n : nat) (x : A),
    nth_error l n = Some x -> nth_error (app l e) n = Some x.
Proof.
  intros A l. induction l as [ | y r IH ]; intros e n x H.
  - destruct n; discriminate H.
  - destruct n as [ | m ]; simpl in *; [ exact H | exact (IH e m x H) ].
Qed.

Lemma nth_error_app_end :
  forall (A : Type) (l : list A) (x : A),
    nth_error (app l (cons x nil)) (length l) = Some x.
Proof.
  intros A l x. induction l as [ | y r IH ]; simpl; [ reflexivity | exact IH ].
Qed.

Lemma nth_error_mem :
  forall (l : list nat) (n x : nat), nth_error l n = Some x -> mem_of x l = true.
Proof.
  intros l. induction l as [ | y r IH ]; intros n x H.
  - destruct n; discriminate H.
  - destruct n as [ | m ]; simpl in H.
    + injection H as H. rewrite H. exact (mem_of_head x r).
    + exact (mem_of_tail x y r (IH m x H)).
Qed.

Lemma flat_map_agree :
  forall (A B : Type) (f h : A -> list B) (p : A -> bool) (l : list A),
    all_of p l = true -> (forall x : A, p x = true -> f x = h x) ->
    flat_map f l = flat_map h l.
Proof.
  intros A B f h p l. induction l as [ | x r IH ]; intros Hl Hp.
  - reflexivity.
  - simpl in Hl. apply andb_true_iff in Hl as [ Hx Hr ].
    simpl. rewrite (Hp x Hx). rewrite (IH Hr Hp). reflexivity.
Qed.

(* =========================================================================
   What a chain of children says about the children alone.
   ========================================================================= *)

Lemma chain_mono :
  forall (ka : KeyAlgebra) (r1 r2 : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka),
    (forall (l h : Bound ka) (c : nat), r1 l h c = true -> r2 l h c = true) ->
    chain ka r1 lo ss cs hi = true -> chain ka r2 lo ss cs hi = true.
Proof.
  intros ka r1 r2 ss. induction ss as [ | s st IH ]; intros cs lo hi Hm H.
  - destruct cs as [ | c rest ]; [ discriminate H | ].
    destruct rest as [ | y z ]; [ | discriminate H ].
    simpl in *. exact (Hm lo hi c H).
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    simpl in *. apply andb_true_iff in H as [ H1 H2 ].
    apply andb_true_iff. split.
    + exact (Hm lo (Some s) c H1).
    + exact (IH ct (Some s) hi Hm H2).
Qed.

Lemma chain_all :
  forall (ka : KeyAlgebra) (r : Bound ka -> Bound ka -> nat -> bool)
         (q : nat -> bool) (ss : list (Key ka)) (cs : list nat)
         (lo hi : Bound ka),
    (forall (l h : Bound ka) (c : nat), r l h c = true -> q c = true) ->
    chain ka r lo ss cs hi = true -> all_of q cs = true.
Proof.
  intros ka r q ss. induction ss as [ | s st IH ]; intros cs lo hi Hm H.
  - destruct cs as [ | c rest ]; [ discriminate H | ].
    destruct rest as [ | y z ]; [ | discriminate H ].
    simpl in *. rewrite (Hm lo hi c H). reflexivity.
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    simpl in *. apply andb_true_iff in H as [ H1 H2 ].
    rewrite (Hm lo (Some s) c H1). exact (IH ct (Some s) hi Hm H2).
Qed.

(* =========================================================================
   Admission implies the structural walk, and both survive an append.
   ========================================================================= *)

Lemma admitted_spans :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat),
    admitted ka g ar fuel lo hi b = true -> spans ka ar fuel b = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b H.
  - simpl in H |- *. destruct (nth_error ar b) as [ nd | ] eqn:E;
      [ | discriminate H ].
    apply andb_true_iff in H as [ _ H ].
    destruct (en_kids nd) as [ | c cs ]; [ reflexivity | discriminate H ].
  - simpl in H |- *. destruct (nth_error ar b) as [ nd | ] eqn:E;
      [ | discriminate H ].
    apply andb_true_iff in H as [ _ H ].
    destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    apply andb_true_iff in H as [ _ H ].
    exact (chain_all ka (admitted ka g ar f) (spans ka ar f) (en_seps nd)
             (cons c cs) lo hi (fun l h x Hx => IH ar l h x Hx) H).
Qed.

(* Shared frame-lemma setup: read node b from ar in H and the goal, reject
   an invalid address, then simplify the read in ar extended by ext. All
   hypothesis names are explicit Ltac parameters. *)
Local Ltac read_the_framed_node H ar ext b :=
  simpl in H |- *; destruct (nth_error ar b) as [ nd | ] eqn:E; [ | discriminate H ];
  rewrite (nth_error_app_l _ ar ext b nd E).

Lemma spans_frame :
  forall (ka : KeyAlgebra) (fuel : nat) (ar ext : Arena ka) (b : nat),
    spans ka ar fuel b = true -> spans ka (app ar ext) fuel b = true.
Proof.
  intros ka fuel. induction fuel as [ | f IH ]; intros ar ext b H.
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd); [ reflexivity | discriminate H ].
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
      [ intros x Hx; exact (IH ar ext x Hx) | exact H ].
Qed.

Lemma flatten_frame :
  forall (ka : KeyAlgebra) (fuel : nat) (ar ext : Arena ka) (b : nat),
    spans ka ar fuel b = true ->
    flatten ka (app ar ext) fuel b = flatten ka ar fuel b.
Proof.
  intros ka fuel. induction fuel as [ | f IH ]; intros ar ext b H.
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd); [ reflexivity | discriminate H ].
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    exact (flat_map_agree nat (prod (Key ka) nat)
             (flatten ka (app ar ext) f) (flatten ka ar f)
             (spans ka ar f) (cons c cs) H
             (fun x Hx => IH ar ext x Hx)).
Qed.

Lemma lookup_frame :
  forall (ka : KeyAlgebra) (fuel : nat) (ar ext : Arena ka) (b : nat)
         (k : Key ka),
    spans ka ar fuel b = true ->
    lookup ka (app ar ext) fuel b k = lookup ka ar fuel b k.
Proof.
  intros ka fuel. induction fuel as [ | f IH ]; intros ar ext b k H.
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd); [ reflexivity | discriminate H ].
  - read_the_framed_node H ar ext b.
    destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    destruct (nth_error (cons c cs) (route ka k (en_seps nd))) as [ x | ] eqn:Ec;
      [ | reflexivity ].
    apply IH.
    exact (all_of_elim (spans ka ar f) (cons c cs) x H
             (nth_error_mem (cons c cs) (route ka k (en_seps nd)) x Ec)).
Qed.

Lemma admitted_frame :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar ext : Arena ka)
         (lo hi : Bound ka) (b : nat),
    admitted ka g ar fuel lo hi b = true ->
    admitted ka g (app ar ext) fuel lo hi b = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar ext lo hi b H.
  - read_the_framed_node H ar ext b. exact H.
  - read_the_framed_node H ar ext b.
    apply andb_true_iff in H as [ Hf H ]. apply andb_true_iff. split;
      [ exact Hf | ].
    destruct (en_kids nd) as [ | c cs ]; [ exact H | ].
    apply andb_true_iff in H as [ Hr H ]. apply andb_true_iff. split;
      [ exact Hr | ].
    exact (chain_mono ka (admitted ka g ar f) (admitted ka g (app ar ext) f)
             (en_seps nd) (cons c cs) lo hi
             (fun l h x Hx => IH ar ext l h x Hx) H).
Qed.

(* Copy-on-write: insertion appends nodes and preserves every existing
   node. Retained-root proofs use this property. *)

Definition appended (ka : KeyAlgebra) (ar ar' : Arena ka) : Prop :=
  exists ext : Arena ka, ar' = app ar ext.

Lemma appended_trans :
  forall (ka : KeyAlgebra) (a b c : Arena ka),
    appended ka a b -> appended ka b c -> appended ka a c.
Proof.
  intros ka a b c [ x Hx ] [ y Hy ]. exists (app x y).
  rewrite Hy. rewrite Hx. rewrite (app_assoc_of (ENode ka) a x y). reflexivity.
Qed.

Lemma alloc_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (nd : ENode ka)
         (a : nat) (ar' : Arena ka),
    alloc ka g ar nd = Some (pair a ar') ->
    appended ka ar ar' /\ a = length ar /\ ar' = app ar (cons nd nil).
Proof.
  intros ka g ar nd a ar' H. unfold alloc in H.
  destruct (Nat.ltb (length ar) (arena_cap g)); [ | discriminate H ].
  injection H as Ha Har. split; [ | split ].
  - exists (cons nd nil). congruence.
  - congruence.
  - congruence.
Qed.

Lemma publication_appended : forall ka g ar whole left right fits cut result,
  PublicationCase ka g ar whole left right fits cut result ->
  forall ar' gr, result = Some (pair ar' gr) -> appended ka ar ar'.
Proof.
  intros ka g ar whole left right fits cut result H.
  destruct H as [a ar1 Hf Ea | Hf Ea | Hf Ec | s Hf Ec El |
                 s al ar1 Hf Ec El Er | s al ar1 ap ar2 Hf Ec El Er];
    intros ar' gr Hout; try discriminate Hout.
  - injection Hout as Har _. rewrite <- Har.
    exact (proj1 (alloc_appended ka g ar whole a ar1 Ea)).
  - injection Hout as Har _. rewrite <- Har.
    exact (appended_trans ka ar ar1 ar2
      (proj1 (alloc_appended ka g ar left al ar1 El))
      (proj1 (alloc_appended ka g ar1 right ap ar2 Er))).
Qed.

Lemma publish_leaf_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (ar' : Arena ka) (gr : Grown ka),
    publish_leaf ka g ar ix = Some (pair ar' gr) -> appended ka ar ar'.
Proof.
  intros ka g ar ix ar' gr H.
  apply (proj1 (publish_leaf_cases ka g ar ix (Some (pair ar' gr)))) in H.
  exact (publication_appended _ _ _ _ _ _ _ _ _ H ar' gr eq_refl).
Qed.

Lemma publish_branch_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (ar' : Arena ka) (gr : Grown ka),
    publish_branch ka g ar ss cs = Some (pair ar' gr) -> appended ka ar ar'.
Proof.
  intros ka g ar ss cs ar' gr H.
  apply (proj1 (publish_branch_cases ka g ar ss cs (Some (pair ar' gr)))) in H.
  exact (publication_appended _ _ _ _ _ _ _ _ _ H ar' gr eq_refl).
Qed.

(*| discharges: R-10-010 |*)
Lemma an_insert_only_appends :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (b : nat) (k : Key ka) (v : nat) (ar' : Arena ka) (gr : Grown ka),
    insert ka g ar fuel b k v = Some (pair ar' gr) -> appended ka ar ar'.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar b k v ar' gr H;
    simpl in H; destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_appended ka g ar _ ar' gr H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_appended ka g ar _ ar' gr H).
    + destruct (nth_error (cons c cs) (route ka k (en_seps nd))) as [ x | ];
        [ | discriminate H ].
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a sp ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a sp (en_seps nd)
                       (cons c cs)) as [ ss' cs' ].
      apply (appended_trans ka ar ar1 ar').
      * exact (IH ar x k v ar1 (pair a sp) E1).
      * exact (publish_branch_appended ka g ar1 ss' cs' ar' gr H).
Qed.

(* R-10-010: an arbitrary later insertion preserves lookup through an
   admitted retained snapshot root. *)

(*| discharges: R-10-010 |*)
Theorem a_retained_root_survives_a_later_insert :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (snap b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka) (q : Key ka),
    admitted ka g ar fuel lo hi snap = true ->
    insert ka g ar fuel b k v = Some (pair ar' gr) ->
    lookup ka ar' fuel snap q = lookup ka ar fuel snap q
    /\ flatten ka ar' fuel snap = flatten ka ar fuel snap
    /\ admitted ka g ar' fuel lo hi snap = true.
Proof.
  intros ka g fuel ar lo hi snap b k v ar' gr q Hadm Hins.
  destruct (an_insert_only_appends ka g fuel ar b k v ar' gr Hins) as [ ext He ].
  rewrite He. split; [ | split ].
  - exact (lookup_frame ka fuel ar ext snap q
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (flatten_frame ka fuel ar ext snap
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (admitted_frame ka g fuel ar ext lo hi snap Hadm).
Qed.

(* =========================================================================
   The key order, derived from KeyAlgebra's five laws and from no carrier.
   ========================================================================= *)

Lemma key_leb_refl : forall (ka : KeyAlgebra) (a : Key ka), key_leb ka a a = true.
Proof.
  intros ka a. pose proof (key_leb_total ka a a) as H.
  destruct (key_leb ka a a); [ reflexivity | discriminate H ].
Qed.

Lemma key_lt_le :
  forall (ka : KeyAlgebra) (a b : Key ka),
    key_lt ka a b = true -> key_leb ka a b = true.
Proof.
  intros ka a b H. unfold key_lt in H. apply andb_true_iff in H as [ H _ ].
  exact H.
Qed.

Lemma key_lt_ne :
  forall (ka : KeyAlgebra) (a b : Key ka),
    key_lt ka a b = true -> key_eqb ka a b = false.
Proof.
  intros ka a b H. unfold key_lt in H. apply andb_true_iff in H as [ _ H ].
  apply negb_true_iff in H. exact H.
Qed.

Lemma key_lt_neq :
  forall (ka : KeyAlgebra) (a b : Key ka),
    key_lt ka a b = true -> key_eqb ka b a = false.
Proof.
  intros ka a b H. exact (key_eqb_false_sym ka a b (key_lt_ne ka a b H)).
Qed.

Lemma key_not_leb_lt :
  forall (ka : KeyAlgebra) (a b : Key ka),
    key_leb ka a b = false -> key_lt ka b a = true.
Proof.
  intros ka a b H. unfold key_lt. apply andb_true_iff. split.
  - exact (key_not_leb_gives_leb ka a b H).
  - apply negb_true_iff. destruct (key_eqb ka b a) eqn:E; [ | reflexivity ].
    rewrite (key_eqb_true ka b a E) in H.
    rewrite (key_leb_refl ka a) in H. discriminate H.
Qed.

Lemma key_lt_trans_le :
  forall (ka : KeyAlgebra) (a b c : Key ka),
    key_lt ka a b = true -> key_leb ka b c = true -> key_lt ka a c = true.
Proof.
  intros ka a b c H1 H2. unfold key_lt in H1 |- *.
  apply andb_true_iff in H1 as [ Hab Hne ]. apply negb_true_iff in Hne.
  apply andb_true_iff. split; [ exact (key_leb_trans ka a b c Hab H2) | ].
  apply negb_true_iff. destruct (key_eqb ka a c) eqn:E; [ | reflexivity ].
  assert (Hba : key_leb ka b a = true)
    by (rewrite (key_eqb_true ka a c E); exact H2).
  rewrite (key_leb_antisym ka a b Hab Hba) in Hne. discriminate Hne.
Qed.

(* -------------------------------------------------------------------------
   Widening a subtree's declared range, and reading a range as a comparison
   with one key.
   ------------------------------------------------------------------------- *)

Lemma entries_within_widen_hi :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (s : Key ka) (ix : Index ka),
    below ka hi s = true ->
    entries_within ka lo (Some s) ix = true ->
    entries_within ka lo hi ix = true.
Proof.
  intros ka lo hi s ix Hs H. unfold entries_within in H |- *.
  apply (all_of_mono (prod (Key ka) nat)
           (fun e => within ka lo (Some s) (fst e))
           (fun e => within ka lo hi (fst e))); [ | exact H ].
  intros e He. unfold within in He |- *.
  apply andb_true_iff in He as [ H1 H2 ]. apply andb_true_iff. split;
    [ exact H1 | ].
  destruct hi as [ h | ]; [ | reflexivity ].
  simpl in H2 |- *. simpl in Hs.
  exact (key_lt_trans_le ka (fst e) s h H2 (key_lt_le ka s h Hs)).
Qed.

Lemma entries_within_widen_lo :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (s : Key ka) (ix : Index ka),
    above ka lo s = true ->
    entries_within ka (Some s) hi ix = true ->
    entries_within ka lo hi ix = true.
Proof.
  intros ka lo hi s ix Hs H. unfold entries_within in H |- *.
  apply (all_of_mono (prod (Key ka) nat)
           (fun e => within ka (Some s) hi (fst e))
           (fun e => within ka lo hi (fst e))); [ | exact H ].
  intros e He. unfold within in He |- *.
  apply andb_true_iff in He as [ H1 H2 ]. apply andb_true_iff. split;
    [ | exact H2 ].
  destruct lo as [ l | ]; [ | reflexivity ].
  simpl in H1 |- *. simpl in Hs. exact (key_leb_trans ka l s (fst e) Hs H1).
Qed.

Lemma bounds_give_keys_below :
  forall (ka : KeyAlgebra) (lo : Bound ka) (s k : Key ka) (ix : Index ka),
    entries_within ka lo (Some s) ix = true -> key_leb ka s k = true ->
    keys_below ka k ix = true.
Proof.
  intros ka lo s k ix H Hs. unfold entries_within in H. unfold keys_below.
  apply (all_of_mono (prod (Key ka) nat)
           (fun e => within ka lo (Some s) (fst e))
           (fun e => key_lt ka (fst e) k)); [ | exact H ].
  intros e He. unfold within in He. apply andb_true_iff in He as [ _ H2 ].
  simpl in H2. exact (key_lt_trans_le ka (fst e) s k H2 Hs).
Qed.

Lemma bounds_give_keys_above :
  forall (ka : KeyAlgebra) (hi : Bound ka) (s k : Key ka) (ix : Index ka),
    entries_within ka (Some s) hi ix = true -> key_lt ka k s = true ->
    keys_above ka k ix = true.
Proof.
  intros ka hi s k ix H Hs. unfold entries_within in H. unfold keys_above.
  apply (all_of_mono (prod (Key ka) nat)
           (fun e => within ka (Some s) hi (fst e))
           (fun e => key_lt ka k (fst e))); [ | exact H ].
  intros e He. unfold within in He. apply andb_true_iff in He as [ H1 _ ].
  simpl in H1. exact (key_lt_trans_le ka k s (fst e) Hs H1).
Qed.

(* -------------------------------------------------------------------------
   Reading a concatenation, which is what a routed walk past its siblings
   comes down to.
   ------------------------------------------------------------------------- *)

Lemma look_app :
  forall (ka : KeyAlgebra) (k : Key ka) (l r : Index ka),
    look ka k (app l r)
      = (if look ka k l is Some v then Some v else look ka k r).
Proof.
  intros ka k l. induction l as [ | e s IH ]; intros r; simpl.
  - reflexivity.
  - destruct (key_eqb ka k (fst e)); [ reflexivity | exact (IH r) ].
Qed.

Lemma look_none_below :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    keys_below ka k ix = true -> look ka k ix = None.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  unfold keys_below in H. simpl in H. apply andb_true_iff in H as [ He Hr ].
  simpl. rewrite (key_lt_neq ka (fst e) k He). exact (IH Hr).
Qed.

Lemma look_none_above :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    keys_above ka k ix = true -> look ka k ix = None.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  unfold keys_above in H. simpl in H. apply andb_true_iff in H as [ He Hr ].
  simpl. rewrite (key_lt_ne ka k (fst e) He). exact (IH Hr).
Qed.

(* -------------------------------------------------------------------------
   Inserting into a concatenation, which is what a routed write past its
   siblings comes down to. Neither lemma knows anything about a tree.
   ------------------------------------------------------------------------- *)

Lemma ins_into_left :
  forall (ka : KeyAlgebra) (k : Key ka) (v : nat) (l r : Index ka),
    keys_above ka k r = true ->
    ins ka k v (app l r) = app (ins ka k v l) r.
Proof.
  intros ka k v l. induction l as [ | e s IH ]; intros r H.
  - destruct r as [ | e0 r0 ]; [ reflexivity | ].
    unfold keys_above in H. simpl in H. apply andb_true_iff in H as [ He _ ].
    simpl. rewrite (key_lt_ne ka k (fst e0) He).
    rewrite (key_lt_le ka k (fst e0) He). reflexivity.
  - simpl. destruct (key_eqb ka k (fst e)); [ reflexivity | ].
    destruct (key_leb ka k (fst e)); [ reflexivity | ].
    simpl. rewrite (IH r H). reflexivity.
Qed.

Lemma ins_into_right :
  forall (ka : KeyAlgebra) (k : Key ka) (v : nat) (l r : Index ka),
    keys_below ka k l = true ->
    ins ka k v (app l r) = app l (ins ka k v r).
Proof.
  intros ka k v l. induction l as [ | e s IH ]; intros r H; [ reflexivity | ].
  unfold keys_below in H. simpl in H. apply andb_true_iff in H as [ He Hs ].
  simpl. rewrite (key_lt_neq ka (fst e) k He).
  assert (Hle : key_leb ka k (fst e) = false).
  { destruct (key_leb ka k (fst e)) eqn:E; [ | reflexivity ].
    unfold key_lt in He. apply andb_true_iff in He as [ H1 H2 ].
    rewrite (key_leb_antisym ka (fst e) k H1 E) in H2. discriminate H2. }
  rewrite Hle. rewrite (IH r Hs). reflexivity.
Qed.

(* =========================================================================
   What an admitted subtree says about the keys it holds, and where a routed
   walk lands. Both are stated over the chain of children, so an arbitrary
   separator list and an arbitrary child list answer them.
   ========================================================================= *)

Lemma chain_bounds_step :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar : Arena ka),
    (forall (lo hi : Bound ka) (b : nat), admitted ka g ar f lo hi b = true ->
       entries_within ka lo hi (flatten ka ar f b) = true) ->
    forall (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka),
      rising ka lo ss hi = true ->
      chain ka (admitted ka g ar f) lo ss cs hi = true ->
      entries_within ka lo hi (flat_map (flatten ka ar f) cs) = true.
Proof.
  intros ka g f ar IH ss. induction ss as [ | s st IHs ]; intros cs lo hi Hr Hc.
  - destruct cs as [ | c rest ]; [ discriminate Hc | ].
    destruct rest as [ | y z ]; [ | discriminate Hc ].
    simpl in Hc. simpl. rewrite app_nil_r. exact (IH lo hi c Hc).
  - destruct cs as [ | c ct ]; [ discriminate Hc | ].
    simpl in Hc. apply andb_true_iff in Hc as [ Hc1 Hc2 ].
    simpl in Hr. apply andb_true_iff in Hr as [ Hw Hr2 ].
    simpl. unfold entries_within. rewrite all_of_app. apply andb_true_iff. split.
    + apply (entries_within_widen_hi ka lo hi s).
      * unfold within in Hw. apply andb_true_iff in Hw as [ _ Hb ]. exact Hb.
      * exact (IH lo (Some s) c Hc1).
    + apply (entries_within_widen_lo ka lo hi s).
      * unfold within in Hw. apply andb_true_iff in Hw as [ Ha _ ]. exact Ha.
      * exact (IHs ct (Some s) hi Hr2 Hc2).
Qed.

Lemma admitted_bounds :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat),
    admitted ka g ar fuel lo hi b = true ->
    entries_within ka lo hi (flatten ka ar fuel b) = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b H;
    simpl in H |- *; destruct (nth_error ar b) as [ nd | ];
    try discriminate H; apply andb_true_iff in H as [ _ H ].
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    apply andb_true_iff in H as [ _ H ]. exact H.
  - destruct (en_kids nd) as [ | c cs ].
    + apply andb_true_iff in H as [ _ H ]. exact H.
    + apply andb_true_iff in H as [ Hr Hc ].
      exact (chain_bounds_step ka g f ar (fun l h x Hx => IH ar l h x Hx)
               (en_seps nd) (cons c cs) lo hi Hr Hc).
Qed.

Lemma chain_splits :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka) (k : Key ka),
    rising ka lo ss hi = true ->
    chain ka (admitted ka g ar f) lo ss cs hi = true ->
    within ka lo hi k = true ->
    exists (P Q : list nat) (c : nat) (lo' hi' : Bound ka),
      cs = app P (cons c Q)
      /\ length P = route ka k ss
      /\ admitted ka g ar f lo' hi' c = true
      /\ within ka lo' hi' k = true
      /\ keys_below ka k (flat_map (flatten ka ar f) P) = true
      /\ keys_above ka k (flat_map (flatten ka ar f) Q) = true.
Proof.
  intros ka g f ar ss. induction ss as [ | s st IHs ];
    intros cs lo hi k Hr Hc Hw.
  - destruct cs as [ | c rest ]; [ discriminate Hc | ].
    destruct rest as [ | y z ]; [ | discriminate Hc ].
    simpl in Hc. exists nil, nil, c, lo, hi.
    repeat split; try reflexivity; assumption.
  - destruct cs as [ | c ct ]; [ discriminate Hc | ].
    simpl in Hc. apply andb_true_iff in Hc as [ Hc1 Hc2 ].
    simpl in Hr. apply andb_true_iff in Hr as [ Hws Hr2 ].
    unfold within in Hw. apply andb_true_iff in Hw as [ Hwa Hwb ].
    destruct (key_leb ka s k) eqn:Ek.
    + destruct (IHs ct (Some s) hi k Hr2 Hc2
                 (andb_true_intro (conj Ek Hwb)))
        as [ P [ Q [ c' [ lo' [ hi' [ H1 [ H2 [ H3 [ H4 [ H5 H6 ] ] ] ] ] ] ] ] ] ].
      exists (cons c P), Q, c', lo', hi'.
      repeat split; try assumption.
      * simpl. rewrite H1. reflexivity.
      * simpl. rewrite H2. simpl. rewrite Ek. reflexivity.
      * simpl. unfold keys_below. rewrite all_of_app. apply andb_true_iff. split.
        { exact (bounds_give_keys_below ka lo s k (flatten ka ar f c)
                   (admitted_bounds ka g f ar lo (Some s) c Hc1) Ek). }
        { exact H5. }
    + exists nil, ct, c, lo, (Some s).
      assert (Hks : key_lt ka k s = true) by exact (key_not_leb_lt ka s k Ek).
      repeat split; try assumption.
      * simpl. rewrite Ek. reflexivity.
      * unfold within. apply andb_true_iff. split; [ exact Hwa | exact Hks ].
      * exact (bounds_give_keys_above ka hi s k
                 (flat_map (flatten ka ar f) ct)
                 (chain_bounds_step ka g f ar
                    (fun l h x Hx => admitted_bounds ka g f ar l h x Hx)
                    st ct (Some s) hi Hr2 Hc2) Hks).
Qed.

Lemma nth_error_app_mid :
  forall (A : Type) (P Q : list A) (c : A),
    nth_error (app P (cons c Q)) (length P) = Some c.
Proof.
  intros A P. induction P as [ | x r IH ]; intros Q c; simpl;
    [ reflexivity | exact (IH Q c) ].
Qed.

(* =========================================================================
   S1, which states R-10-003's one parametric index for the B+ arm R-10-004
   names: a lookup on the tree is the lookup on the map it represents. The
   tree, the arena, the walk bound, the key algebra, the bounds and the query
   are all arbitrary; the hypothesis is the admission, which `lookup` does not
   run for itself and a caller supplies.
   ========================================================================= *)

(*| discharges: R-10-003 |*)
Theorem lookup_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    lookup ka ar fuel b k = look ka k (flatten ka ar fuel b).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b k H Hw;
    simpl in H |- *; destruct (nth_error ar b) as [ nd | ];
    try discriminate H; apply andb_true_iff in H as [ _ H ].
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    apply andb_true_iff in H as [ Hr Hc ].
    destruct (chain_splits ka g f ar (en_seps nd) (cons c cs) lo hi k Hr Hc Hw)
      as [ P [ Q [ c' [ lo' [ hi' [ H1 [ H2 [ H3 [ H4 [ H5 H6 ] ] ] ] ] ] ] ] ] ].
    rewrite H1. rewrite <- H2. rewrite (nth_error_app_mid nat P Q c').
    rewrite flat_map_app. simpl. rewrite look_app.
    rewrite (look_none_below ka k (flat_map (flatten ka ar f) P) H5).
    rewrite look_app.
    rewrite (look_none_above ka k (flat_map (flatten ka ar f) Q) H6).
    rewrite (IH ar lo' hi' c' k H3 H4).
    destruct (look ka k (flatten ka ar f c')); reflexivity.
Qed.

(* =========================================================================
   What a published node is, read back through the arena that holds it.
   ========================================================================= *)

Lemma alloc_node :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (nd : ENode ka)
         (a : nat) (ar' : Arena ka),
    alloc ka g ar nd = Some (pair a ar') -> nth_error ar' a = Some nd.
Proof.
  intros ka g ar nd a ar' H. apply alloc_appended in H as [ _ [ Ha Har ] ].
  rewrite Har. rewrite Ha. exact (nth_error_app_end (ENode ka) ar nd).
Qed.

Lemma appended_node :
  forall (ka : KeyAlgebra) (ar ar' : Arena ka) (a : nat) (nd : ENode ka),
    appended ka ar ar' -> nth_error ar a = Some nd -> nth_error ar' a = Some nd.
Proof.
  intros ka ar ar' a nd [ ext He ] H. rewrite He.
  exact (nth_error_app_l (ENode ka) ar ext a nd H).
Qed.

Lemma flatten_of_leaf :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a : nat) (ix : Index ka),
    nth_error ar a = Some (leaf_of ka ix) -> flatten ka ar fuel a = ix.
Proof.
  intros ka ar fuel a ix H. destruct fuel; simpl; rewrite H; reflexivity.
Qed.

Lemma flatten_of_branch :
  forall (ka : KeyAlgebra) (ar : Arena ka) (f a : nat) (ss : list (Key ka))
         (cs : list nat),
    nth_error ar a = Some (branch_of ka ss cs) ->
    flatten ka ar (S f) a = flat_map (flatten ka ar f) cs.
Proof.
  intros ka ar f a ss cs H. simpl. rewrite H.
  destruct cs as [ | c r ]; reflexivity.
Qed.

Lemma spans_of_leaf :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a : nat) (ix : Index ka),
    nth_error ar a = Some (leaf_of ka ix) -> spans ka ar fuel a = true.
Proof.
  intros ka ar fuel a ix H. destruct fuel; simpl; rewrite H; reflexivity.
Qed.

Lemma spans_of_branch :
  forall (ka : KeyAlgebra) (ar : Arena ka) (f a : nat) (ss : list (Key ka))
         (cs : list nat),
    nth_error ar a = Some (branch_of ka ss cs) ->
    all_of (spans ka ar f) cs = true -> spans ka ar (S f) a = true.
Proof.
  intros ka ar f a ss cs H Hc. simpl. rewrite H.
  destruct cs as [ | c r ]; [ reflexivity | exact Hc ].
Qed.

(* =========================================================================
   The published results span, which is what lets the next operation trust
   them and what carries the frame from one arena to the next.
   ========================================================================= *)

Lemma publish_leaf_spans :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (ar' : Arena ka) (a : nat) (sp : option (prod (Key ka) nat))
         (fuel : nat),
    publish_leaf ka g ar ix = Some (pair ar' (pair a sp)) ->
    spans ka ar' fuel a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> spans ka ar' fuel r = true).
Proof.
  intros ka g ar ix ar' a sp fuel H. unfold publish_leaf in H.
  destruct (Nat.leb (length ix) (fan g)).
  - destruct (alloc ka g ar (leaf_of ka ix)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2 H3. split.
    + rewrite <- H1. rewrite <- H2.
      exact (spans_of_leaf ka ar1 fuel a0 ix
               (alloc_node ka g ar (leaf_of ka ix) a0 ar1 E1)).
    + intros s r Hc. rewrite <- H3 in Hc. discriminate Hc.
  - destruct (head_key ka (drop (halve (length ix)) ix)) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar (leaf_of ka (take (halve (length ix)) ix)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1 (leaf_of ka (drop (halve (length ix)) ix)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2 H3. split.
    + rewrite <- H1. rewrite <- H2.
      apply (spans_of_leaf ka ar2 fuel al (take (halve (length ix)) ix)).
      apply (appended_node ka ar1 ar2 al).
      * exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2)).
      * exact (alloc_node ka g ar _ al ar1 E1).
    + intros s r Hc. rewrite <- H3 in Hc. injection Hc as Hc1 Hc2.
      rewrite <- H1. rewrite <- Hc2.
      exact (spans_of_leaf ka ar2 fuel ap (drop (halve (length ix)) ix)
               (alloc_node ka g ar1 _ ap ar2 E2)).
Qed.

Lemma publish_branch_spans :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (ar' : Arena ka) (a : nat)
         (sp : option (prod (Key ka) nat)),
    all_of (spans ka ar f) cs = true ->
    publish_branch ka g ar ss cs = Some (pair ar' (pair a sp)) ->
    spans ka ar' (S f) a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> spans ka ar' (S f) r = true).
Proof.
  intros ka g f ar ss cs ar' a sp Hcs H. unfold publish_branch in H.
  destruct (Nat.leb (length cs) (fan g)).
  - destruct (alloc ka g ar (branch_of ka ss cs)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2 H3.
    destruct (alloc_appended ka g ar (branch_of ka ss cs) a0 ar1 E1)
      as [ [ ext He ] _ ]. split.
    + rewrite <- H1. rewrite <- H2.
      apply (spans_of_branch ka ar1 f a0 ss cs
               (alloc_node ka g ar (branch_of ka ss cs) a0 ar1 E1)).
      rewrite He. apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
        [ intros x Hx; exact (spans_frame ka f ar ext x Hx) | exact Hcs ].
    + intros s r Hc. rewrite <- H3 in Hc. discriminate Hc.
  - destruct (nth_error ss (Nat.pred (halve (length cs)))) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar
                (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                              (take (halve (length cs)) cs)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1
                (branch_of ka (drop (halve (length cs)) ss)
                              (drop (halve (length cs)) cs)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2 H3.
    destruct (alloc_appended ka g ar _ al ar1 E1) as [ Hap1 _ ].
    destruct (alloc_appended ka g ar1 _ ap ar2 E2) as [ Hap2 _ ].
    assert (Hall : all_of (spans ka ar2 f) cs = true).
    { destruct (appended_trans ka ar ar1 ar2 Hap1 Hap2) as [ ext He ].
      rewrite He.
      apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
        [ intros x Hx; exact (spans_frame ka f ar ext x Hx) | exact Hcs ]. }
    split.
    + rewrite <- H1. rewrite <- H2.
      apply (spans_of_branch ka ar2 f al
               (take (Nat.pred (halve (length cs))) ss)
               (take (halve (length cs)) cs)).
      * apply (appended_node ka ar1 ar2 al); [ exact Hap2 | ].
        exact (alloc_node ka g ar _ al ar1 E1).
      * exact (all_of_take nat (spans ka ar2 f) (halve (length cs)) cs Hall).
    + intros s r Hc. rewrite <- H3 in Hc. injection Hc as Hc1 Hc2.
      rewrite <- H1. rewrite <- Hc2.
      apply (spans_of_branch ka ar2 f ap (drop (halve (length cs)) ss)
               (drop (halve (length cs)) cs)).
      * exact (alloc_node ka g ar1 _ ap ar2 E2).
      * exact (all_of_drop nat (spans ka ar2 f) (halve (length cs)) cs Hall).
Qed.

Lemma splice_spans :
  forall (ka : KeyAlgebra) (f : nat) (ar1 : Arena ka) (j a : nat)
         (sp : option (prod (Key ka) nat)) (ss : list (Key ka))
         (cs : list nat) (ss' : list (Key ka)) (cs' : list nat),
    all_of (spans ka ar1 f) cs = true ->
    spans ka ar1 f a = true ->
    (forall (s r : _), sp = Some (pair s r) -> spans ka ar1 f r = true) ->
    splice ka j a sp ss cs = pair ss' cs' ->
    all_of (spans ka ar1 f) cs' = true.
Proof.
  intros ka f ar1 j a sp ss cs ss' cs' Hcs Ha Hr Hsp.
  destruct sp as [ [ s r ] | ]; simpl in Hsp; injection Hsp as H1 H2;
    rewrite <- H2; rewrite all_of_app; apply andb_true_iff; split;
    try exact (all_of_take nat (spans ka ar1 f) j cs Hcs); simpl; rewrite Ha.
  - rewrite (Hr s r eq_refl).
    exact (all_of_drop nat (spans ka ar1 f) (S j) cs Hcs).
  - exact (all_of_drop nat (spans ka ar1 f) (S j) cs Hcs).
Qed.

(*| discharges: R-10-003 |*)
Lemma an_insert_publishes_spanning_nodes :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (b : nat) (k : Key ka) (v : nat) (ar' : Arena ka) (a : nat)
         (sp : option (prod (Key ka) nat)),
    spans ka ar fuel b = true ->
    insert ka g ar fuel b k v = Some (pair ar' (pair a sp)) ->
    spans ka ar' fuel a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> spans ka ar' fuel r = true).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar b k v ar' a sp Hs H; simpl in Hs, H;
    destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_spans ka g ar _ ar' a sp 0 H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_spans ka g ar _ ar' a sp (S f) H).
    + destruct (nth_error (cons c cs) (route ka k (en_seps nd)))
        as [ x | ] eqn:Ex; [ | discriminate H ].
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a0 sp0 ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a0 sp0 (en_seps nd)
                       (cons c cs)) as [ ss' cs' ] eqn:Esp.
      assert (Hx : spans ka ar f x = true)
        by exact (all_of_elim (spans ka ar f) (cons c cs) x Hs
                    (nth_error_mem (cons c cs) (route ka k (en_seps nd)) x Ex)).
      destruct (IH ar x k v ar1 a0 sp0 Hx E1) as [ Ha0 Hr0 ].
      destruct (an_insert_only_appends ka g f ar x k v ar1 (pair a0 sp0) E1)
        as [ ext He ].
      assert (Hkids : all_of (spans ka ar1 f) (cons c cs) = true).
      { rewrite He.
        apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
          [ intros y Hy; exact (spans_frame ka f ar ext y Hy) | exact Hs ]. }
      apply (publish_branch_spans ka g f ar1 ss' cs' ar' a sp); [ | exact H ].
      exact (splice_spans ka f ar1 (route ka k (en_seps nd)) a0 sp0
               (en_seps nd) (cons c cs) ss' cs' Hkids Ha0 Hr0 Esp).
Qed.

(* =========================================================================
   What a published result represents. A leaf's two halves concatenate to the
   entry list they were cut from, and a branch's two halves concatenate to
   the children it was cut from, so a split changes no map.
   ========================================================================= *)

Lemma flat_map_cons :
  forall (A B : Type) (f : A -> list B) (x : A) (l : list A),
    flat_map f (cons x l) = app (f x) (flat_map f l).
Proof. reflexivity. Qed.

Lemma flatten_grown_one :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a : nat),
    flatten_grown ka ar fuel (pair a None) = flatten ka ar fuel a.
Proof. reflexivity. Qed.

Lemma flatten_grown_two :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a r : nat) (s : Key ka),
    flatten_grown ka ar fuel (pair a (Some (pair s r)))
      = app (flatten ka ar fuel a) (flatten ka ar fuel r).
Proof. reflexivity. Qed.

Lemma publish_leaf_flattens :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (ar' : Arena ka) (gr : Grown ka) (fuel : nat),
    publish_leaf ka g ar ix = Some (pair ar' gr) ->
    flatten_grown ka ar' fuel gr = ix.
Proof.
  intros ka g ar ix ar' gr fuel H. unfold publish_leaf in H.
  destruct (Nat.leb (length ix) (fan g)).
  - destruct (alloc ka g ar (leaf_of ka ix)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1. rewrite <- H2.
    rewrite flatten_grown_one.
    exact (flatten_of_leaf ka ar1 fuel a0 ix
             (alloc_node ka g ar (leaf_of ka ix) a0 ar1 E1)).
  - destruct (head_key ka (drop (halve (length ix)) ix)) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar (leaf_of ka (take (halve (length ix)) ix)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1 (leaf_of ka (drop (halve (length ix)) ix)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1. rewrite <- H2.
    rewrite flatten_grown_two.
    assert (Hl : nth_error ar2 al
                 = Some (leaf_of ka (take (halve (length ix)) ix))).
    { apply (appended_node ka ar1 ar2 al);
        [ exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))
        | exact (alloc_node ka g ar _ al ar1 E1) ]. }
    assert (Hr : nth_error ar2 ap
                 = Some (leaf_of ka (drop (halve (length ix)) ix)))
      by exact (alloc_node ka g ar1 _ ap ar2 E2).
    rewrite (flatten_of_leaf ka ar2 fuel al _ Hl).
    rewrite (flatten_of_leaf ka ar2 fuel ap _ Hr).
    exact (app_of_take_and_drop (prod (Key ka) nat) (halve (length ix)) ix).
Qed.

Lemma publish_branch_flattens :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (ar' : Arena ka) (gr : Grown ka),
    all_of (spans ka ar f) cs = true ->
    publish_branch ka g ar ss cs = Some (pair ar' gr) ->
    flatten_grown ka ar' (S f) gr = flat_map (flatten ka ar f) cs.
Proof.
  intros ka g f ar ss cs ar' gr Hcs H. unfold publish_branch in H.
  destruct (Nat.leb (length cs) (fan g)).
  - destruct (alloc ka g ar (branch_of ka ss cs)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1. rewrite <- H2.
    rewrite flatten_grown_one.
    rewrite (flatten_of_branch ka ar1 f a0 ss cs
               (alloc_node ka g ar (branch_of ka ss cs) a0 ar1 E1)).
    destruct (alloc_appended ka g ar (branch_of ka ss cs) a0 ar1 E1)
      as [ [ ext He ] _ ].
    rewrite He.
    exact (flat_map_agree nat (prod (Key ka) nat)
             (flatten ka (app ar ext) f) (flatten ka ar f)
             (spans ka ar f) cs Hcs (fun x Hx => flatten_frame ka f ar ext x Hx)).
  - destruct (nth_error ss (Nat.pred (halve (length cs)))) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar
                (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                              (take (halve (length cs)) cs)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1
                (branch_of ka (drop (halve (length cs)) ss)
                              (drop (halve (length cs)) cs)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1. rewrite <- H2.
    rewrite flatten_grown_two.
    assert (Hl : nth_error ar2 al
                 = Some (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                                      (take (halve (length cs)) cs))).
    { apply (appended_node ka ar1 ar2 al);
        [ exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))
        | exact (alloc_node ka g ar _ al ar1 E1) ]. }
    assert (Hr : nth_error ar2 ap
                 = Some (branch_of ka (drop (halve (length cs)) ss)
                                      (drop (halve (length cs)) cs)))
      by exact (alloc_node ka g ar1 _ ap ar2 E2).
    rewrite (flatten_of_branch ka ar2 f al _ _ Hl).
    rewrite (flatten_of_branch ka ar2 f ap _ _ Hr).
    destruct (appended_trans ka ar ar1 ar2
                (proj1 (alloc_appended ka g ar _ al ar1 E1))
                (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))) as [ ext He ].
    rewrite He.
    rewrite (flat_map_agree nat (prod (Key ka) nat)
               (flatten ka (app ar ext) f) (flatten ka ar f) (spans ka ar f)
               (take (halve (length cs)) cs)
               (all_of_take nat (spans ka ar f) (halve (length cs)) cs Hcs)
               (fun x Hx => flatten_frame ka f ar ext x Hx)).
    rewrite (flat_map_agree nat (prod (Key ka) nat)
               (flatten ka (app ar ext) f) (flatten ka ar f) (spans ka ar f)
               (drop (halve (length cs)) cs)
               (all_of_drop nat (spans ka ar f) (halve (length cs)) cs Hcs)
               (fun x Hx => flatten_frame ka f ar ext x Hx)).
    rewrite <- flat_map_app.
    rewrite (app_of_take_and_drop nat (halve (length cs)) cs). reflexivity.
Qed.

(* Replacing a routed child changes only its part of the flattened map.
   The sibling subtrees on both sides still read from the original arena. *)
Lemma publish_spliced_branch_flattens :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar ar1 : Arena ka)
         (ss : list (Key ka)) (P Q : list nat) (x a : nat)
         (sp : option (prod (Key ka) nat)) (ar' : Arena ka) (gr : Grown ka),
    all_of (spans ka ar f) (P ++ x :: Q) = true ->
    appended ka ar ar1 ->
    spans ka ar1 f a = true ->
    (forall s r, sp = Some (pair s r) -> spans ka ar1 f r = true) ->
    (let '(ss', cs') := splice ka (length P) a sp ss (P ++ x :: Q) in
     publish_branch ka g ar1 ss' cs') = Some (pair ar' gr) ->
    flatten_grown ka ar' (S f) gr =
      flat_map (flatten ka ar f) P ++ flatten_grown ka ar1 f (pair a sp)
      ++ flat_map (flatten ka ar f) Q.
Proof.
  intros ka g f ar ar1 ss P Q x a sp ar' gr Hkids [ ext He ] Ha Hr H.
  destruct (splice ka (length P) a sp ss (P ++ x :: Q)) as [ ss' cs' ] eqn:Esp.
  assert (Hkids1 : all_of (spans ka ar1 f) (P ++ x :: Q) = true).
  { rewrite He. apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
      [ intros y Hy; exact (spans_frame ka f ar ext y Hy) | exact Hkids ]. }
  rewrite (publish_branch_flattens ka g f ar1 ss' cs' ar' gr
             (splice_spans ka f ar1 (length P) a sp ss _ ss' cs' Hkids1 Ha Hr Esp) H).
  assert (Hframe : forall ys, all_of (spans ka ar f) ys = true ->
            flat_map (flatten ka ar1 f) ys = flat_map (flatten ka ar f) ys).
  { intros ys Hy. rewrite He. exact (flat_map_agree nat (prod (Key ka) nat)
      (flatten ka (app ar ext) f) (flatten ka ar f) (spans ka ar f) ys Hy
      (fun y Hspan => flatten_frame ka f ar ext y Hspan)). }
  rewrite all_of_app in Hkids. apply andb_true_iff in Hkids as [ HP HQ ].
  simpl in HQ. apply andb_true_iff in HQ as [ _ HQ ].
  destruct sp as [ [ s r ] | ]; unfold splice in Esp;
    rewrite (take_app_exact nat P (x :: Q) (length P) eq_refl),
      (drop_after nat P Q x (length P) eq_refl) in Esp;
    injection Esp as _ E; rewrite <- E, flat_map_app, flat_map_cons, (Hframe P HP).
  - rewrite flat_map_cons, (Hframe Q HQ), flatten_grown_two, app_assoc_of. reflexivity.
  - rewrite (Hframe Q HQ). reflexivity.
Qed.

(* S2 (R-10-003, the B+ arm of R-10-004): insertion implements logical-map
   insertion, including replacement and splits. The input must be admitted;
   insert does not check it. This is separate from R-10-036's checkpoint
   transaction. *)

(*| discharges: R-10-003 |*)
Theorem an_insert_represents_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    insert ka g ar fuel b k v = Some (pair ar' gr) ->
    flatten_grown ka ar' fuel gr = ins ka k v (flatten ka ar fuel b).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar lo hi b k v ar' gr Hadm Hw H;
    simpl in Hadm, H |- *;
    destruct (nth_error ar b) as [ nd | ]; try discriminate H;
    apply andb_true_iff in Hadm as [ _ Hadm ].
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_flattens ka g ar _ ar' gr 0 H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_flattens ka g ar _ ar' gr (S f) H).
    + apply andb_true_iff in Hadm as [ Hrise Hchain ].
      destruct (chain_splits ka g f ar (en_seps nd) (cons c cs) lo hi k
                  Hrise Hchain Hw)
        as [ P [ Q [ x [ lo' [ hi' [ Hcat [ Hlen
             [ Hadm' [ Hw' [ Hbelow Habove ] ] ] ] ] ] ] ] ] ].
      assert (Hkids : all_of (spans ka ar f) (cons c cs) = true)
        by exact (chain_all ka (admitted ka g ar f) (spans ka ar f)
                    (en_seps nd) (cons c cs) lo hi
                    (fun l h y Hy => admitted_spans ka g f ar l h y Hy) Hchain).
      rewrite Hcat in Hkids, H |- *. rewrite <- Hlen, nth_error_app_mid in H.
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a sp ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (an_insert_publishes_spanning_nodes ka g f ar x k v ar1 a sp
                  (admitted_spans ka g f ar lo' hi' x Hadm') E1) as [ Ha Hr ].
      rewrite (publish_spliced_branch_flattens ka g f ar ar1 (en_seps nd) P Q x a sp
                 ar' gr Hkids (an_insert_only_appends ka g f ar x k v ar1 _ E1) Ha Hr H).
      rewrite flat_map_app, flat_map_cons.
      rewrite (ins_into_right ka k v _ _ Hbelow), (ins_into_left ka k v _ _ Habove).
      rewrite (IH ar lo' hi' x k v ar1 (pair a sp) Hadm' Hw' E1). reflexivity.
Qed.

(* insert_checked rechecks structural and ordering admission on output and
   rejects failures. Completeness is proved below for well_formed inputs;
   the computed counterexample shows admitted alone is insufficient. *)

Lemma lookup_grown_one :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a : nat) (k : Key ka),
    lookup_grown ka ar fuel (pair a None) k = lookup ka ar fuel a k.
Proof. reflexivity. Qed.

Lemma lookup_grown_two :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel a r : nat) (s k : Key ka),
    lookup_grown ka ar fuel (pair a (Some (pair s r))) k
      = if key_leb ka s k then lookup ka ar fuel r k else lookup ka ar fuel a k.
Proof. reflexivity. Qed.

Theorem a_checked_insert_publishes_an_admitted_result :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka),
    insert_checked ka g ar fuel lo hi b k v = Some (pair ar' gr) ->
    arena_ok ka g ar' = true
    /\ admitted_grown ka g ar' fuel lo hi gr = true
    /\ insert ka g ar fuel b k v = Some (pair ar' gr).
Proof.
  intros ka g fuel ar lo hi b k v ar' gr H. unfold insert_checked in H.
  destruct (insert ka g ar fuel b k v) as [ [ ar1 gr1 ] | ];
    [ | discriminate H ].
  destruct (andb (arena_ok ka g ar1) (admitted_grown ka g ar1 fuel lo hi gr1))
    eqn:E2; [ | discriminate H ].
  injection H as H1 H2. apply andb_true_iff in E2 as [ EA EB ].
  rewrite <- H1. rewrite <- H2.
  split; [ exact EA | split; [ exact EB | reflexivity ] ].
Qed.

Lemma look_grown_agrees :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (gr : Grown ka) (q : Key ka),
    admitted_grown ka g ar fuel lo hi gr = true ->
    within ka lo hi q = true ->
    lookup_grown ka ar fuel gr q = look ka q (flatten_grown ka ar fuel gr).
Proof.
  intros ka g fuel ar lo hi gr q H Hq. destruct gr as [ a [ [ s r ] | ] ].
  - simpl in H. apply andb_true_iff in H as [ Hs H ].
    apply andb_true_iff in H as [ Ha Hr ].
    rewrite lookup_grown_two. rewrite flatten_grown_two. rewrite look_app.
    destruct (key_leb ka s q) eqn:Ek.
    + assert (HqR : within ka (Some s) hi q = true).
      { unfold within in Hq |- *. apply andb_true_iff in Hq as [ _ Hb ].
        apply andb_true_iff. split; [ exact Ek | exact Hb ]. }
      rewrite (look_none_below ka q (flatten ka ar fuel a)
                 (bounds_give_keys_below ka lo s q (flatten ka ar fuel a)
                    (admitted_bounds ka g fuel ar lo (Some s) a Ha) Ek)).
      exact (lookup_answers_the_logical_map ka g fuel ar (Some s) hi r q Hr HqR).
    + assert (Hlt : key_lt ka q s = true) by exact (key_not_leb_lt ka s q Ek).
      assert (HqL : within ka lo (Some s) q = true).
      { unfold within in Hq |- *. apply andb_true_iff in Hq as [ Hb _ ].
        apply andb_true_iff. split; [ exact Hb | exact Hlt ]. }
      rewrite (look_none_above ka q (flatten ka ar fuel r)
                 (bounds_give_keys_above ka hi s q (flatten ka ar fuel r)
                    (admitted_bounds ka g fuel ar (Some s) hi r Hr) Hlt)).
      rewrite (lookup_answers_the_logical_map ka g fuel ar lo (Some s) a q Ha HqL).
      destruct (look ka q (flatten ka ar fuel a)); reflexivity.
  - simpl in H. rewrite lookup_grown_one. rewrite flatten_grown_one.
    exact (lookup_answers_the_logical_map ka g fuel ar lo hi a q H Hq).
Qed.

(* S3, which states R-10-003's index for the B+ arm R-10-004 names and no
   part of R-10-036's checkpoint transaction: end to end, a checked insert
   answers at every key what the logical map's insert answers. *)
(*| discharges: R-10-003 |*)
Theorem a_checked_insert_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka) (q : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    within ka lo hi q = true ->
    insert_checked ka g ar fuel lo hi b k v = Some (pair ar' gr) ->
    lookup_grown ka ar' fuel gr q
      = look ka q (ins ka k v (flatten ka ar fuel b)).
Proof.
  intros ka g fuel ar lo hi b k v ar' gr q Hadm Hk Hq H.
  destruct (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi b
              k v ar' gr H) as [ _ [ Hag Hins ] ].
  rewrite (look_grown_agrees ka g fuel ar' lo hi gr q Hag Hq).
  f_equal.
  exact (an_insert_represents_the_logical_map ka g fuel ar lo hi b k v ar' gr
           Hadm Hk Hins).
Qed.

(* =========================================================================
   The root, where a split publishes a new root one level deeper and the
   height that walk needs comes back with the result.
   ========================================================================= *)

(* A checked child result already determines the new root's map. The
   extra allocation on a split adds one level without changing that map. *)
Lemma checked_root_answers_the_grown_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar1 : Arena ka)
         (lo hi : Bound ka) (gr : Grown ka) (ar2 : Arena ka)
         (root height : nat) (q : Key ka),
    admitted_grown ka g ar1 fuel lo hi gr = true ->
    within ka lo hi q = true ->
    (match gr with
     | pair a None => Some (pair ar1 (pair a fuel))
     | pair a (Some (pair s r)) =>
         match alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))) with
         | None => None
         | Some (pair nr ar3) =>
             if andb (arena_ok ka g ar3) (admitted ka g ar3 (S fuel) lo hi nr)
             then Some (pair ar3 (pair nr (S fuel))) else None
         end
     end) = Some (pair ar2 (pair root height)) ->
    admitted ka g ar2 height lo hi root = true
    /\ flatten ka ar2 height root = flatten_grown ka ar1 fuel gr
    /\ lookup ka ar2 height root q = look ka q (flatten_grown ka ar1 fuel gr).
Proof.
  intros ka g fuel ar1 lo hi gr ar2 root height q Hag Hq H.
  assert (Hroot : admitted ka g ar2 height lo hi root = true
                  /\ flatten ka ar2 height root = flatten_grown ka ar1 fuel gr).
  { destruct gr as [ a [ [ s r ] | ] ].
    - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
        as [ [ nr ar3 ] | ] eqn:E; [ | discriminate H ].
      destruct (andb (arena_ok ka g ar3)
                     (admitted ka g ar3 (S fuel) lo hi nr)) eqn:Hadm;
        [ | discriminate H ].
      injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
      apply andb_true_iff in Hadm as [ _ Hadm ]. split; [ exact Hadm | ].
      simpl in Hag. apply andb_true_iff in Hag as [ _ Hag ].
      apply andb_true_iff in Hag as [ Ha Hr ].
      destruct (alloc_appended ka g ar1 _ nr ar3 E) as [ [ ext He ] _ ].
      rewrite (flatten_of_branch ka ar3 fuel nr (cons s nil) (cons a (cons r nil))
                 (alloc_node ka g ar1 _ nr ar3 E)).
      rewrite flat_map_cons, flat_map_cons. simpl. rewrite app_nil_r, He.
      rewrite (flatten_frame ka fuel ar1 ext a
                 (admitted_spans ka g fuel ar1 lo (Some s) a Ha)).
      rewrite (flatten_frame ka fuel ar1 ext r
                 (admitted_spans ka g fuel ar1 (Some s) hi r Hr)). reflexivity.
    - injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
      split; [ exact Hag | reflexivity ]. }
  destruct Hroot as [ Hadm Hflat ]. split; [ exact Hadm | split; [ exact Hflat | ] ].
  rewrite (lookup_answers_the_logical_map ka g height ar2 lo hi root q Hadm Hq).
  rewrite Hflat. reflexivity.
Qed.

(*| discharges: R-10-003, R-10-010 |*)
Theorem a_checked_root_insert_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar2 : Arena ka) (root height : nat) (q : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    within ka lo hi q = true ->
    insert_root ka g ar fuel lo hi b k v = Some (pair ar2 (pair root height)) ->
    admitted ka g ar2 height lo hi root = true
    /\ flatten ka ar2 height root = ins ka k v (flatten ka ar fuel b)
    /\ lookup ka ar2 height root q
       = look ka q (ins ka k v (flatten ka ar fuel b)).
Proof.
  intros ka g fuel ar lo hi b k v ar2 root height q Hadm Hk Hq H.
  unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 gr ] | ] eqn:E; [ | discriminate H ].
  destruct (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi b
              k v ar1 gr E) as [ _ [ Hag Hedit ] ].
  rewrite <- (an_insert_represents_the_logical_map ka g fuel ar lo hi b k v ar1 gr
                Hadm Hk Hedit).
  exact (checked_root_answers_the_grown_map ka g fuel ar1 lo hi gr ar2 root height q
           Hag Hq H).
Qed.

(* Occupancy and equal leaf depth are separate properties.
   node_fits_everywhere checks node capacities and separator/child counts
   and is part of admitted; it does not constrain leaf depth. The skew
   witness is admitted and satisfies occupancy, but its leaf depths differ.

   at_depth checks a stated leaf depth; leaves_share_one_depth searches
   bounded depths. Insertion preserves a shared leaf depth, except that a
   root split increases it by one. insert_root assumes this property in its
   preservation theorem; insert_gate additionally checks it on output. *)

Fixpoint node_fits_everywhere (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                              (fuel b : nat) : bool :=
  match nth_error ar b with
  | None => false
  | Some nd =>
      andb (node_fits ka g nd)
        (match en_kids nd with
         | nil => true
         | cons c cs =>
             match fuel with
             | 0 => false
             | S f => all_of (node_fits_everywhere ka g ar f) (cons c cs)
             end
         end)
  end.

(*| discharges: R-10-003 |*)
Theorem an_admitted_tree_fits_everywhere :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat),
    admitted ka g ar fuel lo hi b = true ->
    node_fits_everywhere ka g ar fuel b = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b H;
    simpl in H |- *; destruct (nth_error ar b) as [ nd | ];
    try discriminate H; apply andb_true_iff in H as [ Hf H ];
    apply andb_true_iff; split; try exact Hf.
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | ].
    apply andb_true_iff in H as [ _ H ].
    exact (chain_all ka (admitted ka g ar f)
             (node_fits_everywhere ka g ar f) (en_seps nd)
             (cons c cs) lo hi (fun l h y Hy => IH ar l h y Hy) H).
Qed.

(* Equal leaf depth at a stated depth: a node is at depth zero exactly when it
   is a leaf, and at depth `S e` exactly when it names children and every one
   of them is at depth `e`. A leaf that sits higher than its siblings is
   refused at every depth, which is what the skew witness computes. *)
Fixpoint at_depth (ka : KeyAlgebra) (ar : Arena ka) (d b : nat) : bool :=
  match nth_error ar b with
  | None => false
  | Some nd =>
      if en_kids nd is nil then match d with 0 => true | S _ => false end
      else match d with
           | 0 => false
           | S e => all_of (at_depth ka ar e) (en_kids nd)
           end
  end.

(* The same question without naming the depth: is there one, at most `bound`
   levels deep, that every leaf shares. A tree answers at exactly one such
   depth, so the search decides the property rather than approximating it. *)
Fixpoint leaves_share_one_depth (ka : KeyAlgebra) (ar : Arena ka)
                                (bound b : nat) : bool :=
  match bound with
  | 0 => at_depth ka ar 0 b
  | S m => orb (at_depth ka ar (S m) b) (leaves_share_one_depth ka ar m b)
  end.

Lemma leaves_share_one_depth_intro :
  forall (ka : KeyAlgebra) (ar : Arena ka) (bound d b : nat),
    d <= bound -> at_depth ka ar d b = true ->
    leaves_share_one_depth ka ar bound b = true.
Proof.
  intros ka ar bound. induction bound as [ | m IH ]; intros d b Hle Hd;
    cbn [ leaves_share_one_depth ].
  - destruct d as [ | e ]; [ exact Hd | exfalso; lia ].
  - destruct (Nat.eq_dec d (S m)) as [ He | Hne ].
    + rewrite He in Hd. rewrite Hd. reflexivity.
    + assert (Hm : d <= m) by lia.
      rewrite (IH d b Hm Hd). apply orb_true_r.
Qed.

(* Equal leaf depth is the stronger of the two structural walks: a tree whose
   leaves share a depth spans at that depth. The converse fails, which is the
   skew witness. *)
Lemma at_depth_spans :
  forall (ka : KeyAlgebra) (ar : Arena ka) (d b : nat),
    at_depth ka ar d b = true -> spans ka ar d b = true.
Proof.
  intros ka ar d. induction d as [ | e IH ]; intros b H; simpl in H |- *;
    destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ]; [ discriminate H | ].
    apply (all_of_mono nat (at_depth ka ar e) (spans ka ar e));
      [ intros x Hx; exact (IH x Hx) | exact H ].
Qed.

Lemma at_depth_frame :
  forall (ka : KeyAlgebra) (d : nat) (ar ext : Arena ka) (b : nat),
    at_depth ka ar d b = true -> at_depth ka (app ar ext) d b = true.
Proof.
  intros ka d. induction d as [ | e IH ]; intros ar ext b H; simpl in H |- *;
    destruct (nth_error ar b) as [ nd | ] eqn:E; try discriminate H;
    rewrite (nth_error_app_l _ ar ext b nd E).
  - destruct (en_kids nd); [ reflexivity | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ]; [ discriminate H | ].
    apply (all_of_mono nat (at_depth ka ar e) (at_depth ka (app ar ext) e));
      [ intros x Hx; exact (IH ar ext x Hx) | exact H ].
Qed.

Lemma at_depth_of_leaf :
  forall (ka : KeyAlgebra) (ar : Arena ka) (a : nat) (ix : Index ka),
    nth_error ar a = Some (leaf_of ka ix) -> at_depth ka ar 0 a = true.
Proof.
  intros ka ar a ix H. simpl. rewrite H. reflexivity.
Qed.

Lemma at_depth_of_branch :
  forall (ka : KeyAlgebra) (ar : Arena ka) (e a : nat) (ss : list (Key ka))
         (cs : list nat),
    nth_error ar a = Some (branch_of ka ss cs) ->
    cs <> nil ->
    all_of (at_depth ka ar e) cs = true ->
    at_depth ka ar (S e) a = true.
Proof.
  intros ka ar e a ss cs H Hne Hall. simpl. rewrite H. simpl.
  destruct cs as [ | c r ]; [ exfalso; exact (Hne eq_refl) | exact Hall ].
Qed.

(* A split halves a child list, so the two halves must both be non-empty or a
   branch would be published as a leaf and the depth would move under it.
   Those are the two facts the geometry's fanout floor buys. *)
Lemma take_not_nil :
  forall (A : Type) (n : nat) (l : list A),
    0 < n -> l <> nil -> take n l <> nil.
Proof.
  intros A n l Hn Hl. destruct n as [ | m ]; [ exfalso; lia | ].
  destruct l as [ | x r ]; [ exfalso; exact (Hl eq_refl) | ].
  simpl. discriminate.
Qed.

Lemma drop_not_nil :
  forall (A : Type) (n : nat) (l : list A), n < length l -> drop n l <> nil.
Proof.
  intros A n. induction n as [ | m IH ]; intros l H.
  - destruct l as [ | x r ]; [ simpl in H; exfalso; lia | simpl; discriminate ].
  - destruct l as [ | x r ]; [ simpl in H; exfalso; lia | ].
    simpl in H. simpl. apply IH. lia.
Qed.

Lemma splice_not_nil :
  forall (ka : KeyAlgebra) (j a : nat) (sp : option (prod (Key ka) nat))
         (ss : list (Key ka)) (cs : list nat) (ss' : list (Key ka))
         (cs' : list nat),
    splice ka j a sp ss cs = pair ss' cs' -> cs' <> nil.
Proof.
  intros ka j a sp ss cs ss' cs' H.
  destruct sp as [ [ s r ] | ]; simpl in H; injection H as H1 H2;
    rewrite <- H2; destruct (take j cs); simpl; discriminate.
Qed.

Lemma publish_leaf_at_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (ar' : Arena ka) (a : nat) (sp : option (prod (Key ka) nat)),
    publish_leaf ka g ar ix = Some (pair ar' (pair a sp)) ->
    at_depth ka ar' 0 a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> at_depth ka ar' 0 r = true).
Proof.
  intros ka g ar ix ar' a sp H. unfold publish_leaf in H.
  destruct (Nat.leb (length ix) (fan g)).
  - destruct (alloc ka g ar (leaf_of ka ix)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2 H3. split.
    + rewrite <- H1. rewrite <- H2.
      exact (at_depth_of_leaf ka ar1 a0 ix
               (alloc_node ka g ar (leaf_of ka ix) a0 ar1 E1)).
    + intros s r Hc. rewrite <- H3 in Hc. discriminate Hc.
  - destruct (head_key ka (drop (halve (length ix)) ix)) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar (leaf_of ka (take (halve (length ix)) ix)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1 (leaf_of ka (drop (halve (length ix)) ix)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2 H3. split.
    + rewrite <- H1. rewrite <- H2.
      apply (at_depth_of_leaf ka ar2 al (take (halve (length ix)) ix)).
      apply (appended_node ka ar1 ar2 al).
      * exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2)).
      * exact (alloc_node ka g ar _ al ar1 E1).
    + intros s r Hc. rewrite <- H3 in Hc. injection Hc as Hc1 Hc2.
      rewrite <- H1. rewrite <- Hc2.
      exact (at_depth_of_leaf ka ar2 ap (drop (halve (length ix)) ix)
               (alloc_node ka g ar1 _ ap ar2 E2)).
Qed.

Lemma publish_branch_at_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (e : nat) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (ar' : Arena ka) (a : nat)
         (sp : option (prod (Key ka) nat)),
    geometry_ok g = true ->
    cs <> nil ->
    all_of (at_depth ka ar e) cs = true ->
    publish_branch ka g ar ss cs = Some (pair ar' (pair a sp)) ->
    at_depth ka ar' (S e) a = true
    /\ (forall (s r : _), sp = Some (pair s r) ->
          at_depth ka ar' (S e) r = true).
Proof.
  intros ka g e ar ss cs ar' a sp Hg Hne Hcs H. unfold publish_branch in H.
  destruct (Nat.leb (length cs) (fan g)) eqn:Eb.
  - destruct (alloc ka g ar (branch_of ka ss cs)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2 H3.
    destruct (alloc_appended ka g ar (branch_of ka ss cs) a0 ar1 E1)
      as [ [ ext He ] _ ]. split.
    + rewrite <- H1. rewrite <- H2.
      apply (at_depth_of_branch ka ar1 e a0 ss cs
               (alloc_node ka g ar (branch_of ka ss cs) a0 ar1 E1) Hne).
      rewrite He.
      apply (all_of_mono nat (at_depth ka ar e) (at_depth ka (app ar ext) e));
        [ intros x Hx; exact (at_depth_frame ka e ar ext x Hx) | exact Hcs ].
    + intros s r Hc. rewrite <- H3 in Hc. discriminate Hc.
  - assert (Hlen : 1 < length cs).
    { apply Nat.leb_gt in Eb. unfold geometry_ok in Hg.
      apply andb_true_iff in Hg as [ Hf _ ]. apply Nat.leb_le in Hf. lia. }
    destruct (nth_error ss (Nat.pred (halve (length cs)))) as [ s0 | ];
      [ | discriminate H ].
    destruct (alloc ka g ar
                (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                              (take (halve (length cs)) cs)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1
                (branch_of ka (drop (halve (length cs)) ss)
                              (drop (halve (length cs)) cs)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2 H3.
    destruct (alloc_appended ka g ar _ al ar1 E1) as [ Hap1 _ ].
    destruct (alloc_appended ka g ar1 _ ap ar2 E2) as [ Hap2 _ ].
    assert (Hall : all_of (at_depth ka ar2 e) cs = true).
    { destruct (appended_trans ka ar ar1 ar2 Hap1 Hap2) as [ ext He ].
      rewrite He.
      apply (all_of_mono nat (at_depth ka ar e) (at_depth ka (app ar ext) e));
        [ intros x Hx; exact (at_depth_frame ka e ar ext x Hx) | exact Hcs ]. }
    assert (Hpos : 0 < halve (length cs)) by exact (halve_pos (length cs) Hlen).
    assert (Hlt : halve (length cs) < length cs) by (apply halve_lt; lia).
    split.
    + rewrite <- H1. rewrite <- H2.
      apply (at_depth_of_branch ka ar2 e al
               (take (Nat.pred (halve (length cs))) ss)
               (take (halve (length cs)) cs)).
      * apply (appended_node ka ar1 ar2 al); [ exact Hap2 | ].
        exact (alloc_node ka g ar _ al ar1 E1).
      * apply take_not_nil; [ exact Hpos | exact Hne ].
      * exact (all_of_take nat (at_depth ka ar2 e) (halve (length cs)) cs Hall).
    + intros s r Hc. rewrite <- H3 in Hc. injection Hc as Hc1 Hc2.
      rewrite <- H1. rewrite <- Hc2.
      apply (at_depth_of_branch ka ar2 e ap (drop (halve (length cs)) ss)
               (drop (halve (length cs)) cs)).
      * exact (alloc_node ka g ar1 _ ap ar2 E2).
      * exact (drop_not_nil nat (halve (length cs)) cs Hlt).
      * exact (all_of_drop nat (at_depth ka ar2 e) (halve (length cs)) cs Hall).
Qed.

Lemma splice_at_depth :
  forall (ka : KeyAlgebra) (e : nat) (ar1 : Arena ka) (j a : nat)
         (sp : option (prod (Key ka) nat)) (ss : list (Key ka))
         (cs : list nat) (ss' : list (Key ka)) (cs' : list nat),
    all_of (at_depth ka ar1 e) cs = true ->
    at_depth ka ar1 e a = true ->
    (forall (s r : _), sp = Some (pair s r) -> at_depth ka ar1 e r = true) ->
    splice ka j a sp ss cs = pair ss' cs' ->
    all_of (at_depth ka ar1 e) cs' = true.
Proof.
  intros ka e ar1 j a sp ss cs ss' cs' Hcs Ha Hr Hsp.
  destruct sp as [ [ s r ] | ]; simpl in Hsp; injection Hsp as H1 H2;
    rewrite <- H2; rewrite all_of_app; apply andb_true_iff; split;
    try exact (all_of_take nat (at_depth ka ar1 e) j cs Hcs); simpl; rewrite Ha.
  - rewrite (Hr s r eq_refl).
    exact (all_of_drop nat (at_depth ka ar1 e) (S j) cs Hcs).
  - exact (all_of_drop nat (at_depth ka ar1 e) (S j) cs Hcs).
Qed.

(* The preservation the fail-closed check does not give: an insert into a
   subtree whose leaves share a depth publishes its one or two halves at that
   same depth. The walk bound the caller passes has only to reach that depth.
   ========================================================================= *)
(*| discharges: R-10-003 |*)
Theorem an_insert_keeps_the_leaves_at_one_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (d b : nat) (k : Key ka) (v : nat) (ar' : Arena ka) (a : nat)
         (sp : option (prod (Key ka) nat)),
    geometry_ok g = true ->
    d <= fuel ->
    at_depth ka ar d b = true ->
    insert ka g ar fuel b k v = Some (pair ar' (pair a sp)) ->
    at_depth ka ar' d a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> at_depth ka ar' d r = true).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar d b k v ar' a sp Hg Hle Hd H; simpl in H;
    destruct (nth_error ar b) as [ nd | ] eqn:E; try discriminate H.
  - assert (Hd0 : d = 0) by lia. subst d.
    destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_at_depth ka g ar _ ar' a sp H).
  - destruct d as [ | e ]; simpl in Hd; rewrite E in Hd.
    + destruct (en_kids nd) as [ | c cs ]; [ | discriminate Hd ].
      exact (publish_leaf_at_depth ka g ar _ ar' a sp H).
    + destruct (en_kids nd) as [ | c cs ]; [ discriminate Hd | ].
      destruct (nth_error (cons c cs) (route ka k (en_seps nd)))
        as [ x | ] eqn:Ex; [ | discriminate H ].
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a0 sp0 ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a0 sp0 (en_seps nd)
                       (cons c cs)) as [ ss' cs' ] eqn:Esp.
      assert (Hx : at_depth ka ar e x = true)
        by exact (all_of_elim (at_depth ka ar e) (cons c cs) x Hd
                    (nth_error_mem (cons c cs) (route ka k (en_seps nd)) x Ex)).
      assert (Hef : e <= f) by lia.
      destruct (IH ar e x k v ar1 a0 sp0 Hg Hef Hx E1) as [ Ha0 Hr0 ].
      destruct (an_insert_only_appends ka g f ar x k v ar1 (pair a0 sp0) E1)
        as [ ext He ].
      assert (Hkids : all_of (at_depth ka ar1 e) (cons c cs) = true).
      { rewrite He.
        apply (all_of_mono nat (at_depth ka ar e) (at_depth ka (app ar ext) e));
          [ intros y Hy; exact (at_depth_frame ka e ar ext y Hy) | exact Hd ]. }
      apply (publish_branch_at_depth ka g e ar1 ss' cs' ar' a sp Hg);
        [ | | exact H ].
      * exact (splice_not_nil ka (route ka k (en_seps nd)) a0 sp0 (en_seps nd)
                 (cons c cs) ss' cs' Esp).
      * exact (splice_at_depth ka e ar1 (route ka k (en_seps nd)) a0 sp0
                 (en_seps nd) (cons c cs) ss' cs' Hkids Ha0 Hr0 Esp).
Qed.

(*| discharges: R-10-003 |*)
Lemma a_checked_insert_keeps_the_leaves_at_one_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (d b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (a : nat) (sp : option (prod (Key ka) nat)),
    geometry_ok g = true ->
    d <= fuel ->
    at_depth ka ar d b = true ->
    insert_checked ka g ar fuel lo hi b k v = Some (pair ar' (pair a sp)) ->
    at_depth ka ar' d a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> at_depth ka ar' d r = true).
Proof.
  intros ka g fuel ar lo hi d b k v ar' a sp Hg Hle Hd H.
  unfold insert_checked in H.
  destruct (insert ka g ar fuel b k v) as [ [ ar1 [ a1 sp1 ] ] | ] eqn:E1;
    [ | discriminate H ].
  destruct (andb (arena_ok ka g ar1)
                 (admitted_grown ka g ar1 fuel lo hi (pair a1 sp1)));
    [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1. rewrite <- H2. rewrite <- H3.
  exact (an_insert_keeps_the_leaves_at_one_depth ka g fuel ar d b k v ar1 a1 sp1
           Hg Hle Hd E1).
Qed.

(* The root, which is the one place a B+ tree's height moves: a checked root
   insert answers at the depth its input had, or at exactly one more where the
   root itself split. Both answers keep every leaf at one depth. *)
(*| discharges: R-10-003, R-10-010 |*)
Theorem a_root_insert_keeps_the_leaves_at_one_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (d b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    geometry_ok g = true ->
    d <= fuel ->
    at_depth ka ar d b = true ->
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    (at_depth ka ar' d nr = true /\ h = fuel)
    \/ (at_depth ka ar' (S d) nr = true /\ h = S fuel).
Proof.
  intros ka g fuel ar lo hi d b k v ar' nr h Hg Hle Hd H.
  unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 [ a sp ] ] | ] eqn:E1; [ | discriminate H ].
  destruct (a_checked_insert_keeps_the_leaves_at_one_depth ka g fuel ar lo hi d
              b k v ar1 a sp Hg Hle Hd E1) as [ Ha Hr ].
  destruct sp as [ [ s r ] | ].
  - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
      as [ [ nr0 ar2 ] | ] eqn:E2; [ | discriminate H ].
    destruct (andb (arena_ok ka g ar2)
                   (admitted ka g ar2 (S fuel) lo hi nr0)); [ | discriminate H ].
    injection H as H1 H2 H3. right. split; [ | congruence ].
    rewrite <- H1. rewrite <- H2.
    destruct (alloc_appended ka g ar1 _ nr0 ar2 E2) as [ [ ext He ] _ ].
    apply (at_depth_of_branch ka ar2 d nr0 (cons s nil)
             (cons a (cons r nil))).
    + exact (alloc_node ka g ar1 _ nr0 ar2 E2).
    + discriminate.
    + rewrite He. simpl.
      rewrite (at_depth_frame ka d ar1 ext a Ha).
      rewrite (at_depth_frame ka d ar1 ext r (Hr s r eq_refl)).
      reflexivity.
  - injection H as H1 H2 H3. left. split; [ | congruence ].
    rewrite <- H1. rewrite <- H2. exact Ha.
Qed.

(*| discharges: R-10-003 |*)
Corollary a_root_insert_keeps_one_leaf_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (d b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    geometry_ok g = true ->
    d <= fuel ->
    at_depth ka ar d b = true ->
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    leaves_share_one_depth ka ar' h nr = true.
Proof.
  intros ka g fuel ar lo hi d b k v ar' nr h Hg Hle Hd H.
  destruct (a_root_insert_keeps_the_leaves_at_one_depth ka g fuel ar lo hi d b k
              v ar' nr h Hg Hle Hd H) as [ [ Ha Hh ] | [ Ha Hh ] ].
  - rewrite Hh. exact (leaves_share_one_depth_intro ka ar' fuel d nr Hle Ha).
  - rewrite Hh.
    apply (leaves_share_one_depth_intro ka ar' (S fuel) (S d) nr);
      [ lia | exact Ha ].
Qed.

(* Completeness requires well_formed inputs, whose separators are strictly
   above preceding bounds. admitted permits equal separators around an
   empty child; splitting between them can produce a half that fails
   admitted, even with ample capacity. an_admitted_input_the_check_refuses
   exhibits this case.

   well_formed implies admitted, holds of an empty leaf root, and is
   preserved by insertion. On these inputs, insert_checked accepts every
   successful write. With valid geometry and a key inside the subtree
   bounds, room for two nodes per level of the walk bound guarantees
   success. This is a sufficient capacity bound, not a measured cost. *)

Definition above_strict (ka : KeyAlgebra) (lo : Bound ka) (k : Key ka) : bool :=
  match lo with None => true | Some l => key_lt ka l k end.

Definition strictly_within (ka : KeyAlgebra) (lo hi : Bound ka) (k : Key ka)
  : bool :=
  andb (above_strict ka lo k) (below ka hi k).

(* The separators of one node, each strictly above the bound before it and
   strictly below the node's upper bound, so no child's range is empty by
   construction of its bounds. *)
Fixpoint rising_strict (ka : KeyAlgebra) (lo : Bound ka) (ss : list (Key ka))
                       (hi : Bound ka) : bool :=
  match ss with
  | nil => true
  | cons s rest =>
      andb (strictly_within ka lo hi s) (rising_strict ka (Some s) rest hi)
  end.

(* The well formed inputs: `admitted` with `rising_strict` in place of
   `rising`, and nothing else changed. *)
Fixpoint well_formed (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                     (fuel : nat) (lo hi : Bound ka) (b : nat) : bool :=
  match nth_error ar b with
  | None => false
  | Some nd =>
      andb (node_fits ka g nd)
        (if en_kids nd is nil
         then andb (sorted ka (en_entries nd))
                   (entries_within ka lo hi (en_entries nd))
         else match fuel with
              | 0 => false
              | S f =>
                  andb (rising_strict ka lo (en_seps nd) hi)
                       (chain ka (well_formed ka g ar f) lo (en_seps nd)
                              (en_kids nd) hi)
              end)
  end.

Definition well_formed_grown (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                             (fuel : nat) (lo hi : Bound ka) (gr : Grown ka)
  : bool :=
  match gr with
  | pair a None => well_formed ka g ar fuel lo hi a
  | pair a (Some (pair s r)) =>
      andb (strictly_within ka lo hi s)
      (andb (well_formed ka g ar fuel lo (Some s) a)
            (well_formed ka g ar fuel (Some s) hi r))
  end.

(* -------------------------------------------------------------------------
   The strict order, from KeyAlgebra's laws alone.
   ------------------------------------------------------------------------- *)

Lemma key_lt_trans :
  forall (ka : KeyAlgebra) (a b c : Key ka),
    key_lt ka a b = true -> key_lt ka b c = true -> key_lt ka a c = true.
Proof.
  intros ka a b c H1 H2.
  exact (key_lt_trans_le ka a b c H1 (key_lt_le ka b c H2)).
Qed.

Lemma key_le_lt_trans :
  forall (ka : KeyAlgebra) (a b c : Key ka),
    key_leb ka a b = true -> key_lt ka b c = true -> key_lt ka a c = true.
Proof.
  intros ka a b c H1 H2. unfold key_lt in H2 |- *.
  apply andb_true_iff in H2 as [ Hbc Hne ]. apply negb_true_iff in Hne.
  apply andb_true_iff. split; [ exact (key_leb_trans ka a b c H1 Hbc) | ].
  apply negb_true_iff. destruct (key_eqb ka a c) eqn:E; [ | reflexivity ].
  rewrite (key_eqb_true ka a c E) in H1.
  rewrite (key_leb_antisym ka b c Hbc H1) in Hne. discriminate Hne.
Qed.

Lemma above_strict_step :
  forall (ka : KeyAlgebra) (lo : Bound ka) (x s : Key ka),
    above_strict ka lo x = true -> key_lt ka x s = true ->
    above_strict ka lo s = true.
Proof.
  intros ka lo x s H1 H2. destruct lo as [ l | ]; [ | reflexivity ].
  exact (key_lt_trans ka l x s H1 H2).
Qed.

Lemma above_strict_of_above :
  forall (ka : KeyAlgebra) (lo : Bound ka) (x s : Key ka),
    above ka lo x = true -> key_lt ka x s = true -> above_strict ka lo s = true.
Proof.
  intros ka lo x s H1 H2. destruct lo as [ l | ]; [ | reflexivity ].
  exact (key_le_lt_trans ka l x s H1 H2).
Qed.

Lemma below_step :
  forall (ka : KeyAlgebra) (hi : Bound ka) (s x : Key ka),
    key_lt ka s x = true -> below ka hi x = true -> below ka hi s = true.
Proof.
  intros ka hi s x H1 H2. destruct hi as [ h | ]; [ | reflexivity ].
  exact (key_lt_trans ka s x h H1 H2).
Qed.

Lemma strictly_within_within :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (k : Key ka),
    strictly_within ka lo hi k = true -> within ka lo hi k = true.
Proof.
  intros ka lo hi k H. unfold strictly_within in H. unfold within.
  apply andb_true_iff in H as [ H1 H2 ]. apply andb_true_iff. split; [ | exact H2 ].
  destruct lo as [ l | ]; [ exact (key_lt_le ka l k H1) | reflexivity ].
Qed.

Lemma rising_strict_rising :
  forall (ka : KeyAlgebra) (ss : list (Key ka)) (lo hi : Bound ka),
    rising_strict ka lo ss hi = true -> rising ka lo ss hi = true.
Proof.
  intros ka ss. induction ss as [ | s rest IH ]; intros lo hi H; [ reflexivity | ].
  cbn [rising_strict] in H. cbn [rising].
  apply andb_true_iff in H as [ H1 H2 ]. apply andb_true_iff.
  split; [ exact (strictly_within_within ka lo hi s H1) |
          exact (IH (Some s) hi H2) ].
Qed.

Lemma a_well_formed_tree_is_admitted :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat),
    well_formed ka g ar fuel lo hi b = true -> admitted ka g ar fuel lo hi b = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b H;
    simpl in H |- *; destruct (nth_error ar b) as [ nd | ]; try discriminate H;
    apply andb_true_iff in H as [ Hf H ]; apply andb_true_iff; split; try exact Hf.
  - destruct (en_kids nd); [ exact H | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ]; [ exact H | ].
    apply andb_true_iff in H as [ Hr Hc ]. apply andb_true_iff. split.
    + exact (rising_strict_rising ka (en_seps nd) lo hi Hr).
    + exact (chain_mono ka (well_formed ka g ar f) (admitted ka g ar f) (en_seps nd)
               (cons c cs) lo hi (fun l h x Hx => IH ar l h x Hx) Hc).
Qed.

Lemma well_formed_grown_admitted :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (gr : Grown ka),
    well_formed_grown ka g ar fuel lo hi gr = true ->
    admitted_grown ka g ar fuel lo hi gr = true.
Proof.
  intros ka g fuel ar lo hi gr H. destruct gr as [ a [ [ s r ] | ] ].
  - cbn [well_formed_grown] in H. cbn [admitted_grown].
    apply andb_true_iff in H as [ Hs H ]. apply andb_true_iff in H as [ Ha Hr ].
    apply andb_true_iff. split; [ exact (strictly_within_within ka lo hi s Hs) | ].
    apply andb_true_iff. split.
    + exact (a_well_formed_tree_is_admitted ka g fuel ar lo (Some s) a Ha).
    + exact (a_well_formed_tree_is_admitted ka g fuel ar (Some s) hi r Hr).
  - exact (a_well_formed_tree_is_admitted ka g fuel ar lo hi a H).
Qed.

Lemma well_formed_frame :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar ext : Arena ka)
         (lo hi : Bound ka) (b : nat),
    well_formed ka g ar fuel lo hi b = true ->
    well_formed ka g (app ar ext) fuel lo hi b = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar ext lo hi b H.
  - read_the_framed_node H ar ext b. exact H.
  - read_the_framed_node H ar ext b.
    apply andb_true_iff in H as [ Hf H ]. apply andb_true_iff. split;
      [ exact Hf | ].
    destruct (en_kids nd) as [ | c cs ]; [ exact H | ].
    apply andb_true_iff in H as [ Hr H ]. apply andb_true_iff. split;
      [ exact Hr | ].
    exact (chain_mono ka (well_formed ka g ar f) (well_formed ka g (app ar ext) f)
             (en_seps nd) (cons c cs) lo hi
             (fun l h x Hx => IH ar ext l h x Hx) H).
Qed.

Lemma well_formed_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar ar' : Arena ka)
         (lo hi : Bound ka) (b : nat),
    appended ka ar ar' ->
    well_formed ka g ar fuel lo hi b = true ->
    well_formed ka g ar' fuel lo hi b = true.
Proof.
  intros ka g fuel ar ar' lo hi b [ ext He ] H. rewrite He.
  exact (well_formed_frame ka g fuel ar ext lo hi b H).
Qed.

Lemma chain_well_formed_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar ar' : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka),
    appended ka ar ar' ->
    chain ka (well_formed ka g ar f) lo ss cs hi = true ->
    chain ka (well_formed ka g ar' f) lo ss cs hi = true.
Proof.
  intros ka g f ar ar' ss cs lo hi Hap H.
  exact (chain_mono ka (well_formed ka g ar f) (well_formed ka g ar' f) ss cs lo hi
           (fun l h x Hx => well_formed_appended ka g f ar ar' l h x Hap Hx) H).
Qed.

(* -------------------------------------------------------------------------
   Lists: lengths, and what a sorted list says about its two halves.
   ------------------------------------------------------------------------- *)

Lemma take_len :
  forall (A : Type) (n : nat) (l : list A), n <= length l -> length (take n l) = n.
Proof.
  intros A n. induction n as [ | m IH ]; intros l H; [ reflexivity | ].
  destruct l as [ | x r ]; [ simpl in H; lia | ].
  simpl in H |- *. rewrite (IH r); [ reflexivity | lia ].
Qed.

Lemma drop_len :
  forall (A : Type) (n : nat) (l : list A), length (drop n l) = length l - n.
Proof.
  intros A n. induction n as [ | m IH ]; intros l; [ simpl; lia | ].
  destruct l as [ | x r ]; [ reflexivity | ]. simpl. exact (IH r).
Qed.

Lemma replace_at_len :
  forall (A : Type) (l : list A) (j : nat) (x : A),
    j < length l -> length (app (take j l) (cons x (drop (S j) l))) = length l.
Proof.
  intros A l j x H. rewrite length_app. cbn [length].
  rewrite (take_len A j l) by lia. rewrite (drop_len A (S j) l). lia.
Qed.

Lemma insert_at_len :
  forall (A : Type) (l : list A) (j : nat) (x : A),
    j <= length l -> length (app (take j l) (cons x (drop j l))) = S (length l).
Proof.
  intros A l j x H. rewrite length_app. cbn [length].
  rewrite (take_len A j l) by lia. rewrite (drop_len A j l). lia.
Qed.

Lemma split_at_len :
  forall (A : Type) (l : list A) (j : nat) (x y : A),
    j < length l ->
    length (app (take j l) (cons x (cons y (drop (S j) l)))) = S (length l).
Proof.
  intros A l j x y H. rewrite length_app. cbn [length].
  rewrite (take_len A j l) by lia. rewrite (drop_len A (S j) l). lia.
Qed.

Lemma nth_error_split_at :
  forall (A : Type) (l : list A) (i : nat) (x : A),
    nth_error l i = Some x -> l = app (take i l) (cons x (drop (S i) l)).
Proof.
  intros A l. induction l as [ | y r IH ]; intros i x H.
  - destruct i; discriminate H.
  - destruct i as [ | j ]; simpl in H.
    + injection H as H. rewrite H. reflexivity.
    + transitivity (cons y (app (take j r) (cons x (drop (S j) r)))).
      * rewrite <- (IH j x H). reflexivity.
      * reflexivity.
Qed.

Lemma nth_error_lt :
  forall (A : Type) (l : list A) (i : nat) (x : A),
    nth_error l i = Some x -> i < length l.
Proof.
  intros A l i x H. apply nth_error_Some. rewrite H. discriminate.
Qed.

Lemma all_of_both :
  forall (A : Type) (p q r : A -> bool) (l : list A),
    (forall x : A, p x = true -> q x = true -> r x = true) ->
    all_of p l = true -> all_of q l = true -> all_of r l = true.
Proof.
  intros A p q r l H. induction l as [ | x t IH ]; intros Hp Hq; [ reflexivity | ].
  cbn [all_of] in Hp, Hq |- *. apply andb_true_iff in Hp as [ Hp1 Hp2 ].
  apply andb_true_iff in Hq as [ Hq1 Hq2 ].
  apply andb_true_iff. split; [ exact (H x Hp1 Hq1) | exact (IH Hp2 Hq2) ].
Qed.

Lemma ge_all_is_keys_above :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    ge_all ka k ix = keys_above ka k ix.
Proof.
  intros ka k ix. unfold keys_above, key_lt.
  induction ix as [ | e r IH ]; [ reflexivity | ].
  cbn [ge_all all_of]. rewrite IH. reflexivity.
Qed.

Lemma sorted_take :
  forall (ka : KeyAlgebra) (n : nat) (ix : Index ka),
    sorted ka ix = true -> sorted ka (take n ix) = true.
Proof.
  intros ka n. induction n as [ | m IH ]; intros ix H; [ reflexivity | ].
  destruct ix as [ | e r ]; [ reflexivity | ].
  cbn [take sorted] in H |- *. apply andb_true_iff in H as [ Hg Hs ].
  apply andb_true_iff. split; [ | exact (IH r Hs) ].
  rewrite ge_all_is_keys_above in Hg |- *. unfold keys_above in Hg |- *.
  exact (all_of_take _ _ m r Hg).
Qed.

Lemma sorted_drop :
  forall (ka : KeyAlgebra) (n : nat) (ix : Index ka),
    sorted ka ix = true -> sorted ka (drop n ix) = true.
Proof.
  intros ka n. induction n as [ | m IH ]; intros ix H; [ exact H | ].
  destruct ix as [ | e r ]; [ reflexivity | ].
  cbn [drop sorted] in H |- *. apply andb_true_iff in H as [ _ Hs ].
  exact (IH r Hs).
Qed.

(* A sorted list cut at any point: every key before the cut is strictly
   below the first key after it. *)
Lemma sorted_cut_below :
  forall (ka : KeyAlgebra) (n : nat) (ix rest : Index ka)
         (e : prod (Key ka) nat),
    sorted ka ix = true -> drop n ix = cons e rest ->
    keys_below ka (fst e) (take n ix) = true.
Proof.
  intros ka n. induction n as [ | m IH ]; intros ix rest e Hs Hd;
    [ reflexivity | ].
  destruct ix as [ | x r ]; [ discriminate Hd | ].
  cbn [sorted drop take] in Hs, Hd |- *. apply andb_true_iff in Hs as [ Hg Hs ].
  unfold keys_below. cbn [all_of]. apply andb_true_iff. split.
  - rewrite ge_all_is_keys_above in Hg. unfold keys_above in Hg.
    pose proof (all_of_drop _ _ m r Hg) as Hdr. rewrite Hd in Hdr.
    cbn [all_of] in Hdr. apply andb_true_iff in Hdr as [ He _ ]. exact He.
  - exact (IH r rest e Hs Hd).
Qed.

Lemma length_ins :
  forall (ka : KeyAlgebra) (k : Key ka) (v : nat) (ix : Index ka),
    length (ins ka k v ix) <= S (length ix).
Proof.
  intros ka k v ix. induction ix as [ | e r IH ]; [ simpl; lia | ].
  cbn [ins]. destruct (key_eqb ka k (fst e)); [ simpl; lia | ].
  destruct (key_leb ka k (fst e)); simpl; simpl in IH; lia.
Qed.

Lemma ins_within :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (k : Key ka) (v : nat)
         (ix : Index ka),
    entries_within ka lo hi ix = true -> within ka lo hi k = true ->
    entries_within ka lo hi (ins ka k v ix) = true.
Proof.
  intros ka lo hi k v ix H Hk. unfold entries_within in *.
  induction ix as [ | e r IH ].
  - cbn [ins all_of fst]. apply andb_true_iff. split; [ exact Hk | reflexivity ].
  - cbn [all_of] in H. apply andb_true_iff in H as [ He Hr ].
    cbn [ins]. destruct (key_eqb ka k (fst e)).
    + cbn [all_of fst]. apply andb_true_iff. split; [ exact Hk | exact Hr ].
    + destruct (key_leb ka k (fst e)).
      * cbn [all_of fst]. apply andb_true_iff. split; [ exact Hk | ].
        apply andb_true_iff. split; [ exact He | exact Hr ].
      * cbn [all_of]. apply andb_true_iff. split; [ exact He | exact (IH Hr) ].
Qed.

Lemma entries_within_cut_hi :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (s : Key ka) (ix : Index ka),
    entries_within ka lo hi ix = true -> keys_below ka s ix = true ->
    entries_within ka lo (Some s) ix = true.
Proof.
  intros ka lo hi s ix H1 H2. unfold entries_within, keys_below in *.
  apply (all_of_both _ (fun e => within ka lo hi (fst e))
                       (fun e => key_lt ka (fst e) s)); [ | exact H1 | exact H2 ].
  intros e Ha Hb. unfold within in Ha |- *. apply andb_true_iff in Ha as [ Ha _ ].
  apply andb_true_iff. split; [ exact Ha | exact Hb ].
Qed.

Lemma entries_within_from_head :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (e : prod (Key ka) nat)
         (rest : Index ka),
    entries_within ka lo hi (cons e rest) = true ->
    sorted ka (cons e rest) = true ->
    entries_within ka (Some (fst e)) hi (cons e rest) = true.
Proof.
  intros ka lo hi e rest H Hs. unfold entries_within in *.
  cbn [all_of sorted] in H, Hs |- *. apply andb_true_iff in H as [ He Hr ].
  apply andb_true_iff in Hs as [ Hg _ ].
  rewrite ge_all_is_keys_above in Hg. unfold keys_above in Hg.
  apply andb_true_iff. split.
  - unfold within in He |- *. apply andb_true_iff in He as [ _ Hb ].
    apply andb_true_iff. split; [ exact (key_leb_refl ka (fst e)) | exact Hb ].
  - apply (all_of_both _ (fun x => within ka lo hi (fst x))
                         (fun x => key_lt ka (fst e) (fst x)));
      [ | exact Hr | exact Hg ].
    intros x Ha Hb. unfold within in Ha |- *. apply andb_true_iff in Ha as [ _ Ha ].
    apply andb_true_iff.
    split; [ exact (key_lt_le ka (fst e) (fst x) Hb) | exact Ha ].
Qed.

(* The promoted separator of a leaf split is strictly inside the leaf's range,
   because the half below it is non-empty and every key of that half is at or
   above the lower bound and strictly below the separator. *)
Lemma strictly_within_of_cut :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (l : Index ka)
         (e : prod (Key ka) nat) (rest : Index ka),
    l <> nil -> entries_within ka lo hi l = true ->
    keys_below ka (fst e) l = true ->
    entries_within ka lo hi (cons e rest) = true ->
    strictly_within ka lo hi (fst e) = true.
Proof.
  intros ka lo hi l e rest Hne Hl Hb He.
  destruct l as [ | x t ]; [ exfalso; exact (Hne eq_refl) | ].
  unfold entries_within, keys_below in *. cbn [all_of] in Hl, Hb, He.
  apply andb_true_iff in Hl as [ Hx _ ]. apply andb_true_iff in Hb as [ Hxe _ ].
  apply andb_true_iff in He as [ Hee _ ].
  unfold within in Hx, Hee. apply andb_true_iff in Hx as [ Hxa _ ].
  apply andb_true_iff in Hee as [ _ Heb ].
  unfold strictly_within. apply andb_true_iff. split;
    [ exact (above_strict_of_above ka lo (fst x) (fst e) Hxa Hxe) | exact Heb ].
Qed.

Lemma halve_split :
  forall m fan : nat, 2 <= fan -> fan < m -> m <= S fan ->
    0 < halve m /\ halve m < m /\ halve m <= fan /\ m - halve m <= fan.
Proof.
  intros m fan Hf H1 H2.
  assert (Hp : 0 < halve m) by (apply halve_pos; lia).
  assert (Hl : halve m < m) by (apply halve_lt; lia).
  lia.
Qed.

(* -------------------------------------------------------------------------
   Reading `well_formed` and `node_fits` at one node.
   ------------------------------------------------------------------------- *)

Lemma node_fits_leaf_len :
  forall (ka : KeyAlgebra) (g : Geometry) (nd : ENode ka),
    en_kids nd = nil -> node_fits ka g nd = true ->
    length (en_entries nd) <= fan g.
Proof.
  intros ka g nd Hk H. unfold node_fits in H. rewrite Hk in H.
  apply andb_true_iff in H as [ H _ ]. apply Nat.leb_le. exact H.
Qed.

Lemma node_fits_branch_len :
  forall (ka : KeyAlgebra) (g : Geometry) (nd : ENode ka) (c : nat)
         (cs : list nat),
    en_kids nd = cons c cs -> node_fits ka g nd = true ->
    length (cons c cs) <= fan g /\ length (cons c cs) = S (length (en_seps nd)).
Proof.
  intros ka g nd c cs Hk H. unfold node_fits in H. rewrite Hk in H.
  apply andb_true_iff in H as [ H1 H ]. apply andb_true_iff in H as [ H2 _ ].
  split; [ apply Nat.leb_le; exact H1 | apply Nat.eqb_eq; exact H2 ].
Qed.

Lemma well_formed_of_leaf :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (fuel a : nat)
         (lo hi : Bound ka) (ix : Index ka),
    nth_error ar a = Some (leaf_of ka ix) ->
    length ix <= fan g -> sorted ka ix = true ->
    entries_within ka lo hi ix = true ->
    well_formed ka g ar fuel lo hi a = true.
Proof.
  intros ka g ar fuel a lo hi ix H Hl Hs Hw.
  assert (Hf : node_fits ka g (leaf_of ka ix) = true).
  { unfold node_fits. cbn [leaf_of en_kids en_entries en_seps].
    apply andb_true_iff. split; [ apply Nat.leb_le; exact Hl | reflexivity ]. }
  destruct fuel as [ | f ]; cbn [well_formed]; rewrite H;
    cbn [en_kids en_entries leaf_of];
    rewrite Hf, Hs, Hw; reflexivity.
Qed.

Lemma well_formed_of_branch :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (f a : nat)
         (lo hi : Bound ka) (ss : list (Key ka)) (cs : list nat),
    nth_error ar a = Some (branch_of ka ss cs) ->
    cs <> nil -> length cs <= fan g -> length cs = S (length ss) ->
    rising_strict ka lo ss hi = true ->
    chain ka (well_formed ka g ar f) lo ss cs hi = true ->
    well_formed ka g ar (S f) lo hi a = true.
Proof.
  intros ka g ar f a lo hi ss cs H Hne Hl Hq Hr Hc.
  destruct cs as [ | c cs' ]; [ exfalso; exact (Hne eq_refl) | ].
  assert (Hf : node_fits ka g (branch_of ka ss (cons c cs')) = true).
  { unfold node_fits. cbn [branch_of en_kids en_entries en_seps].
    apply andb_true_iff. split; [ apply Nat.leb_le; exact Hl | ].
    apply andb_true_iff. split; [ apply Nat.eqb_eq; exact Hq | reflexivity ]. }
  cbn [well_formed]. rewrite H. cbn [en_kids en_seps branch_of].
  rewrite Hf, Hr, Hc. reflexivity.
Qed.

(* -------------------------------------------------------------------------
   A leaf published whole or split, from a well formed leaf's insertion.
   ------------------------------------------------------------------------- *)

Lemma publish_leaf_well_formed :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (lo hi : Bound ka) (fuel : nat) (ar' : Arena ka) (gr : Grown ka),
    geometry_ok g = true ->
    sorted ka ix = true -> entries_within ka lo hi ix = true ->
    length ix <= S (fan g) ->
    publish_leaf ka g ar ix = Some (pair ar' gr) ->
    well_formed_grown ka g ar' fuel lo hi gr = true.
Proof.
  intros ka g ar ix lo hi fuel ar' gr Hg Hs Hw Hlen H. unfold publish_leaf in H.
  destruct (Nat.leb (length ix) (fan g)) eqn:Eb.
  - destruct (alloc ka g ar (leaf_of ka ix)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1, <- H2. cbn [well_formed_grown].
    exact (well_formed_of_leaf ka g ar1 fuel a0 lo hi ix
             (alloc_node ka g ar _ a0 ar1 E1) (proj1 (Nat.leb_le _ _) Eb) Hs Hw).
  - apply Nat.leb_gt in Eb.
    assert (Hf2 : 2 <= fan g).
    { unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
      apply Nat.leb_le. exact Hf. }
    destruct (halve_split (length ix) (fan g) Hf2 Eb Hlen)
      as [ Hpos [ Hlt [ Hle1 Hle2 ] ] ].
    destruct (drop (halve (length ix)) ix) as [ | e rest ] eqn:Ed.
    + exfalso. pose proof (drop_len _ (halve (length ix)) ix) as HL.
      rewrite Ed in HL. simpl in HL. lia.
    + cbn [head_key] in H.
      destruct (alloc ka g ar (leaf_of ka (take (halve (length ix)) ix)))
        as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
      destruct (alloc ka g ar1 (leaf_of ka (cons e rest)))
        as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
      injection H as H1 H2. rewrite <- H1, <- H2. cbn [well_formed_grown].
      assert (HsL : sorted ka (take (halve (length ix)) ix) = true)
        by exact (sorted_take ka _ ix Hs).
      assert (HsR : sorted ka (cons e rest) = true).
      { rewrite <- Ed. exact (sorted_drop ka _ ix Hs). }
      assert (HwL : entries_within ka lo hi (take (halve (length ix)) ix) = true)
        by exact (all_of_take _ _ _ ix Hw).
      assert (HwR : entries_within ka lo hi (cons e rest) = true).
      { rewrite <- Ed. exact (all_of_drop _ _ _ ix Hw). }
      assert (Hcut : keys_below ka (fst e) (take (halve (length ix)) ix) = true)
        by exact (sorted_cut_below ka _ ix rest e Hs Ed).
      assert (HlenL : length (take (halve (length ix)) ix) = halve (length ix))
        by (apply take_len; lia).
      assert (HlenR : length (cons e rest) = length ix - halve (length ix)).
      { rewrite <- Ed. exact (drop_len _ _ ix). }
      assert (Hne : take (halve (length ix)) ix <> nil).
      { intros Hn. rewrite Hn in HlenL. simpl in HlenL. lia. }
      apply andb_true_iff. split;
        [ exact (strictly_within_of_cut ka lo hi _ e rest Hne HwL Hcut HwR) | ].
      apply andb_true_iff. split.
      * apply (well_formed_of_leaf ka g ar2 fuel al lo (Some (fst e))
                 (take (halve (length ix)) ix)).
        { apply (appended_node ka ar1 ar2 al);
            [ exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))
            | exact (alloc_node ka g ar _ al ar1 E1) ]. }
        { lia. }
        { exact HsL. }
        { exact (entries_within_cut_hi ka lo hi (fst e) _ HwL Hcut). }
      * apply (well_formed_of_leaf ka g ar2 fuel ap (Some (fst e)) hi
                 (cons e rest)).
        { exact (alloc_node ka g ar1 _ ap ar2 E2). }
        { lia. }
        { exact HsR. }
        { exact (entries_within_from_head ka lo hi e rest HwR HsR). }
Qed.

(* -------------------------------------------------------------------------
   A branch published whole or split, from well formed separators and
   children.
   ------------------------------------------------------------------------- *)

Lemma chain_length :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka),
    chain ka rec lo ss cs hi = true -> length cs = S (length ss).
Proof.
  intros ka rec ss. induction ss as [ | s st IH ]; intros cs lo hi H.
  - destruct cs as [ | c [ | y z ] ];
      [ discriminate H | reflexivity | discriminate H ].
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    cbn [chain] in H. apply andb_true_iff in H as [ _ H ].
    simpl. rewrite (IH ct (Some s) hi H). reflexivity.
Qed.

Lemma chain_app :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ssL ssR : list (Key ka)) (s : Key ka) (csL csR : list nat)
         (lo hi : Bound ka),
    length csL = S (length ssL) ->
    chain ka rec lo (app ssL (cons s ssR)) (app csL csR) hi
      = andb (chain ka rec lo ssL csL (Some s)) (chain ka rec (Some s) ssR csR hi).
Proof.
  intros ka rec ssL. induction ssL as [ | t st IH ];
    intros ssR s csL csR lo hi H.
  - destruct csL as [ | c [ | y z ] ]; simpl in H; [ discriminate H | | lia ].
    reflexivity.
  - destruct csL as [ | c ct ]; simpl in H; [ discriminate H | ].
    injection H as H. cbn [app chain].
    rewrite (IH ssR s ct csR (Some t) hi H). rewrite andb_assoc. reflexivity.
Qed.

Lemma rising_strict_app :
  forall (ka : KeyAlgebra) (ssL ssR : list (Key ka)) (s : Key ka)
         (lo hi : Bound ka),
    rising_strict ka lo (app ssL (cons s ssR)) hi = true ->
    rising_strict ka lo ssL (Some s) = true
    /\ strictly_within ka lo hi s = true
    /\ rising_strict ka (Some s) ssR hi = true.
Proof.
  intros ka ssL. induction ssL as [ | t st IH ]; intros ssR s lo hi H.
  - cbn [app rising_strict] in H. apply andb_true_iff in H as [ H1 H2 ].
    split; [ reflexivity | split; [ exact H1 | exact H2 ] ].
  - cbn [app rising_strict] in H. apply andb_true_iff in H as [ Ht H ].
    destruct (IH ssR s (Some t) hi H) as [ HL [ Hs HR ] ].
    unfold strictly_within in Ht, Hs. apply andb_true_iff in Ht as [ Hta Htb ].
    apply andb_true_iff in Hs as [ Hsa Hsb ].
    split; [ | split ].
    + cbn [rising_strict]. apply andb_true_iff. split; [ | exact HL ].
      unfold strictly_within. apply andb_true_iff. split; [ exact Hta | exact Hsa ].
    + unfold strictly_within. apply andb_true_iff. split;
        [ exact (above_strict_step ka lo t s Hta Hsa) | exact Hsb ].
    + exact HR.
Qed.

(* A child list and its separators cut at a promoted separator: the halves
   are chains between the old bounds and that separator. *)
Lemma chain_cut :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka) (n : nat)
         (s0 : Key ka),
    0 < n -> n < length cs ->
    nth_error ss (Nat.pred n) = Some s0 ->
    chain ka rec lo ss cs hi = true ->
    chain ka rec lo (take (Nat.pred n) ss) (take n cs) (Some s0) = true
    /\ chain ka rec (Some s0) (drop n ss) (drop n cs) hi = true.
Proof.
  intros ka rec ss cs lo hi n s0 Hpos Hlt Hs Hc.
  pose proof (nth_error_split_at _ ss (Nat.pred n) s0 Hs) as Hss.
  replace (S (Nat.pred n)) with n in Hss by lia.
  pose proof (nth_error_lt _ ss (Nat.pred n) s0 Hs) as Hlts.
  assert (Hcs : app (take n cs) (drop n cs) = cs)
    by exact (app_of_take_and_drop nat n cs).
  rewrite Hss in Hc. rewrite <- Hcs in Hc.
  rewrite chain_app in Hc.
  - apply andb_true_iff in Hc. exact Hc.
  - rewrite (take_len _ n cs) by lia.
    rewrite (take_len _ (Nat.pred n) ss) by lia. lia.
Qed.

Lemma rising_strict_cut :
  forall (ka : KeyAlgebra) (ss : list (Key ka)) (lo hi : Bound ka) (i : nat)
         (s0 : Key ka),
    nth_error ss i = Some s0 ->
    rising_strict ka lo ss hi = true ->
    rising_strict ka lo (take i ss) (Some s0) = true
    /\ strictly_within ka lo hi s0 = true
    /\ rising_strict ka (Some s0) (drop (S i) ss) hi = true.
Proof.
  intros ka ss lo hi i s0 Hs Hr.
  pose proof (nth_error_split_at _ ss i s0 Hs) as Hss.
  rewrite Hss in Hr. exact (rising_strict_app ka _ _ s0 lo hi Hr).
Qed.

Lemma publish_branch_well_formed :
  forall (ka : KeyAlgebra) (g : Geometry) (f : nat) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka)
         (ar' : Arena ka) (gr : Grown ka),
    geometry_ok g = true ->
    length cs <= S (fan g) ->
    rising_strict ka lo ss hi = true ->
    chain ka (well_formed ka g ar f) lo ss cs hi = true ->
    publish_branch ka g ar ss cs = Some (pair ar' gr) ->
    well_formed_grown ka g ar' (S f) lo hi gr = true.
Proof.
  intros ka g f ar ss cs lo hi ar' gr Hg Hlen Hr Hc H.
  assert (Hq : length cs = S (length ss))
    by exact (chain_length ka _ ss cs lo hi Hc).
  assert (Hne : cs <> nil) by (intros E; rewrite E in Hq; discriminate Hq).
  unfold publish_branch in H.
  destruct (Nat.leb (length cs) (fan g)) eqn:Eb.
  - destruct (alloc ka g ar (branch_of ka ss cs)) as [ [ a0 ar1 ] | ] eqn:E1;
      [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1, <- H2. cbn [well_formed_grown].
    apply (well_formed_of_branch ka g ar1 f a0 lo hi ss cs
             (alloc_node ka g ar _ a0 ar1 E1) Hne (proj1 (Nat.leb_le _ _) Eb)
             Hq Hr).
    exact (chain_well_formed_appended ka g f ar ar1 ss cs lo hi
             (proj1 (alloc_appended ka g ar _ a0 ar1 E1)) Hc).
  - apply Nat.leb_gt in Eb.
    assert (Hf2 : 2 <= fan g).
    { unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
      apply Nat.leb_le. exact Hf. }
    destruct (halve_split (length cs) (fan g) Hf2 Eb Hlen)
      as [ Hpos [ Hlt [ Hle1 Hle2 ] ] ].
    destruct (nth_error ss (Nat.pred (halve (length cs)))) as [ s0 | ] eqn:Es;
      [ | discriminate H ].
    destruct (alloc ka g ar
                (branch_of ka (take (Nat.pred (halve (length cs))) ss)
                              (take (halve (length cs)) cs)))
      as [ [ al ar1 ] | ] eqn:E1; [ | discriminate H ].
    destruct (alloc ka g ar1
                (branch_of ka (drop (halve (length cs)) ss)
                              (drop (halve (length cs)) cs)))
      as [ [ ap ar2 ] | ] eqn:E2; [ | discriminate H ].
    injection H as H1 H2. rewrite <- H1, <- H2. cbn [well_formed_grown].
    destruct (appended_trans ka ar ar1 ar2
                (proj1 (alloc_appended ka g ar _ al ar1 E1))
                (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))) as [ ext He ].
    assert (Hc2 : chain ka (well_formed ka g ar2 f) lo ss cs hi = true).
    { apply (chain_well_formed_appended ka g f ar ar2 ss cs lo hi); [ | exact Hc ].
      exists ext. exact He. }
    destruct (chain_cut ka _ ss cs lo hi (halve (length cs)) s0 Hpos Hlt Es Hc2)
      as [ HcL HcR ].
    destruct (rising_strict_cut ka ss lo hi (Nat.pred (halve (length cs))) s0 Es Hr)
      as [ HrL [ Hs0 HrR ] ].
    replace (S (Nat.pred (halve (length cs)))) with (halve (length cs)) in HrR
      by lia.
    pose proof (nth_error_lt _ ss _ s0 Es) as Hlts.
    apply andb_true_iff. split; [ exact Hs0 | ].
    apply andb_true_iff. split.
    + apply (well_formed_of_branch ka g ar2 f al lo (Some s0)
               (take (Nat.pred (halve (length cs))) ss)
               (take (halve (length cs)) cs)).
      * apply (appended_node ka ar1 ar2 al);
          [ exact (proj1 (alloc_appended ka g ar1 _ ap ar2 E2))
          | exact (alloc_node ka g ar _ al ar1 E1) ].
      * apply take_not_nil; [ exact Hpos | exact Hne ].
      * rewrite (take_len _ _ cs) by lia. exact Hle1.
      * rewrite (take_len _ _ cs) by lia. rewrite (take_len _ _ ss) by lia. lia.
      * exact HrL.
      * exact HcL.
    + apply (well_formed_of_branch ka g ar2 f ap (Some s0) hi
               (drop (halve (length cs)) ss) (drop (halve (length cs)) cs)).
      * exact (alloc_node ka g ar1 _ ap ar2 E2).
      * exact (drop_not_nil nat (halve (length cs)) cs Hlt).
      * rewrite (drop_len _ _ cs). exact Hle2.
      * rewrite (drop_len _ _ cs). rewrite (drop_len _ _ ss). lia.
      * exact HrR.
      * exact HcR.
Qed.

(* -------------------------------------------------------------------------
   Where a routed walk lands, with its bounds named rather than existential,
   and what replacing the routed child or splicing a split beside it does to
   the separators and the chain.
   ------------------------------------------------------------------------- *)

(* The lower bound of child `j`: the separator to its left, or the node's own
   lower bound for the first child. *)
Fixpoint bound_at (ka : KeyAlgebra) (lo : Bound ka) (ss : list (Key ka))
                  (j : nat) : Bound ka :=
  match j, ss with
  | 0, _ => lo
  | S i, cons s rest => bound_at ka (Some s) rest i
  | S _, nil => lo
  end.

(* The upper bound of child `j`: the separator to its right, or the node's
   own upper bound for the last child. *)
Fixpoint bound_after (ka : KeyAlgebra) (ss : list (Key ka)) (j : nat)
                     (hi : Bound ka) : Bound ka :=
  match ss, j with
  | nil, _ => hi
  | cons s _, 0 => Some s
  | cons _ rest, S i => bound_after ka rest i hi
  end.

Lemma route_le :
  forall (ka : KeyAlgebra) (k : Key ka) (ss : list (Key ka)),
    route ka k ss <= length ss.
Proof.
  intros ka k ss. induction ss as [ | s rest IH ]; [ reflexivity | ].
  cbn [route]. destruct (key_leb ka s k); simpl; lia.
Qed.

Lemma route_within :
  forall (ka : KeyAlgebra) (k : Key ka) (ss : list (Key ka)) (lo hi : Bound ka),
    within ka lo hi k = true ->
    within ka (bound_at ka lo ss (route ka k ss))
              (bound_after ka ss (route ka k ss) hi) k = true.
Proof.
  intros ka k ss. induction ss as [ | s rest IH ]; intros lo hi H; [ exact H | ].
  cbn [route]. destruct (key_leb ka s k) eqn:Ek.
  - cbn [bound_at bound_after]. apply IH.
    unfold within in H |- *. apply andb_true_iff in H as [ _ Hb ].
    apply andb_true_iff. split; [ exact Ek | exact Hb ].
  - cbn [bound_at bound_after]. unfold within in H |- *.
    apply andb_true_iff in H as [ Ha _ ].
    apply andb_true_iff. split; [ exact Ha | exact (key_not_leb_lt ka s k Ek) ].
Qed.

Lemma chain_at :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka) (j : nat),
    chain ka rec lo ss cs hi = true -> j <= length ss ->
    exists c : nat, nth_error cs j = Some c
      /\ rec (bound_at ka lo ss j) (bound_after ka ss j hi) c = true.
Proof.
  intros ka rec ss. induction ss as [ | s st IH ]; intros cs lo hi j H Hj.
  - destruct cs as [ | c [ | y z ] ]; [ discriminate H | | discriminate H ].
    assert (Hj0 : j = 0) by (simpl in Hj; lia). subst j.
    exists c. split; [ reflexivity | exact H ].
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    cbn [chain] in H. apply andb_true_iff in H as [ Hc H ].
    destruct j as [ | i ].
    + exists c. split; [ reflexivity | exact Hc ].
    + simpl in Hj. destruct (IH ct (Some s) hi i H) as [ x [ Hx Hr ] ]; [ lia | ].
      exists x. split; [ exact Hx | exact Hr ].
Qed.

Lemma chain_replace :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka) (j a : nat),
    chain ka rec lo ss cs hi = true -> j <= length ss ->
    rec (bound_at ka lo ss j) (bound_after ka ss j hi) a = true ->
    chain ka rec lo ss (app (take j cs) (cons a (drop (S j) cs))) hi = true.
Proof.
  intros ka rec ss. induction ss as [ | s st IH ]; intros cs lo hi j a H Hj Ha.
  - destruct cs as [ | c [ | y z ] ]; [ discriminate H | | discriminate H ].
    assert (Hj0 : j = 0) by (simpl in Hj; lia). subst j. exact Ha.
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    cbn [chain] in H. apply andb_true_iff in H as [ Hc H ].
    destruct j as [ | i ].
    + cbn [take drop app chain]. apply andb_true_iff. split; [ exact Ha | exact H ].
    + simpl in Hj. cbn [take drop app chain]. apply andb_true_iff.
      split; [ exact Hc | ].
      apply (IH ct (Some s) hi i a H); [ lia | exact Ha ].
Qed.

Lemma chain_splice_split :
  forall (ka : KeyAlgebra) (rec : Bound ka -> Bound ka -> nat -> bool)
         (ss : list (Key ka)) (cs : list nat) (lo hi : Bound ka) (j a r : nat)
         (s : Key ka),
    chain ka rec lo ss cs hi = true -> j <= length ss ->
    rec (bound_at ka lo ss j) (Some s) a = true ->
    rec (Some s) (bound_after ka ss j hi) r = true ->
    chain ka rec lo (app (take j ss) (cons s (drop j ss)))
          (app (take j cs) (cons a (cons r (drop (S j) cs)))) hi = true.
Proof.
  intros ka rec ss. induction ss as [ | t st IH ];
    intros cs lo hi j a r s H Hj Ha Hr.
  - destruct cs as [ | c [ | y z ] ]; [ discriminate H | | discriminate H ].
    assert (Hj0 : j = 0) by (simpl in Hj; lia). subst j.
    cbn [take drop app chain]. apply andb_true_iff. split; [ exact Ha | exact Hr ].
  - destruct cs as [ | c ct ]; [ discriminate H | ].
    cbn [chain] in H. apply andb_true_iff in H as [ Hc H ].
    destruct j as [ | i ].
    + cbn [take drop app chain]. apply andb_true_iff. split; [ exact Ha | ].
      apply andb_true_iff. split; [ exact Hr | exact H ].
    + simpl in Hj. cbn [take drop app chain]. apply andb_true_iff.
      split; [ exact Hc | ].
      apply (IH ct (Some t) hi i a r s H); [ lia | exact Ha | exact Hr ].
Qed.

Lemma rising_strict_splice :
  forall (ka : KeyAlgebra) (ss : list (Key ka)) (lo hi : Bound ka) (j : nat)
         (s : Key ka),
    rising_strict ka lo ss hi = true -> j <= length ss ->
    strictly_within ka (bound_at ka lo ss j) (bound_after ka ss j hi) s = true ->
    rising_strict ka lo (app (take j ss) (cons s (drop j ss))) hi = true.
Proof.
  intros ka ss. induction ss as [ | x st IH ]; intros lo hi j s H Hj Hs.
  - assert (Hj0 : j = 0) by (simpl in Hj; lia). subst j.
    cbn [take drop app rising_strict]. apply andb_true_iff.
    split; [ exact Hs | reflexivity ].
  - cbn [rising_strict] in H. apply andb_true_iff in H as [ Hx H ].
    destruct j as [ | i ].
    + cbn [bound_at bound_after] in Hs. cbn [take drop app rising_strict].
      unfold strictly_within in Hs, Hx. apply andb_true_iff in Hs as [ Hsa Hsb ].
      apply andb_true_iff in Hx as [ _ Hxb ].
      apply andb_true_iff. split.
      * unfold strictly_within. apply andb_true_iff.
        split; [ exact Hsa | exact (below_step ka hi s x Hsb Hxb) ].
      * apply andb_true_iff. split; [ | exact H ].
        unfold strictly_within. apply andb_true_iff.
        split; [ exact Hsb | exact Hxb ].
    + simpl in Hj. cbn [bound_at bound_after] in Hs.
      cbn [take drop app rising_strict].
      apply andb_true_iff. split; [ exact Hx | ].
      apply (IH (Some x) hi i s H); [ lia | exact Hs ].
Qed.

(* -------------------------------------------------------------------------
   The write keeps `well_formed`: whatever `insert` publishes from a well
   formed input is well formed again, split or not, at every level of the
   walk.
   ------------------------------------------------------------------------- *)

Lemma insert_well_formed :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    insert ka g ar fuel b k v = Some (pair ar' gr) ->
    well_formed_grown ka g ar' fuel lo hi gr = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar lo hi b k v ar' gr Hg Ht Hk H;
    cbn [well_formed insert] in Ht, H; destruct (nth_error ar b) as [ nd | ] eqn:Eb;
    try discriminate H; apply andb_true_iff in Ht as [ Hf Ht ].
  - destruct (en_kids nd) as [ | c cs ] eqn:Ek; [ | discriminate H ].
    apply andb_true_iff in Ht as [ Hs Hw ].
    apply (publish_leaf_well_formed ka g ar (ins ka k v (en_entries nd)) lo hi 0
             ar' gr Hg).
    + exact (inserting_preserves_the_order ka k v _ Hs).
    + exact (ins_within ka lo hi k v _ Hw Hk).
    + pose proof (node_fits_leaf_len ka g nd Ek Hf) as Hl.
      pose proof (length_ins ka k v (en_entries nd)) as Hi. lia.
    + exact H.
  - destruct (en_kids nd) as [ | c cs ] eqn:Ek.
    + apply andb_true_iff in Ht as [ Hs Hw ].
      apply (publish_leaf_well_formed ka g ar (ins ka k v (en_entries nd)) lo hi
               (S f)
               ar' gr Hg).
      * exact (inserting_preserves_the_order ka k v _ Hs).
      * exact (ins_within ka lo hi k v _ Hw Hk).
      * pose proof (node_fits_leaf_len ka g nd Ek Hf) as Hl.
        pose proof (length_ins ka k v (en_entries nd)) as Hi. lia.
      * exact H.
    + apply andb_true_iff in Ht as [ Hr Hc ].
      destruct (node_fits_branch_len ka g nd c cs Ek Hf) as [ Hl Hq ].
      pose proof (route_le ka k (en_seps nd)) as Hj.
      destruct (chain_at ka _ (en_seps nd) (cons c cs) lo hi
                  (route ka k (en_seps nd)) Hc Hj) as [ x [ Ex Hx ] ].
      rewrite Ex in H.
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a0 sp0 ] ] | ] eqn:E1;
        [ | discriminate H ].
      assert (Hkx := route_within ka k (en_seps nd) lo hi Hk).
      pose proof (IH ar _ _ x k v ar1 (pair a0 sp0) Hg Hx Hkx E1) as Hgr.
      assert (Hc1 : chain ka (well_formed ka g ar1 f) lo (en_seps nd) (cons c cs) hi
                    = true)
        by exact (chain_well_formed_appended ka g f ar ar1 _ _ lo hi
                    (an_insert_only_appends ka g f ar x k v ar1 _ E1) Hc).
      destruct sp0 as [ [ s r ] | ]; cbn [splice] in H.
      * cbn [well_formed_grown] in Hgr. apply andb_true_iff in Hgr as [ Hs Hgr ].
        apply andb_true_iff in Hgr as [ Ha Hrr ].
        refine (publish_branch_well_formed ka g f ar1 _ _ lo hi ar' gr Hg _ _ _ H).
        -- rewrite split_at_len by (rewrite Hq; lia). lia.
        -- exact (rising_strict_splice ka _ lo hi _ s Hr Hj Hs).
        -- exact (chain_splice_split ka _ _ _ lo hi _ a0 r s Hc1 Hj Ha Hrr).
      * cbn [well_formed_grown] in Hgr.
        refine (publish_branch_well_formed ka g f ar1 _ _ lo hi ar' gr Hg _ _ _ H).
        -- rewrite replace_at_len by (rewrite Hq; lia). lia.
        -- exact Hr.
        -- exact (chain_replace ka _ _ _ lo hi _ a0 Hc1 Hj Hgr).
Qed.

(* -------------------------------------------------------------------------
   The write answers under capacity: a well formed input and room in the arena for
   two nodes per level the walk bound admits leave no refusal to take.
   ------------------------------------------------------------------------- *)

Lemma alloc_some :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (nd : ENode ka),
    length ar < arena_cap g ->
    alloc ka g ar nd = Some (pair (length ar) (app ar (cons nd nil))).
Proof.
  intros ka g ar nd H. unfold alloc. apply Nat.ltb_lt in H. rewrite H. reflexivity.
Qed.

Lemma publish_leaf_some :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka),
    geometry_ok g = true -> length ix <= S (fan g) ->
    length ar + 2 <= arena_cap g ->
    exists (ar' : Arena ka) (gr : Grown ka),
      publish_leaf ka g ar ix = Some (pair ar' gr) /\ length ar' <= length ar + 2.
Proof.
  intros ka g ar ix Hg Hlen Hcap. unfold publish_leaf.
  destruct (Nat.leb (length ix) (fan g)) eqn:Eb.
  - rewrite (alloc_some ka g ar (leaf_of ka ix)) by lia.
    eexists; eexists; split; [ reflexivity | ].
    rewrite length_app. simpl. lia.
  - apply Nat.leb_gt in Eb.
    assert (Hf2 : 2 <= fan g).
    { unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
      apply Nat.leb_le. exact Hf. }
    destruct (halve_split (length ix) (fan g) Hf2 Eb Hlen)
      as [ Hpos [ Hlt [ Hle1 Hle2 ] ] ].
    destruct (drop (halve (length ix)) ix) as [ | e rest ] eqn:Ed.
    + exfalso. pose proof (drop_len _ (halve (length ix)) ix) as HL.
      rewrite Ed in HL. simpl in HL. lia.
    + cbn [head_key].
      rewrite (alloc_some ka g ar _) by lia.
      rewrite (alloc_some ka g _ _) by (rewrite length_app; simpl; lia).
      eexists; eexists; split; [ reflexivity | ].
      rewrite !length_app. simpl. lia.
Qed.

Lemma publish_branch_some :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ss : list (Key ka))
         (cs : list nat),
    geometry_ok g = true -> length cs = S (length ss) ->
    length cs <= S (fan g) -> length ar + 2 <= arena_cap g ->
    exists (ar' : Arena ka) (gr : Grown ka),
      publish_branch ka g ar ss cs = Some (pair ar' gr)
      /\ length ar' <= length ar + 2.
Proof.
  intros ka g ar ss cs Hg Hq Hlen Hcap. unfold publish_branch.
  destruct (Nat.leb (length cs) (fan g)) eqn:Eb.
  - rewrite (alloc_some ka g ar _) by lia.
    eexists; eexists; split; [ reflexivity | ].
    rewrite length_app. simpl. lia.
  - apply Nat.leb_gt in Eb.
    assert (Hf2 : 2 <= fan g).
    { unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
      apply Nat.leb_le. exact Hf. }
    destruct (halve_split (length cs) (fan g) Hf2 Eb Hlen)
      as [ Hpos [ Hlt [ Hle1 Hle2 ] ] ].
    destruct (nth_error ss (Nat.pred (halve (length cs)))) as [ s0 | ] eqn:Es.
    + rewrite (alloc_some ka g ar _) by lia.
      rewrite (alloc_some ka g _ _) by (rewrite length_app; simpl; lia).
      eexists; eexists; split; [ reflexivity | ].
      rewrite !length_app. simpl. lia.
    + exfalso. apply nth_error_None in Es. lia.
Qed.

Lemma insert_some :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    length ar + 2 * S fuel <= arena_cap g ->
    exists (ar' : Arena ka) (gr : Grown ka),
      insert ka g ar fuel b k v = Some (pair ar' gr)
      /\ length ar' <= length ar + 2 * S fuel.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar lo hi b k v Hg Ht Hcap;
    cbn [well_formed] in Ht; cbn [insert];
    destruct (nth_error ar b) as [ nd | ] eqn:Eb;
    try discriminate Ht; apply andb_true_iff in Ht as [ Hf Ht ].
  - destruct (en_kids nd) as [ | c cs ] eqn:Ek; [ | discriminate Ht ].
    destruct (publish_leaf_some ka g ar (ins ka k v (en_entries nd)) Hg)
      as [ ar' [ gr [ H1 H2 ] ] ].
    + pose proof (node_fits_leaf_len ka g nd Ek Hf) as Hl.
      pose proof (length_ins ka k v (en_entries nd)) as Hi. lia.
    + lia.
    + exists ar', gr. split; [ exact H1 | lia ].
  - destruct (en_kids nd) as [ | c cs ] eqn:Ek.
    + destruct (publish_leaf_some ka g ar (ins ka k v (en_entries nd)) Hg)
        as [ ar' [ gr [ H1 H2 ] ] ].
      * pose proof (node_fits_leaf_len ka g nd Ek Hf) as Hl.
        pose proof (length_ins ka k v (en_entries nd)) as Hi. lia.
      * lia.
      * exists ar', gr. split; [ exact H1 | lia ].
    + apply andb_true_iff in Ht as [ _ Hc ].
      destruct (node_fits_branch_len ka g nd c cs Ek Hf) as [ Hl Hq ].
      pose proof (route_le ka k (en_seps nd)) as Hj.
      destruct (chain_at ka _ (en_seps nd) (cons c cs) lo hi
                  (route ka k (en_seps nd)) Hc Hj) as [ x [ Ex Hx ] ].
      rewrite Ex.
      destruct (IH ar _ _ x k v Hg Hx) as [ ar1 [ [ a0 sp0 ] [ E1 Hl1 ] ] ];
        [ lia | ].
      rewrite E1.
      destruct sp0 as [ [ s r ] | ]; cbn [splice].
      * destruct (publish_branch_some ka g ar1
                    (app (take (route ka k (en_seps nd)) (en_seps nd))
                         (cons s (drop (route ka k (en_seps nd)) (en_seps nd))))
                    (app (take (route ka k (en_seps nd)) (cons c cs))
                         (cons a0 (cons r (drop (S (route ka k (en_seps nd)))
                                                (cons c cs))))) Hg)
          as [ ar' [ gr [ H1 H2 ] ] ].
        -- rewrite split_at_len by (rewrite Hq; lia).
           rewrite insert_at_len by lia. rewrite Hq. reflexivity.
        -- rewrite split_at_len by (rewrite Hq; lia). lia.
        -- lia.
        -- exists ar', gr. split; [ exact H1 | lia ].
      * destruct (publish_branch_some ka g ar1 (en_seps nd)
                    (app (take (route ka k (en_seps nd)) (cons c cs))
                         (cons a0 (drop (S (route ka k (en_seps nd)))
                                        (cons c cs)))) Hg)
          as [ ar' [ gr [ H1 H2 ] ] ].
        -- rewrite replace_at_len by (rewrite Hq; lia). exact Hq.
        -- rewrite replace_at_len by (rewrite Hq; lia). lia.
        -- lia.
        -- exists ar', gr. split; [ exact H1 | lia ].
Qed.

Lemma alloc_arena_ok :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (nd : ENode ka)
         (a : nat) (ar' : Arena ka),
    alloc ka g ar nd = Some (pair a ar') -> arena_ok ka g ar' = true.
Proof.
  intros ka g ar nd a ar' H. unfold alloc in H.
  destruct (Nat.ltb (length ar) (arena_cap g)) eqn:E; [ | discriminate H ].
  injection H as _ H. rewrite <- H. unfold arena_ok. apply Nat.leb_le.
  apply Nat.ltb_lt in E. rewrite length_app. simpl. lia.
Qed.

Lemma publication_arena_ok : forall ka g ar whole left right fits cut result,
  PublicationCase ka g ar whole left right fits cut result ->
  forall ar' gr, result = Some (pair ar' gr) -> arena_ok ka g ar' = true.
Proof.
  intros ka g ar whole left right fits cut result H.
  destruct H as [a ar1 Hf Ea | Hf Ea | Hf Ec | s Hf Ec El |
                 s al ar1 Hf Ec El Er | s al ar1 ap ar2 Hf Ec El Er];
    intros ar' gr Hout; try discriminate Hout.
  - injection Hout as Har _. rewrite <- Har.
    exact (alloc_arena_ok ka g ar whole a ar1 Ea).
  - injection Hout as Har _. rewrite <- Har.
    exact (alloc_arena_ok ka g ar1 right ap ar2 Er).
Qed.

Lemma publish_leaf_arena_ok :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (ix : Index ka)
         (ar' : Arena ka) (gr : Grown ka),
    publish_leaf ka g ar ix = Some (pair ar' gr) -> arena_ok ka g ar' = true.
Proof.
  intros ka g ar ix ar' gr H.
  apply (proj1 (publish_leaf_cases ka g ar ix (Some (pair ar' gr)))) in H.
  exact (publication_arena_ok _ _ _ _ _ _ _ _ _ H ar' gr eq_refl).
Qed.

Lemma publish_branch_arena_ok :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
         (ss : list (Key ka)) (cs : list nat) (ar' : Arena ka) (gr : Grown ka),
    publish_branch ka g ar ss cs = Some (pair ar' gr) -> arena_ok ka g ar' = true.
Proof.
  intros ka g ar ss cs ar' gr H.
  apply (proj1 (publish_branch_cases ka g ar ss cs (Some (pair ar' gr)))) in H.
  exact (publication_arena_ok _ _ _ _ _ _ _ _ _ H ar' gr eq_refl).
Qed.

Lemma insert_arena_ok :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (b : nat) (k : Key ka) (v : nat) (ar' : Arena ka) (gr : Grown ka),
    insert ka g ar fuel b k v = Some (pair ar' gr) -> arena_ok ka g ar' = true.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar b k v ar' gr H;
    cbn [insert] in H; destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_arena_ok ka g ar _ ar' gr H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_arena_ok ka g ar _ ar' gr H).
    + destruct (nth_error (cons c cs) (route ka k (en_seps nd))) as [ x | ];
        [ | discriminate H ].
      destruct (insert ka g ar f x k v) as [ [ ar1 [ a sp ] ] | ];
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a sp (en_seps nd)
                       (cons c cs)) as [ ss' cs' ].
      exact (publish_branch_arena_ok ka g ar1 ss' cs' ar' gr H).
Qed.

(* -------------------------------------------------------------------------
   The completeness statements.
   ------------------------------------------------------------------------- *)

(* An empty leaf root is well formed for any geometry, walk bound, and
   range. *)
Lemma the_empty_root_is_well_formed :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (lo hi : Bound ka),
    well_formed ka g (cons (leaf_of ka nil) nil) fuel lo hi 0 = true.
Proof.
  intros ka g fuel lo hi. destruct fuel; reflexivity.
Qed.

(* A successful write on a well_formed input passes the output check and
   remains well_formed. *)
(*| discharges: R-10-003 |*)
Theorem the_check_never_refuses_a_well_formed_insert :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (gr : Grown ka),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    insert ka g ar fuel b k v = Some (pair ar' gr) ->
    insert_checked ka g ar fuel lo hi b k v = Some (pair ar' gr)
    /\ well_formed_grown ka g ar' fuel lo hi gr = true.
Proof.
  intros ka g fuel ar lo hi b k v ar' gr Hg Ht Hk H.
  pose proof (insert_well_formed ka g fuel ar lo hi b k v ar' gr Hg Ht Hk H) as Hgr.
  split; [ | exact Hgr ].
  unfold insert_checked. rewrite H.
  rewrite (insert_arena_ok ka g fuel ar b k v ar' gr H).
  rewrite (well_formed_grown_admitted ka g fuel ar' lo hi gr Hgr). reflexivity.
Qed.

(* With valid geometry and an in-range key, a well_formed input with room
   for two nodes per level of the walk bound cannot be refused. *)
(*| discharges: R-10-003 |*)
Theorem a_well_formed_insert_is_refused_only_by_a_spent_arena :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    length ar + 2 * S fuel <= arena_cap g ->
    exists (ar' : Arena ka) (gr : Grown ka),
      insert_checked ka g ar fuel lo hi b k v = Some (pair ar' gr)
      /\ well_formed_grown ka g ar' fuel lo hi gr = true
      /\ length ar' <= length ar + 2 * S fuel.
Proof.
  intros ka g fuel ar lo hi b k v Hg Ht Hk Hcap.
  destruct (insert_some ka g fuel ar lo hi b k v Hg Ht Hcap)
    as [ ar' [ gr [ H Hl ] ] ].
  destruct (the_check_never_refuses_a_well_formed_insert ka g fuel ar lo hi b k v
              ar' gr
              Hg Ht Hk H) as [ Hc Hgr ].
  exists ar', gr. split; [ exact Hc | split; [ exact Hgr | exact Hl ] ].
Qed.

Lemma insert_root_height :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    h = fuel \/ h = S fuel.
Proof.
  intros ka g fuel ar lo hi b k v ar' nr h H. unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 [ a [ [ s r ] | ] ] ] | ]; [ | | discriminate H ].
  - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
      as [ [ nr0 ar2 ] | ]; [ | discriminate H ].
    destruct (andb (arena_ok ka g ar2) (admitted ka g ar2 (S fuel) lo hi nr0));
      [ | discriminate H ].
    right. congruence.
  - left. congruence.
Qed.

Lemma insert_root_arena_ok :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    arena_ok ka g ar' = true.
Proof.
  intros ka g fuel ar lo hi b k v ar' nr h H. unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 [ a [ [ s r ] | ] ] ] | ] eqn:E1; [ | | discriminate H ].
  - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
      as [ [ nr0 ar2 ] | ]; [ | discriminate H ].
    destruct (andb (arena_ok ka g ar2) (admitted ka g ar2 (S fuel) lo hi nr0))
      eqn:E3; [ | discriminate H ].
    injection H as H1 _ _. rewrite <- H1.
    apply andb_true_iff in E3 as [ E3 _ ]. exact E3.
  - injection H as H1 _ _. rewrite <- H1.
    exact (proj1 (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi
                    b k v ar1 _ E1)).
Qed.

(* The root, where a split publishes a new root: from a well formed input the
   published root is well formed at the height the call returns. *)
(*| discharges: R-10-003 |*)
Theorem a_root_insert_keeps_a_well_formed_tree_well_formed :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    well_formed ka g ar' h lo hi nr = true.
Proof.
  intros ka g fuel ar lo hi b k v ar' nr h Hg Ht Hk H. unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 [ a sp ] ] | ] eqn:E1; [ | discriminate H ].
  destruct (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi b
              k v ar1 _ E1) as [ _ [ _ Hins ] ].
  pose proof (insert_well_formed ka g fuel ar lo hi b k v ar1 _ Hg Ht Hk Hins)
    as Hgr.
  destruct sp as [ [ s r ] | ].
  - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
      as [ [ nr0 ar2 ] | ] eqn:E2; [ | discriminate H ].
    destruct (andb (arena_ok ka g ar2) (admitted ka g ar2 (S fuel) lo hi nr0));
      [ | discriminate H ].
    injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
    cbn [well_formed_grown] in Hgr. apply andb_true_iff in Hgr as [ Hs Hgr ].
    apply andb_true_iff in Hgr as [ Ha Hr ].
    destruct (alloc_appended ka g ar1 _ nr0 ar2 E2) as [ Hap _ ].
    apply (well_formed_of_branch ka g ar2 fuel nr0 lo hi (cons s nil)
             (cons a (cons r nil)) (alloc_node ka g ar1 _ nr0 ar2 E2)).
    + discriminate.
    + unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
      apply Nat.leb_le in Hf. simpl. exact Hf.
    + reflexivity.
    + cbn [rising_strict]. apply andb_true_iff. split; [ exact Hs | reflexivity ].
    + cbn [chain]. apply andb_true_iff. split.
      * exact (well_formed_appended ka g fuel ar1 ar2 lo (Some s) a Hap Ha).
      * exact (well_formed_appended ka g fuel ar1 ar2 (Some s) hi r Hap Hr).
  - injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
    cbn [well_formed_grown] in Hgr. exact Hgr.
Qed.

(* And the root's completeness: a well formed input with room for one node more
   than the walk can spend is never refused. *)
(*| discharges: R-10-003 |*)
Theorem a_well_formed_root_insert_is_refused_only_by_a_spent_arena :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat),
    geometry_ok g = true ->
    well_formed ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    length ar + S (2 * S fuel) <= arena_cap g ->
    exists (ar' : Arena ka) (nr h : nat),
      insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)).
Proof.
  intros ka g fuel ar lo hi b k v Hg Ht Hk Hcap.
  destruct (a_well_formed_insert_is_refused_only_by_a_spent_arena ka g fuel ar lo
              hi b
              k v Hg Ht Hk) as [ ar1 [ gr [ Hc [ Hgr Hl ] ] ] ]; [ lia | ].
  unfold insert_root. rewrite Hc.
  destruct gr as [ a [ [ s r ] | ] ].
  - rewrite (alloc_some ka g ar1 _) by lia.
    assert (Hadm : admitted ka g
                     (app ar1
                        (cons (branch_of ka (cons s nil) (cons a (cons r nil)))
                                    nil))
                     (S fuel) lo hi (length ar1) = true).
    { apply a_well_formed_tree_is_admitted.
      cbn [well_formed_grown] in Hgr. apply andb_true_iff in Hgr as [ Hs Hgr ].
      apply andb_true_iff in Hgr as [ Ha Hr ].
      apply (well_formed_of_branch ka g _ fuel (length ar1) lo hi (cons s nil)
               (cons a (cons r nil)) (nth_error_app_end _ ar1 _)).
      - discriminate.
      - unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ Hf _ ].
        apply Nat.leb_le in Hf. simpl. exact Hf.
      - reflexivity.
      - cbn [rising_strict]. apply andb_true_iff. split; [ exact Hs | reflexivity ].
      - cbn [chain]. apply andb_true_iff. split.
        + exact (well_formed_frame ka g fuel ar1 _ lo (Some s) a Ha).
        + exact (well_formed_frame ka g fuel ar1 _ (Some s) hi r Hr). }
    assert (Hok : arena_ok ka g
                    (app ar1 (cons (branch_of ka (cons s nil) (cons a (cons r nil)))
                                   nil)) = true).
    { unfold arena_ok. apply Nat.leb_le. rewrite length_app. simpl. lia. }
    rewrite Hok, Hadm. eexists; eexists; eexists. reflexivity.
  - eexists; eexists; eexists. reflexivity.
Qed.

(* insert_gate first rejects a walk bound above the declared depth, then
   runs insert_root and checks published on its result: height within the
   ceiling, arena within capacity, equal leaf depth at that height, and
   well_formed ordering. Subsequent calls and reads use the published
   height as their walk bound.

   The underlying insert_checked and insert_root retain their weaker
   checks. The gate rejects their skewed outputs and root splits above the
   height ceiling. On a published input below that ceiling, its checks
   accept every successful write, leaving arena and height exhaustion as
   refusal causes. *)

Definition published (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
                     (lo hi : Bound ka) (root : nat) : bool :=
  andb (Nat.leb h (depth g))
  (andb (arena_ok ka g ar)
  (andb (at_depth ka ar h root) (well_formed ka g ar h lo hi root))).

Definition insert_gate (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
                       (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
  : option (prod (Arena ka) (prod nat nat)) :=
  if Nat.leb h (depth g) then
    match insert_root ka g ar h lo hi root k v with
    | None => None
    | Some (pair ar' (pair nr h')) =>
        if published ka g ar' h' lo hi nr
        then Some (pair ar' (pair nr h')) else None
    end
  else None.

(* The empty leaf root at height zero is published under any geometry whose
   floors hold, which is where a composition's first gated write starts. *)
Lemma the_empty_root_is_published :
  forall (ka : KeyAlgebra) (g : Geometry) (lo hi : Bound ka),
    geometry_ok g = true ->
    published ka g (cons (leaf_of ka nil) nil) 0 lo hi 0 = true.
Proof.
  intros ka g lo hi Hg. unfold published.
  unfold geometry_ok in Hg. apply andb_true_iff in Hg as [ _ Hc ].
  unfold arena_ok. cbn [length]. rewrite Hc. reflexivity.
Qed.

(*| discharges: R-10-003 |*)
Theorem a_gated_insert_publishes_a_published_tree :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h' : nat),
    insert_gate ka g ar h lo hi root k v = Some (pair ar' (pair nr h')) ->
    published ka g ar' h' lo hi nr = true
    /\ h' <= depth g
    /\ at_depth ka ar' h' nr = true
    /\ well_formed ka g ar' h' lo hi nr = true.
Proof.
  intros ka g ar h lo hi root k v ar' nr h' H. unfold insert_gate in H.
  destruct (Nat.leb h (depth g)); [ | discriminate H ].
  destruct (insert_root ka g ar h lo hi root k v)
    as [ [ ar1 [ nr1 h1 ] ] | ]; [ | discriminate H ].
  destruct (published ka g ar1 h1 lo hi nr1) eqn:Ep; [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
  split; [ exact Ep | ].
  unfold published in Ep. apply andb_true_iff in Ep as [ Hd Ep ].
  apply andb_true_iff in Ep as [ _ Ep ]. apply andb_true_iff in Ep as [ Ha Ht ].
  split; [ apply Nat.leb_le; exact Hd | split; [ exact Ha | exact Ht ] ].
Qed.

(* A gated insert answers the logical map's insert at every key, on an input
   the gate published. *)
(*| discharges: R-10-003 |*)
Theorem a_gated_insert_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h' : nat) (q : Key ka),
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    within ka lo hi q = true ->
    insert_gate ka g ar h lo hi root k v = Some (pair ar' (pair nr h')) ->
    flatten ka ar' h' nr = ins ka k v (flatten ka ar h root)
    /\ lookup ka ar' h' nr q = look ka q (ins ka k v (flatten ka ar h root)).
Proof.
  intros ka g ar h lo hi root k v ar' nr h' q Hp Hk Hq H.
  unfold published in Hp. apply andb_true_iff in Hp as [ _ Hp ].
  apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ _ Ht ].
  unfold insert_gate in H.
  destruct (Nat.leb h (depth g)); [ | discriminate H ].
  destruct (insert_root ka g ar h lo hi root k v)
    as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
  destruct (published ka g ar1 h1 lo hi nr1); [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
  destruct (a_checked_root_insert_answers_the_logical_map ka g h ar lo hi root k v
              ar1 nr1 h1 q (a_well_formed_tree_is_admitted ka g h ar lo hi root Ht)
              Hk Hq E1)
    as [ _ [ Hf Hl ] ].
  split; [ exact Hf | exact Hl ].
Qed.

(* The gate's own checks never fire on an input it published: whenever the
   write answers with a height inside the declared ceiling, the gate
   publishes exactly that answer. *)
(*| discharges: R-10-003 |*)
Theorem the_gate_never_refuses_a_published_input_below_its_ceiling :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h' : nat),
    geometry_ok g = true ->
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    insert_root ka g ar h lo hi root k v = Some (pair ar' (pair nr h')) ->
    h' <= depth g ->
    insert_gate ka g ar h lo hi root k v = Some (pair ar' (pair nr h')).
Proof.
  intros ka g ar h lo hi root k v ar' nr h' Hg Hp Hk H Hd.
  unfold published in Hp. apply andb_true_iff in Hp as [ Hdepth Hp ].
  apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ Ha Ht ].
  unfold insert_gate. rewrite Hdepth, H.
  assert (Hpub : published ka g ar' h' lo hi nr = true).
  { unfold published. apply andb_true_iff. split; [ apply Nat.leb_le; exact Hd | ].
    apply andb_true_iff.
    split; [ exact (insert_root_arena_ok ka g h ar lo hi root k v ar' nr h' H) | ].
    apply andb_true_iff. split.
    - destruct (a_root_insert_keeps_the_leaves_at_one_depth ka g h ar lo hi h root
                  k v ar' nr h' Hg (le_n h) Ha H) as [ [ Hd1 Hh ] | [ Hd1 Hh ] ];
        rewrite Hh; exact Hd1.
    - exact (a_root_insert_keeps_a_well_formed_tree_well_formed ka g h ar lo hi
               root k v ar' nr
               h' Hg Ht Hk H). }
  rewrite Hpub. reflexivity.
Qed.

(* So a gated write from a published input is refused only for spent
   capacity: room in the arena for the walk's worst case and one level of
   headroom under the declared depth leave the gate nothing to refuse. *)
(*| discharges: R-10-003 |*)
Theorem a_published_insert_is_refused_only_for_spent_capacity :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat),
    geometry_ok g = true ->
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    length ar + S (2 * S h) <= arena_cap g ->
    S h <= depth g ->
    exists (ar' : Arena ka) (nr h' : nat),
      insert_gate ka g ar h lo hi root k v = Some (pair ar' (pair nr h')).
Proof.
  intros ka g ar h lo hi root k v Hg Hp Hk Hcap Hd.
  assert (Ht : well_formed ka g ar h lo hi root = true).
  { unfold published in Hp. apply andb_true_iff in Hp as [ _ Hp ].
    apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ _ Ht ].
    exact Ht. }
  destruct (a_well_formed_root_insert_is_refused_only_by_a_spent_arena ka g h ar
              lo hi
              root k v Hg Ht Hk Hcap) as [ ar' [ nr [ h' H ] ] ].
  exists ar', nr, h'.
  apply (the_gate_never_refuses_a_published_input_below_its_ceiling ka g ar h lo hi
           root k v ar' nr h' Hg Hp Hk H).
  destruct (insert_root_height ka g h ar lo hi root k v ar' nr h' H) as [ E | E ];
    rewrite E; lia.
Qed.

(* The declared depth bounds every gated call: a walk bound past it is
   refused before insert_root walks the tree, whatever the tree. *)
(*| discharges: R-10-003 |*)
Theorem the_gate_refuses_a_walk_bound_past_the_declared_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat),
    depth g < h ->
    insert_gate ka g ar h lo hi root k v = None.
Proof.
  intros ka g ar h lo hi root k v Hd. unfold insert_gate.
  replace -> (Nat.leb h (depth g)) with false
    by (apply Nat.leb_gt; exact Hd).
  reflexivity.
Qed.

(* Seek follows one routed path. An invalid address, a missing routed child
   or exhausted fuel returns None. A cycle along that path exhausts fuel.
   A miss returns Some None and a hit returns Some (Some value). *)

Fixpoint seek (ka : KeyAlgebra) (ar : Arena ka) (fuel b : nat) (k : Key ka)
  : option (option nat) :=
  match nth_error ar b with
  | None => None
  | Some nd =>
      if en_kids nd is nil then Some (look ka k (en_entries nd))
      else match fuel with
           | 0 => None
           | S f =>
               match nth_error (en_kids nd) (route ka k (en_seps nd)) with
               | None => None
               | Some c => seek ka ar f c k
               end
           end
  end.

(* Check the supplied height ceiling, then use that height as seek's fuel.
   The caller establishes the published invariant for the full tree. *)
Definition read_gate (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h root : nat)
                     (k : Key ka) : option (option nat) :=
  if Nat.leb h (depth g) then seek ka ar h root k else None.

Lemma lookup_forgets_a_refusal :
  forall (ka : KeyAlgebra) (ar : Arena ka) (fuel b : nat) (k : Key ka),
    lookup ka ar fuel b k
      = (if seek ka ar fuel b k is Some r then r else None).
Proof.
  intros ka ar fuel. induction fuel as [ | f IH ]; intros b k;
    cbn [lookup seek]; destruct (nth_error ar b) as [ nd | ]; try reflexivity;
    destruct (en_kids nd) as [ | c cs ]; try reflexivity.
  destruct (nth_error (cons c cs) (route ka k (en_seps nd))) as [ x | ];
    [ exact (IH x k) | reflexivity ].
Qed.

(*| discharges: R-10-003 |*)
Theorem an_admitted_tree_refuses_no_read :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    seek ka ar fuel b k = Some (lookup ka ar fuel b k).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar lo hi b k H;
    cbn [admitted] in H; cbn [seek lookup];
    destruct (nth_error ar b) as [ nd | ] eqn:Eb; try discriminate H;
    apply andb_true_iff in H as [ Hf H ].
  - destruct (en_kids nd) as [ | c cs ]; [ reflexivity | discriminate H ].
  - destruct (en_kids nd) as [ | c cs ] eqn:Ek; [ reflexivity | ].
    apply andb_true_iff in H as [ _ Hc ].
    destruct (node_fits_branch_len ka g nd c cs Ek Hf) as [ _ Hq ].
    destruct (chain_at ka _ (en_seps nd) (cons c cs) lo hi
                (route ka k (en_seps nd)) Hc (route_le ka k (en_seps nd)))
      as [ x [ Ex Hx ] ].
    rewrite Ex. exact (IH ar _ _ x k Hx).
Qed.

(*| discharges: R-10-003 |*)
Corollary a_refused_read_names_an_unadmitted_tree :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka),
    seek ka ar fuel b k = None ->
    admitted ka g ar fuel lo hi b = false.
Proof.
  intros ka g fuel ar lo hi b k H.
  destruct (admitted ka g ar fuel lo hi b) eqn:E; [ | reflexivity ].
  rewrite (an_admitted_tree_refuses_no_read ka g fuel ar lo hi b k E) in H.
  discriminate H.
Qed.

(* On an admitted tree a read answers the logical map, so a `Some None` is a
   miss the map itself makes and never a structural defect. *)
(*| discharges: R-10-003 |*)
Theorem a_read_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    seek ka ar fuel b k = Some (look ka k (flatten ka ar fuel b)).
Proof.
  intros ka g fuel ar lo hi b k H Hk.
  rewrite (an_admitted_tree_refuses_no_read ka g fuel ar lo hi b k H).
  rewrite (lookup_answers_the_logical_map ka g fuel ar lo hi b k H Hk).
  reflexivity.
Qed.

(*| discharges: R-10-003 |*)
Theorem a_gated_read_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka),
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    read_gate ka g ar h root k = Some (look ka k (flatten ka ar h root)).
Proof.
  intros ka g ar h lo hi root k Hp Hk.
  unfold published in Hp. apply andb_true_iff in Hp as [ Hd Hp ].
  apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ _ Ht ].
  unfold read_gate. rewrite Hd.
  exact (a_read_answers_the_logical_map ka g h ar lo hi root k
           (a_well_formed_tree_is_admitted ka g h ar lo hi root Ht) Hk).
Qed.

(*| discharges: R-10-003 |*)
Lemma a_gated_read_refuses_a_walk_bound_past_the_declared_depth :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h root : nat)
         (k : Key ka),
    depth g < h -> read_gate ka g ar h root k = None.
Proof.
  intros ka g ar h root k Hd. unfold read_gate.
  replace -> (Nat.leb h (depth g)) with false
    by (apply Nat.leb_gt; exact Hd).
  reflexivity.
Qed.

(* =========================================================================
   Lazy copy-on-write deletion, sorted-batch updates, and canonical
   history-independent compaction (R-10-003, R-10-004, R-10-010).
   ========================================================================= *)

Fixpoint del (ka : KeyAlgebra) (k : Key ka) (ix : Index ka) : Index ka :=
  match ix with
  | nil => nil
  | cons e r =>
      if key_eqb ka k (fst e) then del ka k r else cons e (del ka k r)
  end.

Lemma del_app :
  forall (ka : KeyAlgebra) (k : Key ka) (l r : Index ka),
    del ka k (app l r) = app (del ka k l) (del ka k r).
Proof.
  intros ka k l. induction l as [ | e s IH ]; intros r; simpl; [ reflexivity | ].
  destruct (key_eqb ka k (fst e)); simpl; rewrite (IH r); reflexivity.
Qed.

Lemma del_below :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    keys_below ka k ix = true -> del ka k ix = ix.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  unfold keys_below in H. simpl in H. apply andb_true_iff in H as [ He Hr ].
  simpl. rewrite (key_lt_neq ka (fst e) k He). rewrite (IH Hr). reflexivity.
Qed.

Lemma del_above :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    keys_above ka k ix = true -> del ka k ix = ix.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  unfold keys_above in H. simpl in H. apply andb_true_iff in H as [ He Hr ].
  simpl. rewrite (key_lt_ne ka k (fst e) He). rewrite (IH Hr). reflexivity.
Qed.

Lemma del_into_left :
  forall (ka : KeyAlgebra) (k : Key ka) (l r : Index ka),
    keys_above ka k r = true ->
    del ka k (app l r) = app (del ka k l) r.
Proof.
  intros ka k l r H. rewrite del_app. rewrite (del_above ka k r H). reflexivity.
Qed.

Lemma del_into_right :
  forall (ka : KeyAlgebra) (k : Key ka) (l r : Index ka),
    keys_below ka k l = true ->
    del ka k (app l r) = app l (del ka k r).
Proof.
  intros ka k l r H. rewrite del_app. rewrite (del_below ka k l H). reflexivity.
Qed.

(*| discharges: R-10-003 |*)
Theorem the_deleted_key_is_absent :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    look ka k (del ka k ix) = None.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; [ reflexivity | ].
  simpl. destruct (key_eqb ka k (fst e)) eqn:Ek; [ exact IH | ].
  simpl. rewrite Ek. exact IH.
Qed.

(*| discharges: R-10-003 |*)
Theorem delete_moves_no_other_key :
  forall (ka : KeyAlgebra) (k j : Key ka) (ix : Index ka),
    key_eqb ka j k = false -> look ka j (del ka k ix) = look ka j ix.
Proof.
  intros ka k j ix Hjk. induction ix as [ | e r IH ]; [ reflexivity | ].
  simpl. destruct (key_eqb ka k (fst e)) eqn:Ek.
  - rewrite <- (key_eqb_true ka k (fst e) Ek). rewrite Hjk. exact IH.
  - simpl. destruct (key_eqb ka j (fst e)); [ reflexivity | exact IH ].
Qed.

Lemma del_absent :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    look ka k ix = None -> del ka k ix = ix.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  simpl in H |- *. destruct (key_eqb ka k (fst e)); [ discriminate H | ].
  rewrite (IH H). reflexivity.
Qed.

Lemma del_ins_absent :
  forall (ka : KeyAlgebra) (k : Key ka) (v : nat) (ix : Index ka),
    look ka k ix = None -> del ka k (ins ka k v ix) = ix.
Proof.
  intros ka k v ix. induction ix as [ | e r IH ]; intros H.
  - simpl. rewrite (key_eqb_refl ka k). reflexivity.
  - simpl in H. destruct (key_eqb ka k (fst e)) eqn:Ek; [ discriminate H | ].
    simpl. rewrite Ek. destruct (key_leb ka k (fst e)) eqn:El.
    + simpl. rewrite (key_eqb_refl ka k). rewrite Ek.
      rewrite (del_absent ka k r H). reflexivity.
    + simpl. rewrite Ek. rewrite (IH H). reflexivity.
Qed.

Lemma del_keeps_ge_all :
  forall (ka : KeyAlgebra) (j k : Key ka) (ix : Index ka),
    ge_all ka j ix = true -> ge_all ka j (del ka k ix) = true.
Proof.
  intros ka j k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  simpl in H. apply andb_true_iff in H as [ He Hr ].
  simpl. destruct (key_eqb ka k (fst e)); [ exact (IH Hr) | ].
  simpl. apply andb_true_iff. split; [ exact He | exact (IH Hr) ].
Qed.

(*| discharges: R-10-003 |*)
Theorem deleting_preserves_the_order :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    sorted ka ix = true -> sorted ka (del ka k ix) = true.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; intros H; [ reflexivity | ].
  simpl in H. apply andb_true_iff in H as [ Hg Hr ].
  simpl. destruct (key_eqb ka k (fst e)); [ exact (IH Hr) | ].
  simpl. apply andb_true_iff.
  split; [ exact (del_keeps_ge_all ka (fst e) k r Hg) | exact (IH Hr) ].
Qed.

Lemma del_within :
  forall (ka : KeyAlgebra) (lo hi : Bound ka) (k : Key ka) (ix : Index ka),
    entries_within ka lo hi ix = true ->
    entries_within ka lo hi (del ka k ix) = true.
Proof.
  intros ka lo hi k ix H. unfold entries_within in *.
  induction ix as [ | e r IH ]; [ reflexivity | ].
  cbn [all_of] in H. apply andb_true_iff in H as [ He Hr ].
  cbn [del]. destruct (key_eqb ka k (fst e)); [ exact (IH Hr) | ].
  cbn [all_of]. apply andb_true_iff. split; [ exact He | exact (IH Hr) ].
Qed.

Lemma length_del :
  forall (ka : KeyAlgebra) (k : Key ka) (ix : Index ka),
    length (del ka k ix) <= length ix.
Proof.
  intros ka k ix. induction ix as [ | e r IH ]; [ simpl; lia | ].
  cbn [del]. destruct (key_eqb ka k (fst e)); simpl; lia.
Qed.

Fixpoint delete_tree (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                     (fuel b : nat) (k : Key ka)
  : option (prod (Arena ka) (Grown ka)) :=
  match nth_error ar b with
  | None => None
  | Some nd =>
      if en_kids nd is nil then publish_leaf ka g ar (del ka k (en_entries nd))
      else match fuel with
           | 0 => None
           | S f =>
               let j := route ka k (en_seps nd) in
               match nth_error (en_kids nd) j with
               | None => None
               | Some c =>
                   match delete_tree ka g ar f c k with
                   | None => None
                   | Some (pair ar1 (pair a sp)) =>
                       match splice ka j a sp (en_seps nd) (en_kids nd) with
                       | pair ss' cs' => publish_branch ka g ar1 ss' cs'
                       end
                   end
               end
           end
  end.

Definition delete_checked (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                          (fuel : nat) (lo hi : Bound ka) (b : nat)
                          (k : Key ka)
  : option (prod (Arena ka) (Grown ka)) :=
  match delete_tree ka g ar fuel b k with
  | None => None
  | Some (pair ar' gr) =>
      if andb (arena_ok ka g ar') (admitted_grown ka g ar' fuel lo hi gr)
      then Some (pair ar' gr) else None
  end.

Definition delete_root (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                       (fuel : nat) (lo hi : Bound ka) (b : nat)
                       (k : Key ka)
  : option (prod (Arena ka) (prod nat nat)) :=
  match delete_checked ka g ar fuel lo hi b k with
  | None => None
  | Some (pair ar' (pair a None)) => Some (pair ar' (pair a fuel))
  | Some (pair ar' (pair a (Some (pair s r)))) =>
      match alloc ka g ar' (branch_of ka (cons s nil) (cons a (cons r nil))) with
      | None => None
      | Some (pair nr ar'') =>
          if andb (arena_ok ka g ar'')
                  (admitted ka g ar'' (S fuel) lo hi nr)
          then Some (pair ar'' (pair nr (S fuel))) else None
      end
  end.

Definition delete_gate (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
                       (lo hi : Bound ka) (root : nat) (k : Key ka)
  : option (prod (Arena ka) (prod nat nat)) :=
  if Nat.leb h (depth g) then
    match delete_root ka g ar h lo hi root k with
    | None => None
    | Some (pair ar' (pair nr h')) =>
        if published ka g ar' h' lo hi nr
        then Some (pair ar' (pair nr h')) else None
    end
  else None.

(*| discharges: R-10-010 |*)
Lemma a_delete_only_appends :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (b : nat) (k : Key ka) (ar' : Arena ka) (gr : Grown ka),
    delete_tree ka g ar fuel b k = Some (pair ar' gr) -> appended ka ar ar'.
Proof.
  intros ka g fuel. induction fuel as [ | f IH ]; intros ar b k ar' gr H;
    simpl in H; destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_appended ka g ar _ ar' gr H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_appended ka g ar _ ar' gr H).
    + destruct (nth_error (cons c cs) (route ka k (en_seps nd))) as [ x | ];
        [ | discriminate H ].
      destruct (delete_tree ka g ar f x k) as [ [ ar1 [ a sp ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a sp (en_seps nd)
                       (cons c cs)) as [ ss' cs' ].
      apply (appended_trans ka ar ar1 ar').
      * exact (IH ar x k ar1 (pair a sp) E1).
      * exact (publish_branch_appended ka g ar1 ss' cs' ar' gr H).
Qed.

(*| discharges: R-10-010 |*)
Theorem a_retained_root_survives_a_later_delete :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (snap b : nat) (k : Key ka)
         (ar' : Arena ka) (gr : Grown ka) (q : Key ka),
    admitted ka g ar fuel lo hi snap = true ->
    delete_tree ka g ar fuel b k = Some (pair ar' gr) ->
    lookup ka ar' fuel snap q = lookup ka ar fuel snap q
    /\ flatten ka ar' fuel snap = flatten ka ar fuel snap
    /\ admitted ka g ar' fuel lo hi snap = true.
Proof.
  intros ka g fuel ar lo hi snap b k ar' gr q Hadm Hdel.
  destruct (a_delete_only_appends ka g fuel ar b k ar' gr Hdel) as [ ext He ].
  rewrite He. split; [ | split ].
  - exact (lookup_frame ka fuel ar ext snap q
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (flatten_frame ka fuel ar ext snap
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (admitted_frame ka g fuel ar ext lo hi snap Hadm).
Qed.

(*| discharges: R-10-003 |*)
Lemma a_delete_publishes_spanning_nodes :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (b : nat) (k : Key ka) (ar' : Arena ka) (a : nat)
         (sp : option (prod (Key ka) nat)),
    spans ka ar fuel b = true ->
    delete_tree ka g ar fuel b k = Some (pair ar' (pair a sp)) ->
    spans ka ar' fuel a = true
    /\ (forall (s r : _), sp = Some (pair s r) -> spans ka ar' fuel r = true).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar b k ar' a sp Hs H; simpl in Hs, H;
    destruct (nth_error ar b) as [ nd | ]; try discriminate H.
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_spans ka g ar _ ar' a sp 0 H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_spans ka g ar _ ar' a sp (S f) H).
    + destruct (nth_error (cons c cs) (route ka k (en_seps nd)))
        as [ x | ] eqn:Ex; [ | discriminate H ].
      destruct (delete_tree ka g ar f x k) as [ [ ar1 [ a0 sp0 ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (splice ka (route ka k (en_seps nd)) a0 sp0 (en_seps nd)
                       (cons c cs)) as [ ss' cs' ] eqn:Esp.
      assert (Hx : spans ka ar f x = true)
        by exact (all_of_elim (spans ka ar f) (cons c cs) x Hs
                    (nth_error_mem (cons c cs) (route ka k (en_seps nd)) x Ex)).
      destruct (IH ar x k ar1 a0 sp0 Hx E1) as [ Ha0 Hr0 ].
      destruct (a_delete_only_appends ka g f ar x k ar1 (pair a0 sp0) E1)
        as [ ext He ].
      assert (Hkids : all_of (spans ka ar1 f) (cons c cs) = true).
      { rewrite He.
        apply (all_of_mono nat (spans ka ar f) (spans ka (app ar ext) f));
          [ intros y Hy; exact (spans_frame ka f ar ext y Hy) | exact Hs ]. }
      apply (publish_branch_spans ka g f ar1 ss' cs' ar' a sp); [ | exact H ].
      exact (splice_spans ka f ar1 (route ka k (en_seps nd)) a0 sp0
               (en_seps nd) (cons c cs) ss' cs' Hkids Ha0 Hr0 Esp).
Qed.

(*| discharges: R-10-003 |*)
Theorem a_delete_represents_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka)
         (ar' : Arena ka) (gr : Grown ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    delete_tree ka g ar fuel b k = Some (pair ar' gr) ->
    flatten_grown ka ar' fuel gr = del ka k (flatten ka ar fuel b).
Proof.
  intros ka g fuel. induction fuel as [ | f IH ];
    intros ar lo hi b k ar' gr Hadm Hw H;
    simpl in Hadm, H |- *;
    destruct (nth_error ar b) as [ nd | ]; try discriminate H;
    apply andb_true_iff in Hadm as [ _ Hadm ].
  - destruct (en_kids nd) as [ | c cs ]; [ | discriminate H ].
    exact (publish_leaf_flattens ka g ar _ ar' gr 0 H).
  - destruct (en_kids nd) as [ | c cs ].
    + exact (publish_leaf_flattens ka g ar _ ar' gr (S f) H).
    + apply andb_true_iff in Hadm as [ Hrise Hchain ].
      destruct (chain_splits ka g f ar (en_seps nd) (cons c cs) lo hi k
                  Hrise Hchain Hw)
        as [ P [ Q [ x [ lo' [ hi' [ Hcat [ Hlen
             [ Hadm' [ Hw' [ Hbelow Habove ] ] ] ] ] ] ] ] ] ].
      assert (Hkids : all_of (spans ka ar f) (cons c cs) = true)
        by exact (chain_all ka (admitted ka g ar f) (spans ka ar f)
                    (en_seps nd) (cons c cs) lo hi
                    (fun l h y Hy => admitted_spans ka g f ar l h y Hy) Hchain).
      rewrite Hcat in Hkids, H |- *. rewrite <- Hlen, nth_error_app_mid in H.
      destruct (delete_tree ka g ar f x k) as [ [ ar1 [ a sp ] ] | ] eqn:E1;
        [ | discriminate H ].
      destruct (a_delete_publishes_spanning_nodes ka g f ar x k ar1 a sp
                  (admitted_spans ka g f ar lo' hi' x Hadm') E1) as [ Ha Hr ].
      rewrite (publish_spliced_branch_flattens ka g f ar ar1 (en_seps nd) P Q x a sp
                 ar' gr Hkids (a_delete_only_appends ka g f ar x k ar1 _ E1) Ha Hr H).
      rewrite flat_map_app, flat_map_cons.
      rewrite (del_into_right ka k _ _ Hbelow), (del_into_left ka k _ _ Habove).
      rewrite (IH ar lo' hi' x k ar1 (pair a sp) Hadm' Hw' E1). reflexivity.
Qed.

Theorem a_checked_delete_publishes_an_admitted_result :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka)
         (ar' : Arena ka) (gr : Grown ka),
    delete_checked ka g ar fuel lo hi b k = Some (pair ar' gr) ->
    arena_ok ka g ar' = true
    /\ admitted_grown ka g ar' fuel lo hi gr = true
    /\ delete_tree ka g ar fuel b k = Some (pair ar' gr).
Proof.
  intros ka g fuel ar lo hi b k ar' gr H. unfold delete_checked in H.
  destruct (delete_tree ka g ar fuel b k) as [ [ ar1 gr1 ] | ];
    [ | discriminate H ].
  destruct (andb (arena_ok ka g ar1) (admitted_grown ka g ar1 fuel lo hi gr1))
    eqn:E2; [ | discriminate H ].
  injection H as H1 H2. apply andb_true_iff in E2 as [ EA EB ].
  rewrite <- H1. rewrite <- H2.
  split; [ exact EA | split; [ exact EB | reflexivity ] ].
Qed.

(*| discharges: R-10-003, R-10-010 |*)
Theorem a_checked_root_delete_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka)
         (ar2 : Arena ka) (root height : nat) (q : Key ka),
    admitted ka g ar fuel lo hi b = true ->
    within ka lo hi k = true ->
    within ka lo hi q = true ->
    delete_root ka g ar fuel lo hi b k = Some (pair ar2 (pair root height)) ->
    admitted ka g ar2 height lo hi root = true
    /\ flatten ka ar2 height root = del ka k (flatten ka ar fuel b)
    /\ lookup ka ar2 height root q
       = look ka q (del ka k (flatten ka ar fuel b)).
Proof.
  intros ka g fuel ar lo hi b k ar2 root height q Hadm Hk Hq H.
  unfold delete_root in H.
  destruct (delete_checked ka g ar fuel lo hi b k)
    as [ [ ar1 gr ] | ] eqn:E; [ | discriminate H ].
  destruct (a_checked_delete_publishes_an_admitted_result ka g fuel ar lo hi b
              k ar1 gr E) as [ _ [ Hag Hedit ] ].
  rewrite <- (a_delete_represents_the_logical_map ka g fuel ar lo hi b k ar1 gr
                Hadm Hk Hedit).
  exact (checked_root_answers_the_grown_map ka g fuel ar1 lo hi gr ar2 root height q
           Hag Hq H).
Qed.

(*| discharges: R-10-003 |*)
Theorem a_gated_delete_publishes_a_published_tree :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka)
         (ar' : Arena ka) (nr h' : nat),
    delete_gate ka g ar h lo hi root k = Some (pair ar' (pair nr h')) ->
    published ka g ar' h' lo hi nr = true
    /\ h' <= depth g
    /\ at_depth ka ar' h' nr = true
    /\ well_formed ka g ar' h' lo hi nr = true.
Proof.
  intros ka g ar h lo hi root k ar' nr h' H. unfold delete_gate in H.
  destruct (Nat.leb h (depth g)); [ | discriminate H ].
  destruct (delete_root ka g ar h lo hi root k)
    as [ [ ar1 [ nr1 h1 ] ] | ]; [ | discriminate H ].
  destruct (published ka g ar1 h1 lo hi nr1) eqn:Ep; [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
  split; [ exact Ep | ].
  unfold published in Ep. apply andb_true_iff in Ep as [ Hd Ep ].
  apply andb_true_iff in Ep as [ _ Ep ]. apply andb_true_iff in Ep as [ Ha Ht ].
  split; [ apply Nat.leb_le; exact Hd | split; [ exact Ha | exact Ht ] ].
Qed.

(*| discharges: R-10-003 |*)
Theorem a_gated_delete_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka)
         (ar' : Arena ka) (nr h' : nat) (q : Key ka),
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    within ka lo hi q = true ->
    delete_gate ka g ar h lo hi root k = Some (pair ar' (pair nr h')) ->
    flatten ka ar' h' nr = del ka k (flatten ka ar h root)
    /\ lookup ka ar' h' nr q = look ka q (del ka k (flatten ka ar h root)).
Proof.
  intros ka g ar h lo hi root k ar' nr h' q Hp Hk Hq H.
  unfold published in Hp. apply andb_true_iff in Hp as [ _ Hp ].
  apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ _ Ht ].
  unfold delete_gate in H.
  destruct (Nat.leb h (depth g)); [ | discriminate H ].
  destruct (delete_root ka g ar h lo hi root k)
    as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
  destruct (published ka g ar1 h1 lo hi nr1); [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3.
  destruct (a_checked_root_delete_answers_the_logical_map ka g h ar lo hi root k
              ar1 nr1 h1 q (a_well_formed_tree_is_admitted ka g h ar lo hi root Ht)
              Hk Hq E1)
    as [ _ [ Hf Hl ] ].
  split; [ exact Hf | exact Hl ].
Qed.

(* -------------------------------------------------------------------------
   Sorted-batch copy-on-write updates (R-10-003, R-10-004, R-10-010).
   ------------------------------------------------------------------------- *)

Lemma insert_root_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel : nat) (ar : Arena ka)
         (lo hi : Bound ka) (b : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h : nat),
    insert_root ka g ar fuel lo hi b k v = Some (pair ar' (pair nr h)) ->
    appended ka ar ar'.
Proof.
  intros ka g fuel ar lo hi b k v ar' nr h H. unfold insert_root in H.
  destruct (insert_checked ka g ar fuel lo hi b k v)
    as [ [ ar1 [ a [ [ s r ] | ] ] ] | ] eqn:E1; [ | | discriminate H ].
  - destruct (alloc ka g ar1 (branch_of ka (cons s nil) (cons a (cons r nil))))
      as [ [ nr0 ar2 ] | ] eqn:E2; [ | discriminate H ].
    destruct (andb (arena_ok ka g ar2) (admitted ka g ar2 (S fuel) lo hi nr0));
      [ | discriminate H ].
    injection H as H1 _ _. rewrite <- H1.
    destruct (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi b
                k v ar1 _ E1) as [ _ [ _ Hins ] ].
    exact (appended_trans ka ar ar1 ar2
             (an_insert_only_appends ka g fuel ar b k v ar1 _ Hins)
             (proj1 (alloc_appended ka g ar1 _ nr0 ar2 E2))).
  - injection H as H1 _ _. rewrite <- H1.
    destruct (a_checked_insert_publishes_an_admitted_result ka g fuel ar lo hi b
                k v ar1 _ E1) as [ _ [ _ Hins ] ].
    exact (an_insert_only_appends ka g fuel ar b k v ar1 _ Hins).
Qed.

Lemma insert_gate_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
         (ar' : Arena ka) (nr h' : nat),
    insert_gate ka g ar h lo hi root k v = Some (pair ar' (pair nr h')) ->
    appended ka ar ar'.
Proof.
  intros ka g ar h lo hi root k v ar' nr h' H. unfold insert_gate in H.
  destruct (Nat.leb h (depth g)); [ | discriminate H ].
  destruct (insert_root ka g ar h lo hi root k v)
    as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
  destruct (published ka g ar1 h1 lo hi nr1); [ | discriminate H ].
  injection H as H1 H2 H3. rewrite <- H1.
  exact (insert_root_appended ka g h ar lo hi root k v ar1 nr1 h1 E1).
Qed.

Definition batch_sorted_within (ka : KeyAlgebra) (lo hi : Bound ka)
                               (batch : Index ka) : bool :=
  andb (sorted ka batch) (entries_within ka lo hi batch).

Fixpoint insert_batch_steps (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                            (h : nat) (lo hi : Bound ka) (root : nat)
                            (batch : Index ka)
  : option (prod (Arena ka) (prod nat nat)) :=
  match batch with
  | nil =>
      if published ka g ar h lo hi root
      then Some (pair ar (pair root h)) else None
  | cons e rest =>
      match insert_gate ka g ar h lo hi root (fst e) (snd e) with
      | None => None
      | Some (pair ar1 (pair nr1 h1)) =>
          insert_batch_steps ka g ar1 h1 lo hi nr1 rest
      end
  end.

Definition insert_batch_gate (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                             (h : nat) (lo hi : Bound ka) (root : nat)
                             (batch : Index ka)
  : option (prod (Arena ka) (prod nat nat)) :=
  if batch_sorted_within ka lo hi batch
  then insert_batch_steps ka g ar h lo hi root batch
  else None.

Lemma insert_batch_steps_appended :
  forall (ka : KeyAlgebra) (g : Geometry) (batch : Index ka)
         (ar : Arena ka) (h : nat) (lo hi : Bound ka) (root : nat)
         (ar' : Arena ka) (nr h' : nat),
    insert_batch_steps ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    appended ka ar ar'.
Proof.
  intros ka g batch. induction batch as [ | e rest IH ];
    intros ar h lo hi root ar' nr h' H; cbn [insert_batch_steps] in H.
  - destruct (published ka g ar h lo hi root); [ | discriminate H ].
    injection H as H1 _ _. rewrite <- H1. exists nil.
    rewrite app_nil_r. reflexivity.
  - destruct (insert_gate ka g ar h lo hi root (fst e) (snd e))
      as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
    exact (appended_trans ka ar ar1 ar'
             (insert_gate_appended ka g ar h lo hi root (fst e) (snd e)
                ar1 nr1 h1 E1)
             (IH ar1 h1 lo hi nr1 ar' nr h' H)).
Qed.

(*| discharges: R-10-010 |*)
Theorem an_insert_batch_only_appends :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (batch : Index ka)
         (ar' : Arena ka) (nr h' : nat),
    insert_batch_gate ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    appended ka ar ar'.
Proof.
  intros ka g ar h lo hi root batch ar' nr h' H. unfold insert_batch_gate in H.
  destruct (batch_sorted_within ka lo hi batch); [ | discriminate H ].
  exact (insert_batch_steps_appended ka g batch ar h lo hi root ar' nr h' H).
Qed.

(*| discharges: R-10-010 |*)
Theorem a_retained_root_survives_a_later_insert_batch :
  forall (ka : KeyAlgebra) (g : Geometry) (fuel h : nat) (ar : Arena ka)
         (lo hi : Bound ka) (snap root : nat) (batch : Index ka)
         (ar' : Arena ka) (nr h' : nat) (q : Key ka),
    admitted ka g ar fuel lo hi snap = true ->
    insert_batch_gate ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    lookup ka ar' fuel snap q = lookup ka ar fuel snap q
    /\ flatten ka ar' fuel snap = flatten ka ar fuel snap
    /\ admitted ka g ar' fuel lo hi snap = true.
Proof.
  intros ka g fuel h ar lo hi snap root batch ar' nr h' q Hadm Hb.
  destruct (an_insert_batch_only_appends ka g ar h lo hi root batch ar' nr h' Hb)
    as [ ext He ].
  rewrite He. split; [ | split ].
  - exact (lookup_frame ka fuel ar ext snap q
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (flatten_frame ka fuel ar ext snap
             (admitted_spans ka g fuel ar lo hi snap Hadm)).
  - exact (admitted_frame ka g fuel ar ext lo hi snap Hadm).
Qed.

Lemma insert_batch_steps_published :
  forall (ka : KeyAlgebra) (g : Geometry) (batch : Index ka)
         (ar : Arena ka) (h : nat) (lo hi : Bound ka) (root : nat)
         (ar' : Arena ka) (nr h' : nat),
    insert_batch_steps ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    published ka g ar' h' lo hi nr = true.
Proof.
  intros ka g batch. induction batch as [ | e rest IH ];
    intros ar h lo hi root ar' nr h' H; cbn [insert_batch_steps] in H.
  - destruct (published ka g ar h lo hi root) eqn:Ep; [ | discriminate H ].
    injection H as H1 H2 H3. rewrite <- H1, <- H2, <- H3. exact Ep.
  - destruct (insert_gate ka g ar h lo hi root (fst e) (snd e))
      as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
    exact (IH ar1 h1 lo hi nr1 ar' nr h' H).
Qed.

(*| discharges: R-10-003, R-10-004 |*)
Theorem a_gated_insert_batch_publishes_a_published_tree :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (batch : Index ka)
         (ar' : Arena ka) (nr h' : nat),
    insert_batch_gate ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    published ka g ar' h' lo hi nr = true
    /\ batch_sorted_within ka lo hi batch = true.
Proof.
  intros ka g ar h lo hi root batch ar' nr h' H. unfold insert_batch_gate in H.
  destruct (batch_sorted_within ka lo hi batch); [ | discriminate H ].
  split; [ | reflexivity ].
  exact (insert_batch_steps_published ka g batch ar h lo hi root ar' nr h' H).
Qed.

Lemma insert_batch_steps_flatten :
  forall (ka : KeyAlgebra) (g : Geometry) (batch : Index ka)
         (ar : Arena ka) (h : nat) (lo hi : Bound ka) (root : nat)
         (ar' : Arena ka) (nr h' : nat),
    published ka g ar h lo hi root = true ->
    entries_within ka lo hi batch = true ->
    insert_batch_steps ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    flatten ka ar' h' nr = ins_all ka batch (flatten ka ar h root).
Proof.
  intros ka g batch. induction batch as [ | e rest IH ];
    intros ar h lo hi root ar' nr h' Hp Hw H;
    cbn [insert_batch_steps ins_all] in H |- *.
  - rewrite Hp in H. injection H as H1 H2 H3.
    rewrite <- H1, <- H2, <- H3. reflexivity.
  - unfold entries_within in Hw. cbn [all_of] in Hw.
    apply andb_true_iff in Hw as [ He Hrest ].
    destruct (insert_gate ka g ar h lo hi root (fst e) (snd e))
      as [ [ ar1 [ nr1 h1 ] ] | ] eqn:E1; [ | discriminate H ].
    pose proof (proj1 (a_gated_insert_publishes_a_published_tree
                         ka g ar h lo hi root (fst e) (snd e) ar1 nr1 h1 E1))
      as Hp1.
    pose proof (proj1 (a_gated_insert_answers_the_logical_map
                         ka g ar h lo hi root (fst e) (snd e) ar1 nr1 h1 (fst e)
                         Hp He He E1))
      as Hf1.
    rewrite <- Hf1.
    exact (IH ar1 h1 lo hi nr1 ar' nr h' Hp1 Hrest H).
Qed.

(*| discharges: R-10-003, R-10-004 |*)
Theorem a_gated_insert_batch_answers_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (batch : Index ka)
         (ar' : Arena ka) (nr h' : nat) (q : Key ka),
    published ka g ar h lo hi root = true ->
    within ka lo hi q = true ->
    insert_batch_gate ka g ar h lo hi root batch
      = Some (pair ar' (pair nr h')) ->
    flatten ka ar' h' nr = ins_all ka batch (flatten ka ar h root)
    /\ lookup ka ar' h' nr q
       = look ka q (ins_all ka batch (flatten ka ar h root)).
Proof.
  intros ka g ar h lo hi root batch ar' nr h' q Hp Hq H.
  destruct (a_gated_insert_batch_publishes_a_published_tree
              ka g ar h lo hi root batch ar' nr h' H) as [ Hp' Hb ].
  unfold batch_sorted_within in Hb. apply andb_true_iff in Hb as [ _ Hw ].
  unfold insert_batch_gate in H.
  destruct (batch_sorted_within ka lo hi batch); [ | discriminate H ].
  pose proof (insert_batch_steps_flatten ka g batch ar h lo hi root ar' nr h'
                Hp Hw H) as Hflat.
  split; [ exact Hflat | ].
  unfold published in Hp'. apply andb_true_iff in Hp' as [ _ Hp' ].
  apply andb_true_iff in Hp' as [ _ Hp' ]. apply andb_true_iff in Hp' as [ _ Ht' ].
  rewrite (lookup_answers_the_logical_map ka g h' ar' lo hi nr q
             (a_well_formed_tree_is_admitted ka g h' ar' lo hi nr Ht') Hq).
  rewrite Hflat. reflexivity.
Qed.

(* -------------------------------------------------------------------------
   Canonical history-independent compaction (R-10-003, R-10-010).
   ------------------------------------------------------------------------- *)

Lemma ins_at_end :
  forall (ka : KeyAlgebra) (e : prod (Key ka) nat) (acc : Index ka),
    keys_below ka (fst e) acc = true ->
    ins ka (fst e) (snd e) acc = app acc (cons e nil).
Proof.
  intros ka [ k v ] acc H. simpl in *.
  rewrite <- (app_nil_r acc) at 1.
  rewrite (ins_into_right ka k v acc nil H). reflexivity.
Qed.

Lemma keys_below_snoc :
  forall (ka : KeyAlgebra) (k : Key ka) (acc : Index ka)
         (e : prod (Key ka) nat),
    keys_below ka k acc = true ->
    key_lt ka (fst e) k = true ->
    keys_below ka k (app acc (cons e nil)) = true.
Proof.
  intros ka k acc e H1 H2. unfold keys_below in *.
  rewrite all_of_app. simpl. rewrite H1, H2. reflexivity.
Qed.

Lemma ins_all_sorted_acc :
  forall (ka : KeyAlgebra) (entries acc : Index ka),
    sorted ka entries = true ->
    all_of (fun x => keys_below ka (fst x) acc) entries = true ->
    ins_all ka entries acc = app acc entries.
Proof.
  intros ka entries. induction entries as [ | e r IH ]; intros acc Hs Hall.
  - simpl. rewrite app_nil_r. reflexivity.
  - cbn [sorted all_of] in Hs, Hall.
    apply andb_true_iff in Hs as [ Hg Hs ].
    apply andb_true_iff in Hall as [ He Hr ].
    rewrite ge_all_is_keys_above in Hg. unfold keys_above in Hg.
    cbn [ins_all]. rewrite (ins_at_end ka e acc He).
    rewrite (IH (app acc (cons e nil)) Hs).
    + rewrite <- app_assoc. reflexivity.
    + apply (all_of_both _ (fun x => keys_below ka (fst x) acc)
                           (fun x => key_lt ka (fst e) (fst x)));
        [ intros x H1 H2; exact (keys_below_snoc ka (fst x) acc e H1 H2)
        | exact Hr | exact Hg ].
Qed.

Lemma ins_all_sorted_nil :
  forall (ka : KeyAlgebra) (entries : Index ka),
    sorted ka entries = true -> ins_all ka entries nil = entries.
Proof.
  intros ka entries Hs.
  exact (ins_all_sorted_acc ka entries nil Hs
           (all_of_const _ _ entries (fun _ => eq_refl))).
Qed.

Definition compact_from_entries (ka : KeyAlgebra) (g : Geometry)
                                (lo hi : Bound ka) (entries : Index ka)
  : option (prod (Arena ka) (prod nat nat)) :=
  if geometry_ok g then
    insert_batch_gate ka g (cons (leaf_of ka nil) nil) 0 lo hi 0 entries
  else None.

Definition compact_gate (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka)
                        (h : nat) (lo hi : Bound ka) (root : nat)
  : option (prod (Arena ka) (prod nat nat)) :=
  if published ka g ar h lo hi root then
    compact_from_entries ka g lo hi (flatten ka ar h root)
  else None.

(*| discharges: R-10-003, R-10-010 |*)
Theorem a_gated_compact_publishes_a_published_tree :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat)
         (ar' : Arena ka) (nr h' : nat),
    compact_gate ka g ar h lo hi root = Some (pair ar' (pair nr h')) ->
    published ka g ar' h' lo hi nr = true.
Proof.
  intros ka g ar h lo hi root ar' nr h' H.
  unfold compact_gate, compact_from_entries in H.
  destruct (published ka g ar h lo hi root); [ | discriminate H ].
  destruct (geometry_ok g); [ | discriminate H ].
  exact (proj1 (a_gated_insert_batch_publishes_a_published_tree
                  ka g (cons (leaf_of ka nil) nil) 0 lo hi 0
                  (flatten ka ar h root) ar' nr h' H)).
Qed.

(*| discharges: R-10-003, R-10-010 |*)
Theorem a_gated_compact_preserves_the_logical_map :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat)
         (ar' : Arena ka) (nr h' : nat) (q : Key ka),
    within ka lo hi q = true ->
    compact_gate ka g ar h lo hi root = Some (pair ar' (pair nr h')) ->
    flatten ka ar' h' nr = flatten ka ar h root
    /\ lookup ka ar' h' nr q = lookup ka ar h root q.
Proof.
  intros ka g ar h lo hi root ar' nr h' q Hq H.
  unfold compact_gate, compact_from_entries in H.
  destruct (published ka g ar h lo hi root) eqn:Hp; [ | discriminate H ].
  destruct (geometry_ok g) eqn:Hg; [ | discriminate H ].
  pose proof (the_empty_root_is_published ka g lo hi Hg) as Hemp.
  destruct (a_gated_insert_batch_publishes_a_published_tree
              ka g (cons (leaf_of ka nil) nil) 0 lo hi 0
              (flatten ka ar h root) ar' nr h' H) as [ Hp' Hb ].
  unfold batch_sorted_within in Hb. apply andb_true_iff in Hb as [ Hs _ ].
  destruct (a_gated_insert_batch_answers_the_logical_map
              ka g (cons (leaf_of ka nil) nil) 0 lo hi 0
              (flatten ka ar h root) ar' nr h' q Hemp Hq H)
    as [ Hflat Hlook ].
  cbn [flatten nth_error leaf_of en_kids en_entries] in Hflat, Hlook.
  rewrite (ins_all_sorted_nil ka (flatten ka ar h root) Hs) in Hflat, Hlook.
  split; [ exact Hflat | ].
  unfold published in Hp. apply andb_true_iff in Hp as [ _ Hp ].
  apply andb_true_iff in Hp as [ _ Hp ]. apply andb_true_iff in Hp as [ _ Ht ].
  rewrite (lookup_answers_the_logical_map ka g h ar lo hi root q
             (a_well_formed_tree_is_admitted ka g h ar lo hi root Ht) Hq).
  exact Hlook.
Qed.

(*| discharges: R-10-003, R-10-010 |*)
Theorem compact_gate_is_history_independent :
  forall (ka : KeyAlgebra) (g : Geometry)
         (ar1 : Arena ka) (h1 : nat) (root1 : nat)
         (ar2 : Arena ka) (h2 : nat) (root2 : nat)
         (lo hi : Bound ka),
    published ka g ar1 h1 lo hi root1 = true ->
    published ka g ar2 h2 lo hi root2 = true ->
    flatten ka ar1 h1 root1 = flatten ka ar2 h2 root2 ->
    compact_gate ka g ar1 h1 lo hi root1
      = compact_gate ka g ar2 h2 lo hi root2.
Proof.
  intros ka g ar1 h1 root1 ar2 h2 root2 lo hi Hp1 Hp2 Hflat.
  unfold compact_gate. rewrite Hp1, Hp2, Hflat. reflexivity.
Qed.

(*| discharges: R-10-003, R-10-010 |*)
Theorem compact_erases_an_inserted_then_deleted_key :
  forall (ka : KeyAlgebra) (g : Geometry) (ar : Arena ka) (h : nat)
         (lo hi : Bound ka) (root : nat) (k : Key ka) (v : nat)
         (ar1 : Arena ka) (nr1 h1 : nat)
         (ar2 : Arena ka) (nr2 h2 : nat),
    published ka g ar h lo hi root = true ->
    within ka lo hi k = true ->
    look ka k (flatten ka ar h root) = None ->
    insert_gate ka g ar h lo hi root k v = Some (pair ar1 (pair nr1 h1)) ->
    delete_gate ka g ar1 h1 lo hi nr1 k = Some (pair ar2 (pair nr2 h2)) ->
    compact_gate ka g ar2 h2 lo hi nr2 = compact_gate ka g ar h lo hi root.
Proof.
  intros ka g ar h lo hi root k v ar1 nr1 h1 ar2 nr2 h2 Hp Hk Habs Hins Hdel.
  pose proof (proj1 (a_gated_insert_publishes_a_published_tree
                       ka g ar h lo hi root k v ar1 nr1 h1 Hins)) as Hp1.
  pose proof (proj1 (a_gated_delete_publishes_a_published_tree
                       ka g ar1 h1 lo hi nr1 k ar2 nr2 h2 Hdel)) as Hp2.
  pose proof (proj1 (a_gated_insert_answers_the_logical_map
                       ka g ar h lo hi root k v ar1 nr1 h1 k Hp Hk Hk Hins))
    as Hf1.
  pose proof (proj1 (a_gated_delete_answers_the_logical_map
                       ka g ar1 h1 lo hi nr1 k ar2 nr2 h2 k Hp1 Hk Hk Hdel))
    as Hf2.
  apply (compact_gate_is_history_independent ka g ar2 h2 nr2 ar h root lo hi
           Hp2 Hp).
  rewrite Hf2, Hf1. exact (del_ins_absent ka k v (flatten ka ar h root) Habs).
Qed.


(* =========================================================================
   Inhabitation and the computed families.

   Every numeral below is a demo or probe witness value carrying no
   composition claim: the arena capacity, the fanout, the declared depth, the
   keys and the values are chosen small enough that a family is decided by
   conversion rather than by a proof per member, and none of them is read
   from the register.
   ========================================================================= *)

Definition demo_geometry : Geometry :=
  {| arena_cap := 12; fan := 2; depth := 2 |}.

Definition tight_geometry : Geometry :=
  {| arena_cap := 3; fan := 2; depth := 2 |}.

Definition thin_geometry : Geometry :=
  {| arena_cap := 4; fan := 1; depth := 2 |}.

Definition demo_leaf_left : ENode nat_keys :=
  leaf_of nat_keys (cons (pair 1 10) (cons (pair 2 20) nil)).

Definition demo_leaf_right : ENode nat_keys :=
  leaf_of nat_keys (cons (pair 5 50) (cons (pair 7 70) nil)).

Definition demo_branch : ENode nat_keys :=
  branch_of nat_keys (cons 5 nil) (cons 0 (cons 1 nil)).

(* Addresses 0 and 1 are the leaves and address 2 is the root. *)
Definition demo_arena : Arena nat_keys :=
  cons demo_leaf_left (cons demo_leaf_right (cons demo_branch nil)).

(* A node that names itself as a child: whole, addressable, and no tree. *)
Definition cyclic_arena : Arena nat_keys :=
  cons (branch_of nat_keys (cons 5 nil) (cons 0 (cons 0 nil))) nil.

(* Skew witness: the root at address 4 has a branch at address 2 beside a
   leaf at address 3. Ordering, occupancy, and spans pass, but the leaves
   have different depths. at_depth detects the defect. *)
Definition skew_geometry : Geometry :=
  {| arena_cap := 16; fan := 2; depth := 4 |}.

Definition skew_arena : Arena nat_keys :=
  cons demo_leaf_left
  (cons demo_leaf_right
  (cons demo_branch
  (cons (leaf_of nat_keys (cons (pair 21 210) (cons (pair 22 220) nil)))
  (cons (branch_of nat_keys (cons 21 nil) (cons 2 (cons 3 nil))) nil)))).

Definition demo_probe (k v : nat)
  : option (prod (prod (Index nat_keys) nat) (prod bool nat)) :=
  match insert_root nat_keys demo_geometry demo_arena 1 None None 2 k v with
  | None => None
  | Some (pair ar (pair root height)) =>
      Some (pair (pair (flatten nat_keys ar height root) height)
                 (pair (admitted nat_keys demo_geometry ar height None None root)
                       (length ar)))
  end.

Definition demo_probe_lookup (k v q : nat) : option (option nat) :=
  match insert_root nat_keys demo_geometry demo_arena 1 None None 2 k v with
  | None => None
  | Some (pair ar (pair root height)) => Some (lookup nat_keys ar height root q)
  end.

(* The same inserts read for equal leaf depth: whether the published root's
   leaves share a depth at all, and the depth they share. *)
Definition demo_probe_depth (k v : nat) : option (prod bool bool) :=
  match insert_root nat_keys demo_geometry demo_arena 1 None None 2 k v with
  | None => None
  | Some (pair ar (pair root height)) =>
      Some (pair (leaves_share_one_depth nat_keys ar height root)
                 (at_depth nat_keys ar height root))
  end.

(* The skewed root put through the same write path: what `insert_root`
   re-decides is `admitted`, so the write is published and the skew survives
   it. The second column is the decision the check does not make. *)
Definition skew_probe (k v : nat) : option (prod bool bool) :=
  match insert_root nat_keys skew_geometry skew_arena 4 None None 4 k v with
  | None => None
  | Some (pair ar (pair root height)) =>
      Some (pair (admitted nat_keys skew_geometry ar height None None root)
                 (leaves_share_one_depth nat_keys ar height root))
  end.

Example the_demo_tree_is_admitted_fitting_and_read_back :
  admitted nat_keys demo_geometry demo_arena 1 None None 2 = true
  /\ node_fits_everywhere nat_keys demo_geometry demo_arena 1 2 = true
  /\ arena_ok nat_keys demo_geometry demo_arena = true
  /\ geometry_ok demo_geometry = true
  /\ flatten nat_keys demo_arena 1 2
     = cons (pair 1 10) (cons (pair 2 20) (cons (pair 5 50) (cons (pair 7 70) nil)))
  /\ lookup nat_keys demo_arena 1 2 5 = Some 50
  /\ lookup nat_keys demo_arena 1 2 4 = None :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl eq_refl))))).

(* Both of the demo tree's leaves sit one level below its root, which is the
   hypothesis the preservation theorems above take. *)
Example the_demo_tree_keeps_its_leaves_at_one_depth :
  at_depth nat_keys demo_arena 1 2 = true
  /\ at_depth nat_keys demo_arena 0 2 = false
  /\ leaves_share_one_depth nat_keys demo_arena 1 2 = true :=
  conj eq_refl (conj eq_refl eq_refl).

(* A leaf split promoting a separator, an internal split promoting a second,
   and a new root above both: the tree grows one level, answers the logical
   map's insert, and decides its own admission true. *)
Example an_insert_that_splits_to_a_new_root_stays_admitted :
  demo_probe 3 30
    = Some (pair (pair (ins nat_keys 3 30 (flatten nat_keys demo_arena 1 2)) 2)
                 (pair true 8))
  /\ demo_probe_lookup 3 30 3 = Some (Some 30)
  /\ demo_probe_lookup 3 30 7 = Some (Some 70)
  /\ demo_probe_lookup 3 30 4 = Some None :=
  conj eq_refl (conj eq_refl (conj eq_refl eq_refl)).

(* The same insert at the right edge of the keyspace, which routes through
   the last child rather than the first. *)
Example an_insert_past_every_separator_stays_admitted :
  demo_probe 9 90
    = Some (pair (pair (ins nat_keys 9 90 (flatten nat_keys demo_arena 1 2)) 2)
                 (pair true 8))
  /\ demo_probe_lookup 9 90 9 = Some (Some 90) :=
  conj eq_refl eq_refl.

(* Replacement: one value changes, no key moves, no node splits, and the
   height is the one the tree already had. *)
Example a_replacement_changes_one_value_and_no_key :
  demo_probe 5 99
    = Some (pair (pair (ins nat_keys 5 99 (flatten nat_keys demo_arena 1 2)) 1)
                 (pair true 5))
  /\ demo_probe_lookup 5 99 5 = Some (Some 99)
  /\ demo_probe_lookup 5 99 7 = Some (Some 70) :=
  conj eq_refl (conj eq_refl eq_refl).

(* The same three inserts read for equal leaf depth. Each publishes a root
   whose leaves share one depth, and that depth is the height the call
   returned: two for the pair that split, one for the replacement, against the
   demo tree's own depth of one. This is the computed half of the preservation
   theorem above, whose arbitrary half is proved of any key algebra, geometry,
   arena, walk bound, subtree, key and value. *)
Example the_inserts_keep_the_leaves_at_one_depth :
  demo_probe_depth 3 30 = Some (pair true true)
  /\ demo_probe_depth 9 90 = Some (pair true true)
  /\ demo_probe_depth 5 99 = Some (pair true true) :=
  conj eq_refl (conj eq_refl eq_refl).

(* The skew witness passes admitted, spans, and node_fits_everywhere and
   answers lookup, but no common leaf depth exists within the walk bound. *)
Example a_skewed_tree_is_admitted_and_fits_yet_shares_no_leaf_depth :
  geometry_ok skew_geometry = true
  /\ arena_ok nat_keys skew_geometry skew_arena = true
  /\ admitted nat_keys skew_geometry skew_arena 4 None None 4 = true
  /\ spans nat_keys skew_arena 4 4 = true
  /\ node_fits_everywhere nat_keys skew_geometry skew_arena 4 4 = true
  /\ lookup nat_keys skew_arena 4 4 21 = Some 210
  /\ at_depth nat_keys skew_arena 1 4 = false
  /\ at_depth nat_keys skew_arena 2 4 = false
  /\ leaves_share_one_depth nat_keys skew_arena 4 4 = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))))))).

(* insert_root publishes the skewed write because admitted ignores leaf
   depth. insert_gate rejects it. Thus depth preservation needs a balanced
   input or the stronger gate. *)
Example an_insert_does_not_repair_a_skewed_tree :
  skew_probe 22 220 = Some (pair true false)
  /\ skew_probe 3 30 = Some (pair true false) :=
  conj eq_refl eq_refl.

(* The four refusals, each decided by conversion: an arena whose declared
   capacity is already spent, an address outside the arena, a reference the
   walk bound does not reach, and a cycle among whole addressable
   nodes. The last is the case block completeness alone cannot decide, which
   is why the walk is bounded rather than merely total. *)
Example the_refusals_compute :
  insert_root nat_keys tight_geometry demo_arena 1 None None 2 3 30 = None
  /\ alloc nat_keys tight_geometry demo_arena demo_leaf_left = None
  /\ spans nat_keys demo_arena 1 9 = false
  /\ admitted nat_keys demo_geometry demo_arena 1 None None 9 = false
  /\ spans nat_keys demo_arena 0 2 = false
  /\ admitted nat_keys demo_geometry demo_arena 0 None None 2 = false
  /\ lookup nat_keys demo_arena 0 2 5 = None
  /\ spans nat_keys cyclic_arena 5 0 = false
  /\ admitted nat_keys demo_geometry cyclic_arena 5 None None 0 = false
  /\ geometry_ok thin_geometry = false :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))))).

(* The occupancy walk refuses what the structural walk refuses: an address
   outside the arena and a branch the walk bound does not reach both decide
   false, so `node_fits_everywhere` holding of a tree is never a walk that
   stopped short. *)
Example the_occupancy_walk_refuses_what_the_structural_walk_refuses :
  node_fits_everywhere nat_keys demo_geometry demo_arena 1 9 = false
  /\ node_fits_everywhere nat_keys demo_geometry demo_arena 0 2 = false :=
  conj eq_refl eq_refl.

(* Whether an operation answered at all, so that a witness can state that a
   write was published without spelling out the arena it published. *)
Definition answers {A : Type} (o : option A) : bool :=
  if o is Some _ then true else false.

(* The counterexample to completeness over `admitted`. Two equal separators
   at 5 bound an empty child at address 1; the leaf at address 2 is full at
   the fanout of three. Every node fits, every key is in order and inside
   its range, and every reference is whole, so `admitted` decides true; the
   second separator is not strictly above the first, so `well_formed`
   decides false. *)
Definition dup_geometry : Geometry :=
  {| arena_cap := 16; fan := 3; depth := 4 |}.

Definition dup_arena : Arena nat_keys :=
  cons demo_leaf_left
  (cons (leaf_of nat_keys nil)
  (cons (leaf_of nat_keys
           (cons (pair 5 50) (cons (pair 6 60) (cons (pair 7 70) nil))))
  (cons (branch_of nat_keys (cons 5 (cons 5 nil)) (cons 0 (cons 1 (cons 2 nil))))
        nil))).

(* Inserting 9 splits the full leaf, promotes 7, then splits the root at
   the second 5. Its left half has separator 5 under upper bound 5, so the
   output check rejects it despite ample capacity. A nonsplitting write on
   the same input succeeds. *)
Example an_admitted_input_the_check_refuses :
  geometry_ok dup_geometry = true
  /\ arena_ok nat_keys dup_geometry dup_arena = true
  /\ admitted nat_keys dup_geometry dup_arena 1 None None 3 = true
  /\ well_formed nat_keys dup_geometry dup_arena 1 None None 3 = false
  /\ Nat.leb (length dup_arena + S (2 * S 1)) (arena_cap dup_geometry) = true
  /\ answers (insert nat_keys dup_geometry dup_arena 1 3 9 90) = true
  /\ insert_checked nat_keys dup_geometry dup_arena 1 None None 3 9 90 = None
  /\ insert_root nat_keys dup_geometry dup_arena 1 None None 3 9 90 = None
  /\ answers (insert_root nat_keys dup_geometry dup_arena 1 None None 3 9 90)
     = false
  /\ answers (insert_root nat_keys dup_geometry dup_arena 1 None None 3 3 30)
     = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))))).

(* The demo tree is well formed and published, and the three inserts the
   probes above make are published by the gate exactly as `insert_root`
   answers them: the gate's own checks do not fire on them. *)
Example the_gate_publishes_the_demo_inserts_unchanged :
  well_formed nat_keys demo_geometry demo_arena 1 None None 2 = true
  /\ published nat_keys demo_geometry demo_arena 1 None None 2 = true
  /\ insert_gate nat_keys demo_geometry demo_arena 1 None None 2 3 30
     = insert_root nat_keys demo_geometry demo_arena 1 None None 2 3 30
  /\ insert_gate nat_keys demo_geometry demo_arena 1 None None 2 9 90
     = insert_root nat_keys demo_geometry demo_arena 1 None None 2 9 90
  /\ insert_gate nat_keys demo_geometry demo_arena 1 None None 2 5 99
     = insert_root nat_keys demo_geometry demo_arena 1 None None 2 5 99
  /\ answers (insert_gate nat_keys demo_geometry demo_arena 1 None None 2 3 30)
     = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    eq_refl)))).

(* A geometry whose declared height is one level, which the demo tree
   already fills. *)
Definition low_geometry : Geometry :=
  {| arena_cap := 12; fan := 2; depth := 1 |}.

(* The gate's three refusals, each beside the write `insert_root` publishes
   for the same call. The skewed tree's insert is published by `insert_root`
   and refused by the gate, which decides equal leaf depth where admission
   does not. The splitting insert under the one-level ceiling is refused,
   while the replacement under the same ceiling is not. And a walk bound past
   the declared depth is refused before anything is read. The first gated
   write from an empty leaf root is published. *)
Example the_gate_refuses_skew_a_spent_height_and_an_undeclared_bound :
  answers (insert_root nat_keys skew_geometry skew_arena 4 None None 4 22 220)
    = true
  /\ insert_gate nat_keys skew_geometry skew_arena 4 None None 4 22 220 = None
  /\ published nat_keys skew_geometry skew_arena 4 None None 4 = false
  /\ answers (insert_root nat_keys low_geometry demo_arena 1 None None 2 3 30)
     = true
  /\ insert_gate nat_keys low_geometry demo_arena 1 None None 2 3 30 = None
  /\ answers (insert_gate nat_keys low_geometry demo_arena 1 None None 2 5 99)
     = true
  /\ insert_gate nat_keys demo_geometry demo_arena 3 None None 2 5 99 = None
  /\ published nat_keys demo_geometry (cons (leaf_of nat_keys nil) nil) 0
               None None 0 = true
  /\ insert_gate nat_keys demo_geometry (cons (leaf_of nat_keys nil) nil) 0
                 None None 0 3 30
     = Some (pair (cons (leaf_of nat_keys nil)
                   (cons (leaf_of nat_keys (cons (pair 3 30) nil)) nil))
                  (pair 1 0)) :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))))))).

(* A node naming fewer children than its separators route to: the walk
   routes 7 past the one separator to a child index the list does not hold. *)
Definition misrouted_arena : Arena nat_keys :=
  cons (leaf_of nat_keys (cons (pair 7 70) nil))
  (cons (branch_of nat_keys (cons 5 nil) (cons 0 nil)) nil).

(* The read path, a hit and a miss beside the four structural refusals:
   an address outside the arena, a walk bound that runs out, a cycle, and a
   routed child index outside the child list. `lookup` answers `None` at the
   miss and at every refusal alike; `seek` answers `Some None` at the miss
   and `None` at each refusal. The gated read takes the published height and
   refuses a bound past the declared depth. *)
Example the_read_path_tells_a_refusal_from_a_miss :
  seek nat_keys demo_arena 1 2 5 = Some (Some 50)
  /\ seek nat_keys demo_arena 1 2 4 = Some None
  /\ lookup nat_keys demo_arena 1 2 4 = None
  /\ seek nat_keys demo_arena 1 9 5 = None
  /\ lookup nat_keys demo_arena 1 9 5 = None
  /\ seek nat_keys demo_arena 0 2 5 = None
  /\ lookup nat_keys demo_arena 0 2 5 = None
  /\ seek nat_keys cyclic_arena 5 0 5 = None
  /\ lookup nat_keys cyclic_arena 5 0 5 = None
  /\ seek nat_keys misrouted_arena 1 1 7 = None
  /\ lookup nat_keys misrouted_arena 1 1 7 = None
  /\ read_gate nat_keys demo_geometry demo_arena 1 2 5 = Some (Some 50)
  /\ read_gate nat_keys demo_geometry demo_arena 1 2 4 = Some None
  /\ read_gate nat_keys demo_geometry demo_arena 3 2 5 = None :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl
    (conj eq_refl (conj eq_refl (conj eq_refl eq_refl)))))))))))).

(* Lazy deletion, sorted-batch updates, out-of-order batch refusal, and
   history-independent compaction after a splitting insert + lazy delete. *)
Definition wide_geometry : Geometry :=
  {| arena_cap := 24; fan := 2; depth := 4 |}.

Definition demo_insert_then_delete_compacted
  : option (prod (Arena nat_keys) (prod nat nat)) :=
  match insert_gate nat_keys wide_geometry demo_arena 1 None None 2 3 30 with
  | None => None
  | Some (pair ar1 (pair nr1 h1)) =>
      match delete_gate nat_keys wide_geometry ar1 h1 None None nr1 3 with
      | None => None
      | Some (pair ar2 (pair nr2 h2)) =>
          compact_gate nat_keys wide_geometry ar2 h2 None None nr2
      end
  end.

Example the_gate_deletes_batches_and_compacts_history_independently :
  answers (delete_gate nat_keys demo_geometry demo_arena 1 None None 2 5) = true
  /\ answers (insert_batch_gate nat_keys wide_geometry demo_arena 1 None None 2
                (cons (pair 3 30) (cons (pair 9 90) nil))) = true
  /\ insert_batch_gate nat_keys wide_geometry demo_arena 1 None None 2
       (cons (pair 9 90) (cons (pair 3 30) nil)) = None
  /\ demo_insert_then_delete_compacted
     = compact_gate nat_keys wide_geometry demo_arena 1 None None 2
  /\ answers (compact_gate nat_keys wide_geometry demo_arena 1 None None 2)
     = true :=
  conj eq_refl (conj eq_refl (conj eq_refl (conj eq_refl eq_refl))).

(* R-05-166's decidable half: one closed inhabitant per record this file's
   statements range over. *)
Definition witness_Geometry : Geometry := demo_geometry.
Definition witness_ENode : ENode nat_keys := demo_branch.

(* R-05-163 and R-05-164: `run.py proofs` audits the complete native inventory. *)
