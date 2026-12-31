(* SPDX-License-Identifier: Apache-2.0 *)
(* Standalone partial judgment for the recursive wire differential.
   Link with the OCaml standard library alone. No prelude, kernel operations,
   exported reduction answers or imported declarations enter the check. *)

exception Refuse of string
let refuse reason = raise (Refuse reason)
let require ok reason = if not ok then refuse reason

(* One cumulative ledger. Allocate abstract words monotonically and reserve
   their clearing cost on both exits. Depth includes the postfix operand
   stack during decoding and live judgment frames during checking. *)
type limits = {work:int; arena:int; stack:int}
type ledger = {limit:limits; mutable spent:int; mutable used:int; mutable peak:int}
let prepay c work bytes =
  require (bytes >= 0 && bytes <= c.limit.arena - c.used) "arena";
  let clear = (bytes + 7) / 8 in
  require (work >= 0 && work <= c.limit.work - c.spent - clear) "work";
  c.spent <- c.spent + work + clear;
  c.used <- c.used + bytes
let enter c depth =
  require (depth <= c.limit.stack) "stack";
  c.peak <- max c.peak depth;
  prepay c 1 0
let vector c n f =
  require (n >= 0 && n <= 4096) "length";
  prepay c n (16 + n * 8);
  Array.init n f

(* Level 0 is Set. Named levels sit strictly above it and may be related
   by non-strict constraints. Variable 0 occurs only in the equality schema. *)
type sort = Prop | Type of int * int
let set = Type (0,0)
type graph = {
  levels:string array; names:(string * int) option array;
  edges:(int * int * int) array; reachable:bool array array
}
let below graph a b = match a,b with
  | Prop,_ -> true
  | _,Prop -> false
  | Type (u,i),Type (v,j) ->
    if u = v then i <= j
    else if u = 0 then i <= j+1
    else u > 0 && v > 0 && i <= j && graph.reachable.(u-1).(v-1)

type family = Nat | Bool | Equality | Truth | Absurd
type op =
  | Rel of int | Sort of sort | Pi | Lambda | Let | App | Global of int
  | Ind of family | Make of family * int | Cast | Fix | Case of family
(* Conversion ignores binder names and rendering styles. Serialization
   retains them even on terms which the judgment treats as identical. *)
type annotation =
  | Plain | Binder of string | Elimination of string array * int * string array array
type term = {op:op; args:term array; free:int; note:annotation}
type definition = {ty:term; body:term; opaque:bool; sealed:bool}
type packet = {
  tag:family; default:int option; shape:term; ctors:(string * term) array
}
type entry = Absent | Enclosing of family | Family of packet | Definition of definition
type prefix = {cost:ledger; slots:entry array; symbols:string array; graph:graph}

let params = function Equality -> 2 | _ -> 0
let indices = function Equality -> 1 | _ -> 0
let branches = function Nat | Bool -> 2 | Truth | Equality -> 1 | Absurd -> 0
let arity f k = if f = Nat && k = 2 then 1 else 0
let scope op i = match op with
  | Pi | Lambda | Fix when i = 1 -> 1
  | Let when i = 2 -> 1
  | Case f ->
    let n = params f in
    if i = n then 1 + indices f
    else if i >= n+2 then arity f (i-n-1)
    else 0
  | _ -> 0

(* All constructors, including intermediate redexes and shifted terms, pay
   for their children before building them. *)
let node ?(note=Plain) c op n child =
  prepay c 1 40;
  let args = vector c n child in
  let need = ref (match op with Rel i -> i | _ -> 0) in
  Array.iteri (fun i x -> need := max !need (x.free - scope op i)) args;
  {op;args;free= !need;note}
let atom c op = node c op 0 (fun _ -> refuse "atom")
let pair c op a b = node c op 2 (function 0 -> a | _ -> b)
let app c = pair c App
let pi c = pair c Pi
let rel c n = atom c (Rel n)
let sort c s = atom c (Sort s)
let make c f k = atom c (Make (f,k))
let ind c f = atom c (Ind f)

type reader = {c:ledger; wire:string; mutable pos:int; mutable stop:int}
let room r n = require (n >= 0 && n <= r.stop - r.pos) "truncated"
let uint r =
  let rec read shift acc =
    room r 1;
    prepay r.c 1 0;
    let b = Char.code r.wire.[r.pos] in
    r.pos <- r.pos + 1;
    require (shift < 28 || b < 4) "numeric range";
    let acc = acc lor ((b land 127) lsl shift) in
    if b >= 128 then read (shift+7) acc
    else (require (shift = 0 || b <> 0) "overlong"; acc) in
  read 0 0
let bounded r n = let k = uint r in require (k <= n) "length"; k
let frame r f =
  let n = uint r and stop = r.stop in
  room r n;
  r.stop <- r.pos + n;
  let x = f () in
  require (r.pos = r.stop) "trailing";
  r.stop <- stop;
  x
let name r =
  let n = bounded r 256 in
  room r n;
  prepay r.c (2*n) n;
  let s = String.sub r.wire r.pos n in
  r.pos <- r.pos+n;
  s
let identifier s =
  String.length s > 0 && s <> "_" &&
  (match s.[0] with 'A'..'Z' | 'a'..'z' | '_' -> true | _ -> false) &&
  String.for_all (function 'A'..'Z' | 'a'..'z' | '0'..'9' | '_' | '\'' -> true | _ -> false) s
let binder r = let s = name r in require (s = "" || identifier s) "binder"; s
let path r =
  let s = name r in
  prepay r.c (String.length s) (32 * String.length s);
  require (List.for_all identifier (String.split_on_char '.' s)) "path";
  s
let lookup_level r levels =
  let s = name r in
  prepay r.c ((1 + String.length s) * Array.length levels) 0;
  match Array.find_index (String.equal s) levels with
  | Some i -> i | None -> refuse "universe"

let universes r = frame r (fun () ->
    let n = bounded r 256 in
    let names = vector r.c n (fun i -> match uint r with
        | 0 -> require (i = n-1) "universe order"; None
        | 1 ->
          let dp = path r in
          prepay r.c 1 40;
          Some (dp,uint r)
        | _ -> refuse "universe") in
    let root = n-1 in
    require (n > 0 && names.(root) = None) "missing Set";
    let levels = vector r.c n (fun i -> match names.(i) with
        | None -> "Set"
        | Some (dp,id) ->
          if i > 0 then begin
            let prev,uid = match names.(i-1) with
              | Some predecessor -> predecessor | None -> refuse "universe order" in
            let key path =
              prepay r.c (3 * String.length path) (64 * String.length path);
              List.rev (String.split_on_char '.' path) in
            require (uid > id ||
                     (uid = id && List.compare String.compare (key prev) (key dp) > 0))
              "universe order"
          end;
          prepay r.c 12 (String.length dp+16);
          dp ^ "." ^ string_of_int id) in
    let seen = vector r.c n (fun _ -> false) in
    let reachable = vector r.c n (fun i -> vector r.c n (fun j -> i = j)) in
    seen.(root) <- true;
    let previous = ref None in
    let edges = vector r.c (bounded r 1024) (fun _ ->
      let left = lookup_level r levels in
      let relation = uint r in
      let right = lookup_level r levels in
      require (left <> right || relation <> 0) "inconsistent";
      prepay r.c 1 80;
      let key = Some (relation,-left,-right) in
      require (!previous < key) "constraint order";
      previous := key;
      (match relation with
       | 0 when left = root -> seen.(right) <- true
       | 1 when left <> root && right <> root -> reachable.(left).(right) <- true
       | _ -> refuse "constraint");
      left,relation,right) in
    require (Array.for_all Fun.id seen) "unconstrained level";
    prepay r.c (n*n*n) 0;
    for k = 0 to n-1 do
      for i = 0 to n-1 do
        for j = 0 to n-1 do
          if reachable.(i).(k) && reachable.(k).(j) then reachable.(i).(j) <- true
        done
      done
    done;
    {levels;names;edges;reachable})
let read_sort r levels template = match uint r with
  | 0 -> Prop
  | 1 -> set
  | 2 ->
    let s = name r in
    let offset = bounded r 1024 in
    prepay r.c ((1 + String.length s) * Array.length levels) 0;
    if s = "Var(0)" && template then Type (-1,offset)
    else if s = "Set" && offset > 0 then Type (0,offset)
    else begin
      require (s <> "Set") "noncanonical sort";
      match Array.find_index (String.equal s) levels with
      | Some i -> Type (i+1,offset) | None -> refuse "universe"
    end
  | _ -> refuse "sort"

let term r env levels visible template = frame r (fun () ->
    let c = r.c in
    let stack = ref [] and height = ref 0 in
    let pop () = match !stack with
      | [] -> refuse "operand"
      | x::rest -> stack := rest; decr height; x in
    let reference () =
      let i = uint r in
      prepay c 1 0;
      require (i < visible) "reference";
      i,env.slots.(i) in
    let family () = match reference () with
      | _,Family p -> p.tag | _ -> refuse "family" in
    let operands n =
      require (!height >= n) "operand";
      let a = vector c n (fun _ -> pop ()) in
      fun i -> a.(n-1-i) in
    let take op n = node c op n (operands n) in
    let named op n =
      prepay c 1 16;
      let note = Binder (binder r) in
      if op = Fix then require (uint r = 0) "recursive index";
      node ~note c op n (operands n) in
    let names n =
      require (uint r = n) "binders";
      vector c n (fun _ -> binder r) in
    while r.pos < r.stop do
      let t = match uint r with
        | 0 ->
          let i = bounded r 4096 in require (i > 0) "index"; rel c i
        | 1 -> sort c (read_sort r levels template)
        | 2 -> named Pi 2
        | 3 -> named Lambda 2
        | 4 -> named Let 3
        | 5 ->
          let n = bounded r 4095 in
          require (n > 0) "empty application";
          let get = operands (n+1) in
          let f = ref (get 0) in
          require (!f.op <> App) "nested application";
          for i = 1 to n do f := app c !f (get i) done;
          !f
        | 6 -> (match reference () with
            | i,Definition _ -> atom c (Global i) | _ -> refuse "constant")
        | 7 -> (match reference () with
            | _,Family p -> ind c p.tag
            | _,Enclosing f -> ind c f | _ -> refuse "family")
        | 8 ->
          let f = family () in
          let k = uint r in
          require (k > 0 && k <= branches f) "constructor";
          make c f k
        | 9 -> take Cast 2
        | 10 -> named Fix 2
        | 11 ->
          let f = family () in
          require (uint r = params f) "parameters";
          let motive = names (indices f+1) in
          let style = bounded r 3 in
          require (uint r = branches f) "branches";
          let cases = vector c (branches f) (fun i -> names (arity f (i+1))) in
          prepay c 1 32;
          let note = Elimination (motive,style,cases) in
          let n = params f+2+branches f in
          node ~note c (Case f) n (operands n)
        | _ -> refuse "tag" in
      incr height;
      enter c !height;
      prepay c 1 16;
      stack := t :: !stack
    done;
    let t = pop () in
    require (!height = 0) "extra operand";
    require (t.free = 0) "free index";
    t)

(* Simultaneously remove the innermost binders and shift outer variables.
   Substitutions are nearest first. Each child crosses its own binder count,
   including the motive and branch scopes of dependent elimination. *)
let rec rename c depth t cutoff args shift =
  enter c depth;
  if t.free <= cutoff then t else
  let count = Array.length args in
  match t.op with
  | Rel i when i <= cutoff+count ->
    let value = args.(i-cutoff-1) in
    if cutoff = 0 then value else rename c (depth+1) value 0 [||] cutoff
  | Rel i -> rel c (i-count+shift)
  | _ -> node c t.op (Array.length t.args) (fun i ->
      rename c (depth+1) t.args.(i) (cutoff + scope t.op i) args shift)
let subst c depth t x = rename c depth t 0 [|x|] 0
let lift c depth t by = rename c depth t 0 [||] by
let definition env i =
  prepay env.cost 1 0;
  match env.slots.(i) with Definition d -> d | _ -> refuse "definition"

let rec whnf env depth t =
  let c = env.cost in
  enter c depth;
  let next = depth+1 in
  let reduce = whnf env next in
  let sub = subst c next in
  let a = t.args in
  match t.op with
  | Cast -> reduce a.(0)
  | Let -> reduce (sub a.(2) a.(0))
  | Global i ->
    let d = definition env i in
    if d.opaque || d.sealed then t else reduce d.body
  | App ->
    let f = reduce a.(0) in
    (match f.op with
     | Lambda -> reduce (sub f.args.(1) a.(1))
     | Fix ->
       let arg = reduce a.(1) in
       (match arg.op with
        | Make (Nat,1) -> reduce (app c (sub f.args.(1) f) arg)
        | App when arg.args.(0).op = Make (Nat,2) -> reduce (app c (sub f.args.(1) f) arg)
        | _ -> app c f arg)
     | _ -> if f == a.(0) then t else app c f a.(1))
  | Case family ->
    let n = params family in
    let v = reduce a.(n+1) in
    (match v.op with
     | Make (f,k) when f = family -> reduce a.(n+1+k)
     | App when family = Nat && v.args.(0).op = Make (Nat,2) ->
       reduce (sub a.(3) v.args.(1))
     | App when family = Equality && v.args.(0).op = App &&
                v.args.(0).args.(0).op = Make (Equality,1) -> reduce a.(4)
     | _ -> t)
  | _ -> t

(* The equality test is intentionally partial. Proof irrelevance and
   unfolding opaque bodies are unavailable. Refusal need not imply a
   negative judgment in the full theory. *)
let rec compare_terms env depth cumulative x y =
  enter env.cost depth;
  if x != y then begin
    let weak = whnf env (depth+1) in
    let x = weak x in
    let y = weak y in
    match x.op,y.op with
    | Sort a,Sort b when cumulative -> require (below env.graph a b) "conversion"
    | _ ->
      require (x.op = y.op && Array.length x.args = Array.length y.args) "conversion";
      Array.iteri (fun i arg ->
          compare_terms env (depth+1) (cumulative && x.op = Pi && i = 1) arg y.args.(i))
        x.args
  end

(* A syntactic subcase of structural recursion on the first nat argument.
   Track binder levels, so a freshly bound predecessor cannot be confused
   with a shadowing variable. No escaping self-reference or nested fix. *)
let guard c depth body =
  require (body.op = Lambda && body.args.(0).op = Ind Nat) "fix domain";
  let rec visit d level smaller t =
    enter c d;
    let descendant x =
      prepay c level 0;
      match x.op with Rel i -> List.mem (level-i) smaller | _ -> false in
    let self x = x.op = Rel level in
    let a = t.args in
    require (not (self t)) "unguarded";
    match t.op with
    | Fix -> refuse "nested fix"
    | App when self a.(0) -> require (descendant a.(1)) "unguarded"
    | _ ->
      Array.iteri (fun i arg ->
          let n = level + scope t.op i in
          let smaller =
            if t.op = Case Nat && i = 3 &&
               (a.(1).op = Rel (level-1) || descendant a.(1)) then
              (prepay c 1 16; level::smaller)
            else smaller in
          visit (d+1) n smaller arg) a in
  visit depth 2 [] body.args.(1)

(* Constructor types are checked against exact schemas when a family is
   introduced. The only template, equality, is instantiated at the actual
   type argument, including the universe of the equality eliminator. *)
let equality c ty x y = app c (app c (app c (ind c Equality) ty) x) y
let refl c ty x = app c (app c (make c Equality 1) ty) x

let rec infer env depth ctx t =
  let c = env.cost in
  enter c depth;
  let next = depth+1 in
  let infer_in = infer env next in
  let typeof = infer_in ctx in
  let weak = whnf env next in
  let convert = compare_terms env next true in
  let same = compare_terms env next false in
  let universe gamma x = match (weak (infer_in gamma x)).op with
    | Sort s -> s | _ -> refuse "expected type" in
  let extend x rest = prepay c 1 16; x::rest in
  let sub = subst c next in
  let a = t.args in
  match t.op with
  | Rel i ->
    prepay c i 0;
    (match List.nth_opt ctx (i-1) with
     | Some ty -> lift c next ty i | None -> refuse "free index")
  | Sort Prop -> sort c (Type (0,1))
  | Sort (Type (u,i)) -> sort c (Type (u,i+1))
  | Pi ->
    let dom = universe ctx a.(0) in
    let cod = universe (extend a.(0) ctx) a.(1) in
    if cod = Prop || below env.graph dom cod then sort c cod
    else if below env.graph cod dom then sort c dom
    else refuse "algebraic universe"
  | Lambda ->
    ignore (universe ctx a.(0));
    pi c a.(0) (infer_in (extend a.(0) ctx) a.(1))
  | Let ->
    ignore (universe ctx a.(1));
    convert (typeof a.(0)) a.(1);
    typeof (sub a.(2) a.(0))
  | Cast ->
    ignore (universe ctx a.(1));
    convert (typeof a.(0)) a.(1);
    a.(1)
  | Ind (Nat | Bool) -> sort c set
  | Ind (Truth | Absurd) -> sort c Prop
  | Make (Nat,2) -> pi c (ind c Nat) (ind c Nat)
  | Make ((Nat | Bool | Truth) as f,_) -> ind c f
  | Make (Absurd,_) -> refuse "constructor"
  | Ind Equality | Make (Equality,_) -> refuse "partial template"
  | App when a.(0).op = Ind Equality ->
    ignore (universe ctx a.(1));
    pi c a.(1) (pi c (lift c next a.(1) 1) (sort c Prop))
  | App when a.(0).op = Make (Equality,1) ->
    ignore (universe ctx a.(1));
    pi c a.(1) (equality c (lift c next a.(1) 1) (rel c 1) (rel c 1))
  | App ->
    let f = weak (typeof a.(0)) in
    require (f.op = Pi) "expected function";
    convert (typeof a.(1)) f.args.(0);
    sub f.args.(1) a.(1)
  | Global i -> (definition env i).ty
  | Fix ->
    ignore (universe ctx a.(0));
    guard c next a.(1);
    convert (infer_in (extend a.(0) ctx) a.(1)) (lift c next a.(0) 1);
    a.(0)
  | Case Equality ->
    let ty = a.(0) and x = a.(1) and motive = a.(2) and v = a.(3) in
    ignore (universe ctx ty);
    convert (typeof x) ty;
    let actual = weak (typeof v) in
    require (actual.op = App) "equality discriminant";
    let index = actual.args.(1) in
    same actual (equality c ty x index);
    let premise = equality c (lift c next ty 1) (lift c next x 1) (rel c 1) in
    let gamma = extend premise (extend ty ctx) in
    require (universe gamma motive = Prop) "equality elimination";
    let result proof y = rename c next motive 0 [|proof;y|] 0 in
    convert (typeof a.(4)) (result (refl c ty x) x);
    result v index
  | Case f ->
    let motive = a.(0) and v = a.(1) in
    let ty = ind c f in
    same (typeof v) ty;
    let s = universe (extend ty ctx) motive in
    require ((f = Nat || f = Bool) || s = Prop) "propositional elimination";
    for k = 1 to branches f do
      let ctor = make c f k in
      if arity f k = 0 then
        convert (typeof a.(k+1)) (sub motive ctor)
      else begin
        let expected = rename c next motive 0 [|app c ctor (rel c 1)|] 1 in
        convert (infer_in (extend ty ctx) a.(k+1)) expected
      end
    done;
    sub motive v

(* The trial admits just the five family schemes of the exported closure.
   Check the full arity, constructor list and type trees structurally, with
   no conversion in the positivity check and no trust in a name alone. *)
let family = function
  | "Corelib.Init.Datatypes.nat" -> Nat
  | "Corelib.Init.Datatypes.bool" -> Bool
  | "Corelib.Init.Logic.eq" -> Equality
  | "Corelib.Init.Logic.True" -> Truth
  | "Corelib.Init.Logic.False" -> Absurd
  | _ -> refuse "unknown family"

let schema c f =
  let t = ind c f in
  let prop = sort c Prop in
  match f with
  | Nat -> sort c set,[|"O",t; "S",pi c t t|]
  | Bool -> sort c set,[|"true",t; "false",t|]
  | Truth -> prop,[|"I",t|]
  | Absurd -> prop,[||]
  | Equality ->
    let bind body = pi c (sort c (Type (-1,0))) (pi c (rel c 1) body) in
    bind (pi c (rel c 2) prop),
    [|"eq_refl",bind (equality c (rel c 2) (rel c 1) (rel c 1))|]

let rec exact c depth t expected =
  enter c depth;
  require (t.op = expected.op && Array.length t.args = Array.length expected.args)
    "family schema";
  Array.iteri (fun i child -> exact c (depth+1) child expected.args.(i)) t.args

let check env ty value =
  let typeof = infer env 1 [] in
  (match (whnf env 1 (typeof ty)).op with Sort _ -> () | _ -> refuse "not a type");
  let actual = typeof value in
  try compare_terms env 1 true actual ty
  with Refuse "conversion" -> refuse "result type"

let prefix r =
  let graph = universes r in
  let levels = graph.levels in
  let c = r.c in
  let slots = vector c (bounded r 256) (fun _ -> Absent) in
  let symbols = vector c (Array.length slots) (fun _ -> "") in
  let env = {cost=c;slots;graph;symbols} in
  let names = ref [] in
  let reserve s =
    List.iter (fun existing ->
        prepay c (1 + String.length s) 0;
        require (s <> existing) "duplicate name") !names;
    prepay c 1 16;
    names := s :: !names in
  Array.iteri (fun i _ ->
      let symbol = path r in
      reserve symbol;
      symbols.(i) <- symbol;
      prepay c (String.length symbol) (String.length symbol);
      let base = match String.rindex_opt symbol '.' with
        | Some k -> String.sub symbol 0 (k+1) | None -> refuse "global name" in
      prepay c 1 64;
      match uint r with
      | (0 | 1) as opaque ->
        let sealed = bounded r 1 in
        let ty = term r env levels i false in
        let body = term r env levels i false in
        (try check env ty body
         with Refuse "result type" -> refuse "declaration type");
        slots.(i) <- Definition {ty;body;opaque=(opaque = 1);sealed=(sealed = 1)}
      | 2 ->
        let f = family symbol in
        let template = f = Equality in
        require (uint r = params f) "family parameters";
        require (uint r = (if template then 1 else 0)) "template count";
        let default = if template then begin
          let level = lookup_level r levels in
          require (levels.(level) <> "Set") "template default";
          prepay c 1 16;
          Some level
        end else None in
        let expected,constructors = schema c f in
        let shape = term r env levels i template in
        exact c 1 shape expected;
        require (uint r = Array.length constructors) "constructor count";
        slots.(i) <- Enclosing f;
        let ctors = vector c (Array.length constructors) (fun j ->
            let label = name r in
            let expected,want = constructors.(j) in
            require (label = expected) "constructor name";
            prepay c (String.length base) (24+String.length base+String.length label);
            reserve (base ^ label);
            let ty = term r env levels (i+1) template in
            exact c 1 ty want;
            label,ty) in
        slots.(i) <- Family {tag=f;default;shape;ctors}
      | _ -> refuse "declaration kind") slots;
  env,(fun () -> term r env levels (Array.length slots) false)

let digest s = Digest.BLAKE256.to_hex (Digest.BLAKE256.string s)
let max_size = 1048576
let format = "FreeHold-CIC-native/2"

let family_slot env tag =
  prepay env.cost (Array.length env.slots) 0;
  match Array.find_index (function Family p -> p.tag = tag | _ -> false) env.slots with
  | Some i -> i | None -> refuse "missing family"

(* Backward references establish availability. A full export also owes
   exact first-use postorder, including opaque dependencies. Enter before
   walking a family so constructor occurrences can refer to the family. *)
let closure env ty proof =
  let c = env.cost in
  let seen = vector c (Array.length env.slots) (fun _ -> false) in
  let levels = vector c (Array.length env.graph.levels)
      (fun i -> env.graph.names.(i) = None) in
  let next = ref 0 in
  let rec visit depth t =
    enter c depth;
    (match t.op with
     | Global i -> dependency (depth+1) i
     | Case f | Ind f | Make (f,_) -> dependency (depth+1) (family_slot env f)
     | Sort (Type (u,_)) when u > 0 -> levels.(u-1) <- true
     | _ -> ());
    Array.iter (visit (depth+1)) t.args
  and dependency depth i =
    enter c depth;
    if not seen.(i) then begin
      seen.(i) <- true;
      let term = visit (depth+1) in
      (match env.slots.(i) with
       | Definition d -> term d.ty; term d.body
       | Family p ->
         Option.iter (fun level -> levels.(level) <- true) p.default;
         term p.shape;
         Array.iter (fun (_,ctor) -> term ctor) p.ctors
       | _ -> refuse "incomplete prefix");
      require (i = !next) "declaration order";
      incr next
    end in
  visit 1 ty; visit 1 proof;
  require (!next = Array.length seen) "unused declaration";
  prepay c (Array.length levels) 0;
  require (Array.for_all Fun.id levels) "unused level"

(* Write from the end of one bounded buffer. Postfix headers come first
   in this traversal, then their children in reverse order. Frame lengths
   and the prefix digest become known before their fields are emitted.
   The input bytes are unavailable to this writer. *)
let serialize env build size ty proof =
  let c = env.cost in
  let graph = env.graph in
  prepay c size size;
  let bytes = Bytes.create size and pos = ref size in
  let reserve n =
    require (n <= !pos) "re-encoding";
    prepay c n 0;
    pos := !pos-n in
  let uint n =
    require (n >= 0 && n <= 0x3fffffff) "numeric range";
    let rec put shift =
      if shift > 0 then begin
        reserve 1;
        let b = (n lsr (shift-7)) land 127 in
        Bytes.set_uint8 bytes !pos (if n lsr shift = 0 then b else b lor 128);
        put (shift-7)
      end in
    let rec width n = if n < 128 then 7 else 7 + width (n lsr 7) in
    put (width n) in
  let text s =
    let n = String.length s in
    reserve n; Bytes.blit_string s 0 bytes !pos n; uint n in
  let frame write =
    let stop = !pos in write (); uint (stop - !pos) in
  let sequence write xs =
    for i = Array.length xs-1 downto 0 do write xs.(i) done;
    uint (Array.length xs) in
  let level i = text graph.levels.(i) in
  let universe () =
    sequence (fun (left,k,right) -> level right; uint k; level left) graph.edges;
    sequence (function
        | None -> uint 0
        | Some (dp,id) -> uint id; text dp; uint 1) graph.names in
  let slot tag = uint (family_slot env tag) in
  let sort = function
    | Prop -> uint 0
    | Type (0,0) -> uint 1
    | Type (u,offset) ->
      uint offset;
      (match u with -1 -> text "Var(0)" | 0 -> text "Set" | i -> level (i-1));
      uint 2 in
  let rec emit depth t =
    enter c depth;
    let child = emit (depth+1) in
    let named tag = match t.note with
      | Binder name -> text name; uint tag
      | _ -> refuse "missing binder" in
    let children () =
      for i = Array.length t.args-1 downto 0 do child t.args.(i) done in
    match t.op with
    | Rel i -> uint i; uint 0
    | Sort s -> sort s; uint 1
    | Pi -> named 2; children ()
    | Lambda -> named 3; children ()
    | Let -> named 4; children ()
    | App ->
      (* The judgment uses binary applications. Recover the single
         maximal application of the wire grammar from its left spine. *)
      let rec count n f =
        prepay c 1 0;
        if f.op = App then count (n+1) f.args.(0) else n in
      let rec spine f =
        prepay c 1 0;
        if f.op = App then (child f.args.(1); spine f.args.(0)) else child f in
      uint (count 0 t); uint 5; spine t
    | Global i -> uint i; uint 6
    | Ind f -> slot f; uint 7
    | Make (f,k) -> uint k; slot f; uint 8
    | Cast -> uint 9; children ()
    | Fix -> uint 0; named 10; children ()
    | Case f ->
      (match t.note with
       | Elimination (motive,style,cases) ->
         sequence (sequence text) cases;
         uint style; sequence text motive; uint (params f); slot f; uint 11
       | _ -> refuse "missing case annotations");
      children () in
  let term t = frame (fun () -> emit 1 t) in
  term proof; term ty;
  let stop = !pos in
  for i = Array.length env.slots-1 downto 0 do
    prepay c 1 0;
    (match env.slots.(i) with
     | Absent | Enclosing _ -> refuse "incomplete prefix"
     | Definition d ->
       term d.body; term d.ty; uint (Bool.to_int d.sealed); uint (Bool.to_int d.opaque)
     | Family p ->
       sequence (fun (name,t) -> term t; text name) p.ctors;
       term p.shape;
       (match p.default with None -> uint 0 | Some i -> level i; uint 1);
       uint (params p.tag); uint 2);
    text env.symbols.(i)
  done;
  uint (Array.length env.slots);
  frame universe;
  let len = stop - !pos in
  prepay c (2*len) (len+96);
  let commitment = digest (Bytes.sub_string bytes !pos len) in
  uint len; text commitment; text build; text format;
  require (!pos = 0) "re-encoding";
  Bytes.unsafe_to_string bytes

let reconstruct env build wire ty proof =
  let size = String.length wire in
  let output = serialize env build size ty proof in
  prepay env.cost size 0;
  require (output = wire) "re-encoding"

type coverage = Full_export | Shared_prefix

let parse scope c build expected wire =
  let n = String.length wire in
  require (n <= max_size) "envelope";
  prepay c n n;
  require (digest wire = expected) "commitment";
  let r = {c;wire;pos=0;stop=n} in
  require (name r = format) "format";
  require (name r = build) "build";
  let commitment = name r in
  let env,read = frame r (fun () ->
      let len = r.stop - r.pos in
      prepay c len len;
      require (digest (String.sub wire r.pos len) = commitment) "environment";
      prefix r) in
  let ty = read () in
  let proof = read () in
  require (r.pos = n) "trailing";
  if scope = Full_export then closure env ty proof;
  env,ty,proof

let decode scope c build expected wire =
  let env,ty,proof = parse scope c build expected wire in
  reconstruct env build wire ty proof;
  env,ty,proof

let judgment scope c build expected wire =
  let env,ty,proof = decode scope c build expected wire in
  check env ty proof

(* A fixture verdict cannot become the reason for its own rejection.
   Every negative control must reach its designated boundary. *)
let expect wanted action =
  let got = try action (); "ok" with Refuse reason -> reason in
  if got <> wanted then
    failwith (Printf.sprintf "expected %s, got %s" wanted got)

let measure run wanted =
  let limit = {work=10000000;arena=16000000;stack=1024} in
  let ledger limit = {limit;spent=0;used=0;peak=0} in
  let trial c = expect wanted (fun () -> run c) in
  let c = ledger limit in
  trial c;
  let work = c.spent and arena = c.used and stack = c.peak in
  let exact = {work;arena;stack} in
  trial (ledger exact);
  trial (ledger {work=work+1;arena=arena+1;stack=stack+1});
  let short why limit = expect why (fun () -> run (ledger limit)) in
  short "work" {exact with work=work-1};
  short "arena" {exact with arena=arena-1};
  if stack > 0 then short "stack" {exact with stack=stack-1};
  let twice work =
    let pair = ledger {work;arena=2*arena;stack} in
    trial pair;
    run pair in
  expect wanted (fun () -> twice (2*work));
  expect "work" (fun () -> twice (2*work-1));
  exact

let read name = In_channel.with_open_bin (name ^ ".cic") (fun ch ->
    let n = in_channel_length ch in
    require (n <= max_size) "envelope";
    really_input_string ch n)

(* Measure the parse and writer separately. One unit below their joint
   demand has to reach reconstruction and fail before proof checking. *)
let serialization_controls build original wire =
  let parse c = parse Full_export c build original wire in
  let parsed = measure (fun c -> ignore (parse c)) "ok" in
  let joint = measure (fun c ->
      let env,ty,value = parse c in
      reconstruct env build wire ty value) "ok" in
  require (joint.work > parsed.work && joint.arena > parsed.arena) "serialization cost";
  (* Change decoded values after parsing, without changing the input or
     its commitments. Even a different binder with no effect on typing
     must fail. Toggle the transparent declaration independently. *)
  let alter change =
    let c = {limit=joint;spent=0;used=0;peak=0} in
    let env,ty,value = parse c in
    let changed = change env value in
    expect "re-encoding" (fun () -> reconstruct env build wire ty changed) in
  alter (fun _ value ->
      match value.note with
      | Binder s when s <> "" ->
        let ch = if s.[0] = 'a' then 'b' else 'a' in
        {value with note=Binder (String.make (String.length s) ch)}
      | _ -> refuse "expected named binder");
  alter (fun env value ->
      let i = match Array.find_index (String.equal "Corelib.Init.Nat.leb") env.symbols with
        | Some i -> i | None -> refuse "missing definition" in
      (match env.slots.(i) with
       | Definition d -> env.slots.(i) <- Definition {d with sealed=not d.sealed}
       | _ -> refuse "seal control");
      value);
  parsed.work,joint.work

let phases build identity bytes cost =
  let parsed,rebuilt = serialization_controls build identity bytes in
  (* Check the proposition and proof twice in one validated prefix. These
     phase readings instantiate the same credit theorem as the probes. *)
  let repeated c =
    let env,ty,value = decode Full_export c build identity bytes in
    let start = c.spent in
    check env ty value;
    let first = c.spent in
    check env ty value;
    require (c.spent - first = first - start) "unequal pass" in
  let total = measure repeated "ok" in
  let step = total.work - cost.work in
  require (cost.work = rebuilt + step && step > 0) "judgment phases";
  Printf.sprintf "prefix=%d parse=%d serialize=%d pass=%d work=%d arena=%d stack=%d"
    rebuilt parsed (rebuilt-parsed) step total.work total.arena total.stack

let controls build controls_digest original sealed opaque_identity =
  let cases = ref [] in
  let fixture name =
    let bytes = read name in
    cases := (name ^ "=" ^ digest bytes) :: !cases;
    bytes in
  let original_bytes = fixture "original" in
  let trial ?(scope=Full_export) bytes expected reason =
    measure (fun c -> judgment scope c build expected bytes) reason in
  let cost = trial original_bytes original "ok" in
  let refusal = trial (fixture "sealed") sealed "conversion" in
  let restored = trial (read "original") original "ok" in
  require (restored = cost) "restoration";
  let primary = phases build original original_bytes cost in
  let check ?(scope=Full_export) name reason =
    let bytes = fixture name in
    try ignore (trial ~scope bytes (digest bytes) reason)
    with Failure error -> failwith (name ^ ": " ^ error) in
  let probe name reason = check ~scope:Shared_prefix name reason in
  List.iter (fun name -> probe name "ok") ["apply";"refl";"simple"];
  List.iter (fun name -> probe name "result type") ["swap-refl";"swap-trans"];
  probe "ill-typed" "conversion";
  let identity = fixture "identity" in
  ignore (trial ~scope:Shared_prefix identity (digest identity) "ok");
  ignore (trial identity (digest identity) "unused declaration");
  check "reordered" "declaration order";
  check "extra-levels" "unused level";
  check "sealed-body" "declaration type";
  let monotone = fixture "monotone" in
  let opaque = trial monotone opaque_identity "ok" in
  check "opaque-body" "declaration type";
  check "missing-constraint" "conversion";
  require (trial (read "monotone") opaque_identity "ok" = opaque) "opaque restoration";
  let secondary = phases build opaque_identity monotone opaque in
  check "wrong-tree" "unguarded";
  check "universe order" "universe order";
  check "universe encoding" "constraint order";
  check "premature" "reference";
  check "negative" "family schema";
  check "parameter" "family schema";
  List.iter (fun reason -> check reason reason)
    ["unguarded";"inconsistent";"environment";"tag";"overlong";"reference";"constant";"constructor";
     "free index";"operand";"extra operand"];
  check "duplicate" "duplicate name";
  require (digest (String.concat "\n" (List.sort String.compare !cases)) = controls_digest)
    "control population";
  ignore (trial original_bytes sealed "commitment");
  ignore (measure (fun c -> judgment Full_export c "" original original_bytes) "build");
  let malformed bytes reason = ignore (trial bytes (digest bytes) reason) in
  malformed (original_bytes ^ "\000") "trailing";
  malformed (String.sub original_bytes 0 (String.length original_bytes - 1)) "truncated";
  Printf.printf "independent passed %s sealed=%d opaque %s\n" primary refusal.work secondary

let () =
  match Sys.argv with
  | [|_;build;cases;original;sealed;opaque|] -> controls build cases original sealed opaque
  | _ -> failwith "expected build, control, original, sealed and opaque commitments"
