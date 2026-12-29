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

(* A constrained universe graph: level 0 is Set, every named level is
   strictly above it. Variable 0 occurs only in the equality schema. *)
type sort = Prop | Type of int * int
let set = Type (0,0)
let below a b = match a,b with
  | Prop,_ -> true
  | _,Prop -> false
  | Type (u,i),Type (v,j) -> if u = v then i <= j else u = 0 && i <= j+1

type family = Nat | Bool | Equality | Truth | Absurd
type op =
  | Rel of int | Sort of sort | Pi | Lambda | Let | App | Global of int
  | Ind of family | Make of family * int | Cast | Fix | Case of family
type term = {op:op; args:term array; free:int}
type definition = {ty:term; body:term; available:bool}
type entry = Absent | Enclosing of family | Family of family | Definition of definition
type prefix = {cost:ledger; slots:entry array}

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
let node c op n child =
  prepay c 1 32;
  let args = vector c n child in
  let need = ref (match op with Rel i -> i | _ -> 0) in
  Array.iteri (fun i x -> need := max !need (x.free - scope op i)) args;
  {op;args;free= !need}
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
let binder r = let s = name r in require (s = "" || identifier s) "binder"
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
    let levels = vector r.c (bounded r 256) (fun _ -> match uint r with
        | 0 -> "Set"
        | 1 ->
          let dp = path r in
          prepay r.c 12 (String.length dp+16);
          dp ^ "." ^ string_of_int (uint r)
        | _ -> refuse "universe") in
    let n = Array.length levels in
    Array.iteri (fun i l ->
        for k = 0 to i-1 do
          prepay r.c (1 + String.length l) 0;
          require (levels.(k) <> l) "duplicate level"
        done) levels;
    let seen = vector r.c n (fun _ -> false) in
    let root = match Array.find_index (String.equal "Set") levels with
      | Some i -> i | None -> refuse "missing Set" in
    seen.(root) <- true;
    for _ = 1 to bounded r 1024 do
      let left = lookup_level r levels in
      let relation = uint r in
      let right = lookup_level r levels in
      require (left <> right || relation <> 0) "inconsistent";
      require (left = root && relation = 0 && not seen.(right)) "constraint";
      seen.(right) <- true
    done;
    require (Array.for_all Fun.id seen) "unconstrained level";
    levels)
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
      | _,Family f -> f | _ -> refuse "family" in
    let operands n =
      require (!height >= n) "operand";
      let a = vector c n (fun _ -> pop ()) in
      fun i -> a.(n-1-i) in
    let take op n = node c op n (operands n) in
    let names n =
      require (uint r = n) "binders";
      for _ = 1 to n do binder r done in
    while r.pos < r.stop do
      let t = match uint r with
        | 0 ->
          let i = bounded r 4096 in require (i > 0) "index"; rel c i
        | 1 -> sort c (read_sort r levels template)
        | 2 -> binder r; take Pi 2
        | 3 -> binder r; take Lambda 2
        | 4 -> binder r; take Let 3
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
            | _,(Family f | Enclosing f) -> ind c f | _ -> refuse "family")
        | 8 ->
          let f = family () in
          let k = uint r in
          require (k > 0 && k <= branches f) "constructor";
          make c f k
        | 9 -> take Cast 2
        | 10 -> binder r; require (uint r = 0) "recursive index"; take Fix 2
        | 11 ->
          let f = family () in
          require (uint r = params f) "parameters";
          names (indices f+1);
          ignore (bounded r 3);
          require (uint r = branches f) "branches";
          for k = 1 to branches f do names (arity f k) done;
          take (Case f) (params f+2+branches f)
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
    if d.available then reduce d.body else t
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
    | Sort a,Sort b when cumulative -> require (below a b) "conversion"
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
    if cod = Prop || below dom cod then sort c cod
    else if below cod dom then sort c dom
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
  let levels = universes r in
  let c = r.c in
  let slots = vector c (bounded r 256) (fun _ -> Absent) in
  let env = {cost=c;slots} in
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
        slots.(i) <- Definition {ty;body;available=(opaque = 0 && sealed = 0)}
      | 2 ->
        let f = family symbol in
        let template = f = Equality in
        require (uint r = params f) "family parameters";
        require (uint r = (if template then 1 else 0)) "template count";
        if template then begin
          let level = lookup_level r levels in
          require (levels.(level) <> "Set") "template default"
        end;
        let shape,ctors = schema c f in
        exact c 1 (term r env levels i template) shape;
        require (uint r = Array.length ctors) "constructor count";
        slots.(i) <- Enclosing f;
        Array.iter (fun (label,want) ->
            require (name r = label) "constructor name";
            prepay c (String.length base) (String.length base+String.length label);
            reserve (base ^ label);
            exact c 1 (term r env levels (i+1) template) want) ctors;
        slots.(i) <- Family f
      | _ -> refuse "declaration kind") slots;
  env,(fun () -> term r env levels (Array.length slots) false)

let digest s = Digest.BLAKE256.to_hex (Digest.BLAKE256.string s)
let max_size = 1048576
let decode c build expected wire =
  let n = String.length wire in
  require (n <= max_size) "envelope";
  prepay c n n;
  require (digest wire = expected) "commitment";
  let r = {c;wire;pos=0;stop=n} in
  require (name r = "FreeHold-CIC-native/2") "format";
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
  env,ty,proof

let judgment c build expected wire =
  let env,ty,proof = decode c build expected wire in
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

let controls build controls_digest original sealed =
  let cases = ref [] in
  let fixture name =
    let bytes = read name in
    cases := (name ^ "=" ^ digest bytes) :: !cases;
    bytes in
  let original_bytes = fixture "original" in
  let trial bytes expected reason =
    measure (fun c -> judgment c build expected bytes) reason in
  let cost = trial original_bytes original "ok" in
  let refusal = trial (fixture "sealed") sealed "conversion" in
  let restored = trial (read "original") original "ok" in
  require (restored = cost) "restoration";
  (* Check the proposition and proof twice in one validated prefix. These
     phase readings instantiate the same credit theorem as the probes. *)
  let repeated c =
    let env,ty,value = decode c build original original_bytes in
    let start = c.spent in
    check env ty value;
    let first = c.spent in
    check env ty value;
    require (c.spent - first = first - start) "unequal pass" in
  let total = measure repeated "ok" in
  let step = total.work - cost.work in
  let prefix = cost.work - step in
  require (prefix > 0 && step > 0) "judgment phases";
  let check name reason =
    let bytes = fixture name in
    try ignore (trial bytes (digest bytes) reason)
    with Failure error -> failwith (name ^ ": " ^ error) in
  List.iter (fun name -> check name "ok") ["apply";"refl";"identity";"simple"];
  List.iter (fun name -> check name "result type") ["swap-refl";"swap-trans"];
  check "ill-typed" "conversion";
  check "sealed-body" "declaration type";
  check "wrong-tree" "unguarded";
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
  ignore (measure (fun c -> judgment c "" original original_bytes) "build");
  let malformed bytes reason = ignore (trial bytes (digest bytes) reason) in
  malformed (original_bytes ^ "\000") "trailing";
  malformed (String.sub original_bytes 0 (String.length original_bytes - 1)) "truncated";
  Printf.printf "independent passed prefix=%d pass=%d work=%d arena=%d stack=%d sealed=%d\n"
    prefix step total.work total.arena total.stack refusal.work

let () =
  match Sys.argv with
  | [|_;build;cases;original;sealed|] -> controls build cases original sealed
  | _ -> failwith "expected build, control, original and sealed commitments"
