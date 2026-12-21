(* SPDX-License-Identifier: Apache-2.0 *)
(* Native differential for one genuine opaque proof. The imported inductive
   declarations and the native type checker remain the reference oracle. *)
open Names
open Constr
open Declarations

exception Refused of string
let refuse s = raise (Refused s)
let require ok reason = if not ok then refuse reason
let digest s = Digest.BLAKE256.to_hex (Digest.BLAKE256.string s)

let locate name =
  match Nametab.locate (Libnames.qualid_of_string name) with
  | GlobRef.ConstRef c -> c
  | _ -> refuse ("not a constant: " ^ name)

let complete_body c =
  (* This plugin reads the opaque payload of a loaded library outside a
     vernacular command. This access is deliberately confined to export. *)
  let access = (Library.indirect_accessor [@alert "-deprecated"]) in
  match Global.body_of_constant access c with
  | Some (t, Opaqueproof.PrivateMonomorphic (), _) -> t
  | _ -> refuse ("missing monomorphic body: " ^ Constant.to_string c)

let strict f =
  require (f.check_guarded && f.check_positive && f.check_universes &&
           f.check_eliminations && not f.impredicative_set && not f.allow_uip)
    "unsafe typing flags"

type declaration =
  | Definition of Constant.t * constant_body * constr
  | Family of MutInd.t * mutual_inductive_body * one_inductive_body

let key = function
  | Definition (c, _, _) -> Constant.to_string c
  | Family (m, _, _) -> MutInd.to_string m

let family m =
  let b = Global.lookup_mind m in
  strict b.mind_typing_flags;
  require (b.mind_universes = Monomorphic && b.mind_hyps = [] &&
           UVars.Instance.is_empty b.mind_univ_hyps && b.mind_finite = Finite &&
           Array.length b.mind_packets = 1 && b.mind_packets.(0).mind_record = NotRecord)
    ("unsupported family: " ^ MutInd.to_string m);
  Family (m, b, b.mind_packets.(0))

let definition c =
  let b = Global.lookup_constant c in
  strict b.const_typing_flags;
  require (b.const_universes = Monomorphic && b.const_hyps = [] &&
           UVars.Instance.is_empty b.const_univ_hyps) "nonclosed declaration";
  Definition (c, b, complete_body c)

(* Postorder over both type and body. Only the enclosing inductive packet
   can refer to itself before publication. *)
let closure proposition proof =
  let seen = Hashtbl.create 16 and result = ref [] in
  let levels = ref (Univ.Level.Set.singleton Univ.Level.set) in
  let rec visit t =
    (match kind t with
     | Const (c, _) -> add (Constant.to_string c) (fun () -> definition c)
     | Ind ((m,_), _) | Construct (((m,_),_), _) | Case ({ci_ind=(m,_);_},_,_,_,_,_,_) ->
       add (MutInd.to_string m) (fun () -> family m)
     | _ -> ());
    Constr.iter visit t
  and root t =
    levels := Vars.universes_of_constr ~init:!levels t;
    visit t
  and add name load =
    if not (Hashtbl.mem seen name) then begin
      Hashtbl.add seen name ();
      let d = load () in
      (match d with
       | Definition (_, b, body) -> root b.const_type; root body
       | Family (_, _, p) -> root p.mind_user_arity; Array.iter root p.mind_user_lc);
      result := d :: !result
    end in
  root proposition; root proof;
  Array.of_list (List.rev !result), !levels

(* Canonical unsigned lengths and scalars. Each complete term is framed.
   The postfix child order is explicit for applications, cases and fixes. *)
let rec uint b n =
  require (n >= 0 && n <= 0x3fffffff) "numeric range";
  if n < 128 then Buffer.add_uint8 b n
  else (Buffer.add_uint8 b (128 lor (n land 127)); uint b (n lsr 7))

let string b s = uint b (String.length s); Buffer.add_string b s
let frame b f = let tmp = Buffer.create 256 in f tmp; string b (Buffer.contents tmp)
let vector b f xs = uint b (Array.length xs); Array.iter (f b) xs

let binder b a =
  require (Context.binder_relevance a = Sorts.Relevant) "binder relevance";
  string b (match Context.binder_name a with Name.Anonymous -> "" | Name.Name i -> Id.to_string i)

let slot ds name =
  match Array.find_index (fun d -> key d = name) ds with
  | Some n -> n | None -> refuse ("unbound global: " ^ name)

let empty u = require (UVars.Instance.is_empty u) "universe instance"

let sort b = function
  | Sorts.Prop -> uint b 0
  | Sorts.Set -> uint b 1
  | Sorts.Type u ->
    (match Univ.Universe.repr u with
     | [(l, offset)] -> uint b 2; string b (Univ.Level.to_string l); uint b offset
     | _ -> refuse "algebraic universe")
  | _ -> refuse "unsupported sort"

let write_term ds b t =
  frame b (fun b ->
    let put = uint b in
    let ind (m, n) = require (n = 0) "mutual"; put (slot ds (MutInd.to_string m)) in
    let rec emit t = match kind t with
      | Rel n -> put 0; put n
      | Sort s -> put 1; sort b s
      | Prod (a, x, y) -> emit x; emit y; put 2; binder b a
      | Lambda (a, x, y) -> emit x; emit y; put 3; binder b a
      | LetIn (a, v, x, y) -> emit v; emit x; emit y; put 4; binder b a
      | App (f, args) -> emit f; Array.iter emit args; put 5; put (Array.length args)
      | Const (c, u) -> empty u; put 6; put (slot ds (Constant.to_string c))
      | Ind (i, u) -> empty u; put 7; ind i
      | Construct ((i, k), u) -> empty u; put 8; ind i; put k
      | Cast (v, DEFAULTcast, ty) -> emit v; emit ty; put 9
      | Fix (([|r|],0), ([|a|],[|ty|],[|body|])) ->
        emit ty; emit body; put 10; binder b a; put r
      | Case (c, u, ps, ((ns,p),Sorts.Relevant), NoInvert, v, branches) ->
        empty u;
        Array.iter emit ps; emit p; emit v; Array.iter (fun (_,t) -> emit t) branches;
        put 11; ind c.ci_ind; put (Array.length ps); vector b binder ns;
        put (match c.ci_pp_info.style with MatchStyle -> 0 | LetStyle -> 1
            | IfStyle -> 2 | LetPatternStyle -> 3);
        vector b (fun b (xs,_) -> vector b binder xs) branches
      | _ -> refuse "term outside wire profile" in
    emit t)

(* Restrict the native universe graph to the levels in this export. *)
let universes kept =
  let globals = Univ.Level.Set.filter (fun l -> Univ.Level.var_index l = None) kept in
  require (Univ.Level.Set.subset globals (UGraph.domain (Global.universes ())))
    "undeclared universe";
  let cs = UGraph.constraints_for ~kept:globals (Global.universes ()) in
  Univ.Level.Set.elements globals, Univ.Level.Set.elements kept, cs

let write_universes (levels,_,cs) =
  let b = Buffer.create 128 in
  uint b (List.length levels);
  List.iter (fun l -> string b (Univ.Level.to_string l)) levels;
  uint b (Univ.UnivConstraints.cardinal cs);
  Univ.UnivConstraints.iter (fun (l,k,r) ->
      string b (Univ.Level.to_string l);
      uint b (match k with Lt -> 0 | Le -> 1 | Eq -> 2);
      string b (Univ.Level.to_string r)) cs;
  Buffer.contents b

(* The ledger describes abstract operations, not native kernel computation
   or OCaml representation overhead. Never refund work when dropping scratch. *)
type storage = Materialized | Indexed | Shared
type cost = {
  mutable remaining: int; mutable used: int; mutable high: int; mutable peak: int;
  arena: int; stack: int; storage: storage;
  mutable reused: int; mutable open_terms: int
}
let limits ?(work=1000000) ?(arena=1000000) ?(stack=4096) ?(storage=Materialized) () =
  {remaining=work; used=0; high=0; peak=0; arena; stack; storage; reused=0; open_terms=0}
let prepay c work bytes =
  (* Reserve one abstract clearing tick per newly occupied eight-byte unit,
     including scratch on a refusal. *)
  require (bytes >= 0 && bytes <= c.arena - c.used) "arena";
  let clear = (bytes + 7) / 8 in
  require (work >= 0 && work <= c.remaining - clear) "work";
  c.remaining <- c.remaining - work - clear;
  c.used <- c.used + bytes;
  c.high <- max c.high c.used

let depth c n =
  require (n <= c.stack) "stack";
  c.peak <- max c.peak n

let scratch c f =
  let mark = c.used in
  Fun.protect ~finally:(fun () -> c.used <- mark) f

type reader = {wire: string; mutable pos: int; mutable stop: int; cost: cost}
let available r n = require (n >= 0 && n <= r.stop - r.pos) "truncated"
let read r =
  let rec loop shift value =
    available r 1; prepay r.cost 1 0;
    let byte = Char.code r.wire.[r.pos] in
    r.pos <- r.pos + 1;
    require (shift < 28 || byte < 4) "numeric range";
    let n = value lor ((byte land 127) lsl shift) in
    if byte >= 128 then loop (shift + 7) n else begin
      require (shift = 0 || byte <> 0) "overlong"; n
    end in
  loop 0 0

let bounded r n = let k = read r in require (k <= n) "length"; k
let bytes r n =
  available r n; prepay r.cost n n;
  let result = String.sub r.wire r.pos n in r.pos <- r.pos + n; result
let name r = bytes r (bounded r 256)
let expect r s = require (read r = String.length s && bytes r (String.length s) = s) "binding"
let array r n f =
  require (n <= 4096) "length";
  prepay r.cost n (8 * n);
  Array.init n (fun _ -> f ())

let read_binder r =
  let s = name r in
  if s = "" then Context.anonR
  else (require (Id.is_valid s) "binder"; Context.nameR (Id.of_string s))

let read_level r levels =
  let s = name r in
  match List.find_opt (fun l ->
      prepay r.cost (1 + String.length s) 0;
      Univ.Level.to_string l = s) levels with
  | None -> refuse "universe"
  | Some l -> l

let read_universes r (levels,_,_) =
  let stop = r.stop in
  let n = read r in available r n; r.stop <- r.pos + n;
  require (bounded r 256 = List.length levels) "levels";
  let graph = List.fold_left (fun g l ->
      expect r (Univ.Level.to_string l);
      prepay r.cost 1 32;
      if Univ.Level.is_set l then g else UGraph.add_universe l ~strict:false g)
      UGraph.initial_universes levels in
  let graph = ref graph in
  for _ = 1 to bounded r 1024 do
    let l = read_level r levels in
    let k = match read r with
      | 0 -> Univ.UnivConstraint.Lt | 1 -> Le | 2 -> Eq | _ -> refuse "constraint" in
    let right = read_level r levels in
    prepay r.cost 1 24;
    try graph := UGraph.enforce_constraint (l,k,right) !graph
    with UGraph.UniverseInconsistency _ -> refuse "inconsistent"
  done;
  require (r.pos = r.stop) "universe trailing";
  r.stop <- stop;
  !graph

let read_sort r levels =
  match read r with
  | 0 -> mkProp | 1 -> mkSet
  | 2 ->
    let l = read_level r levels in
    mkType (Univ.Universe.maken l (bounded r 1024))
  | _ -> refuse "sort"

(* Both representations parse the very same postfix headers. A materialized
   node keeps its decoded fields. An index keeps only the checked byte span
   of its header. The children are references in source order in either case.
   The builder reconstructs the native term solely for the independent oracle. *)
type operation =
  | Variable of int | Function | Apply | GlobalRef of int
  | Make of int * int | Recursive of int | Match of int * int | Other
type header = int * operation * (constr array -> constr)
type payload = Stored of header | Span of int * int
type node = {payload: payload; children: node array}
type term = {root: node; access: node -> operation}

(* Keep the wire identical. Only the internal index can point backward.
   A candidate is local to one validated declaration frame. Every free
   binder disqualifies it, even if its bytes matched another occurrence. *)
let same_span c wire previous first last =
  let width = last-first in
  require (previous >= 0 && width > 0 && width <= first-previous &&
           last <= String.length wire) "backward span";
  prepay c width 0;
  let rec compare i =
    i = width || (wire.[previous+i] = wire.[first+i] && compare (i+1)) in
  compare 0

let reuse c table wire first last value fresh =
  let width = last-first in
  prepay c width 0;
  if not (Vars.closed0 value) then begin
    c.open_terms <- c.open_terms+1;
    fresh ()
  end else begin
    prepay c (width+1) 0;
    let bucket = ref 0 in
    for i = first to last-1 do
      bucket := (5 * !bucket + Char.code wire.[i]) mod Array.length table
    done;
    match table.(!bucket) with
    | Some (old,len,tree,native) when len = width && same_span c wire old first last ->
      prepay c width 0;
      require (Constr.equal native value) "shared meaning";
      c.reused <- c.reused+1;
      tree
    | _ ->
      let tree = fresh () in
      table.(!bucket) <- Some (first,width,tree,value);
      tree
  end

let read_header r ds levels visible : header =
  let lookup () =
    let i = read r in require (i < visible) "reference";
    prepay r.cost 1 0;
    i,ds.(i) in
  let inductive () = match lookup () with
    | slot,Family (m,b,p) -> slot,(m,0),b,p | _ -> refuse "family" in
  let read_binders n =
    require (read r = n) "binders"; array r n (fun () -> read_binder r) in
  let leaf op v = 0,op,(fun _ -> v) in
  match read r with
  | 0 ->
    let i = bounded r 4096 in require (i > 0) "index";
    leaf (Variable i) (mkRel i)
  | 1 -> leaf Other (read_sort r levels)
  | (2 | 3) as tag ->
    let a = read_binder r in
    if tag = 2 then 2,Other,(fun x -> mkProd (a,x.(0),x.(1)))
    else 2,Function,(fun x -> mkLambda (a,x.(0),x.(1)))
  | 4 ->
    let a = read_binder r in
    3,Other,(fun x -> mkLetIn (a,x.(0),x.(1),x.(2)))
  | 5 ->
    let count = bounded r 4096 in require (count > 0) "empty application";
    1+count,Apply,(fun x ->
      require (not (isApp x.(0))) "nested application";
      mkApp (x.(0),Array.sub x 1 count))
  | 6 ->
    (match lookup () with
     | i,Definition (c,_,_) -> leaf (GlobalRef i) (mkConstU (c,UVars.Instance.empty))
     | _ -> refuse "constant")
  | 7 -> let _,i,_,_ = inductive () in leaf Other (mkIndU (i,UVars.Instance.empty))
  | 8 ->
    let slot,i,_,p = inductive () in
    let k = bounded r (Array.length p.mind_consnames) in
    require (k > 0) "constructor";
    leaf (Make (slot,k)) (mkConstructU ((i,k),UVars.Instance.empty))
  | 9 -> 2,Other,(fun x -> mkCast (x.(0),DEFAULTcast,x.(1)))
  | 10 ->
    let a = read_binder r in let recarg = bounded r 4096 in
    2,Recursive recarg,(fun x -> mkFix (([|recarg|],0),([|a|],[|x.(0)|],[|x.(1)|])))
  | 11 ->
    let slot,i,b,p = inductive () in
    let n = b.mind_nparams in
    require (read r = n) "parameters";
    let names = read_binders (p.mind_nrealdecls + 1) in
    let style = match read r with
      | 0 -> MatchStyle | 1 -> LetStyle | 2 -> IfStyle | 3 -> LetPatternStyle
      | _ -> refuse "case style" in
    let count = Array.length p.mind_consnames in
    require (read r = count) "branches";
    prepay r.cost count (16*count);
    let binders = Array.init count (fun j -> read_binders p.mind_consnrealdecls.(j)) in
    let c = {ci_ind=i; ci_npar=n; ci_cstr_ndecls=p.mind_consnrealdecls;
             ci_cstr_nargs=p.mind_consnrealargs; ci_pp_info={style}} in
    n+2+count,Match (slot,n),(fun x ->
      let branches = Array.mapi (fun j ns -> ns,x.(n+2+j)) binders in
      mkCase (c, UVars.Instance.empty, Array.sub x 0 n, ((names,x.(n)),Sorts.Relevant),
              NoInvert,x.(n+1),branches))
  | _ -> refuse "tag"

let read_term r table ds levels visible =
  let size = bounded r 1048576 in
  available r size;
  let stop = r.stop and start = r.pos and finish = r.pos + size in
  r.stop <- finish;
  let c = r.cost in
  let read_node payload arity project =
    prepay c 1 0;
    match payload with
    | Stored h -> project h
    | Span (pos,last) ->
      require (start <= pos && pos < last && last <= finish) "header span";
      scratch c (fun () ->
        prepay c 1 32;
        let view = {wire=r.wire; pos; stop=last; cost=c} in
        let ((count,_,_) as h) = read_header view ds levels visible in
        require (view.pos = last && count = arity) "header shape";
        project h) in
  let access t = read_node t.payload (Array.length t.children) (fun (_,op,_) -> op) in
  prepay c (Array.length table) 0;
  Array.fill table 0 (Array.length table) None;
  let stack = Stack.create () and nodes = ref 0 in
  while r.pos < finish do
    let pos = r.pos in
    prepay c 1 (if c.storage = Materialized then 32 else 0);
    incr nodes;
    let arity,payload =
      if c.storage <> Materialized then scratch c (fun () ->
        prepay c 1 32;
        let count,_,_ = read_header r ds levels visible in
        count,Span (pos,r.pos))
      else
        let ((count,_,_) as h) = read_header r ds levels visible in
        count,Stored h in
    let available = Stack.length stack in
    require (arity <= available) "operand";
    depth c (available - arity + 1);
    prepay c arity 0;
    let height = ref 0 and first = ref pos in
    let args = Array.init arity (fun _ ->
        let arg,v,h,at = Stack.pop stack in
        first := at;
        height := max !height h;
        arg,v) in
    require (!height < 256) "nesting";
    let ordered f = Array.init arity (fun j -> f args.(arity-1-j)) in
    let value = read_node payload arity (fun (_,_,build) -> build (ordered snd)) in
    let fresh () =
      let span = if c.storage = Materialized then 0 else 8 in
      prepay c arity (span+8*arity);
      {payload; children=ordered fst} in
    let tree =
      if c.storage = Shared then reuse c table r.wire !first r.pos value fresh
      else fresh () in
    Stack.push (tree,value,!height+1,!first) stack
  done;
  let root,value,_,_ = match Stack.pop_opt stack with
    | Some t -> t | None -> refuse "operand" in
  require (Stack.is_empty stack) "extra operand";
  r.stop <- stop;
  prepay c !nodes 0;
  require (Vars.closed0 value) "free index";
  value,{root;access}

(* The native prelude supplies inductive metadata. Each imported packet
   must match its name, arity, constructor sequence and constructor types.
   Rebuilding positivity and template evidence is outside this differential. *)
let declaration_header = function
  | Definition (_,b,_) ->
    (match b.const_body with Def _ -> 0 | OpaqueDef _ -> 1 | _ -> refuse "axiom")
  | Family _ -> 2

let write_environment ds universe seal =
  let env = Buffer.create 1024 in
  let emit = write_term ds env in
  string env universe; uint env (Array.length ds);
  Array.iter (fun d ->
      string env (key d); uint env (declaration_header d);
      match d with
      | Definition (_,b,body) ->
        uint env (if seal = Some (key d) then 1 else 0);
        emit b.const_type; emit body
      | Family (_,b,p) ->
        uint env b.mind_nparams; emit p.mind_user_arity;
        uint env (Array.length p.mind_consnames);
        Array.iteri (fun i name -> string env (Id.to_string name); emit p.mind_user_lc.(i))
          p.mind_consnames) ds;
  Buffer.contents env

let assemble environment proposition proof =
  let b = Buffer.create 4096 in
  string b "FreeHold-CIC-native/1"; string b (Sys.getenv "FH_CIC_BUILD");
  string b (digest environment); string b environment;
  Buffer.add_string b proposition; Buffer.add_string b proof;
  Buffer.contents b

let term_bytes ds t = let b = Buffer.create 1024 in write_term ds b t; Buffer.contents b

type decoded = {
  declarations: declaration array; sealed: bool array;
  proposition: constr; proof: constr; environment: string; graph: UGraph.t;
  bodies: term option array; goal: term; witness: term
}

let decode cost ds ((levels,template_levels,_) as context) expected wire =
  let size = String.length wire in
  require (size <= 1048576) "envelope";
  prepay cost size size;
  require (digest wire = expected) "commitment";
  let r = {wire; pos=0; stop=size; cost} in
  expect r "FreeHold-CIC-native/1"; expect r (Sys.getenv "FH_CIC_BUILD");
  let environment = name r in
  let n = bounded r 1048576 in
  available r n; prepay cost n n;
  r.stop <- r.pos + n;
  require (digest (String.sub wire r.pos n) = environment) "environment";
  let before = r.pos in
  let graph = read_universes r context in
  let after = r.pos in
  r.pos <- before; expect r (write_universes context); require (r.pos = after) "universe length";
  let count = bounded r 256 in
  require (count = Array.length ds) "declarations";
  prepay cost count (count * 80);
  let sealed = Array.make count false in
  let bodies = Array.make count None in
  let capacity = if cost.storage = Shared then 16 else 0 in
  prepay cost capacity (capacity*16);
  let table = Array.make capacity None in
  let read_term = read_term r table ds in
  let checked levels visible original =
    let start = r.pos in
    let term,tree = read_term levels visible in
    prepay cost (r.pos - start) 0;
    require (Constr.equal term original) "declaration mismatch";
    term,tree in
  let declarations = Array.mapi (fun i d ->
      expect r (key d);
      require (read r = declaration_header d) "declaration kind";
      match d with
      | Definition (c,b,t) ->
        sealed.(i) <- bounded r 1 = 1;
        let ty,_ = checked levels i b.const_type in
        let body,tree = checked levels i t in
        bodies.(i) <- Some tree;
        Definition (c,{b with const_type=ty},body)
      | Family (_,b,p) ->
        require (read r = b.mind_nparams) "family parameters";
        let scope = match b.mind_template with Some _ -> template_levels | None -> levels in
        ignore (checked scope i p.mind_user_arity);
        require (read r = Array.length p.mind_consnames) "constructors";
        Array.iteri (fun j id ->
            expect r (Id.to_string id);
            ignore (checked scope (i+1) p.mind_user_lc.(j))) p.mind_consnames;
        d) ds in
  require (r.pos = r.stop) "environment trailing";
  r.stop <- size;
  let proposition,goal = read_term levels count in
  let proof,witness = read_term levels count in
  require (r.pos = size) "trailing";
  {declarations;sealed;proposition;proof;environment;graph;bodies;goal;witness}

let check env ty body =
  let t = Typeops.infer_type env ty in
  let v = Typeops.infer env body in
  require (Constr.equal v.uj_val body) "relevance correction";
  Typeops.check_cast env v DEFAULTcast t

let prefix export =
  let env = ref (Environ.set_universes export.graph Environ.empty_env) in
  strict (Environ.typing_flags !env);
  Array.iteri (fun i -> function
      | Family (m,b,_) -> env := Environ.add_mind m b !env
      | Definition (c,b,body) ->
        check !env b.const_type body;
        let const_body =
          if export.sealed.(i) then Undef None
          else match b.const_body with Def _ -> Def body | other -> other in
        env := Environ.add_constant c {b with const_body} !env)
    export.declarations;
  !env

let replay export = check (prefix export) export.proposition export.proof

let refusal expected action =
  try ignore (action ()); refuse ("accepted " ^ expected)
  with Refused s when s = expected -> ()

let resource_controls run cost =
  let work = (limits ()).remaining - cost.remaining in
  let arena = cost.high and stack = cost.peak in
  let storage = cost.storage in
  let exact w a s = ignore (run (limits ~storage ~work:w ~arena:a ~stack:s ())) in
  exact work arena stack;
  exact (work+1) (arena+1) (stack+1);
  refusal "work" (fun () -> exact (work-1) arena stack);
  refusal "arena" (fun () -> exact work (arena-1) stack);
  refusal "stack" (fun () -> exact work arena (stack-1));
  let pair budget =
    let account = limits ~storage ~work:budget ~arena:(2*arena) ~stack () in
    ignore (run account);
    ignore (run account);
    require (account.used = 2*cost.used && account.remaining = budget - 2*work) "account reset" in
  pair (2*work);
  refusal "work" (fun () -> pair (2*work-1));
  work

(* Exercise every binary comparison in the actual proposition and proof,
   including open subterms under binders. Instantiate their free natural
   variables locally. These are conversion probes, not a typing algorithm. *)
let samples = 4
let sample seed index = (index * seed + index / 2 + seed) mod samples

let constructor name =
  match Nametab.locate (Libnames.qualid_of_string name) with
  | GlobRef.ConstructRef k -> mkConstructU (k,UVars.Instance.empty)
  | _ -> refuse "expected constructor"

let native_answers env leb proposition proof =
  let zero = constructor "O" and succ = constructor "S" in
  let yes = constructor "true" and no = constructor "false" in
  let rec numeral = function 0 -> zero | n -> mkApp (succ,[|numeral (n-1)|]) in
  let head = mkConstU (leb,UVars.Instance.empty) in
  let answers = ref [] in
  let rec scan term =
    (match kind term with
     | App (f,[|_;_|]) when Constr.equal f head ->
       for seed = 0 to samples-1 do
         let values = List.init 256 (fun i -> numeral (sample seed (i+1))) in
         let closed = Vars.substl values term in
         require (Vars.closed0 closed) "sample variables";
         ignore (Typeops.infer env closed);
         let answer = Reduction.whd_all env closed in
         require (Constr.equal answer yes || Constr.equal answer no) "native boolean";
         answers := Constr.equal answer yes :: !answers
       done
     | _ -> ());
    Constr.iter scan term in
  scan proposition; scan proof;
  require (List.mem true !answers && List.mem false !answers) "trivial samples";
  Array.of_list (List.rev !answers)

type value =
  | Natural of int | Boolean of bool | Successor
  | LambdaValue of term * node * value list
  | FixValue of term * node

(* Closed application reduction for the natural comparison fragment. Charge
   lookups, closures and every local substitution before creating them. The
   zero and successor branches extend the de Bruijn environment differently. *)
let conversions c export leb nat boolean expected =
  let enter d = depth c d; prepay c 1 0 in
  let bind v env = prepay c 1 16; v :: env in
  let natural n = prepay c 1 8; Natural n in
  let rec eval d seed t env node =
    enter d;
    let child i = node.children.(i) in
    match t.access node with
    | Variable i ->
      (match env with
       | None -> require (i <= 256) "sample index"; natural (sample seed i)
       | Some e ->
         prepay c i 0;
         (match List.nth_opt e (i-1) with Some x -> x | None -> refuse "local scope"))
    | GlobalRef i ->
      prepay c 1 0;
      require (i = leb) "conversion dependency";
      require (not export.sealed.(i)) "sealed conversion";
      (match export.bodies.(i),export.declarations.(i) with
       | Some body,Definition (_,{const_body=Def _;_},_) ->
          eval (d+1) seed body (Some []) body.root
       | _ -> refuse "opaque conversion")
    | Make (slot,1) when slot = nat -> natural 0
    | Make (slot,2) when slot = nat -> Successor
    | Make (slot,k) when slot = boolean && k <= 2 ->
       prepay c 1 8; Boolean (k = 1)
    | Recursive 0 when env = Some [] -> prepay c 1 16; FixValue (t,child 1)
    | Function ->
      (match env with
       | Some e -> prepay c 1 24; LambdaValue (t,child 1,e)
       | None -> refuse "open lambda")
    | Apply ->
      let head = ref (eval (d+1) seed t env (child 0)) in
      for i = 1 to Array.length node.children - 1 do
        prepay c 1 0;
        let arg = eval (d+1) seed t env (child i) in
        head := apply (d+1) seed !head arg
      done;
      !head
    | Match (slot,0) when slot = nat && Array.length node.children = 4 ->
      (match env,eval (d+1) seed t env (child 1) with
       | Some _,Natural 0 -> eval (d+1) seed t env (child 2)
       | Some e,Natural n ->
         let e = bind (natural (n-1)) e in
         eval (d+1) seed t (Some e) (child 3)
       | _ -> refuse "case discriminant")
    | _ -> refuse "conversion fragment"
  and apply d seed fn x =
    enter d;
    match fn,x with
    | Successor,Natural n -> natural (n+1)
    | LambdaValue (t,body,e),_ -> eval (d+1) seed t (Some (bind x e)) body
    | FixValue (t,body),Natural _ ->
      let f = eval (d+1) seed t (Some (bind fn [])) body in
      apply (d+1) seed f x
    | _ -> refuse "conversion application" in
  let cursor = ref 0 in
  let rec visit t d node =
    enter d;
    (match t.access node,node.children with
     | Apply,[|f;_;_|] when t.access f = GlobalRef leb ->
       for seed = 0 to samples-1 do
         prepay c 1 0;
         let v = eval (d+1) seed t None node in
         require (!cursor < Array.length expected && v = Boolean expected.(!cursor))
           "conversion disagreement";
         incr cursor
       done
     | _ -> ());
    Array.iter (visit t (d+1)) node.children in
  visit export.goal 1 export.goal.root;
  visit export.witness 1 export.witness.root;
  require (!cursor = Array.length expected) "conversion coverage"

let family_slot ds name =
  match kind (constructor name) with
  | Construct (((m,_),_),_) -> slot ds (MutInd.to_string m)
  | _ -> refuse "constructor family"

type trial = {
  decode_work: int; pass_work: int; total_work: int;
  arena_bytes: int; stack_slots: int; sealed_work: int
}

let conversion_trial storage ds index original altered decode_work expected =
  let nat = family_slot ds "O" and boolean = family_slot ds "true" in
  let compare c e = conversions c e index nat boolean expected in
  let run load expected_seal count c =
    let e = load c in
    let before = c.remaining in
    for _ = 1 to count do
      if expected_seal then refusal "sealed conversion" (fun () -> compare c e)
      else compare c e
    done;
    before - c.remaining in
  let demand load seal n =
    let account = limits ~storage () in
    let work = run load seal n account in
    let total = resource_controls (run load seal n) account in
    work,total,account.high,account.peak in
  let step,single,_,_ = demand original false 1 in
  let rejected,sealed_work,_,_ = demand altered true 1 in
  require (rejected > 0 && rejected < step) "sealed conversion cost";
  let repeated,total,arena,stack = demand original false 2 in
  require (step > 0 && repeated = 2*step && single = decode_work+step &&
           total = single+step) "conversion account reset";
  (* A single pass fits twice if the caller incorrectly refreshes the budget.
     Demand refusal in the second pass, after the first one really finished. *)
  let short = limits ~storage ~work:(total-1) () in
  let decoded = original short in
  compare short decoded;
  require (short.remaining = step-1) "sibling credits";
  refusal "work" (fun () -> compare short decoded);
  let disagree = Array.copy expected in
  disagree.(0) <- not disagree.(0);
  let c = limits ~storage () in
  let e = original c in
  refusal "conversion disagreement" (fun () -> conversions c e index nat boolean disagree);
  {decode_work;pass_work=step;total_work=total;arena_bytes=arena;stack_slots=stack;sealed_work}

(* Keep Nat.leb's recursive call well typed, but pass the successor of the
   matched predecessor. The guard must reject the non-decreasing argument. *)
let unguarded ds index =
  let successor = match Nametab.locate (Libnames.qualid_of_string "S") with
    | GlobRef.ConstructRef c -> mkConstructU (c,UVars.Instance.empty)
    | _ -> refuse "successor" in
  let replacements = ref 0 in
  let rec change t = match kind t with
    | App (f, [|a;b|]) when isRel f ->
      incr replacements; mkApp (f,[|mkApp (successor,[|a|]);b|])
    | _ -> Constr.map change t in
  let changed = Array.copy ds in
  (match ds.(index) with
   | Definition (c,b,body) -> changed.(index) <- Definition (c,b,change body)
   | _ -> refuse "recursive constant");
  require (!replacements = 1) "recursive call shape";
  changed

let inspect storage =
  let limits () = limits ~storage () in
  let target = locate "ProofSupport.nat_leb_trans" in
  let root = Global.lookup_constant target in
  strict root.const_typing_flags;
  (match root.const_body with OpaqueDef _ -> () | _ -> refuse "expected Qed body");
  let proposition = root.const_type and proof = complete_body target in
  let dependent = ref false in
  let rec inspect_case t =
    (match kind t with
     | Case (_,_,_,((_,p),_),_,_,_) when not (Vars.noccurn 1 p) -> dependent := true
     | _ -> ());
    Constr.iter inspect_case t in
  inspect_case proof;
  require !dependent "missing dependent case";
  let ds,levels = closure proposition proof in
  let context = universes levels in
  let universe = write_universes context in
  let ty = term_bytes ds proposition and body = term_bytes ds proof in
  let env = write_environment ds universe None in
  let wire = assemble env ty body in
  let committed ds s =
    let hash = digest s in fun cost -> decode cost ds context hash s in
  let load ds s = committed ds s (limits ()) in
  let original = committed ds wire in
  let cost = limits () in
  let export = original cost in
  require (Constr.equal export.proof proof && Constr.equal export.proposition proposition &&
           term_bytes ds export.proof = body && term_bytes ds export.proposition = ty &&
           write_environment export.declarations universe None = env) "round trip";
  let env0 = prefix export in
  check env0 export.proposition export.proof;
  if storage <> Materialized then begin
    let t = (original (limits ())).witness in
    let corrupt pos last = t.access {t.root with payload=Span (pos,last)} in
    let limit = String.length wire in
    refusal "header span" (fun () -> corrupt 0 limit);
    refusal "header span" (fun () -> corrupt (limit-1) (limit+1));
    refusal "header shape" (fun () -> t.access {t.root with children=[||]})
  end;
  if storage = Shared then begin
    require (cost.reused > 0 && cost.open_terms > 0) "sharing coverage";
    let c = limits () in
    refusal "backward span" (fun () -> same_span c wire 4 4 5);
    refusal "backward span" (fun () -> same_span c wire 4 5 7);
    require (not (same_span c "abcd" 0 2 4)) "changed span";
    (* Same free variable bytes can refer to distinct binders. *)
    let open_var = mkRel 1 in
    let table = [|Some (0,2,false,open_var)|] in
    require (reuse c table "\000\001\000\001" 2 4 open_var (fun () -> true))
      "reused open node"
  end;
  let leb = locate "Nat.leb" in
  let index = slot ds (Constant.to_string leb) in
  let sealed_env = write_environment ds universe (Some (Constant.to_string leb)) in
  let sealed = assemble sealed_env ty body in
  let altered = load ds sealed in
  let broken = Bytes.of_string wire in
  let offset = String.length wire - String.length body - String.length ty - 1 in
  Bytes.set_uint8 broken offset (1 lxor Bytes.get_uint8 broken offset);
  refusal "environment" (fun () -> load ds (Bytes.to_string broken));
  require (altered.environment <> export.environment && altered.sealed.(index) &&
           Constr.equal altered.proof proof && Constr.equal altered.proposition proposition)
    "sealed input";
  let sealed_prefix = prefix altered in
  (try check sealed_prefix altered.proposition altered.proof; refuse "sealed conversion accepted" with
   | Type_errors.TypeError (_,Type_errors.ActualType _) -> ()
   | Type_errors.TypeError (_,Type_errors.CantApplyBadType _) -> ());
  replay (original (limits ()));
  let identity = mkLambda (Context.anonR,mkProp,
                           mkLambda (Context.anonR,mkRel 1,mkRel 1)) in
  let apply argument =
    let term = mkApp (identity,[|proposition;argument|]) in
    load ds (assemble env ty (term_bytes ds term)) in
  replay (apply proof);
  let wrong = apply mkProp in
  let pre = prefix wrong in
  (try check pre wrong.proposition wrong.proof; refuse "ill-typed application accepted"
   with Type_errors.TypeError (_,Type_errors.CantApplyBadType _) -> ());
  let other = locate "ProofSupport.nat_leb_refl" in
  let other_ty = term_bytes ds (Global.lookup_constant other).const_type in
  let other_body = term_bytes ds (complete_body other) in
  replay (load ds (assemble env other_ty other_body));
  let swap t b =
    let e = load ds (assemble env t b) in
    let pre = prefix e in
    try check pre e.proposition e.proof; refuse "swapped proof accepted"
    with Type_errors.TypeError (_,Type_errors.ActualType _) -> () in
  swap ty other_body; swap other_ty body;
  let bad = unguarded ds index in
  let e = load bad (assemble (write_environment bad universe None) ty body) in
  (try ignore (prefix e); refuse "unguarded fix accepted"
   with Type_errors.TypeError (_,Type_errors.IllFormedRecBody (Type_errors.FixGuardError _,_,_,_,_)) -> ());
  let globals,all,cs = context in
  let impossible = Univ.UnivConstraints.add (Univ.Level.set,Lt,Univ.Level.set) cs in
  let u = write_universes (globals,all,impossible) in
  refusal "inconsistent" (fun () -> load ds (assemble (write_environment ds u None) ty body));
  let duplicate = Array.copy ds in
  duplicate.(Array.length ds-1) <- ds.(0);
  refusal "binding" (fun () ->
      load ds (assemble (write_environment duplicate universe None) ty body));
  refusal "commitment" (fun () -> decode (limits ()) ds context (digest sealed) wire);
  refusal "truncated" (fun () -> load ds (String.sub wire 0 (String.length wire - 1)));
  refusal "trailing" (fun () -> load ds (wire ^ "\000"));
  let malformed why payload = refusal why (fun () -> load ds (assemble env ty payload)) in
  malformed "tag" "\001\012";
  malformed "overlong" "\129\000\012";
  malformed "reference" "\002\006\127";
  malformed "free index" "\002\000\001";
  malformed "operand" "\001\009";
  malformed "extra operand" "\004\001\000\001\000";
  let work = resource_controls original cost in
  let expected = native_answers env0 leb proposition proof in
  let result = conversion_trial storage ds index original (committed ds sealed) work expected in
  (Array.length ds,String.length wire,export.environment,altered.environment,
   digest wire,digest sealed,expected),result,cost.reused

let metrics prefix t =
  let field name value = Printf.sprintf "%s_%s=%d" prefix name value in
  String.concat " " [field "decode" t.decode_work; field "pass" t.pass_work;
    field "work" t.total_work; field "arena" t.arena_bytes; field "stack" t.stack_slots;
    field "bytes" (t.arena_bytes + 32*t.stack_slots); field "sealed" t.sealed_work]

let compare_readers () =
  let inputs,stored,_ = inspect Materialized in
  let indexed_inputs,indexed,_ = inspect Indexed in
  let shared_inputs,shared,reused = inspect Shared in
  require (inputs = indexed_inputs && inputs = shared_inputs) "reader identity";
  require (shared.pass_work = indexed.pass_work) "hidden expansion";
  let count,size,env,seal,wire,refutation,expected = inputs in
  Feedback.msg_notice (Pp.str (Printf.sprintf
    "native differential passed declarations=%d wire=%d probes=%d reused=%d %s %s %s original=%s sealed=%s envelope=%s refutation=%s"
    count size (Array.length expected) reused (metrics "stored" stored) (metrics "indexed" indexed)
    (metrics "shared" shared) env seal wire refutation))

let run () = try compare_readers () with Refused reason -> CErrors.user_err (Pp.str ("CIC wire: " ^ reason))
let () = Mltop.declare_cache_obj_full (Mltop.interp_only_obj run) "fh_cic_wire"
