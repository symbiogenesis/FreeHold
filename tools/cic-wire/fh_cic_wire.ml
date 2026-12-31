(* SPDX-License-Identifier: Apache-2.0 *)
(* The exporter reads the original declarations. The differential checks
   the decoded prefix in a fresh native kernel environment. *)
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

type family = {
  params: int; defaults: Univ.Level.t array; arity: constr;
  constructors: (Id.t * constr) array
}
type declaration =
  | Definition of Constant.t * bool * constr * constr
  | Family of MutInd.t * family

let key = function
  | Definition (c, _, _, _) -> Constant.to_string c
  | Family (m, _) -> MutInd.to_string m

let same_family p q =
  p.params = q.params && Array.for_all2 Univ.Level.equal p.defaults q.defaults &&
  Constr.equal p.arity q.arity &&
  Array.for_all2 (fun (i,t) (j,u) -> Id.equal i j && Constr.equal t u) p.constructors q.constructors

let same_declaration d e =
  match d,e with
  | Family (m,p),Family (n,q) -> MutInd.CanOrd.equal m n && same_family p q
  | Definition (c,a,t,v),Definition (k,b,u,w) ->
    Constant.CanOrd.equal c k && a = b && Constr.equal t u && Constr.equal v w
  | _ -> false

(* The diagnostic format admits file paths with no aliases. In particular,
   there is only one decomposition of each dotted name into file and label. *)
let file_name user canonical =
  require (KerName.equal user canonical) "aliased global";
  match KerName.modpath user with
  | ModPath.MPfile dp when not (DirPath.is_empty dp) -> ()
  | _ -> refuse "module path"

let packet m b =
  strict b.mind_typing_flags;
  require (b.mind_universes = Monomorphic && b.mind_hyps = [] &&
           UVars.Instance.is_empty b.mind_univ_hyps && b.mind_finite = Finite &&
           b.mind_private = None && b.mind_variance = None && b.mind_sec_variance = None &&
           List.length b.mind_params_ctxt = b.mind_nparams &&
           Array.length b.mind_packets = 1 && b.mind_packets.(0).mind_record = NotRecord)
    ("unsupported family: " ^ MutInd.to_string m);
  let p = b.mind_packets.(0) in
  require (Id.equal p.mind_typename (MutInd.label m)) "family label";
  let defaults = match b.mind_template with
    | None -> [||]
    | Some t ->
      (* Abstract levels in the arity and constructor types are scoped to
         this declaration. The defaults are global levels. *)
      let q,n = UVars.AbstractContext.size t.template_context in
      require (q = 0 && n > 0 && n <= 256 &&
               PConstraints.is_empty (UVars.AbstractContext.constraints t.template_context) &&
               UVars.Instance.length t.template_defaults = (0,n)) "template profile";
      snd (UVars.Instance.to_array t.template_defaults) in
  {params=b.mind_nparams; defaults; arity=p.mind_user_arity;
   constructors=Array.combine p.mind_consnames p.mind_user_lc}

let family m =
  file_name (MutInd.user m) (MutInd.canonical m);
  Family (m,packet m (Global.lookup_mind m))

let definition c =
  file_name (Constant.user c) (Constant.canonical c);
  let b = Global.lookup_constant c in
  strict b.const_typing_flags;
  require (b.const_universes = Monomorphic && b.const_hyps = [] &&
           UVars.Instance.is_empty b.const_univ_hyps) "nonclosed declaration";
  let opaque = match b.const_body with Def _ -> false | OpaqueDef _ -> true | _ -> refuse "axiom" in
  Definition (c,opaque,b.const_type,complete_body c)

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
       | Definition (_, _, ty, body) -> root ty; root body
       | Family (_, p) ->
         Array.iter (fun l -> levels := Univ.Level.Set.add l !levels) p.defaults;
         root p.arity; Array.iter (fun (_,ty) -> root ty) p.constructors);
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

(* Order by level identity, independently of the kernel's set storage.
   In this profile Set comes last, after the descending global levels. *)
let ordered_levels levels =
  List.sort (fun a b -> Univ.Level.compare b a) (Univ.Level.Set.elements levels)

(* Restrict the native universe graph to the levels in this export. *)
let universes kept =
  let globals = Univ.Level.Set.filter (fun l -> Univ.Level.var_index l = None) kept in
  require (Univ.Level.Set.subset globals (UGraph.domain (Global.universes ())))
    "undeclared universe";
  let cs = UGraph.constraints_for ~kept:globals (Global.universes ()) in
  ordered_levels globals, cs

let write_universes ?(reverse=false) (levels,cs) =
  let b = Buffer.create 128 in
  uint b (List.length levels);
  List.iter (fun l ->
    match Univ.Level.name l with
    | None -> require (Univ.Level.is_set l) "local universe"; uint b 0
    | Some g ->
      let dp,process,uid = Univ.UGlobal.repr g in
      require (process = "") "universe process";
      uint b 1; string b (DirPath.to_string dp); uint b uid) levels;
  uint b (Univ.UnivConstraints.cardinal cs);
  let constraints = Univ.UnivConstraints.elements cs in
  List.iter (fun (l,k,r) ->
      string b (Univ.Level.to_string l);
      uint b (match k with Univ.UnivConstraint.Lt -> 0 | Le -> 1 | Eq -> 2);
      string b (Univ.Level.to_string r))
    (if reverse then List.rev constraints else constraints);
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

let identifier s =
  require (s <> "" && Id.is_valid s) "identifier";
  Id.of_string s

let path r =
  let s = name r in
  prepay r.cost (String.length s) (8 * String.length s);
  List.rev_map identifier (String.split_on_char '.' s)

let read_universes r =
  let stop = r.stop in
  let n = read r in available r n; r.stop <- r.pos + n;
  let start = r.pos in
  let seen = ref Univ.Level.Set.empty in
  let levels = array r (bounded r 256) (fun () ->
      let l = match read r with
        | 0 -> Univ.Level.set
        | 1 ->
          let dp = DirPath.make (path r) in
          Univ.Level.make (Univ.UGlobal.make dp "" (read r))
        | _ -> refuse "global universe" in
      prepay r.cost 1 16;
      seen := Univ.Level.Set.add l !seen; l) |> Array.to_list in
  let ordered = ordered_levels !seen in
  require (List.equal Univ.Level.equal ordered levels) "universe order";
  require (List.exists Univ.Level.is_set levels) "missing Set";
  let graph = List.fold_left (fun g l ->
      prepay r.cost 1 32;
      if Univ.Level.is_set l then g else UGraph.add_universe l ~strict:false g)
      UGraph.initial_universes levels in
  let graph = ref graph in
  let constraints = ref Univ.UnivConstraints.empty in
  for _ = 1 to bounded r 1024 do
    let l = read_level r levels in
    let k = match read r with
      | 0 -> Univ.UnivConstraint.Lt | 1 -> Le | 2 -> Eq | _ -> refuse "constraint" in
    let right = read_level r levels in
    prepay r.cost 1 24;
    constraints := Univ.UnivConstraints.add (l,k,right) !constraints;
    try graph := UGraph.enforce_constraint (l,k,right) !graph
    with UGraph.UniverseInconsistency _ -> refuse "inconsistent"
  done;
  require (r.pos = r.stop) "universe trailing";
  prepay r.cost n n;
  let universe = write_universes (levels,!constraints) in
  require (universe = String.sub r.wire start n) "universe encoding";
  r.stop <- stop;
  levels,universe,!graph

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
  | Variable of int | Product | Function | Let | Apply | GlobalRef of int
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

let reuse c table wire first last free value fresh =
  let width = last-first in
  prepay c width 0;
  require ((free = 0) = Vars.closed0 value) "scope disagreement";
  if free <> 0 then begin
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

(* The wire profile requires syntactic telescopes. Derive all case dimensions
   without the imported packet. The native prefix checks these again. *)
type dimensions = {parameters:int; indices:int; declarations:int array; arguments:int array}
type binding =
  | Absent | Bound of Constant.t | Enclosing of MutInd.t | Complete of MutInd.t * dimensions

let telescope c params tree =
  let rec go decls args t =
    prepay c 1 0;
    match tree.access t with
    | Product -> go (decls+1) (args+1) t.children.(1)
    | Let when decls >= params -> go (decls+1) args t.children.(2)
    | _ ->
      require (decls >= params) "family parameters";
      decls-params,args-params in
  go 0 0 tree.root

(* Carry the minimum required number of surrounding binders up the postfix
   stack. Each case body has its own scope, determined by the wire family. *)
let binders ds op i =
  match op with
  | Product | Function | Recursive _ when i = 1 -> 1
  | Let when i = 2 -> 1
  | Match (slot,n) ->
    (match ds.(slot) with
     | Complete (_,p) ->
       if i = n then p.indices+1
       else if i >= n+2 then p.declarations.(i-n-2)
       else 0
     | _ -> refuse "case scope")
  | _ -> 0

let read_header r ds levels visible : header =
  let lookup () =
    let i = read r in require (i < visible) "reference";
    prepay r.cost 1 0;
    i,ds.(i) in
  let inductive () = match lookup () with
    | slot,Complete (m,p) -> slot,(m,0),p | _ -> refuse "family" in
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
    if tag = 2 then 2,Product,(fun x -> mkProd (a,x.(0),x.(1)))
    else 2,Function,(fun x -> mkLambda (a,x.(0),x.(1)))
  | 4 ->
    let a = read_binder r in
    3,Let,(fun x -> mkLetIn (a,x.(0),x.(1),x.(2)))
  | 5 ->
    let count = bounded r 4096 in require (count > 0) "empty application";
    1+count,Apply,(fun x ->
      require (not (isApp x.(0))) "nested application";
      mkApp (x.(0),Array.sub x 1 count))
  | 6 ->
    (match lookup () with
     | i,Bound c -> leaf (GlobalRef i) (mkConstU (c,UVars.Instance.empty))
     | _ -> refuse "constant")
  | 7 ->
    (match lookup () with
     | _,(Complete (m,_) | Enclosing m) -> leaf Other (mkIndU ((m,0),UVars.Instance.empty))
     | _ -> refuse "family")
  | 8 ->
    let slot,i,p = inductive () in
    let k = bounded r (Array.length p.declarations) in
    require (k > 0) "constructor";
    leaf (Make (slot,k)) (mkConstructU ((i,k),UVars.Instance.empty))
  | 9 -> 2,Other,(fun x -> mkCast (x.(0),DEFAULTcast,x.(1)))
  | 10 ->
    let a = read_binder r in let recarg = bounded r 4096 in
    2,Recursive recarg,(fun x -> mkFix (([|recarg|],0),([|a|],[|x.(0)|],[|x.(1)|])))
  | 11 ->
    let slot,i,p = inductive () in
    let n = p.parameters in
    require (read r = n) "parameters";
    let names = read_binders (p.indices + 1) in
    let style = match read r with
      | 0 -> MatchStyle | 1 -> LetStyle | 2 -> IfStyle | 3 -> LetPatternStyle
      | _ -> refuse "case style" in
    let count = Array.length p.declarations in
    require (read r = count) "branches";
    prepay r.cost count (16*count);
    let binders = Array.init count (fun j -> read_binders p.declarations.(j)) in
    let c = {ci_ind=i; ci_npar=n; ci_cstr_ndecls=p.declarations;
             ci_cstr_nargs=p.arguments; ci_pp_info={style}} in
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
        let arg,v,h,at,free = Stack.pop stack in
        first := at;
        height := max !height h;
        arg,v,free) in
    require (!height < 256) "nesting";
    let ordered f = Array.init arity (fun j -> f args.(arity-1-j)) in
    let free,value = read_node payload arity (fun (_,op,build) ->
        prepay c (1+arity) 0;
        let free = ref (match op with Variable n -> n | _ -> 0) in
        Array.iteri (fun j (_,_,n) ->
            free := max !free (n - binders ds op (arity-1-j))) args;
        !free,build (ordered (fun (_,v,_) -> v))) in
    let fresh () =
      let span = if c.storage = Materialized then 0 else 8 in
      prepay c arity (span+8*arity);
      {payload; children=ordered (fun (t,_,_) -> t)} in
    let tree =
      if c.storage = Shared then reuse c table r.wire !first r.pos free value fresh
      else fresh () in
    Stack.push (tree,value,!height+1,!first,free) stack
  done;
  let root,value,_,_,free = match Stack.pop_opt stack with
    | Some t -> t | None -> refuse "operand" in
  require (Stack.is_empty stack) "extra operand";
  r.stop <- stop;
  require (free = 0) "free index";
  prepay c !nodes 0;
  require (Vars.closed0 value) "scope disagreement";
  value,{root;access}

let format = "FreeHold-CIC-native/2"

let write_environment ds universe seal =
  let env = Buffer.create 1024 in
  let emit = write_term ds env in
  string env universe; uint env (Array.length ds);
  Array.iter (fun d ->
      string env (key d);
      match d with
      | Definition (_,opaque,ty,body) ->
        uint env (if opaque then 1 else 0);
        uint env (if seal = Some (key d) then 1 else 0);
        emit ty; emit body
      | Family (_,p) ->
        uint env 2; uint env p.params;
        vector env (fun b l -> string b (Univ.Level.to_string l)) p.defaults;
        emit p.arity;
        vector env (fun b (name,ty) -> string b (Id.to_string name); write_term ds b ty)
          p.constructors) ds;
  Buffer.contents env

let assemble environment proposition proof =
  let b = Buffer.create 4096 in
  string b format; string b (Sys.getenv "FH_CIC_BUILD");
  string b (digest environment); string b environment;
  Buffer.add_string b proposition; Buffer.add_string b proof;
  Buffer.contents b

let term_bytes ds t = let b = Buffer.create 1024 in write_term ds b t; Buffer.contents b

type decoded = {
  declarations: declaration array; sealed: bool array;
  proposition: constr; proof: constr; environment: string; graph: UGraph.t;
  universe: string; bindings: binding array;
  bodies: term option array; goal: term; witness: term
}

(* Only the envelope and its independent commitment cross this boundary.
   A slot becomes visible only when all its terms have decoded. *)
let decode cost expected wire =
  let size = String.length wire in
  require (size <= 1048576) "envelope";
  prepay cost size size;
  require (digest wire = expected) "commitment";
  let r = {wire; pos=0; stop=size; cost} in
  expect r format; expect r (Sys.getenv "FH_CIC_BUILD");
  let environment = name r in
  let n = bounded r 1048576 in
  available r n; prepay cost n n;
  r.stop <- r.pos + n;
  require (digest (String.sub wire r.pos n) = environment) "environment";
  let levels,universe,graph = read_universes r in
  let count = bounded r 256 in
  prepay cost count (count * 96);
  let sealed = Array.make count false in
  let bodies = Array.make count None and bindings = Array.make count Absent in
  let capacity = if cost.storage = Shared then 16 else 0 in
  prepay cost capacity (capacity*16);
  let table = Array.make capacity None in
  let read_term = read_term r table bindings in
  let names = ref [] in
  let reserve dp id =
    let k = KerName.to_string (KerName.make dp id) in
    let len = String.length k in
    prepay cost len (16+len);
    List.iter (fun other ->
        prepay cost (1+len) 0; require (k <> other) "duplicate name") !names;
    names := k :: !names in
  let declarations = Array.init count (fun i ->
      let dp,id = match path r with
        | id :: (_::_ as file) -> ModPath.MPfile (DirPath.make file),id
        | _ -> refuse "global path" in
      reserve dp id;
      match read r with
      | (0 | 1) as tag ->
        let c = Constant.make2 dp id in
        sealed.(i) <- bounded r 1 = 1;
        let ty,_ = read_term levels i in
        let body,tree = read_term levels i in
        bodies.(i) <- Some tree;
        bindings.(i) <- Bound c;
        Definition (c,tag=1,ty,body)
      | 2 ->
        let m = MutInd.make2 dp id in
        let params = bounded r 256 in
        let defaults = array r (bounded r 256) (fun () -> read_level r levels) in
        let template = Array.length defaults in
        prepay cost template (16*template);
        let scope = List.init template Univ.Level.var @ levels in
        let arity,tree = read_term scope i in
        let indices,_ = telescope cost params tree in
        bindings.(i) <- Enclosing m;
        let length = bounded r 256 in
        prepay cost length (24*length);
        let declarations = Array.make length 0 and arguments = Array.make length 0 in
        let constructors = Array.init length (fun j ->
            let label = identifier (name r) in
            reserve dp label;
            let ty,tree = read_term scope (i+1) in
            let n,a = telescope cost params tree in
            declarations.(j) <- n;
            arguments.(j) <- a;
            label,ty) in
        let p = {params;defaults;arity;constructors} in
        bindings.(i) <- Complete (m,{parameters=params;indices;declarations;arguments});
        Family (m,p)
      | _ -> refuse "declaration kind") in
  require (r.pos = r.stop) "environment trailing";
  r.stop <- size;
  let proposition,goal = read_term levels count in
  let proof,witness = read_term levels count in
  require (r.pos = size) "trailing";
  {declarations;sealed;proposition;proof;environment;graph;universe;bindings;bodies;goal;witness}

let infer env ty body =
  let t = Typeops.infer_type env ty in
  let v = Typeops.infer env body in
  require (Constr.equal v.uj_val body && Constr.equal t.utj_val ty) "relevance correction";
  Typeops.check_cast env v DEFAULTcast t;
  Sorts.relevance_of_sort t.utj_type

let check env ty body = ignore (infer env ty body)

(* Native checking is the oracle and remains outside the trial cost ledger.
   Convert the closed wire telescopes to the kernel entry convention:
   constructors are under the parameters and one local family binder. *)
let check_family env m p shape =
  let params,arity = Term.decompose_prod_n_decls p.params p.arity in
  let rec local depth t =
    match kind t with
    | Ind ((kn,0),_) when MutInd.CanOrd.equal kn m -> mkRel (depth+1)
    | _ -> Constr.map_with_binders succ local depth t in
  let constructor (_,ty) =
    let _,body = Term.decompose_prod_n_decls p.params ty in
    require (Constr.equal (Term.it_mkProd_or_LetIn body params) ty) "constructor parameters";
    local p.params body in
  let n = Array.length p.defaults in
  let universes =
    if n = 0 then Entries.Monomorphic_ind_entry
    else
      let names = UVars.{quals=[||];univs=Array.make n Name.Anonymous} in
      let uctx = UVars.UContext.make names (UVars.Instance.abstract_instance (0,n),PConstraints.empty) in
      let default_univs = UVars.Instance.of_array ([||],p.defaults) in
      Entries.Template_ind_entry {uctx;default_univs} in
  let one = Entries.{mind_entry_typename=MutInd.label m; mind_entry_arity=arity;
                     mind_entry_consnames=Array.to_list (Array.map fst p.constructors);
                     mind_entry_lc=Array.to_list (Array.map constructor p.constructors)} in
  let entry = Entries.{mind_entry_record=None; mind_entry_finite=Finite;
                       mind_entry_params=params; mind_entry_inds=[one];
                       mind_entry_universes=universes; mind_entry_variance=None;
                       mind_entry_private=None} in
  let b,_ = Indtypes.check_inductive env ~sec_univs:None m entry in
  let rebuilt = packet m b and o = b.mind_packets.(0) in
  require (same_family rebuilt p) "packet mismatch";
  require (shape.parameters = b.mind_nparams &&
           shape.indices = o.mind_nrealdecls && shape.declarations = o.mind_consnrealdecls &&
           shape.arguments = o.mind_consnrealargs) "case dimensions";
  b

let prefix ?(indices_matter=true) export =
  let env = ref (Environ.set_universes export.graph Environ.empty_env) in
  strict (Environ.typing_flags !env);
  let flags = Environ.typing_flags !env in
  require flags.indices_matter "unexpected native indices policy";
  env := Environ.set_typing_flags {flags with indices_matter} !env;
  Array.iteri (fun i -> function
      | Family (m,p) ->
        let shape = match export.bindings.(i) with Complete (_,d) -> d | _ -> refuse "packet" in
        let b = check_family !env m p shape in
        env := Environ.add_mind m b !env
      | Definition (c,opaque,ty,body) ->
        let relevance = infer !env ty body in
        (* Opaque bodies are checked before hiding them for conversion.
           No imported opaque handles or compiled VM code are installed. *)
        let b = {const_hyps=[]; const_univ_hyps=UVars.Instance.empty;
                 const_body=(if export.sealed.(i) || opaque then Undef None else Def body);
                 const_type=ty; const_relevance=relevance; const_body_code=Vmemitcodes.BCuncompiled;
                 const_universes=Monomorphic; const_inline_code=false;
                 const_typing_flags=Environ.typing_flags !env} in
        env := Environ.add_constant c b !env)
    export.declarations;
  !env

let replay ?indices_matter export =
  check (prefix ?indices_matter export) export.proposition export.proof

let check_sealed ?indices_matter altered =
  let env = prefix ?indices_matter altered in
  try check env altered.proposition altered.proof; refuse "sealed conversion accepted" with
  | Type_errors.TypeError (_,Type_errors.ActualType _) -> ()
  | Type_errors.TypeError (_,Type_errors.CantApplyBadType _) -> ()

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
       | Some body,Definition (_,false,_,_) ->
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
   matched predecessor or a predecessor of the other argument. *)
let unguarded ds index wrong_tree =
  let successor = match Nametab.locate (Libnames.qualid_of_string "S") with
    | GlobRef.ConstructRef c -> mkConstructU (c,UVars.Instance.empty)
    | _ -> refuse "successor" in
  let replacements = ref 0 in
  let rec change t = match kind t with
    | App (f, [|a;b|]) when isRel f ->
      incr replacements;
      let first = if wrong_tree then b else mkApp (successor,[|a|]) in
      mkApp (f,[|first;b|])
    | _ -> Constr.map change t in
  let changed = Array.copy ds in
  (match ds.(index) with
   | Definition (c,opaque,ty,body) -> changed.(index) <- Definition (c,opaque,ty,change body)
   | _ -> refuse "recursive constant");
  require (!replacements = 1) "recursive call shape";
  changed

(* Recommit each neighbor. Refusing a stale hash or failing to look up an
   imported declaration would not test constructor typing or positivity. *)
let family_controls fixture load ds universe ty body =
  let alter ?name index change =
    let changed = Array.copy ds in
    (match changed.(index) with
     | Family (m,p) -> changed.(index) <- Family (m,change p)
     | _ -> refuse "expected family");
    let wire = assemble (write_environment changed universe None) ty body in
    load (match name with Some s -> fixture s wire | None -> wire) in
  let nat = family_slot ds "O" and eq = family_slot ds "eq_refl" in
  refusal "family parameters" (fun () -> alter nat (fun p -> {p with params=1}));
  refusal "reference" (fun () -> alter ~name:"premature" nat (fun p ->
      {p with arity=snd p.constructors.(0)}));
  refusal "family" (fun () -> alter nat (fun p ->
      let a = Array.copy p.constructors in
      a.(0) <- fst a.(0),constructor "O";
      {p with constructors=a}));
  refusal "duplicate name" (fun () -> alter nat (fun p ->
      let a = Array.copy p.constructors in
      a.(1) <- fst a.(0),snd a.(1);
      {p with constructors=a}));
  refusal "universe" (fun () -> alter eq (fun p -> {p with defaults=[||]}));
  let parameter = alter ~name:"parameter" eq (fun p ->
      let a = Array.copy p.constructors in
      let id,t = a.(0) in
      (match kind t with
       | Prod (x,_,b) -> a.(0) <- id,mkProd (x,mkProp,b)
       | _ -> refuse "expected parameter");
      {p with constructors=a}) in
  refusal "constructor parameters" (fun () -> prefix parameter);
  (* S : (nat -> nat) -> nat preserves the result and arity but makes
     the recursive occurrence negative. *)
  let negative = alter ~name:"negative" nat (fun p ->
      let a = Array.copy p.constructors in
      let id,t = a.(1) in
      (match kind t with
       | Prod (x,n,b) -> a.(1) <- id,mkProd (x,mkProd (x,n,n),b)
       | _ -> refuse "expected successor");
      {p with constructors=a}) in
  try ignore (prefix negative); refuse "negative family accepted" with
  | Type_errors.InductiveError (_,Type_errors.NonPos _) -> ()

(* Test each immediate child at its exact binder depth and one past it.
   These inputs exercise scope during decoding, before native typing. Reuse
   the real predicates and branch shapes, including asymmetric binders. *)
let scope_controls load ds env ty proof =
  let test arities make =
    let valid = Array.map (fun n -> if n = 0 then mkProp else mkRel n) arities in
    let submit xs =
      let term = make xs in
      load (assemble env ty (term_bytes ds term)) in
    ignore (submit valid);
    Array.iteri (fun i depth ->
        let invalid = Array.copy valid in
        invalid.(i) <- mkRel (depth+1);
        refusal "free index" (fun () -> submit invalid)) arities in
  let a = Context.anonR in
  test [|0;1|] (fun x -> mkProd (a,x.(0),x.(1)));
  test [|0;1|] (fun x -> mkLambda (a,x.(0),x.(1)));
  test [|0;0;1|] (fun x -> mkLetIn (a,x.(0),x.(1),x.(2)));
  test [|0;1|] (fun x -> mkFix (([|0|],0),([|a|],[|x.(0)|],[|x.(1)|])));
  let asymmetric = ref false in
  let rec visit term =
    (match kind term with
     | Case (ci,u,ps,((ns,_),rel),NoInvert,_,branches) ->
       let n = Array.length ps in
       let depths = Array.map (fun (names,_) -> Array.length names) branches in
       if Array.exists ((=) 0) depths && Array.exists ((<) 0) depths then asymmetric := true;
       let arities = Array.concat [Array.make n 0;[|Array.length ns;0|];depths] in
       test arities (fun x ->
           let bs = Array.mapi (fun k (names,_) -> names,x.(n+2+k)) branches in
           mkCase (ci,u,Array.sub x 0 n,((ns,x.(n)),rel),NoInvert,x.(n+1),bs))
     | _ -> ());
    Constr.iter visit term in
  visit proof;
  Array.iter (function Definition (_,_,_,t) -> visit t | Family _ -> ()) ds;
  require !asymmetric "missing asymmetric branches"

(* A second closure uses the first theorem as an opaque dependency, and
   reaches both addition and transitivity through real global references. *)
let opaque_controls fixture load ds0 ty0 body0 =
  let target = locate "ProofSupport.nat_leb_add_mono" in
  let root = Global.lookup_constant target in
  strict root.const_typing_flags;
  (match root.const_body with OpaqueDef _ -> () | _ -> refuse "expected opaque theorem");
  let proposition = root.const_type and proof = complete_body target in
  let ds,levels = closure proposition proof in
  let globals,edges = universes levels in
  let universe = write_universes (globals,edges) in
  (* The smaller export still typechecks with these extra named levels. *)
  let extra = write_environment ds0 universe None in
  replay (load (fixture "extra-levels" (assemble extra ty0 body0)));
  let ty = term_bytes ds proposition and body = term_bytes ds proof in
  let encode ds = assemble (write_environment ds universe None) ty body in
  let wire = fixture "monotone" (encode ds) in
  let original () =
    let export = load wire in
    require (Array.for_all2 same_declaration ds export.declarations &&
             Constr.equal export.proof proof && Constr.equal export.proposition proposition &&
             assemble (write_environment export.declarations export.universe None)
               (term_bytes ds export.proposition) (term_bytes ds export.proof) = wire)
      "opaque round trip";
    replay export; replay ~indices_matter:false export in
  original ();
  let index = slot ds (Constant.to_string (locate "ProofSupport.nat_leb_trans")) in
  let damaged = Array.copy ds in
  (match ds.(index) with
   | Definition (c,true,t,_) -> damaged.(index) <- Definition (c,true,t,mkProp)
   | _ -> refuse "missing opaque dependency");
  let bad = load (fixture "opaque-body" (encode damaged)) in
  (try ignore (prefix bad); refuse "ill-typed opaque dependency accepted"
   with Type_errors.TypeError (_,Type_errors.ActualType _) -> ());
  let weakened = Univ.UnivConstraints.filter (fun (_,kind,_) -> kind <> Univ.UnivConstraint.Le) edges in
  require (Univ.UnivConstraints.cardinal weakened < Univ.UnivConstraints.cardinal edges)
    "missing level comparison";
  let changed = write_environment ds (write_universes (globals,weakened)) None in
  let missing = load (fixture "missing-constraint" (assemble changed ty body)) in
  (try replay missing; refuse "missing constraint accepted"
   with Type_errors.TypeError (_,Type_errors.CantApplyBadType _) -> ());
  original ();
  Array.length ds,String.length wire,digest wire

let inspect storage =
  let limits () = limits ~storage () in
  (* Bind all named controls to the native oracle's exact serializations.
     The standalone checker receives no native terms or lookup tables. *)
  let controls = ref [] in
  let fixture name bytes =
    if storage = Materialized then
      Out_channel.with_open_bin (name ^ ".cic") (fun ch -> output_string ch bytes);
    controls := (name ^ "=" ^ digest bytes) :: !controls;
    bytes in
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
  let committed s =
    let hash = digest s in fun cost -> decode cost hash s in
  let load s = committed s (limits ()) in
  let original = committed wire in
  let opaque = opaque_controls fixture load ds ty body in
  let cost = limits () in
  let export = original cost in
  require (Array.for_all2 same_declaration ds export.declarations &&
           Constr.equal export.proof proof && Constr.equal export.proposition proposition &&
           term_bytes ds export.proof = body && term_bytes ds export.proposition = ty &&
           write_environment export.declarations export.universe None = env) "round trip";
  let env0 = prefix export in
  check env0 export.proposition export.proof;
  (* Exchange independent families, remapping all references. This remains
     a valid prefix for the kernel but violates full-export postorder. *)
  let permuted = Array.copy ds in
  let eq = family_slot ds "eq_refl" and bool = family_slot ds "true" in
  permuted.(eq) <- ds.(bool);
  permuted.(bool) <- ds.(eq);
  let reordered = assemble (write_environment permuted universe None)
      (term_bytes permuted proposition) (term_bytes permuted proof) in
  let other = load (fixture "reordered" reordered) in
  replay other;
  require (other.environment <> export.environment &&
           Constr.equal other.proposition proposition && Constr.equal other.proof proof)
    "reordered export";
  family_controls fixture load ds universe ty body;
  scope_controls load ds env ty proof;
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
    require (reuse c table "\000\001\000\001" 2 4 1 open_var (fun () -> true))
      "reused open node"
  end;
  let leb = locate "Nat.leb" in
  let index = slot ds (Constant.to_string leb) in
  let sealed_env = write_environment ds universe (Some (Constant.to_string leb)) in
  let sealed = assemble sealed_env ty body in
  ignore (fixture "original" wire);
  ignore (fixture "sealed" sealed);
  let altered = load sealed in
  let broken = Bytes.of_string wire in
  let offset = String.length wire - String.length body - String.length ty - 1 in
  Bytes.set_uint8 broken offset (1 lxor Bytes.get_uint8 broken offset);
  refusal "environment" (fun () -> load (fixture "environment" (Bytes.to_string broken)));
  require (altered.environment <> export.environment && altered.sealed.(index) &&
           Array.for_all2 same_declaration ds altered.declarations &&
           write_environment altered.declarations altered.universe (Some (Constant.to_string leb))
             = sealed_env &&
           Constr.equal altered.proof proof && Constr.equal altered.proposition proposition)
    "sealed input";
  check_sealed altered;
  (* Hiding a body from conversion must not hide it from typing. *)
  let damaged = Array.copy ds in
  (match ds.(index) with
   | Definition (c,opaque,t,_) -> damaged.(index) <- Definition (c,opaque,t,mkProp)
   | _ -> refuse "sealed definition");
  let bad_env = write_environment damaged universe (Some (Constant.to_string leb)) in
  let malformed = load (fixture "sealed-body" (assemble bad_env ty body)) in
  (try ignore (prefix malformed); refuse "ill-typed sealed definition accepted"
   with Type_errors.TypeError (_,Type_errors.ActualType _) -> ());
  replay (original (limits ()));
  let identity = mkLambda (Context.anonR,mkProp,
                           mkLambda (Context.anonR,mkRel 1,mkRel 1)) in
  let idtype = mkProd (Context.anonR,mkProp,mkProd (Context.anonR,mkRel 1,mkRel 2)) in
  replay (load (fixture "identity"
    (assemble env (term_bytes ds idtype) (term_bytes ds identity))));
  let simple = mkLambda (Context.anonR,proposition,mkRel 1) in
  replay (load (fixture "simple"
    (assemble env ty (term_bytes ds (mkApp (simple,[|proof|]))))));
  let apply name argument =
    let term = mkApp (identity,[|proposition;argument|]) in
    load (fixture name (assemble env ty (term_bytes ds term))) in
  replay (apply "apply" proof);
  let wrong = apply "ill-typed" mkProp in
  let pre = prefix wrong in
  (try check pre wrong.proposition wrong.proof; refuse "ill-typed application accepted"
   with Type_errors.TypeError (_,Type_errors.CantApplyBadType _) -> ());
  let other = locate "ProofSupport.nat_leb_refl" in
  let other_ty = term_bytes ds (Global.lookup_constant other).const_type in
  let other_body = term_bytes ds (complete_body other) in
  replay (load (fixture "refl" (assemble env other_ty other_body)));
  let swap name t b =
    let e = load (fixture name (assemble env t b)) in
    let pre = prefix e in
    try check pre e.proposition e.proof; refuse "swapped proof accepted"
    with Type_errors.TypeError (_,Type_errors.ActualType _) -> () in
  swap "swap-trans" ty other_body; swap "swap-refl" other_ty body;
  (* The second case passes a real predecessor of the wrong argument. *)
  List.iter (fun (name,wrong_tree) ->
      let bad = unguarded ds index wrong_tree in
      let e = load (fixture name (assemble (write_environment bad universe None) ty body)) in
      try ignore (prefix e); refuse "unguarded fix accepted"
      with Type_errors.TypeError (_,Type_errors.IllFormedRecBody
             (Type_errors.FixGuardError _,_,_,_,_)) -> ())
    ["unguarded",false; "wrong-tree",true];
  let globals,cs = context in
  let repeated = write_universes (List.hd globals::globals,cs) in
  refusal "universe order" (fun () -> load (assemble (write_environment ds repeated None) ty body));
  let reorder reason levels =
    refusal reason (fun () ->
        load (fixture reason (assemble (write_environment ds levels None) ty body))) in
  (match globals with
   | a::b::rest when rest <> [] -> reorder "universe order" (write_universes (b::a::rest,cs))
   | _ -> refuse "level order coverage");
  reorder "universe encoding" (write_universes ~reverse:true context);
  let impossible = Univ.UnivConstraints.add (Univ.Level.set,Lt,Univ.Level.set) cs in
  let u = write_universes (globals,impossible) in
  refusal "inconsistent" (fun () ->
      load (fixture "inconsistent" (assemble (write_environment ds u None) ty body)));
  let duplicate = Array.copy ds in
  duplicate.(Array.length ds-1) <- ds.(0);
  refusal "duplicate name" (fun () ->
      load (fixture "duplicate" (assemble (write_environment duplicate universe None) ty body)));
  refusal "commitment" (fun () -> decode (limits ()) (digest sealed) wire);
  refusal "truncated" (fun () -> load (String.sub wire 0 (String.length wire - 1)));
  refusal "trailing" (fun () -> load (wire ^ "\000"));
  let malformed why payload =
    refusal why (fun () -> load (fixture why (assemble env ty payload))) in
  malformed "tag" "\001\012";
  malformed "overlong" "\129\000\012";
  malformed "reference" "\002\006\127";
  let bad_reference tag args =
    let b = Buffer.create 16 in
    frame b (fun b -> uint b tag; uint b (family_slot ds "O"); List.iter (uint b) args);
    Buffer.contents b in
  malformed "constant" (bad_reference 6 []);
  malformed "constructor" (bad_reference 8 [0]);
  malformed "free index" "\002\000\001";
  malformed "operand" "\001\009";
  malformed "extra operand" "\004\001\000\001\000";
  let work = resource_controls original cost in
  let expected = native_answers env0 leb proposition proof in
  let result = conversion_trial storage ds index original (committed sealed) work expected in
  let cases = digest (String.concat "\n" (List.sort String.compare !controls)) in
  (Array.length ds,String.length wire,export.environment,altered.environment,
   digest wire,digest sealed,cases,expected,opaque),result,cost.reused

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
  let count,size,env,seal,wire,refutation,cases,expected,(deps,width,opaque) = inputs in
  Feedback.msg_notice (Pp.str (Printf.sprintf
    "native differential passed declarations=%d wire=%d probes=%d reused=%d %s %s %s \
     opaque_declarations=%d opaque_wire=%d opaque_envelope=%s controls=%s original=%s sealed=%s envelope=%s refutation=%s"
    count size (Array.length expected) reused (metrics "stored" stored) (metrics "indexed" indexed)
    (metrics "shared" shared) deps width opaque cases env seal wire refutation))

(* Run without loading even the prelude. The driver's expected commitments
   come from the export process, independently of the two input files. *)
let isolated () =
  let read filename expected =
    let wire = In_channel.with_open_bin filename (fun ch ->
        let n = in_channel_length ch in
        require (n <= 1048576) "envelope";
        really_input_string ch n) in
    let e = decode (limits ()) expected wire in
    Array.iter (function
        | Family (m,_) -> require (not (Environ.mem_mind m (Global.env ()))) "imported family"
        | Definition (c,_,_,_) ->
          require (not (Environ.mem_constant c (Global.env ()))) "imported constant")
      e.declarations;
    e in
  let original () = read "original.cic" (Sys.getenv "FH_CIC_ORIGINAL") in
  let a = original () and b = read "sealed.cic" (Sys.getenv "FH_CIC_SEALED") in
  let opaque_identity = Sys.getenv "FH_CIC_OPAQUE" in
  let opaque = read "monotone.cic" opaque_identity in
  require (Array.for_all2 same_declaration a.declarations b.declarations &&
           Constr.equal a.proposition b.proposition && Constr.equal a.proof b.proof &&
           a.universe = b.universe && a.environment <> b.environment) "isolated pair";
  let seal = slot a.declarations "Corelib.Init.Nat.leb" in
  Array.iteri (fun i unavailable ->
      require (not unavailable && b.sealed.(i) = (i = seal)) "isolated seal") a.sealed;
  (* Keep the native default verdict and independently check the index
     universe policy selected for the bounded profile. *)
  List.iter (fun indices_matter ->
      replay ~indices_matter a;
      check_sealed ~indices_matter b;
      replay ~indices_matter (original ());
      replay ~indices_matter opaque) [true;false];
  Feedback.msg_notice (Pp.str (Printf.sprintf
    "isolated prefix passed original=%s sealed=%s opaque_envelope=%s"
    a.environment b.environment opaque_identity))

let run () =
  try match Sys.getenv "FH_CIC_STAGE" with
    | "export" -> compare_readers ()
    | "replay" -> isolated ()
    | _ -> refuse "stage"
  with Refused reason -> CErrors.user_err (Pp.str ("CIC wire: " ^ reason))
let () = Mltop.declare_cache_obj_full (Mltop.interp_only_obj run) "fh_cic_wire"
