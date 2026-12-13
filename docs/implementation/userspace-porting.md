# Userspace Porting Targets (non-normative)

Ports rebuild from source for RV64+CHERI through the WASI-shaped capability
libc, replace ambient authority with explicit grants and supply their tier's
certificate. Foreign binaries, Linux personality shims and legacy VMs are
outside the platform. The certifying Rust toolchain covers the linked image and
its dependencies. Rustc, LLVM and foreign proof tools remain outside the trust
base. OpenCL C, HIP and verified `F*/Low*` dependencies face the same binary
admission rules. [Platform scope](../spec.md#2-non-goals-deliberate) ·
[Authorities](../spec.md#8-authority-model) ·
[Admission](../spec.md#13-packaging--supply-chain) ·
[Capability libc](../spec.md#14-userland) ·
[Compiler plan](../spec.md#18-realization) ·
[Compute compatibility](compute-compatibility.md)

GTK, Qt, Firefox and Chromium would also require source ports to the typed
display interface. Q47 tracks qualification of the linked runtime's callbacks,
no-unwind behavior and close/restart boundaries.
[Library and runtime qualification](contracts/runtime-boundary-hardening.md)

## Required system userland

The required services implement boot, unlock, updates, consent and rendering.
Their dependencies determine the [sequence](#sequencing). Most require new
implementations against the typed IDL.
Reused code faces the [same porting requirements](#the-porting-discipline-five-obstacles-every-target-meets).
[System services](../spec.md#12-system-servers-contained-outside-the-tcb)

- **Powerbox and trusted-path agent.** The non-interference theorem relies on
  the consent TCB to confine dynamic grants to consent. The powerbox issues grants,
  the agent renders into its capability-held region under the RoT's
  secure-attention indicator, and a fixed threshold-and-centroid reducer reads
  raw touch frames while the RoT holds the front end away from its driver.
  Author and verify this path before admitting apps that need file, camera,
  microphone or device grants.
  [TCB](../spec.md#6-trusted-computing-base-exhaustive) ·
  [Authority](../spec.md#8-authority-model) · [RoT](../spec.md#9-boot--root-of-trust) ·
  [Hardware](../spec.md#15-hardware-platform)
- **Service manager.** A static supervision tree restarts services with backoff
  and re-grants predeclared capabilities. Its synchronous Lustre control plane
  compiles through Vélus for deterministic, bounded execution.
  [Control-plane language](../spec.md#5-languages--verification) ·
  [Supervision](../spec.md#12-system-servers-contained-outside-the-tcb)
- **Credential and unlock service.** Handles primary and duress credentials and
  the Before-First-Unlock to After-First-Unlock key-custody transition. The
  biometric matcher is a reuse candidate confined by its own sub-manifest.
  [Boot and unlock](../spec.md#9-boot--root-of-trust) ·
  [Library confinement](../spec.md#14-userland)
- **Sealing and attestation service.** Exposes sealing, quotes, reference
  manifests and monotonic counters. It brokers non-exportable typed credentials
  for TLS, WireGuard and WebAuthn using a custody split inspired by Plan 9's
  Factotum. Client libraries and helpers can follow the required service.
  [Service contract](../spec.md#12-system-servers-contained-outside-the-tcb)
- **Rollback manager and UI.** This required, non-TCB service must run in the
  boot-selected minimal signed recovery generation without a desktop.
  [Recovery boot](../spec.md#9-boot--root-of-trust) ·
  [Updates](../spec.md#11-updates) · [Reliability](../spec.md#16-reliability)
- **Object fabric.** Resolves intents through a signed composition-time handler
  graph without minting authority. The service combines Plan 9's private
  namespaces and plumber with BeOS's typed attributes and translators.
  [Object and media services](../spec.md#12-system-servers-contained-outside-the-tcb)
- **Media and translator graph.** Use host software for filtering, echo
  cancellation, beamforming and audio coding from raw PCM/PDM. Every content
  format requires a verified copy-once Narcissus parser and a wire-format
  inventory entry. Use `image`, `symphonia` and Rust font libraries as algorithm
  references. For AV1, derive the syntax parser, use `dav1d` and `rav1d` as RVV
  and conformance references, and reuse the conformance data and per-frame
  digests. The profile decides the `rcstep` range-coder candidate at measured
  freeze. Composition declares the decode ceiling and reserves server capacity.
  [Parser requirements](../spec.md#r-12-024f) ·
  [Codec pipeline](../spec.md#r-15-238) · [Instruction candidate](../spec.md#r-15-067f)
- **Filesystem, block and storage servers.** Verify the four-layer integrity
  stack. Replication, erasure coding, tiering, allocation, copygc and the host
  FTL below that boundary use Tier-1 safe Rust.
  [Storage](../spec.md#10-storage--state) · [Realization](../spec.md#18-realization)
- **Drivers.** Confine each device driver to its own compartment. Host drivers
  cover sensor DSP, USB, NIC and scanout under the firmware-free device model.
  [Device interfaces](../spec.md#15-hardware-platform) ·
  [Delivery risks](../spec.md#17-residual-risks-the-honest-ceiling)
- **Radio L2/L3 servers.** Derive verified parsers for 802.11 MLME and cellular
  RRC/NAS. Write protocol state machines in Lustre and compile with Vélus.
  srsRAN/srsUE, OpenAirInterface and openwifi supply feasibility examples.
  asn1scc and Wireshark dissectors serve as differential oracles. The laptop
  requires 802.11. Cellular belongs to the later handset.
  [Radio scope](../spec.md#2-non-goals-deliberate) · [Parsers](../spec.md#r-05-042) ·
  [Radio control plane](../spec.md#r-12-039)
- **Time service.** Cross-check authenticated Roughtime, NTS and secure PTP in
  that order. Preserve the monotonic floor across cold boot without a real-time
  clock and grant precision by capability. `roughenough` is a Roughtime donor.
  [Time service](../spec.md#12-system-servers-contained-outside-the-tcb) ·
  [Clock authority](../spec.md#8-authority-model)
- **Telemetry monitor.** Runs permanently on the S-class sentinel core.
  The later handset also requires a separate zero-authority emergency-call
  compartment reachable Before First Unlock.
  [System services](../spec.md#12-system-servers-contained-outside-the-tcb) ·
  [Handset scope](../spec.md#2-non-goals-deliberate)

The target analyses below include two required services with reuse candidates:
the network stack and COSMIC's reference compositor. The COSMIC shell is
elective, and the `burn`-based inference server is optional.

---

## Roster: the elective applications

The release floor specifies capabilities. The application choices below are
proposed ports, and the browser follows the first release.
[Release scope and workload floor](../spec.md#r-18-004)

Laptop desktop apps run in an elastic domain. Its verified heap library serves
the Rust global allocator from the domain pool. Polls on loop back-edges bound
the yield interval, so shell applets and editors can keep ordinary heaps and
event loops. Admission still requires memory-safety evidence, capability-scoped
I/O and a software rendering path. The compositor serves multiple labels and
must meet a frame deadline in the fixed tier.
[Elastic domains](../spec.md#r-07-037e) · [Fixed tier](../spec.md#r-07-037f)

Q47-ii qualifies an opt-in pool-backed scratch arena for one native elastic
workload whose temporary collections share a lifetime.
[Scratch allocation qualification](contracts/runtime-boundary-hardening.md#pool-backed-rust-scratch-allocation)

- **COSMIC Desktop**, the shell, with its `cosmic-comp` compositor promoted to the reference [§12](../spec.md#12-system-servers-contained-outside-the-tcb) display server (compositor: Tier-1; shell applets: Tier-2).
- **Zed**, the reference editor, a software-rendered Tier-2 app: its GPU-first framework and its C parsing runtime are both bounded re-targets, it carries no language-support commitment, and it is the reference client of the editor-agent protocol the next entry uses.
- **Coding agent**, the editor-independent agent compartment: an agent speaking that protocol over a ring, whose every tool call is a powerbox grant rather than an ambient authority (Tier-2, normative in [§12](../spec.md#12-system-servers-contained-outside-the-tcb)).
- **coreutils / findutils / diffutils** from uutils, the seed corpus for [§14](../spec.md#14-userland)'s capability-native core utilities (Tier-2).
- **gitoxide**, the pure-Rust Git, re-targeted as the capability-native version-control engine; its object store re-homes onto [§10](../spec.md#10-storage--state)'s verified CoW B-tree (native dedup, reflinks, snapshots, Git's packfiles and `gc` shed) and its pack/wire decoders are a [§5](../spec.md#5-languages--verification) Narcissus obligation (Tier-2).
- **Secret-store client and credential helpers**, the userland face of the [§12](../spec.md#12-system-servers-contained-outside-the-tcb) sealing and attestation service: `oo7`'s client vocabulary re-targeted with both of its backends deleted for a single typed IDL ring, and the `git` credential helper and secret-lookup utility gitoxide's port calls for as capability-delegated compartments (Tier-2).
- **NuShell**, the structured-data shell, re-grounded as the capability-native command interpreter: its typed value pipeline is the shell-level analogue of [§12](../spec.md#12-system-servers-contained-outside-the-tcb)'s data plane, its builtin-heavy command set shrinks the `fork`/`exec` surface, and its plugins become [§12](../spec.md#12-system-servers-contained-outside-the-tcb) ring-reached compartments (Tier-2).
- **Servo and the shared web application host**, the contained, per-origin browser engine of [§14](../spec.md#14-userland), also serving standalone web apps and embedded views through one capability-scoped interface (Tier-2 origin compartments). The entire browser-dependent program follows [§18](../spec.md#18-realization)'s deferral past the first release.
- **GGUF inference runtime**, the [§12](../spec.md#12-system-servers-contained-outside-the-tcb) optional inference server on the M-class cores: the `burn` deep-learning framework re-targeted onto a net-new M-class GEMM backend (`burn`'s pluggable backend trait is the clean seam), not a from-scratch build (Tier-1).
- **Network stack**, the [§12](../spec.md#12-system-servers-contained-outside-the-tcb) IPv6/TLS/DNS/Roughtime compartments (**smoltcp**, **hickory-dns**, **roughenough**) retargeted onto the rings, every wire format a [§5](../spec.md#5-languages--verification) Narcissus obligation; the TLS compartment prefers a Rust-native **hax**-verified stack (**Bertie**) over the mature F\*/Low\* **miTLS**, and the DNS/TCP compartments gate on SPARK/HOL4 differential oracles that enter no trust base (Tier-1).

---

## The porting discipline: five obstacles every target meets

1. **Unsafe operations.** Remove unnecessary FFI, pointer and synchronization
   sites. Route remaining `unsafe` through the verified HAL or supply the
   manual memory-safety proof R-13-019 permits. Include FFI libraries and
   OpenCL/HIP adapters in the closure audit.
   [Tier-2 admission](../spec.md#r-13-019)
2. **GPU dependence.** Use V-class software for rendering, compositing and
   codecs, and an admitted M-class backend for dense matrix work. An optional
   immutable inference device needs a separately qualified broker and grant.
   Prefer shared standard-facing frontends over the internal native dispatch.
   A named ordinary Vulkan subset needs a complete pre-admitted shader,
   specialization and pipeline closure. Vulkan SC is a distinct candidate.
   Each toolkit needs a shader inventory and evidence for transformations, host
   adapters, synchronization and resource use. Runtime-generated shaders and
   variants remain open porting gaps.
   [Inference admission](../spec.md#r-12-085f) ·
   [Compute direction](compute-compatibility.md#selected-direction) ·
   [Graphics compatibility](compute-compatibility.md#graphics-api-surface)
3. **POSIX authority.** Replace process trees with static supervision,
   path-based file access with a manifest-backed private namespace and spawned
   helpers with capability-delegated compartments reached over rings.
   [Platform exclusions](../spec.md#2-non-goals-deliberate) ·
   [System services](../spec.md#12-system-servers-contained-outside-the-tcb) ·
   [Userland](../spec.md#14-userland)
4. **New native code.** The resident toolchain emits native artifacts for
   successor-generation admission and Wasm bundles for same-session
   interpretation in a precomposed elastic host. New native helpers require a
   generation change. The host contract defines guest identity, resource and
   yield bounds, replacement and native-service acceleration.
   [Native admission](../spec.md#13-packaging--supply-chain) ·
   [Wasm application host](contracts/application-host.md)
5. **Floating-point environment.** Redesign code that depends on runtime
   rounding modes or accumulated exception flags from `<fenv.h>`. Audit vector
   assembly and call stubs against the ISA and ABI.
   [ISA exclusions](../hardware/isa-profile.md#6-exclusions) ·
   [Purecap float ABI](contracts/purecap-abi.md#5-the-float-typed-values-route)

---

## Writing for the fast paths: a source-level discipline, not a mechanism

Use structure-of-arrays layouts, batching and vectorizable or matrix-shaped
data for RVV, systolic GEMM and table-free crypto with non-secret operands.
Locality matters to the static memory planner on the cacheless machine.
The performance estimates compare these paths with a scalar baseline.
[Hardware](../spec.md#15-hardware-platform) · [Placement](../spec.md#r-08-012a) ·
[Performance estimates](../performance/performance-estimates.md#headline-total)

Both compilers must price off-list indexed or strided vector accesses at the
fully conflicted bound, where every element hits one bank. Prefer layouts
that reach the admitted fast paths, predicate element-varying conditions with
masks and keep dependent scalar-float chains in vector registers.
[Compiler lowering duties](../spec.md#r-18-014g)

---

## The dependency closure is the unit of work

Audit, estimate and admit the entire linked image, including dependencies of
crates marked `#![forbid(unsafe_code)]`. Classify each dependency by the porting
work it needs before estimating the target.

1. **Transfers.** Recompile pure safe-Rust computation without platform
   dependencies.
2. **Deletes with its assumption.** Remove POSIX shims, readiness-driven event
   loops, thread-pool and processor probes, path resolvers and mapping wrappers
   where their platform assumptions disappear. Include the whole removed subtree.
3. **Sub-ports.** Port or replace C libraries behind `-sys` crates, including
   tree-sitter, SpiderMonkey and zlib. Verified C under CompCert is the TCB
   route. App-tier code still needs app-tier memory-safety evidence.
4. **Compartments.** Give parsers of attacker-controlled input and third-party
   libraries with capabilities beyond pure compute least-authority
   sub-manifests. This requirement also applies after a dependency is ported or
   replaced.
   [Library confinement](../spec.md#r-14-006)

Source correspondence binds installed bytes to the exact included source
closure. It must cover output from build scripts and procedural macros.
Compartmentalization limits the authority of malicious code already present in
that closure. Reproduce the base image bit-for-bit and apply diverse
double-compilation to the two checker binaries.
[Supply-chain threat model](../spec.md#3-threat-model) ·
[Admission and reproducibility](../spec.md#13-packaging--supply-chain) ·
[Checker trust base](../spec.md#6-trusted-computing-base-exhaustive)

---

## Targets

### COSMIC Desktop: the shell, and the reference compositor

Use System76's `cosmic-comp` as the Tier-1 reference compositor and
`libcosmic`/`iced` for Tier-2 shell applets. Preserve memory-backed surfaces.
Replace smithay's Linux backend (DRM/GBM, EGL, libinput, udev and session/seat)
with per-surface and per-input capabilities, register-slave input drivers and
firmware-free scanout through a static capability-bounded DMA window.
Prove which clients can observe each surface or input.
[Display isolation](../spec.md#r-12-075) ·
[Hardware](../spec.md#15-hardware-platform) ·
[Flow obligations](../spec.md#13-packaging--supply-chain)

Implement the control plane in typed IDL over synchronous capability
endpoints (R-07-029, R-12-010, R-12-013). Data-plane descriptors index
pre-delegated session tables and ring pages lack capability-store permission
(R-12-006, R-12-007). Explicit control-plane grants replace Wayland's global
registry and file-descriptor passing.
[System interfaces](../spec.md#12-system-servers-contained-outside-the-tcb)

`iced_tiny_skia` already gives the shell a software rendering backend. Port
the compositor to V-class software using a qualified shared frontend where
it fits and a separate backend for recorded gaps. Certify the complete shader,
specialization and pipeline closure before admission.
[Graphics compatibility](compute-compatibility.md#graphics-api-surface)

Remove `cosmic-greeter`, greetd, PAM and their logind/D-Bus dependencies from the
target closure. The shell observes lock state. The trusted-path agent draws
the prompt under RoT secure attention, and the unlock service verifies the
credential. Measured unlock starts the supervision tree, and locking evicts
keys back to Before First Unlock. Planned session helpers run as supervised
compartments.
[Boot and unlock](../spec.md#9-boot--root-of-trust) ·
[Supervision](../spec.md#12-system-servers-contained-outside-the-tcb) ·
[Privilege-separation precedent](../background/inspirations.md)

### Zed: the reference editor

(NOTE: Unless rscode gets fully vetted and seems superior. The VS Code style of interface and extension compatibility is preferred. Vet it out before proceeding with any Zed integration.)

Port the Tier-2 editor core (rope, multi-buffer, diagnostics and Git
integration). GPUI renders a fixed 2D primitive set with roughly a dozen
shaders. Rectangles, glyphs and sprites suit vectorized signed-distance
evaluation and blits. Filled paths need separate work. Its Metal, `blade`
and Direct3D backends show the extension point. Prefer a qualified shared
frontend, use a dedicated backend for gaps and certify the whole
specialization and pipeline closure.
[Graphics compatibility](compute-compatibility.md#graphics-api-surface)

Move windowing, input and frame timing to the display server under per-surface
and per-input capabilities. Same-source clipboard operations use the editor's
bounded snapshots. A cross-compartment paste uses a one-delivery powerbox
grant for a specific immutable item and recipient.
[Display contract](../spec.md#r-12-075) ·
[Powerbox](../requirements-register.md#86-the-powerbox)

Replace the tree-sitter C runtime with a safe-Rust reader for the generated
parse tables. Use the C runtime and ast-grep's Rust rewrite as differential
oracles. Rewrite each shipped external C scanner. Local source parsing falls
outside the wire-format requirement. Treat source from untrusted repositories
as attacker-controlled and confine its parser with a least-authority
sub-manifest.
[Wire formats](../spec.md#r-05-042) · [Library confinement](../spec.md#r-14-006)

Language support can follow the editor. Prioritize servers already written
in admissible safe Rust and grammars that need no external scanner. Run each
certified server as a supervised Tier-2 compartment reached over a ring.
Port Zed's editor-agent client the same way. Its disabled-by-default
filesystem and terminal requests map to powerbox grants with checked temporal
scopes. The agent runs in its own compartment.
[Supervision and rings](../spec.md#12-system-servers-contained-outside-the-tcb) ·
[Grant scopes](../spec.md#8-authority-model)

The editor can drive the resident toolchain and run Wasm bundles in the
current session. Native output goes through proof checking, holder-authorized
signing and admission before a successor generation boots. Collaboration uses
the network stack and capability-scoped file access.
[Resident toolchain](../spec.md#r-13-027) ·
[Application host](contracts/application-host.md) ·
[Generation updates](../spec.md#11-updates)

### Coding agent: the editor-independent agent compartment

A program that plans and acts from a language model's output is normative in [§12](../spec.md#12-system-servers-contained-outside-the-tcb) as a contained compartment holding no ambient authority, so what is left here is the porting question: what to build it from, and what the re-target costs.
It is deliberately **not** part of the editor.
The protocol decouples them, so binding an agent into one application would forfeit the separation for nothing, and the compartment boundary is the security argument.

**The Rust lane is the only near-free one.**
The protocol ships a Rust crate for the wire, and Rust agent implementations exist upstream, while the two most widely used coding agents are Node programs: this platform hosts no JavaScript runtime for native tooling, the pure interpreter of [§14](../spec.md#14-userland) being for web content inside the browser, and [§13](../spec.md#13-packaging--supply-chain) admits only certified native code.
So the agent is a re-target of a Rust agent plus that crate, not a lift of the popular ones.

**The main porting work is replacing ambient authority with explicit capabilities.**
Obstacle 1 clears if the closure is safe Rust; obstacle 2 clears because the agent renders through its client. Obstacle 4 asks nothing of the agent but that it generate no code into the running generation: it may edit source and drive the resident toolchain, and what it builds re-enters through admission.
Obstacle 3 is the work: the protocol's subprocess-over-stdio transport becomes a ring, its *create a terminal and run this command* becomes a capability-delegated compartment under the supervision tree rather than a shell, and its absolute paths resolve inside the manifest-backed private namespace ([§14](../spec.md#14-userland)) rather than a filesystem the agent may roam.
The wire is attacker-facing, since what crosses it is derived from content the agent read, so it is a [§5](../spec.md#5-languages--verification) Narcissus obligation like any other (closure disposition 4 applies to the agent itself, not merely to its dependencies).

**The powerbox mediates every tool call that needs authority.**
Each call is a request for authority the compartment does not hold, answered by a live consent on the trusted path or by a standing grant, so a compromised or induced agent is bounded by what it was granted rather than by what its user could have done.
The honest limits are booked rather than claimed away: confinement bounds what an agent may hold, never what it may be induced to ask for, and an agent exercises the consent path far faster than hand-driven use does ([§17](../spec.md#17-residual-risks-the-honest-ceiling)).

**Disposition:** Tier-2, its own compartment, gated on the network stack or on the optional inference server for a model, and on no editor.
It has no surface of its own, so it arrives with its first client, which on the present roster is the editor; the roster carries no terminal emulator, and adding one would move the agent two stages earlier (below).

### coreutils / findutils / diffutils: reimplemented capability-native core utilities, based on uutils

These reimplement GNU coreutils/findutils/diffutils in Rust, yet [§14](../spec.md#14-userland) mandates core utilities **reimplemented, not ported**, and that tension is the whole story.
Their pure-computation core, the `sort`/`wc`/`cut`/`cat` byte plumbing, `diff`'s Myers algorithm, `find`'s predicate matcher, is exactly reusable safe Rust and transfers verbatim.
Everything that assumes POSIX ambient authority does not: `chmod`/`chown`/`id`/`groups` (no uid/gid, [§2](../spec.md#2-non-goals-deliberate)/[§8](../spec.md#8-authority-model)), `kill`/`ps`/`nice` (no ambient process table or signals, [§2](../spec.md#2-non-goals-deliberate)), `mount`/`mknod`/symlink semantics against a global VFS (the "filesystem" is a manifest-backed private namespace, [§14](../spec.md#14-userland)), and every `nix`/`libc` `unsafe` FFI call that reaches for a syscall ([§5](../spec.md#5-languages--verification), obstacle 1), all are **deleted or re-expressed** as capability operations (obstacle 3).
So the three projects are adopted not as a *port* but as the **seed corpus** for [§14](../spec.md#14-userland)'s capability-native reimplementation: their algorithms populate the utilities while their POSIX surface is discarded, which honors "reimplemented, not ported" by construction rather than by exception.
One capability the POSIX originals lack falls out of the content-addressed store ([§10](../spec.md#10-storage--state), [§13](../spec.md#13-packaging--supply-chain)): a file-movement utility (`cp`, `mv`) or a network download client, targeting the store, transfers a self-contained pack as a **set-difference**, writing and fetching only the objects the destination lacks, each verified by hash on arrival (the Git have/want and OSTree-pull behavior), the dedup kept within a confidentiality domain as [§10](../spec.md#10-storage--state) requires.

**Disposition:** Tier-2; harvest the computational core, drop the ambient-authority commands wholesale, and re-issue the survivors against the capability libc, the closest thing on this list to a clean lift, precisely because the hard part is subtraction.

### gitoxide: the capability-native version-control engine

gitoxide's pure-Rust `gix` crates and `ein`/`gix` CLIs supply Git's object model, revision walks, refs and diff/merge algorithms. Its content-addressed Merkle DAG maps to the [§10](../spec.md#10-storage--state) store, but its storage and POSIX interfaces need re-targeting:

1. **Require SHA-256.** Use Git's SHA-256 object format through the [verified crypto core](../spec.md#5-languages--verification). SHA-1, including SHA-1DC-hardened use, is excluded because object identity cannot depend on a collision-broken hash.
2. **Verify pack and wire decoders.** A hostile remote controls both the bytes and their matching hashes. pkt-line framing, pack/idx records, delta instructions, and tree/commit/tag objects therefore need [Narcissus copy-once parsers](../spec.md#5-languages--verification). Blob payloads remain opaque content. Wire DEFLATE remains a memory-safe but unproved residual: use pure-Rust inflate (`zlib-rs`/`miniz_oxide`) rather than a zlib `-sys` dependency. Fetch and clone use the [IPv6/TLS network compartments](../spec.md#12-system-servers-contained-outside-the-tcb).
3. **Replace subprocess and path authority.** `upload-pack`/`receive-pack`, credential and SSH helpers, signing checks, filters, hooks, pager and editor become capability-delegated compartments on the service manager's supervision tree, reached over rings. Signature verification uses the crypto core. `.git`, the index, refs and working-tree checkout use a manifest-backed private namespace; access beyond it requires the powerbox ([§14](../spec.md#14-userland)).
4. **Replace mmap.** gitoxide's own crates use `#![forbid(unsafe_code)]`; the residual `memmap2` dependency maps packs. Replace it with capability file reads or route it through the verified HAL under obstacle 1.
5. **Use native storage primitives.** Store objects as uncompressed extents. Content-addressed dedup replaces loose objects, local packs and delta chains; refcounted CoW reflinks materialize the working tree without copying object data, and snapshots retain roots. Dedup stays within gitoxide's confidentiality domain to avoid a cross-domain content-equality oracle. Extent-granular sharing can compress less effectively than byte-level deltas; that cost belongs to [§10](../spec.md#10-storage--state)'s no-compression decision.

Packing and inflate remain wire codecs only. Local Git repacking and `gc` disappear; crash safety and integrity use the verified L0 journal, per-extent AEAD and L3 data-noninterference. Immutable objects and mutable refs, index and reflog use the store's common B-tree keyspace, with snapshot versions supplying retained history. Uncompressed objects allow reflinks; compressed pack contents would first need decoding.

**Disposition:** Tier-2. Reuse the safe-Rust Git algorithms, re-target storage and authority as above, and admit the complete closure only after its parser and memory-safety obligations are met. No GUI or runtime-code-generation work is needed. The following entry supplies the credential helpers.

### Secret-store client and credential helpers: the userland face of the sealing service

[§12](../spec.md#12-system-servers-contained-outside-the-tcb) requires safe-Rust clients for the sealing and attestation service. The service is required system userland; its application library and credential helpers can be staged separately. `oo7`, a Rust freedesktop Secret Service implementation, supplies a candidate API shape. The [inspirations record](../background/inspirations.md) rejects its protocol.

1. **Reuse the item API.** An item has a label, attribute map, opaque secret and content type. Operations create, search and delete by attribute. Locked and unlocked stores have distinct types; one undecryptable item does not fail the whole store, and a weak key is refused for writing. These properties do not depend on D-Bus.
2. **Replace both backends with one typed IDL ring.** The D-Bus backend assumes an ambient session service absent from the [authority model](../spec.md#8-authority-model). The file backend gives the application a master secret, contrary to the [crypto core's key-custody rule](../spec.md#5-languages--verification). Per-domain keys, per-extent AEAD and the manifest namespace already provide storage protection ([§10](../spec.md#10-storage--state), [§14](../spec.md#14-userland)). The client instead sends schema-bounded requests to the sealing service and receives sealed blobs and capability handles. Constant-time crypto obligations stay with the crypto core.
3. **Supply capability-scoped helpers.** gitoxide's credential helper becomes a supervision-tree compartment reached over a ring. It holds a credential capability bound to peer and operation, not an exportable password. A `secret-tool` equivalent becomes a capability-native lookup utility. PAM integration is unnecessary because the credential and unlock service authenticates the user ([§9](../spec.md#9-boot--root-of-trust)). No Cargo credential adapter is selected here; resident builds follow [R-13-027](../spec.md#r-13-027).
4. **Confine foreign-vault import.** A KWallet or other foreign-keyring reader is a one-shot [verified copy-once parser](../spec.md#5-languages--verification), not a standing compatibility backend. Its disposable compartment holds one file capability and one sealing-service capability, emits sealed per-domain items, then terminates.

**Disposition:** Tier-2. Reuse `oo7`'s item vocabulary and async client structure; replace its backends, provide the Git and lookup helpers, and separately verify any import path. `libsecret` (C) and `secret-service-rs` (a synchronous, D-Bus-only client) are rejected alternatives. This work implements no Secret Service server.

### NuShell: the capability-native command interpreter

NuShell passes typed values, tables, records and lists between commands with typed signatures. This matches [§12](../spec.md#12-system-servers-contained-outside-the-tcb)'s data plane and avoids reparsing byte streams between pipeline stages. Its structured-pipeline engine is the seed for the capability-native command interpreter required by [§14](../spec.md#14-userland).

1. **Replace ambient command authority.** Safe-Rust builtins operate in-process. External commands become capability-delegated compartments started by the service manager and reached over rings, without `fork`/`exec` or `PATH` lookup. Replace the global string environment with a typed, capability-scoped record; `cd`, globbing and `ls` operate in the manifest-backed private namespace.
2. **Re-target plugins as Tier-2 compartments.** Upstream plugins are separate processes using MessagePack or JSON over stdio. The port starts each through the supervision tree and carries schema-bounded values over a ring. Framing and value decoding require [Narcissus copy-once parsers](../spec.md#5-languages--verification), since the peers distrust one another.
3. **Keep pure interpretation.** The evaluator parses and interprets its internal representation without native code generation, satisfying obstacle 4.
4. **Remove unsupported `unsafe` dependencies.** Terminal control, process spawning and filesystem metadata wrappers either disappear with their POSIX assumptions or use the verified HAL under obstacle 1.

**Disposition:** Tier-2, reimplemented from NuShell's pipeline, command model and plugin structure. A further design option is to make capability handles first-class pipeline values, allowing authority to accompany typed data. fish and Ion retain the byte-stream and process-spawning model this port replaces, so they are not selected.

### Servo: the contained browser engine

Servo's constellation and per-origin script/layout structure supply a starting point for [§14](../spec.md#14-userland)'s per-origin capability compartments. An origin compromise must remain confined to that origin's authority. Four adaptations dominate:

1. **Replace SpiderMonkey.** Servo's `mozjs` dependency brings C++, a JIT and extensive `unsafe` bindings. Disabling its JIT does not supply the memory-safety certificate [§13](../spec.md#13-packaging--supply-chain) requires. The target is therefore a pure-Rust, interpreter-only JavaScript engine of the Boa lineage, with web incompleteness accepted as an unresolved porting cost. There is no uncertified C++ interim.
2. **Use the shared software renderer.** Re-target GPU-first WebRender to C/V-class software under the [display-server contract](../spec.md#12-system-servers-contained-outside-the-tcb), as obstacle 2 requires.
3. **Confine browser content parsers.** html5ever, CSS and the JS front end remain memory-safe Rust inside the origin compartment. The browser's containment policy does not require Narcissus proofs for the DOM; the [Narcissus mandate](../spec.md#5-languages--verification) still covers network wire formats such as TLS/HTTP. Acquiring file authority or another compartment's clipboard snapshot requires the [powerbox](../requirements-register.md#86-the-powerbox). Copying the browser's own data or reading its own snapshot grants no authority.
4. **Replace virtual reservations with declared backing.** Wasm linear memory and JavaScript heaps use bounded regions, but upstream engines reserve virtual capacity and commit pages lazily. FreeHold has Bare addressing, no swap, overcommit or demand paging ([§15](../spec.md#15-hardware-platform), R-10-020, R-15-171). Declare each R-14-015 arena's object-class counts against the second-class memory budget. Native backing does not remove the [guest-memory bounds and growth checks](contracts/wasm-execution.md#semantic-and-scheduling-obligations).

**JavaScript engine boundary.** Mohabi separated SpiderMonkey from Firefox using
generated typed interfaces and enforced the separation with x86-64 software fault
isolation. Its roughly 24% overhead on two browser benchmarks measures that
implementation. For Q29b, use the interface decomposition to identify values,
callbacks, lifetime assumptions and copied buffers at the admitted interpreter
boundary. Run the existing lifecycle cases through the generated bindings,
including a late callback after origin replacement. Charge the actual local
copies and dispatches to the frozen pilot. R-14-004 and R-14-008i govern code
admission and the native bridge. [Mohabi, OSDI 2026](https://www.usenix.org/conference/osdi26/presentation/sharma)

The Wasm embedding uses the single R-14-013a platform interpreter. `wasmi-labs/wasmi` **v2.0.0** is only the unverified bring-up interim; [its assessment](#the-bring-up-wasm-interim-the-pin-and-what-its-ranking-reads-as-here) records the pin, curation work and ranking limits. R-14-008a through R-14-008d permit threaded dispatch, composition-selected superinstructions whose bodies are AOT image code under a size budget, and data-plane inline caches with producer-side differential testing. These techniques generate no runtime native code and establish no JIT-equivalent performance. Browser chrome and built-in libraries remain native image code; the certifying toolchain has no JavaScript compiler (R-14-008e).

At the arena ceiling, Wasm returns the guest-language failure for `memory.grow`; JavaScript allocation failure instead restarts the origin under its declared eviction contract (R-14-010, R-14-014). Retained origin state can be re-read from the [store](../spec.md#10-storage--state) using existing capabilities. This is explicit state restoration, not demand paging or allocation outside the memory plan.

**Disposition:** Tier-2 per-origin compartments. Reuse Servo's engine structure and the shared renderer; the pure-interpreter JavaScript engine remains the gating dependency. [§18](../spec.md#18-realization) defers this entire browser program beyond the first release.

#### Web applications: one engine and a capability-scoped host

The selected strategy is **standards-based web frontends over the same Servo-derived engine as the browser, with an optional capability-confined native backend**. Tabs, standalone app windows and views embedded in native applications differ in presentation and declared interfaces, not in engine selection. R-14-008g through R-14-008j own the contract; [Q29](../../PLAN.md#web-application-qualification) owns the qualification work. This extends the deferred browser program, not the first-release floor.

The [frozen web application pilot contract](contracts/web-application-profile.md) selects the hosted and packaged clients, identity and bridge boundaries, budgets, lifecycle/refusal corpus, numeric workflow limits and prerequisite assignments. It is the input to Q29b/Q29c, not evidence that the browser or either pilot runs.

The priorities are the project's existing order: security first, then performance, then compatibility. Sharing the engine reduces duplicate porting, patching and executable-footprint work. It does not share mutable origin state, prove browser correctness or make interpreter-heavy applications as fast as their JIT-based originals. A native backend can improve selected work while preserving a portable web frontend; its value must include the cost of serialization, scheduling and rendering.

**What the existing approaches contribute.** These are architectural references, not proposed runtime dependencies. The linked primary documentation supplies the comparison; source and licence qualification happens at the revision selected for incorporation.

| Approach | Useful idea | FreeHold disposition |
| --- | --- | --- |
| Progressive Web Apps | A Web App Manifest describes app presentation; service workers support offline content and event handling. [PWA guide](https://web.dev/learn/pwa) | Primary frontend compatibility target. Supported web APIs, bounded offline storage and standalone windows use the browser engine. A manifest is composition input, not an authority grant, and installability alone promises no offline behavior. |
| WebView2 | An embeddable web surface and a shared serviced runtime; Microsoft's production runtime is distinct from the Edge browser executable. [Distribution model](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution) | Take shared runtime maintenance and an explicit embedding interface. Author the FreeHold backend against Servo; do not assume Microsoft's Windows runtime or ABI can run here. Runtime updates join an admitted successor generation rather than an independent evergreen updater. |
| Tauri 2 | Webview UI plus native commands, scoped through capabilities; its engine comes from the host platform. [Capabilities](https://v2.tauri.app/security/capabilities/), [webview backends](https://v2.tauri.app/reference/webview-versions/) | Preferred source-port shape for an app needing native work. Keep portable frontend assets, retarget the Rust backend and replace command/plugin plumbing with typed IDL and powerbox-scoped handles. Tauri permission configuration is not a CHERI capability or an admission certificate. |
| Isolated Web Apps | Signed bundles, distinct application origins and restrictions on subsequently fetched executable content. [IWA design](https://developer.chrome.com/docs/iwa/introduction) | Take the immutable asset closure and separate package identity for packaged apps. Use the platform's existing package/store machinery. Chromium's evolving bundle format, privileged APIs and deployment support are not assumed to be portable standards or promised compatibility. |
| Electron | A web frontend with an application backend; current guidance requires renderer sandboxing, context isolation and careful IPC, and warns about exposing Node to remote content. [Security guidance](https://www.electronjs.org/docs/latest/tutorial/security) | No Electron/Chromium/Node runtime port. Reuse a separable frontend and reauthor necessary backend operations through the same host interface. Secure Electron configurations exist; the incompatibility here is its dependency and authority model, not a claim that every Electron app is unsafe. |
| CEF | Chromium embedding for third-party applications. [Project scope](https://github.com/chromiumembedded/cef/blob/master/README.md) | An embedding reference, not a second engine. Source ports replace CEF-specific calls. Omitting Node does not make a Chromium/C++ closure automatically admissible or its host bridge safe. |

These pieces compose as a design, not by stacking their runtimes. Servo already exposes an [embedding API](https://doc.servo.org/servo/); qualifying the selected revision and replacing its incompatible dependencies remains necessary. Tauri is already a user of system webviews, including WebView2 on Windows, so those names describe different layers rather than mutually exclusive alternatives. The FreeHold host occupies the system-webview layer and the capability bridge occupies the native-command layer.

**Two content profiles, one engine.** A hosted PWA loads its HTTPS origin in a standalone window and retains only the offline resources its cache policy and storage budget cover. It has the browser's mediated web APIs, no app-specific native bridge, and no implied access to another browser profile's login or storage. Its mutable site content can update without a reboot because it remains interpreted content within an existing binding. A transient app window or a saved link can be browser state; installing a system-visible app descriptor, handler or changed authority ceiling is a successor-generation act.

A packaged app installs an immutable frontend asset closure and optionally a native backend. Its descriptor binds a stable app identity to a versioned content root, private package origin, permitted navigation, engine/bridge versions, interfaces and budgets. Cookies, IndexedDB, Cache Storage and service-worker registrations are isolated by app/profile and origin; two app scopes on the same HTTPS origin are not separate security principals merely because their manifest paths differ. A package origin never impersonates the website's HTTPS origin or inherits its cookies. Authentication therefore needs a tested web redirect or existing credential-broker flow rather than copied browser credentials.

Packaged JS/Wasm is still untrusted interpreted data. Package scripts, imports and workers come only from the authenticated closure; network data and mutable caches cannot become replacement scripts through `eval`, dynamic imports, script URLs or service-worker responses. Apply an enforced content policy covering those routes, navigation and frames; a policy string alone is not the isolation mechanism. Remote pages open in separate unprivileged bindings and receive no package bridge. Engine, backend and package-asset updates use the normal signed generation and reboot, including when the device builds them itself. Browser caching has no authority to update them. The offline claim includes the exact retained assets and declared durable app data, never a promise that remote services work offline.

**WASI vocabulary and WIT types form the native interop basis.** WASI is a family of system interfaces; WIT is the interface language used to describe them and custom application interfaces. The [WASI project](https://github.com/WebAssembly/WASI/blob/main/README.md) describes modular WIT APIs in WASI 0.2 and native async in its 0.3 preview. [WIT](https://component-model.bytecodealliance.org/design/wit.html) supplies records, variants, results, resource handles and import/export worlds; those types describe an interface, not its authorization or behavioral proof. Reuse that ecosystem's vocabulary where it fits, with custom application interfaces for operations WASI does not define.

FreeHold already owns the required adaptation in its [WIT-derived IDL profile](../languages/idl-profile.md#1-the-start-from-and-what-survives-the-read). The web bridge consumes that one frozen profile rather than creating another IDL or claiming complete upstream WIT/WASI compatibility. Its [constructor rules](../languages/idl-profile.md#2-the-type-constructors) and [world/resource mapping](../languages/idl-profile.md#5-worlds-manifests-and-resources) govern narrowing, manifests and handles. A reviewed profile declaration generates the web-facing API shape, native bindings, manifest and proof skeleton; binding generation for a web frontend does not turn privileged browser glue into JavaScript. Optional app-side JS/TypeScript wrappers remain guest content, with validation at the native boundary. The existing ring reference emits a Gallina interface artifact only, so production marshalling, parsers and language bindings are prerequisites still to implement; Q29's pilot does not claim they already exist.

The useful source-port vocabulary is resource-oriented access to selected files, network sessions, clocks and random data. Map each supported operation onto the existing object, network, time and crypto services with scoped grants; do not implement a blanket WASI host or expose its whole interface collection to a page. A file chooser yields an app/profile-scoped object handle, and a native document operation consumes that handle instead of a global pathname. WIT ownership syntax alone does not make a handle unforgeable: the host checks the session table and its generation, and the [profile's borrow and cancellation rules](../languages/idl-profile.md#435-cancellation-generation-and-dma) decide when the underlying capability can be released. JavaScript garbage collection is not the revocation mechanism.

The [profile's transport decision](../languages/idl-profile.md#12-why-the-wire-layer-is-authored-rather-than-forked-and-the-two-grounds-are-technical) remains binding: native RV64+CHERI endpoints and the canonical bounded ring encoding, with no Component Model Canonical ABI, Wasmtime, component loader or Wasm translation in the native call path. Upstream [wit-bindgen](https://github.com/bytecodealliance/wit-bindgen/blob/main/README.md) generates bindings for Wasm components; its native-CHERI backend would be new work, not an existing capability. An interpreted Wasm guest can reach only explicit host functions admitted by its embedding, under the platform interpreter's existing theorem scope; WIT vocabulary does not add Component Model guest support.

WASI 0.3's async design is a comparison input, not an automatic profile upgrade. The current profile excludes `future` and `stream` formers and maps asynchronous work onto bounded request/completion lifecycles. A JavaScript Promise facade can represent such an operation inside the frontend; it adds neither a new wire type nor background execution rights, and its cancellation, navigation teardown and terminal result must follow the ring contract. The profile also owns length bounds, closed variants, flow labels and error-result obligations that stock WIT does not supply. Any consumer needing a missing constructor first needs a separately reviewed profile amendment with resource and proof costs.

**The bridge is small and explicit.** Prefer standard browser APIs implemented over existing services. Add an app-specific bridge only for work that needs it, such as a bounded native document operation or numeric kernel. Generate the frontend vocabulary and native request types from the same profile declaration; messages on the ring use the platform's canonical bounded encoding. Do not expose arbitrary `invoke` targets, filesystem paths, shell strings, native objects, plugin discovery or a localhost HTTP control server. An embedding app's authority does not automatically pass to the content it displays.

Authorize each operation at the native service, using the authenticated app/profile, origin and session epoch and a scoped handle into the session's delegated table. A frontend-supplied origin or window label proves nothing. Check payload bounds, handle lifetime and the user's grant independently of frontend validation. Close the old session on navigation or revocation and reject late replies into a new document; wait for revocation, quarantine and device completion before reusing its pool member. Child frames and popups do not inherit the bridge. The security case assumes a compromised frontend and bounds what it can ask for, while the trusted powerbox surface remains outside all web-rendered chrome. A malicious frontend can still misuse a valid narrow grant; containment does not establish user intent or correct app behavior.

**Budgets and maintenance are platform features.** Windows, frames and workers bind the fixed origin pool. A service worker is bounded scheduled work with declared queues and termination behavior, not an always-running daemon. Persistent stores, caches, checkpoints and outstanding calls have explicit quotas and exhaustion outcomes. Declare how eviction handles focused, consent-bearing, audio-active and non-checkpointable work, including the case where every candidate is protected. Background sync, push and notification delivery need a separately qualified event path under those budgets; none is inferred from displaying a manifest. Durable data survives according to [§10](../spec.md#10-storage--state), while runtime sessions and undeclared state do not survive a generation change.

One engine version per generation makes the platform responsible for patch qualification across the app corpus. Record the source closure, admitted artifacts, supported web/bridge profile and regression results together. A security fix goes through composition and the reboot path; record that latency rather than promising evergreen immediacy. An incompatible app is updated, deferred or refused for that generation, not given a stale private engine. Share immutable engine code through existing composition where permitted; renderer heaps, inline caches, cookies and grants remain private. Count per-binding memory and dispatch costs as well as the saved executable bytes.

**Compatibility and performance are measured outputs.** Publish a versioned supported-feature profile and a reproducible corpus: Web Platform Tests for the selected HTML/CSS/DOM, navigation, storage and worker surface; test262 for JS; the pinned Wasm suite; and actual hosted, packaged and native-backed app workflows. Servo documents [its WPT runner](https://book.servo.org/contributing/testing.html), but upstream results do not qualify the replacement JS engine or the FreeHold port. Report unsupported tests and features explicitly. Node/native extensions, Windows host APIs, Tauri/CEF-specific plugins, proprietary DRM and GPU/JIT-dependent workloads require a source-level alternative or stay unsupported; a wrapper cannot supply them.

Before implementation, freeze per-workflow acceptance thresholds for cold launch, input-to-paint latency, frame delivery, bridge latency, foreground/background progress, resident first/second-class memory, stored bytes and update/reboot recovery. Compare a tab, standalone window and embedded view on the same admitted engine and composition, with and without a native backend where applicable. Host runs supply behavioral and relative-performance evidence; target timing requires the project's model or qualified hardware evidence. Include adversarial navigation during IPC, cross-profile state probes, malformed messages, stale handles, cache substitution, full pools and workers killed mid-update. Passing the corpus is bounded compatibility evidence, not a proof of web correctness or a universal performance claim.

Delivery order is the browser engine and interpreters, then hosted app windows and a bounded offline/storage profile, then immutable packaged frontends, then the typed native bridge and one source-port pilot. Advanced background/device APIs and additional framework adapters follow a named consumer and a separately priced contract. Q29 prices qualification and a bounded pilot; the full browser, interpreter, proof and production API programs remain separate work.

#### The bring-up Wasm interim: the pin, and what its ranking reads as here

**The pin.** `wasmi-labs/wasmi` at **v2.0.0**; its exact-tag license terms are recorded in [THIRD-PARTY.md](../../THIRD-PARTY.md#the-bring-up-wasm-interpreter).
The pin is the interim's alone. R-14-013a is the engine the interim stands in front of, no register entry names the interim, and adopting an upstream change into an unverified interim admits nothing into that engine.

**What is expected to survive curation, and what is interim-only.** Four of the release's changes trade dependent chains and memory traffic for offsets, which is the shape that survives: three accumulator registers holding intermediate values in machine registers instead of stack slots, a fixed 64-bit stack cell with a vector value spanning two adjacent cells, a flattened contiguous instance-entity buffer reached by one pointer-offset instead of a multi-step lookup, and the append-only function-body storage's baked-in body pointers.
The first three are design the R-14-013a engine can carry, each of them removing work per guest instruction rather than buying speed from a structure this machine lacks; the fourth is booked below and is not carried with them.
Four others need explicit platform choices. `memory64` is on in the upstream's default feature set; R-14-013b requires it for full Core 3.0, with curated semantics, concrete bounded backing and both engine proofs before release. The same default leaves `simd` off, while R-14-013d takes fixed-width SIMD subject to its proof condition. Neither default defines platform compatibility; all Core 3.0 features are required. The `wat` text-format front end is a development convenience for which a [§13](../spec.md#13-packaging--supply-chain) image has no consumer, every admitted module arriving as binary. The guaranteed native tail calls behind the upstream's `unstable` feature turn on nightly Rust's `explicit_tail_calls`, which is a host-compiler property, separate from admitted guest tail-call instructions and no evidence for this certifying backend's stack bound. And `auto-dispatch` resolves an untested compilation target to the portable fallback rather than a threaded form; the platform chooses its form explicitly below.

**The deterministic profile needs curation beyond the interim's build flag.**
The release names support for [WebAssembly's deterministic profile](https://github.com/WebAssembly/profiles/blob/main/proposals/profiles/Overview.md) behind an off-by-default crate feature, so the build-configuration half of that question answers yes at the interim.
The official [Wasm 3.0 specification defines the deterministic profile](https://webassembly.github.io/spec/core/appendix/profiles.html). R-14-013b selects its numeric choices without removing Core 3.0 syntax: exact definitions and both engine proofs must cover the complete language, including concrete numeric operations. The inspected WasmCert input does not establish that complete artifact; Q34g owns the remaining work. Growth can still fail for resource reasons.
An engine feature flag is therefore not proof of the admitted semantics. Turning it on in the interim changes only that interim until curation and executable refinement close for the platform engine.
Neither half reaches [§16](../spec.md#16-reliability)'s replay record, whose four enumerated sources (R-16-015) are values drawn at an interface and a physical event stream, not a guest language's choice of NaN payload.

**Two upstream choices need an explicit platform disposition.**

*Append-only function-body buckets.* The release stores function bodies in append-only buckets and bakes pointers to those bodies, which is what lets an internal call skip a lock.
The upstream arrangement retains stable storage for the engine's lifetime. Stability while a module is live does not itself forbid later reclamation, but an unbounded engine-lifetime append store supplies no platform release protocol.
R-14-015 and R-08-046 require bounded occupancy, declared exhaustion and complete retirement before reuse. The [Wasm execution contract](contracts/wasm-execution.md) therefore selects bounded module-owned immutable IR with checked offsets/indices and binding-private host roots. Its release waits for all frames, continuations, calls and permitted sharers before containment, sweep and sanitization. It needs no live capability relocation and does not encode native handler pointers in guest IR. Q34g owns the refinement and lifetime proof; stable storage alone is not that evidence, and the upstream append-only implementation is not adopted.

*The artifact-size knob that disables guest validation.* The release ships `validate` as a crate feature, on in the default set, with the upstream precondition stated plainly in [the release's changelog](https://github.com/wasmi-labs/wasmi/blob/v2.0.0/CHANGELOG.md) rather than in the release post, which names the knob without it: users with full control over the Wasm inputs can reduce binary artifact sizes by roughly 200 to 300 kB by disabling it.
That precondition is the exact negation of the case R-14-013a exists for, untrusted dynamic content under robust guest confinement, so the knob is not a size lever here but a scope question.
It is not selected for the platform guest path, including local and packaged bundles: R-14-013e requires verified validation and R-14-013h permits reuse only of exact immutable results already established by that path. A signature, image residency or producer-controlled input does not alone discharge those obligations. Neither upstream change is adopted outright.

**The threading form is indirect, and that narrows R-14-008a rather than reopening it.**
R-14-008a already admits threaded dispatch by name among its ahead-of-time levers, so the only open question is the form, and the upstream's taxonomy is four rather than two: direct-threaded, embedding handler function pointers in the interpreter's IR and tail-calling from one handler to the next; indirect-threaded, embedding op-codes and mapping each through a jump table at dispatch; a switch-loop, which is the upstream's own 1.0 technique; and a call-loop it recommends against, the last two being the portable fallbacks for targets without tail calls.
Only the first two are threaded at all, so direct against indirect is the whole of the live question and naming four is what makes that narrowing legible rather than assumed.
Upstream reports indirect roughly 10 to 15 percent slower than direct and smaller in the memory its IR occupies; the smaller IR is an op-code where the direct form holds a whole function pointer, and at this pin selecting the indirect scheme additionally narrows the IR's slot width to sixteen bits.
That is a trade against R-14-008b's footprint budget rather than against a policy, and it is the trade the interim takes.

Direct threading is not refused on W^X grounds, and the reason is structural rather than a judgment.
Its IR is a buffer of code pointers; the buffer is data, so it consumes no executable SRAM budget, which is the capacity measurement R-15-100b states the static-code-overlay trigger as, and no component fills an executable bank at run time, which is the runtime write-then-execute consumer R-15-047's exclusion rests on and which R-15-100b names as what would retire that exclusion.
A threading scheme that inlined handler *bodies* rather than pointers is a different mechanism, and what refuses it is R-14-008a's own first clause, no code generation happening at run time anywhere on the path (R-14-002, R-14-004).
R-14-008b's Accept closes the adjacent move separately: no set is admitted on the ground that it is data rather than generated code, so an ahead-of-time inlined set stands or falls on the footprint budget and not on that ground.

What direct threading does cost is unpriced, and the cost sits in the typed-assembly derivation rather than in the footprint.
R-05-112 already contemplates sentries loaded from vtables and R-05-113 already requires an indirect transfer's code type to carry the finite set of labels its reachable sentries target, so both the mechanism and its typing obligation exist.
What has no rule is a `code`-typed field at a slot inside a buffer the interpreter writes at run time.
[The typed assembly language](../languages/typed-assembly-language.md)'s type grammar is the whole type vocabulary it has: `ptr b p k i` carries bounds, permissions, grant binding and an initialization flag and no pointee type, `code G c` names a register-file precondition and a callee-set tag, and `G` is a register-file type at block entry.
Nothing in that grammar relates a memory slot to the type of what a load produces from it, so a load out of a runtime-written IR buffer reaches no `code G c` result and R-05-113's subset check has no premise to draw on.
Supplying one is a type-system addition carrying its own soundness obligation, and defaulting to indirect defers that addition whole, which is the argument for taking indirect until the typing is priced.

**Applicability of the upstream ranking.**
Any interpreter result that improves by feeding a branch predictor is measuring hardware this machine does not have.
Rows A-04, A-05 and A-06 of [the absence contract](../hardware/absence-contract.md) remove the direction predictor, the target predictor and the return-address stack, prediction here being static-only with zero mutable predictor state, so each upstream ranking entry needs a platform-specific applicability judgment.
R-14-015's Accept already states the narrow case, a dispatch loop on a machine with static branch prediction and no instruction cache being the worst tenant a bulk fetch constant could have; the note is that sentence generalized from the arena to the ranking.

*The predicate these verdicts were taken with.* The suite is [`wasmi-labs/wasmi-benchmarks`](https://github.com/wasmi-labs/wasmi-benchmarks), read on 2026-09-14, its membership closed there in an execute group and a startup group with `argon2` appearing in both; the table below carries one row per entry of that reading and one further row marked outside the suite, so the enumeration is the table and no count stands beside it to drift.
Each verdict is taken from the entry's own published description and the workload shape that description names, and not from an upstream per-entry attribution: upstream publishes a geometric mean over the suite and one isolated figure for one change, and decomposes no single entry's gain into the changes that produced it.
*Predictor-fed and unread here* says the entry's inner loop turns on a branch whose direction or target a dynamic predictor learns and a static rule cannot, and names which removed structure that is.
*Reads on this target* says the branches of the entry's own guest workload, setting aside the interpreter's dispatch branch which the next paragraph prices separately for every execute entry, are ones a static rule decides, a counted loop's backward branch being predicted from its displacement sign, so the entry's placement rests on work done per iteration rather than on learned history.

*One tax every execute entry pays whatever its verdict*, stated so that *reads on this target* is never read as a number that transfers: every execute entry also runs through the interpreter's own dispatch branch, which is an indirect branch in either threaded form, a jump through a table where the IR holds an op-code and a tail call through a stored pointer where it holds one, and which A-05 leaves unpredicted here.
The verdict states whether an entry's relative placement is applicable. It never says that an absolute figure does, and no absolute figure from this upstream transfers to this machine at all.

| Entry | Group | Verdict | Structure the gain rests on |
| --- | --- | --- | --- |
| `counter-local` | execute | reads on this target | n/a |
| `counter-param` | execute | reads on this target | n/a |
| `counter-global` | execute | reads on this target | n/a |
| `fibonacci-rec` | execute | predictor-fed and unread here | the guest call-return chain its own description calls call-intense, which reaches a tail-calling interpreter as dispatch-target variation a target predictor learns rather than as host call/return pairs (A-05) |
| `fibonacci-iter` | execute | reads on this target | n/a |
| `fibonacci-tail` | execute | reads on this target | n/a |
| `sort` | execute | predictor-fed and unread here | the comparison branch of an unstable sort, whose direction a history-indexed direction predictor learns (A-04) |
| `sort-dyn` | execute | predictor-fed and unread here | that comparison branch (A-04) and the dynamically called comparator's indirect target, predicted by a target predictor (A-05) |
| `prime_sieve` | execute | reads on this target | n/a |
| `matrix-mul` | execute | reads on this target | n/a |
| `nbody` | execute | reads on this target | n/a |
| `argon2` | execute | reads on this target | n/a |
| `tiny-keccak` | execute | reads on this target | n/a |
| `mandelbrot` | execute | reads on this target | n/a |
| `spectralnorm` | execute | reads on this target | n/a |
| `compression` | execute | predictor-fed and unread here | the match-and-literal decision of an LZ compressor, a data-dependent direction a predictor learns (A-04) |
| `word-count` | execute | predictor-fed and unread here | the hash-table probe loop's data-dependent exit (A-04) |
| `json-parse` | execute | predictor-fed and unread here | the per-byte character-class decision (A-04) and the parser's dispatch table target (A-05) |
| `reverse-complement` | execute | reads on this target | n/a |
| `regex-redux` | execute | predictor-fed and unread here | the matcher's data-dependent state transition (A-04) and its state dispatch's indirect target (A-05) |
| `bulk-ops` | execute | reads on this target | n/a |
| `bz2` | startup | predictor-fed and unread here | the translator's byte-driven opcode dispatch, an indirect branch whose target follows the module stream (A-05) |
| `pulldown-cmark` | startup | predictor-fed and unread here | as `bz2` (A-05) |
| `spidermonkey` | startup | predictor-fed and unread here | as `bz2` (A-05) |
| `ffmpeg` | startup | predictor-fed and unread here | as `bz2` (A-05) |
| `coremark` | startup | predictor-fed and unread here | as `bz2` (A-05); this row compiles a CoreMark module and is not the CoreMark score run below |
| `argon2` | startup | predictor-fed and unread here | as `bz2` (A-05) |
| `erc20` | startup | predictor-fed and unread here | as `bz2` (A-05) |
| CoreMark score run, **outside the suite** | execution score, `wasm-coremark-rs` | predictor-fed and unread here | two dispatch sites carrying separable histories in a target predictor, against the collapsed form's one entry with mixed history (A-05); the conditional branch the separated form adds is a direction predictor's (A-04) |

*The last row is outside the suite on the upstream's own statement, and the predicate that names it requires saying so.*
The figure the upstream calls its single most important change, CoreMark rising from about 2800 to over 4200 on an Apple M2 Pro after un-collapsing a `csel` back into two branch sites and so undoing what `DestinationPropagation`, a Rust 1.92 MIR pass, had merged, is not a suite entry: the upstream states it used the separate `wasm-coremark-rs` harness for that run, and the suite's own `coremark` entry is a startup row that compiles a CoreMark module rather than scoring one.
The mechanism is a dynamic predictor getting two entries with separable histories instead of one entry with mixed history, and the entries are a target predictor's: both forms dispatch indirectly, the separated one from two sites and the collapsed one from a single site the `csel` feeds, so A-05 removes the table those entries would live in, while A-04 removes the direction predictor the separated form's added conditional branch would use.
The upstream fix is therefore not a fix on this die, and letting the MIR pass collapse the two paths is the cheaper act here, a build this takes rather than a revert it authors.

**The reading owed of the two changes that trade dependent chains for offsets, and why no number crosses with it.**
The flattened instance layout and the baked-in body pointers both replace a dependent load chain with an offset.
On a machine with no data cache, no instruction cache and no prefetch engine (A-07, A-09, A-10) every hop of a dependent chain costs full SRAM latency and no prefetcher recovers any of it, so removing a hop is expected to be worth more here than upstream measures.
*Expected* is the whole of the claim: upstream reports no isolated figure for either change, so there is no number to scale and none is carried across.
What would settle it is the cycle separation Q8 opens over the image R3 boots, and until that is reported no figure from this upstream enters [the estimates](../performance/performance-estimates.md).

**The compiled shape of the two dispatch forms, and what it cannot say.**
The two forms differ in the stream a compiler emits for them: where both successors meet in one destination the stream selects between two handler addresses and leaves one indirect dispatch branch, and where each arm carries its own dispatch it carries a conditional test and two dispatch sites instead.
The collapsed form's single site is therefore the indirect branch A-05 leaves unread here, and the difference between the two forms is one an auditor reads off the emitted stream rather than one that appears only as learned history.
No cycle count accompanies that shape, and no figure from this upstream is taken with it.

**At the machine there is no predicate, and the reason is stated rather than deferred.**
No item before R3 puts a composed image on the elaborated core, and the configuration the question is asked of is the one whose predictor parameters [the provenance record](../../rtl/synthesis-provenance.md) binds to A-04, A-05 and A-06.
R-15-101 makes the comparison well posed there, cycle-level timing being a function of the instruction stream and architectural state alone, so the two dispatch forms differ by a decidable property of the stream rather than by learned history.
What that is worth in cycles is Q8's to report over R3's image and not this reading's to assert.

### GGUF inference runtime: the M-class inference server

GGUF is llama.cpp's GPT-Generated Unified Format, the de facto container for quantized local models.
Unlike the others this is not a clean application lift but a **framework re-target grafted onto a net-new hardware backend**: the `burn` deep-learning framework carried across as safe Rust, with the M-class GEMM engine written as a custom `burn` backend beneath it.

llama.cpp itself (C++, with CUDA/Metal/Vulkan backends and heavy `unsafe`) is rejected as a base on every [§5](../spec.md#5-languages--verification)/[§15](../spec.md#15-hardware-platform) axis, but the alternative is a re-target, not a from-scratch runtime.
The Rust ecosystem offers three candidates, and the choice among them is settled by the one genuinely net-new artifact here, the **M-class backend**: `candle` (HuggingFace) is GGUF-native and minimal but bakes its devices (CPU/CUDA/Metal) into enum-dispatched storage, so a new accelerator is invasive surgery; `mistral.rs` sits on `candle` and piles on the largest feature surface, paged attention, a sampler zoo, MoE routing, precisely the data-dependent-timing surface (b) below wants *minimized*.
**`burn` is the fit:** its defining abstraction is a backend-agnostic `Backend` trait, so the M-class systolic GEMM engine drops in as one bounded trait implementation while the model definitions, tensor graph, and quantization/dequant logic above it are reused verbatim as safe Rust (its training/autodiff machinery, dead weight for inference, is shed).
`burn`'s de-quantization and scaling code is the software front end that runs on the M-class VLEN=1024 vector unit ([§15](../spec.md#15-hardware-platform)), unpacking arbitrarily-quantized weights (and applying the shared block-scale of MX microscaling formats) to the int8 or bf16 the systolic array consumes, so no fixed-format de-quant or block-scale hardware is required.
The result is the concrete instantiation of [§12](../spec.md#12-system-servers-contained-outside-the-tcb)'s optional **inference server**: a Tier-1 compartment that owns the M-class cores ([§15](../spec.md#15-hardware-platform): systolic 32×32 int8 / 16×16 bf16 GEMM, VLEN=1024, software-managed scratchpad), exposes quantized-inference sessions over rings ([§12](../spec.md#12-system-servers-contained-outside-the-tcb)), takes GGUF models as content-addressed store objects ([§10](../spec.md#10-storage--state)), and zeroizes per-session memory on teardown ([§12](../spec.md#12-system-servers-contained-outside-the-tcb)).
Two spec hooks are load-bearing.
**(a) The GGUF container parser is attacker-facing**, a downloaded model is untrusted input, so its header/metadata/tensor-map decode is a [§5](../spec.md#5-languages--verification) **verified copy-once parser** (Narcissus), *unlike* the browser's deliberately-contained content parsers, and it is authored fresh regardless of framework, since neither `burn` nor `candle` ships a distrust-hardened GGUF front end.
**(b) Timing.**
Dense-GEMM decode over a fixed model geometry is naturally data-independent (favorable for the [§15](../spec.md#15-hardware-platform) `Zkt`/`Zvkt` posture), but token-dependent sampling, KV-cache-length-dependent work, and any mixture-of-experts routing are genuine data-dependent channels; a session carrying secret-labeled prompts ([§8](../spec.md#8-authority-model)/[§13](../spec.md#13-packaging--supply-chain)) therefore either scopes a constant-time obligation onto exactly those paths, or the flow theorems ([§8](../spec.md#8-authority-model), [§13](../spec.md#13-packaging--supply-chain)) must forbid secret material from reaching it.
The OpenCL/HIP source adapters, where qualified, share this native M-class backend rather than adding a CUDA/AMD GPU stack (R-13-018a). Throughput remains the honest M-class envelope ([§15](../spec.md#15-hardware-platform) capacity honesty) on one machine, not datacenter-class, and an ensemble ([§2](../spec.md#2-non-goals-deliberate)) reaches more only by machine count under the sharding rule of R-15-171a, a single session's token rate staying one member's constant.
**(c) De-quantization is the only floating-point-environment dependency identified for this target.** The vector instruction encoding fixes the rounding mode. A kernel that changes rounding at runtime needs a source rewrite and a bit-exact build-time comparison with its reference implementation. The profile includes `Zvfbfmin` conversions (R-15-067i). Native bf16 arithmetic and the current OFP8 conversion encoding remain outside the profile (R-15-067p). R-15-117a accounts for the software path's cost. [Floating-point profile](../spec.md#r-15-040c)

**Disposition:** adopt `burn` as the safe-Rust framework and write the M-class GEMM engine as a custom `burn` backend, the single net-new artifact, the systolic units having no existing backend, shedding `burn`'s training/autodiff; verify the GGUF parser ([§5](../spec.md#5-languages--verification)), route all matrix work through the M-class capability-operand movers ([§15](../spec.md#15-hardware-platform), no private DMA), and treat sampling/routing data-dependence as the residual to bound or label-fence.
`candle`/`mistral.rs` are the rejected re-target alternatives, GGUF-native but enum-baked backends, `mistral.rs` maximizing the very data-dependent surface (b).

### Network stack: the verified-wire network compartments

[§12](../spec.md#12-system-servers-contained-outside-the-tcb)'s network is not one program but a handful of contained compartments, the TCP/IP stack (**smoltcp**), the resolver (**hickory-dns**), the Roughtime client (**roughenough**), and TLS 1.3 (below), each retargeted onto the rings ([§18](../spec.md#18-realization)) as Tier-1 servers.
Being neither GUI nor JIT hosts they clear obstacles 2 and 4 for free; what remains is obstacle 1, the `unsafe` in the packet-buffer and socket layers routes through the verified HAL ([§5](../spec.md#5-languages--verification)), and obstacle 3, the ambient BSD-socket/`connect` API becomes capability-delegated ring endpoints, the NIC reachable only by capability ([§12](../spec.md#12-system-servers-contained-outside-the-tcb)).
What sets this target apart from the coreutils-shaped lifts is that **every one of these compartments faces the wire**, so the [§5](../spec.md#5-languages--verification) Narcissus mandate is load-bearing rather than incidental: the TCP/IP headers, the DNS message grammar, the Roughtime request/response, and the TLS record/handshake framing are all attacker-controlled remote formats, so each is a **verified copy-once parser** (Narcissus), the class the radio L2/L3 parsers occupy, pointedly *unlike* Servo's deliberately-contained content parsers.

The specification owns the [TLS candidate ranking and proof boundary](../spec.md#r-12-032) and the [DNS/TCP differential oracles](../spec.md#r-12-033). Apply those selections to this port's captured and fuzzed corpora through the deterministic-simulation-testing gate below.
Roughtime has no verified peer in any prover, so roughenough rides the Narcissus-parser-and-[§5](../spec.md#5-languages--verification)-crypto discipline alone.

**Disposition:** Tier-1; adopt smoltcp/hickory-dns/roughenough as start-froms and follow the linked TLS and oracle selections. The crypto- and secret-touching compartments (TLS and DNS-over-TLS) carry the [§13](../spec.md#13-packaging--supply-chain) constant-time and information-flow obligations; the packet plumbing is Tier-1 safe Rust. Make every wire format a [§5](../spec.md#5-languages--verification) Narcissus obligation and bind all crypto to the [§5](../spec.md#5-languages--verification) core.

---

## Shared prerequisites

- **Certifying Rust toolchain.** Native Rust services and apps depend on its
  RV64+CHERI output and admission evidence.
  [Compiler plan](../spec.md#18-realization)
- **V-class rendering and compositing.** Build a shared software library for
  trusted consent, recovery and, later, COSMIC, Zed and Servo. It dispatches
  AOT-certified kernels over capability-scoped buffers. Cross-compartment
  submissions carry checked indices into pre-delegated session tables.
  Qualify resources, ordering, completion and safe reuse. Q30g compares
  ordinary Vulkan and Vulkan SC frontends, and qualified OpenCL/SPIR-V and HIP
  adapters can use the same path. The renderer still needs an estimate.
  [Graphics API candidates](compute-compatibility.md#graphics-api-surface)
- **Capability libc and display server.** The WASI-shaped libc supplies the
  manifest-backed namespace. Clients of COSMIC's reference display server use
  per-surface and per-input capabilities.
  [Capability libc](../spec.md#14-userland) ·
  [Display contract](../spec.md#12-system-servers-contained-outside-the-tcb)

---

## Sequencing

Software work follows the toolchain and rendering prerequisites. Hardware
delivery follows the core-class order in the specification. M7 exercises the
full software stack in emulation before those delivery gates.
[Realization order](../spec.md#r-18-005) · [Implementation plan](../../PLAN.md)

1. **System spine (M6).** Bring up the service manager, storage, drivers,
   radio and network stacks, sealing, attestation, time and telemetry. Establish
   the signed update path first. The laptop uses radio V-cores for 802.11
   decoding unless design-space exploration admits 802.11 LDPC to the FEC units.
   Cellular RRC/NAS, HARQ, eUICC and carrier certification belong to the handset.
   [Laptop staging](../spec.md#r-18-004)
2. **Consent and recovery.** Build the shared renderer, then the trusted-path
   agent and rollback UI alongside the credential and unlock service.
3. **Headless apps.** Start with uutils, then gitoxide and NuShell. Bring the
   secret-store client and credential helper with gitoxide, whose CoW index
   exercises the storage stack without exposing plaintext credentials.
4. **Desktop.** Bring up `cosmic-comp`, then the shell, applets and the image,
   font and archive parsers they use. The editor needs a surface. The coding
   agent needs the network and can start with a headless client.
5. **Deferred and optional work.** The browser and its [shared web host](#web-applications-one-engine-and-a-capability-scoped-host)
   follow the first release and need a pure-interpreter JavaScript engine. The
   optional host inference server follows M-class bring-up (M10).
   [Release scope](../spec.md#r-18-004) · [Optional inference](../spec.md#r-12-085)

---

## Deterministic simulation testing: catching what the certificate does not prove

The Tier-2 admission floor ([§13](../spec.md#13-packaging--supply-chain)) certifies *memory safety*, not full behavioral correctness. CHERI enforces spatial bounds at runtime, while the certificate covers temporal safety, CFI, and the absence of runtime emission into executable memory. They do not establish object-level safety inside an interpreted guest's linear memory (R-14-013a), or that gitoxide merges correctly, Servo's interpreter event loop implements the intended behavior, or Zed orchestrates language servers correctly. The Tier-1 compositor has additional information-flow obligations for surface-to-input mediation ([§12](../spec.md#12-system-servers-contained-outside-the-tcb), [§13](../spec.md#13-packaging--supply-chain)).
A **deterministic simulation testing** harness exercises behavior beyond these proofs in continuous integration. The [golden-model implementation plan](../../PLAN.md) supplies its essential substrate: a **deterministic full-system model**.
The Sail C-backend emulator provides that substrate, and the CertiCoq→Wasm host-side reference provides a second model for fast iteration. The plan already uses **differential testing against the Sail golden model** for bring-up; simulation testing extends it with fault injection, coverage guidance, and exact replay.
Four properties of the machine make it unusually amenable:

1. **The nondeterminism is designed out, not suppressed.**
   Static-only branch prediction with zero mutable predictor state, `Ztso` fixed ordering, no `LR`/`SC` reservation set, a static supervision tree in place of `fork`/`exec`, and the admission-test-3 rule that *no hidden state survives a partition switch* ([§15](../spec.md#15-hardware-platform)) delete, at the ISA and OS level, the very nondeterminism sources a conventional simulator spends its effort papering over, so a replay is bit-exact and a failing schedule reproduces on the first attempt rather than as a flaky heisenbug.
2. **The specification is already the property oracle.**
   The invariants worth asserting are written down as theorems: the [§8](../spec.md#8-authority-model)/[§13](../spec.md#13-packaging--supply-chain) information-flow properties (no surface observes another's input, no secret reaches a data-dependent path), [§10](../spec.md#10-storage--state) RefFS linearizability ⋈ liveness, and [§12](../spec.md#12-system-servers-contained-outside-the-tcb) capability confinement.
   A run that violates one is a defect with a deterministic witness, not a symptom to be chased.
3. **Fault injection has native hooks.**
   Crash-consistency is exercised against [§10](../spec.md#10-storage--state)'s Perennial-verified journal crash semantics; toxic-wire robustness is exercised by fuzzing the [§5](../spec.md#5-languages--verification) Narcissus decoders, gitoxide's pack/pkt-line/idx stream, the GGUF container header, and the network stack's DNS, TLS, and TCP/IP wire (cross-checked against the SPARK/HOL4 differential oracles), the empirical complement to the copy-once proof, aimed at exactly the attacker-facing surfaces that proof governs.
4. **The oracle is free and doubled.**
   The same workload runs on both golden models, CertiCoq→Wasm host-side ⋈ purecap-on-Sail, and any divergence between them is itself a defect; the safe-Rust targets additionally take source-level `cargo-fuzz` and property testing *before* re-target, upstream of the substrate entirely.

**Discipline:** this is a bring-up gate and a defense-in-depth net, never an axiom.
Simulation testing can exhibit bugs but cannot prove their absence. Like the bounded checks used for Binsec/Rel constant-time analysis, riscv-formal refinement, and aiT WCET analysis, it supplies path-bounded evidence for pull-request gates and behavioral debugging. It never enters the trust base or replaces a [§13](../spec.md#13-packaging--supply-chain) proof obligation.
The intended **RTL ⊑ Sail** refinement relates the implemented RTL to the model used by the tests, within the scope established by the release's evidence tier ([§1](../spec.md#1-goals), [§18](../spec.md#18-realization)). Simulation results do not establish that refinement, and agreement between fabricated silicon and the RTL remains a separate residual risk ([§17](../spec.md#17-residual-risks-the-honest-ceiling)).
