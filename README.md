# FreeHold

FreeHold is a CHERI-RISC-V computer and operating system in development. The first release targets a general-purpose laptop. The design puts security ahead of speed and compatibility.

FreeHold applies [published CHERI designs](docs/hardware/cheri-version-matrix.md) and seL4-inspired isolation to protect the laptop's users. Tests exercise FreeHold's own models, implementations and fixtures. For example, they check which components can access memory and whether a service keeps the right permissions after a restart. [Cryptographic conformance tests](docs/assurance/pq-reference-contract.md) check implementations against published standards. The security claims still depend on the underlying [cryptographic assumptions](docs/spec.md#17-residual-risks-the-honest-ceiling).

The goal is to prove that the software and hardware follow the same specification, from source code and machine instructions to the processor design. Joint tests cover the kernel, supervisor and copy service. Booting the full system remains open. Production requires proofs and measurements for the same laptop configuration. [Current progress](PLAN.md#current-summary) · [Release criteria](PLAN.md#production-security-qualification)

The laptop uses open standards where they meet the project's security and verification requirements. The browser, handset and server are later projects. [Release scope](docs/spec.md#r-18-004) · [Laptop requirements](docs/spec.md#r-18-004a) · [Open standards](docs/spec.md#r-04-001a) · [Compute and graphics](docs/implementation/compute-compatibility.md)

[Design highlights](#design-highlights) · [Bug-class inventory](#bug-classes-removed-by-construction) · [Specification](#specification) · [Project plan](PLAN.md) · [License](#license)

## ✨ Design highlights <a id="design-highlights"></a>

These features describe the planned laptop. The [completion log](docs/implementation/completion-log.md) records what has been built and tested.

### seL4-inspired multikernel

Each CHERI-RISC-V core runs its own small kernel. Services run in separate compartments and communicate through endpoints modeled on seL4. A capability grants access to a specific resource. [Kernel design](docs/spec.md#r-07-001) · [Non-interference](docs/spec.md#r-17-009)

### Fixed-tier services and elastic desktop domains

Trusted services and tasks with strict deadlines get dedicated time and memory. Each production app and concurrent guest gets its own share of processing time, memory and services before launch. [Fixed tier](docs/spec.md#r-07-037f) · [Desktop isolation](docs/spec.md#r-14-011d)

### Fixed-latency on-die memory with end-to-end ECC

Fast SRAM and bulk gain-cell memory each have a fixed access time. Both check permissions, revocation and errors. The usable bulk capacity still needs hardware testing. [Memory placement and timing](docs/hardware/isa-profile.md#7-microarchitectural-mandates-carried-by-the-profile)

### Single-die machines and server ensembles

The planned server links independent single-die machines through scheduled, authenticated messages. Each machine has its own memory and root of trust. [Machine boundary](docs/spec.md#r-15-162) · [Ensemble requirements](docs/spec.md#r-02-003a)

### CHERI protection for CPU and DMA

Hardware checks the bounds and permissions of every memory access, whether it comes from the processor or a device. Both use physical addresses. [ISA exclusions](docs/hardware/isa-profile.md#6-exclusions)

### Temporal safety and definite initialization

Before a native program runs, CHERI-TAL checks that it reads only initialized data and uses objects only while they are live. The system revokes old access and clears memory before reuse. [Admission](docs/spec.md#r-05-029) · [Revocation and reclamation](docs/spec.md#r-08-004)

### In-order, single-threaded cores

Each core runs one hardware thread and issues instructions in order. It can fetch ahead based on a static prediction, but waits for the branch result before executing those instructions. [Hardware absence audit](docs/hardware/absence-contract.md)

### Scalar, vector and matrix cores

All three core types use the same rules for access. Together they handle graphics, device control and optional software inference. Dedicated inference hardware requires separate qualification. [Core classes](docs/hardware/isa-profile.md#8-core-classes) · [Inference module](docs/spec.md#r-04-010b)

### On-die OpenTitan-class root of trust

A dedicated scalar CHERI core measures the software that boots, protects keys and reports what the device is running. [Root of trust](docs/spec.md#r-09-001)

### Holder-controlled generation signing

The device holder chooses the independent signers who can approve a system version and can remove every vendor signer. The boot ROM enforces a separate policy for firmware signatures. [Generation policy](docs/spec.md#r-09-036a) · [Boot contracts](docs/implementation/contracts/boot-handoff.md#5-measurement-and-the-operations-the-boot-image-calls)

### On-device builds and admission

The laptop can build software locally and produce the proofs needed to run it. New native code can run only in a later approved system version. A built-in interpreter can validate and run WebAssembly (Wasm) apps in the current session. [Resident toolchain](docs/spec.md#r-13-027) · [Application admission](docs/spec.md#r-02-008)

## 🧱 Bug-class inventory <a id="bug-classes-removed-by-construction"></a>

The labels describe the planned safeguards and remaining risks at release. Native guarantees cover admitted binaries, including interpreters. Each production Wasm guest also needs checks on its exact code, object bounds, lifetimes, initialization and imports, even for public inputs. [Implementation status](PLAN.md#current-summary) · [Guest admission](docs/spec.md#r-14-013i)

[RISC-V and microarchitecture](#risc-v-and-microarchitectural-omissions) · [CHERI bounds](#cheri-capability-tags-bounds-and-monotonicity) · [Compartments and lifetime](#cheriot-lineage-compartments-sentries-and-lifetime) · [Time partitioning](#static-time-partitioning) · [Write-before-read](#mon-chéri-property-re-homed-without-a-second-tag-plane) · [Binary admission](#cheri-tal-and-binary-admission) · [OS and supply chain](#freehold-os-io-storage-and-supply-chain-construction) · [Detected faults](#faults-the-machine-detects-rather-than-prevents) · [Transferred obligations](#obligations-discharged-elsewhere) · [Proof artifacts](#the-proof-artifacts-themselves) · [Limits](#what-this-inventory-does-not-claim)

- 🕳️ **Absent** · Design omits the enabling mechanism.
- 🛡️ **Enforced** · Runtime protection applies.
- ✋ **Rejected** · An admission or release gate refuses the artifact.
- 📜 **Proof required** · Release depends on a machine-checked theorem. [Proof-artifact gates](#the-proof-artifacts-themselves) · [Theorem inventory](docs/assurance/crown-jewels.md)
- 🔔 **Detected** · Covered faults trigger correction or fail-stop.
- 🤝 **Transferred** · The named party owns the obligation.
- 🚩 **Residual** · The obligation remains open. [Residual risks](docs/spec.md#17-residual-risks-the-honest-ceiling)

### RISC-V and microarchitectural omissions

| Potential bug or attack class | Construction | Mode |
| --- | --- | --- |
| Transient-execution attacks driven by speculative instructions | The in-order design permits static wrong-path fetch and excludes speculative execution, reorder buffers and reservation stations | **🕳️&nbsp;Absent** |
| Cross-thread SMT leakage and sibling-thread state corruption | Each core has one hardware thread and one thread context | **🕳️&nbsp;Absent** |
| Poisoning or aliasing of any dynamic predictor state | Static prediction omits BHT/PHT, BTB and RAS state | **🕳️&nbsp;Absent** |
| Cache timing and cache-eviction side channels | The two memory classes have no cache hits, misses or evictions. Composition fixes each address's memory class | **🕳️&nbsp;Absent** |
| Cache-coherence protocol and stale-cache bugs | The cacheless design eliminates coherence protocols and stale cache lines | **🕳️&nbsp;Absent** |
| Address-translation and paging bugs | The ISA implements physical addressing and omits virtual memory, MMUs, page tables, TLBs, walk caches and shootdowns | **🕳️&nbsp;Absent** |
| Privilege-ring confusion and S/U transition bugs | Machine mode alone is implemented. Privileged operations require an unforgeable CHERI permission on PCC | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced** |
| Configuration gaps and inconsistent views across parallel protection hardware | CHERI governs CPU and DMA access. PMP, IOMMU and IOPMP are absent | **🕳️&nbsp;Absent** |
| LR/SC livelock and spurious-failure retry loops | The ISA excludes `Zalrsc`, and admission rejects its retry loops | **🕳️&nbsp;Absent**<br>**✋&nbsp;Rejected** |
| Compare-and-swap retries and ABA | The ISA excludes `Zacas` compare-and-swap | **🕳️&nbsp;Absent** |
| Self-modifying-code and instruction-stream synchronization bugs | Runtime excludes executable writes, writable executable memory, writable-to-executable promotion and `fence.i`. Same-session Wasm runs as interpreted data | **🕳️&nbsp;Absent** |
| DRAM read-disturbance bit flips on the fast class | SRAM latches lack the capacitors and refresh cycles involved in Rowhammer and RowPress. The table below covers weaker SRAM disturb modes | **🕳️&nbsp;Absent** |
| Read-disturbance on the bulk class | Qualification measures capacitorless gain-cell disturb. Cell margin, ECC and fixed refresh cover measured faults without access-reactive counters. Uncorrectable faults stop the machine | **🔔&nbsp;Detected**<br>**🚩&nbsp;Residual** |
| Access-dependent refresh timing from activation counters, alerts or back-off | First-class SRAM needs no refresh. Bulk gain cells refresh in slots fixed at composition. Supply-current leakage during bulk refresh remains a [physical residual](docs/spec.md#r-17-058e) | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Memory-bus probing and DIMM or module interposition | On-die memory omits external buses, modules and die-to-die memory links. Ensemble links carry scheduled frames between complete machines and exclude loads and stores | **🕳️&nbsp;Absent** |
| Cold-boot remanence | Production qualification covers the last recoverable protected copy after abrupt power loss, including registers, buffers, keys and derivation state. The physical bounds await measurements on the selected construction. [Power-loss rule](docs/spec.md#r-15-200a) | **🚩&nbsp;Residual** |
| History-dependent prefetch channels | Prefetchers are absent | **🕳️&nbsp;Absent** |
| Reactive DVFS and power-control channels | Composition fixes each partition's operating point. Switches select its assigned clock-divider ratio and rail set-point without consulting workload or temperature | **🕳️&nbsp;Absent** |
| Interconnect and quality-of-service contention channels | The design requires a static time-division fabric schedule with no best-effort arbitration. The isolation model and proof remain open | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Contention between high-assurance memory islands | A high-assurance island hosts one domain and occupies a whole SRAM macro or tier. Each island has its own path, arbiter and revocation array. The isolation proof remains open | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Contention between low-sensitivity islands sharing an SRAM macro, or domains sharing an island | Static arbitration assigns island slots and core sub-slots. Islands on the same macro share periphery, power delivery and thermal mass. Domains within an island also share bank ports and the atomic stage | **🚩&nbsp;Residual** |
| Operand-dependent latency on operations admitted for secrets | The ISA requires fixed latency for covered operations, including integer divide, vector floating-point on subnormals, and atomics. Misaligned accesses trap before a split access can occur | **🛡️&nbsp;Enforced** |
| Variable-latency `vfdiv` or `vfsqrt` on a secret operand | If an implementation leaves either instruction variable-latency, admission requires a flow proof that it receives no secret operand. [Vector floating-point timing](docs/spec.md#r-15-082) | **✋&nbsp;Rejected** |
| Secret-dependent address timing across SRAM banks | In code that handles secrets, the type checker rejects scalar or vector addresses that depend on a secret. Bank access uses only the issuing partition's slot. The constant-time guarantee is limited to the checked code | **✋&nbsp;Rejected** |

The timing rows cover architectural timing. A separate probing model covers power and near-field electromagnetic leakage from the crypto core. See [CHERI-TAL and binary admission](#cheri-tal-and-binary-admission).

The [microarchitectural absence contract](docs/hardware/absence-contract.md) lists structures the audit must not find. The [frozen ISA profile](docs/hardware/isa-profile.md) defines the architecture.

### CHERI capability tags, bounds, and monotonicity

| Potential bug or attack class | Construction | Mode |
| --- | --- | --- |
| Buffer overflows and out-of-bounds access, down to sub-object fields | Tagged capabilities enforce pointer bounds. Fixed-tier placement and composition-fixed desktop size classes allow exact narrowing. Installation rejects rounded bounds | **🛡️&nbsp;Enforced**<br>**✋&nbsp;Rejected** |
| Pointer and device-address forgery | Authority derives from an existing capability. Integers and raw bits cannot forge a tagged capability | **🛡️&nbsp;Enforced** |
| Pointer-provenance violations | Hardware preserves the validity tag only through authorized capability operations. The tag attests validity without encoding the derivation history | **🛡️&nbsp;Enforced** |
| Permission escalation and confused derivation | Derivation can only narrow bounds and permissions | **🛡️&nbsp;Enforced** |
| Corruption reaching across any isolation boundary | Access to objects, compartments and kernel partitions requires bounded capabilities rooted in the static distribution | **🛡️&nbsp;Enforced** |
| Unsafe-language or compiler-emitted code bypassing spatial checks | Hardware checks machine accesses from every source language | **🛡️&nbsp;Enforced** |
| DMA bypassing spatial or revocation checks | Device transfers carry explicit capability operands checked like CPU accesses. Each fabric grant rechecks the live window against the revocation bitmap. The fabric proof remains open | **🛡️&nbsp;Enforced**<br>**🚩&nbsp;Residual** |
| Writable-code injection and executable-data promotion | The capability encoding makes store and execute mutually exclusive. Only the measured-boot loader writes executable memory in either class, before releasing any core. Runtime writes target permanently nonexecutable regions | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| Corrupted pointers accidentally becoming live authority | A modified capability loses its validity tag or fails its bounds and permission checks | **🛡️&nbsp;Enforced** |

### CHERIoT-lineage compartments, sentries, and lifetime

| Potential bug or attack class | Construction | Mode |
| --- | --- | --- |
| Ambient authority and authority acquired by name | Compartments name only manifest capabilities. The design omits a global namespace and ambient device access | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced** |
| `setuid`-style privilege escalation | The manifest delegates authority. The system has no user or group IDs to assume and no `fork()` to inherit them | **🕳️&nbsp;Absent** |
| Path traversal and `../` escape | Paths are local aliases for an app's declared capabilities. There is no global directory or runtime `mount` or `bind` operation | **🕳️&nbsp;Absent** |
| TOCTOU races through filename and link re-resolution | A capability identifies its object directly. Without symlinks, use requires no name resolution | **🕳️&nbsp;Absent** |
| Shell injection and `system()`-style string-to-process execution | Command requests ask the service manager to start a compartment with delegated capabilities. The platform omits text shells, `fork()`/`exec()` and `PATH` lookup | **🕳️&nbsp;Absent** |
| Environment-variable injection | No environment block exists to inherit or poison | **🕳️&nbsp;Absent** |
| Argument injection between composed commands | The command interpreter pipes typed values between typed-signature commands, never byte streams for each stage to reparse | **🕳️&nbsp;Absent** |
| Redirecting a request to an unauthorized handler | The signed configuration fixes the handlers, translators and routes before launch | **🕳️&nbsp;Absent** |
| Malicious or compromised dependencies corrupting their caller or reaching unrelated resources | Attacker-facing and over-authorized libraries are separate least-authority compartments in the static graph | **🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| Escape from an embedded script engine into its host | The Wasm interpreter must prove soundness and confinement against pinned semantics. Adversarial guests can affect hosts and peers only through declared imports and exports. App-supplied engines retain this obligation | **📜&nbsp;Proof&nbsp;required**<br>**🤝&nbsp;Transferred** |
| Forged entry points and calls into the middle of a component | Sealed forward-edge sentries constrain entry to declared sites | **🛡️&nbsp;Enforced** |
| Forged or replayed return addresses | Sealed backward-edge sentries constrain return sites | **🛡️&nbsp;Enforced** |
| Unprivileged code accessing system registers or switch machinery | Access-system-register authority is a permission on PCC, held only by the kernel | **🛡️&nbsp;Enforced** |
| Stale capabilities surviving object reuse | Linear lifetime typing, revocation epochs, a budgeted sweep, quarantine and per-load checks against the loading island's revocation array remove stale authority before reuse. The next grant for the window invalidates device copies. Desktop chunks wait for the same sweep | **🛡️&nbsp;Enforced**<br>**✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Heap-allocator corruption, double allocation, and cross-app heap grooming on the desktop | The verified pool service provides disjoint, exactly bounded chunks, zeroed before handoff and swept for revocation before reuse. CHERI confines an app's heap damage to its own chunks. Pool capabilities cannot leave the domain | **📜&nbsp;Proof&nbsp;required**<br>**🛡️&nbsp;Enforced** |
| Creating an unreviewed compartment or granting it new access at runtime | Composition or package admission checks compartments, imports, exports, shared windows and time slots. Launching an app activates its reserved context | **🕳️&nbsp;Absent**<br>**✋&nbsp;Rejected** |
| Kernel memory exhaustion and allocation-failure paths | Composition reserves space for every kernel object. The kernel has no allocator after boot | **🕳️&nbsp;Absent** |
| Out-of-memory kills and cross-compartment memory pressure | Fixed-tier compartments have fixed allotments. Each production desktop principal has its own reserved pools. On exhaustion, its session manager can refuse a request, shed local state or hibernate an eligible background member. Members of that principal can still observe pressure in their shared pool. [Pool exhaustion](docs/spec.md#r-08-047d) · [Desktop isolation](docs/spec.md#r-14-011d) | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Permission-dialog spoofing and confused consent delegation | Only the trusted powerbox narrows and grants device authority. A root-of-trust latch lights the hardware indicator and reserves prompt rendering and touch for the trusted-path agent. Apps and the compositor cannot draw, overlay or authorize it | **🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| A declassification grant wider than the object it named | A holder action bounds the particular release. Timing needs its own scoped authorization, and the observer's joint history must stay within its disclosure budget. [Release projections](docs/spec.md#r-05-156c) | **📜&nbsp;Proof&nbsp;required**<br>**🛡️&nbsp;Enforced** |
| An attacker choosing what data to release or who receives it | Even if a component is compromised, only verified powerbox logic and unforgeable consent determine whether to release data, which data to send and to whom | **📜&nbsp;Proof&nbsp;required** |
| Access across security levels lasting beyond consent | Revocation ends access when the grant expires | **📜&nbsp;Proof&nbsp;required**<br>**🛡️&nbsp;Enforced** |

### Static time partitioning

Composition fixes each compartment's slots or cores. Each desktop principal has a reserved domain. Its member compartments share that domain's slots through proportional dispatch. Availability under faults remains a residual. [Fixed and elastic scheduling](docs/spec.md#r-07-037e) · [Availability limits](docs/spec.md#17-residual-risks-the-honest-ceiling)

| Potential bug or attack class | Construction | Mode |
| --- | --- | --- |
| CPU starvation and scheduling denial of service by a hostile or runaway compartment | Each core follows a fixed cyclic schedule. Within a desktop principal's slots, the dispatcher divides time among its runnable members according to their declared weights and requests. A busy member cannot consume another principal's slots | **🕳️&nbsp;Absent**<br>**📜&nbsp;Proof&nbsp;required** |
| Priority inversion and inheritance chains | Fixed-tier slots have no priorities. Desktop dispatch uses weights and virtual deadlines. Calls never block | **🕳️&nbsp;Absent** |
| Kernel lock contention | Kernels share no mutable data, use no locks or threads, and run on the caller's budget | **🕳️&nbsp;Absent** |
| Interrupt storms and preemption of unrelated partitions | Devices latch pending events for the owner to load in its slot. Only the slot timer raises an asynchronous trap | **🕳️&nbsp;Absent** |
| Termination and progress channels between partitions | An idle, stuck or failed partition keeps its time slot. Other partitions start on schedule. Compartments can read their own slot width, and members of one desktop principal can observe shared timing and memory pressure. [Desktop isolation](docs/spec.md#r-14-011d) also covers apps with public inputs | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| A desktop app's time or memory spilling into the fixed tier or another tenant | Each domain has fixed time slots, cores and memory pools. Apps cannot change another domain's allocation or share pool capabilities outside the domain. The boundary timer never interrupts a reaction | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced** |
| Slot overruns spilling into another partition's time | Admission proves via interval arithmetic that slot budgets fit the major frame. Overrun restarts the offender | **🕳️&nbsp;Absent**<br>**📜&nbsp;Proof&nbsp;required** |
| Forced revocation sweeps spilling into another partition's time | Grant churn sweeps only the granter's footprint, within fixed slots that cannot grow | **🕳️&nbsp;Absent**<br>**📜&nbsp;Proof&nbsp;required** |
| Ensemble-link back-pressure and contention | Composition fixes link slots without arbitration, retries or flow control. A peer can fill only its own slots. The isolation model remains open | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |

### Mon CHÉRI property, re-homed without a second tag plane

CHERI-TAL checks Mon CHÉRI's **write-before-read** property at admission.

| Potential bug class | Construction | Mode |
| --- | --- | --- |
| Reading uninitialized memory, including padding | Every path to a load must initialize the slot first | **✋&nbsp;Rejected** |
| Disclosure of a prior tenant's data through unwritten memory | The allocator clears each slot before reuse | **🕳️&nbsp;Absent** |
| Treating device-filled memory as initialized before DMA completion | The hardware abstraction layer transfers the CPU's exclusive access to the device. It returns the initialized buffer only after completion | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Partial or ambiguous initialization across an IPC boundary | Typed IDL messages and copy-once parsers write fixed destinations whole and carry initialization state explicitly | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |

### CHERI-TAL and binary admission

| Potential bug class | Construction | Mode |
| --- | --- | --- |
| Use-after-free and dangling pointers | Linear lifetime typing tracks each allocation through the binary and rules out dereferencing freed allocations | **✋&nbsp;Rejected** |
| Double use or double free of linear authority | Linear and affine capabilities deny duplication, so an authority cannot be spent twice | **✋&nbsp;Rejected** |
| Data races across threads, compartments, or devices | Writable access excludes overlapping aliases. Shared synchronization cells require explicit atomic types | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Type confusion and ABI mismatch | Type and ABI conformance are checked on the final binary | **✋&nbsp;Rejected** |
| Malformed control flow and calls to undeclared callees | Both halves of CFI and the manifest callee set are checked on the final binary | **✋&nbsp;Rejected** |
| Implicit integer wrap | Modular and saturating arithmetic require explicit operations. The ISA omits arithmetic exceptions and unwinding | **✋&nbsp;Rejected** |
| Overflow or underflow over static bounds | Arithmetic rules carry range conditions. The device checks closed numerals directly and reads runtime-dependent bounds as declared premises discharged by release-time proofs | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Overflow in code admitted at Tier 2 | Tier 2 leaves overflow as a residual. Incorrect in-range results remain a functional-correctness obligation at every tier | **🚩&nbsp;Residual** |
| Silently dropped security-bearing verdicts | Relevance typing requires binaries to examine integrity, freshness, admission and transaction verdicts | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| A wrong response to an examined verdict | Handling an examined failure correctly remains a functional-correctness obligation | **🚩&nbsp;Residual** |
| Ambient mutable state escaping the authority graph | The image is inspected for hidden mutable state (globals, lazy statics, thread-locals, singletons) and capabilities outside its declared initial set | **✋&nbsp;Rejected** |
| Secret-dependent timing in admitted code | The type checker rejects secret-dependent branches, addresses and variable-latency operations. Cases outside its structured rules require a relational proof under the leakage model | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Nonce and initialization-vector reuse | A linear nonce is consumed by sealing and cannot be duplicated, stored, or reached twice, even across a restored checkpoint or a re-derived key | **✋&nbsp;Rejected** |
| Secret residue in a returning compartment | The final binary must erase secret-typed values and their copies, including those in scalar registers, compiler spill slots and caller frames | **✋&nbsp;Rejected** |
| Power and near-field electromagnetic analysis of the crypto core | The secret-handling datapath is masked. Artifact checks verify *d*-probing and composition theorems under a probing model whose silicon faithfulness remains an assumption | **📜&nbsp;Proof&nbsp;required**<br>**🚩&nbsp;Residual** |
| Secret residue from a restarted compartment | The restart path erases the compartment's whole footprint before reuse | **🛡️&nbsp;Enforced** |
| Secret-dependent traps and the restart they cause | Constant-time typing makes trap choice a function of public inputs, and restart consumes only the offender's slots | **✋&nbsp;Rejected**<br>**🕳️&nbsp;Absent** |
| A crash record disclosing more than its labeled fault class | The sentinel receives only a fault label from a closed enumeration. Proving that the record reveals no more than that class remains open | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Unit, dimension, and clock-domain confusion in quantity arithmetic | The type checker distinguishes cycles from microseconds and bytes from elements. Code generation erases these units | **✋&nbsp;Rejected** |
| Unbounded or slot-overrunning execution | Syntax-directed WCET and loop-bound proofs must fit the static slot. Desktop apps prove bounded intervals between compiler-inserted yields without loop bounds | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Stack exhaustion and unbounded recursion | The enumerated call graph and proved recursion bounds determine worst-case stack use. Admission rejects unbounded depth | **✋&nbsp;Rejected** |
| Stack-clash writes into adjacent objects | Bounded stack capabilities trap overruns before they reach neighbors and require no guard page | **🛡️&nbsp;Enforced** |
| Compiler-created memory-safety regressions | Admission checks the final machine code and its derivation regardless of which compiler produced it | **✋&nbsp;Rejected** |
| Compiler or build-farm output that does not implement its included source | Each package carries its exact content-addressed source closure and a correspondence theorem through assembly, linking and the final image. Installation checks the proof and binary types on-device | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |

### FreeHold OS, I/O, storage, and supply-chain construction

| Potential bug, fault, or attack class | Construction | Mode |
| --- | --- | --- |
| Parser bugs, from unchecked lengths to recursive-input exhaustion | Every attacker-facing format uses a schema-bounded, non-recursive, verified Narcissus parser | **🕳️&nbsp;Absent**<br>**📜&nbsp;Proof&nbsp;required** |
| Representation-padding leaks in encoded output | Copy-once serialization emits only bytes the schema defines, so no stale padding reaches the wire | **📜&nbsp;Proof&nbsp;required** |
| Multiple byte encodings for one value | Signing, hashing, addressing and equality require a machine-checked canonicity theorem for the descriptor. Decoding is injective, and re-encoding reproduces the exact input bytes | **📜&nbsp;Proof&nbsp;required**<br>**✋&nbsp;Rejected** |
| Query injection | Queries carry a namespace capability and typed bounded predicate. Results derive only from the supplied capability even under the most permissive predicate | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced** |
| Configuration injection and text-configuration parsing divergence | Each generation compiles configuration into signed, typed objects. Trusted components parse no configuration text at runtime | **🕳️&nbsp;Absent** |
| Authority smuggling through IPC payloads | On-die and ensemble ring payloads carry only indices into a pre-delegated session table. Ensemble frames refer to the receiver's table | **🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| Races when publishing or modifying ring entries | One canonical bounded SPSC ring library, linear ownership transfer, explicit atomics, and `Ztso` fences define the only transitions | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| DMA time-of-check/time-of-use races over a live buffer | Submission consumes the CPU's exclusive capability and returns it only after device completion | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required** |
| Deadlock and livelock in shared filesystem operations | RefFS-style linearizability and MoLi definite-release proofs are prerequisites to temporal admission | **📜&nbsp;Proof&nbsp;required** |
| Torn writes and inconsistent crash recovery | The log and filesystem carry crash-refinement proofs | **📜&nbsp;Proof&nbsp;required** |
| Process-resume state corruption | Measured boot reconstructs recovery state without a saved execution image | **🕳️&nbsp;Absent** |
| Offline storage tampering and ciphertext substitution | Authenticate-then-return AEAD and the Merkle structure reject unauthenticated data before any byte is returned | **🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| Silent storage corruption and bit rot | Patrol reads scrub decay and read-disturb by rewriting pages near the correction limit. Faster corruption fails authentication | **🔔&nbsp;Detected** |
| Unauthorized rollback of system generations | Signed roots, monotonic counters, and an anti-rollback floor constrain which generation may boot | **🛡️&nbsp;Enforced**<br>**📜&nbsp;Proof&nbsp;required** |
| Replaying spent or revoked state through a restored backup | Backups seal only rollbackable typed regions under a holder-reproducible key. Keys, credentials, grants and freshness-protected state stay on-device. Restore re-derives authority and excludes spent tokens, attempt counters and revoked grants. Backups survive duress erase. [Backup contract](docs/spec.md#r-10-038) | **🕳️&nbsp;Absent**<br>**🚩&nbsp;Residual** |
| Reopening test, debug, or manufacturing access | A fixed acyclic lifecycle uses one-way OTP fuses. Leaving test permanently disables all debug and manufacturing interfaces at once | **🕳️&nbsp;Absent**<br>**🛡️&nbsp;Enforced** |
| RMA returning a production device to a debuggable state with its secrets intact | Production exits only through authenticated terminal RMA after crypto-erase | **🛡️&nbsp;Enforced**<br>**🕳️&nbsp;Absent** |
| Engineering-key acceptance outside the factory | ROM measures the device lifecycle state before checking signatures. Production excludes engineering keys and requires independent endorsements at both firmware stages. The scalar test uses one signature per stage, so production needs a new boot-time measurement. [Firmware signing policy](docs/spec.md#r-09-036) | **🛡️&nbsp;Enforced** |
| Executable-loading and dynamic-linking bugs | A small verified content-addressed reader and capability-wiring table replace on-device ELF loading, dynamic linking, relocation and executable-format parsing | **🕳️&nbsp;Absent**<br>**📜&nbsp;Proof&nbsp;required** |
| Malicious or compromised supply-chain output bypassing platform safety | Admission rechecks binary types and proofs regardless of build origin. Correspondence binds the binary to its included source closure. Least-authority compartments confine malicious dependencies | **✋&nbsp;Rejected**<br>**📜&nbsp;Proof&nbsp;required**<br>**🛡️&nbsp;Enforced** |
| Protocol downgrade and negotiation confusion | Composition fixes one configuration, ciphersuite and version per protocol. An offer outside that configuration terminates the association without fallback | **🕳️&nbsp;Absent** |
| Ensemble-link interposition, peer substitution, or frame replay | Composition fixes identities and configuration for mutually attested encrypted sessions. Keys stay in the crypto core and each machine runs its own generation. Failed or mismatched attestation refuses the link. Invalid or replayed frames stop it. The session model remains open | **📜&nbsp;Proof&nbsp;required**<br>**🚩&nbsp;Residual** |
| Link and radio state-machine flaws | A Lustre control plane refines a formal model of the standard's state machine, making unmodeled states, transitions, and timers unreachable | **📜&nbsp;Proof&nbsp;required** |
| Model unfaithfulness and composed session security | Production requires a checked session theorem connected to actual wire bytes and local effects for each enabled protected route. Faithfulness to a prose standard, independent peers and primitive assumptions remain separate limits. [Session qualification](docs/spec.md#r-12-032) | **📜&nbsp;Proof&nbsp;required**<br>**🚩&nbsp;Residual** |
| Firmware bugs in auxiliary processors, baseband to management engine | Attested host software drives fixed-function hardware. Programmable foreign processors are absent | **🕳️&nbsp;Absent** |

### Faults the machine detects rather than prevents

| Potential bug or fault class | Construction | Mode |
| --- | --- | --- |
| Single-event and multi-cell upsets | Every array from the register file to main memory is ECC-corrected, and interleaving separates adjacent-cell strikes | **🔔&nbsp;Detected** |
| A bit flip forging or destroying capability authority | Validity-tag corruption changes authority. DECTED corrects double errors and detects triple errors | **🔔&nbsp;Detected** |
| Latent errors accumulating past the correction distance | Background scrubbing finds and repairs errors while they are still correctable | **🔔&nbsp;Detected** |
| An uncorrectable error | The machine stops before returning corrupted data | **🔔&nbsp;Detected** |
| SRAM disturb and half-select upsets | End-to-end ECC corrects these weaker analogs of DRAM disturbance | **🔔&nbsp;Detected** |
| A dead or degraded noise source weakening the entropy root | Startup and continuous tests cover independent sources spanning at least two physical mechanisms. Failed tests trigger fail-stop. Undetected failures remain a residual | **🔔&nbsp;Detected**<br>**🚩&nbsp;Residual** |
| Faults induced by glitches, lasers or electromagnetic pulses | [Supply, clock, timing-margin and light sensors](docs/spec.md#r-16-008g) trigger fail-stop on excursions. ECC corrects covered storage errors. Tag and bounds checks trap capability violations. The multikernel isolates affected kernels for restart, and watchdogs handle stalled cores. Undetected datapath corruption remains a residual | **🔔&nbsp;Detected**<br>**🚩&nbsp;Residual** |
| A fault the layered detectors miss | The production rule covers single transients through the last observable protected effect. Joint fault and leakage checks require measurements on the selected silicon. Fault patterns outside the qualified model remain residual. [Faults at authorization](docs/spec.md#r-16-008h) · [Physical qualification](docs/spec.md#r-17-058j) | **🚩&nbsp;Residual** |
| Skipped critical instructions under an injected fault | The certifying compiler tracks control-flow signatures for boot verification, credential comparison and lifecycle transitions. Acceptance requires a comparison-derived token proved absent under every covered single fault, including fall-through and truncation | **🔔&nbsp;Detected**<br>**📜&nbsp;Proof&nbsp;required** |
| A fault-corrupted detector that cannot report itself | A detection-only lockstepped sentinel pair latches divergence as a fail-stop signal to the root of trust. It uses no third replica or voting | **🔔&nbsp;Detected** |
| A stalled or runaway partition monopolizing a core | The sentinel monitor handles restart, revocation or rollback at slot boundaries. The root-of-trust watchdog uses an independent slow clock and can reset the machine within a slot as a last resort | **🔔&nbsp;Detected**<br>**🚩&nbsp;Residual** |
| Repeated resets preventing startup | After repeated failed boots, the device enters minimal recovery to limit downtime | **🔔&nbsp;Detected** |
| An uncorrectable ensemble-link session frame | Forward error correction processes frames at fixed latency. Failed authentication stops the link without delivery. The machine continues and re-establishes the link at a scheduled instant | **🔔&nbsp;Detected** |

### Obligations discharged elsewhere

| Class the platform does not close | Where the obligation goes, and what the platform still contributes | Mode |
| --- | --- | --- |
| Injection into app-supplied interpreters, including browser JavaScript | **Compartment author.** Manifest capabilities confine the engine to the app's authority. Browser JavaScript carries only the origin containment claim | **🤝&nbsp;Transferred** |
| Upset rates beyond the die's correction coverage | **Deployment.** The platform supplies error correction. The deployment selects the radiation-hardening grade | **🤝&nbsp;Transferred** |
| Granting the intended authority | **User.** Holder-initiated review and one-shot protected export bound what the system can deliver. Comprehension and coercion remain human limits measured separately from enforcement. [Consent contract](docs/spec.md#r-12-081c) | **🤝&nbsp;Transferred**<br>**🚩&nbsp;Residual** |

### The proof artifacts themselves

Every claim marked **Proof required** must pass these checks.

| Potential bug class | Construction | Mode |
| --- | --- | --- |
| A shipped theorem resting on more than its declared assumptions | The gate checks extracted proof dependencies for exactly the axioms and assumptions in the requirements register | **✋&nbsp;Rejected** |
| A theorem that holds only because its premise is impossible or its domain is empty | The build requires constructed witnesses for quantified records and lists them beside constants. Review checks that witnesses satisfy theorem hypotheses. General vacuity is undecidable. [Residual risk](docs/spec.md#17-residual-risks-the-honest-ceiling) | **✋&nbsp;Rejected**<br>**🚩&nbsp;Residual** |
| A specification so weak that anything refines it | Every refinement and policy claim supplies an instance the specification rejects. Review judges whether the instance meaningfully tests it. [Residual risk](docs/spec.md#17-residual-risks-the-honest-ceiling) | **📜&nbsp;Proof&nbsp;required**<br>**🚩&nbsp;Residual** |

### Limits <a id="what-this-inventory-does-not-claim"></a>

Residual risks include memory leaks, incorrect app intent, specification errors, cryptographic hardness failures, denial of service, social engineering, physical attacks and protocol flaws. Canonicity covers the platform's encodings. Bounded agreement with an independent peer requires its grammar, meaning relation and implementation correspondence. Parser differentials supply evidence under containment. [Peer agreement](docs/spec.md#r-17-016b)

[Coverage matrix](docs/assurance/coverage-matrix.md) · [Residual risks](docs/spec.md#17-residual-risks-the-honest-ceiling) · [Open proof work and design critique](docs/background/critique.md)

## 📐 Specification <a id="specification"></a>

[Design, requirements, evidence and implementation guides](docs/README.md)

## Repository layout

| Directory | What it owns |
| --- | --- |
| [firmware/](firmware/) | Boot chain, root-of-trust firmware and boot-handoff harnesses |
| [kernel/](kernel/) | Kernel implementation and host harness |
| [components/](components/) | System services, libraries and their local harnesses |
| [interfaces/](interfaces/) | Shared interface declarations, schemas and examples |
| [model/](model/) | Executable Sail ISA model |
| [rtl/](rtl/) | Authored hardware RTL and synthesis configuration |
| [proofs/](proofs/) | Gallina specifications, proofs and proof metadata |
| [corpus/](corpus/) | Assembly programs and manifest for differential execution |
| [tools/](tools/) | Build, generation and validation tools |
| [upstream/](upstream/) | Pinned upstream repositories |
| [docs/](docs/) | Design, requirements, contracts and evidence |

### GitFanout

Use Git 2.53 or newer. Run `python tools/run.py worktree` to provision checkouts and
`python tools/run.py fanout` to integrate them. Use `python3` on Linux and
in WSL. See [pin and offline setup](tools/README.md#updating-gitfanout)
and [batch validation and recovery](tools/fanout.md).

## ⚖️ License <a id="license"></a>

Original documentation uses [CC BY 4.0](LICENSE-docs.md). Original code and proofs use [Apache 2.0](LICENSE.md). The modified [Sail model](model/) retains its [BSD two-clause license](model/LICENCE). The [licensing map](COPYRIGHT.md#the-map) owns path-specific terms and exceptions. [THIRD-PARTY.md](THIRD-PARTY.md) records upstream components.
