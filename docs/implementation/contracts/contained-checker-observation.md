# Contained checker observation qualification

## Decision and scope

The first candidate for Q39's independent observation qualification used bounded
Linux `perf` sampling with DWARF user-stack unwinding. The
[parent-owned debugger candidate](#parent-owned-debugger-candidate) takes up the
unmet observation prerequisite. Both use unchanged locked checker and compiler
bytes. A real Parser diagnostic requires its own landed predicate. The
[locked capture review](../contained-compiler-port-decisions.md#capture-prerequisite-at-the-locked-checker)
owns the retained input basis and the limits of its buffered profile.

The claim being qualified is narrow: at a recorded sample time, recover an
independently known nested native call stack, distinguish that observation from
an event which completed earlier, and refuse an incomplete capture. A recovered
stack supplies neither compared terms nor a reduction, progress, termination or
kernel-acceptance verdict. Any later hypothesis requiring those facts returns to
Q39 for its own evidence and predicate.

Linux's [record documentation](https://github.com/torvalds/linux/blob/v6.18/tools/perf/Documentation/perf-record.txt)
defines user-stack recording with a selected byte bound and requires unwind
support to resolve that stack. Its
[script documentation](https://github.com/torvalds/linux/blob/v6.18/tools/perf/Documentation/perf-script.txt)
defines replay and explicit event-loss reporting. Merely accepting the
`--call-graph` option does not establish that a particular installed build can
unwind an OCaml stack.

## Preconditions and bindings

Before any capture or replay, retain the following exact identities in the
assigned lane. Missing or changed bindings refuse before capture.

- The public revision, independently reviewed observer/control sources, dedicated
  checkout, owner and native output directory under that lane's `lane_root`.
- The resolved `perf` executable, complete build-options output, version,
  ELF architecture and SHA-256, plus its actual unwind dependencies and their
  SHA-256 identities. Require an enabled supported DWARF unwinder and symbol
  resolution; an option spelling, header or debug section alone does not pass.
- The independent control's compiler, exact flags, source, executable and debug
  bytes. Native C and OCaml controls are separate: a C-only success does not
  qualify the locked checker's OCaml compilation convention. The latter control
  must use the selected locked OCaml toolchain and record its native-code/debug
  options. No compiler, prover or switch installation is part of this route.
- The kernel identity, architecture, requested event and clock, process identity,
  actual mappings and executable/debug identities used for symbolization. Use an
  owned child rather than a PID selected by name. A mapping from another process
  or a replacement executable refuses.
- Fresh explicit raw-capture, control-log, recorder-log and replay destinations.
  Refuse aliases to any input or existing useful capture. A replay binds the
  exact recorded bytes; it never refreshes expectations from a changed control.

The output and placement rules are the
[ordinary lane rules](../../../tools/README.md#where-a-file-lives-and-which-lane-touches-it).
Raw captures, logs and unwind work stay on native guest storage. Only explicit
metadata exports enter the checkout. No observer attaches to another worker,
modifies a shared tracing configuration or reuses the retained checker PID.

## Independent controls and acceptance

The controls execute no contained compiler or proof object. A synchronized
control first enters and returns from a named `completed` function, emits and
flushes a completion marker, then enters distinct non-tail nested `outer` and
`inner` functions. It emits and flushes an `inner-active` marker while both calls
remain live, and performs bounded CPU work while polling for the controller's
release, so that the selected CPU-clock event can sample that interval. Record
monotonic marker times in the same clock basis as the samples. Keep the original
marker bytes.
The controller knows the live nesting from the control protocol, independently
of the reconstructed stack and symbol names.

Acceptance requires all of the following on both native controls:

1. A complete run supplies at least one fully resolved sample during the
   independently delimited active interval, containing `inner` and `outer` in
   order. The earlier `completed` marker is classified as historical completion,
   and no sampled frame or absent sample is converted into a function-return
   event. An unresolved frame, insufficient stack extent, missing active-interval
   sample or unsupported OCaml unwind convention refuses that claim.
2. An owned-child interruption during the active interval retains the raw
   capture and marker prefix, actual signal, observed recorder/child exits and
   cleanup result. It labels the run interrupted and never inserts the missing
   `inner`/`outer` completion markers or a successful proof outcome. A stack at a
   prior sample is labeled with that sample's time, never as a stack at exit.
3. Replaying a deliberately truncated copy refuses complete-capture acceptance,
   preserving the original raw bytes and their digest. Malformed records,
   reported lost records, inconsistent mappings, changed control/debug bytes,
   PID substitution and recorder/replay failure also refuse; any readable prefix
   remains explicitly partial evidence.
4. The controller rechecks all input/output identities before returning, reports
   the executed scopes and confirms that every child it created has exited.
   A successful control qualifies only this exact observer/toolchain tuple.

Use the software user CPU-clock event at 49 samples per second, a 16 KiB
user-stack record limit and a private 64-page ring. Each capture has a two-second
wall cap, each replay a ten-second cap, and the entire independent qualification
a sixty-second cap. Limit each process to 512 MiB address space, three CPU seconds
and 16 MiB output files; keep capture output under the same total byte limit.
The controller sends SIGINT only to its owned process group at its capture cap,
allows one second for exit, then uses SIGKILL on surviving owned children and
reaps them. Reaching any cap refuses acceptance and preserves the prefix. A
missing sample or failed unwind ends the candidate rather than extending its
limits, changing compilation options or attempting the real Parser.

These limits apply to small independent controls only. They select no checker
diagnostic duration, memory budget or renewed attempt allowance. Before any real
operation, Q39 must review the control evidence, justify that it transfers to the
selected checker's compilation convention and land that operation's exact
hypothesis, complete input ledger, resource cap and stopping rule under the
[continuation handoff](contained-compiler-reuse.md#continuation-from-an-isolated-public-lane).

## Current tool prerequisite

The 2026-11-09 read-only native preflight verifies that the retained checker's
SHA-256 agrees with the
[original binding manifest](../retained-evidence/q39/bounded-parser-profile-20261013/bindings.json.gz).
Its ELF is native AArch64 PIE and retains debug information. This establishes
input availability only; the executable was never launched.

The installed `perf` identifies itself as
`6.18.54.1.g26d1ceb55087`, SHA-256
`160daabc3ff14c60e4b9de2bc932ae5aebd2e5fd842e8f5683b2f9f493e92297`.
Its own `version --build-options` output marks `dwarf`, `dwarf-unwind`,
`libdw-dwarf-unwind`, `libunwind` and `libelf` off. `gdb`, `lldb` and `eu-stack`
are absent from the root toolchain user's command search. The assigned lane's
`out/evidence/q39-observation-preflight.json` retains raw commands, outputs,
identities and the refusal; the fan-out handoff retains that output on retirement.

The installed candidate therefore refuses at its tool precondition. The private
distribution candidate below has passed acquisition and ELF/dependency preflight
without replacing the installed binary. Its single bounded independent attempt
refuses opening the prescribed event before control activation, as the outcome
below records. No stack-observation qualification or Parser attempt is accepted.
Q39's complete qualification and Q43's genuine complete default reuse remain open.

## Private distribution-tool prerequisite

Select Ubuntu's `linux-perf` **7.0.0-43.43**, from
`http://archive.ubuntu.com/ubuntu`, `resolute-updates/main`, architecture `arm64`.
The restored guest is Ubuntu 26.04 AArch64. This candidate uses distribution-built
DWARF support rather than rebuilding the installed WSL tool, and does not assume
that a newer userspace tool is compatible with the running WSL kernel. Its actual
event support, unwind conventions and record/replay tuple must pass the existing
independent qualification; option or dependency presence alone supplies no pass.

The frozen acquisition population is:

| Package | Version | Architecture | Archive SHA-256 |
| --- | --- | --- | --- |
| `linux-perf` | `7.0.0-43.43` | `arm64` | `305d46274edd7f1598c8b728f90954c576067c2f5c897b3cb3bca031c41b7aff` |
| `libdw1t64` | `0.194-4` | `arm64` | `8f81bc569e72acd97197890fa34e6a91fe601a6d1632d99bc4569791a25c4724` |
| `libdebuginfod1t64` | `0.194-4` | `arm64` | `536f23845ba4a4b671c3e61a14e6aacfc511b0e4fac4ecd81c7e0215259a06bb` |
| `libdebuginfod-common` | `0.194-4` | `all` | `151b5cfce8702069ef2caaa09bba3af4e28415fcb87bc948465747a370402b0b` |
| `libnuma1` | `2.0.19-1build1` | `arm64` | `166bdafa785118f4a1466540fe4abcbba055210c5c31057cdb53c6b76bffda3e` |
| `libtraceevent1` | `1:1.8.7-1` | `arm64` | `32f50510f8c524795a7e555a1fcce7bb81d0f2f13e0aa5ee7234e7e294af0fdb` |

These pins are a selected candidate population, not installed dependencies or a
qualification verdict. `linux-perf` is from source package `linux`; the three
`libdw`/`libdebuginfod` packages are from `elfutils`; the remaining source packages
are `numactl` and `libtraceevent`. The library/configuration packages are from
`resolute/main`. Retain the complete package stanzas, including declared dependency
relations, relative archive paths, lengths and digests, in the lane's native
selection evidence. Record which declared dependencies are already installed,
their exact versions and the actual dynamic-library closure. A missing or
incompatible dependency refuses this candidate; it does not authorize a floating
package selection, shared installation or compiler/prover change.

The 2026-11-09 metadata reading verifies both local `InRelease` signatures against
the existing Ubuntu archive keyring, with signing fingerprint
`F6ECB3762474EDA9D21B7022871920D1991BC93C`, and compares each exact uncompressed
`main/binary-arm64/Packages` file's length and SHA-256 with its signed entry:

| Suite | `InRelease` SHA-256 | `Packages` SHA-256 |
| --- | --- | --- |
| `resolute` | `45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c` | `f1139a214af70f615388f8d4b377f591767bb52e45adb133679479c27a4dde8c` |
| `resolute-updates` | `f100a1a2f57a39b2f67a7f34219a462c474d4c275b456a94c2d5f1bccf077f25` | `fa9f96b0fad1d520fee0d545183e30d8ae051381101bc08e44b0bd1188525db3` |

Retain the keyring identity, raw signature-verification output, signed metadata
and matching package stanzas. If acquisition uses a compressed index, retain its
own exact bytes and verify its distinct signed digest before decompression, then
verify the uncompressed digest above. No compressed index was read in this
selection. A signature on one release cannot authenticate an unrelated cached
package listing. These retained indices identify the candidate; they make no
claim about repository freshness after the reading.

Acquisition and use have the following ordered acceptance predicate:

1. Land this prerequisite before acquisition beyond license-only inspection.
   Download only the frozen archives into a fresh directory under the assigned
   native lane; require their complete signed-index lengths and SHA-256 values.
   Bound each archive at 16 MiB, the population at 32 MiB and each network request
   at fifteen seconds. A timeout, unavailable archive or identity mismatch refuses
   without substituting another version or executing any fetched bytes.
2. Inspect each archive's own copyright/license population as data and retain
   its exact member paths, bytes and digests. Record the selected releases'
   actual terms and local diagnostic use in [THIRD-PARTY.md](../../../THIRD-PARTY.md)
   before executable adoption. No package source, executable, library or debugger
   data is distributed in the tracked repository. The package name or Linux
   lineage supplies no license inference. An unread or incompatible term stops
   adoption; license-only inspection grants no permission to run the candidate.
3. Extract only into a fresh private native lane root, after checking archive
   entries for containment and refusing escaping links or special files. Never
   run package maintainer scripts, register packages, alter `PATH`, replace the
   installed `perf`, write a system configuration or install shell hooks. Retain
   the package-declared configuration as data; do not activate
   `libdebuginfod-common`'s shell integration. Use explicit executable/library
   paths and child-only environment settings, with `DEBUGINFOD_URLS` empty and
   no symbol downloads. The current inherited system/profile environment remains
   unchanged.
4. Bind the selected ELF, its loader and the full resolved dynamic-library
   population, with real paths, architecture, versions and SHA-256 identities.
   Retain complete build-options/version output and require an enabled supported
   DWARF unwinder, ELF support and symbol resolution. Record its distinct tuple
   rather than inheriting evidence from the installed WSL `perf`. Revalidate the
   tuple before and after each use; substitution or a missing library refuses.
5. Only then implement and run the existing independent C and locked-OCaml
   controls, preserving their sixty-second combined cap and every completion,
   interruption, truncation, mapping and byte-identity refusal above. No real
   checker or proof object enters that population. A failed event, unwind or
   convention check rejects the candidate without changing the locked toolchain,
   extending a cap or attempting Parser.

Selection closes only the missing tool-choice decision. Acquisition, license
reading, private ELF/dependency validation and independent observer qualification
each retain their own verdict. A future real diagnostic still needs its separate
landed hypothesis, complete inputs, resource cap and stopping rule; this route
authorizes none of Q39's complete compiler qualification or Q43's complete reuse.

## Candidate qualification outcome

The frozen archives were obtained from the official
`https://ports.ubuntu.com/ubuntu-ports/` mirror after the primary archive request
timed out. Their complete lengths and SHA-256 values match the selected signed
indices. Their own copyright files were read before executable adoption, with
the intended local diagnostic use recorded in [THIRD-PARTY.md](../../../THIRD-PARTY.md).
Private extraction ran no maintainer scripts and changed no installed package,
tool, shell configuration or kernel setting.

The extracted AArch64 ELF identifies itself as `perf 7.0.14`, SHA-256
`b9dd15e9fff1f0efbacbcb541ac3f2d8a597f902e4c2e610e8e288f2e7a7be4e`.
Its complete build-options output enables `dwarf`, `dwarf-unwind`,
`libdw-dwarf-unwind` and `libelf`. The native preflight binds its loader and
resolved dynamic-library population by actual path and SHA-256, with child-only
library paths and debuginfod disabled. This passes the acquisition and
ELF/dependency preconditions, not the event or stack-observation predicate.

The independently reviewed controller and C/OCaml source identities are retained
with the attempt. The C control and clock stub compile under strict native C17;
the OCaml control compiles natively with debug information under the selected
historical `q39-port` OCaml 4.14.2. Its compiler has CFI support and no frame
pointers. The experiment records that convention explicitly; transfer to the
selected checker's exact optimization/debug settings, or to the current tracked
compiler lock, remains unqualified.

The one bounded attempt refuses before the C control's activation. On kernel
`6.18.54.1-microsoft-standard-WSL2`, the selected recorder exits 255 opening the
prescribed `cpu-clock:u`, which its diagnostic renders as `cpu-clock:uH`:
`PMU Hardware doesn't support sampling/overflow-interrupts`, followed by
`Failure to open any events for recording.` The only control marker is `ready`.
Cleanup sends SIGINT to that owned child, observes its actual exit at -2, reaps
both child and recorder, and observes both owned process groups empty. All bound
inputs remain unchanged; the raw record is empty.

No OCaml control execution, active-interval sample, replay, active-interval
interruption or truncation control ran. Malformed-record, lost-record,
mapping-consistency, changed-control/debug-byte, PID-substitution and
recorder/replay-failure fixtures also remain unrun. Cleanup after the opening
failure supplies no active-interruption qualification. The candidate is rejected
at this event/tool/kernel tuple; kernel-wide sampling support remains undecided.
No second capture, event substitution, setting change or real checker operation
is authorized by this outcome.

The checkout export `out/evidence/q39-observer-tool-attempt.json`, SHA-256
`f8291433168fb883aa379664b7e106be6a97d18743a2c5044fbb763e395b2086`,
binds selected packages, signed indices, own-license file identities, the native
preflight and exact reviewed experimental sources. It contains metadata only;
external license texts, tool/library bytes, complete sources and raw outputs stay
in the native lane for the local fan-out's retention. The native qualification
report has SHA-256
`1b24692a47b417c4bd571d0db1884f0635114240b17f50643b7408fed553d852`;
the empty record has SHA-256
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
These records supply no compiler/kernel qualification, accepted observation
adapter or Q39/Q43 completion. A different compatible observation tuple requires
its own selected prerequisite and independently reviewed bounded predicate.

## Parent-owned debugger candidate

Use GDB/MI on AArch64 to start and interrupt its own inferior. This route
depends on native parent tracing and debug unwinding. The restored guest reports
`6.18.58.1-microsoft-standard-WSL2` and has no installed GDB. Read-only ELF
inspection finds unwind information, debug information and a symbol table in
the retained checker. The retained `q39-port` switch provides the historical
native OCaml compiler. Section presence alone establishes no unwind verdict.

The target distinction is conversion under declaration-type inference, body
inference or final comparison, or during module checking or subtyping. The
historical sample already finds closure conversion under structure-field
checking. All four whole audits proceed past the same lemma name in generic
module contexts and end at its concrete Parser occurrence. The locked checker
uses distinct phase call sites. A later diagnostic must bind the live caller's
source site and the declaration or module identity independently of the
conversion function name. The checker sends its declaration-entry notice through
a synchronous console feeder with a formatter flush. Before using that notice,
bind the installed implementation and require a complete drained record from
the stopped inferior and a matching live frame past the emission site. An
unresolved frame or site, ambiguous phase or unbound name yields an unresolved
observation. Repeated snapshots give no compared terms, cause or progress bound.
[Declaration checking](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/mod_checking.ml#L51-L103)
[Module checking](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/mod_checking.ml#L262-L328)
[Checker feedback setup](https://github.com/rocq-prover/rocq/blob/V9.3.0/checker/coqchk_main.ml#L435-L440)
[Feedback implementation](https://ocaml.org/u/4ab63f3d84e8baf8c600d4361ecf7619/rocq-runtime/9.3.0/src/rocq-runtime.lib/feedback.ml.html)
[Retained audit logs](../retained-evidence/q39/pending-audits-20261012/README.md)

The retained checker's static call-site map distinguishes type inference, body
inference and final comparison. The body inference path inlines a wrapper from
`typeops.ml`, so the displayed file for a caller PC can differ from
`mod_checking.ml`. Use the exact installed source and emitted call instruction
with the PIE load bias and return-address convention. The source tag alone
cannot resolve that caller site. The installed feedback source confirms
synchronous feeder dispatch and an explicit console formatter flush. The
executable and both installed source hashes match the
[retained bindings](../retained-evidence/q39/bounded-parser-profile-20261013/bindings.json.gz).
This verifies the static discriminator. Live frame recovery remains a separate
check.

### Private debugger acquisition

Select the following `resolute/main` archives. The cached `InRelease`, SHA-256
`45f95ce276cdba3e41870516a130e03c58b8b7a79e9546b0efe9e526d255740c`,
verifies with the Ubuntu archive signing fingerprint
`F6ECB3762474EDA9D21B7022871920D1991BC93C`. The signed entry binds a
7,533,190-byte `main/binary-arm64/Packages` index with SHA-256
`f1139a214af70f615388f8d4b377f591767bb52e45adb133679479c27a4dde8c`.
The local uncompressed index matches. Simulated dependency resolution with
recommendations disabled selected this population without upgrades or removals.

| Package | Version | Architecture | Archive SHA-256 |
| --- | --- | --- | --- |
| `gdb` | `17.1-2ubuntu1` | `arm64` | `d9191045754c9908eb18e7ef972b27cacae3ddc3f39e635c5514a18a64a2da42` |
| `libbabeltrace1` | `1.5.11-5build1` | `arm64` | `ee23d538a5afa4fc5b05d0f8f06ef3da7df53a407c3a017f8f00b20f9733c81b` |
| `libdebuginfod-common` | `0.194-4` | `all` | `151b5cfce8702069ef2caaa09bba3af4e28415fcb87bc948465747a370402b0b` |
| `libdebuginfod1t64` | `0.194-4` | `arm64` | `536f23845ba4a4b671c3e61a14e6aacfc511b0e4fac4ecd81c7e0215259a06bb` |
| `libdw1t64` | `0.194-4` | `arm64` | `8f81bc569e72acd97197890fa34e6a91fe601a6d1632d99bc4569791a25c4724` |
| `libsource-highlight-common` | `3.1.9-4.3build2` | `all` | `9208a5cb2e873ae7bcc458f13d51aaec29a04c563df926cad9145af8a4234bf4` |
| `libsource-highlight4t64` | `3.1.9-4.3build2` | `arm64` | `017ea387e6210acb241a2dce2fed2da3d7ba7780ea48a440989ee610ecaf1d38` |

Reverify the signature and exact index before acquiring only these archives at
the signed relative paths from the archive or official ports mirror. Use the
[prior acquisition procedure](#private-distribution-tool-prerequisite) for
download bounds, exact lengths, own-license reading, contained extraction and
ELF/dependency binding. Record each archive's actual terms and intended use in
[THIRD-PARTY.md](../../../THIRD-PARTY.md) before adopting executable bytes. Bind
GDB's version, build configuration, interpreter, actual library closure and
data path. Use explicit paths and child-only settings. Disable startup scripts,
automatic script loading, symbol downloads, inferior shell startup and
debugger-induced randomization changes. Keep archives, binaries and extracted
files in the assigned native lane. [GDB auto-loading](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading.html)

### Independent debugger controls

The cheapest refusal after acquisition is a single launch and interrupt of a
tiny owned C child. Require a genuine asynchronous all-stop event for that
inferior. An opening failure ends the tuple. Then qualify C and native OCaml
separately. In each language the positive cases mark completion of an earlier
operation and exercise two distinguishable phases that call the same non-tail
nested work. Each active interval is delimited by control markers independent
of GDB, with completion emitted only after returning. Use the historical locked
OCaml compiler with exact native and debug flags.

Start each phase in a fresh inferior. Bind its PID, the stopped thread, source,
ELF, mappings and debug bytes. Verify asynchronous execution support. Keep the
raw MI stream and inferior console separately, including a control that prints
MI-like text to its own console. Read frames after the matching asynchronous
stop, following the independently flushed active marker. Require the inner then
outer frames and the correct phase's caller site even when the nested frames
are identical across phases. Require actual resumption, completion markers and
normal exit on the completion case. On a separate interruption case, retain
the stop, actual exit signal and surviving marker prefix. Check that all owned
children have exited. Never synthesize completion. [GDB/MI execution](https://sourceware.org/gdb/current/onlinedocs/gdb.html/GDB_002fMI-Program-Execution.html)
[GDB/MI stack inspection](https://sourceware.org/gdb/current/onlinedocs/gdb.html/GDB_002fMI-Stack-Manipulation.html)

Replay the raw evidence and reject a deliberately truncated copy, wrong phase,
unresolved frame, missing or duplicate stop, PID or mapping substitution, byte
drift and unexpected debugger or inferior exits. Preserve a failed capture and
its actual verdict. Recheck bound identities before returning. Allow one
three-second wall window per capture, ten seconds per replay, sixty seconds for
the entire qualification, 512 MiB address space per process and 16 MiB total
output. On timeout terminate and reap only the recorded owned processes, with
one second for graceful cleanup before forced termination. Reaching a limit
refuses the candidate.

These control limits authorize no real Parser run. Land that operation's own
hypothesis, sealed inputs, source-site and name correlation, resource caps and
stopping rule after the independent controls pass. Q39's whole-environment
qualification and Q43's complete-tier default reuse retain their predicates.

### Restored guest opening checkpoint

The Ubuntu ports mirror supplied the complete selected archive population. The
acquisition report, SHA-256
`1df72009a25beb413e92a96c1317a86009e7a0a27209de3ed5c1b7884478805e`, binds the
signed index, exact package bytes and own-license notices. The
[license record](../../../THIRD-PARTY.md#contained-compiler-observer) landed
before private extraction and executable use. The ELF preflight report,
SHA-256 `f143096257663f61e49ee2c28b57393d9db45b593631c57508052693172c0449`,
binds GDB 17.1, the explicit AArch64 loader, debugger data and actual shared
objects. The first entry review refused a relative dangling documentation
link within the private root before extraction. The containment review then
accepted the link with its original relative target and kept the complete
extraction private. GDB's bound version and configuration invocations passed.

The strict C17 opening control compiled and its isolated parser fixtures refused
stale, duplicate and missing stop records. The single live opening used the
bound debugger on the restored WSL kernel. GDB accepted the asynchronous MI
settings and reported creation of the owned inferior. It then reported an
internal fatal error and `error creating backtrace: mmap: 12` and exited at
`-11`. The controller observed no active marker, interrupt acknowledgment,
stop or frames. It confirmed the PID-bound inferior was reaped and rechecked
unchanged input identities. The inferior's exit status was unavailable.

The opening report, SHA-256
`c47dc33ce841cc05e9234819c23f3c089fc6600f223e3cabccb91007fa0967b7`, and raw MI,
stderr and console streams remain in the restored distribution, indexed by the
`q39-observer-20261124` fan-out's native retention receipt. This refuses the
tested startup tuple. The failure leaves the cause, parent tracing support and
OCaml unwind behavior unresolved. A revised preflight must address the startup
failure under its own bounded predicate. The two-phase controls and real Parser
operation have no verdict.

### Bounded debugger worker-count comparison

The retained debugger reported `mmap: 12` while printing its fatal-error
backtrace. That secondary error leaves the startup cause unresolved. Test
whether limiting GDB's own worker pool changes the independent C opening at
the existing 512 MiB address-space limit. GDB defaults to a host-selected
pool size and supports a process-local upper bound.
[GDB worker threads](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Maintenance-Commands.html)

Reuse the exact licensed debugger, loader, complete library and data
population, and retained C source. Verify the relocated inputs against their
retained digests and recompile the C control in the assigned native output
directory for accurate debug paths. Run one default opening and one opening
with `maintenance set worker-threads 1` in GDB's early initialization. Record
the effective setting, raw console, MI and stderr streams, and each opening's
verdict. Keep the guest, remaining GDB settings, control binary, three-second
capture window, 512 MiB address-space and 16 MiB output limits, and cleanup
predicate fixed. Each positive requires a PID-bound active marker, matching
asynchronous all-stop event, ordered inner and outer source frames and
verified cleanup. Stop after the pair. An unchanged verdict leaves the
worker-count change unqualified. A default refusal and a one-worker pass
qualifies only that bounded C opening and releases the existing two-phase
C and native OCaml controls for the one-worker tuple. A default pass leaves
the original refusal unexplained. Each result leaves the real Parser
operation subject to its separate predicate.

The restored-guest comparison reverified the debugger and data population and
used one strict C17 executable in both openings. GDB reported eight workers at
its default setting. That opening hit the three-second cap without an active
marker, and GDB's abort produced a core file that exhausted the output allowance.
With one worker, the independent marker, asynchronous stop, ordered C source
frames and cleanup passed within the same limits. Both openings reported a
Python auto-load `MemoryError`; the comparison does not isolate the original
fatal signal's cause.

The one-worker tuple then passed two phases each in C and locked native OCaml
4.14.2. The stopped frames identified the phase-specific caller above the same
inner and outer functions. One phase resumed and exited normally in each
language. The other phase ended by SIGTERM after the stop and retained only its
active marker prefix. Each raw replay refused ten variants, including truncated
MI, wrong exits or phase, modified identity and a debugger-like line copied
from the inferior's console. All owned children were reaped and bound inputs
matched afterward. Core dumps were disabled for the phase controls to preserve
the total output allowance. This qualifies the independent observer controls.
[Bounded GDB control evidence](../retained-evidence/q39/gdb-worker-controls-20261129/manifest.json), SHA256 `70dba26d48044bbbea8c2d1c4b0adeaf9d30d39a27c76e5bf1ac521b2cd29faa`.

## One stopped Parser observation

Test whether closure conversion is live in the final type comparison for
`compcert.cparser.Parser.MenhirLibParser.Complete.Valid.is_validator_forall_items`
at one stopped observation. The buffered profile and earlier passive sample
leave that phase undecided. Qualification of the one-worker observer on C and
native OCaml supports attempting the stack capture. The checker's own ELF,
debug information, source and mappings determine its interpretation.

Land this predicate before preparing a Parser controller or launching the
checker. Use a dedicated public lane in the restored AArch64 distribution and
the exact [Parser-only basis](../contained-compiler-port-decisions.md#capture-prerequisite-at-the-locked-checker).
Carry over the retained operation's ordered `-R` map, `-bytecode-compiler yes`,
`-o` and sole `-norec compcert.cparser.Parser` argument. Omit `-profile` and the
profile environment. Use a fresh native directory for the working directory,
temporary files, raw streams and verdict. The archived working directory and
historical helper paths are provenance.

Before capture and after cleanup, verify the complete historical binding
population, the selected raw seal and its native basis. Every relocated helper
or lock needs an explicit historical-to-current binding with identical bytes.
The restored candidate's retained `switch.lock` supplies the lock bytes. For
the three historical helper entries, bind the corresponding
`test/verifiedos-q39/` Git blobs at the historical operation's private source
revision and hash their bytes in memory. Those blobs are identity inputs only.
Use the [continuation ledger](contained-compiler-reuse.md#continuation-from-an-isolated-public-lane)
for source, catalog, environment and protected path identities. This operation
uses the sealed files directly as observer inputs. It invokes no contained
build, reuse or query phase. Record the observer controller and replay source
identities in the driver field, and report the contained build driver unrun.
Bind the phase-control bundle, the one-worker GDB tuple with its loader, loaded
libraries and debugger data, and the checker's compile inputs, installed
feedback sources and interpreter/library bindings. Record the exact environment
and command. Refuse an unreviewed helper, an unsupported native tuple or input
drift before claiming any result.

Use the qualified asynchronous parent-owned GDB/MI settings and separate the
inferior's console from MI. Verify that the owned PID and stopped thread belong
to the sole inferior and bind its start identity, executable and live
executable mappings. Trigger exactly one all-stop request 100 milliseconds
after seeing the complete synchronous notice for the named declaration above,
using the monotonic clock. Drain the inferior's console through the stop.
Require that the notice occurs once and is the last scoped declaration entry
before the stop, with no later checker module-entry record and no partial final
line. Use the notice only with a live declaration-checking frame past its bound
emission site and an independently resolved caller path.

For that path, derive an address-to-phase map before launch from the exact
checker ELF and installed sources named by the retained bindings. Identify the
AArch64 call instructions and corresponding return addresses for type inference,
body inference and final comparison, including the inlined source-site rule
described in [the debugger candidate](#parent-owned-debugger-candidate).
Replay converts each captured PC using the stopped executable's mapped file
offsets and its ELF load segments. Retain the actual static disassembly and
source-line evidence for the selected caller. Distinct phases need distinct
resolved call sites. A conversion frame under the qualified final-comparison
caller supports the hypothesis at the recorded stop. A conversion frame
unambiguously under another bound phase records that phase and rejects the
hypothesis at that stop. A different declaration, an unresolved or ambiguous
frame/phase, an incomplete stream or absence of the target stop leaves the
hypothesis unresolved. Each classification records the actual last notice,
caller evidence and interruption, without inferring compared terms or progress
from a partial trace.

Allow one inferior launch and one stop request, with 90 seconds from launch to
stop request, five more seconds for stop/stack/console collection and two
seconds for cleanup. End early on normal exit, a debugger or inferior error,
loss of identity or a resource cap. Limit each process to 512 MiB address
space, the inferior to 90 CPU seconds and captured output to 16 MiB total.
Disable core dumps. At the recorded stop end the owned inferior with SIGTERM,
allow one second for graceful cleanup, then kill and reap only surviving owned
processes. Retain actual exits and any incomplete raw prefix. A deadline,
output limit or early exit supplies no retry. Rehashing before and after capture
has its own sixty-second window each and runs no checker. Replay has a
ten-second window.

Before the live launch, focused replay controls must distinguish the final
comparison from a different resolved phase in translated mappings, and refuse
a previous declaration, a later declaration or module notice, missing or
ambiguous caller/site, half-written console line, MI lookalike on the console,
wrong PID/mapping, missing or duplicate stop and changed bound bytes. Keep
raw MI, inferior console, debugger stderr, mappings, clock/cleanup records,
and the static source-site map and decision in the native lane. An explicit
public receipt may export identities and diagnostic output without distributing
contained source or object bytes. A successful result locates a sampled
operation. Root cause, reduction-specific evidence, termination and Q39/Q43's
complete qualification and reuse remain open.

The restored-guest read-only preflight matches the complete 14,490-entry
historical digest population using the explicit lock and Git-blob substitutions
above. The 232 phase-ledger entries at surviving native paths also match,
including the private debugger, loader and data. The archived control outputs
from the retired lane stay in its bundle. No debugger or checker runs during
this availability check.

### Parser replay checkpoint

The [replay classifier](../../../tools/vos/q39_parser_observation.py#replay)
matches the separately captured console and GDB/MI streams to the issued
interrupt and stack commands, process identity and executable mappings. It
requires an independently bound site map and pre/post input digests. Focused
controls resolve all three phases at two translated bases and refuse notice,
process, command, frame, mapping and identity substitutions.
[Replay controls](../../../tools/tests/test_q39_parser_observation.py#cases)

Read-only disassembly of the retained checker identifies the notice call at
0x3da688, type inference at 0x3da6f8, inlined body inference at 0x3da8ac and
final comparison at 0x3da8d8. The exact ELF's AArch64 call instruction size
places the corresponding return addresses four bytes later. The debug lines
resolve the body-inference call to the inlined typeops.ml wrapper and the
comparison call to the declaration check in mod_checking.ml.

The [static map reader](../../../tools/vos/q39_parser_static.py#derive_static_map)
reproduces these sites in restored WSL using the bound checker, installed
sources, `objdump` and `addr2line`. It derives the file-backed executable
segments from the ELF, checks the decoded branch instructions against their
bytes and target symbols, and checks the debug site for each call against the
installed source. The returned raw disassembly, symbol table and line evidence
belong with the linked return addresses. The
[static map controls](../../../tools/tests/test_q39_parser_static.py#cases)
check the address translation and refuse inconsistent instructions, symbol
extents, source lines and input drift.

The [input reader](../../../tools/vos/q39_parser_inputs.py#InputSources.measure)
checks the historical digest population, the copied raw seal and every file
it covers, and the retained phase-control archive and surviving native inputs.
It reads the historical helper Git blobs in memory and binds the historical
lock to the retained switch lock. The retired control binaries remain archived
digest records within the phase manifest. The [prepared observation](../../../tools/vos/q39_parser_inputs.py#PreparedObservation)
rehashes these inputs independently and replays the static map from its retained
disassembly, symbols and debug lines. Classification requires the original
capture ledger to match the independent readings and the stopped
executable path, device and inode to match the measured checker. The
[input controls](../../../tools/tests/test_q39_parser_inputs.py#cases) refuse
substituted inputs, Git blobs and conflicting identities. The read-only restored
guest replay reproduced the linked return sites and equal ledgers in two
readings.

The [invocation planner](../../../tools/vos/q39_parser_inputs.py#PreparedObservation.invocation)
derives the checker invocation from the bound historical command, preserving the
ordered load paths and Parser-only selection while omitting the profiling
arguments. It reads the one-worker debugger tuple and records the debugger and
inferior environments with a fresh lane-local temporary path. Focused controls
exercise malformed load maps, changed worker settings, missing bindings and
occupied output paths.

The [retained-basis check](../../../tools/vos/q39_parser_inputs.py#InputSources.retained_basis)
joins the measured compilation catalog, original build receipt and copied seal
with the original configuration, copied configuration, switch lock and
historical Git helper identities. A read-only replay in the restored AArch64
guest confirms the `vm-clean-rebuild-1` binding, equal input readings and the
exact Parser-only invocation.

The [continuation ledger](../../../tools/vos/q39_parser_inputs.py#PreparedObservation.continuation)
binds the exact committed public revision, named worker and assigned native
lane to the measured original receipt, copied seal, historical helper blobs,
controller and replay source bytes, static evidence and planned invocation.
The private source reader requires the named directory to be its Git checkout
root before asking for the historical blobs. Focused controls refuse a missing
private source, mismatched checkout, non-native lane, missing controller,
and changed source bytes. The recovered private Git checkout is available at
the [recorded migration path](../../../tools/wsl-migration.md#current-host-status).
The [live controller](../../../tools/vos/q39_parser_capture.py#observe) separates
the MI, inferior console and debugger error streams. It binds the process before
and at the stop, retains the through-stop console extent and uses the qualified
SIGTERM cleanup. The [focused controller controls](../../../tools/tests/test_q39_parser_capture.py#cases)
cover split and duplicate notices, the combined output cap and terminal records.

The restored guest's strict C17 controls use the qualified one-worker debugger
and the same capture and cleanup routines. The active control checks the exact
argument and environment populations, captures the sole thread's stack after
SIGINT at 100,619,897 ns from its complete notice, and records the inferior's
SIGTERM exit. The early-exit control preserves its actual terminal reason and
refuses the missing stop. The debugger exits zero and the owned inferior is
reaped without force in both runs. Raw streams stay in
`/root/build/lane-plan-q39-live-20261129/parser-observer-full-stack-control/`
in the recovered WSL distribution. The fan-out retains the metadata export
`q39-parser-full-stack-control.json`, SHA-256
`40800d11fe749c20b2e1b1bcd112a774d4cbf3c44579649de8d3774ef93dd790`.

In the dedicated checkout in the recovered WSL distribution, use
`python3 tools/run.py compiler-build observe-parser --source <private-checkout> --revision <public-commit> --owner <worker> --lane-root <native-lane>`
to check the committed inputs and planned invocation without launching a checker.

### Parser notice recognition

The live controller and replay classifier recognize the checker's exact notice
`checking cst:compcert.cparser.Parser.MenhirLibParser.Complete.Valid.is_validator_forall_items`.
The focused control feeds the notice from the
[retained checker log](../retained-evidence/q39/bounded-parser-profile-20261013/parser.log.gz)
across two chunks. It checks rejection of an added space, duplicate notice
refusal and raw stream preservation.
[Live controller](../../../tools/vos/q39_parser_capture.py#observe) · [Focused control](../../../tools/tests/test_q39_parser_capture.py#cases)

### Matched stop and phase decision

The matched capture at `25267a9c` reached the unique target notice, requested
one stop 101.12 ms after observing it, and collected the stack 6.27 ms later.
The debugger exited zero, the inferior was reaped after SIGTERM, and the
17,783 bound input readings agreed before and after the capture.

The saved stack contains the checker's recursive `eqwhnf` comparison below
the declaration caller. The native entry to conversion can tail-transfer
through `eqappr`, leaving no `ccnv` frame. The live classifier required the
entry symbol and refused the capture. Replay binds both conversion symbol
extents in the exact checker ELF. It maps the saved declaration return to
`0x3da8b0`, immediately after the bound `infer_hconstr` call. The sampled
conversion was in body inference, which rejects the final-comparison
hypothesis at this stop. Compared-term identity, root cause, termination,
whole-kernel qualification and Q43 reuse remain open.
[Matched Parser stop and offline phase replay](../retained-evidence/q39/parser-matched-20261129/manifest.json), SHA256 `7c331dc8b8c3c0d24fb8c9c06d64f7f7f8fd540a2573f155eac186bae9c44a00`.

### Application argument at the saved stop

An offline reading of the same stop locates the sample in the cumulative
type check for an argument of an application. `Typeops.apply_rec` compares
the inferred argument type with the instantiated parameter type at
`typeops.ml:226`. The sampled call has entered closure conversion and is
reducing the right-hand side of a nested comparison in the fallback for two
flexible heads. A surrounding frame is checking a let body.

Match `stop.json`, `mi.log`, `inferior.maps` and `continuation.json` to the
native artifact identities in the [matched stop report](../retained-evidence/q39/parser-matched-20261129/report.json.archive.gz).
Check the ELF, installed sources and the two binutils against the continuation
ledger. For the stopped frame, subtract the executable mapping base
`0xb6fac7fc0000` from its saved PC. For a caller, subtract a further four
bytes from its saved AArch64 return address. `addr2line -a -f -i` resolves the
selected addresses below. Read each caller instruction with `objdump -d` and
compare its target and source line with the saved stack and installed sources.

| Frame | ELF address | Bound source site | Observation |
| --- | --- | --- | --- |
| 0 | `0x44be78` | `cClosure.ml:773` | Stopped in `zip` |
| 1 | `0x45880c` | `cClosure.ml:2322` | `whd_stack` calls `zip` |
| 2 | `0x47f8f0` | `conversion.ml:488` | `eqwhnf` calls `whd_stack` on the right-hand unfolding |
| 4 | `0x47f4d8` | `conversion.ml:449` | Outer `eqwhnf` calls `convert_stacks` |
| 7 | `0x4a82cc` | `conversion.ml:1050` | `Typeops.apply_rec` calls `gen_conv_inner` via the inlined typed conversion |
| 8 | `0x4ab170` | `typeops.ml:677` | `execute_aux` calls `execute` for the let body |
| 48 | `0x3da8ac` | `typeops.ml:855` | Declaration checker calls `infer_hconstr` |

The capture supplies control-flow locations. Application identity, argument
index, compared terms and environment still require observation. To
distinguish time in one argument conversion from time across successive
arguments, associate the same application activation and argument index with
entry, completion or an explicitly interrupted interval. A future diagnostic
needs a landed capture method and bound under the
[continuation handoff](contained-compiler-reuse.md#continuation-from-an-isolated-public-lane).

### Argument observation preflight

The exact checker ELF and its `typeops.ml` identify places to read the argument
index and delimit its conversion. The
[matched stop report](../retained-evidence/q39/parser-matched-20261129/report.json.archive.gz)
binds the continuation ledger, which records the checker, source and `objdump`
used for this static reading. Inspect `0x4a7fd0` through `0x4a843b` in that ELF.
`type_of_apply` starts the loop at argument zero. The loop saves the tagged OCaml
integer at `sp + 48` before using
it to index both argument arrays. Immediately before the call at `0x4a82cc`
and at its normal return site `0x4a82d0`, the slot still contains that index.
Odd words encode a nonnegative index as `(word - 1) / 2`. The success path
increments the encoding by two and jumps back to `0x4a80f0` in the same native
frame. Successive arguments share that frame, and later calls can reuse its
address.

Qualify an observer on an independent locked-OCaml control with two successive
arguments, a second application at reused stack storage, and an interrupted
argument. Bind the actual control instructions and compare recovered indexes,
entry/return pairs and the interrupted prefix with separately emitted control
markers. Assign an application identity at its observed entry, and pair each
conversion entry and normal return using the application, frame, zero-based
index and bound return address. Require a live matching conversion frame to
report an interrupted argument. Refuse an unmatched return, non-integer index,
unexpected reentry or changed mapped bytes. A partial observation beginning
inside an application can report only the observed suffix.

On the independent OCaml control, the debugger paired all six conversions with
the fixture's source markers. The loop reused the same stack address across all
three applications. A scripted stop in the first conversion of the third
application retained the live conversion and loop frames, after four completed
conversions. This exercises index recovery, frame reuse and the incomplete
prefix. The real checker still needs a bounded timed observer, refusal controls
and a separate capture decision under the continuation handoff.
[Locked OCaml argument controls](../retained-evidence/q39/parser-argument-control-20261129/manifest.json), SHA256 `7c36a31e7dc83f58d713811ab8a2aa078e64df100884d9e823c0daa666b1d54c`.

### One timed Parser argument observation

Test whether one application argument in body inference for
`compcert.cparser.Parser.MenhirLibParser.Complete.Valid.is_validator_forall_items`
accounts for at least 100 ms of inferior user CPU time in the observed interval.
The alternative measured outcome is two consecutive argument conversions in
one application activation, each returning below that threshold. Land this
predicate before implementing or running the timed observer. A result applies
to the selected interval and retains the exact observed prefix.

Use only the sealed `vm-clean-rebuild-1` basis from the
[matched stop](../retained-evidence/q39/parser-matched-20261129/report.json.archive.gz).
Its continuation record has SHA-256
`8f2ac8b3f021c8f628f2bbe5b8b028d312c0849bc2710ed18ed3bb64dcd5b75b` and its
checker has SHA-256
`512386977ad72517d53ba0338139e111b1cb594b46bc3549bdb388242b8316bb`.
Revalidate the same historical bindings, selected raw seal, native basis,
installed sources and one-worker debugger tuple used by the
[stopped observation](#one-stopped-parser-observation). Bind the new observer
and controls in the [continuation ledger](contained-compiler-reuse.md#continuation-from-an-isolated-public-lane).
Use the same Parser-only arguments and separate console, MI and stderr streams.
The observer owns its sole inferior, and all raw artifacts stay in a fresh
native output directory in the assigned lane.

Arm the argument sites only after the unique complete target notice. Use a
parent-owned all-stop to bind the live declaration frame and translated
executable mappings. Before resuming, verify the application entry, the
comparison call at `0x4a82cc`, its normal return at `0x4a82d0` and the index
slot at `sp + 48` from exact instruction bytes and debug lines. Require one
owned inferior thread. At a conversion entry or return, the caller path must
lead through the bound body-inference site of the scoped declaration. Reject
a later declaration or module notice and an incomplete notice stream.

Select the innermost qualifying conversion already live at arming, or the first
qualifying conversion entry after arming. An initially live conversion starts
an observed suffix only if its matching caller and argument slot are recovered.
Pair each observation using the application activation, frame, decoded index
and bound return address. Assign fresh activation identities at observed
application entries even when the frame address is reused. Refuse unexpected
reentry that cannot be resolved to a distinct activation, unmatched returns and
changed mappings. Record raw commands, stops, executable mappings, instruction
and debug-site evidence and the raw clock samples with the derived verdict.

Read inferior `utime` and `starttime` from the same
[`/proc/<pid>/stat` record](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
at each relevant stopped endpoint, with the same PID and start identity. Bind
`SC_CLK_TCK` and use it to convert a tick delta, allowing one tick of uncertainty
in each direction and clamping the lower bound at zero. Use a monotonic wall
clock for deadlines and retain stop and resume times. A matched return or a
timer stop with the same live conversion
supports the long-argument observation if its user CPU lower bound reaches
100 ms. The sequence observation requires two complete adjacent indexes in
the same activation with each CPU upper bound strictly below 100 ms. A suffix
can establish the long-argument observation and supplies no complete duration.
Overlapping timing bounds, an absent target or an incomplete but consistent
prefix leave the question unresolved. Malformed or inconsistent evidence
refuses classification.

Allow one Parser launch, with 90 seconds to arm and two seconds for the armed
window. Request a timer stop 250 ms after resuming the selected conversion if
it has no observed return. End at the first decisive observation,
normal exit, sixteen armed stops, a health or identity failure, or a deadline.
Use five more seconds for final capture and two for cleanup. Retain the stopped
observation's 512 MiB address-space, 90 inferior CPU-second and 16 MiB total
capture caps, core-dump prohibition, owned-child cleanup, sixty-second pre/post
rehash windows and ten-second replay window. A limit or inconclusive result
gives the next decision to Q39 without a repeat launch.

Before the Parser launch, qualify the same asynchronous controller and replay
against independent locked-OCaml markers for two short consecutive conversions
and a long conversion still active at the timer stop. Require correct identity
across frame reuse and the absence of a fabricated return at interruption. Use
one launch per positive control, at most eight seconds per control and sixty
seconds combined for controls and replay. Replay changed mapped bytes, a stale
start identity, a wrong index or return address, an incomplete or substituted
clock record, and a return without entry. Each must refuse classification.
The timed verdict supplies an input to compiler diagnosis. Whole-kernel
qualification, compared-term identity and root cause require separate evidence.

The native short control reached the target notice, parent-owned all-stop,
scoped stack and first live instruction read. Its first breakpoint reply
contained the debugger's singleton `thread-groups` list, which the reader
refused. The debugger exited normally after its owned inferior was signalled
and reaped. No conversion interval was collected, and the long control and
Parser were unrun. The reader now binds the observed reply's single inferior
group and exact instruction address in an offline control. The short control's
launch allowance was consumed.
[Native short timing control refusal](../retained-evidence/q39/parser-timed-short-20261202/manifest.json), SHA256 `ba9afe1f4933a882f7ae38662f9d5c6462c94ea46bd23930896ec0f58511691a`.

### Bounded timed control re-authorization

This owner act authorizes one fresh launch each for the short and long
locked-OCaml timed controls using the corrected MI reader
(`q39_parser_capture.py` / `q39_parser_observation.py`), bound to the retained
fixture ELF (`32ab9f2b35e2f762eb169a123f6f1e8f7d5da37d15e82134bb20d9813589c1c3`)
and source (`699b03caec81dd9b45e56de21d90519f66935145349cb77d59d44f6297df32be`),
within the existing 8-second per-control and 60-second combined caps, plus
offline replay of all required negative controls.

Only if both positive controls and the offline replay pass, this act authorizes
the sole bounded `Parser` timed-observation launch on the sealed
`vm-clean-rebuild-1` basis (`continuation.json` SHA-256
`8f2ac8b3f021c8f628f2bbe5b8b028d312c0849bc2710ed18ed3bb64dcd5b75b`, checker
SHA-256 `512386977ad72517d53ba0338139e111b1cb594b46bc3549bdb388242b8316bb`) under
all existing bounds (90 s launch-to-arm, 2 s armed window, 250 ms timer stop, 16
armed stops maximum, 512 MiB address space, 90 inferior CPU-seconds, 16 MiB
total capture cap, owned-child cleanup, and pre/post input rehash). If either
control fails, stop without launching `Parser`, retain the refusal bundle, and
return to Q39.

### Timed control qualification and Parser observation outcome

At `7caf820d`, both locked-OCaml native timed controls and offline replay passed
in the recovered WSL distribution:

- **Short control (`timed_control short`):** `outcome = "successive_short_arguments"`
  across 6 stops and 2 complete intervals (`application = 1`, `index = 0` and
  `index = 1`, each `[0, 10 ms]`, `complete = true`, `returned = true`),
  console markers `["enter 0", "return 0", "enter 1", "return 1"]`,
  `replayed_equal = true`, and clean `SIGTERM` child reap (`debugger_exit = 0`).
- **Long control (`timed_control long`):** `outcome = "long_argument"` across
  4 stops and 1 active interval (`application = 1`, `index = 0`, `[240 ms, 260 ms]`,
  `complete = false`, `returned = false`), console markers `["enter 0"]` with
  no fabricated return, `replayed_equal = true`, and clean `SIGTERM` child reap.
- **Negative replay controls:** All 6 required refusals (`changed_mappings`,
  `stale_start_identity`, `wrong_index`, `wrong_return_address`,
  `incomplete_clock`, and `return_without_entry`) refused via `ReplayError` over
  the captured native `short` stops.

After `--timed-preflight` verified all 17,785 bound inputs, the sole bounded
`Parser` timed observation launched on the sealed `vm-clean-rebuild-1` basis in
the recovered WSL distribution (`elapsed = 11.291 s`, `checked_inputs = 17,785` pre- and
post-capture). Across 2 stops (`arm` with argument 0 already live, followed by
the 250 ms `timer` stop), the observer recorded `outcome = "long_argument"` for
`application = 1`, `index = 0`: the single conversion interval remained active at
the timer stop with inferior user CPU bounds `[250 ms, 270 ms]` (`complete =
false`, `returned = false`, `hertz = 100`), `replayed_equal = true`, and clean
owned-child cleanup (`debugger_exit = 0`, `reaped = true`, `terminal = SIGTERM`,
`within_deadline = true`). This establishes that body inference for
`compcert.cparser.Parser.MenhirLibParser.Complete.Valid.is_validator_forall_items`
spends >= 100 ms (at least 250 ms) in a single application-argument conversion
rather than returning across rapid successive arguments; root-cause analysis,
fresh sealed Q39 qualifications, and Q43 default reuse remain open.
[Qualified timed controls and Parser timed observation](../retained-evidence/q39/parser-timed-20261203/manifest.json), SHA256 `c9d1ed853d21d0df302c0228abf2d4e170bf6e56335707684691649d4d1368af`.

### Static root-cause diagnosis of the Parser argument stall

Static inspection of the locked Rocq `9.3.0` kernel, the compiled
`MenhirLib.Validator_complete.Make.is_validator_forall_items` proof term, and
the [timed observation MI log](../retained-evidence/q39/parser-timed-20261203/mi.log)
identifies the cause of the `application = 1`, `index = 0` stall:

1. **Exact stop site (`application = 1`, `index = 0`):** Frames `48` through
   `8` of `mi.log` (`typeops.ml:850,855,659,641,651,670,677,681,759,763`) place
   the call inside `is_validator_forall_items`, where `intros ->` has already
   substituted `im := items_map ()` and `unfold find_items_map in *` has been
   followed by `destruct StateProdPosMap.find`. At `Typeops.apply_rec`
   (`conversion.ml:1050`), the checker verifies argument `0` (`Hlookahead`, of
   type `TerminalSet.In lookahead (find_items_map (items_map tt) st prod0 pos)`)
   against the expected domain of the `match o` node (`o :=
   StateProdPosMap.find (st, prod0, pos) (items_map tt)`), namely
   `TerminalSet.In lookahead (match o with Some x3 => x3 | None =>
   TerminalSet.empty end)`.
2. **Rocq `9.3.0` kernel `l2r = false` unfolding:** `Typeops.apply_rec` invokes
   `Conversion.gen_conv` (`kernel/conversion.ml:1029`), which defaults to
   `l2r = false` (unfold the right-hand side first). `coqchk` initializes
   `Conv_oracle.empty` (`kernel/environ.ml:145`) and `unfold_dep_heuristic =
   false` (`kernel/declareops.ml:33`), with no CLI flag to enable that
   heuristic. Under the shared head `TerminalSet.In`, `convert_stacks`
   (`kernel/conversion.ml:449`) compares LHS `find_items_map (items_map tt) st
   prod0 pos` with RHS `match StateProdPosMap.find ... (items_map tt) with
   ...`. With `unfold_left = false`, `eqwhnf` (`kernel/conversion.ml:467-489`)
   unfolds `StateProdPosMap.find` on the RHS before `find_items_map` on the
   LHS, forcing `CClosure.whd_stack` (`kernel/cClosure.ml:2322`, with
   `share_reduction = true` executing `ignore (zip m' stk')` across `Zfix`
   `CList.append` at `cClosure.ml:782` and `Zupdate` `caml_modify` at
   `cClosure.ml:124`) to reduce the concrete ~684-state `Parser.Aut`
   `FMapAVL` `items_map tt` in non-VM closure reduction. While `coqc` does not
   re-check opaque `Qed` bodies on functor instantiation, `coqchk`'s
   `Mod_checking.check_module` re-checks the expanded functor body with
   `Parser.Aut` substituted.
3. **Second latent site and remaining declarations:** In the same lemma,
   `rewrite /forallb_items StateProdPosMap.fold_1 in Val` exhibits the same
   `l2r = false` pattern when `@eq_ind_r` is applied to `Val` (`forallb_items
   (items_map tt)` on the LHS vs `StateProdPosMap.fold ... (items_map tt)` on
   the RHS). Static inspection of the remaining `Validator_complete.v` lemmas
   (`is_validator_forall_state_has_future`, `complete_0_is_validator`,
   `complete_is_validator`) and `Interpreter_complete.v` finds no further
   occurrence of this substituted-`items_map` trap; `Parser.safe` and
   `Parser.complete` use `<:` `VMcast` (`Vconv.vm_conv` under
   `-bytecode-compiler yes`).
4. **Standalone synthetic confirmation:** Using the locked `q39-port`
   toolchain (`coqchk` SHA-256
   `512386977ad72517d53ba0338139e111b1cb594b46bc3549bdb388242b8316bb`) in
   the recovered WSL distribution, a self-contained `FMapAVL` functor reproducer
   (zero CompCert or MenhirLib imports) checks byte-for-byte identical
   `Set Printing All` theorem statements and transparent definitions at
   `n_states = 40` between two proof scripts:
   - `substituted_items_map` (`intros ->` substituting `items_map tt`):
     `coqchk -silent -o -bytecode-compiler yes -norec` passes in `1.7486 s` at
     `n_states = 5` (40 items) and hits the 20 s timeout (`> 20.02 s`) at
     `n_states = 40`, `80`, and `160`.
   - `abstract_im` (`intros Him` + `rewrite <- Him` keeping `im` abstract):
     the same `coqchk` check passes with exit `0` in `1.2007 s` (`n = 5`),
     `1.1858 s` (`n = 40`), `1.2125 s` (`n = 80`), and `1.2026 s` (`n = 160`).
   [Synthetic FMapAVL confirmation bundle](../retained-evidence/q39/parser-root-cause-20261203/manifest.json), SHA256 `dee88a3fef254a47720d04bb63b9f1c84e49a3459d1ec673f44bddbfe277d505`.

This diagnosis modifies no contained compiler source, prover switch, or sealed
artifact, and launches no fresh audit. The candidate remediation requiring a
bounded Q39 replan is a statement-, definition-, transparency-, and
extraction-preserving proof-script repair in `MenhirLib/Validator_complete.v`
(`is_validator_forall_items` keeping `im` abstract via `rewrite -Him` instead
of `intros ->`), verified by exact `Set Printing All` frozen-reading comparison
before running two fresh sealed Q39 qualifications and Q43 default reuse.
