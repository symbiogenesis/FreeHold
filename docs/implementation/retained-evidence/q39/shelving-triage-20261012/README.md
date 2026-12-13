# Checkpoint and upstream triage

These are historical observations for the user's proposal to shelve the running
Q39 audits. [The manifest](manifest.json) binds the retained capture bytes.
The [pending-audit bundle](../pending-audits-20261012/README.md) retains the original
successful compilation stages, seals and diagnostic prefixes. Those prefixes
supply no accepted resumable checker checkpoint.

[The release triage](release-triage.json) records exact upstream revisions and
comparison limits. Rocq 9.3.0 was the latest release at capture. The triage
identified no fix in the development changes. CompCert 3.18
is newer than the contained source's recorded 3.17 version, but its upstream
parser grammar, validator-completeness source and Menhir generation file are
unchanged from 3.17. The comparison does not equate the upstream sources with the
custom contained compiler, establish a root cause or demonstrate an upgrade's
speed. No new source, toolchain or package was incorporated.

[The emission timing](emission-timing.json) compares original process start ticks
with stable last-log timestamps and records its clock basis and limits. The
advanced-past library prefix was emitted near the beginning of each checker run;
the subsequent CPU time supplies no completed declaration or remaining-time
measurement. Emission timestamps are not proof-completion timings.

[The stop-readiness capture](stop-readiness.json.archive.gz) records exact checker/driver
identities and retention paths. [The control inspection](control-inspection.json)
sent no signals. Source, installed-library and tool populations remain historical
sealed observations, not new complete population revalidation. All native roots,
archives, proof objects, executables, original helpers, source worktrees, locks and
switch dependencies remain at their bound private locations.

The separately retained passive sample identifies kernel reduction and type
conversion activity under the structure-field checker. Sampling does not establish
progress toward completion or nontermination. Its raw capture remains private;
the public symbol summary binds the sample, executable and map digests and records
its limited address-resolution method.

The integrator's [decision record](../../../contained-compiler-port-decisions.md#shelve-the-incomplete-audits-after-checkpoint-and-release-triage)
owns the authorized stop choice and its reason. Actual terminal receipts, when
recorded, supply interruption evidence only. Neither the compiled proof objects
nor interrupted audit records authorize complete qualification or a complete
default-reuse entry.
