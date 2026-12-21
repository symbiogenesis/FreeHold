# Attested TLS object-fetch protocol

This contract applies [Q22c's TLS application binding](../assurance/session-binding-qualification.md#the-tls-13-application-binding) to one bounded source-object fetch service outside the M8a roster. The relying party opens the fetch operation only after the client proves that the connection reaches an authorized measured endpoint. Attestation, credential and TLS requirements come from Q22c and the [requirements register](../requirements-register.md).

## Implementation entry condition

The [bounded attested TLS module](../../components/attested-tls/README.md) implements the wire codecs, broker issuance and appraiser. The [session-custody vault](../../components/session-custody/README.md) provides protected context lookup. M6.9a-ii and M6.9b-ii still require an admitted TLS 1.3 implementation with a protected completed-handshake/exporter interface. Select and review the license of the exact revision before incorporating it. R-12-032 names the Bertie lineage and miTLS as candidate routes. The upstream inventory treats HACL* and libjade as primitive comparators because a primitive pin is not a TLS stack. [Upstream inventory](../../THIRD-PARTY.md)

The abstract interface supplies a live, server-authenticated TLS 1.3 context after the complete handshake under the composition-fixed hybrid configuration. It refuses resumption, early data, post-handshake client authentication and multiplexed authentication lifecycles. A protected context handle identifies the local unit, principal, peer origin, traffic-key custody and public exporter. The quote issuer reads the exporter and measured generation from protected state.

The bounded custody vault exercises this lookup with a 32-byte HMAC fixture derived from its protected traffic key. The live TLS implementation must obtain the public binding from the completed handshake's exporter master secret using the TLS exporter and the Q22c profile of `EXPORTER-Channel-Binding`, an empty context and 32 output bytes. [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5), [RFC 9266 §2](https://www.rfc-editor.org/rfc/rfc9266.html#section-2).

## Bounded exchange and lifecycle

The composition supplies positive bounds for challenge bytes, evidence bytes, manifest/reference bytes, object identity, returned object bytes and concurrent connections. It also supplies nonce generation/freshness policy and a monotonic deadline. These are required inputs; this document supplies no arbitrary target capacities, nonce collision bound or measured WCET. Each variable-length field is checked before allocation or interpretation; a missing bound refuses service entry.

| State | Input and decision | Result |
| --- | --- | --- |
| Fresh context | Full handshake, authenticated origin, eligible fixed configuration, unspent connection lifecycle, valid policy, fresh nonempty challenge and positive deadline | Atomically record the context identity as spent and retain exactly one pending challenge |
| Waiting | Receive one bounded evidence message before the deadline | Consume the pending attempt before checking evidence; either open this connection's service or close it |
| Open | One authorized bounded object-fetch request; completion, expiry or platform teardown | Complete or refuse the request, then close the connection |
| Closed | Any quote, repeated decision, new challenge or reconstructed appraiser using the same context | Refuse; reconnect requires a new context and fresh challenge |

The relying party sends a challenge containing nonce, peer origin, software/unit scope and the ASCII domain `FreeHold/Q22c/TLS-attestation/v1` without a trailing NUL. The client asks the sealing broker for `attest-local-session` using its non-exportable credential handle and protected local TLS-context handle. The broker obtains the measured generation and exporter itself, checks unit/principal ownership and all role, scope, operation, origin, domain, use and expiry bounds, and consumes a use when it issues evidence. `CredentialHandles.v` owns the generic seven-binding authorization and shared-account charging interface; M6.9b must bind its authenticated lookup to this protocol's context.

Evidence authenticates the challenge, actual measured generation, principal, client-attester role and local exporter, plus an origin-scoped unit alias only for unit appraisal. The appraiser checks the exact pending challenge, its own connection exporter, authenticated evidence and reference manifest, allowed generation/principal/role, and selected identity scope. It consults no ghost issuer identity. The model operates on bounded typed values. The C module provides canonical codecs, and target integration still needs the verified correspondence between those bytes and the model.

## Appraisal and refusal

Software policy names approved generations and principal, carries no unit alias, and may accept another correctly measured unit on that unit's own session. Unit policy additionally names the alias enrolled for this relying-party origin and rejects another unit even when its generation is approved. The alias must be authenticated as that origin's enrollment and cannot be inferred from software identity. Cross-origin aliases carry no globally linkable identifier in this model; endorsement and network privacy need their own realization evidence.

Any missing or malformed field, unqualified interface, incomplete handshake, unauthenticated origin, wrong fixed configuration, resumed/early-data context, invalid handle, ownership disagreement, stale/used credential, reused lifecycle, absent/old challenge, deadline equality or expiry, forged or unavailable evidence, wrong exporter, wrong context, unapproved generation/principal/role, or wrong identity scope closes the attempt. There is no unauthenticated object-fetch fallback. Withholding evidence spends this service's availability alone under R-17-030y.

The quote operation has no argument for a public exporter. Its only exporter source is the same protected TLS context that owns the directional traffic keys. Copying another connection's public exporter is therefore insufficient authority to quote it. The abstract model must expose a broken caller-exporter issuer as a refuting construction, while its ordinary issuer obtains both the measurement and binding from protected state.

## Theorem contract fixed before authoring

`proofs/AttestedSession.v` must prove a quantified accepted-session relation over explicit received evidence and its issuance event. The premises name exporter uniqueness/security, evidence authenticity, integrity of protected context lookup and measurements, uncompromised key custody, and authenticated origin-scoped unit enrollment. No axiom is added, and construction of an authentic-looking record is not evidence authenticity. The source retains all spent context identities across reconnects as well as nonce history; A-to-B-to-A reuse is refused even with a new nonce. A real bounded protected history or non-reusable handle construction must refine those lists. An accepted quote must refer to the challenged connection's actual measured key holder and approved policy; unit equality is claimed only for unit appraisal.

The model must construct the whole premise conjunction for accepted software-only and unit-specific cases. It must reject replay, parallel-session substitution, a different correctly measured unit under unit policy and caller-provided-exporter substitution. The other correctly measured unit must remain accepted under software policy on its own context. A transparent byte-forwarding relay preserves the intended endpoints and acquires no traffic-key authority; an intermediary terminating two TLS legs has another key holder and is a different case. Explicit key exposure or compromised issuance must be shown to violate a premise and permit the corresponding attack, rather than be called a rejected honest case.

Acceptance requires focused Rocq compilation, native constant, type, assumption and inhabitation audits, kernel recheck, and constructed success, refusal and compromise cases. Run `python tools/run.py session-binding --json` and `python tools/run.py test --only session_binding` for the Q22c checks. Report the domain of any bounded cross-model checks. The complete proof gate runs in user-managed Guest CI under the [validation handoff](../../AGENTS.md#tool-execution-and-validation). The TLS key schedule, hybrid primitives, signature security, entropy, manifest trust and implementation correspondence require separate evidence.

## Local delivery checkpoint

The [custody vault](../../components/session-custody/README.md) owns a
bounded native check of the [session rule](../spec.md#r-12-032) through
one local write. The relying party holds an authenticated request for
one object, manifest reference and digest at a particular destination.
Its grant binds the current connection identifier, lifecycle, recipient,
grant epoch and deadline. The protected destination and its grant remain
allocated and distinct from vault and session storage until cancellation
or completion. Only the trusted owner can change the grant. Revocation
advances its epoch or terminates the connection before reuse.

Check the exact canonical request after successful appraisal. Keep the
reply in vault storage until delivery. The first fetch attempt consumes
the connection's opportunity, including across duplicated session records.
At delivery require the same live context, endpoint, authenticated request,
grant and unexpired deadlines. Recheck the canonical reply, status, object
identity and content digest. Publish once into the empty destination or
leave all its bytes unchanged. Wipe the pending reply on terminal delivery,
context teardown, generation retirement or reported key exposure.

The [native harness](../../components/session-custody/test/test_session_custody.c)
must exercise the whole successful exchange, a substituted live session,
changed grant, manifest or reply, duplicate issue and delivery, key
exposure before and after appraisal, cancellation and late delivery after
retirement. Use strict C17 and sanitizer builds with compiled negative
controls. This check assumes serialized protected operations, monotonic
time, honest provisioning of the manifest and destination and no rollback
of vault state. It does not qualify TLS records, durable replay protection,
the peer, or target correspondence. Exposure can disclose previous traffic.
Only a fresh uncompromised handshake can restore the session premise.

The [local delivery model](../../proofs/AttestedDelivery.v#step) starts
after appraisal. An attempt to deliver on the approved connection before
issue consumes its approval. Addressing another connection selects a
different vault cell. A repeated issue cannot displace a staged reply.
Compare the actual write positions in the native harness with the model
for every four-command sequence drawn from valid issue, issue with a
substituted manifest, valid delivery, changed grant epoch, delivery at
expiry and cancellation. Retry issue from a copied session record with
the same vault. Reject a changed observation. Compare only the local
publication under these inputs. The model abstracts the connection
identity, canonical codecs and digest, and treats cancellation as logical
erasure. The [agreement theorem](../../proofs/AttestedDelivery.v#local_write_has_session_agreement)
uses the custody bridge's session assumptions.

## Outstanding joins

[U-20](../assurance/unassigned-proof-map.md) already prices qualification of the protocol/probabilistic proof foundation at the locked prover and its exact assumption closure. This work consumes that explicit boundary and neither installs a library nor enlarges the declared axiom set. The selected TLS revision, credential/context binding, canonical bytes, nonce/deadline/capacity configuration, authenticated manifests and enrollment, teardown on lifecycle/generation change and target refinement remain M6.9a/M6.9b/M6.9c inputs. The theorem is point-in-time: it cannot prove future exclusive custody after compromise, correct runtime behavior, human intent, source availability or resistance to forwarding plaintext by an authorized endpoint. The ensemble and immutable-module constructions are separate members of CJ-ATTEST and are not implemented by this TLS contract.
