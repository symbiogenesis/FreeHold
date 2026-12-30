# Local Witness-Evidence Validator

The [validator](src/witness_validator.c) checks checkpoint evidence before
admission or a change of witnesses. It uses [fixed-size records](include/vos_witness_validator.h)
and the [storage crypto core](../storage/src/crypto_core.c) for SHA-256
and HMAC-SHA-256. [Continuity model](../../proofs/WitnessContinuity.v) ·
[Python reference](../../tools/vos/witness.py)

## Canonical wire formats and invariants

- **Policy (`VOSWTP01`).** `vos_wv_parse_policy` checks the scope,
  size and thresholds, distinct witness IDs and distinct nonzero keys.
  `vos_wv_policy_is_safe` separately requires `2 * K > N + f` for
  threshold `K`, witness count `N` and fault bound `f`.
- **Checkpoint (`VOSWTC01`).** The parser reads a bounded list of ordered
  entry digests. It rejects truncation and trailing bytes.
- **Certificates (`VOSWIT01`, `VOSWTS01`).** Every signature must bind
  the enrolled signer and key to the statement, scope, epoch, policy,
  checkpoint and transition. Duplicate or invalid signatures fail even
  after a quorum has signed.
- **[Admission](../../docs/assurance/witness-policy-qualification.md#local-admission-boundary).**
  `vos_wv_admit` checks quorum, consistency with the client's pin and
  inclusion of the base image and all required packages. Refusal leaves
  the client unchanged.
- **[Policy change](../../docs/assurance/witness-policy-qualification.md#epoch-continuity-and-explicit-replacement)
  (`VOSWTT01`).** The old quorum seals the transition to the next epoch
  in the same scope. The new quorum accepts the same anchor, which must
  extend the client's pin. Both checks use stable inputs and independent
  signer checks. Only then do policy and pin change together.
- **Rebootstrap (`VOSWTR01`).** An authenticated replacement requires
  explicit assumptions, a safe policy, an unused scope and a new quorum
  for the anchor. The validator records `continuity_preserved = 0`.

## Validation

Use the [component test commands](../README.md#running-component-tests) with
[`test_witness_validator_c`](../../tools/tests/test_witness_validator_c.py).
