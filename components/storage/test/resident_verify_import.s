# SPDX-License-Identifier: Apache-2.0
# The optional verifier sentry has read-only input and expected MAC grants.
vos_crypto_core_verify_commit_mac:
    cgetbase x5, c2
    csetaddr c5, c2, x5
    sc c1, 32(c5)
    sc c2, 40(c5)
    cmove c2, c5
    lc c5, 24(c2)
    cjalr c1, c5, 0
resume_verify:
    j restore_client

# The fifth sentry follows both spills in the caller's bootstrap area.
resident_open:
    cgetbase x5, c2
    csetaddr c5, c2, x5
    sc c1, 32(c5)
    sc c2, 40(c5)
    cmove c2, c5
    lc c5, 48(c2)
    cjalr c1, c5, 0
resume_open:
    j restore_client
