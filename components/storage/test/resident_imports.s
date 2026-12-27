# SPDX-License-Identifier: Apache-2.0
# The bounded client receives a full local stack. Keep the first 48 bytes
# for its sentries and private spills, below the downward-growing C frames.
.text
_start:
    li x5, stack_bytes
    cincoffset c2, c2, x5
    call resident_entry
    cgetbase x5, c2
    csetaddr c2, c2, x5
    lc c5, 16(c2)
    cjalr c1, c5, 0
stop:
    ebreak

vos_crypto_core_domain_binding:
    cgetbase x5, c2
    csetaddr c5, c2, x5
    sc c1, 32(c5)
    sc c2, 40(c5)
    cmove c2, c5
    lc c5, 0(c2)
    cjalr c1, c5, 0
resume_binding:
    j restore_client

vos_crypto_core_keyed_digest:
    cgetbase x5, c2
    csetaddr c5, c2, x5
    sc c1, 32(c5)
    sc c2, 40(c5)
    cmove c2, c5
    lc c5, 8(c2)
    cjalr c1, c5, 0
resume_digest:
restore_client:
    lc c1, 32(c2)
    lc c2, 40(c2)
    ret
