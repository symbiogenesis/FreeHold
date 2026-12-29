# SPDX-License-Identifier: Apache-2.0
# Save the frame and link below the reader's bounded C stack for the
# duration of the protected SHA-256 import.
.text
_start:
    j integrity_target
vos_sha256:
    cgetbase x5, c2
    csetaddr c5, c2, x5
    sc c1, 8(c5)
    sc c2, 16(c5)
    cmove c2, c5
    lc c5, 0(c2)
    cjalr c1, c5, 0
resume:
    lc c1, 8(c2)
    lc c2, 16(c2)
    ret
