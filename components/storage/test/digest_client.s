# SPDX-License-Identifier: Apache-2.0
# Public client of a single precomposed digest edge. The replay supplies
# request_slot, request_length and output_slot for its refusal controls.
.text
_start:
    li x11, request_slot
    lc c12, 0(c2)
    li x13, request_length
    lc c14, output_slot(c2)
    li x6, 99
    lc c5, 16(c2)
invoke:
    cjalr c1, c5, 0
resume:
    li x5, 1
    bne x10, x5, bad_result
    li x10, 0
    j report
bad_result:
    li x10, 1
report:
    lc c5, 24(c2)
    cjalr c1, c5, 0
stop:
    ebreak
