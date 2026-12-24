# SPDX-License-Identifier: Apache-2.0
# [Depth-one protected call](../../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns).
# The bootstrap supplies the grants, exact resume links and selected slot.
# The context header occupies 0..255 and the activation frame 256..511.
edge:
    li x6, 0
    cspecialrw c31, mtdc, cnull
    ld x7, 0(c31)
    bnez x7, refuse
    ld x7, 8(c31)
    li x5, 1
    bne x7, x5, refuse
    ld x7, 16(c31)
    bne x7, x6, refuse
    ld x7, 304(c31)
    bnez x7, refuse
    lc c7, 32(c31)
    bne x2, x7, refuse
    cgettag x7, c2
    beqz x7, refuse
    li x7, resume_link
    bne x1, x7, refuse
    cgettag x7, c1
    beqz x7, refuse
    cgettag x7, c11
    bnez x7, refuse
    ld x7, 80(c31)
check_slot:
    bne x11, x7, refuse
    cgettag x7, c13
    bnez x7, refuse
    li x7, payload_length
check_length:
    bne x13, x7, refuse
    lc c7, 64(c31)
    bne x12, x7, refuse
    cgettag x7, c12
    beqz x7, refuse
    lc c7, 72(c31)
check_output:
    bne x14, x7, refuse
    cgettag x7, c14
    beqz x7, refuse

    # Only the protected descriptor can supply the core capability.
    lc c10, 56(c31)
    cincoffsetimm c30, c31, 256
    sd x5, 48(c30)
    sc c2, 0(c30)
    sc c1, 8(c30)
    sd x6, 16(c30)
    sd x5, 24(c30)
    li x7, 2
    sd x7, 32(c30)
    sd x5, 40(c30)
    sd x5, 0(c31)
    lc c2, 24(c31)
    sc c2, 56(c30)
    lc c1, 48(c31)
    sc c1, 64(c30)
    sc c10, 80(c30)
    sd x11, 88(c30)
    sc c12, 96(c30)
    sd x13, 104(c30)
    sc c14, 112(c30)
    li x5, 512
prepare:
    sc cnull, 0(c2)
    cincoffsetimm c2, c2, 8
    addi x5, x5, -1
    bnez x5, prepare
    la c7, local_call
    li x5, 0xffe
    candperm c7, c7, x5
    cjr c7
local_call:
    li x7, 2
    sd x7, 8(c31)
    sd x7, 48(c30)
    lc c1, 64(c30)
    lc c10, 80(c30)
    ld x11, 88(c30)
    lc c12, 96(c30)
    ld x13, 104(c30)
    lc c14, 112(c30)
    cclear 0, 0x83f9
    cclear 1, 0xffff
call_digest:
    cjalr c1, c1, 0
return_digest:
    cspecialrw c31, mtdc, cnull
    li x5, 1
    ld x7, 0(c31)
    bne x7, x5, refuse
    ld x7, 16(c31)
    bnez x7, refuse
    cincoffsetimm c30, c31, 256
    ld x7, 16(c30)
    bnez x7, refuse
    ld x7, 24(c30)
    bne x7, x5, refuse
    ld x7, 40(c30)
    bne x7, x5, refuse
    li x5, 2
    ld x7, 8(c31)
    bne x7, x5, refuse
    ld x7, 32(c30)
    bne x7, x5, refuse
    ld x7, 48(c30)
    bne x7, x5, refuse
    cgettag x7, c10
    bnez x7, refuse
    li x5, 3
    sd x5, 48(c30)
    sd x10, 72(c30)
    lc c2, 24(c31)
    li x5, 512
cleanup:
    sc cnull, 0(c2)
    cincoffsetimm c2, c2, 8
    addi x5, x5, -1
    bnez x5, cleanup
    lc c2, 0(c30)
    lc c1, 8(c30)
    ld x10, 72(c30)
    li x5, 32
pop:
    sc cnull, 0(c30)
    cincoffsetimm c30, c30, 8
    addi x5, x5, -1
    bnez x5, pop
    li x5, 1
    sd x5, 8(c31)
    sd x0, 0(c31)
    sd x5, 16(c31)
    cclear 0, 0xfbf9
    cclear 1, 0xffff
restore:
    ret
