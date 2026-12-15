// SPDX-License-Identifier: BSD-2-Clause

$[test]
function test_vfwmaccbf16_vf_widening_limit() -> unit = {
  mstatus[VS] = extStatus_map(Dirty);
  vtype = Mk_Vtype(zeros());
  vtype[vsew] = 0b001; // e16
  vl = to_bits(xlen, 1);

  // Both groups are aligned and disjoint even at m8. Only the widened
  // destination size makes that case reserved.
  let vs2 = Vregidx(0b01000);
  let rs1 = encdec_reg(0b00001);
  let vd = Vregidx(0b10000);
  let inst = VFWMACCBF16_VF(0b1, vs2, rs1, vd);
  X(rs1) = zero_extend(0x4000); // BF16 2
  foreach (i from 8 to 15) { V(Vregidx(to_bits(5, i))) = zeros() };
  write_single_element(16, 0, vs2, 0x3f80); // BF16 1
  assert(vlen >= 32);
  let initial : vlenbits = zero_extend(0x3f800000); // binary32 1
  foreach (i from 16 to 31) { V(Vregidx(to_bits(5, i))) = initial };

  vtype[vlmul] = 0b011; // m8 would widen to EMUL 16
  match execute(inst) {
    Illegal_Instruction() => (),
    _ => assert(false, "vfwmaccbf16.vf must reject EMUL 16"),
  };
  foreach (i from 16 to 31) {
    assert(V(Vregidx(to_bits(5, i))) == initial, "reserved widening changed the destination")
  };

  vtype[vlmul] = 0b010; // m4 widens to EMUL 8
  match execute(inst) {
    Retire_Success() => (),
    _ => assert(false, "vfwmaccbf16.vf must retire at EMUL 8"),
  };
  assert(read_single_element(32, 0, vd) == 0x40400000, "expected 1 * 2 + 1 = 3");
}
