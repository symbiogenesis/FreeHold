// SPDX-License-Identifier: Apache-2.0
// [Formal front-end candidate](../../docs/assurance/rtl-cosimulation-harness.md#formal-front-end-candidate)
module vos_bmc_frontend (
  input logic valid,
  input logic corrupt,
  output logic reached
);
  logic [63:0] quotient, remainder, word_rem, unsigned_word_rem;

  vos_bmc_m_results signed_case (
    .rs1(-64'd7), .rs2(64'd2),
    .div_result(quotient), .rem_result(remainder),
    .divw_result(), .remw_result(), .remuw_result()
  );
  vos_bmc_m_results low_word_zero (
    .rs1(64'h0000_0000_8000_0000), .rs2(64'h0000_0001_0000_0000),
    .div_result(), .rem_result(), .divw_result(),
    .remw_result(word_rem), .remuw_result(unsigned_word_rem)
  );

  assign reached = valid && !corrupt;
  always_comb begin
    assume (valid);
    cover (reached);
    assert (valid && quotient == -64'd3 && remainder == -64'd1 &&
            word_rem == 64'hffff_ffff_8000_0000 &&
            (unsigned_word_rem ^ {63'b0, corrupt}) == 64'hffff_ffff_8000_0000);
  end
endmodule
