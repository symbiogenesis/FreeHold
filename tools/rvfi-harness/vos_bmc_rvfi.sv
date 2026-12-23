// SPDX-License-Identifier: Apache-2.0
//
// One retirement port for the [replacement instruction checks](../../docs/assurance/rtl-cosimulation-harness.md#replacement-instruction-checks).
// The upstream port can raise trap without valid. Never let a decoder
// refusing a supported instruction make that instruction disappear.
module vos_bmc_rvfi (
  input  logic        rvfi_valid,
  input  logic        rvfi_trap,
  input  logic [31:0] rvfi_insn,
  input  logic [4:0]  rvfi_rs1_addr,
  input  logic [4:0]  rvfi_rs2_addr,
  input  logic [63:0] rvfi_rs1_rdata,
  input  logic [63:0] rvfi_rs2_rdata,
  input  logic [4:0]  rvfi_rd_addr,
  input  logic [63:0] rvfi_rd_wdata,
  input  logic [63:0] rvfi_pc_rdata,
  input  logic [63:0] rvfi_pc_wdata,
  input  logic [7:0]  rvfi_mem_rmask,
  input  logic [7:0]  rvfi_mem_wmask,
  output logic        selected,
  output logic        mismatch
);
  logic [63:0] div_result, rem_result, divw_result, remw_result, remuw_result;
  logic [63:0] xperm4_result, xperm8_result, czero_eqz_result, czero_nez_result;
  logic [63:0] result;
  logic [4:0] rs1, rs2, rd;

  vos_bmc_m_results muldiv (
    .rs1(rvfi_rs1_rdata), .rs2(rvfi_rs2_rdata),
    .div_result, .rem_result, .divw_result, .remw_result, .remuw_result
  );
  vos_bmc_bit_results bits (
    .rs1(rvfi_rs1_rdata), .rs2(rvfi_rs2_rdata),
    .xperm4_result, .xperm8_result, .czero_eqz_result, .czero_nez_result
  );

  assign rs1 = rvfi_insn[19:15];
  assign rs2 = rvfi_insn[24:20];
  assign rd = rvfi_insn[11:7];
  always_comb begin
    selected = rvfi_valid || rvfi_trap;
    case ({rvfi_insn[31:25], rvfi_insn[14:12], rvfi_insn[6:0]})
      17'b0000001_100_0110011: result = div_result;
      17'b0000001_110_0110011: result = rem_result;
      17'b0000001_100_0111011: result = divw_result;
      17'b0000001_110_0111011: result = remw_result;
      17'b0000001_111_0111011: result = remuw_result;
      17'b0010100_010_0110011: result = xperm4_result;
      17'b0010100_100_0110011: result = xperm8_result;
      17'b0000111_101_0110011: result = czero_eqz_result;
      17'b0000111_111_0110011: result = czero_nez_result;
      default: begin
        selected = 1'b0;
        result = '0;
      end
    endcase
  end

  // These are integer operations over the memory encoding of each register.
  // The separate register-history check owns nonzero register contents.
  assign mismatch = selected && (
      rvfi_trap || rvfi_rs1_addr != rs1 || rvfi_rs2_addr != rs2 ||
      (rs1 == 0 && rvfi_rs1_rdata != 0) || (rs2 == 0 && rvfi_rs2_rdata != 0) ||
      (rs1 == rs2 && rvfi_rs1_rdata != rvfi_rs2_rdata) ||
      rvfi_rd_addr != rd || rvfi_rd_wdata != (rd == 0 ? 64'b0 : result) ||
      rvfi_pc_wdata != rvfi_pc_rdata + 64'd4 ||
      rvfi_mem_rmask != 0 || rvfi_mem_wmask != 0);
endmodule
