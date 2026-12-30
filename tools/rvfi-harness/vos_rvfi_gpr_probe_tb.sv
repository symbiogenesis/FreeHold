// SPDX-License-Identifier: Apache-2.0
//
// Retirements are stimulus. Every X continuation is observed at the
// [bound GPR probe](vos_rvfi_gpr_probe.sv) and checked against register readback.
module vos_rvfi_gpr_probe_tb;
  import vos_rvfi_frame_v2_pkg::*;
  import cva6_cheri_pkg::*;
  localparam config_pkg::cva6_cfg_t Cfg = build_config_pkg::build_config(cva6_config_pkg::cva6_cfg);

  logic clk = 0;
  logic rst_n = 0;
  logic [4:0] addr = 7;
  cap_reg_t in_data = REG_NULL_CAP;
  cap_reg_t out_data;
  logic enable = 1;
  logic retire = 0;
  logic finish = 0;
  logic [63:0] order = 0;
  logic [63:0] pc;
  effect_t effects[1][1];

  ariane_regfile #(.CVA6Cfg(Cfg), .DATA_WIDTH(Cfg.REGLEN), .NR_READ_PORTS(1),
                   .ZERO_REG_ZERO(1), .ZERO_VAL(REG_NULL_CAP), .INIT_VAL(REG_NULL_CAP)) dut (
      .clk_i(clk), .rst_ni(rst_n), .test_en_i(1'b0), .raddr_i(addr),
      .rdata_o(out_data), .waddr_i(addr), .wdata_i(in_data), .we_i(enable), .clear_mask_i('0)
  );

  assign pc = 64'h80000000 + 4 * order;
  assign effects[0][0] = dut.vos_gpr_probe.effect[0];
  vos_rvfi_frame_v2 #(.MaxEffects(1)) writer (
      .clk_i(clk), .rst_ni(rst_n), .finish_i(finish), .valid_i(retire), .trap_i(1'b0),
      .order_i(order), .pc_i(pc), .next_pc_i(pc + 64'd4), .insn_i(32'h13),
      .effect_count_i(32'(dut.vos_gpr_probe.written[0])), .effects_i(effects)
  );

  task automatic tick();
    #1 clk = 1;
    #1 clk = 0;
  endtask

  task automatic sample(bit we, logic [4:0] rd, bit tag, logic [63:0] bits,
                        cap_reg_t expected);
    addr = rd;
    enable = we;
    in_data = cap_mem_to_cap_reg('{tag: tag, bits: bits});
    tick();
    if (out_data !== expected) $fatal(1, "unexpected register file readback at x%0d", rd);
    order++;
  endtask

  initial begin
    automatic logic [63:0] payload = 64'hc8000000ffff0400;
    automatic cap_reg_t tagged_value = cap_mem_to_cap_reg('{tag: 1'b1, bits: payload});
    if (Cfg.NrCommitPorts != 1 || Cfg.FpgaEn || Cfg.REGLEN != $bits(cap_reg_t))
      $fatal(1, "expected the scalar ASIC register file configuration");
    tick();
    if (dut.vos_gpr_probe.written != 0) $fatal(1, "reset published a write");
    rst_n = 1;
    retire = 1;
    sample(1, 7, 1, payload, tagged_value);
    sample(1, 7, 1, payload, tagged_value);
    sample(0, 7, 0, ~payload, tagged_value);
    sample(1, 0, 1, payload, REG_NULL_CAP);
    sample(1, 7, 0, payload, cap_mem_to_cap_reg('{tag: 1'b0, bits: payload}));
    finish = 1;
    sample(1, 31, 0, 64'hfedcba9876543210,
           cap_mem_to_cap_reg('{tag: 1'b0, bits: 64'hfedcba9876543210}));
    $finish;
  end
endmodule
