// SPDX-License-Identifier: Apache-2.0
// [Register and control transfer checkpoint](../../docs/hardware/scalar-width-transform-contract.md#register-and-control-transfer-checkpoint)
module vos_scalar_units_tb;
  import ariane_pkg::*;
  import vos_cheri_pkg::*;
  localparam config_pkg::cva6_cfg_t Cfg =
      build_config_pkg::build_config(cva6_config_pkg::cva6_cfg);

  // Drive the same named fields that the units consume at the core boundary.
  typedef struct packed {
    fu_op operation;
    capability_t operand_a, operand_b;
    logic [63:0] imm;
    logic [4:0] rs1;
    logic writes_link;
  } request_t;
  typedef struct packed {
    cf_t cf;
    logic [63:0] predict_address;
  } prediction_t;
  typedef struct packed {
    logic valid, is_taken, is_mispredict, is_pcc_change;
    logic [63:0] pc;
    logic [Cfg.DIIIDLEN-1:0] dii_id;
    capability_t target_address;
    cf_t cf_type;
  } resolution_t;
  typedef struct packed {
    logic valid, gva;
    logic [63:0] cause, tval;
    logic [Cfg.GPLEN-1:0] tval2;
    logic [31:0] tinst;
  } fault_t;

  capability_t pcc, link, result_cap;
  request_t request;
  prediction_t prediction;
  resolution_t resolution;
  fault_t fault;
  logic taken, resolved;
  int unsigned checks;

  branch_unit #(
    .CVA6Cfg(Cfg), .fu_data_t(request_t), .branchpredict_sbe_t(prediction_t),
    .bp_resolve_t(resolution_t), .exception_t(fault_t)
  ) branch_dut (
    .clk_i('0), .rst_ni('1), .v_i('0), .debug_mode_i('0), .fu_data_i(request),
    .pc_i(pcc), .dii_id_i('0), .is_zcmt_i('0), .is_compressed_instr_i('0),
    .branch_valid_i('1), .branch_comp_res_i(taken), .branch_predict_i(prediction),
    .branch_result_o(link), .resolved_branch_o(resolution),
    .resolve_branch_o(resolved), .branch_exception_o(fault)
  );
  cheri_unit #(.CVA6Cfg(Cfg), .fu_data_t(request_t)) capability_dut (
    .clk_i('0), .rst_ni('1), .v_i('0), .fu_data_i(request), .clu_valid_i('1),
    .clu_result_o(result_cap)
  );

  task automatic expect_jump(capability_t expected);
    #1;
    if (fault.valid || !resolved || !resolution.valid ||
        resolution.pc !== 64'h100 || resolution.target_address !== expected ||
        resolution.is_taken !== taken)
      $fatal(1, "transfer %0d pc=%h target=%h expected=%h fault=%h",
             checks, resolution.pc, resolution.target_address, expected, fault);
    if (request.operation inside {CJAL, CJALR}) begin
      capability_t expected_link = RootCodeCap;
      expected_link.address = 'h104;
      expected_link.otype = OTypeSentryBwd;
      if (link !== expected_link) $fatal(1, "bad link %h", link);
    end
    checks++;
  endtask

  task automatic expect_fault(logic [63:0] cause, logic [63:0] tval);
    #1;
    if (!fault.valid || fault.cause !== cause || fault.tval !== tval ||
        fault.tval2 !== '0 || resolution.is_pcc_change || link !== NullCap)
      $fatal(1, "refusal %0d fault=%h expected cause=%h tval=%h", checks, fault, cause, tval);
    checks++;
  endtask

  task automatic expect_integer(logic [63:0] expected);
    #1;
    if (result_cap.tag || reg_to_x(result_cap) !== expected)
      $fatal(1, "inspection %0d got=%h expected=%h", checks, reg_to_x(result_cap), expected);
    checks++;
  endtask

  initial begin
    capability_t target;
    if (!Cfg.CheriPresent || Cfg.RVC || !Cfg.DirectVecOnly || Cfg.XLEN != 64 ||
        Cfg.PCLEN != $bits(capability_t) || Cfg.REGLEN != Cfg.PCLEN)
      $fatal(1, "wrong scalar configuration");
    checks = 0;
    pcc = RootCodeCap;
    pcc.address = 'h100;
    request = '0;
    request.rs1 = 5'd7;
    taken = 1;
    prediction = '0;

    request.operation = CJAL;
    request.writes_link = 1;
    request.imm = -64'd4;
    target = RootCodeCap;
    target.address = 'hfc;
    expect_jump(target);
    request.imm = -64'h104;
    // Length is code 1 at PCC (register 32).
    expect_fault(28, 'h401);
    request.imm = -64'h102;
    expect_fault(28, 'h401);
    request.imm = 2;
    expect_fault(0, 'h102);
    request.operation = EQ;
    taken = 0;
    target.address = 'h104;
    expect_jump(target);
    taken = 1;
    request.imm = 8;
    target.address = 'h108;
    expect_jump(target);

    request.operation = CJALR;
    target.address = 'h200;
    request.operand_a = target;
    request.imm = 1;
    prediction.cf = JumpR;
    prediction.predict_address = 'h200;
    expect_jump(target);
    if (resolution.is_mispredict) $fatal(1, "PC metadata in prediction");
    request.operand_a.address = 'hf_ffff_fffc;
    request.imm = 4;
    // The register index occupies bits [10:5] in each payload.
    expect_fault(28, 'he1);
    request.imm = 6;
    expect_fault(0, 64'h10_0000_0002);
    request.operand_a = RootDataCap;
    expect_fault(28, 'hf1);
    request.operand_a.otype = 4'd3;
    expect_fault(28, 'he3);
    request.operand_a.tag = 0;
    expect_fault(28, 'he2);

    request.operand_a = target;
    request.operand_a.otype = OTypeSentryFwd;
    request.imm = 0;
    expect_jump(target);
    request.writes_link = 0;
    expect_jump(target);
    request.operand_a.otype = OTypeSentryBwd;
    expect_jump(target);
    request.writes_link = 1;
    expect_fault(28, 'he3);
    request.writes_link = 0;
    request.imm = 4;
    expect_fault(28, 'he3);
    request.operand_a.otype = OTypeSentryFwd;
    expect_fault(28, 'he3);

    request.operation = GCLEN;
    request.operand_a = RootDataCap;
    expect_integer(64'h10_0000_0000);
    request.operation = GCTYPE;
    for (int unsigned k = 0; k < 16; k++) begin
      request.operand_a.otype = cap_otype_t'(k);
      expect_integer(k < 13 ? 64'(k) : 64'(k) - 64'd16);
    end
    request.operation = SCADDR;
    request.operand_a = RootDataCap;
    request.operand_b = x_to_reg(64'h10_0000_0008);
    #1;
    if (result_cap.tag || result_cap.address != 8) $fatal(1, "high address aliased");
    checks++;
    request.operand_b = x_to_reg(64'd8);
    #1;
    if (!result_cap.tag || result_cap.address != 8) $fatal(1, "legal address lost");
    checks++;
    request.operation = AUIPCC;
    request.operand_a = pcc;
    request.imm = -64'd4;
    target = pcc;
    target.address = 'hfc;
    #1;
    if (result_cap !== target) $fatal(1, "AUIPCC metadata or address changed");
    checks++;
    // The address is the cursor. Integer data preserves all of the packed
    // bits, including the bits above that cursor.
    if (data_address(pcc, -64'd8) !== 'hf8 ||
        data_address(pcc, -64'h108) !== 64'hffff_ffff_ffff_fff8 ||
        data_address(pcc, 64'h10_0000_0000) !== 64'h10_0000_0100 ||
        reg_to_x(x_to_reg(64'hfe12_3456_789a_bcde)) !== 64'hfe12_3456_789a_bcde)
      $fatal(1, "address and integer views");
    checks++;
    for (int lane = 0; lane < 16; lane++) begin
      if (scalar_be(64'(lane), SB) !== (8'h1 << (lane % 8)) ||
          (lane % 2 == 0 && scalar_be(64'(lane), SH) !== (8'h3 << (lane % 8))) ||
          (lane % 4 == 0 && scalar_be(64'(lane), SW) !== (8'hf << (lane % 8))) ||
          (lane % 8 == 0 &&
           (scalar_be(64'(lane), SC) !== '1 || scalar_be(64'(lane), LC) !== '1 ||
            scalar_be(64'(lane), SD) !== '1 || extract_transfer_size(SC) != 3 ||
            extract_transfer_size(LC) != 3)))
        $fatal(1, "wrong transfer at byte %0d", lane);
      checks++;
    end
    target = pcc;
    target.address = 'h204;
    if (write_pc_view(pcc, 'h207) !== target ||
        write_pc_view(pcc, 64'h10_0000_0207) !== clear_tag(target) ||
        return_authority(seal_cap(pcc, OTypeSentryBwd)) !== pcc ||
        return_authority(seal_cap(pcc, OTypeSentryFwd)) !== pcc ||
        return_authority(seal_cap(pcc, 4'd7)) !== seal_cap(pcc, 4'd7))
      $fatal(1, "machine trap capability views");
    checks++;
    $display("staged scalar register and transfer controls: %0d cases PASS", checks);
    $finish;
  end
endmodule
