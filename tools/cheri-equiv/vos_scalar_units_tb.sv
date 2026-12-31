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

  typedef struct packed {
    logic [63:0] mie, mip, mideleg, hideleg;
    logic sie, global_enable;
  } irq_t;
  typedef struct packed {
    logic [63:0] S_SW, VS_SW, M_SW, S_TIMER, VS_TIMER, M_TIMER;
    logic [63:0] S_EXT, VS_EXT, M_EXT, HS_EXT;
  } causes_t;
  typedef struct packed {
    logic [Cfg.VLEN-1:0] pc;
    logic [Cfg.DIIIDLEN-1:0] dii_id;
    logic [Cfg.TRANS_ID_BITS-1:0] trans_id;
    fu_t fu;
    fu_op op;
    logic [4:0] rs1, rs2, rd;
    logic [Cfg.REGLEN-1:0] result;
    logic valid, use_imm, use_zimm, use_pc;
    fault_t ex;
    prediction_t bp;
    logic is_compressed, needs_asr, is_macro_instr, is_last_macro_instr;
    logic is_double_rd_macro_instr, vfp, is_zcmt;
  } entry_t;
  typedef struct packed {
    logic legal;
    fu_op op;
    logic [4:0] rs2;
    logic use_imm;
    logic [63:0] imm;
  } expected_t;
  logic [31:0] instruction;
  logic [31:0] original [2];
  logic control_flow [2];
  entry_t decoded [2];

  function automatic expected_t reference(logic [31:0] word);
    `include "cap_decode.svh"
    return '{1'b0, ADD, '0, 1'b0, '0};
  endfunction

  function automatic logic csr_candidate(logic [11:0] number);
    `include "csr_decode.svh"
  endfunction

  // The second instance exposes reservation rows hidden by RVA=0 in the core.
  function automatic config_pkg::cva6_cfg_t select_rva(bit enabled);
    config_pkg::cva6_cfg_t cfg = Cfg;
    cfg.RVA = enabled;
    return cfg;
  endfunction
  for (genvar i = 0; i < 2; i++) begin : g_decode
    decoder #(
      .CVA6Cfg(select_rva(i == 1)), .branchpredict_sbe_t(prediction_t),
      .exception_t(fault_t), .irq_ctrl_t(irq_t), .scoreboard_entry_t(entry_t),
      .interrupts_t(causes_t)
    ) decode_dut (
      .debug_req_i('0), .pc_i('0), .dii_id_i('0), .is_compressed_i('0),
      .compressed_instr_i('0), .is_illegal_i('0), .instruction_i(instruction),
      .is_macro_instr_i('0), .is_last_macro_instr_i('0), .is_double_rd_macro_instr_i('0),
      .is_zcmt_i('0), .jump_address_i('0), .branch_predict_i('0), .ex_i('0),
      .irq_i('0), .irq_ctrl_i('0), .priv_lvl_i(riscv::PRIV_LVL_M), .v_i('0),
      .debug_mode_i('0), .fs_i(riscv::Off), .vfs_i(riscv::Off), .frm_i('0),
      .vs_i(riscv::Off), .tvm_i('0), .tw_i('0), .vtw_i('0), .tsr_i('0),
      .hu_i('0), .debug_from_trigger_i('0), .instruction_o(decoded[i]),
      .orig_instr_o(original[i]), .is_control_flow_instr_o(control_flow[i])
    );
  end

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

  task automatic expect_illegal(logic [31:0] word);
    instruction = word;
    #1;
    for (int i = 0; i < 2; i++) begin
      if (!decoded[i].ex.valid || decoded[i].ex.cause !== 2 ||
          decoded[i].ex.tval !== 64'(word))
        $fatal(1, "expected illegal instruction %h RVA=%d got=%h", word, i, decoded[i]);
    end
    checks++;
  endtask

  task automatic sweep_decode(logic [4:0] rs1, logic [4:0] rd);
    int unsigned accepted = 0;
    for (int i = 0; i < 32768; i++) begin
      logic [31:0] word = {i[11:0], rs1, i[14:12], rd, 7'h5b};
      expected_t want = reference(word);
      if (!want.legal) expect_illegal(word);
      else begin
        instruction = word;
        #1;
        if (decoded[0].ex.valid || control_flow[0] ||
            decoded[0].fu != (want.op inside {CSR_READ, CSR_WRITE} ? CSR : CLU) ||
            decoded[0].op != want.op ||
            decoded[0].rs1 != rs1 || decoded[0].rd != rd || decoded[0].rs2 != want.rs2 ||
            decoded[0].use_pc != (want.op == AUIPCC) || decoded[0].needs_asr ||
            decoded[0].use_zimm || decoded[0].use_imm != want.use_imm ||
            decoded[0].result !== Cfg.REGLEN'(want.imm))
          $fatal(1, "cap decode %h got=%h expected=%h", word, decoded[0], want);
        accepted++;
        checks++;
      end
    end
    $display("staged decoder 0x5b rs1=%0d rd=%0d: %0d accepted of 32768 function fields",
             rs1, rd, accepted);
  endtask

  task automatic check_fences;
    for (int imm = 0; imm < 4096; imm++) begin
      for (int variant = 0; variant < 4; variant++) begin
        logic [4:0] src = variant[0] ? 5'd13 : '0;
        logic [4:0] dst = variant[1] ? 5'd21 : '0;
        logic drain = (imm[6] || imm[4]) && (imm[3] || imm[1]);
        logic [31:0] word = {imm[11:0], src, 3'b000, dst, 7'h0f};
        if (imm >= 256 && word != 32'h8330000f) expect_illegal(word);
        else begin
          instruction = word;
          #1;
          for (int i = 0; i < 2; i++)
            if (decoded[i].ex.valid || |{decoded[i].rs1, decoded[i].rs2, decoded[i].rd} ||
                (drain && imm < 256 ? (decoded[i].op != FENCE || decoded[i].fu != CSR) :
                                      (decoded[i].op != ADD || decoded[i].fu != ALU)))
              $fatal(1, "bad fence decode %h", word);
          checks++;
        end
        word[14:12] = 3'b100;
        if (word != 32'h0000400f) expect_illegal(word);
        else begin
          instruction = word;
          #1;
          if (decoded[0].ex.valid || decoded[0].op != FENCE || decoded[0].fu != CSR)
            $fatal(1, "bad temporal fence decode");
          checks++;
        end
      end
    end
  endtask

  task automatic check_decode;
    check_fences();
    for (int n = 0; n < 4096; n++) begin
      for (int f = 1; f < 16; f++) begin
        logic [31:0] word = {n[11:0], 4'd0, f[3], f[2:0], 5'd5, 7'h73};
        if (f[1:0] == 0) continue;
        if (!csr_candidate(n[11:0])) expect_illegal(word);
        else begin
          instruction = word;
          #1;
          if (decoded[0].ex.valid || decoded[0].fu != CSR || decoded[0].rd != 5 ||
              decoded[0].result[11:0] != n[11:0])
            $fatal(1, "CSR decoder rejected or changed address %h", word);
          checks++;
        end
      end
    end
    sweep_decode(0, 0);
    sweep_decode(0, 29);
    sweep_decode(17, 29);
    sweep_decode(31, 31);
    for (int i = 0; i < 131072; i++) begin
      instruction = {i[11:5], i[16], i[15:12], 8'b0, i[4:0], 7'h0b};
      #1;
      if (decoded[0].ex.valid || decoded[0].op != CCLEAR || decoded[0].fu != NONE ||
          decoded[0].rs1 != 0 || decoded[0].rs2 != 0 || decoded[0].rd != 0 ||
          decoded[0].result !== (Cfg.REGLEN'(i[15:0]) << (i[16] ? 16 : 0)))
        $fatal(1, "masked clear decode %h", instruction);
      checks++;
    end
    for (int i = 1; i < 32; i++)
      expect_illegal({12'hfff, i[4:0], 3'b000, 5'h1f, 7'h0b});
    // Retired encoding families and adjacent live instructions.
    expect_illegal({7'h09, 10'b0, 3'd1, 5'd0, 7'h33});
    expect_illegal({7'h0a, 10'b0, 3'd1, 5'd0, 7'h33});
    for (int i = 0; i < 32; i++) begin
      // Zbkc excludes clmulr. Zbkb and Zbkx do not enable the scalar rounds.
      expect_illegal({7'h05, i[4:0], 5'd1, 3'd2, 5'd2, 7'h33}); // clmulr
      expect_illegal({7'h19, i[4:0], 5'd1, 3'd0, 5'd2, 7'h33}); // aes64es
      expect_illegal({12'h100, i[4:0], 3'd1, 5'd2, 7'h13}); // sha256sum0
      expect_illegal({7'h06, i[4:0], 5'd1, 3'd0, 5'd2, 7'h33});
      expect_illegal({7'h07, i[4:0], 5'd1, 3'd0, 5'd2, 7'h33});
      expect_illegal({7'h07, i[4:0], 5'd1, 3'd1, 5'd2, 7'h33});
      expect_illegal({7'h08, i[4:0], 5'd1, 3'd0, 5'd2, 7'h33});
      expect_illegal({7'h02, i[4:0], 5'd1, 3'd5, 5'd2, 7'h13});
      expect_illegal({7'h03, i[4:0], 5'd1, 3'd5, 5'd2, 7'h13});
      expect_illegal({7'h00, i[4:0], 5'd1, 3'd2, 5'd2, 7'h1b});
      expect_illegal({5'h02, i[4:3], 5'd0, 5'd1, i[2:0], 5'd2, 7'h2f});
      expect_illegal({5'h03, i[4:3], 5'd3, 5'd1, i[2:0], 5'd2, 7'h2f});
    end
    expect_illegal(32'h0000100f); // fence.i
    expect_illegal(32'h0000c10f); // old LC
    expect_illegal(32'h0000a00f); // rd=0 is reserved for cache-block operations
    instruction = 32'hff80a10f;
    #1;
    if (decoded[0].ex.valid || decoded[0].op != LC || decoded[0].fu != LOAD ||
        decoded[0].rs1 != 1 || decoded[0].rd != 2 || !decoded[0].use_imm ||
        decoded[0].result[63:0] != -64'd8) $fatal(1, "lc displacement");
    instruction = 32'hfe20cc23;
    #1;
    if (decoded[0].ex.valid || decoded[0].op != SC || decoded[0].fu != STORE ||
        decoded[0].rs1 != 1 || decoded[0].rs2 != 2 || !decoded[0].use_imm ||
        decoded[0].result[63:0] != -64'd8) $fatal(1, "sc displacement");
    instruction = 32'h0000202f;
    #1;
    if (!decoded[0].ex.valid || decoded[1].ex.valid || decoded[1].op != AMO_ADDW)
      $fatal(1, "invalid RVA control");
    instruction = 32'h0e20d1b3;
    #1;
    if (decoded[0].ex.valid || decoded[0].op != CZERO_EQZ || decoded[0].fu != ALU)
      $fatal(1, "lost integer conditional zero");
    instruction = 32'h00008067;
    #1;
    if (decoded[0].ex.valid || !control_flow[0] || decoded[0].op != CJALR) $fatal(1, "lost cjalr");
    instruction = 32'h000000ef;
    #1;
    if (decoded[0].ex.valid || !control_flow[0] || decoded[0].op != CJAL) $fatal(1, "lost cjal");
    instruction = 32'h00000097;
    #1;
    if (decoded[0].ex.valid || decoded[0].op != AUIPCC || !decoded[0].use_pc)
      $fatal(1, "lost auipcc");
    checks += 7;
  endtask

  task automatic expect_capability(capability_t expected);
    #1;
    if (result_cap !== expected)
      $fatal(1, "op=%s a=%h b=%h expected=%h got=%h", request.operation.name(),
             request.operand_a, request.operand_b, expected, result_cap);
    checks++;
  endtask

  task automatic check_derivations;
    capability_t source = RootDataCap;
    capability_t key, local_result, wrapped;
    cap_result_t narrowed;
    // Use the actual decoded operation and scoreboard immediate on both
    // sides of the signed boundary. The slot plan forbids rounded outputs
    // but the instruction must retain an in-bounds rounded capability.
    source.address = 'h401;
    request.operand_a = source;
    for (int i = 0; i < 4096; i++) begin
      instruction = {i[11:0], 5'd1, 3'd2, 5'd2, 7'h5b};
      #1;
      request.operation = decoded[0].op;
      request.operand_b = x_to_reg(decoded[0].result[63:0]);
      narrowed = set_cap_bounds(source, source.address, 37'h401 + 37'(i));
      if (i == 4095 && narrowed.ok) $fatal(1, "missing rounding witness");
      expect_capability(narrowed.cap);
      instruction = {7'h08, 5'd3, 5'd1, 3'd0, 5'd2, 7'h5b};
      #1;
      request.operation = decoded[0].op;
      request.operand_b = x_to_reg(64'hffff_fff0_0000_0000 | 64'(i));
      expect_capability(narrowed.cap);
    end
    source.address = 'hf_ffff_ffff;
    request.operand_a = source;
    request.operand_b = x_to_reg(64'd1);
    narrowed = set_cap_bounds(source, source.address, 37'h10_0000_0000);
    expect_capability(narrowed.cap);
    request.operand_b = x_to_reg(64'd2);
    narrowed = set_cap_bounds(source, source.address, 37'h10_0000_0001);
    expect_capability(clear_tag(narrowed.cap));
    request.operand_a = seal_cap(RootDataCap, 7);
    narrowed = set_cap_bounds(request.operand_a, '0, 2);
    expect_capability(clear_tag(narrowed.cap));

    request.operation = GCSEALED;
    expect_integer(1);
    request.operation = GCTOP;
    expect_integer(64'h10_0000_0000);
    source = RootDataCap;
    source.address = 'h80;
    narrowed = set_cap_bounds(source, source.address, 'ha0);
    source = narrowed.cap;
    source.address = 'h8a;
    request.operand_a = source;
    request.operation = GCBASE;
    expect_integer('h80);
    request.operation = GCTAG;
    expect_integer(1);
    request.operation = GCADDR;
    expect_integer('h8a);
    request.operation = GCOFFSET;
    expect_integer(10);
    request.operation = CTOPTR;
    request.operand_b = source;
    expect_integer(10);
    request.operand_a = clear_tag(source);
    expect_integer(0);
    request.operation = SCEQ;
    expect_integer(0);
    request.operand_a = source;
    expect_integer(1);
    request.operation = CSUB;
    request.operand_b.address++;
    expect_integer(-64'd1);
    request.operation = CFROMPTR;
    request.operand_b = NullCap;
    expect_capability(NullCap);
    request.operand_b = x_to_reg(10);
    expect_capability(source);
    request.operation = SCOFFSET;
    request.operand_b = x_to_reg(64'h10_0000_000a);
    expect_capability(clear_tag(source));
    request.operand_b = x_to_reg(10);
    expect_capability(source);
    request.operation = CADD;
    request.operand_b = x_to_reg(-64'd10);
    wrapped = source;
    wrapped.address = 'h80;
    expect_capability(wrapped);
    request.operand_a = seal_cap(source, 7);
    request.operation = CMV;
    expect_capability(request.operand_a);
    request.operation = SENTRY;
    expect_capability(clear_tag(seal_cap(source, OTypeSentryFwd)));
    request.operand_a = source;
    expect_capability(seal_cap(source, OTypeSentryFwd));

    for (int i = 0; i < 4096; i++) begin
      request.operation = ACPERM;
      request.operand_b = x_to_reg(64'(i));
      expect_capability(set_cap_perms(source, cap_perms_t'(i) & get_cap_perms(source)));
      request.operation = GCPERM;
      request.operand_a = result_cap;
      expect_integer(64'(get_cap_perms(request.operand_a)));
      request.operand_a = source;
    end

    for (int i = 0; i < 16; i++) begin
      key = RootSealCap;
      key.address = cap_addr_t'(i);
      request.operation = CSEAL;
      request.operand_a = source;
      request.operand_b = key;
      wrapped = seal_cap(source, cap_otype_t'(i));
      expect_capability(i <= 12 ? wrapped : clear_tag(wrapped));
      request.operand_b = clear_tag(key);
      expect_capability(clear_tag(wrapped));
      request.operand_b = RootUnsealCap;
      request.operand_b.address = key.address;
      expect_capability(clear_tag(wrapped));
      request.operation = CUNSEAL;
      request.operand_a = wrapped;
      expect_capability(i <= 12 ? source : clear_tag(source));
      request.operand_b.perms &= ~PermsGlobalBit;
      local_result = source;
      local_result.perms &= ~PermsGlobalBit;
      expect_capability(i <= 12 ? local_result : clear_tag(local_result));
      request.operand_b.address++;
      expect_capability(clear_tag(local_result));
    end
    // In-range object type with an authority ending exactly at its cursor.
    key = RootSealCap;
    key.address = 7;
    key.t = 7;
    request.operation = CSEAL;
    request.operand_a = source;
    request.operand_b = key;
    expect_capability(clear_tag(seal_cap(source, 7)));
    request.operation = CUNSEAL;
    request.operand_a = seal_cap(source, 7);
    request.operand_b.perms = RootUnsealCap.perms;
    expect_capability(clear_tag(source));
    request.operand_b = seal_cap(RootUnsealCap, 3);
    request.operand_b.address = 7;
    expect_capability(clear_tag(source));
  endtask

  initial begin
    capability_t target;
    if (!Cfg.CheriPresent || Cfg.RVC || !Cfg.DirectVecOnly || Cfg.XLEN != 64 ||
        Cfg.PCLEN != $bits(capability_t) || Cfg.REGLEN != Cfg.PCLEN)
      $fatal(1, "wrong scalar configuration");
    checks = 0;
    if (Cfg.RVA) $fatal(1, "expected disabled atomic unit");
    check_decode();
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
    check_derivations();
    $display("staged scalar decode, register and transfer controls: %0d cases PASS", checks);
    $finish;
  end
endmodule
