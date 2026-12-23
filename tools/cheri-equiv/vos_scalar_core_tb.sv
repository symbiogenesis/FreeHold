// SPDX-License-Identifier: Apache-2.0
// [First capability comparison](../../docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)
// Canonical fetch. No instruction injection or register-file stimulus.
`include "axi/typedef.svh"
module vos_scalar_core_tb;
  import vos_rvfi_frame_v2_pkg::*;
  import vos_cheri_pkg::*;
  import vos_soc_map_pkg::*;
  import cva6_cheri_pkg::*;
  localparam config_pkg::cva6_cfg_t Cfg =
    build_config_pkg::build_config(cva6_config_pkg::cva6_cfg);
  typedef logic [Cfg.AxiAddrWidth-1:0] addr_t;
  typedef logic [Cfg.AxiIdWidth-1:0] id_t;
  typedef logic [Cfg.AxiDataWidth-1:0] data_t;
  typedef logic [Cfg.AxiDataWidth/8-1:0] strb_t;
  typedef logic [Cfg.AxiUserWidth-1:0] user_t;
  `AXI_TYPEDEF_ALL(bus, addr_t, id_t, data_t, strb_t, user_t)

  localparam addr_t Base = `VOS_TEST_BASE;
  localparam int Rows = 1040;
  localparam int Depth = 16;
  localparam int RowBits = $clog2(Rows);
  addr_t entry, tohost, addr;
  logic [RowBits-1:0] exit_row;
  bus_req_t req, from_core, boot;
  bus_resp_t rsp;
  logic clk = 0, reset = 1, running = 0;
  logic issued, accepted, bitmap, tx, empty, drain = 0, drained;
  logic [7:0] tx_byte;
  data_t raw;
  logic raw_tag, forwarded;
  logic slot;

  cva6 #(.CVA6Cfg(Cfg), .noc_req_t(bus_req_t), .noc_resp_t(bus_resp_t)) core (
    .clk_i(clk), .rst_ni(running),
    .boot_addr_i(set_cap_addr_checked(RootCodeCap, entry)), .hart_id_i('0),
    .irq_i('0), .ipi_i('0), .time_irq_i('0), .debug_req_i('0),
    .rvfi_probes_o(), .cvxif_req_o(), .cvxif_resp_i('0),
    .noc_req_o(from_core), .noc_resp_i(rsp));

  assign req = running ? from_core : boot;
  assign rsp.b.user = '0;
  vos_scalar_bus #(.Base(Base), .Rows(Rows), .Depth(Depth)) fabric (
    .clk_i(clk), .reset_i(reset), .slot_i(slot), .drain_i(drain), .drained_o(drained), .wbuffer_empty_o(empty),
    .aw_valid_i(req.aw_valid), .aw_ready_o(rsp.aw_ready), .aw_addr_i(req.aw.addr),
    .aw_id_i(req.aw.id), .aw_size_i(req.aw.size), .aw_len_i(req.aw.len), .aw_burst_i(req.aw.burst),
    .aw_prot_i(req.aw.prot), .aw_user_i(req.aw.user), .aw_lock_i(req.aw.lock), .aw_atop_i(req.aw.atop),
    .aw_authorized_i(1'b1), .aw_ordinary_i(1'b1),
    .w_valid_i(req.w_valid), .w_ready_o(rsp.w_ready), .w_data_i(req.w.data), .w_strb_i(req.w.strb),
    .w_user_i(req.w.user), .w_last_i(req.w.last),
    .b_valid_o(rsp.b_valid), .b_ready_i(req.b_ready), .b_id_o(rsp.b.id), .b_resp_o(rsp.b.resp),
    .ar_valid_i(req.ar_valid), .ar_ready_o(rsp.ar_ready), .ar_addr_i(req.ar.addr),
    .ar_id_i(req.ar.id), .ar_size_i(req.ar.size), .ar_len_i(req.ar.len), .ar_burst_i(req.ar.burst),
    .ar_prot_i(req.ar.prot), .ar_user_i(req.ar.user), .ar_lock_i(req.ar.lock),
    .ar_authorized_i(1'b1), .ar_ordinary_i(1'b1), .ar_strip_i(1'b0),
    .r_valid_o(rsp.r_valid), .r_ready_i(req.r_ready), .r_id_o(rsp.r.id), .r_resp_o(rsp.r.resp),
    .r_last_o(rsp.r.last), .r_user_o(rsp.r.user), .r_data_o(rsp.r.data),
    .dtb_read_o(), .dtb_addr_o(), .dtb_present_i(1'b0), .dtb_data_i('0),
    .route_uart_o(), .route_block_o(), .route_revocation_o(), .uart_valid_o(),
    .block_valid_o(), .revocation_valid_o(bitmap), .memory_grant_o(), .device_accept_o(accepted),
    .raw_data_o(raw), .raw_tag_o(raw_tag), .forwarded_o(forwarded), .issue_o(issued), .issue_row_o(),
    .issue_be_o(), .issue_data_o(), .issue_tags_o(),
    .rx_valid_i(1'b0), .rx_data_i('0), .rx_ready_o(), .tx_valid_o(tx), .tx_data_o(tx_byte),
    .tx_ready_i(1'b0), .step_i(1'b0), .backend_error_i(1'b0), .backend_read_i('0),
    .backend_request_o(), .backend_commit_o(), .backend_tear_o(), .backend_command_o(),
    .backend_block_o(), .backend_payload_o());

  task automatic tick;
    #1; clk = 1; #1; clk = 0; #1;
  endtask

  task automatic install(input addr_t address, input data_t data);
    boot.aw.addr = address;
    boot.aw.size = 3;
    boot.aw_valid = 1;
    boot.w.strb = '1;
    boot.w.data = data;
    boot.w.last = 1;
    boot.w_valid = 1;
    boot.b_ready = 1;
    for (int i = 0; i < 16; i++) begin
      #1;
      if (rsp.b_valid) begin
        if (rsp.b.resp != 0) $fatal(1, "install at %h failed", address);
        tick();
        boot = '0;
        return;
      end
      if (rsp.aw_ready) begin
        tick();
        boot.aw_valid = 0;
      end else if (rsp.w_ready) begin
        tick();
        boot.w_valid = 0;
      end else tick();
    end
    $fatal(1, "install at %h did not complete", address);
  endtask

  `define GPR core.issue_stage_i.i_issue_read_operands.gen_asic_regfile.i_ariane_regfile
  `define STORES core.ex_stage_i.lsu_i.i_store_unit.store_buffer_i
  `define HEAD `STORES.speculative_queue_q[`STORES.speculative_read_pointer_q]
  `define COMMIT core.commit_instr_id_commit[0]

  logic retired, storing, loading, writing, finish_frame, finished = 0;
  logic read_pending = 0, branch_pending = 0, forward_run;
  logic [63:0] order = 0, branch_pc, target, next_pc, load_addr;
  logic [31:0] count;
  logic [63:0] captured;
  logic captured_tag, captured_forward, captured_valid = 0, captured_device = 0;
  logic [2:0] size;
  // Force forwarding between device accesses. The ordered bus requires
  // outstanding writes to drain before it grants any device operation.
  assign slot = !running || !forward_run || finished || fabric.sram_drain;

  function automatic logic [7:0] lanes(addr_t address, logic [2:0] log_bytes);
    return (8'hff >> (8 - (1 << log_bytes))) << address[2:0];
  endfunction

  function automatic data_t payload(data_t data, addr_t address, logic [2:0] log_bytes);
    return (data >> (8 * address[2:0])) & ('1 >> (64 - (8 << log_bytes)));
  endfunction

  int probe_fault = -1, delivery_fault = -1;
  effect_t effects[1][2];
  effect_t load_effect;

  assign retired = running && !finished && core.commit_ack[0];
  assign storing = retired && `STORES.commit_i;
  assign loading = retired && `COMMIT.fu == ariane_pkg::LOAD;
  assign writing = `GPR.vos_gpr_probe.written[0];
  assign finish_frame = storing && 64'(`HEAD.address) == tohost;
  assign next_pc = `COMMIT.fu == ariane_pkg::CTRL_FLOW ? target : `COMMIT.pc + 4;
  always_comb begin
    count = 0;
    effects[0][0] = '0;
    effects[0][1] = '0;
    if (loading) begin
      effects[0][0] = load_effect;
      count = 1;
    end
    if (storing) begin
      effects[0][0] = '{kind: MemoryWrite, address: 64'(`HEAD.address), address_digits: 16,
                         byte_width: 7'd1 << `HEAD.data_size, tag: `HEAD.cap_tag,
                         value: (8*MaxMemoryBytes)'(payload(`HEAD.data, 64'(`HEAD.address), `HEAD.data_size)),
                         default: '0};
      count = 1;
    end
    if (writing) begin
      effects[0][count[0]] = `GPR.vos_gpr_probe.effect[0];
      if (loading && order == 64'(probe_fault))
        effects[0][count[0]].tag = !`GPR.vos_gpr_probe.effect[0].tag;
      count = count + 1;
    end
  end
  vos_rvfi_frame_v2 #(.MaxEffects(2)) writer (
    .clk_i(clk), .rst_ni(running), .finish_i(finish_frame), .valid_i(retired),
    .trap_i(1'b0), .order_i(order), .pc_i(`COMMIT.pc), .next_pc_i(next_pc),
    .insn_i(`COMMIT.ex.tval[31:0]), .effect_count_i(count), .effects_i(effects));

  initial begin
    int fd;
    addr_t address;
    data_t data;
    logic observe, change, committed, stop_frame;
    logic [4:0] rd;
    capw_t readback;
    logic [63:0] pc;
    boot = '0;
    forward_run = $test$plusargs("forward");
    void'($value$plusargs("probe=%d", probe_fault));
    void'($value$plusargs("delivery=%d", delivery_fault));
    if (Cfg.NrCommitPorts != 1 || Cfg.RVFI_DII || Cfg.RVC || Cfg.FpgaEn)
      $fatal(1, "wrong scalar configuration");
    fd = $fopen("image.txt", "r");
    if (fd == 0 || $fscanf(fd, "%h %h", entry, tohost) != 2) $fatal(1, "bad ELF header");
    if (tohost[2:0] != 0 || tohost < Base || tohost >= Base + 64'(Rows)*32)
      $fatal(1, "invalid exit address");
    exit_row = RowBits'((tohost - Base) >> 5);
    tick();
    reset = 0;
    while ($fscanf(fd, "%h %h", address, data) == 2)
      install(address, data);
    $fclose(fd);
    if (!empty) $fatal(1, "loader did not drain");
    if (`GPR.mem !== { {28{NullCap}}, RootUnsealCap, RootSealCap, RootDataCap, NullCap } ||
        core.issue_stage_i.i_issue_read_operands.pcc_q !== RootCodeCap ||
        core.csr_regfile_i.mtvec_q !== RootCodeCap || core.csr_regfile_i.mepc_q !== RootCodeCap)
      $fatal(1, "invalid reset grants");
    running = 1;
    for (int cycle = 0; cycle < 5000; cycle++) begin
      #1;
      if (core.ex_commit.valid) $fatal(1, "trap pc %h cause %h tval %h",
        `COMMIT.pc, core.ex_commit.cause, core.ex_commit.tval);
      if (core.i_frontend.replay) $display("REPLAY %h", core.i_frontend.replay_addr);
      if (req.ar_valid && rsp.ar_ready) begin
        addr = req.ar.addr;
        size = req.ar.size;
        if ((req.ar.prot[2] && (req.ar.id != 1 || req.ar.size != 2)) ||
            (!req.ar.prot[2] && (req.ar.id != 2 || req.ar.size > 3)))
          $fatal(1, "incorrect read type");
      end
      if (req.aw_valid && rsp.aw_ready) begin
        addr = req.aw.addr;
        size = req.aw.size;
        if (req.aw.id != 3 || req.aw.size > 3) $fatal(1, "incorrect write type");
      end
      if (req.w_valid && rsp.w_ready) begin
        if (!req.w.last || req.w.strb != lanes(addr, size)) $fatal(1, "invalid scalar write");
        $display("W %h %0d %b %h", addr, 1 << size, req.w.user, payload(req.w.data, addr, size));
      end
      if (accepted || bitmap) begin
        if (!accepted || !bitmap || !empty || size != 3 || fabric.devices.revocation_error ||
            fabric.devices.sidecar.req_offset_i != addr - VosApertures[VosApRevocation].base ||
            fabric.devices.req_addr_i != addr || fabric.uart_valid_o || fabric.block_valid_o)
          $fatal(1, "unexpected or unordered mapped access");
        if (fabric.devices.sidecar.req_write_i)
          $display("M W %h %h", addr, fabric.devices.sidecar.req_data_i);
        else begin
          if (captured_valid || read_pending) $fatal(1, "overlapping device samples");
          captured_device = 1;
          captured_valid = 1;
          captured = fabric.devices.sidecar.rsp_data_o;
          captured_tag = 0;
          captured_forward = 0;
          load_addr = addr;
          $display("M R %h %h", addr, captured);
        end
      end
      if (fabric.sram.data_rvalid_o && fabric.sram.data_rid_o == 2) begin
        if (captured_valid || read_pending) $fatal(1, "overlapping load samples");
        captured_valid = 1;
        captured_device = 0;
        captured = fabric.sram.raw_data_o;
        captured_tag = fabric.sram.raw_tag_o;
        captured_forward = fabric.sram.forwarded_o;
        load_addr = addr;
      end
      if (rsp.r_valid && req.r_ready) begin
        if (rsp.r.resp != 0 || !rsp.r.last) $fatal(1, "read refused %h", addr);
        if (rsp.r.id == 2) begin
          if (!captured_valid || load_addr != addr || rsp.r.data != captured ||
              (captured_device ? (rsp.r.user || forwarded) :
                {captured, captured_tag, captured_forward} !== {raw, raw_tag, forwarded}))
            $fatal(1, "missing or mismatched data sample");
          captured_valid = 0;
          read_pending = 1;
          load_effect = '{kind: MemoryRead, address: addr, address_digits: 16,
                          byte_width: 7'd1 << size, tag: captured_tag,
                          value: (8*MaxMemoryBytes)'(payload(captured, addr, size)), default: '0};
        end else if (rsp.r.id == 1)
          $display("F %h %h", addr, addr[2] ? rsp.r.data[63:32] : rsp.r.data[31:0]);
        else $fatal(1, "unknown response");
      end
      if (rsp.b_valid && req.b_ready) begin
        if (rsp.b.resp != 0 || rsp.b.id != 3) $fatal(1, "write refused %h", addr);
        $display("B %h", addr);
        if (addr == tohost) begin
          if (!finished || read_pending || captured_valid) $fatal(1, "incomplete exit");
          drain = 1;
          tick();
          for (int pending = 0; pending < Depth && !drained; pending++) begin
            if (!issued || req.aw_valid || req.w_valid)
              $fatal(1, "invalid post-exit drain");
            tick();
          end
          if (!drained || !empty || fabric.sram.memory_q[exit_row][tohost[4:3]] != 1 ||
              fabric.sram.tags_q[exit_row][tohost[4:3]]) $fatal(1, "incorrect drained HTIF value");
          $display("EXIT %h", addr);
          $finish;
          break;
        end
      end
      if (core.resolved_branch.valid && !finished) begin
        if (branch_pending) $fatal(1, "overlapping branch resolutions");
        branch_pc = core.resolved_branch.pc;
        target = cap_addr_bits(core.resolved_branch.target_address);
        branch_pending = 1;
      end
      if (retired && `COMMIT.fu == ariane_pkg::CTRL_FLOW) begin
        if (!branch_pending || branch_pc != `COMMIT.pc) $fatal(1, "branch identity");
        branch_pending = 0;
      end
      if (storing && (!`HEAD.valid || `HEAD.data_size > 3 ||
                       `HEAD.be != lanes(64'(`HEAD.address), `HEAD.data_size)))
        $fatal(1, "invalid committed store");
      if (writing && !retired) $fatal(1, "unowned register write");
      if (loading && (!read_pending || !writing))
        $fatal(1, "missing load response or destination");
      committed = retired;
      pc = `COMMIT.pc;
      observe = loading;
      rd = `COMMIT.ex.tval[11:7];
      change = loading && order == 64'(delivery_fault);
      stop_frame = finish_frame;
      if (change) force core.wdata_commit_id[0][Cfg.REGLEN-1] = 1'b1;
      tick();
      if (change) release core.wdata_commit_id[0][Cfg.REGLEN-1];
      if (observe) begin
        read_pending = 0;
        readback = cap_reg_to_cap_mem(`GPR.mem[rd]);
        $display("L %0d %h %0d %h %b%h %0d %h", order, pc,
                 captured_device ? 2 : int'(captured_forward), load_addr,
                 captured_tag, load_effect.value[63:0], rd, readback);
      end
      if (committed) order++;
      if (stop_frame) finished = 1;
      if (cycle == 4999) $fatal(1, "no exit");
    end
  end
  `undef COMMIT
  `undef HEAD
  `undef STORES
  `undef GPR
endmodule
