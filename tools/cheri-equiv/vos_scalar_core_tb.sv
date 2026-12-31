// SPDX-License-Identifier: Apache-2.0
// [First capability comparison](../../docs/assurance/rtl-cosimulation-harness.md#first-capability-comparison)
// Live runs use canonical fetch. The separate scan mode drives the frontend
// response registers with the core in reset and never retires instructions.
`include "axi/typedef.svh"
module vos_scalar_core_tb #(
  parameter int unsigned BlockBytes = 8, BlockCount = 1,
  parameter int unsigned ReadSteps = 1, WriteSteps = 1, FlushSteps = 1,
  parameter int unsigned RotHart = 65536, WatchdogEarly = 1, WatchdogLate = 2
);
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
  // The compiled client adds a 16 KiB stack to the data image.
  localparam int Rows = 2048;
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
  logic fence_run, starve, ignore_fifo, short_pad;
  int unsigned fence_age, release_age;
  logic deny, early, access_faults, late, nested, fail_stop, rot_fail_stop;
  logic rot_clk = 0, rot_reset = 1, bite;
  logic rot_valid = 0, rot_authorized = 0, rot_write = 0;
  logic rot_ready, rot_reply, rot_error, rot_route, rot_arm, rot_pet;
  addr_t rot_addr = 0;
  data_t rot_data, rot_challenge, rot_ticks;
  logic timer_run, timer_access, timer_irq, interrupt, wake_run;
  logic response_run, response_valid, response_open, pending_response;
  int unsigned response_phase;
  logic fault_run, drop_pending, read_valid, error_valid, error_open, error_held;
  int unsigned fault_delay, fault_age;
  localparam addr_t TimerCompare = VosApertures[VosApClint].base + 64'h4000;
  localparam addr_t TimerCounter = VosApertures[VosApClint].base + 64'hbff8;
  localparam int TimerDivider = 16;
  localparam addr_t BitmapBase = VosApertures[VosApRevocation].base;
  localparam addr_t BitmapEnd = BitmapBase + VosApertures[VosApRevocation].size;
  localparam addr_t UartBase = VosApertures[VosApUart].base;
  localparam addr_t BlockBase = VosApertures[VosApBlkdev].base;
  localparam int DtbWords = 32'((VosApertures[VosApBootRom].base - VosDtbAddress) >> 3);
  logic [DtbWords-1:0][63:0] rom;
  logic [BlockBytes*8-1:0] block_store[BlockCount], block_data, block_read;
  logic [63:0] block_number, rom_addr;
  logic [1:0] block_command;
  logic backend_commit, rom_read, rom_hit, uart, block_port, devices;

  function automatic logic aperture(input addr_t address, input int index);
    return address >= VosApertures[index].base &&
           address < VosApertures[index].base + VosApertures[index].size;
  endfunction

  function automatic logic mapped(input addr_t address);
    return (address >= BitmapBase && address < BitmapEnd) ||
           aperture(address, VosApUart) || aperture(address, VosApBlkdev) ||
           address inside {TimerCompare, TimerCounter};
  endfunction

  cva6 #(.CVA6Cfg(Cfg), .noc_req_t(bus_req_t), .noc_resp_t(bus_resp_t)) core (
    .clk_i(clk), .rst_ni(running),
    .fail_stop_o(fail_stop),
    .store_fifo_empty_i(empty || ignore_fifo),
    .boot_addr_i(set_cap_addr_checked(RootCodeCap, entry)), .hart_id_i('0),
    .irq_i('0), .ipi_i('0), .time_irq_i(timer_irq), .debug_req_i('0),
    .rvfi_probes_o(), .cvxif_req_o(), .cvxif_resp_i('0),
    .noc_req_o(from_core), .noc_resp_i(rsp));

  assign req = running ? from_core : boot;
  assign rsp.b.user = '0;
  vos_scalar_soc_top #(.Base(Base), .Rows(Rows), .Depth(Depth),
    .RotHart(RotHart), .WatchdogEarly(WatchdogEarly), .WatchdogLate(WatchdogLate),
    .BlockBytes(BlockBytes), .BlockCount(BlockCount), .TimerDivider(TimerDivider), .ReadSteps(ReadSteps),
    .WriteSteps(WriteSteps), .FlushSteps(FlushSteps)) soc (
    .clk_i(clk), .reset_i(reset), .slot_i(slot), .fail_stop_i(fail_stop), .rot_fail_stop_o(rot_fail_stop),
    .rot_clk_i(rot_clk), .rot_reset_i(rot_reset), .rot_bite_o(bite),
    .rot_req_valid_i(rot_valid), .rot_req_ready_o(rot_ready), .rot_req_hart_i(16'(RotHart)),
    .rot_req_addr_i(rot_addr), .rot_req_data_i('0), .rot_req_bytes_i(5'd8), .rot_req_strb_i('1),
    .rot_req_authorized_i(rot_authorized), .rot_req_ordinary_i(1'b1), .rot_req_write_i(rot_write),
    .rot_req_fetch_i(1'b0), .rot_req_tag_i(1'b0), .rot_rsp_ready_i(1'b1),
    .rot_rsp_valid_o(rot_reply), .rot_rsp_error_o(rot_error), .rot_rsp_data_o(rot_data),
    .rot_route_o(rot_route), .rot_arm_o(rot_arm), .rot_pet_o(rot_pet),
    .rot_entropy_valid_i(1'b1), .rot_entropy_i(64'd123), .rot_challenge_o(rot_challenge), .rot_ticks_o(rot_ticks),
    .drain_i(drain), .drained_o(drained), .wbuffer_empty_o(empty),
    .aw_valid_i(req.aw_valid), .aw_ready_o(rsp.aw_ready), .aw_addr_i(req.aw.addr),
    .aw_id_i(req.aw.id), .aw_size_i(req.aw.size), .aw_len_i(req.aw.len), .aw_burst_i(req.aw.burst),
    .aw_prot_i(req.aw.prot), .aw_user_i(req.aw.user), .aw_lock_i(req.aw.lock), .aw_atop_i(req.aw.atop),
    .aw_authorized_i((!deny || !mapped(req.aw.addr)) && !(running && late)), .aw_ordinary_i(1'b1),
    .w_valid_i(req.w_valid), .w_ready_o(rsp.w_ready), .w_data_i(req.w.data), .w_strb_i(req.w.strb),
    .w_user_i(req.w.user), .w_last_i(req.w.last),
    .b_valid_o(response_valid), .b_ready_i(req.b_ready && response_open),
    .b_id_o(rsp.b.id), .b_resp_o(rsp.b.resp),
    .ar_valid_i(req.ar_valid), .ar_ready_o(rsp.ar_ready), .ar_addr_i(req.ar.addr),
    .ar_id_i(req.ar.id), .ar_size_i(req.ar.size), .ar_len_i(req.ar.len), .ar_burst_i(req.ar.burst),
    .ar_prot_i(req.ar.prot), .ar_user_i(req.ar.user), .ar_lock_i(req.ar.lock),
    .ar_authorized_i(1'b1), .ar_ordinary_i(1'b1), .ar_strip_i(1'b0),
    .r_valid_o(read_valid), .r_ready_i(req.r_ready && error_open), .r_id_o(rsp.r.id), .r_resp_o(rsp.r.resp),
    .r_last_o(rsp.r.last), .r_user_o(rsp.r.user), .r_data_o(rsp.r.data),
    .dtb_read_o(rom_read), .dtb_addr_o(rom_addr), .dtb_hit_o(rom_hit), .dtb_rom_i(rom),
    .route_uart_o(), .route_block_o(), .route_revocation_o(), .uart_valid_o(uart),
    .block_valid_o(block_port), .revocation_valid_o(bitmap), .memory_grant_o(), .device_accept_o(accepted),
    .timer_access_o(timer_access), .time_irq_o(timer_irq),
    .raw_data_o(raw), .raw_tag_o(raw_tag), .forwarded_o(forwarded), .issue_o(issued), .issue_row_o(),
    .issue_be_o(), .issue_data_o(), .issue_tags_o(),
    .rx_valid_i(1'b0), .rx_data_i('0), .rx_ready_o(), .tx_valid_o(tx), .tx_data_o(tx_byte),
    .tx_ready_i(1'b1), .step_i(running && !accepted), .backend_error_i(1'b0), .backend_read_i(block_read),
    .backend_request_o(), .backend_commit_o(backend_commit), .backend_tear_o(), .backend_command_o(block_command),
    .backend_block_o(block_number), .backend_payload_o(block_data));

  assign block_read = block_store[int'(block_number)];

  task automatic tick;
    #1; clk = 1; #1; clk = 0; #1;
  endtask

  task automatic rot_tick;
    #1; rot_clk = 1; #1; rot_clk = 0; #1;
  endtask

  // [Register protocol](../../docs/hardware/platform-device-contracts.md#watchdog-register-port)
  // Drive management requests independently of the stopped scalar pipeline.
  task automatic check_watchdog(input addr_t offset, input logic grant, input logic arm, input data_t expected);
    rot_valid = 1;
    rot_authorized = grant;
    rot_write = arm;
    rot_addr = VosApertures[VosApWatchdog].base + offset;
    #1;
    if (!rot_ready || !rot_route || rot_arm != (grant && arm) || rot_pet)
      $fatal(1, "bad management request at scalar stop");
    rot_tick();
    rot_valid = 0;
    if (!rot_reply || rot_error != !grant || rot_data != expected)
      $fatal(1, "bad watchdog reply at scalar stop");
  endtask

  task automatic install(input addr_t address, input data_t data, input logic tagged_word);
    boot.w.user = tagged_word;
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

  // [Live scalar loader](../../docs/hardware/fpga-bring-up.md#live-scalar-loader)
  // No clocks run while the host checks the sealed physical snapshot.
  task automatic seal(input int epoch, output logic released);
    int snapshot, requested;
    if (running || boot != '0 || !empty) $fatal(1, "open loader during readback");
    snapshot = $fopen("readback.txt", "w");
    if (snapshot == 0) $fatal(1, "missing readback file");
    $fdisplay(snapshot, "%0d %h %b %b %h %h", epoch, `VOS_CONFIG_SHA,
              !core.rst_ni, boot.aw_valid || boot.w_valid, cap_addr_bits(core.boot_addr_i), Base);
    for (int i = 0; i < Rows; i++)
      $fdisplay(snapshot, "%h %h", soc.bus.sram.tags_q[i], soc.bus.sram.memory_q[i]);
    $fclose(snapshot);
    $display("SEALED %0d", epoch);
    $fflush();
    if ($fscanf(32'h80000000, "%d", requested) != 1) $fatal(1, "missing release request");
    if ($test$plusargs("reset_after")) begin
      reset = 1;
      tick();
    end
    released = !reset && !running && boot == '0 && requested == epoch;
    if (!released) $display("HELD %0d", epoch);
  endtask

  `define GPR core.issue_stage_i.i_issue_read_operands.gen_asic_regfile.i_ariane_regfile
  `define STORES core.ex_stage_i.lsu_i.i_store_unit.store_buffer_i
  `define HEAD `STORES.speculative_queue_q[`STORES.speculative_read_pointer_q]
  `define COMMIT core.commit_instr_id_commit[0]
  `define FRONT core.i_frontend
  `define SB core.issue_stage_i.i_scoreboard
  `define CSR core.csr_regfile_i

  // Count bus edges independently, including the reset loader. The
  // observation is taken when the hart writes the counter through AXI.
  logic [63:0] elapsed;
  logic [63:0] counter_base, deadline;
  logic armed;
  always_ff @(posedge clk) begin
    if (reset) begin
      elapsed <= 0;
      counter_base <= 0;
      armed <= 0;
      deadline <= 0;
    end else begin
      elapsed <= elapsed + 1;
      if (timer_irq != (armed && (elapsed / 64'(TimerDivider) - counter_base >= deadline)))
        $fatal(1, "timer pulse disagrees with elapsed bus clocks");
      if (timer_irq) armed <= 0;
      if (timer_access && soc.bus.write_q) begin
        if (addr == TimerCounter)
          counter_base <= (elapsed + 1) / 64'(TimerDivider) - soc.bus.data_q;
        else begin
          deadline <= soc.bus.data_q;
          armed <= 1;
        end
      end
    end
  end

  localparam logic [63:0] ScanPc = 64'h0000_0001_0000_0000;
  logic [31:0] scan_word;
  int scanned = 0;

  task automatic expect_prediction(input logic taken, input int displacement);
    logic [63:0] destination;
    destination = taken ? ScanPc + 64'(displacement) : '0;
    #1;
    if (!`FRONT.instruction_valid[0] || `FRONT.addr[0] != ScanPc || `FRONT.instr[0] != scan_word)
      $fatal(1, "frontend stimulus failed at %h", scan_word);
    if (`FRONT.bp_valid !== taken || `FRONT.predict_address !== destination)
      $fatal(1, "static prediction mismatch %h expected %b %h actual %b %h",
             scan_word, taken, destination, `FRONT.bp_valid, `FRONT.predict_address);
    scanned++;
  endtask

  task automatic scan_predictions;
    force `FRONT.icache_valid_q = 1'b1;
    force `FRONT.icache_vaddr_q = ScanPc;
    force `FRONT.icache_data_q = scan_word;
    if ($test$plusargs("history")) begin
      force `FRONT.bht_prediction_shifted[0].valid = 1'b1;
      force `FRONT.bht_prediction_shifted[0].taken = 1'b1;
    end
    for (int f = 0; f < 8; f++) begin
      if (f == 2 || f == 3) continue;
      for (int d = -4096; d < 4096; d += 2) begin
        scan_word = {d[12], d[10:5], d[5:1], d[10:6], f[2:0], d[4:1], d[11], 7'h63};
        expect_prediction(d < 0, d);
      end
    end
    for (int d = -1048576; d < 1048576; d += 2) begin
      scan_word = {d[20], d[10:1], d[11], d[19:12], d[5:1], 7'h6f};
      expect_prediction(1, d);
    end
    for (int rd = 0; rd < 32; rd++) begin
      for (int rs = 0; rs < 32; rs++) begin
        scan_word = {12'b0, rs[4:0], 3'b0, rd[4:0], 7'h67};
        expect_prediction(0, 0);
      end
    end
    $display("SCANNED %0d", scanned);
  endtask

  logic retired, storing, loading, writing, finish_frame, finished = 0;
  logic client_run, omit_byte, change_byte, first_byte;
  logic read_pending = 0, branch_pending = 0, forward_run, prediction_run;
  logic [63:0] order = 0, branch_pc, target, next_pc, load_addr;
  logic [31:0] count;
  logic [63:0] captured;
  logic captured_tag, captured_forward, captured_valid = 0;
  int captured_device = 0;
  logic [2:0] size;
  logic scheduled;
  int unsigned stamp, grant_phase;
  localparam int GrantPeriod = 64;
  // Hold the physical reply at the slave and the store at the retirement
  // head. The timer pulse and the pending CSR remain visible to the core.
  assign response_open = error_open && (!response_run || !(timer_irq || pending_response) ||
                         stamp % GrantPeriod == response_phase);
  assign rsp.b_valid = response_valid && response_open;
  assign rsp.r_valid = read_valid && error_open;
  // Only backpressure failing replies. The comparator keeps ticking
  // independently and the slave must preserve the offered transaction.
  assign error_valid = (response_valid && rsp.b.resp[1]) || (read_valid && rsp.r.resp[1]);
  assign error_open = !fault_run || !error_valid ||
                      ((timer_irq || `CSR.mip_q[7]) && fault_age == fault_delay);
  always_ff @(posedge clk) begin
    if (!running || !error_valid || error_open) fault_age <= 0;
    else if (timer_irq || `CSR.mip_q[7]) fault_age <= fault_age + 1;
  end
  always_ff @(posedge clk) begin
    if (!running || (rsp.b_valid && req.b_ready)) pending_response <= 0;
    else if (response_run && timer_irq) pending_response <= 1;
  end
  // Force forwarding between device accesses. The ordered bus requires
  // outstanding writes to drain before it grants any device operation.
  assign slot = !running || (scheduled ? stamp % GrantPeriod == grant_phase :
                             !forward_run || finished || soc.bus.sram_drain ||
                             (core.fence_head && !starve && fence_age >= release_age) ||
                             (starve && core.stopped));

  always_ff @(posedge clk) begin
    if (!running || !core.fence_head || retired) fence_age <= 0;
    else fence_age <= fence_age + 1;
  end

  // Sample at the edge where the SRAM sees each access. A load sees
  // pending bytes even when their codeword is issued on that same edge.
  always_ff @(posedge clk) begin
    if (!running) stamp <= 0;
    else begin
      stamp <= stamp + 1;
      if (scheduled) begin
        if (soc.bus.sram.finish_load && soc.bus.sram.id_q == 2)
          $display("S %0d R %h", stamp, soc.bus.sram.addr);
        if (issued)
          $display("S %0d I %h %h %h %h", stamp, Base + (64'(soc.bus.issue_row_o) << 5),
                   soc.bus.issue_be_o, soc.bus.issue_tags_o, soc.bus.issue_data_o);
        if (soc.bus.sram.store)
          $display("S %0d W %h", stamp, soc.bus.sram.addr);
        if (accepted)
          $display("S %0d M %h", stamp, soc.bus.devices.req_addr_i);
      end
    end
  end

  function automatic logic [7:0] lanes(addr_t address, logic [2:0] log_bytes);
    return (8'hff >> (8 - (1 << log_bytes))) << address[2:0];
  endfunction

  function automatic data_t payload(data_t data, addr_t address, logic [2:0] log_bytes);
    return (data >> (8 * address[2:0])) & ('1 >> (64 - (8 << log_bytes)));
  endfunction

  int probe_fault = -1, delivery_fault = -1;
  effect_t effects[1][16];
  effect_t load_effect;
  logic trapping, trap_run, vector_pending = 0;
  logic [63:0] vector_pc;
  logic [31:0] issued_word[Cfg.NR_SB_ENTRIES];
  logic [63:0] issued_pc[Cfg.NR_SB_ENTRIES];
  localparam logic [63:0] StatusFields = 64'h8000_0020_0001_8688;

  function automatic effect_t csr_write(logic [11:0] number, logic [63:0] value);
    return '{kind: CsrWrite, index: number, value: (8*MaxMemoryBytes)'(value), default: '0};
  endfunction

  function automatic effect_t special_write(logic [11:0] number, logic [Cfg.REGLEN-1:0] cap);
    capw_t bits;
    bits = cap_reg_to_cap_mem(cap);
    return '{kind: SpecialWrite, index: number, tag: bits[64],
             value: (8*MaxMemoryBytes)'(bits[63:0]), default: '0};
  endfunction

  // The decoder already clears tval on ECALL. Sample the word at the
  // decoder input, through stalls, and bind it to the allocated entry.
  logic [31:0] decoded_word;
  addr_t decoded_pc;
  always_ff @(posedge clk)
    if (running && core.id_stage_i.fetch_entry_valid_i[0] && core.id_stage_i.fetch_entry_ready_o[0]) begin
      decoded_word <= core.id_stage_i.instruction_deco[0];
      decoded_pc <= core.id_stage_i.fetch_entry_i[0].address;
    end
  always_ff @(posedge clk)
    if (running && `SB.decoded_instr_valid_i[0] && `SB.decoded_instr_ack_o[0] &&
        !`SB.flush_unissued_instr_i) begin
      if (decoded_pc != `SB.decoded_instr_i[0].pc) $fatal(1, "decode PC changed before allocation");
      issued_word[`SB.issue_pointer_q] <= decoded_word;
      issued_pc[`SB.issue_pointer_q] <= `SB.decoded_instr_i[0].pc;
    end

  assign retired = running && !finished && core.commit_ack[0];
  assign trapping = running && !finished && core.ex_commit.valid;
  assign interrupt = trapping && core.ex_commit.cause[63];
  assign storing = retired && `STORES.commit_i;
  assign loading = retired && `COMMIT.fu == ariane_pkg::LOAD;
  assign writing = `GPR.vos_gpr_probe.written[0];
  // [Terminal writes](../../docs/assurance/rtl-cosimulation-harness.md#52-compiled-client-and-terminal-writes)
  // precede the success word on the same port.
  function automatic logic terminal(input data_t word);
    return client_run && word[63:8] == 56'h0101_0000_0000_00;
  endfunction
  assign finish_frame = storing && 64'(`HEAD.address) == tohost && !terminal(`HEAD.data);
  assign next_pc = trapping ? cap_addr_bits(core.trap_vector_base_commit_pcgen) :
                   core.eret ? cap_addr_bits(core.epc_commit_pcgen) :
                   `COMMIT.fu == ariane_pkg::CTRL_FLOW ? target : `COMMIT.pc + 4;
  always_comb begin
    count = 0;
    for (int i = 0; i < 16; i++) effects[0][i] = '0;
    for (int i = 1; i < 32; i++) begin
      if (`GPR.clear_mask_i[i]) begin
        effects[0][count[3:0]] = '{kind: RegisterWrite, index: 12'(i), default: '0};
        count = count + 1;
      end
    end
    if (loading) begin
      effects[0][0] = load_effect;
      count = 1;
    end
    if (storing) begin
      if (timer_irq || pending_response) begin
        effects[0][0] = csr_write(12'h344, `CSR.mip_d);
        count = 1;
      end
      effects[0][count[3:0]] = '{kind: MemoryWrite, address: 64'(`HEAD.address), address_digits: 16,
                         byte_width: 7'd1 << `HEAD.data_size, tag: `HEAD.cap_tag,
                         value: (8*MaxMemoryBytes)'(payload(`HEAD.data, 64'(`HEAD.address), `HEAD.data_size)),
                         default: '0};
      count = count + 1;
    end
    // The comparator can fire while the same wait instruction is
    // outstanding. Its pending bit is visible at that retirement.
    if (wake_run && retired && `COMMIT.op == ariane_pkg::WFI) begin
      effects[0][0] = csr_write(12'h344, `CSR.mip_q);
      count = 1;
    end
    if (writing) begin
      effects[0][count[3:0]] = `GPR.vos_gpr_probe.effect[0];
      if (loading && order == 64'(probe_fault))
        effects[0][count[3:0]].tag = !`GPR.vos_gpr_probe.effect[0].tag;
      count = count + 1;
    end
    if (trapping) begin
      if (interrupt) effects[0][0] = csr_write(12'h344, `CSR.mip_d);
      effects[0][int'(interrupt)] = special_write(31, `CSR.mepc_d);
      effects[0][1+int'(interrupt)] = csr_write(12'h300, `CSR.mstatus_d & StatusFields);
      effects[0][2+int'(interrupt)] = csr_write(12'h342, `CSR.mcause_d);
      effects[0][3+int'(interrupt)] = csr_write(12'h343, `CSR.mtval_d);
      effects[0][4+int'(interrupt)] = csr_write(12'h341, cap_addr_bits(`CSR.mepc_d));
      effects[0][5+int'(interrupt)] = '{kind: Trap, value: (8*MaxMemoryBytes)'(core.ex_commit.cause), default: '0};
      count = 6 + int'(interrupt);
    end else if (retired && core.eret) begin
      effects[0][0] = csr_write(12'h300, `CSR.mstatus_d & StatusFields);
      count = 1;
    end else if (retired && core.csr_op_commit_csr inside
                 {ariane_pkg::CSR_WRITE, ariane_pkg::CSR_SET, ariane_pkg::CSR_CLEAR}) begin
      // A CSpecialRW returns the old value before publishing its new one.
      if (core.csr_addr_ex_csr inside {12'h03c, 12'h03d, 12'h03f}) begin
        case (core.csr_addr_ex_csr)
          12'h03c: effects[0][count[3:0]] = special_write(28, `CSR.mtvec_d);
          12'h03d: effects[0][count[3:0]] = special_write(29, `CSR.mtdc_d);
          default: effects[0][count[3:0]] = special_write(31, `CSR.mepc_d);
        endcase
        count = count + 1;
      end else if (core.csr_addr_ex_csr inside {12'h300, 12'h301, 12'h304, 12'h340, 12'h342, 12'h343, 12'h344}) begin
        case (core.csr_addr_ex_csr)
          12'h300: effects[0][count[3:0]] = csr_write(12'h300, `CSR.mstatus_d & StatusFields);
          12'h301: effects[0][count[3:0]] = csr_write(12'h301, `CSR.IsaCode);
          12'h304: effects[0][count[3:0]] = csr_write(12'h304, `CSR.mie_d);
          12'h340: effects[0][count[3:0]] = csr_write(12'h340, ariane_pkg::reg_to_x(`CSR.mscratch_d));
          12'h342: effects[0][count[3:0]] = csr_write(12'h342, `CSR.mcause_d);
          12'h343: effects[0][count[3:0]] = csr_write(12'h343, `CSR.mtval_d);
          default: effects[0][count[3:0]] = csr_write(12'h344, `CSR.mip_d);
        endcase
        count = count + 1;
      end else if (core.csr_addr_ex_csr inside {12'h305, 12'h341}) begin
        // Updating the integer PC view updates its backing capability
        // before the old integer value is delivered to rd.
        if (writing) effects[0][1] = effects[0][0];
        count = count + 1;
        if (core.csr_addr_ex_csr == 12'h305) begin
          effects[0][0] = special_write(28, `CSR.mtvec_d);
          effects[0][count[3:0]] = csr_write(12'h305, cap_addr_bits(`CSR.mtvec_d));
        end else begin
          effects[0][0] = special_write(31, `CSR.mepc_d);
          effects[0][count[3:0]] = csr_write(12'h341, cap_addr_bits(`CSR.mepc_d));
        end
        count = count + 1;
      end
    end
  end
  vos_rvfi_frame_v2 #(.MaxEffects(16)) writer (
    .clk_i(clk), .rst_ni(running), .finish_i(finish_frame || fail_stop), .valid_i(retired),
    .trap_i(trapping), .order_i(order), .pc_i(`COMMIT.pc), .next_pc_i(next_pc),
    .insn_i(interrupt ? 32'b0 : trapping ? issued_word[`COMMIT.trans_id] : `COMMIT.ex.tval[31:0]),
    .effect_count_i(count), .effects_i(effects));

  // A prior fetch may still have to complete on AXI. Neither a later
  // instruction nor a second trap may become architecturally visible.
  task automatic check_stopped;
    logic [31:0][Cfg.REGLEN-1:0] regs;
    logic [Cfg.REGLEN-1:0] vec, saved, scratch;
    logic [63:0] status, cause, value;
    regs = `GPR.mem;
    vec = `CSR.mtvec_q;
    saved = `CSR.mepc_q;
    scratch = `CSR.mtdc_q;
    status = `CSR.mstatus_q;
    cause = `CSR.mcause_q;
    value = `CSR.mtval_q;
    for (int i = 0; i <= GrantPeriod; i++) begin
      if (starve && i > 0 && !slot) $fatal(1, "no slot offered after fence timeout");
      if (!fail_stop || !rot_fail_stop || core.commit_ack[0] || core.ex_commit.valid || core.eret || writing ||
          core.csr_commit_commit_ex || `STORES.req_port_i.data_gnt || `STORES.req_port_i.data_fault ||
          req.aw_valid || req.w_valid || issued || (starve ? empty : !empty) || accepted || backend_commit || tx ||
          (req.ar_valid && (!req.ar.prot[2] || i > 1)))
        $fatal(1, "core advanced on or after fail-stop");
      if (i > 0 && (!core.stopped || !core.fault_halt ||
          {regs, vec, saved, scratch, status, cause, value} !==
          {`GPR.mem, `CSR.mtvec_q, `CSR.mepc_q, `CSR.mtdc_q, `CSR.mstatus_q, `CSR.mcause_q, `CSR.mtval_q}))
        $fatal(1, "architectural state changed while stopped");
      tick();
    end
    if (req.ar_valid || req.r_ready || req.b_ready) $fatal(1, "undrained stop");
    // Advance only the RoT clock. The stop must win over simultaneous rearming.
    check_watchdog(device_registers_pkg::WATCHDOG_ARM_OFFSET, 0, 1, 0);
    if (bite || rot_ticks != 1 || rot_challenge != 0) $fatal(1, "watchdog command without grant");
    check_watchdog(device_registers_pkg::WATCHDOG_ARM_OFFSET, 1, 1, 0);
    if (bite || rot_ticks != 0 || rot_challenge != 123) $fatal(1, "premature watchdog bite");
    check_watchdog(device_registers_pkg::WATCHDOG_ARM_OFFSET, 1, 1, 0);
    if (!bite || rot_challenge != 0) $fatal(1, "scalar stop did not reach the watchdog");
    running = 0;
    tick();
    check_watchdog(device_registers_pkg::WATCHDOG_BITTEN_OFFSET, 1, 0, 1);
    if (fail_stop || !rot_fail_stop || !bite || core.stopped || core.i_fault_guard.trap_live_q)
      $fatal(1, "reset did not clear fault state");
    if (starve) begin
      if (!slot || issued || empty) $fatal(1, "core reset released the store");
      tick();
      if (issued || empty) $fatal(1, "old store escaped on the next grant");
      reset = 1;
      tick();
      if (issued || !empty || rot_fail_stop || !bite) $fatal(1, "platform reset failed to discard the store");
    end
  endtask

  initial begin : run
    int fd;
    int boot_epoch;
    logic released, first_word, tagged_word, boot_run;
    int cycle_limit;
    addr_t address;
    data_t data;
    logic observe, change, committed, stop_frame, waiting;
    logic check_registers;
    logic [31:0][Cfg.REGLEN-1:0] registers;
    logic [4:0] rd;
    capw_t readback;
    logic [63:0] pc;
    logic [Cfg.REGLEN-1:0] vector_state, saved_state, data_state, scratch_state;
    logic [63:0] status_state, cause_state, value_state, enable_state, pending_state;
    logic mapped_write, mapped_accepted, slave_refused, load_refused;
    logic timer_pending;
    logic [1:0] error_code;
    logic [63:0] error_pc;
    logic retired_store, refused_store;
    logic [RowBits-1:0] late_row;
    addr_t waiting_pc, waiting_addr, refused_addr;
    data_t waiting_data;
    boot = '0;
    devices = $test$plusargs("devices");
    client_run = $test$plusargs("client");
    omit_byte = $test$plusargs("omit_byte");
    change_byte = $test$plusargs("change_byte");
    first_byte = 1;
    cycle_limit = devices ? 1000000 : (client_run || $test$plusargs("counters")) ? 50000 : 5000;
    if (devices) begin
      fd = $fopen("devices.txt", "r");
      if (fd == 0) $fatal(1, "no device inputs");
      for (int i = 0; i < DtbWords; i++) begin
        if ($fscanf(fd, "%h", data) != 1) $fatal(1, "missing DTB word");
        rom[i] = data;
      end
      for (int i = 0; i < BlockCount; i++)
        for (int j = 0; j < BlockBytes; j += 8) begin
          if ($fscanf(fd, "%h", data) != 1) $fatal(1, "missing block word");
          block_store[i][j*8 +: 64] = data;
        end
      $fclose(fd);
    end
    deny = $test$plusargs("deny");
    late = $test$plusargs("late");
    nested = $test$plusargs("nested");
    timer_run = $test$plusargs("timer");
    wake_run = $test$plusargs("wake");
    response_run = $value$plusargs("response=%d", response_phase) != 0;
    if (response_run && (!wake_run || response_phase >= GrantPeriod))
      $fatal(1, "bad timer response phase");
    waiting = 0;
    retired_store = 0;
    refused_store = 0;
    early = $test$plusargs("early");
    access_faults = $test$plusargs("access");
    fault_run = $value$plusargs("fault_delay=%d", fault_delay) != 0;
    drop_pending = $test$plusargs("drop_pending");
    if (fault_run && (!access_faults || !timer_run || !wake_run || response_run || fault_delay >= GrantPeriod))
      $fatal(1, "bad fault response delay");
    error_held = 0;
    timer_pending = 0;
    slave_refused = 0;
    load_refused = 0;
    refused_addr = 0;
    scheduled = $value$plusargs("phase=%d", grant_phase) != 0;
    if (scheduled && grant_phase >= GrantPeriod) $fatal(1, "bad grant phase");
    mapped_write = 0;
    mapped_accepted = 0;
    forward_run = $test$plusargs("forward");
    prediction_run = $test$plusargs("prediction");
    trap_run = $test$plusargs("traps");
    fence_run = $test$plusargs("fences");
    starve = $test$plusargs("starve");
    ignore_fifo = $test$plusargs("ignore_fifo");
    short_pad = $test$plusargs("short_pad");
    release_age = 8;
    void'($value$plusargs("release_age=%d", release_age));
    if (core.i_scalar_fence.TemporalCycles != `VOS_FENCE_CYCLES)
      $fatal(1, "temporal fence hardware and timing profile disagree");
    void'($value$plusargs("probe=%d", probe_fault));
    void'($value$plusargs("delivery=%d", delivery_fault));
    if (Cfg.NrCommitPorts != 1 || Cfg.RVFI_DII || Cfg.RVC || Cfg.FpgaEn)
      $fatal(1, "wrong scalar configuration");
    if (Cfg.INSTR_PER_FETCH != 1 || Cfg.RASDepth != 0 || Cfg.BTBEntries != 0 || Cfg.BHTEntries != 0)
      $fatal(1, "unexpected fetch width or predictor storage");
    rot_tick();
    rot_reset = 0;
    if ($test$plusargs("scan")) begin
      tick();
      scan_predictions();
      $finish;
      disable run;
    end
    fd = $fopen("image.txt", "r");
    if (fd == 0 || $fscanf(fd, "%h %h", entry, tohost) != 2) $fatal(1, "bad ELF header");
    if (tohost[2:0] != 0 || tohost < Base || tohost >= Base + 64'(Rows)*32)
      $fatal(1, "invalid exit address");
    exit_row = RowBits'((tohost - Base) >> 5);
    tick();
    reset = 0;
    first_word = 1;
    while ($fscanf(fd, "%h %h", address, data) == 2) begin
      tagged_word = first_word && $test$plusargs("tag_word");
      if (first_word && $test$plusargs("change_word")) data = data ^ 64'd1;
      if (!(first_word && $test$plusargs("omit_word"))) install(address, data, tagged_word);
      first_word = 0;
    end
    $fclose(fd);
    if (!empty) $fatal(1, "loader did not drain");
    boot_run = $value$plusargs("boot_epoch=%d", boot_epoch) != 0;
    if (boot_run) begin
      if (boot_epoch <= 0 || first_word) $fatal(1, "invalid load attempt");
      seal(boot_epoch, released);
      if (!released) begin
        $finish;
        disable run;
      end
    end
    if (`GPR.mem !== { {28{NullCap}}, RootUnsealCap, RootSealCap, RootDataCap, NullCap } ||
        core.issue_stage_i.i_issue_read_operands.pcc_q !== RootCodeCap ||
        core.csr_regfile_i.mtdc_q !== NullCap ||
        core.csr_regfile_i.mtvec_q !== RootCodeCap || core.csr_regfile_i.mepc_q !== RootCodeCap)
      $fatal(1, "invalid reset grants");
    running = 1;
    for (int cycle = 0; cycle < cycle_limit; cycle++) begin
      #1;
      if (boot != '0 || req != from_core) $fatal(1, "loader active during execution");
      if (core.fence_head) begin
        if (short_pad && `COMMIT.ex.tval[31:0] == 32'h0000400f && fence_age == 1) begin
          force core.no_st_pending_commit = 1'b1;
          #1;
        end
        if (trapping || writing || `STORES.commit_i || `SB.decoded_instr_ack_o[0] ||
            (req.ar_valid && !req.ar.prot[2]))
          $fatal(1, "work passed a draining fence");
        if (retired) begin
          if (!core.no_st_pending_ex || !core.dcache_commit_wbuffer_empty || !empty)
            $fatal(1, "fence retired with outstanding stores");
          if (`COMMIT.ex.tval[31:0] == 32'h0000400f && fence_age + 1 != `VOS_FENCE_CYCLES)
            $fatal(1, "temporal fence missed its padded edge");
          $display("G %0d %h %h %0d", order, `COMMIT.pc, `COMMIT.ex.tval[31:0], fence_age + 1);
        end
      end else if (fence_age != 0) $fatal(1, "stalled fence disappeared");
      if (core.csr_regfile_i.perf_we_o || core.csr_regfile_i.perf_addr_o != 0 ||
          core.csr_regfile_i.perf_data_o != 0 || core.csr_regfile_i.mcountinhibit_o != 0)
        $fatal(1, "active counter interface");
      if (late && (issued || soc.bus.sram.store || !empty))
        $fatal(1, "rejected store reached the SRAM FIFO");
      if (late && storing) begin
        if (retired_store || !`HEAD.cap_tag || !vos_scalar_width_pkg::bufferable_store(
            64'(`HEAD.address), `HEAD.data_size))
          $fatal(1, "expected one buffered capability store");
        retired_store = 1;
        waiting_addr = 64'(`HEAD.address);
        late_row = RowBits'((waiting_addr - Base) >> 5);
        if ({soc.bus.sram.memory_q[late_row][waiting_addr[4:3]],
             soc.bus.sram.tags_q[late_row][waiting_addr[4:3]]} !== '0)
          $fatal(1, "unexpected initial store target");
      end
      if (late && soc.bus.sram.store_error_o) begin
        if (!retired_store || refused_store || `STORES.commit_status_cnt_q == 0 ||
            addr != waiting_addr || soc.bus.sram.addr != waiting_addr)
          $fatal(1, "missing buffered store at denial");
        refused_store = 1;
      end
      if (fail_stop) begin
        if (starve) begin
          if (!core.fence_expired || fence_age + 1 != `VOS_FENCE_CYCLES ||
              `COMMIT.ex.tval[31:0] != 32'h0000400f || core.memory_failure || empty)
            $fatal(1, "incorrect temporal fence timeout");
          $display("STOP FENCE %h %0d", `COMMIT.pc, fence_age + 1);
          check_stopped();
        end else if (late) begin
          if (!refused_store || !rsp.b_valid || !req.b_ready || rsp.b.id != 3 || rsp.b.resp != 2 ||
              !core.memory_failure || !core.fault_halt || `STORES.commit_status_cnt_q == 0)
            $fatal(1, "missing late store failure on response edge");
          check_stopped();
          if ({soc.bus.sram.memory_q[late_row][waiting_addr[4:3]],
               soc.bus.sram.tags_q[late_row][waiting_addr[4:3]]} !== '0)
            $fatal(1, "denied target modified");
          $display("STOP LATE %h", waiting_addr);
        end else if (nested) begin
          if (!vector_pending || `COMMIT.pc != vector_pc || !core.pending_trap.valid ||
              !core.i_fault_guard.trap_live_q || core.pending_trap.cause != riscv::ILLEGAL_INSTR ||
              core.memory_failure || core.take_trap || `CSR.mcause_q != 28)
            $fatal(1, "wrong nested trap");
          value_state = core.pending_trap.tval;
          check_stopped();
          $display("STOP NESTED %h %h", vector_pc, value_state);
        end else $fatal(1, "unexpected fail-stop");
        $finish;
        break;
      end
      if (core.ex_commit.valid && ((!trap_run && !deny) || finished || retired || writing || read_pending ||
          issued_pc[`COMMIT.trans_id] != `COMMIT.pc ||
          (`STORES.commit_i && (!mapped_write || !rsp.b_valid || !req.b_ready || !rsp.b.resp[1]))))
        $fatal(1, "trap pc %h cause %h tval %h",
        `COMMIT.pc, core.ex_commit.cause, core.ex_commit.tval);
      // The boot fixture intentionally publishes its firmware stage marker
      // before ECALL. Compare that store with its physical bus trace.
      if (trap_run && !access_faults && !timer_run && !fence_run && !boot_run &&
          ((req.ar_valid && !req.ar.prot[2]) || (req.aw_valid && req.aw.addr != tohost)))
        $fatal(1, "faulting access reached data bus");
      if (load_refused) begin
        if (retired || writing || (req.ar_valid && !req.ar.prot[2]) || req.aw_valid)
          $fatal(1, "instruction advanced after refused load");
        if (trapping) begin
          if (core.ex_commit.cause != riscv::LD_ACCESS_FAULT || core.ex_commit.tval != refused_addr)
            $fatal(1, "incorrect load access fault");
          load_refused = 0;
        end
      end
      if (vector_pending && (trapping || retired)) begin
        if (vector_pc != `COMMIT.pc) $fatal(1, "wrong trap vector");
        if (wake_run) $display("Q H %0d %0d", cycle, order);
        vector_pending = 0;
      end
      if (trapping) begin
        vector_pc = next_pc;
        vector_pending = 1;
      end
      if (core.i_frontend.replay) $display("REPLAY %h", core.i_frontend.replay_addr);
      if (prediction_run && !finished) begin
        if (`FRONT.bht_prediction_shifted[0].valid || `FRONT.btb_prediction_shifted[0].valid ||
            `FRONT.ras_predict.valid)
          $fatal(1, "dynamic prediction source active");
        if (`FRONT.instr_queue_consumed[0] && !`FRONT.flush_i &&
            (`FRONT.bp_valid || `FRONT.instr[0][6:0] inside {7'h63, 7'h67, 7'h6f}))
          $display("P %h %h %b %h", `FRONT.addr[0], `FRONT.instr[0],
                   `FRONT.bp_valid, `FRONT.predict_address);
      end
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
        if (mapped(addr) || (access_faults && addr != tohost)) begin
          if (mapped_write || !`STORES.commit_i || !`HEAD.valid ||
              64'(`HEAD.address) != addr || `STORES.commit_status_cnt_q != 0)
            $fatal(1, "device request bypassed its retirement head");
          mapped_write = 1;
          waiting_addr = addr;
          waiting_pc = `COMMIT.pc;
          waiting_data = `HEAD.data;
          if (early) begin
            force core.lsu_commit_ready_ex_commit = 1'b1;
            #1;
          end
        end
      end
      if (mapped_write && (!`STORES.commit_i || !`HEAD.valid ||
          64'(`HEAD.address) != waiting_addr || `HEAD.data != waiting_data ||
          `COMMIT.pc != waiting_pc || `STORES.commit_status_cnt_q != 0))
        $fatal(1, "pending device operation changed");
      if (response_run && (timer_irq || pending_response)) begin
        if (!mapped_write || !mapped_accepted || !response_valid || !req.b_ready ||
            !(waiting_addr inside {TimerCompare, TimerCounter}) || rsp.b.id != 3 || rsp.b.resp != 0 ||
            trapping || writing || retired != response_open || timer_irq == pending_response ||
            `CSR.mip_q != (pending_response ? 64'd128 : 64'd0) || `CSR.mip_d != 128)
          $fatal(1, "lost pending timer or advanced past an outstanding store");
      end
      if (fault_run) begin
        if (drop_pending && error_held && fault_age == 1) begin
          force `CSR.mip_d = '0;
          #1;
        end
        if ((error_held || timer_irq) && !error_valid)
          $fatal(1, "error reply missing before timer or handshake");
        if (error_valid) begin
          if (!error_held) begin
            $display("Q A %0d %0d", cycle, order);
            error_pc = `COMMIT.pc;
            error_code = mapped_write ? rsp.b.resp : rsp.r.resp;
          end
          if (retired || writing || `COMMIT.pc != error_pc || trapping != (error_open && mapped_write) ||
              response_valid != mapped_write || read_valid == mapped_write ||
              (mapped_write ? (!req.b_ready || rsp.b.id != 3 || rsp.b.resp != error_code) :
                              (!req.r_ready || rsp.r.id != 2 || rsp.r.resp != error_code ||
                               !rsp.r.last || rsp.r.data != 0 || rsp.r.user)))
            $fatal(1, "faulting access or reply changed under backpressure");
          error_held = !error_open;
        end
        if (`CSR.mip_q[7] != timer_pending || (timer_irq && timer_pending))
          $fatal(1, "timer repeated or lost during access fault");
        if (timer_irq) timer_pending = 1;
        if (interrupt) timer_pending = 0;
        if (`CSR.mip_d[7] != timer_pending) $fatal(1, "bad timer transition during access fault");
      end
      if (storing && mapped(64'(`HEAD.address))) begin
        if (!mapped_write || !mapped_accepted || !rsp.b_valid || !req.b_ready ||
            rsp.b.id != 3 || rsp.b.resp != 0 || !`STORES.req_port_i.data_gnt)
          $fatal(1, "device store retired before successful response");
        $display("D %0d %h %h", order, `COMMIT.pc, waiting_addr);
        mapped_write = 0;
        mapped_accepted = 0;
      end
      if (timer_access) begin
        if (!timer_run || !empty || !mapped_write || mapped_accepted ||
            !(waiting_addr inside {TimerCompare, TimerCounter}) ||
            (!wake_run && (waiting_addr != TimerCompare || !(waiting_data inside {64'b0, 64'hFFFFFFFFFFFFFFFF}))) ||
            soc.bus.data_q != waiting_data || !soc.bus.write_q ||
            core.trap_live == wake_run || accepted || bitmap || uart || block_port)
          $fatal(1, "invalid timer write");
        mapped_accepted = 1;
        $display("M W %h %h", waiting_addr, soc.bus.data_q);
        if (response_run) $display("Q A %0d %0d", cycle, order);
      end
      if (wake_run) begin
        if (core.wait_head) begin
          if (!waiting) $display("Q W %0d %0d", cycle, order);
          waiting = 1;
          if (retired || trapping || writing || `STORES.commit_i || `SB.decoded_instr_ack_o[0])
            $fatal(1, "work advanced during WFI");
        end else if (waiting) begin
          if (!retired || `COMMIT.ex.tval[31:0] != 32'h10500073 || `CSR.mip_q != 128)
            $fatal(1, "WFI released before pending timer");
          waiting = 0;
        end
        if (timer_irq) $display("Q E %0d %0d", cycle, order);
        if (fault_run && error_valid && error_open) $display("Q R %0d %0d", cycle, order);
        if (fault_run && trapping && !interrupt) $display("Q F %0d %0d", cycle, order);
        if (fault_run && retired && core.eret) $display("Q M %0d %0d", cycle, order);
        if (response_run && storing && 64'(`HEAD.address) inside {TimerCompare, TimerCounter})
          $display("Q R %0d %0d", cycle, order);
        if (interrupt) $display("Q T %0d %0d", cycle, order);
        if ((timer_irq || `CSR.mip_q[7]) && !core.trap_live && `SB.decoded_instr_ack_o[0] &&
            (!`SB.decoded_instr_i[0].ex.valid || `SB.decoded_instr_i[0].ex.cause != 64'h8000000000000007))
          $fatal(1, "ordinary instruction issued with timer pending");
      end
      if ((!wake_run && timer_irq != (storing && 64'(`HEAD.address) == TimerCompare && `HEAD.data == 0)) ||
          (timer_irq && `CSR.mip_d != 128) ||
          (interrupt && (core.trap_live || core.ex_commit.cause != 64'h8000000000000007 ||
                         `CSR.mip_q != 128 || `CSR.mip_d != 0)))
        $fatal(1, "timer delivery disagrees with comparator or pending state");
      if (req.w_valid && rsp.w_ready) begin
        if (!req.w.last || req.w.strb != lanes(addr, size)) $fatal(1, "invalid scalar write");
        $display("W %h %0d %b %h", addr, 1 << size, req.w.user, payload(req.w.data, addr, size));
      end
      if (tx) $display("TX %h", tx_byte);
      if (backend_commit) begin
        if (!devices || block_number >= 64'(BlockCount))
          $fatal(1, "invalid backend transfer");
        $display("K %0d %0d %h", block_command, block_number,
                 block_command == 1 ? block_read : block_data);
        if (block_command == 2) block_store[int'(block_number)] = block_data;
      end
      if (rom_read) begin
        if (!devices || !rom_hit || !empty || captured_valid || read_pending ||
            rom_addr != addr || accepted || size != 3)
          $fatal(1, "unexpected tree access");
        captured_device = 5;
        captured_valid = 1;
        captured = rom[$clog2(DtbWords)'((addr - VosDtbAddress) >> 3)];
        captured_tag = 0;
        captured_forward = 0;
        load_addr = addr;
        $display("M R %h %h", addr, captured);
      end
      if (access_faults && (accepted || bitmap || uart || block_port)) begin
        if (slave_refused || !accepted || !empty || !uart || !soc.bus.devices.uart_error ||
            bitmap || block_port || soc.bus.devices.req_addr_i != addr ||
            soc.bus.devices.req_write_i != mapped_write || size != 2)
          $fatal(1, "missing or unexpected UART refusal");
        slave_refused = 1;
      end else if (deny && accepted) begin
        if (!mapped_write || !empty || bitmap || !soc.bus.route_revocation_o ||
            uart || block_port || soc.bus.devices.req_authorized_i || slave_refused)
          $fatal(1, "denied device write reached a slave");
        slave_refused = 1;
      end else if (accepted || bitmap || uart || block_port) begin
        if (!accepted || !empty || !$onehot({bitmap, uart, block_port}) ||
            soc.bus.devices.req_addr_i != addr ||
            (bitmap && (size != 3 || soc.bus.devices.revocation_error ||
              soc.bus.devices.sidecar.req_offset_i != addr - BitmapBase)) ||
            (uart && (!devices || size != 2 || soc.bus.devices.uart_error ||
              soc.bus.devices.uart_device.req_offset_i != addr - UartBase)) ||
            (block_port && (!devices || size != 3 || soc.bus.devices.block_error ||
              soc.bus.devices.block_device.req_offset_i != addr - BlockBase)))
          $fatal(1, "unexpected or unordered mapped access");
        if (soc.bus.devices.req_write_i) begin
          if (!mapped_write || mapped_accepted || soc.bus.devices.req_data_i != waiting_data)
            $fatal(1, "unowned, repeated or changed device store");
          mapped_accepted = 1;
          $display("M W %h %h", addr, payload(soc.bus.devices.req_data_i, addr, size));
        end else begin
          if (captured_valid || read_pending) $fatal(1, "overlapping device samples");
          captured_device = bitmap ? 2 : uart ? 3 : 4;
          captured_valid = 1;
          captured = bitmap ? soc.bus.devices.sidecar.rsp_data_o :
                     uart ? (soc.bus.devices.uart_data << (8 * addr[2:0])) : soc.bus.devices.block_data;
          captured_tag = 0;
          captured_forward = 0;
          load_addr = addr;
          $display("M R %h %h", addr, payload(captured, addr, size));
        end
      end
      if (soc.bus.sram.data_rvalid_o && soc.bus.sram.data_rid_o == 2) begin
        if (captured_valid || read_pending) $fatal(1, "overlapping load samples");
        captured_valid = 1;
        captured_device = 0;
        captured = soc.bus.sram.raw_data_o;
        captured_tag = soc.bus.sram.raw_tag_o;
        captured_forward = soc.bus.sram.forwarded_o;
        load_addr = addr;
      end
      if (rsp.r_valid && req.r_ready && access_faults && rsp.r.id == 2) begin
        if (captured_valid || read_pending || load_refused || !rsp.r.last ||
            rsp.r.resp != (slave_refused ? 2 : 3) || rsp.r.data != 0 || rsp.r.user)
          $fatal(1, "incorrect refused read response");
        load_refused = 1;
        refused_addr = addr;
        slave_refused = 0;
        $display("E R %h %0d %0d", addr, 1 << size, rsp.r.resp);
      end else if (rsp.r_valid && req.r_ready) begin
        if (rsp.r.resp != 0 || !rsp.r.last) $fatal(1, "read refused %h", addr);
        if (rsp.r.id == 2) begin
          if (!captured_valid || load_addr != addr || rsp.r.data != captured ||
              (captured_device != 0 ? (rsp.r.user || forwarded) :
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
      if (rsp.b_valid && req.b_ready && mapped_write && (deny || access_faults) &&
          !(fault_run && waiting_addr inside {TimerCompare, TimerCounter})) begin
        if (rsp.b.resp != (slave_refused ? 2 : 3) || rsp.b.id != 3 || retired || mapped_accepted ||
            !trapping || core.ex_commit.cause != riscv::ST_ACCESS_FAULT ||
            core.ex_commit.tval != waiting_addr || `STORES.req_port_i.data_gnt)
          $fatal(1, "incorrect store access fault");
        if (deny) begin
          if (!slave_refused) $fatal(1, "missing fabric denial");
          tick();
          if (cap_addr_bits(`CSR.mepc_q) != waiting_pc || `CSR.mcause_q != riscv::ST_ACCESS_FAULT ||
              `CSR.mtval_q != waiting_addr || |soc.bus.devices.sidecar.bitmap_q ||
              `HEAD.valid || req.aw_valid || req.w_valid || accepted || bitmap)
            $fatal(1, "denied store was not flushed precisely");
          $display("FAULT %0d %h %h", order, waiting_pc, waiting_addr);
          $finish;
          break;
        end
        $display("E W %h %0d %0d", addr, 1 << size, rsp.b.resp);
        mapped_write = 0;
        slave_refused = 0;
      end else if (rsp.b_valid && req.b_ready) begin
        if (mapped_write) $fatal(1, "device response missed retirement");
        if (rsp.b.resp != 0 || rsp.b.id != 3) $fatal(1, "write refused %h", addr);
        $display("B %h", addr);
        if (addr == tohost && (size != 3 || soc.bus.tag_q || soc.bus.addr_q != addr))
          $fatal(1, "invalid HTIF write");
        if (addr == tohost && terminal(soc.bus.data_q)) begin
          if (!(omit_byte && first_byte))
            $display("H %h", soc.bus.data_q[7:0] ^ {7'd0, change_byte && first_byte});
          first_byte = 0;
        end else if (addr == tohost) begin
          if (soc.bus.data_q != 1) $fatal(1, "unsuccessful HTIF exit");
          if (!finished || read_pending || captured_valid) $fatal(1, "incomplete exit");
          drain = 1;
          tick();
          for (int pending = 0; pending < Depth * GrantPeriod && !drained; pending++) begin
            if (issued != slot || req.aw_valid || req.w_valid)
              $fatal(1, "invalid post-exit drain");
            tick();
          end
          if (!drained || !empty || soc.bus.sram.memory_q[exit_row][tohost[4:3]] != 1 ||
              soc.bus.sram.tags_q[exit_row][tohost[4:3]]) $fatal(1, "incorrect drained HTIF value");
          $display("EXIT %h", addr);
          $finish;
          break;
        end
      end
      if (core.resolved_branch.valid && !finished) begin
        if (branch_pending) $fatal(1, "overlapping branch resolutions");
        branch_pc = core.resolved_branch.pc;
        target = cap_addr_bits(core.resolved_branch.target_address);
        if (prediction_run)
          $display("A %h %h %b %b", branch_pc, target, core.resolved_branch.is_taken,
                   core.resolved_branch.is_mispredict);
        branch_pending = 1;
      end
      if (trapping) branch_pending = 0;
      if (retired && `COMMIT.fu == ariane_pkg::CTRL_FLOW) begin
        if (!branch_pending || branch_pc != `COMMIT.pc) $fatal(1, "branch identity");
        branch_pending = 0;
      end
      if (storing && (!`HEAD.valid || `HEAD.data_size > 3 ||
                       `HEAD.be != lanes(64'(`HEAD.address), `HEAD.data_size)))
        $fatal(1, "invalid committed store");
      if (writing && !retired) $fatal(1, "unowned register write");
      check_registers = retired && `COMMIT.op inside {ariane_pkg::CMOVZ, ariane_pkg::CMOVN, ariane_pkg::CCLEAR};
      if (|`GPR.clear_mask_i && (!check_registers || `COMMIT.op != ariane_pkg::CCLEAR || writing))
        $fatal(1, "unowned register clear");
      if (fault_run && (error_valid || load_refused || trapping)) check_registers = 1;
      if (check_registers) begin
        registers = `GPR.mem;
        for (int i = 1; i < 32; i++)
          if (`GPR.clear_mask_i[i]) registers[i] = NullCap;
        if (writing) registers[`GPR.waddr_i[0]] = `GPR.wdata_i[0];
      end
      if (loading && (!read_pending || !writing))
        $fatal(1, "missing load response or destination");
      committed = retired || trapping;
      if (trap_run && committed) begin
        vector_state = `CSR.mtvec_d;
        saved_state = `CSR.mepc_d;
        data_state = `CSR.mtdc_d;
        scratch_state = `CSR.mscratch_d;
        enable_state = `CSR.mie_d;
        pending_state = `CSR.mip_d;
        status_state = `CSR.mstatus_d;
        cause_state = `CSR.mcause_d;
        value_state = `CSR.mtval_d;
      end
      pc = `COMMIT.pc;
      observe = loading;
      rd = `COMMIT.ex.tval[11:7];
      change = loading && order == 64'(delivery_fault);
      stop_frame = finish_frame;
      if (change) force core.wdata_commit_id[0][Cfg.REGLEN-1] = 1'b1;
      tick();
      if (change) release core.wdata_commit_id[0][Cfg.REGLEN-1];
      if (check_registers && registers !== `GPR.mem)
        $fatal(1, "register file differs after a move, clear or stalled fault");
      if (trap_run && committed &&
          {vector_state, saved_state, data_state, status_state, cause_state, value_state,
           scratch_state, enable_state, pending_state} !==
          {`CSR.mtvec_q, `CSR.mepc_q, `CSR.mtdc_q, `CSR.mstatus_q, `CSR.mcause_q, `CSR.mtval_q,
           `CSR.mscratch_q, `CSR.mie_q, `CSR.mip_q})
        $fatal(1, "CSR state did not latch");
      if (observe) begin
        read_pending = 0;
        readback = cap_reg_to_cap_mem(`GPR.mem[rd]);
        $display("L %0d %h %0d %h %b%h %0d %h", order, pc,
                 captured_device != 0 ? captured_device : int'(captured_forward), load_addr,
                 captured_tag, load_effect.value[63:0], rd, readback);
      end
      if (committed) order++;
      if (stop_frame) finished = 1;
      if (cycle == cycle_limit - 1) $fatal(1, "no exit");
    end
  end
  `undef COMMIT
  `undef CSR
  `undef SB
  `undef FRONT
  `undef HEAD
  `undef STORES
  `undef GPR
endmodule
