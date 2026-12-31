// SPDX-License-Identifier: Apache-2.0
// [Scalar bus](../../docs/hardware/platform-device-contracts.md#ordered-scalar-bus)
// The imported shim reports EXOKAY, but drops normal response errors.
// Observe RESP separately, as the core's fault path must do.
`include "axi/typedef.svh"
module vos_scalar_shim_tb;
  import vos_soc_map_pkg::*;
  localparam config_pkg::cva6_cfg_t Cfg =
    build_config_pkg::build_config(cva6_config_pkg::cva6_cfg);
  typedef logic [Cfg.AxiAddrWidth-1:0] addr_t;
  typedef logic [Cfg.AxiIdWidth-1:0] id_t;
  typedef logic [Cfg.AxiDataWidth-1:0] data_t;
  typedef logic [Cfg.AxiDataWidth/8-1:0] strb_t;
  typedef logic [Cfg.AxiUserWidth-1:0] user_t;
  `AXI_TYPEDEF_ALL(bus, addr_t, id_t, data_t, strb_t, user_t)

  bus_req_t req;
  bus_resp_t rsp;
  logic clk = 0, reset = 1, slot = 0;
  logic wr = 0, rd = 0, ready = 0, authorized = 1, ordinary = 1, wrong_lane = 0;
  addr_t addr;
  id_t id = 0, rid, bid;
  data_t data, rdata;
  user_t tag_bit, rtag;
  logic [2:0] size;
  logic rgnt, wgnt, rvalid, bvalid, rlast, rex, bex;
  logic issued, accepted, bitmap, tx;
  logic timer_access, time_irq;
  int accesses = 0, pulses = 0;
  localparam addr_t Counter = VosApertures[VosApClint].base + 64'hbff8;
  data_t expected_time, sampled_time, requested_bits;
  logic writing;
  always @(posedge clk) begin
    if (time_irq) pulses <= pulses + 1;
    if (timer_access) accesses <= accesses + 1;
    if (reset) begin
      expected_time <= 0;
    end else if (timer_access && (addr == Counter || addr == Counter + 4)) begin
      // Count every elapsed bus cycle. Sample reads at service and hold the
      // expected value through all response stalls.
      if (writing) begin
        if (size == 3) expected_time <= requested_bits;
        else if (addr == Counter) expected_time[31:0] <= requested_bits[31:0];
        else expected_time[63:32] <= requested_bits[63:32];
      end else begin
        if (size == 3) sampled_time <= expected_time;
        else if (addr == Counter) sampled_time <= {32'b0, expected_time[31:0]};
        else sampled_time <= {expected_time[63:32], 32'b0};
        expected_time <= expected_time + 1;
      end
    end else expected_time <= expected_time + 1;
  end
  logic [7:0] tx_byte;

  axi_shim #(.CVA6Cfg(Cfg), .AxiNumWords(2), .axi_req_t(bus_req_t), .axi_rsp_t(bus_resp_t))
  shim (
    .clk_i(clk), .rst_ni(!reset),
    .rd_req_i(rd), .rd_gnt_o(rgnt), .rd_addr_i(addr), .rd_blen_i('0), .rd_size_i(size),
    .rd_id_i(id), .rd_lock_i(1'b0), .rd_rdy_i(ready), .rd_last_o(rlast), .rd_valid_o(rvalid),
    .rd_data_o(rdata), .rd_user_o(rtag), .rd_id_o(rid), .rd_exokay_o(rex),
    .wr_req_i(wr), .wr_gnt_o(wgnt), .wr_addr_i(addr), .wr_data_i({64'b0, data}),
    .wr_user_i({1'b0, tag_bit}), .wr_be_i({8'b0, size == 2 ? (addr[2] || wrong_lane ? 8'hf0 : 8'h0f) : 8'hff}),
    .wr_blen_i('0), .wr_size_i(size), .wr_id_i(id), .wr_lock_i(1'b0), .wr_atop_i('0),
    .wr_rdy_i(ready), .wr_valid_o(bvalid), .wr_id_o(bid), .wr_exokay_o(bex),
    .axi_req_o(req), .axi_resp_i(rsp));

  assign rsp.b.user = '0;
  vos_scalar_bus fabric (
    .clk_i(clk), .reset_i(reset), .stop_i(1'b0), .slot_i(slot), .drain_i(1'b0), .drained_o(), .wbuffer_empty_o(),
    .aw_valid_i(req.aw_valid), .aw_ready_o(rsp.aw_ready), .aw_addr_i(req.aw.addr),
    .aw_id_i(req.aw.id), .aw_size_i(req.aw.size), .aw_len_i(req.aw.len), .aw_burst_i(req.aw.burst),
    .aw_prot_i(req.aw.prot), .aw_user_i(req.aw.user), .aw_lock_i(req.aw.lock), .aw_atop_i(req.aw.atop),
    .aw_authorized_i(authorized), .aw_ordinary_i(ordinary),
    .w_valid_i(req.w_valid), .w_ready_o(rsp.w_ready), .w_data_i(req.w.data), .w_strb_i(req.w.strb),
    .w_user_i(req.w.user), .w_last_i(req.w.last),
    .b_valid_o(rsp.b_valid), .b_ready_i(req.b_ready), .b_id_o(rsp.b.id), .b_resp_o(rsp.b.resp),
    .ar_valid_i(req.ar_valid), .ar_ready_o(rsp.ar_ready), .ar_addr_i(req.ar.addr),
    .ar_id_i(req.ar.id), .ar_size_i(req.ar.size), .ar_len_i(req.ar.len), .ar_burst_i(req.ar.burst),
    .ar_prot_i(req.ar.prot), .ar_user_i(req.ar.user), .ar_lock_i(req.ar.lock),
    .ar_authorized_i(authorized), .ar_ordinary_i(ordinary), .ar_strip_i(1'b0),
    .r_valid_o(rsp.r_valid), .r_ready_i(req.r_ready), .r_id_o(rsp.r.id), .r_resp_o(rsp.r.resp),
    .r_last_o(rsp.r.last), .r_user_o(rsp.r.user), .r_data_o(rsp.r.data),
    .dtb_read_o(), .dtb_addr_o(), .dtb_present_i(1'b0), .dtb_data_i('0),
    .route_uart_o(), .route_block_o(), .route_revocation_o(), .uart_valid_o(),
    .block_valid_o(), .revocation_valid_o(bitmap), .memory_grant_o(), .device_accept_o(accepted),
    .timer_access_o(timer_access), .time_irq_o(time_irq),
    .raw_data_o(), .raw_tag_o(), .forwarded_o(), .issue_o(issued), .issue_row_o(),
    .issue_be_o(), .issue_data_o(), .issue_tags_o(),
    .rx_valid_i(1'b0), .rx_data_i('0), .rx_ready_o(), .tx_valid_o(tx), .tx_data_o(tx_byte),
    .tx_ready_i(1'b0), .step_i(1'b0), .backend_error_i(1'b0), .backend_read_i('0),
    .backend_request_o(), .backend_commit_o(), .backend_tear_o(), .backend_command_o(),
    .backend_block_o(), .backend_payload_o());

  task automatic tick;
    #1; clk = 1; #1; clk = 0; #1;
  endtask
  task automatic check(input logic ok, input string why);
    if (ok !== 1'b1) $fatal(1, "AXI shim %s at %h", why, addr);
  endtask
  task automatic transfer(input logic write, input addr_t address, input data_t bits,
                          input logic tagged_word, input logic [2:0] width = 3,
                          input logic deny = 0, input logic publish = 0, input logic invalid = 0);
    logic [1:0] response;
    logic counter;
    int before_access;
    counter = address == Counter || address == Counter + 4;
    before_access = accesses;
    response = (!ordinary || (width == 3 && |address[2:0])) ? 2'b11 :
               (deny || invalid) ? 2'b10 : 2'b00;
    addr = address;
    writing = write;
    requested_bits = bits;
    wr = write;
    rd = !write;
    size = width;
    authorized = !deny;
    data = bits;
    tag_bit = tagged_word;
    #1;
    for (int n = 0; !(rgnt || wgnt); n++) begin
      check(n < 4 && !(rvalid || bvalid || accepted), "grant");
      tick();
    end
    check(wgnt == write && rgnt == !write && !accepted, "grant direction");
    tick();
    wr = 0;
    rd = 0;
    data = '0;
    tag_bit = 0;
    authorized = deny;
    #1;
    if (publish) begin
      check(!accepted && !timer_access && !bvalid, "undrained");
      tick();
      slot = 1;
      #1;
      check(issued && !accepted && !timer_access && !bvalid, "issue ordering");
      tick();
      slot = 0;
      check(!bvalid && (counter ? timer_access && !accepted : accepted && bitmap), "publication");
    end
    for (int n = 0; !(rvalid || bvalid); n++) begin
      check(n < 6, "no response");
      tick();
    end
    repeat (3) begin
      check(bvalid == write && rvalid == !write && !accepted && !timer_access, "response or reissue");
      if (write)
        check(bid == id && !bex && rsp.b.resp == response, "write outcome");
      else
        check(rid == id && !rex && rlast && rsp.r.resp == response
              && rdata == (response == 0 && counter ? sampled_time : bits)
              && rtag == tagged_word, "load outcome");
      tick();
    end
    ready = 1;
    tick();
    ready = 0;
    check(!rvalid && !bvalid, "retirement");
    if (counter) check(accesses == before_access + int'(response == 0), "counter service count");
    id++;
  endtask

  localparam addr_t Base = VosRevocationBase;
  localparam addr_t Bitmap = VosApertures[VosApRevocation].base;
  localparam addr_t Compare = VosApertures[VosApClint].base + 64'h4000;
  localparam addr_t Tx = VosApertures[VosApUart].base + vos_device_regs_pkg::UART_WDATA;
  localparam data_t Payload = (64'd1 << 59) | (64'd31 << 50) | ((Base & 255) << 42)
                               | (((Base + 16) & 63) << 36) | (Base + 8);
  initial begin
    check(Cfg.CLEN == Cfg.XLEN && Cfg.AxiDataWidth == Cfg.CLEN && Cfg.CLEN == 64
          && Cfg.AxiIdWidth == 4 && Cfg.AxiAddrWidth == 64 && Cfg.AxiUserWidth == 1
          && Cfg.AXI_USER_EN, "configuration");
    tick();
    reset = 0;
    transfer(1, Base, Payload, 1);
    transfer(0, Base, Payload, 1);
    transfer(1, Bitmap, 1, 0, 3, 0, 1);
    transfer(0, Base, Payload, 0);
    transfer(1, Bitmap, 0, 0);
    transfer(0, Base, Payload, 1);
    transfer(0, Base, 0, 0, 3, 1);
    transfer(1, Tx, 64'h7700000000, 0, 2, 1);
    check(!tx, "denied UART store");
    transfer(1, Tx, 64'h6600000000, 0, 2);
    check(tx && tx_byte == 8'h66, "UART lane");
    transfer(1, Compare, '1, 0);
    transfer(1, Compare, 0, 0, 3, 1);
    transfer(1, Compare, 0, 1, 3, 0, 0, 1);
    wrong_lane = 1;
    transfer(1, Compare, 0, 0, 2, 0, 0, 1);
    wrong_lane = 0;
    transfer(1, Compare, 0, 0, 1, 0, 0, 1);
    transfer(0, Compare, '1, 0);
    check(accesses == 2 && pulses == 0, "invalid write changed comparator");
    transfer(1, Compare, 64'h55555555AAAA5555, 0, 2);
    transfer(1, Compare + 4, 64'h1234567800000000, 0, 2);
    transfer(0, Compare, 64'h12345678AAAA5555, 0);
    transfer(0, Compare, 64'h00000000AAAA5555, 0, 2);
    transfer(0, Compare + 4, 64'h1234567800000000, 0, 2);
    check(accesses == 7 && pulses == 0, "comparator half access");
    transfer(1, Compare + 4, 0, 0, 2);
    transfer(1, Compare, 0, 0, 2);
    transfer(0, Compare, 0, 0);
    check(accesses == 10 && pulses == 1, "timer pulse under backpressure");
    transfer(1, Compare, 0, 0);
    check(accesses == 11 && pulses == 2, "timer rearm");
    transfer(0, Counter, 0, 0);
    transfer(1, Counter, 64'h23456789fffffffe, 0);
    transfer(0, Counter, 0, 0);
    transfer(1, Counter + 4, 64'habcd1234ffffffff, 0, 2);
    transfer(0, Counter + 4, 0, 0, 2);
    transfer(0, Counter, 0, 0);
    transfer(1, Counter, 64'hffffffff12345678, 0, 2);
    transfer(0, Counter, 0, 0, 2);
    transfer(0, Counter, 0, 0);
    check(pulses == 2, "counter access rearmed consumed event");
    transfer(1, Counter, 0, 0, 3, 1);
    transfer(1, Counter, 0, 1, 3, 0, 0, 1);
    wrong_lane = 1;
    transfer(1, Counter, 0, 0, 2, 0, 0, 1);
    wrong_lane = 0;
    transfer(1, Counter, 0, 0, 1, 0, 0, 1);
    transfer(0, Counter, 0, 0, 3, 1);
    transfer(0, Counter + 4, 0, 0, 3, 0, 0, 1);
    transfer(0, Counter, 0, 0, 1, 0, 0, 1);
    ordinary = 0;
    transfer(1, Counter, 0, 0);
    transfer(0, Counter, 0, 0);
    ordinary = 1;
    transfer(0, Counter, 0, 0);
    check(pulses == 2, "invalid counter access");
    transfer(1, Base, 64'h1234, 0);
    transfer(1, Counter, 0, 0, 3, 0, 1);
    transfer(0, Base, 64'h1234, 0);
    transfer(0, Counter, 0, 0);
    transfer(1, Compare, 256, 0);
    check(pulses == 2, "premature expiry");
    transfer(1, Counter, 256, 0);
    transfer(0, Compare, 256, 0);
    check(pulses == 3, "counter write to armed threshold");
    transfer(1, Compare, 512, 0);
    while (expected_time < 512) begin
      check(!time_irq, "early free-running expiry");
      tick();
    end
    check(time_irq, "missed free-running expiry");
    tick();
    check(!time_irq && pulses == 4, "repeated free-running expiry");
    $display("PASS imported scalar AXI shim: tagged forwarding, ordered bitmap, SRAM, UART, timer, error RESP");
    $finish;
  end
endmodule
