// SPDX-License-Identifier: Apache-2.0
// [Scalar memory side](../docs/hardware/core-port-contract.md#memory-side)
// [Ordered scalar bus](../docs/hardware/platform-device-contracts.md#ordered-scalar-bus)
// Single outstanding transaction. Address-side authority, access kind and
// strip decisions must refer to the original, unsplit core access.
module vos_scalar_bus
  import vos_soc_map_pkg::*;
#(
  parameter int unsigned BlockBytes = 8,
  parameter int unsigned BlockCount = 1,
  parameter int unsigned ReadSteps = 1,
  parameter int unsigned WriteSteps = 1,
  parameter int unsigned FlushSteps = 1,
  parameter int unsigned TimerDivider = 1,
  parameter logic [63:0] Base = VosRevocationBase,
  parameter int unsigned Rows = 8,
  parameter int unsigned Depth = 4,
  localparam int unsigned RowBits = Rows > 1 ? $clog2(Rows) : 1
) (
  input logic clk_i, reset_i,
  input logic slot_i, drain_i, stop_i,
  output logic drained_o, wbuffer_empty_o,

  input logic aw_valid_i,
  output logic aw_ready_o,
  input logic [63:0] aw_addr_i,
  input logic [3:0] aw_id_i,
  input logic [7:0] aw_len_i,
  input logic [2:0] aw_size_i, aw_prot_i,
  input logic [1:0] aw_burst_i,
  input logic [5:0] aw_atop_i,
  input logic aw_lock_i, aw_user_i, aw_authorized_i, aw_ordinary_i,
  input logic w_valid_i,
  output logic w_ready_o,
  input logic [63:0] w_data_i,
  input logic [7:0] w_strb_i,
  input logic w_last_i, w_user_i,
  output logic b_valid_o,
  input logic b_ready_i,
  output logic [3:0] b_id_o,
  output logic [1:0] b_resp_o,

  input logic ar_valid_i,
  output logic ar_ready_o,
  input logic [63:0] ar_addr_i,
  input logic [3:0] ar_id_i,
  input logic [7:0] ar_len_i,
  input logic [2:0] ar_size_i, ar_prot_i,
  input logic [1:0] ar_burst_i,
  input logic ar_lock_i, ar_user_i, ar_authorized_i, ar_ordinary_i, ar_strip_i,
  output logic r_valid_o,
  input logic r_ready_i,
  output logic [3:0] r_id_o,
  output logic [1:0] r_resp_o,
  output logic [63:0] r_data_o,
  output logic r_last_o, r_user_o,

  // The immutable image provider returns a complete aligned word.
  output logic dtb_read_o,
  output logic [63:0] dtb_addr_o,
  input logic dtb_present_i,
  input logic [63:0] dtb_data_i,

  output logic route_uart_o, route_block_o, route_revocation_o,
  output logic uart_valid_o, block_valid_o, revocation_valid_o,
  output logic memory_grant_o, device_accept_o,
  output logic timer_access_o, time_irq_o,
  output logic [63:0] raw_data_o,
  output logic raw_tag_o, forwarded_o,
  output logic issue_o,
  output logic [RowBits-1:0] issue_row_o,
  output logic [3:0][7:0] issue_be_o,
  output logic [3:0][63:0] issue_data_o,
  output logic [3:0] issue_tags_o,

  input logic rx_valid_i,
  input logic [7:0] rx_data_i,
  output logic rx_ready_o,
  output logic tx_valid_o,
  output logic [7:0] tx_data_o,
  input logic tx_ready_i,
  input logic step_i, backend_error_i,
  input logic [BlockBytes*8-1:0] backend_read_i,
  output logic backend_request_o, backend_commit_o, backend_tear_o,
  output logic [1:0] backend_command_o,
  output logic [63:0] backend_block_o,
  output logic [BlockBytes*8-1:0] backend_payload_o
);
  typedef enum logic [3:0] {
    Idle, WriteData, Execute, LoadTag, LoadResult, DeviceResult, Reply, Halt
  } state_t;
  state_t state_q;
  logic prefer_write_q, write_q, authorized_q, ordinary_q, fetch_q, strip_q;
  logic tag_q, reject_q, framing_error_q;
  logic [63:0] addr_q, data_q;
  logic [3:0] id_q;
  logic [7:0] len_q, strb_q;
  logic [4:0] bytes_q;
  logic [1:0] result_q;
  logic [63:0] result_data_q, raw_data_q;
  logic result_tag_q, raw_tag_q, forwarded_q, need_b_q, need_r_q;

  // Rotate the admission window independently of the master's VALIDs.
  // W may arrive first. It waits for an accepted AW, without a ready loop.
  assign aw_ready_o = !reset_i && !drain_i && state_q == Idle && prefer_write_q;
  assign ar_ready_o = !reset_i && !drain_i && state_q == Idle && !prefer_write_q;
  assign w_ready_o = !reset_i && state_q == WriteData;
  assign b_valid_o = !reset_i && state_q == Reply && need_b_q;
  assign r_valid_o = !reset_i && state_q == Reply && need_r_q;
  assign b_id_o = b_valid_o ? id_q : '0;
  assign r_id_o = r_valid_o ? id_q : '0;
  assign b_resp_o = b_valid_o ? result_q : '0;
  assign r_resp_o = r_valid_o ? result_q : '0;
  assign r_last_o = r_valid_o && len_q == 0;
  assign r_data_o = r_valid_o ? result_data_q : '0;
  assign r_user_o = r_valid_o && result_tag_q;
  assign raw_data_o = r_valid_o ? raw_data_q : '0;
  assign raw_tag_o = r_valid_o && raw_tag_q;
  assign forwarded_o = r_valid_o && forwarded_q;

  logic aperture, dtb, memory, decode_error, dispatch, ram, device, rom;
  logic [$clog2(VosApertureCount)-1:0] endpoint;
  vos_device_route route(
    .addr_i(addr_q[VosPhysAddrBits-1:0]), .bytes_i(bytes_q),
    .write_i(write_q), .fetch_i(fetch_q), .ordinary_i(ordinary_q),
    .aperture_o(aperture), .aperture_index_o(endpoint),
    .dtb_o(dtb), .memory_o(memory), .error_o(decode_error));

  // Check full-width address and natural alignment before narrowing. The
  // SRAM path independently refuses any access outside its physical window.
  // [Stop containment](../docs/hardware/platform-device-contracts.md#containing-scalar-bus-and-device-effects)
  // Keep AXI handshakes live for outstanding requests and stalled replies.
  // A reply can cause the stop, so it must never depend on that input.
  assign dispatch = !reset_i && !stop_i && state_q == Execute && !reject_q && !decode_error &&
                    addr_q[63:VosPhysAddrBits] == 0 && (addr_q & (64'(bytes_q) - 1)) == 0;
  assign ram = dispatch && memory;
  // [CLINT register map](../model/model/sys/platform.sail)
  // [Scalar boundary timer](../docs/hardware/core-port-contract.md#scalar-boundary-timer)
  localparam logic [63:0] Compare = VosApertures[VosApClint].base + 64'h4000;
  localparam logic [63:0] Counter = VosApertures[VosApClint].base + 64'hbff8;
  logic timer, counter_access, armed_q;
  logic [63:0] time_q, compare_q, timer_mask, timer_read, timer_write;
  logic [7:0] timer_lanes;
  assign counter_access = addr_q[63:3] == Counter[63:3];
  assign timer = dispatch && aperture && (counter_access || addr_q[63:3] == Compare[63:3]) &&
                 endpoint == $bits(endpoint)'(VosApClint);
  assign timer_lanes = bytes_q == 8 ? 8'hFF : addr_q[2] ? 8'hF0 : 8'h0F;
  for (genvar lane = 0; lane < 8; lane++) begin : gen_timer_mask
    assign timer_mask[8*lane+:8] = {8{timer_lanes[lane]}};
  end
  assign device = dispatch && aperture && !timer;
  assign rom = dispatch && dtb && authorized_q;

  logic sram_drain, sram_drained, store_error, load_error, load_valid;
  logic [3:0] load_id;
  logic [63:0] delivered, raw_data, load_data, filtered_data;
  logic delivered_tag, raw_tag, forwarded, load_tag, filtered_tag, stripped;
  assign dtb_read_o = rom && sram_drained;
  assign dtb_addr_o = dtb_read_o ? {addr_q[63:3], 3'b0} : '0;
  assign sram_drain = device || timer || rom || (state_q == Idle && drain_i);
  assign drained_o = !reset_i && state_q == Idle && drain_i && sram_drained;
  assign timer_access_o = timer && sram_drained && authorized_q && ordinary_q && !fetch_q &&
                          (bytes_q == 4 || bytes_q == 8) &&
                          (!write_q || (!tag_q && strb_q == timer_lanes));
  assign timer_read = counter_access ? time_q : compare_q;
  assign timer_write = (timer_read & ~timer_mask) | (data_q & timer_mask);
  assign time_irq_o = !reset_i && armed_q && time_q >= compare_q;
  // Free-running clock enable. A software counter write replaces the
  // selected tick and never shifts the phase of later ticks.
  localparam int PhaseBits = TimerDivider > 1 ? $clog2(TimerDivider) : 1;
  logic [PhaseBits-1:0] phase_q;
  logic tick_time;
  initial if (TimerDivider == 0) $fatal(1, "invalid timer divider");
  assign tick_time = phase_q == PhaseBits'(TimerDivider - 1);
  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      phase_q <= '0;
      time_q <= '0;
      compare_q <= '0;
      armed_q <= 1'b0;
    end else begin
      // A counter write replaces this tick. It can expire an armed
      // comparison on the next edge but cannot rearm a consumed one.
      phase_q <= tick_time ? '0 : phase_q + 1'b1;
      if (timer_access_o && write_q && counter_access) time_q <= timer_write;
      else if (tick_time) time_q <= time_q + 1'b1;
      if (timer_access_o && write_q && !counter_access) begin
        compare_q <= timer_write;
        armed_q <= 1'b1;
      end else if (time_irq_o) armed_q <= 1'b0;
    end
  end

  vos_sram_path #(.Base(Base), .Rows(Rows), .Depth(Depth), .IdBits(4)) sram(
    .clk_i, .reset_i, .slot_i(slot_i && !stop_i), .drain_i(sram_drain), .drained_o(sram_drained), .wbuffer_empty_o,
    .data_req_i(ram), .data_we_i(write_q), .authorized_i(authorized_q),
    .address_index_i(addr_q[11:0]), .address_tag_i(addr_q[63:12]),
    .data_id_i(id_q), .bytes_i(bytes_q), .data_be_i(strb_q),
    .data_wdata_i(data_q), .data_wuser_i(tag_q),
    .tag_valid_i(state_q == LoadTag), .kill_req_i(stop_i), .strip_tag_i(strip_q || fetch_q),
    .data_gnt_o(memory_grant_o), .store_error_o(store_error),
    .data_rvalid_o(load_valid), .load_error_o(load_error), .data_rid_o(load_id),
    .data_rdata_o(delivered), .data_ruser_o(delivered_tag), .data_strip_tag_o(stripped),
    .load_data_o(load_data), .load_tag_o(load_tag),
    .filtered_data_i(filtered_data), .filtered_tag_i(filtered_tag),
    .raw_data_o(raw_data), .raw_tag_o(raw_tag), .forwarded_o(forwarded),
    .issue_o, .issue_row_o, .issue_be_o, .issue_data_o, .issue_tags_o);

  logic device_ready, device_valid, device_error, device_tag;
  logic [3:0] device_id;
  logic [63:0] device_data;
  logic rx_ready, tx_valid;
  logic [7:0] tx_data;
  // Stop both halves of each character transfer, even if the UART had
  // a byte waiting for the backend before the fault.
  assign rx_ready_o = rx_ready && !stop_i;
  assign tx_valid_o = tx_valid && !stop_i;
  assign tx_data_o = tx_valid_o ? tx_data : '0;
  assign device_accept_o = device && sram_drained && device_ready;
  vos_device_port #(
    .BlockBytes(BlockBytes), .BlockCount(BlockCount), .ReadSteps(ReadSteps),
    .WriteSteps(WriteSteps), .FlushSteps(FlushSteps)
  ) devices(
    .clk_i, .reset_i, .req_valid_i(device && sram_drained), .req_ready_o(device_ready),
    .req_id_i(id_q), .req_addr_i(addr_q), .req_data_i(data_q),
    .req_bytes_i(bytes_q), .req_strb_i(strb_q), .req_authorized_i(authorized_q),
    .req_ordinary_i(ordinary_q), .req_write_i(write_q), .req_fetch_i(fetch_q), .req_tag_i(tag_q),
    .rsp_valid_o(device_valid), .rsp_ready_i(state_q == DeviceResult),
    .rsp_id_o(device_id), .rsp_error_o(device_error), .rsp_tag_o(device_tag), .rsp_data_o(device_data),
    .route_uart_o, .route_block_o, .route_revocation_o, .uart_valid_o, .block_valid_o, .revocation_valid_o,
    .load_data_i(load_data), .load_tag_i(load_tag),
    .filtered_data_o(filtered_data), .filtered_tag_o(filtered_tag),
    .rx_valid_i(rx_valid_i && !stop_i), .rx_data_i, .rx_ready_o(rx_ready),
    .tx_valid_o(tx_valid), .tx_data_o(tx_data), .tx_ready_i(tx_ready_i && !stop_i),
    .step_i(step_i && !stop_i), .backend_error_i, .backend_read_i, .backend_request_o,
    .backend_commit_o, .backend_tear_o, .backend_command_o, .backend_block_o, .backend_payload_o);

  localparam logic [1:0] Okay = 2'b00, SlaveError = 2'b10, DecodeError = 2'b11;
  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      state_q <= Idle;
      prefer_write_q <= 1'b0;
      framing_error_q <= 1'b0;
      need_b_q <= 1'b0;
      need_r_q <= 1'b0;
    end else if (stop_i && state_q inside {LoadTag, LoadResult, DeviceResult}) begin
      // Use the zero, untagged DecodeError initialized at address capture.
      // Ignore any endpoint result that has not reached the AXI channel.
      state_q <= Reply;
    end else case (state_q)
      Idle: begin
        prefer_write_q <= !prefer_write_q;
        result_q <= DecodeError;
        result_data_q <= '0;
        result_tag_q <= 1'b0;
        raw_data_q <= '0;
        raw_tag_q <= 1'b0;
        forwarded_q <= 1'b0;
        if (aw_valid_i && aw_ready_o) begin
          state_q <= WriteData;
          write_q <= 1'b1;
          addr_q <= aw_addr_i;
          id_q <= aw_id_i;
          bytes_q <= 5'd1 << aw_size_i;
          authorized_q <= aw_authorized_i;
          ordinary_q <= aw_ordinary_i;
          fetch_q <= aw_prot_i[2];
          len_q <= aw_len_i;
          reject_q <= aw_lock_i || aw_user_i || aw_len_i != 0 || aw_size_i > 3 ||
                      aw_burst_i[1] || aw_atop_i != 0 || aw_prot_i[2];
          need_b_q <= 1'b1;
          need_r_q <= aw_atop_i[5];
        end else if (ar_valid_i && ar_ready_o) begin
          state_q <= Execute;
          write_q <= 1'b0;
          addr_q <= ar_addr_i;
          id_q <= ar_id_i;
          bytes_q <= 5'd1 << ar_size_i;
          authorized_q <= ar_authorized_i;
          ordinary_q <= ar_ordinary_i;
          fetch_q <= ar_prot_i[2];
          strip_q <= ar_strip_i;
          len_q <= ar_len_i;
          reject_q <= ar_lock_i || ar_user_i || ar_len_i != 0 || ar_size_i > 3 || ar_burst_i[1];
          need_b_q <= 1'b0;
          need_r_q <= 1'b1;
          data_q <= '0;
          strb_q <= '0;
          tag_q <= 1'b0;
        end
      end
      WriteData: if (w_valid_i) begin
        // No partial execution of a rejected burst. Bad framing loses the
        // boundary of the next write and requires reset before resumption.
        if (w_last_i != (len_q == 0)) begin
          framing_error_q <= 1'b1;
          len_q <= '0;
          state_q <= Reply;
        end else if (len_q != 0) len_q <= len_q - 1'b1;
        else begin
          state_q <= Execute;
          data_q <= w_data_i;
          strb_q <= w_strb_i;
          tag_q <= w_user_i;
        end
      end
      Execute: begin
        if (ram) begin
          if (memory_grant_o) begin
            if (write_q) begin
              result_q <= store_error ? SlaveError : Okay;
              state_q <= Reply;
            end else state_q <= LoadTag;
          end
        end else if (timer) begin
          if (sram_drained) begin
            result_q <= timer_access_o ? Okay : SlaveError;
            result_data_q <= timer_access_o && !write_q ? timer_read & timer_mask : '0;
            state_q <= Reply;
          end
        end else if (device) begin
          if (device_accept_o) state_q <= DeviceResult;
        end else if (rom) begin
          if (dtb_read_o) begin
            result_q <= dtb_present_i ? Okay : SlaveError;
            result_data_q <= dtb_present_i ? dtb_data_i : '0;
            state_q <= Reply;
          end
        end else state_q <= Reply;
      end
      LoadTag: state_q <= LoadResult;
      LoadResult: if (load_valid) begin
        state_q <= Reply;
        if (load_error || load_id != id_q) result_q <= SlaveError;
        else begin
          result_q <= Okay;
          result_data_q <= delivered;
          result_tag_q <= delivered_tag;
          raw_data_q <= raw_data;
          raw_tag_q <= raw_tag;
          forwarded_q <= forwarded;
        end
      end
      DeviceResult: if (device_valid) begin
        state_q <= Reply;
        if (device_error || device_id != id_q || device_tag) result_q <= SlaveError;
        else begin
          result_q <= Okay;
          result_data_q <= device_data;
        end
      end
      Reply: begin
        if (need_b_q && b_ready_i) need_b_q <= 1'b0;
        if (need_r_q && r_ready_i) begin
          if (len_q == 0) need_r_q <= 1'b0;
          else len_q <= len_q - 1'b1;
        end
        if ((!need_b_q || b_ready_i) && (!need_r_q || (r_ready_i && len_q == 0)))
          state_q <= framing_error_q ? Halt : Idle;
      end
      default: state_q <= Halt;
    endcase
  end
endmodule
