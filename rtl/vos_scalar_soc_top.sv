// SPDX-License-Identifier: Apache-2.0
// Core-facing scalar SoC top composing [vos_scalar_bus](vos_scalar_bus.sv) with an
// immutable DTB ROM image reader under
// [platform-device-contracts.md](../docs/hardware/platform-device-contracts.md).
module vos_scalar_soc_top
  import vos_soc_map_pkg::*;
#(
  parameter int unsigned BlockBytes = 8,
  parameter int unsigned BlockCount = 1,
  parameter int unsigned ReadSteps = 1,
  parameter int unsigned WriteSteps = 1,
  parameter int unsigned FlushSteps = 1,
  parameter int unsigned TimerDivider = 1,
  parameter int unsigned RotHart = 65536, WatchdogEarly = 1, WatchdogLate = 2,
  parameter logic [63:0] Base = VosRevocationBase,
  parameter int unsigned Rows = 8,
  parameter int unsigned Depth = 4,
  parameter logic [63:0] DtbBase = VosDtbAddress,
  parameter int unsigned DtbWords = 32'((VosApertures[VosApBootRom].base - DtbBase) >> 3),
  localparam int unsigned RowBits = Rows > 1 ? $clog2(Rows) : 1
) (
  input logic clk_i, reset_i,
  input logic slot_i, drain_i, fail_stop_i,
  output logic rot_fail_stop_o,
  output logic drained_o, wbuffer_empty_o,

  // [RoT-only MMIO](../docs/hardware/platform-device-contracts.md#watchdog-register-port)
  // The management port, draw and reset are local to the slow clock.
  input logic rot_clk_i, rot_reset_i, rot_entropy_valid_i,
  input logic [63:0] rot_entropy_i,
  input logic rot_req_valid_i,
  output logic rot_req_ready_o,
  input logic [15:0] rot_req_hart_i,
  input logic [63:0] rot_req_addr_i, rot_req_data_i,
  input logic [4:0] rot_req_bytes_i,
  input logic [7:0] rot_req_strb_i,
  input logic rot_req_authorized_i, rot_req_ordinary_i, rot_req_write_i, rot_req_fetch_i, rot_req_tag_i,
  input logic rot_rsp_ready_i,
  output logic rot_rsp_valid_o, rot_rsp_error_o,
  output logic [63:0] rot_rsp_data_o,
  // Observation only.
  output logic rot_route_o, rot_arm_o, rot_pet_o,
  output logic [63:0] rot_ticks_o, rot_challenge_o,
  output logic rot_bite_o,

  // Core-facing AXI4 + 1-bit capability tag user channel (CTLEN=65).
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

  // Immutable attested DTB ROM contents provided by the loader before reset release.
  input logic [DtbWords-1:0][63:0] dtb_rom_i,

  // Observation strobes for independent verification.
  output logic dtb_read_o,
  output logic [63:0] dtb_addr_o,
  output logic dtb_hit_o,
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

  // Polled UART character transport.
  input logic rx_valid_i,
  input logic [7:0] rx_data_i,
  output logic rx_ready_o,
  output logic tx_valid_o,
  output logic [7:0] tx_data_o,
  input logic tx_ready_i,

  // Persistent logical block-device synchronous backend boundary.
  input logic step_i, backend_error_i,
  input logic [BlockBytes*8-1:0] backend_read_i,
  output logic backend_request_o, backend_commit_o, backend_tear_o,
  output logic [1:0] backend_command_o,
  output logic [63:0] backend_block_o,
  output logic [BlockBytes*8-1:0] backend_payload_o
);
  logic dtb_present;
  logic [63:0] dtb_data;
  localparam int unsigned DtbIdxBits = DtbWords > 1 ? $clog2(DtbWords) : 1;

  always_comb begin
    logic [63:0] offset;
    offset = 64'd0;
    dtb_present = 1'b0;
    dtb_data = 64'd0;
    if (dtb_read_o && dtb_addr_o >= DtbBase) begin
      offset = dtb_addr_o - DtbBase;
      if (offset[2:0] == 3'b000 && (offset >> 3) < 64'(DtbWords)) begin
        dtb_present = 1'b1;
        dtb_data = dtb_rom_i[offset[DtbIdxBits+2:3]];
      end
    end
  end

  assign dtb_hit_o = dtb_present;

  // [Stop and reset](../docs/hardware/platform-device-contracts.md#containing-scalar-bus-and-device-effects)
  // A core-only reset drops the input. Hold the request and isolate the
  // bus until the shared reset discards all pending operations.
  logic stopped_q;
  always_ff @(posedge clk_i) begin
    if (reset_i) stopped_q <= 1'b0;
    else if (fail_stop_i) stopped_q <= 1'b1;
  end
  assign rot_fail_stop_o = fail_stop_i || stopped_q;

  // Keep the combinational inhibit on the scalar side of the crossing.
  vos_rot_watchdog #(.RotHart(RotHart), .Early(WatchdogEarly), .Late(WatchdogLate)) watchdog (
    .clk_i(rot_clk_i), .reset_i(rot_reset_i), .scalar_stop_i(stopped_q),
    .entropy_valid_i(rot_entropy_valid_i), .entropy_i(rot_entropy_i),
    .req_valid_i(rot_req_valid_i), .req_ready_o(rot_req_ready_o), .req_hart_i(rot_req_hart_i),
    .req_addr_i(rot_req_addr_i), .req_data_i(rot_req_data_i), .req_bytes_i(rot_req_bytes_i),
    .req_strb_i(rot_req_strb_i), .req_authorized_i(rot_req_authorized_i),
    .req_ordinary_i(rot_req_ordinary_i), .req_write_i(rot_req_write_i),
    .req_fetch_i(rot_req_fetch_i), .req_tag_i(rot_req_tag_i),
    .rsp_ready_i(rot_rsp_ready_i), .rsp_valid_o(rot_rsp_valid_o),
    .rsp_error_o(rot_rsp_error_o), .rsp_data_o(rot_rsp_data_o),
    .route_o(rot_route_o), .arm_o(rot_arm_o), .pet_o(rot_pet_o),
    .ticks_o(rot_ticks_o), .challenge_o(rot_challenge_o), .bite_o(rot_bite_o)
  );

  vos_scalar_bus #(
    .BlockBytes(BlockBytes),
    .BlockCount(BlockCount),
    .ReadSteps(ReadSteps),
    .WriteSteps(WriteSteps),
    .FlushSteps(FlushSteps),
    .TimerDivider(TimerDivider),
    .Base(Base),
    .Rows(Rows),
    .Depth(Depth)
  ) bus (
    .clk_i, .reset_i, .stop_i(rot_fail_stop_o), .slot_i, .drain_i, .drained_o, .wbuffer_empty_o,
    .aw_valid_i, .aw_ready_o, .aw_addr_i, .aw_id_i, .aw_len_i, .aw_size_i,
    .aw_prot_i, .aw_burst_i, .aw_atop_i, .aw_lock_i, .aw_user_i,
    .aw_authorized_i, .aw_ordinary_i,
    .w_valid_i, .w_ready_o, .w_data_i, .w_strb_i, .w_last_i, .w_user_i,
    .b_valid_o, .b_ready_i, .b_id_o, .b_resp_o,
    .ar_valid_i, .ar_ready_o, .ar_addr_i, .ar_id_i, .ar_len_i, .ar_size_i,
    .ar_prot_i, .ar_burst_i, .ar_lock_i, .ar_user_i,
    .ar_authorized_i, .ar_ordinary_i, .ar_strip_i,
    .r_valid_o, .r_ready_i, .r_id_o, .r_resp_o, .r_data_o, .r_last_o, .r_user_o,
    .dtb_read_o, .dtb_addr_o, .dtb_present_i(dtb_present), .dtb_data_i(dtb_data),
    .route_uart_o, .route_block_o, .route_revocation_o,
    .uart_valid_o, .block_valid_o, .revocation_valid_o,
    .memory_grant_o, .device_accept_o,
    .timer_access_o, .time_irq_o,
    .raw_data_o, .raw_tag_o, .forwarded_o,
    .issue_o, .issue_row_o, .issue_be_o, .issue_data_o, .issue_tags_o,
    .rx_valid_i, .rx_data_i, .rx_ready_o,
    .tx_valid_o, .tx_data_o, .tx_ready_i,
    .step_i, .backend_error_i, .backend_read_i,
    .backend_request_o, .backend_commit_o, .backend_tear_o,
    .backend_command_o, .backend_block_o, .backend_payload_o
  );
endmodule
