// SPDX-License-Identifier: Apache-2.0
// [Device port](../docs/hardware/platform-device-contracts.md#mapped-device-port)
// One complete access after transport decoding, with one registered response.
module vos_device_port
  import vos_soc_map_pkg::*;
#(
  // Minimum standalone geometry. Composition supplies every parameter.
  parameter int unsigned BlockBytes = 8,
  parameter int unsigned BlockCount = 1,
  parameter int unsigned ReadSteps = 1,
  parameter int unsigned WriteSteps = 1,
  parameter int unsigned FlushSteps = 1
) (
  input logic clk_i, reset_i,
  input logic req_valid_i,
  output logic req_ready_o,
  input logic [3:0] req_id_i,
  input logic [63:0] req_addr_i, req_data_i,
  input logic [4:0] req_bytes_i,
  input logic [7:0] req_strb_i,
  input logic req_authorized_i, req_ordinary_i, req_write_i, req_fetch_i, req_tag_i,
  output logic rsp_valid_o,
  input logic rsp_ready_i,
  output logic [3:0] rsp_id_o,
  output logic rsp_error_o, rsp_tag_o,
  output logic [63:0] rsp_data_o,

  // Separate route and actual slave strobes for the accepted request edge.
  output logic route_uart_o, route_block_o, uart_valid_o, block_valid_o,
  output logic route_revocation_o, revocation_valid_o,
  input logic [63:0] load_data_i,
  input logic load_tag_i,
  output logic [63:0] filtered_data_o,
  output logic filtered_tag_o,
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
  localparam int unsigned IndexWidth = $clog2(VosApertureCount);
  localparam logic [63:0] UartBase = VosApertures[VosApUart].base;
  localparam logic [63:0] BlockBase = VosApertures[VosApBlkdev].base;
  localparam logic [63:0] BitmapBase = VosApertures[VosApRevocation].base;
  logic [IndexWidth-1:0] endpoint;
  logic aperture, dtb, memory, decode_error;
  logic issue, mapped, allowed, uart_error, block_error, uart_tag, block_tag;
  logic [63:0] uart_data, block_data, revocation_data;
  logic revocation_error;
  logic pending_q;

  initial begin
    if (UartBase[2:0] != 0 || BlockBase[2:0] != 0 || VosApertures[VosApBlkdev].size[63:32] != 0)
      $fatal(1, "mapped device geometry exceeds the port contract");
  end

  vos_device_route route(
    .addr_i(req_addr_i[VosPhysAddrBits-1:0]), .bytes_i(req_bytes_i),
    .write_i(req_write_i), .fetch_i(req_fetch_i), .ordinary_i(req_ordinary_i),
    .aperture_o(aperture), .aperture_index_o(endpoint),
    .dtb_o(dtb), .memory_o(memory), .error_o(decode_error));

  assign req_ready_o = !reset_i && !pending_q;
  assign issue = req_valid_i && req_ready_o;
  // Reject high bits before the narrowed physical address can alias a device.
  assign mapped = issue && req_addr_i[63:VosPhysAddrBits] == '0
                  && aperture && !decode_error && !memory && !dtb;
  assign route_uart_o = mapped && endpoint == IndexWidth'(VosApUart);
  assign route_block_o = mapped && endpoint == IndexWidth'(VosApBlkdev);
  assign route_revocation_o = mapped && endpoint == IndexWidth'(VosApRevocation);
  assign allowed = req_authorized_i && req_ordinary_i && !req_fetch_i
                   && (!req_write_i || (!req_tag_i &&
                       ((req_bytes_i == 8 && req_strb_i == 8'hff) ||
                        (req_bytes_i == 4 && req_strb_i == (req_addr_i[2] ? 8'hf0 : 8'h0f)))));

  vos_uart uart_device(
    .clk_i, .reset_i, .req_valid_i(route_uart_o && allowed),
    .req_write_i, .req_ordinary_i, .req_offset_i(req_addr_i - UartBase),
    .req_data_i(req_addr_i[2] ? req_data_i >> 32 : req_data_i), .req_bytes_i,
    .rsp_valid_o(uart_valid_o), .rsp_error_o(uart_error),
    .rsp_tag_o(uart_tag), .rsp_data_o(uart_data),
    .rx_valid_i, .rx_data_i, .rx_ready_o, .tx_valid_o, .tx_data_o, .tx_ready_i);

  vos_block_device #(
    .BlockBytes(BlockBytes), .BlockCount(BlockCount),
    .ApertureBytes(int'(VosApertures[VosApBlkdev].size)),
    .ReadSteps(ReadSteps), .WriteSteps(WriteSteps), .FlushSteps(FlushSteps)
  ) block_device(
    .clk_i, .reset_i, .req_valid_i(route_block_o && allowed),
    .req_write_i, .req_ordinary_i, .req_offset_i(req_addr_i - BlockBase),
    .req_data_i, .req_bytes_i, .rsp_valid_o(block_valid_o),
    .rsp_error_o(block_error), .rsp_tag_o(block_tag), .rsp_data_o(block_data),
    .step_i, .backend_error_i, .backend_read_i, .backend_request_o,
    .backend_commit_o, .backend_tear_o, .backend_command_o,
    .backend_block_o, .backend_payload_o);

  vos_revocation sidecar(
    .clk_i, .reset_i, .req_valid_i(route_revocation_o && allowed), .req_write_i,
    .req_offset_i(req_addr_i - BitmapBase), .req_data_i, .req_bytes_i,
    .rsp_valid_o(revocation_valid_o), .rsp_error_o(revocation_error), .rsp_data_o(revocation_data),
    .load_data_i, .load_tag_i, .filtered_data_o, .filtered_tag_o);

  assign rsp_valid_o = pending_q && !reset_i;
  assign rsp_tag_o = 1'b0;

  // The slave's edge is the effect boundary, independent of response stalls.
  // A non-device destination on this port has no fallback or successful data.
  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      pending_q <= 1'b0;
      rsp_id_o <= '0;
      rsp_error_o <= 1'b0;
      rsp_data_o <= '0;
    end else if (issue) begin
      pending_q <= 1'b1;
      rsp_id_o <= req_id_i;
      if (uart_valid_o && !uart_error && !uart_tag) begin
        rsp_error_o <= 1'b0;
        rsp_data_o <= req_addr_i[2] ? uart_data << 32 : uart_data;
      end else if (block_valid_o && !block_error && !block_tag) begin
        rsp_error_o <= 1'b0;
        rsp_data_o <= block_data;
      end else if (revocation_valid_o && !revocation_error) begin
        rsp_error_o <= 1'b0;
        rsp_data_o <= revocation_data;
      end else begin
        rsp_error_o <= 1'b1;
        rsp_data_o <= '0;
      end
    end else if (rsp_ready_i) begin
      pending_q <= 1'b0;
      rsp_id_o <= '0;
      rsp_error_o <= 1'b0;
      rsp_data_o <= '0;
    end
  end
endmodule
