// SPDX-License-Identifier: Apache-2.0
module vos_devices_tb;
  import device_registers_pkg::*;
  import vos_device_regs_pkg::*;
  import vos_soc_map_pkg::*;
  logic clk = 0, reset = 1;
  logic block_req_valid = 0, block_req_write = 0, block_req_ordinary = 1;
  logic backend_step = 0, backend_error = 0;
  logic [63:0] block_req_offset = 0, block_req_data = 0, block_rsp_data;
  logic [4:0] block_req_bytes = 8;
  logic block_rsp_valid, block_rsp_error, block_rsp_tag, backend_request, commit, tear;
  logic [1:0] command;
  logic [63:0] block_number;
  logic [511:0] payload, backend_read, tear_mask = '0;
  logic [511:0] media_image[2], original_block_0, expected_block_1;
  logic uart_req_valid = 0, uart_req_write = 0, uart_req_ordinary = 1;
  logic uart_rsp_valid, uart_rsp_error, uart_rsp_tag;
  logic [63:0] uart_req_offset = 0, uart_req_data = 0, uart_rsp_data;
  logic [4:0] uart_req_bytes = 4;
  logic rx_valid = 0, rx_ready, tx_valid, tx_ready = 0;
  logic [7:0] rx_data = 0, tx_data;
  logic [VosPhysAddrBits-1:0] address = 0;
  logic [4:0] byte_count = 8;
  logic route_write = 0, route_fetch = 0, route_ordinary = 1;
  logic aperture_hit, dtb_hit, memory_hit, route_error;
  logic [$clog2(VosApertureCount)-1:0] aperture_index;
  int checks = 0;

  vos_block_device blockdev(.clk_i(clk), .reset_i(reset),
    .req_valid_i(block_req_valid), .req_write_i(block_req_write),
    .req_ordinary_i(block_req_ordinary), .req_offset_i(block_req_offset),
    .req_data_i(block_req_data), .req_bytes_i(block_req_bytes),
    .rsp_valid_o(block_rsp_valid), .rsp_error_o(block_rsp_error),
    .rsp_tag_o(block_rsp_tag), .rsp_data_o(block_rsp_data),
    .step_i(backend_step), .backend_error_i(backend_error), .backend_read_i(backend_read),
    .backend_request_o(backend_request), .backend_commit_o(commit), .backend_tear_o(tear),
    .backend_command_o(command),
    .backend_block_o(block_number), .backend_payload_o(payload));
  vos_uart uartdev(.clk_i(clk), .reset_i(reset), .req_valid_i(uart_req_valid),
    .req_write_i(uart_req_write),
    .req_ordinary_i(uart_req_ordinary), .req_offset_i(uart_req_offset),
    .req_data_i(uart_req_data), .req_bytes_i(uart_req_bytes),
    .rsp_valid_o(uart_rsp_valid), .rsp_error_o(uart_rsp_error),
    .rsp_tag_o(uart_rsp_tag), .rsp_data_o(uart_rsp_data),
    .rx_valid_i(rx_valid), .rx_data_i(rx_data), .rx_ready_o(rx_ready),
    .tx_valid_o(tx_valid), .tx_data_o(tx_data), .tx_ready_i(tx_ready));
  vos_device_route route(.addr_i(address), .bytes_i(byte_count), .write_i(route_write),
    .fetch_i(route_fetch), .ordinary_i(route_ordinary), .aperture_o(aperture_hit), .dtb_o(dtb_hit),
    .memory_o(memory_hit), .error_o(route_error), .aperture_index_o(aperture_index));

  assign backend_read = block_number < 2 ? media_image[int'(block_number)] : '0;
  // This is the explicit synchronous media_image boundary, not host persistence.
  always @(posedge clk) begin
    if (commit && !backend_request) $fatal(1, "block commit without backend request");
    if (tear) media_image[int'(block_number)] <=
      (media_image[int'(block_number)] & ~tear_mask) | (payload & tear_mask);
    else if (commit && command == 2) media_image[int'(block_number)] <= payload;
  end
  task automatic check(input logic ok, input string why);
    checks++;
    if (ok !== 1'b1) $fatal(1, "%s", why);
  endtask
  task automatic tick;
    #1; clk = 1; #1; clk = 0; #1;
  endtask
  task automatic block_access(input logic is_write, input logic [63:0] offset, input logic [63:0] data,
    input logic expect_error, input logic [63:0] expected_data = 0);
    block_req_valid = 1;
    block_req_write = is_write;
    block_req_offset = offset;
    block_req_data = data;
    #1;
    check(block_rsp_valid && block_rsp_error == expect_error && !block_rsp_tag,
          "block response/error/tag");
    if (!is_write && !expect_error) check(block_rsp_data == expected_data, "block read data");
    if (expect_error) check(block_rsp_data == 0, "block error data is zero");
    tick(); block_req_valid = 0; #1;
  endtask
  task automatic uart_access(input logic is_write, input logic [63:0] offset, input logic [63:0] data,
    input logic expect_error, input logic [63:0] expected_data = 0);
    uart_req_valid = 1;
    uart_req_write = is_write;
    uart_req_offset = offset;
    uart_req_data = data;
    #1;
    check(uart_rsp_valid && uart_rsp_error == expect_error && !uart_rsp_tag, "UART response/error/tag");
    if (!is_write && !expect_error) check(uart_rsp_data == expected_data, "UART read data");
    if (expect_error) check(uart_rsp_data == 0, "UART error data is zero");
    tick(); uart_req_valid = 0; #1;
  endtask
  task automatic advance_backend;
    backend_step = 1; tick(); backend_step = 0; #1;
  endtask
  task automatic stage_block_write(input logic [63:0] target, input logic [511:0] contents);
    block_access(1, BLKDEV_BLOCK_OFFSET, target, 0);
    for (int i = 7; i >= 0; i--)
      block_access(1, BLKDEV_DATA_OFFSET + 64'(i*8), contents[i*64 +: 64], 0);
  endtask
  task automatic acknowledge_block;
    block_access(1, BLKDEV_ACK_OFFSET, 1, 0);
  endtask
  initial begin
    for (int i = 0; i < 64; i++) begin
      media_image[0][i*8 +: 8] = 8'(i);
      media_image[1][i*8 +: 8] = 8'(64+i);
    end
    original_block_0 = media_image[0];
    tick(); reset = 0; #1;
    block_access(0, BLKDEV_VERSION_OFFSET, 0, 0, 1);
    block_access(0, BLKDEV_BLOCK_BYTES_OFFSET, 0, 0, 64);
    block_access(0, BLKDEV_BLOCK_COUNT_OFFSET, 0, 0, 2);
    block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 0);
    block_access(0, BLKDEV_DATA_OFFSET, 0, 1);
    block_access(0, BLKDEV_COMMAND_OFFSET, 0, 1);
    block_access(0, BLKDEV_ACK_OFFSET, 0, 1);
    for (int n = 0; n < 17; n++) if (n != 8) begin
      block_req_bytes = 5'(n); block_access(1, BLKDEV_BLOCK_OFFSET, 1, 1);
    end
    block_req_bytes = 8;
    block_access(1, BLKDEV_BLOCK_OFFSET + 1, 1, 1);
    block_access(1, 4092, 1, 1);
    block_access(1, '1, 1, 1);
    block_access(1, 64'h80, 1, 1);
    block_req_ordinary = 0; block_access(1, BLKDEV_COMMAND_OFFSET, 1, 1); block_req_ordinary = 1;
    for (int i = 0; i < 8; i++) expected_block_1[i*64 +: 64] = 64'h123456789abcdef0 ^ 64'(i);
    stage_block_write(1, expected_block_1);
    expected_block_1[3*64 +: 64] = 64'hfedcba9876543210;
    block_access(1, BLKDEV_DATA_OFFSET + 24, expected_block_1[3*64 +: 64], 0);
    check(payload == '0 && !commit && !tear, "staging is private before submission");
    block_access(1, BLKDEV_COMMAND_OFFSET, 2, 0);
    check(payload == expected_block_1 && command == 2 && block_number == 1, "submitted write payload");
    block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 1);
    block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 1);
    block_access(1, BLKDEV_BLOCK_OFFSET, 0, 1);
    block_access(1, BLKDEV_DATA_OFFSET, 0, 1);
    check(payload == expected_block_1, "busy refuses edits to the pending payload");
    advance_backend(); block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 1);
    check(media_image[0] == original_block_0 && media_image[1] != expected_block_1,
          "no prefinal write");
    advance_backend(); block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 2);
    check(media_image[1] == expected_block_1 && media_image[0] == original_block_0,
          "last-block exact write, adjacent unchanged");
    check(payload == '0 && blockdev.block_data_q == '0, "completed write clears the payload bank");
    block_access(0, BLKDEV_DATA_OFFSET, 0, 1);
    block_access(1, BLKDEV_COMMAND_OFFSET, 1, 1);
    block_access(1, BLKDEV_ACK_OFFSET, 0, 1); acknowledge_block();
    block_access(1, BLKDEV_BLOCK_OFFSET, '1, 0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 3, 0);
    advance_backend();
    acknowledge_block();
    reset = 1; tick(); reset = 0;
    check(media_image[1] == expected_block_1, "write and flush survive reset");
    block_access(1, BLKDEV_BLOCK_OFFSET, 1, 0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 1, 0);
    advance_backend();
    advance_backend();
    check(payload == '0, "completed read does not drive a write payload");
    for (int i = 0; i < 8; i++)
      block_access(0, BLKDEV_DATA_OFFSET + 64'(8*i), 0, 0, expected_block_1[i*64 +: 64]);
    block_access(0, BLKDEV_DATA_OFFSET, 0, 0, expected_block_1[63:0]); acknowledge_block();
    block_access(1, BLKDEV_BLOCK_OFFSET, '1, 0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 99, 0);
    block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 1);
    acknowledge_block();
    block_access(1, BLKDEV_BLOCK_OFFSET, 2, 0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 2, 0);
    block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 2);
    acknowledge_block();
    stage_block_write(0, ~original_block_0); block_access(1, BLKDEV_BLOCK_OFFSET, 0, 0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 2, 0);
    block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 3);
    acknowledge_block();
    block_access(1, BLKDEV_COMMAND_OFFSET, 1, 0);
    backend_error = 1;
    advance_backend();
    advance_backend();
    backend_error = 0;
    block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 4);
    block_access(0, BLKDEV_DATA_OFFSET, 0, 1);
    acknowledge_block();
    block_access(1, BLKDEV_COMMAND_OFFSET, 3, 0);
    backend_error = 1;
    advance_backend();
    backend_error = 0;
    block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 4); acknowledge_block();
    check(media_image[0] == original_block_0, "failed read/flush leave media_image unchanged");
    for (int tear_case = 0; tear_case < 3; tear_case++) begin
      logic [511:0] before_write;
      before_write = media_image[0];
      tear_mask = tear_case == 0 ? '0 : (tear_case == 1 ? '1 : {64{8'haa}});
      stage_block_write(0, ~before_write); block_access(1, BLKDEV_COMMAND_OFFSET, 2, 0);
      backend_error = 1; advance_backend(); advance_backend(); backend_error = 0;
      check(media_image[0] == ((before_write & ~tear_mask) | (~before_write & tear_mask)),
          "write-error mask");
      check(media_image[1] == expected_block_1, "write error preserves adjacent block");
      block_access(0, BLKDEV_RESULT_OFFSET, 0, 0, 4); acknowledge_block();
    end
    original_block_0 = media_image[0]; tear_mask = {64{8'h55}};
    stage_block_write(0, ~original_block_0);
    block_access(1, BLKDEV_COMMAND_OFFSET, 2, 0);
    advance_backend();
    reset = 1; backend_step = 1; #1;
    check(tear && !commit && payload == ~original_block_0,
          "reset wins final-step tie with pre-reset payload");
    tick(); reset = 0; backend_step = 0; #1;
    check(payload == '0 && blockdev.block_data_q == '0, "reset clears the physical payload bank");
    check(media_image[0] == ((original_block_0 & ~tear_mask) | (~original_block_0 & tear_mask)),
          "reset tear uses current media_image");
    original_block_0 = media_image[0]; advance_backend(); advance_backend();
    check(media_image[0] == original_block_0, "stale progress after reset has no effect");
    block_access(0, BLKDEV_STATUS_OFFSET, 0, 0, 0);
    block_access(0, BLKDEV_BLOCK_OFFSET, 0, 0, 0);
    block_access(0, BLKDEV_DATA_OFFSET, 0, 1);

    uart_access(0, UART_STATUS, 0, 0, 64'h3c);
    uart_access(0, UART_RDATA, 0, 1);
    rx_data = 8'h93; rx_valid = 1; tick(); rx_valid = 0; #1;
    check(!rx_ready, "RX backpressure while full");
    uart_access(0, UART_RDATA, 0, 0, 64'h93); uart_access(0, UART_RDATA, 0, 1);
    uart_access(1, UART_WDATA, 64'h11223344556677a5, 0);
    check(tx_valid && tx_data == 8'ha5, "TX low byte stable under backpressure");
    uart_access(1, UART_WDATA, 0, 1);
    tx_ready = 1; tick(); tx_ready = 0; #1; check(!tx_valid, "TX consumed once");
    uart_access(1, UART_STATUS, 0, 1);
    uart_access(1, UART_RDATA, 0, 1);
    uart_access(0, UART_WDATA, 0, 1);
    uart_req_bytes = 8; uart_access(1, UART_WDATA, 0, 1); uart_req_bytes = 4;
    uart_req_ordinary = 0; uart_access(1, UART_WDATA, 0, 1); uart_req_ordinary = 1;
    uart_access(1, UART_WDATA + 1, 0, 1); uart_access(0, 0, 0, 1);
    uart_access(1, UART_WDATA, 1, 0); reset = 1; tick(); reset = 0; #1;
    check(!tx_valid && rx_ready, "UART reset clears both queues");

    address = VosPhysAddrBits'(VosDtbAddress);
    #1;
    check(dtb_hit && !route_error && !aperture_hit, "DTB read route");
    route_write = 1; #1; check(route_error, "DTB write refusal"); route_write = 0;
    route_fetch = 1; #1; check(route_error, "DTB fetch refusal"); route_fetch = 0;
    address = VosPhysAddrBits'(VosApertures[VosApBootRom].base - 4); #1;
    check(route_error, "DTB boundary crossing refusal");
    address = VosPhysAddrBits'(VosApertures[VosApUart].base); byte_count = 4; #1;
    check(aperture_hit && int'(aperture_index) == VosApUart && !route_error, "UART aperture route");
    byte_count = 8;
    address = VosPhysAddrBits'(VosApertures[VosApRevocation].base); #1;
    check(aperture_hit && int'(aperture_index) == VosApRevocation && !route_error,
          "revocation aperture first word");
    address = VosPhysAddrBits'(VosApertures[VosApRevocation].base + VosApertures[VosApRevocation].size - 8);
    #1;
    check(aperture_hit && int'(aperture_index) == VosApRevocation && !route_error,
          "revocation aperture last word");
    address += 4; #1;
    check(!aperture_hit && route_error, "revocation aperture boundary crossing refusal");
    address += 4; #1;
    check(!aperture_hit && route_error, "revocation aperture end refusal");
    address = VosPhysAddrBits'(VosApertures[VosApClint].base + VosApertures[VosApClint].size); #1;
    check(route_error, "unclaimed IO decode error");
    byte_count = 0; #1; check(route_error, "zero-width route refusal");
    $display("device wrappers: %0d assertions PASS", checks);
    $finish;
  end
endmodule
