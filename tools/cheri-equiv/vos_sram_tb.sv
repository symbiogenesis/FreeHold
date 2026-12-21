// SPDX-License-Identifier: Apache-2.0
// [Standalone scalar SRAM path](../../docs/hardware/core-port-contract.md#standalone-scalar-sram-path)
module vos_sram_tb;
  import vos_soc_map_pkg::*;
  localparam logic [63:0] Base = VosRevocationBase;
  localparam int unsigned Rows = 7;
  localparam int unsigned Size = Rows * 32;
  localparam logic [63:0] Limit = Base + 64'(Size);
  localparam logic [63:0] Pattern = 64'h7766554433221100;
  logic clk = 0, reset = 1, slot = 0, drain = 0, drained, empty;
  logic req = 0, wr = 0, allow = 1, high_valid = 0, kill = 0, strip = 0;
  logic [63:0] addr = 0, data = 0;
  logic [4:0] bytes = 0;
  logic [7:0] be = 0;
  logic wtag = 0, id = 0, gnt, store_error, valid, load_error, rid;
  logic [63:0] delivered, raw_data, before_filter, after_filter;
  logic rtag, stripped, raw_tag, forwarded, before_tag, after_tag;
  logic issue;
  logic [2:0] issue_row;
  logic [31:0] issue_mask;
  logic [255:0] issue_data;
  logic [3:0] issue_tags;
  logic publish = 0, pio_ready, pio_valid, pio_error, pio_tag, route_bitmap, bitmap;
  logic [63:0] bitmap_bits = 0, pio_data;
  logic [3:0] pio_id;
  logic route_uart, route_block, uart, block_req, rx_ready, tx_valid;
  logic [7:0] tx_data;
  logic backend_request, backend_commit, backend_tear;
  logic [1:0] command;
  logic [63:0] backend_block, payload;

  vos_sram_path #(.Base(Base), .Rows(Rows), .Depth(3)) path(
    .clk_i(clk), .reset_i(reset), .slot_i(slot), .drain_i(drain),
    .drained_o(drained), .wbuffer_empty_o(empty),
    .data_req_i(req), .data_we_i(wr), .authorized_i(allow),
    .address_index_i(addr[11:0]), .address_tag_i(addr[63:12]), .data_id_i(id),
    .bytes_i(bytes), .data_be_i(be), .data_wdata_i(data), .data_wuser_i(wtag),
    .tag_valid_i(high_valid), .kill_req_i(kill), .strip_tag_i(strip),
    .data_gnt_o(gnt), .store_error_o(store_error),
    .data_rvalid_o(valid), .load_error_o(load_error), .data_rid_o(rid),
    .data_rdata_o(delivered), .data_ruser_o(rtag), .data_strip_tag_o(stripped),
    .load_data_o(before_filter), .load_tag_o(before_tag),
    .filtered_data_i(after_filter), .filtered_tag_i(after_tag),
    .raw_data_o(raw_data), .raw_tag_o(raw_tag), .forwarded_o(forwarded),
    .issue_o(issue), .issue_row_o(issue_row), .issue_be_o(issue_mask),
    .issue_data_o(issue_data), .issue_tags_o(issue_tags));

  vos_device_port devices(
    .clk_i(clk), .reset_i(reset), .req_valid_i(publish), .req_ready_o(pio_ready),
    .req_id_i(4'h5), .req_addr_i(VosApertures[VosApRevocation].base),
    .req_data_i(bitmap_bits), .req_bytes_i(5'd8), .req_strb_i(8'hff),
    .req_authorized_i(1'b1), .req_ordinary_i(1'b1), .req_write_i(1'b1),
    .req_fetch_i(1'b0), .req_tag_i(1'b0), .rsp_valid_o(pio_valid),
    .rsp_ready_i(1'b1), .rsp_id_o(pio_id), .rsp_error_o(pio_error),
    .rsp_tag_o(pio_tag), .rsp_data_o(pio_data), .route_uart_o(route_uart),
    .route_block_o(route_block), .uart_valid_o(uart), .block_valid_o(block_req),
    .route_revocation_o(route_bitmap), .revocation_valid_o(bitmap),
    .load_data_i(before_filter), .load_tag_i(before_tag),
    .filtered_data_o(after_filter), .filtered_tag_o(after_tag),
    .rx_valid_i(1'b0), .rx_data_i('0), .rx_ready_o(rx_ready),
    .tx_valid_o(tx_valid), .tx_data_o(tx_data), .tx_ready_i(1'b0),
    .step_i(1'b0), .backend_error_i(1'b0), .backend_read_i('0),
    .backend_request_o(backend_request), .backend_commit_o(backend_commit),
    .backend_tear_o(backend_tear), .backend_command_o(command),
    .backend_block_o(backend_block), .backend_payload_o(payload));

  // This model has no FIFO or codeword representation. Apply accepted
  // stores immediately, in caller order, and compare both sides of the filter.
  logic [7:0] model [Size];
  logic tags [Size / 8];
  int checks = 0, reads = 0, writes = 0;
  task automatic check(input logic ok, input string why);
    checks++;
    if (ok !== 1'b1) $fatal(1, "check %0d at %h: %s", checks, addr, why);
  endtask

  task automatic tick;
    #1;
    check(!issue || (!reset && slot && !empty), "issue without a grant");
    clk = 1; #1; clk = 0; #1;
  endtask

  task automatic cold;
    reset = 1; #1;
    check(!gnt && !issue && !drained && !before_tag, "cold reset priority");
    tick();
    check(!valid && !rtag && !raw_tag && empty && !load_error, "pending work after reset");
    model = '{default:'0};
    tags = '{default:'0};
    reset = 0; slot = 0; drain = 0; req = 0; high_valid = 0; #1;
  endtask

  task automatic store(input logic [63:0] address, input int size,
                       input logic [63:0] value, input logic cap = 0,
                       input logic grant = 1, input logic error = 0,
                       input logic authorized = 1, input logic [7:0] flip = 0);
    int offset = int'(address - Base);
    int start = int'(address[2:0]);
    req = 1; wr = 1; addr = address; bytes = 5'(size); wtag = cap;
    allow = authorized; data = value; be = flip;
    for (int i = 0; i < 8; i++)
      if (i >= start && i < start + size) be[i] = !be[i];
    #1;
    check(gnt == grant && store_error == error, "store grant or refusal");
    tick();
    check(!valid, "unexpected load completion");
    if (grant && !error) begin
      for (int i = 0; i < size; i++) model[offset + i] = value[(start+i)*8 +: 8];
      tags[offset/8] = cap && size == 8;
      writes++;
    end
    wr = 0; req = 0; allow = 1; slot = 0;
  endtask

  task automatic read_word(input logic [63:0] address, input int size,
                           input logic via_fifo, input logic restricted = 0,
                           input logic revoked = 0, input logic error = 0,
                           input logic authorized = 1, input logic cancel = 0,
                           input logic issue_on_read = 0);
    int offset = int'(address - Base) & ~7;
    logic [63:0] expected = 0;
    logic expected_tag = 0;
    logic first_id = reads[0];
    req = 1; wr = 0; bytes = 5'(size); addr = address ^ 64'h1000;
    id = first_id; #1;
    check(gnt, "first phase refused");
    tick();
    // Conflicting input cannot replace the granted index, size or ID.
    addr = address ^ 64'h1f; id = !first_id; bytes = 0; wr = 1;
    #1;
    check(!gnt && !valid && !before_tag && before_filter == 0, "pending request leaked data");
    tick();
    req = 0; wr = 0; high_valid = 1; allow = authorized;
    strip = restricted; kill = cancel; slot = issue_on_read;
    if (!error && !cancel) begin
      for (int i = 0; i < 8; i++) expected[8*i +: 8] = model[offset+i];
      expected_tag = tags[offset/8];
    end
    #1;
    check(before_filter == expected && before_tag == (expected_tag && !restricted && size == 8),
          "wrong value delivered to the bitmap");
    if (issue_on_read) check(issue, "missing simultaneous write");
    tick();
    check(valid == !cancel && load_error == (error && !cancel), "load or cancellation status");
    check(cancel || rid == first_id, "response ID");
    check(raw_data == expected && raw_tag == expected_tag && delivered == expected, "data or raw tag");
    check(forwarded == (via_fifo && !error && !cancel), "unexpected response source");
    check(rtag == (expected_tag && !restricted && size == 8 && !revoked), "filtered tag");
    check(stripped == ((restricted || size != 8) && !error && !cancel), "strip echo");
    high_valid = 0; strip = 0; allow = 1; kill = 0; slot = 0;
    tick();
    check(!valid && !load_error && !rtag && !raw_tag && raw_data == 0, "response repeated");
    reads++;
  endtask

  task automatic head(input int row, input logic [31:0] mask,
                      input logic [3:0] marks, input logic [63:0] low);
    slot = 1; #1;
    check(issue && issue_row == 3'(row) && issue_mask == mask, "FIFO order or coverage");
    check(issue_tags == marks && issue_data[63:0] == low, "FIFO data or tag");
  endtask

  task automatic flush(input int count);
    drain = 1; slot = 0; req = 1; #1;
    check(!gnt && !issue && drained == (count == 0), "stalled drain");
    tick();
    slot = 1;
    for (int i = 0; i < count; i++) begin
      #1; check(!gnt && !drained && issue, "early drain completion");
      tick();
    end
    check(drained && empty && !gnt && !issue, "late drain completion");
    drain = 0; slot = 0; req = 0;
  endtask

  task automatic publish_bitmap(input logic [63:0] bits);
    publish = 1; bitmap_bits = bits; #1;
    check(pio_ready && route_bitmap && bitmap && !uart && !block_req, "bitmap routing");
    tick();
    check(pio_valid && !pio_error && !pio_tag && pio_id == 5, "bitmap response");
    publish = 0; tick();
  endtask

  // Hold an older grant across a drain. Only its completion or cancellation
  // can release the drain. A trailing address must not resurrect a kill.
  task automatic pending_drain(input logic cancel);
    req = 1; wr = 0; addr = Base; bytes = 8; #1;
    check(gnt, "pending drain setup");
    tick();
    drain = 1; #1;
    check(!drained && !gnt, "drain crossed a pending address");
    kill = cancel; high_valid = !cancel;
    tick();
    check(valid == !cancel && drained == cancel && !gnt, "drain response priority");
    kill = 0; high_valid = 1;
    tick();
    check(drained && !gnt && !valid, "late address accepted");
    req = 0; drain = 0; high_valid = 0;
  endtask

  // Enumerate every pair of legal placements within one granule. The slot
  // can precede or coincide with a tail update. The expected byte image is
  // independent of that choice and of the intervening unrelated store.
  task automatic overlap_pairs;
    for (int a = 1; a <= 8; a *= 2)
      for (int i = 0; i < 8; i += a)
        for (int b = 1; b <= 8; b *= 2)
          for (int j = 0; j < 8; j += b)
            for (int mode = 0; mode < 4; mode++) begin
              logic [63:0] word_addr;
              word_addr = Base + (((64'(i) + 64'(j)) % 4) << 3);
              store(word_addr, 8, 0, 1);
              store(word_addr + 64'(i), a, ~Pattern, 1);
              if (mode != 0) store(Base + 32, 8, Pattern, 1);
              if (mode == 3) store(word_addr + 64'(i), a, ~Pattern, 1);
              slot = mode[1];
              store(word_addr + 64'(j), b, Pattern, 1);
              read_word(word_addr, 8, 1);
              flush((mode == 0) ? 1 : (mode == 1) ? 3 : 2);
              read_word(word_addr, 8, 0);
            end
  endtask

  // Independent short capability with an interior cursor in the next granule.
  function automatic logic [63:0] capability(input logic [63:0] base);
    return (64'd1 << 59) | (64'd31 << 50) | ((base & 255) << 42)
           | (((base + 16) & 63) << 36) | (base + 8);
  endfunction

  initial begin
    logic [63:0] second;
    logic [63:0] bits;
    second = 0;
    for (int i = 0; i < VosRegionCount; i++)
      if (!VosRegions[i].io && !VosRegions[i].first_class) second = VosRegions[i].base;
    check(second != 0, "missing second-class control");
    cold();
    flush(0);
    pending_drain(0);
    pending_drain(1);
    read_word(Base, 8, 0);
    overlap_pairs();

    // Every aligned scalar size and lane. Overlapping partial writes to
    // a tagged word must clear its tag before and after the SRAM issue.
    for (int n = 1; n <= 8; n *= 2) begin
      for (int lane = 0; lane < 8; lane += n) begin
        store(Base, 8, Pattern, 1);
        store(Base + 64'(lane), n, ~Pattern, 1);
        read_word(Base + 64'(lane), n, 1);
        read_word(Base, 8, 1, 1);
        flush(1);
        read_word(Base, 8, 0);
      end
    end

    // An entire coalesced codeword with independent granule tags.
    for (int i = 0; i < 4; i++) store(Base + (64'(i) << 3), 8, Pattern + 64'(i), !i[0]);
    for (int i = 0; i < 4; i++) read_word(Base + (64'(i) << 3), 8, 1);
    head(0, '1, 4'b0101, Pattern); tick(); slot = 0;
    check(empty, "full codeword failed to coalesce");
    for (int i = 0; i < 4; i++) read_word(Base + (64'(i) << 3), 8, 0);

    // Three entries, recurring row, overlapping writes, and a full queue.
    // The rejected fourth entry can enter on the slot issuing the first.
    store(Base, 8, Pattern, 1);
    store(Base + 32, 8, ~Pattern, 1);
    store(Base + 2, 2, '1, 1);
    store(Base + 3, 1, '0);
    store(Base + 64, 8, 0, 0, 0);
    read_word(Base, 8, 1);
    read_word(Base + 32, 8, 1);
    read_word(Base + 64, 8, 0);
    head(0, 32'hff, 4'h1, Pattern);
    store(Base + 64, 8, '1, 1);
    head(1, 32'hff, 4'h1, ~Pattern); tick(); slot = 0;
    head(0, 32'h0c, 0, 64'hff0000); tick(); slot = 0;
    read_word(Base + 64, 8, 1, 0, 0, 0, 1, 0, 1);
    check(empty, "simultaneous load/issue did not drain");
    read_word(Base, 8, 0);
    read_word(Base + 64, 8, 0);

    // A lone departing head must commit unchanged. A new write to its row
    // occupies a fresh entry, even when the slot and grant coincide.
    store(Base, 8, Pattern, 1);
    head(0, 32'hff, 4'h1, Pattern);
    store(Base + 1, 1, '1, 1);
    read_word(Base, 8, 1);
    head(0, 32'h02, 0, 64'hff00); tick(); slot = 0;
    read_word(Base, 8, 0);

    // A load ends coalescing, even when the next store revisits the tail.
    store(Base, 8, '1, 1);
    read_word(Base, 8, 1);
    store(Base, 1, '0);
    read_word(Base, 8, 1);
    flush(2);
    read_word(Base, 8, 0);

    // Two physically adjacent words, one revoked base. Both stored cursors
    // differ from their bases and the load address differs from either.
    store(Base + 96, 8, capability(Base), 1);
    store(Base + 104, 8, capability(Base + 8), 1);
    read_word(Base + 96, 8, 1);
    read_word(Base + 96, 8, 1, 1);
    publish_bitmap(1);
    read_word(Base + 96, 8, 1, 0, 1);
    read_word(Base + 104, 8, 1);
    flush(1);
    read_word(Base + 96, 8, 0, 0, 1);
    read_word(Base + 104, 8, 0);
    publish_bitmap(0);
    read_word(Base + 96, 8, 0);

    // A failed operation must neither expose a colliding granule nor change it.
    for (int n = 0; n < 7; n++) begin
      case (n)
        0: bits = Base - 8;
        1: bits = Limit;
        2: bits = Base | (64'd1 << VosPhysAddrBits);
        3: bits = VosApertures[VosApUart].base;
        4: bits = second;
        5: bits = Base + 1;
        default: bits = Base;
      endcase
      store(bits, 8, '0, 0, 1, 1, n != 6);
      read_word(bits, 8, 0, 0, 0, 1, n != 6);
      check(empty, "refused store entered queue");
    end
    for (int n = 0; n < 32; n++) begin
      if (n != 1 && n != 2 && n != 4 && n != 8) begin
        store(Base, n, 0, 0, 1, 1);
        read_word(Base, n, 0, 0, 0, 1);
      end
    end
    for (int n = 1; n < 256; n++) store(Base, 8, 0, 0, 1, 1, 1, 8'(n));
    check(empty, "malformed strobe reached queue");
    read_word(Base, 8, 0);
    store(Limit - 1, 1, Pattern);
    read_word(Limit - 1, 1, 1);
    read_word(Limit - 8, 8, 1, 0, 0, 0, 1, 1);
    flush(1);
    read_word(Limit - 8, 8, 0);

    // Cold reset wins over a pending load, a buffered write and a slot.
    store(Base, 8, Pattern, 1);
    req = 1; wr = 0; addr = Base; bytes = 8; tick();
    req = 0; high_valid = 1; slot = 1;
    cold();
    for (int n = 0; n < Size; n += 8) read_word(Base + 64'(n), 8, 0);
    $display("scalar SRAM PASS: %0d checks, %0d accepted stores, %0d load attempts",
             checks, writes, reads);
    $finish;
  end
endmodule
