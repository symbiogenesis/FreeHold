// SPDX-License-Identifier: Apache-2.0
// [Standalone scalar SRAM path](../docs/hardware/core-port-contract.md#standalone-scalar-sram-path)
module vos_sram_path
  import vos_soc_map_pkg::*;
#(
  parameter logic [63:0] Base = VosRevocationBase,
  parameter int unsigned Rows = 8,
  parameter int unsigned Depth = 4,
  parameter int unsigned IndexBits = 12,
  parameter int unsigned IdBits = 1,
  localparam int unsigned RowBits = Rows > 1 ? $clog2(Rows) : 1
) (
  input logic clk_i, reset_i,
  input logic drain_i, slot_i,
  output logic drained_o, wbuffer_empty_o,

  // One caller selects the next operation in program order. Stores have
  // the complete address now. Loads supply the high bits at tag_valid_i.
  input logic data_req_i, data_we_i, authorized_i,
  input logic [IndexBits-1:0] address_index_i,
  input logic [63:IndexBits] address_tag_i,
  input logic [IdBits-1:0] data_id_i,
  input logic [4:0] bytes_i,
  input logic [7:0] data_be_i,
  input logic [63:0] data_wdata_i,
  input logic data_wuser_i,
  input logic tag_valid_i, kill_req_i, strip_tag_i,
  output logic data_gnt_o, store_error_o,
  output logic data_rvalid_o, load_error_o,
  output logic [IdBits-1:0] data_rid_o,
  output logic [63:0] data_rdata_o,
  output logic data_ruser_o, data_strip_tag_o,

  // Connect to the [mapped port](vos_device_port.sv). Sample its bitmap
  // with the selected and permission-stripped value before the response edge.
  output logic [63:0] load_data_o,
  output logic load_tag_o,
  input logic [63:0] filtered_data_i,
  input logic filtered_tag_i,

  // The raw observation and filtered result refer to the same response.
  output logic [63:0] raw_data_o,
  output logic raw_tag_o, forwarded_o,
  output logic issue_o,
  output logic [RowBits-1:0] issue_row_o,
  output logic [3:0][7:0] issue_be_o,
  output logic [3:0][63:0] issue_data_o,
  output logic [3:0] issue_tags_o
);
  localparam logic [63:0] WindowEnd = Base + (64'(Rows) << 5);
  initial begin
    logic found;
    found = 1'b0;
    if (Base[4:0] != 0 || Base >= WindowEnd || IndexBits < 5 ||
        IndexBits >= VosPhysAddrBits || IdBits == 0)
      $fatal(1, "invalid scalar SRAM window");
    for (int i = 0; i < VosRegionCount; i++) begin
      if (VosRegions[i].base <= Base && WindowEnd <= VosRegions[i].base + VosRegions[i].size &&
          VosRegions[i].first_class && !VosRegions[i].io &&
          VosRegions[i].writable && VosRegions[i].readable)
        found = 1'b1;
    end
    if (!found) $fatal(1, "SRAM window requires writable first-class memory");
    for (int i = 0; i < VosApertureCount; i++) begin
      if (VosApertures[i].base < WindowEnd && Base < VosApertures[i].base + VosApertures[i].size)
        $fatal(1, "SRAM window overlaps a device");
    end
  end

  logic pending_q;
  logic [IndexBits-1:0] index_q;
  logic [IdBits-1:0] id_q;
  logic [4:0] bytes_q, bytes;
  logic [63:0] addr;
  logic [RowBits-1:0] row;
  logic [1:0] word_index;
  logic [7:0] lanes;
  logic allowed, legal_store, store, ready, start_load, finish_load, read_ok;
  logic [7:0] forward_be;
  logic [63:0] forward_data;
  logic forward_tag, raw_tag, strip;

  assign bytes = pending_q ? bytes_q : bytes_i;
  assign addr = {address_tag_i, pending_q ? index_q : address_index_i};
  assign row = allowed ? RowBits'((addr - Base) >> 5) : '0;
  assign word_index = addr[4:3];
  always_comb begin
    case (bytes)
      1: lanes = 8'h01 << addr[2:0];
      2: lanes = addr[0] ? '0 : 8'h03 << addr[2:0];
      4: lanes = |addr[1:0] ? '0 : 8'h0f << addr[2:0];
      8: lanes = |addr[2:0] ? '0 : 8'hff;
      default: lanes = '0;
    endcase
  end
  // Aligned scalar accesses cannot straddle a codeword-aligned window edge.
  // Compare the whole address before narrowing to the row offset.
  assign allowed = authorized_i && addr >= Base && addr < WindowEnd && lanes != 0;
  assign legal_store = allowed && data_be_i == lanes;
  assign data_gnt_o = !reset_i && !drain_i && !pending_q && data_req_i &&
                      (!data_we_i || !legal_store || ready);
  assign store = data_gnt_o && data_we_i && legal_store;
  assign store_error_o = data_gnt_o && data_we_i && !legal_store;
  assign start_load = data_gnt_o && !data_we_i;
  assign finish_load = !reset_i && pending_q && tag_valid_i && !kill_req_i;
  assign read_ok = finish_load && allowed;
  assign drained_o = !reset_i && drain_i && wbuffer_empty_o && !pending_q && !data_rvalid_o;

  vos_sram_fifo #(.RowBits(RowBits), .Depth(Depth)) fifo(
    .clk_i, .reset_i, .slot_i, .store_i(store), .ready_o(ready),
    .end_run_i(start_load || store_error_o || drain_i), .empty_o(wbuffer_empty_o),
    .row_i(row), .word_i(word_index), .data_i(data_wdata_i), .be_i(data_be_i),
    .tag_i(data_wuser_i), .forward_be_o(forward_be), .forward_data_o(forward_data),
    .forward_tag_o(forward_tag), .issue_o, .issue_row_o, .issue_data_o, .issue_be_o,
    .issue_tags_o);

  // Flat storage for this bounded instance. An issued entry replaces only
  // enabled bytes and updates the tag of every touched granule on that edge.
  logic [3:0][63:0] memory_q [Rows];
  logic [3:0] tags_q [Rows];
  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      memory_q <= '{default:'0};
      tags_q <= '{default:'0};
    end else if (issue_o) begin
      for (int w = 0; w < 4; w++) begin
        if (|issue_be_o[w]) tags_q[issue_row_o][w] <= issue_tags_o[w];
        for (int b = 0; b < 8; b++)
          if (issue_be_o[w][b])
            memory_q[issue_row_o][w][8*b +: 8] <= issue_data_o[w][8*b +: 8];
      end
    end
  end

  // The raw tag follows the last touching store even if its byte coverage
  // was partial. A byte-wise merge must never reconstruct a tag.
  always_comb begin
    load_data_o = '0;
    if (read_ok) begin
      for (int b = 0; b < 8; b++)
        load_data_o[8*b +: 8] = forward_be[b] ? forward_data[8*b +: 8]
                                              : memory_q[row][word_index][8*b +: 8];
    end
  end
  assign raw_tag = read_ok && ((|forward_be) ? forward_tag : tags_q[row][word_index]);
  assign strip = strip_tag_i || bytes != 8;
  assign load_tag_o = raw_tag && !strip;

  always_ff @(posedge clk_i) begin
    if (reset_i || (pending_q && (kill_req_i || tag_valid_i))) begin
      pending_q <= 1'b0;
      index_q <= '0;
      bytes_q <= '0;
      id_q <= '0;
    end else if (start_load) begin
      pending_q <= 1'b1;
      index_q <= address_index_i;
      bytes_q <= bytes_i;
      id_q <= data_id_i;
    end
    data_rvalid_o <= finish_load;
    load_error_o <= finish_load && !allowed;
    data_rid_o <= finish_load ? id_q : '0;
    data_rdata_o <= read_ok ? filtered_data_i : '0;
    data_ruser_o <= load_tag_o && filtered_tag_i;
    data_strip_tag_o <= read_ok && strip;
    raw_data_o <= load_data_o;
    raw_tag_o <= raw_tag;
    forwarded_o <= read_ok && (|forward_be);
  end
endmodule
