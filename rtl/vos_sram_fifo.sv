// SPDX-License-Identifier: Apache-2.0
// [Standalone scalar SRAM path](../docs/hardware/core-port-contract.md#standalone-scalar-sram-path)
module vos_sram_fifo #(
  parameter int unsigned RowBits = 3,
  parameter int unsigned Depth = 4
) (
  input logic clk_i, reset_i,
  input logic store_i, end_run_i,
  output logic ready_o, empty_o,
  input logic [RowBits-1:0] row_i,
  input logic [1:0] word_i,
  input logic [63:0] data_i,
  input logic [7:0] be_i,
  input logic tag_i,

  // Probe the requested granule before the edge, including a departing head.
  output logic [7:0] forward_be_o,
  output logic [63:0] forward_data_o,
  output logic forward_tag_o,

  // A slot is a grant for one complete codeword update on this edge.
  input logic slot_i,
  output logic issue_o,
  output logic [RowBits-1:0] issue_row_o,
  output logic [3:0][7:0] issue_be_o,
  output logic [3:0][63:0] issue_data_o,
  output logic [3:0] issue_tags_o
);
  typedef struct packed {
    logic [RowBits-1:0] row;
    logic [3:0][7:0] be;
    logic [3:0][63:0] data;
    logic [3:0] tags;
  } entry_t;
  localparam int unsigned CountBits = $clog2(Depth + 1);
  entry_t queue_q [Depth], queue_d [Depth];
  entry_t tail, incoming;
  logic [CountBits-1:0] count_q;
  logic in_run_q, combine, accept;
  int unsigned retained;

  initial begin
    if (Depth == 0 || RowBits == 0) $fatal(1, "empty SRAM FIFO geometry");
  end

  assign empty_o = count_q == 0;
  assign issue_o = !reset_i && slot_i && !empty_o;
  assign issue_row_o = issue_o ? queue_q[0].row : '0;
  assign issue_be_o = issue_o ? queue_q[0].be : '0;
  assign issue_data_o = issue_o ? queue_q[0].data : '0;
  assign issue_tags_o = issue_o ? queue_q[0].tags : '0;

  // The currently issued entry is immutable. Only a surviving tail can
  // coalesce, and only across consecutive stores to that same codeword.
  assign retained = int'(count_q) - int'(issue_o);
  assign tail = queue_q[empty_o ? 0 : int'(count_q) - 1];
  assign combine = in_run_q && retained != 0 && tail.row == row_i;
  assign ready_o = !reset_i && (retained < Depth || combine);
  assign accept = store_i && ready_o;

  always_comb begin
    incoming = combine ? tail : '0;
    incoming.row = row_i;
    incoming.be[word_i] |= be_i;
    incoming.tags[word_i] = tag_i && (&be_i);
    for (int b = 0; b < 8; b++)
      if (be_i[b]) incoming.data[word_i][8*b +: 8] = data_i[8*b +: 8];

    queue_d = queue_q;
    if (issue_o) begin
      for (int i = 1; i < Depth; i++) queue_d[i-1] = queue_q[i];
      queue_d[Depth-1] = '0;
    end
    if (accept) queue_d[retained - int'(combine)] = incoming;
  end

  always_ff @(posedge clk_i) begin
    if (reset_i) begin
      count_q <= '0;
      in_run_q <= 1'b0;
      queue_q <= '{default:'0};
    end else begin
      count_q <= CountBits'(retained + int'(accept && !combine));
      queue_q <= queue_d;
      if (end_run_i || (retained == 0 && !accept)) in_run_q <= 1'b0;
      else if (accept) in_run_q <= 1'b1;
    end
  end

  // Scan in age order. Every touched byte and the tag of every touched
  // granule take their last value, even when a row recurs after other rows.
  always_comb begin
    forward_be_o = '0;
    forward_data_o = '0;
    forward_tag_o = 1'b0;
    for (int unsigned i = 0; i < Depth; i++) begin
      if (i < int'(count_q) && queue_q[i].row == row_i &&
          queue_q[i].be[word_i] != 0) begin
        forward_tag_o = queue_q[i].tags[word_i];
        for (int b = 0; b < 8; b++) begin
          if (queue_q[i].be[word_i][b]) begin
            forward_be_o[b] = 1'b1;
            forward_data_o[8*b +: 8] = queue_q[i].data[word_i][8*b +: 8];
          end
        end
      end
    end
  end
endmodule
