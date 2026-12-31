// SPDX-License-Identifier: Apache-2.0
// [Fence retirement](../docs/hardware/core-port-contract.md#scalar-fence-retirement)
module vos_scalar_fence #(
  parameter int unsigned TemporalCycles = 32
) (
  input logic clk_i, rst_ni,
  input logic head_i, temporal_i, stores_done_i, fifo_empty_i,
  output logic ready_o, expired_o
);
  localparam int unsigned Bits = TemporalCycles > 1 ? $clog2(TemporalCycles) : 1;
  logic [Bits-1:0] elapsed_q;
  logic timed, last, drained;

  initial if (TemporalCycles == 0) $fatal(1, "zero temporal fence budget");

  // Count the first valid commit-head cycle even with no stores. The
  // external FIFO can still hold writes already acknowledged on AXI.
  assign timed = head_i && temporal_i;
  assign last = elapsed_q == Bits'(TemporalCycles - 1);
  assign drained = stores_done_i && fifo_empty_i;
  assign ready_o = drained && (!timed || last);
  assign expired_o = timed && last && !drained;

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) elapsed_q <= '0;
    else if (!timed || last) elapsed_q <= '0;
    else elapsed_q <= elapsed_q + 1'b1;
  end
endmodule
