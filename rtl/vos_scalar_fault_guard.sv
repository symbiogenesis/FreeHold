// SPDX-License-Identifier: Apache-2.0
// [Nested traps and late stores](../docs/hardware/core-port-contract.md#scalar-fail-stop)
module vos_scalar_fault_guard (
  input logic clk_i, rst_ni,
  input logic memory_failure_i, trap_i, interrupt_i, mret_i,
  output logic take_trap_o, halt_o, stopped_o, fail_stop_o, trap_live_o
);
  logic trap_live_q;
  assign trap_live_o = trap_live_q;

  // Trap detection consumes the commit decision. Do not feed the
  // combinational nested-fault decision back into that same decision.
  // The faulting instruction already cannot retire.
  assign halt_o = stopped_o || memory_failure_i;
  assign take_trap_o = trap_i && !trap_live_q && !halt_o;
  assign fail_stop_o = halt_o || (trap_i && !interrupt_i && trap_live_q);

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      trap_live_q <= 1'b0;
      stopped_o <= 1'b0;
    end else begin
      stopped_o <= fail_stop_o;
      if (take_trap_o) trap_live_q <= 1'b1;
      else if (!fail_stop_o && mret_i) trap_live_q <= 1'b0;
    end
  end
endmodule
