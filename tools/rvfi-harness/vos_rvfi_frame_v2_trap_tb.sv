// SPDX-License-Identifier: Apache-2.0
//
// Exercise [vos_rvfi_frame_v2_ext.sv](vos_rvfi_frame_v2_ext.sv) across:
// 1. Full 32-register `cclear` retirement (32 ordered X effects),
// 2. Multi-beat `cbo.zero` retirement (8 x 8-byte = 64-byte ordered zero beats),
// 3. Capability fault trap retirement (`mepc`/`mcause`/`mtval` + `capex_tval` + `T` record),
// 4. UART TX console capture and HTIF `tohost` exit capture.

module vos_rvfi_frame_v2_trap_tb;
  import vos_rvfi_frame_v2_pkg::*;

  localparam int MaxEffects = 64;
  logic clk = 1'b0;
  logic rst_n = 1'b0;
  logic finish = 1'b0;
  logic [0:0] valid = '0;
  logic [0:0] trap = '0;
  logic [0:0][63:0] order = '0;
  logic [0:0][63:0] pc = '0;
  logic [0:0][63:0] next_pc = '0;
  logic [0:0][31:0] insn = '0;
  logic [0:0][31:0] effect_count = '0;
  effect_t effects[1][MaxEffects];
  logic uart_tx_valid = 1'b0;
  logic [7:0] uart_tx_data = 8'h00;
  logic htif_valid = 1'b0;
  logic [63:0] htif_data = 64'd0;

  vos_rvfi_frame_v2_ext #(.NRET(1), .MaxEffects(MaxEffects), .Hart(64'h0)) writer (
      .clk_i(clk),
      .rst_ni(rst_n),
      .finish_i(finish),
      .valid_i(valid),
      .trap_i(trap),
      .order_i(order),
      .pc_i(pc),
      .next_pc_i(next_pc),
      .insn_i(insn),
      .effect_count_i(effect_count),
      .effects_i(effects),
      .uart_tx_valid_i(uart_tx_valid),
      .uart_tx_data_i(uart_tx_data),
      .htif_valid_i(htif_valid),
      .htif_data_i(htif_data)
  );

  task automatic tick();
    #1 clk = 1'b1;
    #1 clk = 1'b0;
  endtask

  initial begin
    // Reset cycle.
    tick();
    rst_n = 1'b1;
    valid = '0;
    trap = '0;
    effect_count = '0;
    if ($test$plusargs("unattached-effect")) begin
      effect_count[0] = 1;
      tick();
      $finish;
    end
    tick();

    // Retirement 0: full 32-register `cclear` (x1..x31 + x0 clear representation).
    valid[0] = 1'b1;
    trap[0] = 1'b0;
    order[0] = 64'd0;
    pc[0] = 64'h80000000;
    next_pc[0] = 64'h80000004;
    insn[0] = 32'h0000100b;
    effect_count[0] = 32'd31;
    for (int i = 0; i < 31; i++) begin
      effects[0][i] = '{kind: RegisterWrite, index: 12'(i + 1), tag: 1'b0, value: '0, default: '0};
    end
    uart_tx_valid = 1'b1;
    uart_tx_data = 8'h4f; // 'O'
    tick();

    // Retirement 1: 8-beat `cbo.zero` (64 bytes across 8 consecutive granules).
    order[0] = 64'd1;
    pc[0] = 64'h80000004;
    next_pc[0] = 64'h80000008;
    insn[0] = 32'h0045200f;
    effect_count[0] = 32'd8;
    for (int i = 0; i < 8; i++) begin
      effects[0][i] = '{
        kind: MemoryWrite,
        address: 64'h80002000 + 64'(i * 8),
        address_digits: 5'd9,
        byte_width: 7'd8,
        tag: 1'b0,
        value: '0,
        default: '0
      };
    end
    uart_tx_valid = 1'b1;
    uart_tx_data = 8'h4b; // 'K'
    tick();

    // Retirement 2: capability fault trap (`mcause=28`, `capex_tval=(5<<5)|2=0x0a2` or custom).
    valid[0] = 1'b0;
    trap[0] = 1'b1;
    order[0] = 64'd2;
    pc[0] = 64'h80000008;
    next_pc[0] = 64'h80000800;
    insn[0] = 32'h00053083;
    effect_count[0] = 32'd4;
    effects[0][0] = '{kind: SpecialWrite, index: 12'd31, tag: 1'b1,
                      value: 512'hc800000080000008, default: '0};
    effects[0][1] = '{kind: CsrWrite, index: 12'h342, value: 512'd28, default: '0};
    effects[0][2] = '{kind: CsrWrite, index: 12'h343, value: 512'h0000000000000142, default: '0};
    effects[0][3] = '{kind: Trap, value: 512'd28, default: '0};
    uart_tx_valid = 1'b0;
    htif_valid = 1'b1;
    htif_data = 64'd1; // HTIF exit 0 ((0 << 1) | 1)
    finish = 1'b1;
    tick();
    tick();
    $finish;
  end
endmodule
