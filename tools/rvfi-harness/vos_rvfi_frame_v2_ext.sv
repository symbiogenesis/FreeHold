// SPDX-License-Identifier: Apache-2.0
//
// Extended version-2 RVFI frame writer for R2d/R3 supporting full 64-effect
// retirements (32-register `cclear`, multi-beat `cbo.zero`, and complete trap
// frames with `mepc`/`mcause`/`mtval`/`capex_tval`), plus optional UART TX and
// HTIF `tohost` sideband capture. Keeps [vos_rvfi_frame_v2.sv](vos_rvfi_frame_v2.sv)
// unchanged.

module vos_rvfi_frame_v2_ext #(
    parameter int unsigned NRET = 1,
    parameter int unsigned MaxEffects = 64,
    parameter logic [63:0] Hart = '0,
    parameter string Path = "rtl-ext.frame"
) (
    input logic                            clk_i,
    input logic                            rst_ni,
    input logic                            finish_i,
    input logic [NRET-1:0]                 valid_i,
    input logic [NRET-1:0]                 trap_i,
    input logic [NRET-1:0][63:0]           order_i,
    input logic [NRET-1:0][63:0]           pc_i,
    input logic [NRET-1:0][63:0]           next_pc_i,
    input logic [NRET-1:0][31:0]           insn_i,
    input logic [NRET-1:0][31:0]           effect_count_i,
    input vos_rvfi_frame_v2_pkg::effect_t  effects_i [NRET][MaxEffects],
    input logic                            uart_tx_valid_i,
    input logic [7:0]                      uart_tx_data_i,
    input logic                            htif_valid_i,
    input logic [63:0]                     htif_data_i
);
  import vos_rvfi_frame_v2_pkg::*;

  int fd;
  logic [63:0] retired;
  logic [63:0] effects;
  logic [63:0] console_bytes;
  logic htif_seen;
  logic [63:0] htif_value;
  logic closed;
  string path;

  function automatic string effect_text(effect_t effect);
    string tag_value;
    string value;
    string address;
    string direction;
    int address_digits;
    int width;

    case (effect.kind)
      RegisterWrite, SpecialWrite: begin
        direction = effect.kind == RegisterWrite ? "X" : "S";
        tag_value = $sformatf("%0d %h", effect.tag, effect.value[63:0]);
        return $sformatf("%s %0d %s", direction, effect.index, tag_value.toupper());
      end
      CsrWrite: begin
        value = $sformatf("C %h %h", effect.index, effect.value[63:0]);
        return value.toupper();
      end
      MemoryRead, MemoryWrite: begin
        width = int'(effect.byte_width);
        address_digits = int'(effect.address_digits);
        if (width < 1 || width > MaxMemoryBytes ||
            address_digits < 1 || address_digits > 16 ||
            effect.address >> (4 * address_digits) != 0) begin
          $fatal(1, "version 2 ext memory effect exceeds writer bounds");
        end
        direction = effect.kind == MemoryRead ? "R" : "W";
        address = $sformatf("%h", effect.address);
        value = $sformatf("%h", effect.value);
        return $sformatf("%s %s %0d %0d %s", direction,
                         address.substr(16 - address_digits, 15).toupper(),
                         width, effect.tag,
                         value.substr(2 * (MaxMemoryBytes - width),
                                      2 * MaxMemoryBytes - 1).toupper());
      end
      Trap: return $sformatf("T %0d %0d", effect.value[63], effect.value[62:0]);
      default: $fatal(1, "version 2 ext effect has an unknown kind");
    endcase
    return "";
  endfunction

  initial begin
    string header;
    path = Path;
    void'($value$plusargs("frame=%s", path));
    fd = $fopen(path, "wb");
    if (fd == 0) $fatal(1, "cannot open the ext frame %s", path);
    header = $sformatf("%h", Hart);
    $fwrite(fd, "vos-rtl-rvfi 2 %s\n", header.toupper());
  end

  always_ff @(posedge clk_i) begin
    if (!rst_ni) begin
      retired <= '0;
      effects <= '0;
      console_bytes <= '0;
      htif_seen <= 1'b0;
      htif_value <= '0;
      closed <= 1'b0;
    end else if (!closed) begin
      automatic logic [63:0] next_retired = retired;
      automatic logic [63:0] next_effects = effects;
      automatic logic [63:0] next_console = console_bytes;
      automatic logic next_htif_seen = htif_seen;
      automatic logic [63:0] next_htif_val = htif_value;
      for (int port = 0; port < int'(NRET); port++) begin
        if (!valid_i[port] && !trap_i[port] && effect_count_i[port] != 0) begin
          $fatal(1, "version 2 ext effect without an owning retirement");
        end
        if (valid_i[port] || trap_i[port]) begin
          automatic string order_text = $sformatf("%h", order_i[port]);
          automatic string fetch = $sformatf("%h %h %h", pc_i[port], next_pc_i[port],
                                              insn_i[port]);
          if (effect_count_i[port] > MaxEffects) begin
            $fatal(1, "version 2 ext retirement exceeds MaxEffects");
          end
          $fwrite(fd, "P %s %s %0d %0d\n", order_text.toupper(), fetch.toupper(),
                  trap_i[port], effect_count_i[port]);
          for (int unsigned i = 0; i < effect_count_i[port]; i++) begin
            $fwrite(fd, "D %s %0d %s\n", order_text.toupper(), i,
                    effect_text(effects_i[port][i]));
          end
          next_retired = next_retired + 64'd1;
          next_effects = next_effects + 64'(effect_count_i[port]);
        end
      end
      if (uart_tx_valid_i) begin
        $fwrite(fd, "U %02X\n", uart_tx_data_i);
        next_console = next_console + 64'd1;
      end
      if (htif_valid_i) begin
        next_htif_seen = 1'b1;
        next_htif_val = htif_data_i;
        $fwrite(fd, "H %016X\n", htif_data_i);
      end
      retired <= next_retired;
      effects <= next_effects;
      console_bytes <= next_console;
      htif_seen <= next_htif_seen;
      htif_value <= next_htif_val;
      if (finish_i) begin
        $fwrite(fd, "E %0d %0d\n", next_retired, next_effects);
        $fclose(fd);
        closed <= 1'b1;
      end
    end
  end
endmodule
