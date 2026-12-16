// SPDX-License-Identifier: Apache-2.0
// [Reference geometry](../docs/hardware/isa-profile.md#11-the-instruction-encoding)

module vos_dictionary_decode #(
  parameter int unsigned DictionaryEntries = 1,
  parameter logic [31:0] DictionaryWords [0:DictionaryEntries-1] = '{32'h00000013}
) (
  input  logic [127:0] bundle_i,
  input  logic [2:0]   slot_i,
  output logic         format_trap_o,
  output logic [31:0]  word_o,
  output logic [1:0]   slots_o
);

  // The composition supplies a dense ROM of 1 to 65536 canonical words.
  // Slot 7 represents an entry outside the seven payload slots.
  logic [6:0] escape_starts;
  logic [6:0] continuations;
  logic malformed_header;
  logic [6:0] slot_bit;
  logic [15:0] index;

  assign escape_starts = bundle_i[6:0];
  assign continuations = {escape_starts[5:0], 1'b0};
  assign malformed_header = (|bundle_i[15:7]) | escape_starts[6]
                            | (|(escape_starts & continuations));
  assign slot_bit = {slot_i + 3'd1, 4'b0000};

  always_comb begin
    format_trap_o = 1'b1;
    word_o = '0;
    slots_o = '0;
    index = '0;

    if (!malformed_header && slot_i != 3'd7 && !continuations[slot_i]) begin
      if (escape_starts[slot_i]) begin
        // The first slot carries the low half of the canonical instruction.
        word_o = bundle_i[slot_bit +: 32];
        slots_o = 2'd2;
        format_trap_o = 1'b0;
      end else begin
        index = bundle_i[slot_bit +: 16];
        if (int'(index) < DictionaryEntries) begin
          word_o = DictionaryWords[int'(index)];
          slots_o = 2'd1;
          format_trap_o = 1'b0;
        end
      end
    end
  end

endmodule : vos_dictionary_decode
