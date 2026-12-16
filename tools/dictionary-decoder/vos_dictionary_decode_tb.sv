// SPDX-License-Identifier: Apache-2.0

module vos_dictionary_decode_tb;

  localparam logic [31:0] Dictionary [0:3] = '{
    32'h00000013, 32'h12300093, 32'h45600113, 32'h78900193
  };

  logic [127:0] bundle;
  logic [2:0] slot;
  logic format_trap;
  logic [31:0] word;
  logic [1:0] slots;

  vos_dictionary_decode #(.DictionaryEntries(4), .DictionaryWords(Dictionary)) dut (
    .bundle_i(bundle), .slot_i(slot), .format_trap_o(format_trap),
    .word_o(word), .slots_o(slots)
  );

  initial begin
    string vectors_path;
    string line;
    int fd;
    int count;
    int unsigned input_slot;
    int unsigned expected_trap;
    logic [31:0] expected_word;
    int unsigned expected_slots;

    if (!$value$plusargs("vectors=%s", vectors_path)) begin
      $fatal(1, "expected +vectors=<path>");
    end
    fd = $fopen(vectors_path, "r");
    if (fd == 0) begin
      $fatal(1, "could not open %s", vectors_path);
    end

    count = 0;
    while ($fgets(line, fd) != 0) begin
      if ($sscanf(line, "%h %h %h %h %h", bundle, input_slot, expected_trap,
                  expected_word, expected_slots) != 5 || input_slot > 7
          || expected_trap > 1 || expected_slots > 2) begin
        $fatal(1, "malformed vector at line %0d", count + 1);
      end
      slot = 3'(input_slot);
      #1;
      if ({format_trap, word, slots} !== {1'(expected_trap), expected_word, 2'(expected_slots)}) begin
        $fatal(1, "line %0d bundle %032h slot %0d: got %h %08h %h, expected %h %08h %h",
               count + 1, bundle, slot, format_trap, word, slots,
               expected_trap, expected_word, expected_slots);
      end
      count++;
    end
    $fclose(fd);
    if (count == 0) begin
      $fatal(1, "empty vector file");
    end
    $display("checked %0d dictionary decode vectors", count);
    $finish;
  end

endmodule : vos_dictionary_decode_tb
