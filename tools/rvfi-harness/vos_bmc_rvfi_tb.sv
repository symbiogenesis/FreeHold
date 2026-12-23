// SPDX-License-Identifier: Apache-2.0

module vos_bmc_rvfi_tb;
  logic rvfi_valid, rvfi_trap, selected, mismatch;
  logic [31:0] rvfi_insn;
  logic [4:0] rvfi_rs1_addr, rvfi_rs2_addr, rvfi_rd_addr;
  logic [63:0] rvfi_rs1_rdata, rvfi_rs2_rdata, rvfi_rd_wdata;
  logic [63:0] rvfi_pc_rdata, rvfi_pc_wdata;
  logic [7:0] rvfi_mem_rmask, rvfi_mem_wmask;
  vos_bmc_rvfi dut (.*);

  task automatic check(input logic hit, bad, input string field);
    #1;
    if ({selected, mismatch} !== {hit, bad})
      $fatal(1, "%s insn=%h rs1=%h rs2=%h rd=%h expected %b%b, got %b%b",
             field, rvfi_insn, rvfi_rs1_rdata, rvfi_rs2_rdata, rvfi_rd_wdata,
             hit, bad, selected, mismatch);
  endtask

  task automatic control();
    rvfi_valid = 0;
    check(0, 0, "idle");
    rvfi_trap = 1;
    check(1, 1, "trap only");
    rvfi_valid = 1;
    check(1, 1, "valid and trap");
    rvfi_trap = 0;
    rvfi_rs1_addr ^= 1;
    check(1, 1, "rs1");
    rvfi_rs1_addr ^= 1;
    rvfi_rs2_addr ^= 1;
    check(1, 1, "rs2");
    rvfi_rs2_addr ^= 1;
    rvfi_rd_addr ^= 1;
    check(1, 1, "rd");
    rvfi_rd_addr ^= 1;
    rvfi_rd_wdata ^= 64'h8000_0000_0000_0000;
    check(1, 1, "writeback");
    rvfi_rd_wdata ^= 64'h8000_0000_0000_0000;
    rvfi_pc_wdata ^= 4;
    check(1, 1, "next PC");
    rvfi_pc_wdata ^= 4;
    rvfi_mem_rmask = 1;
    check(1, 1, "load");
    rvfi_mem_rmask = 0;
    rvfi_mem_wmask = 8'h80;
    check(1, 1, "store");
    rvfi_mem_wmask = 0;
    check(1, 0, "restored");
  endtask

  // Exercise every assignment of register numbers with both source values
  // zero. The oracle provides a non-discarded result for this operand pair.
  task automatic registers(input logic [16:0] key, input logic [63:0] result);
    for (int idx = 0; idx < 32768; idx++) begin
      {rvfi_rd_addr, rvfi_rs1_addr, rvfi_rs2_addr} = idx[14:0];
      rvfi_insn = {key[16:10], rvfi_rs2_addr, rvfi_rs1_addr, key[9:7],
                   rvfi_rd_addr, key[6:0]};
      rvfi_rd_wdata = rvfi_rd_addr == 0 ? 0 : result;
      check(1, 0, "registers");
    end
    rvfi_rs2_rdata = 1;
    check(1, 1, "same register with unequal values");
    rvfi_rs2_rdata = 0;
    rvfi_insn[24:7] = {10'b0, key[9:7], 5'b0};
    rvfi_rd_addr = 0;
    rvfi_rs1_addr = 0;
    rvfi_rs2_addr = 0;
    rvfi_rd_wdata = 0;
    check(1, 0, "x0");
    rvfi_rd_wdata = 1;
    check(1, 1, "x0 write");
    rvfi_rd_wdata = 0;
    rvfi_rs1_rdata = 1;
    rvfi_rs2_rdata = 1;
    check(1, 1, "x0 read");
  endtask

  initial begin
    string path;
    integer fd, count, expected, models, hits;
    logic [31:0] word;
    logic [63:0] lhs, rhs, result;
    if (!$value$plusargs("vectors=%s", path) ||
        !$value$plusargs("count=%d", expected) || expected <= 0 ||
        !$value$plusargs("models=%d", models) || models <= 0)
      $fatal(1, "missing RVFI vectors or counts");
    fd = $fopen(path, "r");
    if (fd == 0) $fatal(1, "could not open %s", path);
    rvfi_valid = 1;
    rvfi_trap = 0;
    rvfi_mem_rmask = 0;
    rvfi_mem_wmask = 0;
    for (count = 0; count < expected; count++) begin
      if ($fscanf(fd, "%h %h %h %h", word, lhs, rhs, result) != 4)
        $fatal(1, "incomplete vector %0d", count);
      rvfi_insn = word;
      rvfi_rs1_addr = 5;
      rvfi_rs2_addr = 29;
      rvfi_rd_addr = 12;
      rvfi_rs1_rdata = lhs;
      rvfi_rs2_rdata = rhs;
      rvfi_rd_wdata = result;
      rvfi_pc_rdata = 64'hffff_fffc + 4 * 64'(count);
      rvfi_pc_wdata = rvfi_pc_rdata + 4;
      check(1, 0, "result");
      control();
      if (lhs == 0 && rhs == 0) registers({word[31:25], word[14:12], word[6:0]}, result);
    end
    if ($fscanf(fd, "%h", word) == 1 || !$feof(fd)) $fatal(1, "extra vector data");
    $fclose(fd);

    // All expected keys already matched above. No other encoding may match.
    hits = 0;
    for (int key = 0; key < 131072; key++) begin
      rvfi_insn = {key[16:10], 5'd29, 5'd5, key[9:7], 5'd12, key[6:0]};
      #1;
      if (selected) hits++;
      else if (mismatch) $fatal(1, "unselected instruction failed %h", rvfi_insn);
    end
    if (hits != models) $fatal(1, "%0d decode hits, expected %0d", hits, models);
    $display("ok %0d models, %0d vectors", hits, count);
    $finish;
  end
endmodule
