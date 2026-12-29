// SPDX-License-Identifier: Apache-2.0
// [Cache-free trial](../../docs/hardware/core-port-contract.md#cache-free-core-elaboration-trial)
`include "axi/typedef.svh"
module vos_flat_port_tb;
  localparam config_pkg::cva6_cfg_t Cfg =
    build_config_pkg::build_config(cva6_config_pkg::cva6_cfg);
  typedef logic [Cfg.AxiAddrWidth-1:0] addr_t;
  typedef logic [Cfg.AxiIdWidth-1:0] id_t;
  typedef logic [Cfg.AxiDataWidth-1:0] data_t;
  typedef logic [Cfg.AxiDataWidth/8-1:0] strb_t;
  typedef logic [Cfg.AxiUserWidth-1:0] user_t;
  `AXI_TYPEDEF_ALL(bus, addr_t, id_t, data_t, strb_t, user_t)

  // Only the fields consumed by the adapter. The staged core checks
  // the full imported port records independently of these stimuli.
  typedef struct packed {logic valid; addr_t cause, tval;} exc_t;
  typedef struct packed {
    logic fetch_valid;
    logic [Cfg.PLEN-1:0] fetch_paddr;
    exc_t fetch_exception;
  } translation_t;
  typedef struct packed {logic fetch_req; addr_t fetch_vaddr;} query_t;
  typedef struct packed {
    logic req, kill_s1, kill_s2;
    addr_t vaddr;
    logic [Cfg.DIIIDLEN-1:0] dii_id;
  } fetch_t;
  typedef struct packed {
    logic ready, valid;
    logic [31:0] data;
    addr_t vaddr;
    logic [Cfg.DIIIDLEN-1:0] dii_id;
    exc_t ex;
  } instruction_t;
  typedef struct packed {
    logic data_req, data_we, data_wuser, data_id, kill_req, tag_valid, strip_tag;
    logic [Cfg.DCACHE_INDEX_WIDTH-1:0] address_index;
    logic [Cfg.DCACHE_TAG_WIDTH-1:0] address_tag;
    logic [2:0] data_size;
    data_t data_wdata;
    strb_t data_be;
  } request_t;
  typedef struct packed {
    logic data_gnt, data_rvalid, data_rid, data_ruser, data_strip_tag;
    data_t data_rdata;
    logic data_fault;
    addr_t fault_addr;
  } response_t;
  localparam data_t Word = 64'habcd9876_1234fedc;
  localparam addr_t Base = 64'h00000008_80000000;
  logic clk = 0, rst_n, flush, ack, empty, safe, stopped, failure;
  request_t [3:0] ports;
  response_t [3:0] replies;
  translation_t translation;
  query_t query;
  fetch_t fetch;
  instruction_t insn;
  bus_req_t req;
  bus_resp_t rsp;
  int checks = 0;

  wt_cache_subsystem #(
    .CVA6Cfg(Cfg), .exception_t(exc_t), .icache_areq_t(translation_t),
    .icache_arsp_t(query_t), .icache_dreq_t(fetch_t), .icache_drsp_t(instruction_t),
    .dcache_req_i_t(request_t), .dcache_req_o_t(response_t),
    .noc_req_t(bus_req_t), .noc_resp_t(bus_resp_t)
  ) dut (
    .stopped_i(stopped), .memory_failure_o(failure),
    .clk_i(clk), .rst_ni(rst_n), .icache_en_i(1'b1), .icache_flush_i(1'b0), .icache_miss_o(),
    .icache_areq_i(translation), .icache_areq_o(query), .icache_dreq_i(fetch), .icache_dreq_o(insn),
    .dcache_enable_i(1'b1), .dcache_flush_i(flush), .dcache_flush_ack_o(ack),
    .dcache_miss_o(), .miss_vld_bits_o(), .dcache_amo_req_i('0), .dcache_amo_resp_o(),
    .dcache_req_ports_i(ports), .dcache_req_ports_o(replies),
    .wbuffer_empty_o(empty), .wbuffer_not_ni_o(safe), .noc_req_o(req), .noc_resp_i(rsp),
    .inval_addr_i('0), .inval_valid_i(1'b0), .inval_ready_o());

  task automatic tick;
    #1; clk = 1; #1; clk = 0; #1;
  endtask

  task automatic check(input logic good, input string msg);
    if (good !== 1'b1) $fatal(1, "flat port: %s (check %0d)", msg, checks);
    checks++;
  endtask

  task automatic reset;
    rst_n = 0;
    stopped = 0;
    flush = 0;
    ports = '0;
    rsp = '0;
    fetch = '0;
    translation = '0;
    tick();
    check(!req.ar_valid && !req.aw_valid && !req.w_valid && !ack && !failure, "reset");
    rst_n = 1;
    #1;
    check(insn.ready && !failure && empty && safe, "reset clears stop");
  endtask

  task automatic issue_fetch(input addr_t pc, input logic killed, input logic failed,
                             input logic malformed = 0, input logic stop = 0);
    fetch.req = 1;
    fetch.vaddr = pc;
    fetch.dii_id = 5;
    #1;
    check(insn.ready, "fetch ready");
    tick();
    fetch = '0;
    check(query.fetch_req && query.fetch_vaddr == pc, "translation request");
    tick();
    check(!req.ar_valid && !insn.valid, "await translation");
    translation.fetch_valid = 1;
    translation.fetch_paddr = Cfg.PLEN'(pc);
    tick();
    translation = '0;
    fetch.kill_s2 = killed;
    stopped = stop;
    repeat (2) begin
      check(req.ar_valid && req.ar.addr == pc && req.ar.size == 2 && req.ar.prot[2]
            && req.ar.len == 0 && !insn.valid, "fetch address stable");
      tick();
      fetch.kill_s2 = 0;
    end
    rsp.ar_ready = 1;
    tick();
    rsp = '0;
    check(req.r_ready && !req.ar_valid && !insn.ready, "await fetch response");
    rsp.r_valid = 1;
    rsp.r.last = 1;
    rsp.r.id = malformed ? 2 : 1;
    rsp.r.data = Word;
    rsp.r.resp = failed ? 2 : 0;
    #1;
    check(insn.valid == !(killed || malformed || stop) && failure == malformed, "fetch disposition");
    if (!(killed || malformed || stop)) begin
      check(insn.vaddr == pc && insn.dii_id == 5 && insn.ex.valid == failed, "fetch identity");
      if (failed)
        check(insn.ex.cause == riscv::INSTR_ACCESS_FAULT && insn.ex.tval == pc && insn.data == 0, "fetch fault");
      else check(insn.data == (pc[2] ? Word[63:32] : Word[31:0]), "fetch lane");
    end
    tick();
    rsp = '0;
    check(!insn.valid && insn.ready == !(malformed || stop), "single response");
  endtask

  task automatic load(input logic killed, input logic strip, input logic narrow,
                      input logic [1:0] status, input logic bad_id = 0, input logic last = 1);
    logic malformed, fault;
    malformed = bad_id || !last || status == 1;
    fault = !malformed && status[1];
    ports[1].data_req = 1;
    ports[1].data_id = 1;
    ports[1].data_size = narrow ? 2 : 3;
    ports[1].address_index = 24;
    #1;
    check(replies[1].data_gnt && !insn.ready, "load grant");
    tick();
    ports[1] = '0;
    tick();
    check(!req.ar_valid && !replies[1].data_rvalid, "await upper address");
    ports[1].tag_valid = 1;
    ports[1].address_tag = Base[Cfg.PLEN-1:Cfg.DCACHE_INDEX_WIDTH];
    ports[1].strip_tag = strip;
    ports[1].kill_req = killed;
    #1;
    if (killed)
      check(replies[1].data_rvalid && replies[1].data_rid && !replies[1].data_ruser
            && !replies[1].data_fault && replies[1].data_rdata == 0, "release canceled ID");
    tick();
    ports[1] = '0;
    if (killed) begin
      check(!req.ar_valid && !replies[1].data_rvalid && insn.ready, "kill wins");
      return;
    end
    repeat (3) begin
      check(req.ar_valid && !req.ar.prot[2] && req.ar.addr == Base + 24 && req.ar.id == 2
            && req.ar.size == (narrow ? 2 : 3), "split load");
      tick();
    end
    rsp.ar_ready = 1;
    tick();
    rsp = '0;
    rsp.r_valid = 1;
    rsp.r.id = bad_id ? 1 : 2;
    rsp.r.user = 1;
    rsp.r.last = last;
    rsp.r.resp = status;
    rsp.r.data = Word;
    #1;
    check(req.r_ready && failure == malformed && replies[1].data_rvalid == !malformed && replies[1].data_fault == fault,
          "read verdict");
    if (fault || malformed)
      check(replies[1].data_rid && !replies[1].data_ruser && replies[1].data_rdata == 0 &&
            replies[1].fault_addr == (fault ? Base + 24 : '0), "failed load discloses no data");
    else
      check(replies[1].data_rid && replies[1].data_rdata == Word &&
            replies[1].data_strip_tag == (strip || narrow) &&
            replies[1].data_ruser == !(strip || narrow), "load tag and ID");
    tick();
    rsp = '0;
    check(failure == malformed && !replies[1].data_rvalid && !replies[1].data_fault &&
          insn.ready == !malformed, "no retry on error");
  endtask

  task automatic store(input logic data_first, input logic partial_word, input logic [1:0] status,
                       input addr_t target = Base, input logic bad_id = 0, input int changed = 0);
    logic halt, fault;
    halt = bad_id || changed != 0 || status == 1 || (status[1] && target != Base);
    fault = status[1] && !halt;
    ports[3].address_tag = target[Cfg.PLEN-1:Cfg.DCACHE_INDEX_WIDTH];
    ports[3].data_req = 1;
    ports[3].data_we = 1;
    ports[3].data_size = partial_word ? 2 : 3;
    ports[3].data_be = partial_word ? 8'h0f : 8'hff;
    ports[3].data_wdata = Word;
    ports[3].data_wuser = 1;
    ports[1].data_req = 1;
    #1;
    check(!insn.ready && !replies[1].data_gnt && !replies[3].data_gnt, "store priority");
    tick();
    flush = 1;
    ports[1] = '0;
    check(!empty && !safe && req.aw_valid && req.aw.addr == target && req.aw.id == 3
          && req.w_valid && req.w.data == Word && req.w.user == !partial_word
          && req.w.strb == ports[3].data_be && req.w.last, "store tag");
    rsp.w_ready = data_first;
    rsp.aw_ready = !data_first;
    tick();
    rsp = '0;
    repeat (2) begin
      check(req.aw_valid == data_first && req.w_valid == !data_first && !ack
            && !replies[3].data_gnt && req.aw.addr == target && req.w.data == Word, "split write stall");
      tick();
    end
    rsp.w_ready = !data_first;
    rsp.aw_ready = data_first;
    tick();
    rsp = '0;
    check(req.b_ready && !ack && !replies[3].data_gnt, "await completion");
    rsp.b_valid = 1;
    rsp.b.id = bad_id ? 2 : 3;
    rsp.b.resp = status;
    case (changed)
      1: ports[3].data_req = 0;
      2: ports[3].address_index = 8;
      3: ports[3].data_wdata = ~Word;
      4: ports[3].data_wuser = 0;
      5: ports[3].data_be = 8'h0f;
      6: ports[3].data_size = 2;
      default: ;
    endcase
    #1;
    check(failure == (halt && changed == 0), "bus failure on response edge");
    check(replies[3].data_gnt == (!halt && !fault) && !ack && replies[3].data_fault == fault &&
          replies[3].fault_addr == (fault ? target : '0), "store completion");
    tick();
    ports = '0;
    rsp = '0;
    check(failure == halt && ack == !halt && empty == !halt && safe == !halt && !replies[3].data_fault,
          "flush after completion");
    tick();
    check(!ack, "one ack");
    flush = 0;
    tick();
    check(failure == halt && insn.ready == !halt, "malformed response or late error latches until reset");
  endtask

  initial begin
    reset();
    issue_fetch(Base, 0, 0);
    issue_fetch(Base + 4, 0, 0);
    issue_fetch(Base, 1, 0);
    issue_fetch(Base, 0, 1);
    issue_fetch(Base, 0, 1, 1);
    reset();
    issue_fetch(Base, 1, 0, 1);
    reset();
    issue_fetch(Base, 0, 0, 0, 1);
    reset();
    load(1, 0, 0, 0);
    load(0, 0, 0, 0);
    load(0, 1, 0, 0);
    load(0, 0, 1, 0);
    load(0, 0, 0, 2);
    load(0, 0, 1, 3);
    load(0, 0, 0, 2, 1);
    reset();
    load(0, 0, 0, 3, 0, 0);
    reset();
    load(0, 0, 0, 1);
    reset();
    store(1, 0, 0);
    store(0, 1, 0);
    store(1, 0, 2);
    store(0, 1, 3);
    store(0, 0, 2, 64'h8000_0000);
    reset();
    store(1, 1, 3, 64'h8000_0000);
    reset();
    store(0, 0, 3, Base, 1);
    for (int mutation = 1; mutation <= 6; mutation++) begin
      reset();
      store(1, 0, 2, Base, 0, mutation);
      reset();
      store(0, 0, 0, Base, 0, mutation);
    end
    reset();
    store(1, 0, 1);
    reset();
    ports[0].data_req = 1;
    ports[1].data_req = 1;
    #1;
    check(!insn.ready && !replies[1].data_gnt, "unsupported port blocks concurrent grant");
    tick();
    ports = '0;
    tick();
    check(failure && !insn.ready && !empty && !req.ar_valid, "unsupported request latches fault");
    reset();
    $display("flat port passed %0d checks", checks);
    $finish;
  end
endmodule
