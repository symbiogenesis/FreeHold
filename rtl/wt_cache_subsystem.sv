// SPDX-License-Identifier: Apache-2.0
// [Cache-free trial](../docs/hardware/core-port-contract.md#cache-free-core-elaboration-trial)
// Keep the staged instantiation's module and port names. Only one request
// can own the bus. No data, tag or valid array survives a completed transfer.
module wt_cache_subsystem #(
  parameter config_pkg::cva6_cfg_t CVA6Cfg = config_pkg::cva6_cfg_empty,
  parameter type exception_t = logic,
  parameter type icache_areq_t = logic, parameter type icache_arsp_t = logic,
  parameter type icache_dreq_t = logic, parameter type icache_drsp_t = logic,
  parameter type icache_req_t = logic, parameter type icache_rtrn_t = logic,
  parameter type dcache_req_i_t = logic, parameter type dcache_req_o_t = logic,
  parameter type noc_req_t = logic, parameter type noc_resp_t = logic,
  parameter int unsigned NumPorts = 4
) (
  input logic clk_i, rst_ni,
  input logic stopped_i,
  output logic memory_failure_o,
  input logic icache_en_i, icache_flush_i,
  output logic icache_miss_o,
  input icache_areq_t icache_areq_i,
  output icache_arsp_t icache_areq_o,
  input icache_dreq_t icache_dreq_i,
  output icache_drsp_t icache_dreq_o,
  input logic dcache_enable_i, dcache_flush_i,
  output logic dcache_flush_ack_o, dcache_miss_o,
  output logic [NumPorts-1:0][CVA6Cfg.DCACHE_SET_ASSOC-1:0] miss_vld_bits_o,
  input ariane_pkg::amo_req_t dcache_amo_req_i,
  output ariane_pkg::amo_resp_t dcache_amo_resp_o,
  input dcache_req_i_t [NumPorts-1:0] dcache_req_ports_i,
  output dcache_req_o_t [NumPorts-1:0] dcache_req_ports_o,
  output logic wbuffer_empty_o, wbuffer_not_ni_o,
  output noc_req_t noc_req_o,
  input noc_resp_t noc_resp_i,
  input logic [63:0] inval_addr_i,
  input logic inval_valid_i,
  output logic inval_ready_o
);
  localparam int unsigned Index = CVA6Cfg.DCACHE_INDEX_WIDTH;
  localparam int unsigned Phys = CVA6Cfg.PLEN;
  initial begin
    if (NumPorts != 4 || CVA6Cfg.CLEN != 64 || CVA6Cfg.AxiDataWidth != 64 ||
        CVA6Cfg.AxiAddrWidth != 64 || CVA6Cfg.AxiIdWidth != 4 || CVA6Cfg.AxiUserWidth != 1 ||
        CVA6Cfg.FETCH_WIDTH != 32 || CVA6Cfg.MmuPresent || CVA6Cfg.RVA)
      $fatal(1, "unsupported flat memory port configuration");
  end

  typedef enum logic [3:0] {
    Idle, Translate, LoadTag, RequestRead, WaitRead, RequestWrite, WaitWrite, Fault
  } phase_t;
  phase_t phase_q;
  dcache_req_i_t load, store;
  icache_dreq_t fetch_q;
  logic [63:0] addr_q, data_q;
  logic [7:0] lanes_q;
  logic [2:0] size_q;
  logic [CVA6Cfg.DcacheIdWidth-1:0] id_q;
  logic store_user_q, strip_q, fetch_active_q, discard_q;
  logic aw_done_q, w_done_q, flush_seen_q;
  logic unsupported, available, cancel_fetch, writing, sending, receiving, read_ok, write_ok;
  logic load_fault, store_fault, store_held, read_error, bad_write_reply;

  assign load = dcache_req_ports_i[1];
  assign store = dcache_req_ports_i[3];
  assign icache_miss_o = 1'b0;
  assign dcache_miss_o = 1'b0;
  assign miss_vld_bits_o = '0;
  assign dcache_amo_resp_o = '0;
  assign inval_ready_o = 1'b1;
  assign unsupported = dcache_amo_req_i.req || dcache_req_ports_i[0].data_req ||
                       dcache_req_ports_i[2].data_req;
  assign available = rst_ni && !stopped_i && phase_q == Idle && !dcache_flush_i && !unsupported;
  assign cancel_fetch = icache_flush_i || icache_dreq_i.kill_s2 || stopped_i;
  assign writing = phase_q == RequestWrite || phase_q == WaitWrite;
  assign wbuffer_empty_o = !writing && phase_q != Fault && !stopped_i;
  assign wbuffer_not_ni_o = wbuffer_empty_o;
  assign dcache_flush_ack_o = rst_ni && !stopped_i && phase_q == Idle && !unsupported && dcache_flush_i && !flush_seen_q;

  // Each offered AXI channel is held until its own handshake. A redirect
  // cannot withdraw an outstanding address or discard a pending response.
  assign sending = rst_ni && phase_q == RequestWrite;
  assign receiving = rst_ni && phase_q == WaitRead && noc_resp_i.r_valid;
  assign read_ok = noc_resp_i.r.last && noc_resp_i.r.resp == 0 &&
                   noc_resp_i.r.id == (fetch_active_q ? 4'd1 : 4'd2);
  assign store_held = store.data_req && store.data_we &&
                      64'({store.address_tag, store.address_index}) == addr_q &&
                      store.data_size == size_q && store.data_be == lanes_q &&
                      store.data_wdata == data_q && store.data_wuser == store_user_q;
  assign write_ok = store_held && noc_resp_i.b.resp == 0 && noc_resp_i.b.id == 4'd3;
  // SLVERR and DECERR describe this instruction only if the reply matches
  // the pending transaction. A buffered store has already retired. Keep its
  // late failure and malformed replies latched until reset.
  assign read_error = noc_resp_i.r.last && noc_resp_i.r.resp[1] &&
                      noc_resp_i.r.id == (fetch_active_q ? 4'd1 : 4'd2);
  assign load_fault = receiving && !fetch_active_q && read_error;
  assign store_fault = store_held && noc_req_o.b_ready && noc_resp_i.b_valid && noc_resp_i.b.id == 4'd3 &&
                       noc_resp_i.b.resp[1] && !vos_scalar_width_pkg::bufferable_store(addr_q, size_q);
  // Halt commit on the response edge. Only latched request fields and
  // bus inputs may drive this path since a direct store depends on commit.
  assign bad_write_reply = noc_resp_i.b.id != 4'd3 || noc_resp_i.b.resp == 1 ||
                           (noc_resp_i.b.resp[1] && vos_scalar_width_pkg::bufferable_store(addr_q, size_q));
  assign memory_failure_o = phase_q == Fault ||
                            (noc_req_o.b_ready && noc_resp_i.b_valid && bad_write_reply) ||
                            (receiving && !read_ok && !read_error);
  always_comb begin
    noc_req_o = '0;
    noc_req_o.ar_valid = rst_ni && phase_q == RequestRead;
    noc_req_o.ar.addr = addr_q;
    noc_req_o.ar.prot[2] = fetch_active_q;
    noc_req_o.ar.size = size_q;
    noc_req_o.ar.id = fetch_active_q ? 4'd1 : 4'd2;
    noc_req_o.ar.burst = 2'b01;
    noc_req_o.r_ready = rst_ni && phase_q == WaitRead;
    noc_req_o.aw_valid = sending && !aw_done_q;
    noc_req_o.aw.addr = addr_q;
    noc_req_o.aw.size = size_q;
    noc_req_o.aw.id = 4'd3;
    noc_req_o.aw.burst = 2'b01;
    noc_req_o.w_valid = sending && !w_done_q;
    noc_req_o.w.data = data_q;
    noc_req_o.w.strb = lanes_q;
    noc_req_o.w.last = 1'b1;
    noc_req_o.w.user = store_user_q && size_q == 3 && &lanes_q && addr_q[2:0] == 0;
    noc_req_o.b_ready = rst_ni && phase_q == WaitWrite;
  end

  always_comb begin
    icache_areq_o = '0;
    icache_areq_o.fetch_req = rst_ni && phase_q == Translate;
    icache_areq_o.fetch_vaddr = fetch_q.vaddr;
    icache_dreq_o = '0;
    icache_dreq_o.ready = available && !store.data_req && !load.data_req && !icache_flush_i;
    icache_dreq_o.vaddr = fetch_q.vaddr;
    icache_dreq_o.dii_id = fetch_q.dii_id;
    if (rst_ni && phase_q == Translate && icache_areq_i.fetch_valid && !cancel_fetch) begin
      if (icache_areq_i.fetch_exception.valid) begin
        icache_dreq_o.valid = 1'b1;
        icache_dreq_o.ex = icache_areq_i.fetch_exception;
      end else if (|fetch_q.vaddr[1:0] || 64'(icache_areq_i.fetch_paddr) != fetch_q.vaddr) begin
        icache_dreq_o.valid = 1'b1;
        icache_dreq_o.ex.valid = 1'b1;
        icache_dreq_o.ex.cause = |fetch_q.vaddr[1:0] ? riscv::INSTR_ADDR_MISALIGNED : riscv::INSTR_ACCESS_FAULT;
        icache_dreq_o.ex.tval = fetch_q.vaddr;
      end
    end
    if (receiving && fetch_active_q && !discard_q && !cancel_fetch && (read_ok || read_error)) begin
      icache_dreq_o.valid = 1'b1;
      if (read_ok)
        icache_dreq_o.data = addr_q[2] ? noc_resp_i.r.data[63:32] : noc_resp_i.r.data[31:0];
      else begin
        icache_dreq_o.ex.valid = 1'b1;
        icache_dreq_o.ex.cause = riscv::INSTR_ACCESS_FAULT;
        icache_dreq_o.ex.tval = fetch_q.vaddr;
      end
    end
  end

  always_comb begin
    dcache_req_ports_o = '0;
    dcache_req_ports_o[3].data_gnt = noc_req_o.b_ready && noc_resp_i.b_valid && write_ok;
    dcache_req_ports_o[3].data_fault = store_fault;
    dcache_req_ports_o[3].fault_addr = store_fault ? addr_q : '0;
    dcache_req_ports_o[1].data_gnt = available && !store.data_req && load.data_req && !load.data_we;
    dcache_req_ports_o[1].data_rid = id_q;
    if (stopped_i) begin
      dcache_req_ports_o = '0;
    end else if (rst_ni && phase_q == LoadTag && load.kill_req) begin
      // Release the imported load-buffer entry on the kill edge, when its
      // valid result is suppressed. No access is issued to memory.
      dcache_req_ports_o[1].data_rvalid = 1'b1;
      dcache_req_ports_o[1].data_strip_tag = 1'b1;
    end else if (load_fault) begin
      dcache_req_ports_o[1].data_rvalid = 1'b1;
      dcache_req_ports_o[1].data_fault = 1'b1;
      dcache_req_ports_o[1].fault_addr = addr_q;
      dcache_req_ports_o[1].data_strip_tag = 1'b1;
    end else if (receiving && !fetch_active_q && read_ok) begin
      dcache_req_ports_o[1].data_rvalid = 1'b1;
      dcache_req_ports_o[1].data_rdata = noc_resp_i.r.data;
      dcache_req_ports_o[1].data_ruser = noc_resp_i.r.user && !strip_q;
      dcache_req_ports_o[1].data_strip_tag = strip_q;
    end
  end

  always_ff @(posedge clk_i or negedge rst_ni) begin
    if (!rst_ni) begin
      phase_q <= Idle;
      aw_done_q <= 0;
      w_done_q <= 0;
      fetch_active_q <= 0;
      discard_q <= 0;
      flush_seen_q <= 0;
      id_q <= '0;
      addr_q <= '0;
      size_q <= '0;
      data_q <= '0;
      lanes_q <= '0;
      store_user_q <= 0;
      strip_q <= 0;
      fetch_q <= '0;
    end else begin
      flush_seen_q <= dcache_flush_i && (flush_seen_q || dcache_flush_ack_o);
      if (fetch_active_q && cancel_fetch) discard_q <= 1'b1;
      case (phase_q)
        Idle: begin
          discard_q <= 1'b0;
          fetch_active_q <= 1'b0;
          if (unsupported || stopped_i)
            phase_q <= Fault;
          else if (available && store.data_req) begin
            addr_q <= 64'({store.address_tag, store.address_index});
            size_q <= store.data_size;
            lanes_q <= store.data_be;
            data_q <= store.data_wdata;
            store_user_q <= store.data_wuser;
            aw_done_q <= 0;
            w_done_q <= 0;
            phase_q <= store.data_we && store.data_size <= 3 ? RequestWrite : Fault;
          end else if (dcache_req_ports_o[1].data_gnt) begin
            addr_q <= 64'(load.address_index);
            size_q <= load.data_size;
            id_q <= load.data_id;
            phase_q <= LoadTag;
          end else if (icache_dreq_o.ready && icache_dreq_i.req && !icache_dreq_i.kill_s1) begin
            fetch_q <= icache_dreq_i;
            fetch_active_q <= 1'b1;
            phase_q <= Translate;
          end
        end
        Translate: begin
          if (cancel_fetch || icache_dreq_o.valid) phase_q <= Idle;
          else if (icache_areq_i.fetch_valid) begin
            size_q <= 3'd2;
            addr_q <= 64'(icache_areq_i.fetch_paddr);
            phase_q <= RequestRead;
          end
        end
        LoadTag: begin
          if (stopped_i) phase_q <= Fault;
          else if (load.kill_req) phase_q <= Idle;
          else if (load.tag_valid) begin
            addr_q[Phys-1:Index] <= load.address_tag;
            strip_q <= load.strip_tag || size_q != 3 || |addr_q[2:0];
            phase_q <= size_q <= 3 ? RequestRead : Fault;
          end
        end
        RequestRead: if (noc_resp_i.ar_ready) phase_q <= WaitRead;
        WaitRead: if (receiving) phase_q <= (read_ok || read_error) && !stopped_i ? Idle : Fault;
        RequestWrite: begin
          if (noc_resp_i.aw_ready) aw_done_q <= 1'b1;
          if (noc_resp_i.w_ready) w_done_q <= 1'b1;
          if ((aw_done_q || noc_resp_i.aw_ready) && (w_done_q || noc_resp_i.w_ready))
            phase_q <= WaitWrite;
        end
        WaitWrite: if (noc_resp_i.b_valid) phase_q <= (write_ok || store_fault) && !stopped_i ? Idle : Fault;
        default: phase_q <= Fault;
      endcase
    end
  end
endmodule
