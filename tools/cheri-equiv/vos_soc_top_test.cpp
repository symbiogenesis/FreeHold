// SPDX-License-Identifier: Apache-2.0
// Integrated Verilator bench for [vos_scalar_soc_top](../../rtl/vos_scalar_soc_top.sv).
#include "Vvos_scalar_soc_top.h"
#include "vos_device_fixture.h"

namespace {
constexpr unsigned Okay = 0, SlaveError = 2, DecodeError = 3;
constexpr uint64_t DtbWord0 = 0xfeedface00001001ULL;
constexpr uint64_t DtbWord1 = 0x0123456789abcdefULL;
// Independent [load](../../model/model/sys/platform.sail#watchdog_load)
// and [store](../../model/model/sys/platform.sail#watchdog_store) expectations.
constexpr uint64_t Nonce = 0, Ticks = 8, Pet = 16, Bitten = 24, Early = 32, Late = 40, Arm = 48;

struct req {
  uint64_t addr;
  bool write = false;
  uint64_t data = 0;
  unsigned size = 3;
  unsigned strb = 0xff;
  bool tag = false;
  bool auth = true;
  bool ordinary = true;
  bool fetch = false;
  bool strip = false;
};

struct reply {
  unsigned resp;
  uint64_t data;
  bool tag;
};

class soc_bench {
  Vvos_scalar_soc_top rtl;
  blkdev::image image;
  vos::block_image_adapter<Vvos_scalar_soc_top> adapter;
  const fixture &f;
  uint64_t dtb_base;
  std::span<const uint8_t> rom;
  unsigned id = 0;
  uint64_t wdt_base = 0;
  unsigned management = 0;

  void tick() { adapter.advance(false, false); }

  void slow(bool simultaneous = false) {
    rtl.rot_clk_i = true;
    rtl.clk_i = simultaneous;
    rtl.eval();
    rtl.rot_clk_i = rtl.clk_i = false;
    rtl.eval();
  }

  void reset_watchdog() {
    rtl.rot_reset_i = true;
    rtl.eval();
    check(!rtl.rot_req_ready_o && !rtl.rot_rsp_valid_o && !rtl.rot_route_o &&
          !rtl.rot_arm_o && !rtl.rot_pet_o, "watchdog traffic during reset");
    slow();
    rtl.rot_reset_i = false;
    rtl.rot_req_valid_i = false;
    rtl.rot_rsp_ready_i = true;
    rtl.eval();
    check(!rtl.rot_bite_o && !rtl.rot_ticks_o && !rtl.rot_challenge_o &&
          !rtl.rot_rsp_valid_o && !rtl.rot_rsp_data_o, "watchdog reset");
  }

  void present(req r, unsigned hart) {
    rtl.rot_req_hart_i = hart;
    rtl.rot_req_valid_i = true;
    rtl.rot_req_addr_i = wdt_base + r.addr;
    rtl.rot_req_write_i = r.write;
    rtl.rot_req_data_i = r.data;
    rtl.rot_req_bytes_i = 1u << r.size;
    rtl.rot_req_strb_i = r.strb;
    rtl.rot_req_ordinary_i = r.ordinary;
    rtl.rot_req_authorized_i = r.auth;
    rtl.rot_req_fetch_i = r.fetch;
    rtl.rot_req_tag_i = r.tag;
    rtl.eval();
  }

  void transfer(req r, unsigned hart, bool routed, bool permitted, uint64_t expected = 0) {
    present(r, hart);
    check(rtl.rot_req_ready_o && rtl.rot_route_o == routed, "watchdog route");
    check(rtl.rot_arm_o == (permitted && r.write && r.addr == Arm)
          && rtl.rot_pet_o == (permitted && r.write && r.addr == Pet), "watchdog command strobe");
    slow();
    rtl.rot_req_valid_i = false;
    rtl.eval();
    check(rtl.rot_rsp_valid_o && rtl.rot_rsp_error_o == !permitted, "watchdog access refusal");
    check(rtl.rot_rsp_data_o == expected, "watchdog register data");
  }

  void arm(uint64_t challenge) {
    rtl.rot_entropy_i = challenge;
    rtl.rot_entropy_valid_i = true;
    transfer({Arm, true, ~challenge}, management, true, true);
    check(!rtl.rot_bite_o && rtl.rot_ticks_o == 0
          && rtl.rot_challenge_o == (challenge ? challenge : UINT64_MAX), "watchdog arming");
  }

  void pet(uint64_t response, uint64_t draw, bool valid = true) {
    rtl.rot_entropy_valid_i = valid;
    rtl.rot_entropy_i = draw;
    transfer({Pet, true, response}, management, true, true);
  }

  void advance_watchdog(uint64_t ticks) {
    const auto challenge = rtl.rot_challenge_o;
    for (uint64_t i = 1; i <= ticks; ++i) {
      slow();
      check(!rtl.rot_bite_o && rtl.rot_ticks_o == i && rtl.rot_challenge_o == challenge,
            "watchdog interval or challenge changed");
    }
  }

  void check_bite(uint64_t ticks) {
    check(rtl.rot_bite_o && !rtl.rot_challenge_o && rtl.rot_ticks_o == ticks, "watchdog bite state");
    // Neither petting nor arming nor a reset confined to the scalar bus
    // can clear a bite, even after the stop leaves the synchronizer.
    reset();
    for (int i = 0; i < 3; ++i) slow();
    pet(1, 2);
    transfer({Arm, true}, management, true, true);
    transfer({Bitten}, management, true, true, 1);
    transfer({Nonce}, management, true, true);
    transfer({Ticks}, management, true, true, ticks);
    check(rtl.rot_bite_o && !rtl.rot_challenge_o && rtl.rot_ticks_o == ticks, "watchdog bite cleared");
    reset_watchdog();
  }

  void reset() {
    rtl.reset_i = true;
    rtl.eval();
    check(!rtl.ar_ready_o && !rtl.aw_ready_o && !rtl.b_valid_o && !rtl.r_valid_o
          && !rtl.memory_grant_o && !rtl.device_accept_o && !rtl.dtb_read_o,
          "reset must block all handshakes and effects");
    adapter.advance(true, false);
    rtl.reset_i = false;
    rtl.eval();
  }

  void send(req r, bool address_only = false) {
    rtl.aw_addr_i = rtl.ar_addr_i = r.addr;
    rtl.aw_id_i = rtl.ar_id_i = id;
    rtl.aw_size_i = rtl.ar_size_i = r.size;
    rtl.aw_len_i = rtl.ar_len_i = 0;
    rtl.aw_burst_i = rtl.ar_burst_i = 1;
    rtl.aw_prot_i = rtl.ar_prot_i = r.fetch ? 4 : 0;
    rtl.aw_user_i = rtl.ar_user_i = 0;
    rtl.aw_lock_i = rtl.ar_lock_i = 0;
    rtl.aw_atop_i = 0;
    rtl.aw_authorized_i = rtl.ar_authorized_i = r.auth;
    rtl.aw_ordinary_i = rtl.ar_ordinary_i = r.ordinary;
    rtl.ar_strip_i = r.strip;
    rtl.w_data_i = r.data;
    rtl.w_strb_i = r.strb;
    rtl.w_user_i = r.tag;
    rtl.w_last_i = 1;
    rtl.aw_valid_i = r.write;
    rtl.ar_valid_i = !r.write;
    rtl.eval();
    if (!(r.write ? rtl.aw_ready_o : rtl.ar_ready_o)) tick();
    check(r.write ? rtl.aw_ready_o : rtl.ar_ready_o, "address channel handshake");
    tick();
    rtl.aw_valid_i = rtl.ar_valid_i = false;
    if (r.write && !address_only) {
      rtl.w_valid_i = true;
      rtl.eval();
      check(rtl.w_ready_o, "W channel handshake");
      tick();
      rtl.w_valid_i = false;
    }
  }

  void quiet() {
    rtl.eval();
    check(rtl.rot_fail_stop_o, "missing stop request");
    check(!rtl.issue_o && !rtl.memory_grant_o && !rtl.device_accept_o && !rtl.timer_access_o
          && !rtl.dtb_read_o && !rtl.dtb_hit_o && !rtl.route_uart_o && !rtl.route_block_o
          && !rtl.route_revocation_o && !rtl.uart_valid_o && !rtl.block_valid_o && !rtl.revocation_valid_o,
          "endpoint reached during stop");
    check(!rtl.tx_valid_o && !rtl.tx_data_o && !rtl.rx_ready_o, "character transfer during stop");
    check(!rtl.backend_request_o && !rtl.backend_commit_o && !rtl.backend_tear_o,
          "block progress during stop");
  }

  void stop_edge() {
    rtl.fail_stop_i = true;
    quiet();
    tick();
    rtl.fail_stop_i = false;
    quiet();
  }

  void check_reply(bool write, unsigned status, uint64_t data = 0, bool tag = false) {
    quiet();
    check(rtl.b_valid_o == write && rtl.r_valid_o != write, "wrong reply channel during stop");
    if (write) {
      check(rtl.b_id_o == id && rtl.b_resp_o == status, "wrong stopped write reply");
    } else {
      check(rtl.r_id_o == id && rtl.r_last_o && rtl.r_resp_o == status
            && rtl.r_data_o == data && rtl.r_user_o == tag
            && rtl.raw_data_o == data && rtl.raw_tag_o == tag && !rtl.forwarded_o,
            "wrong stopped read reply");
    }
  }

  void consume(bool write, unsigned status, uint64_t data = 0, bool tag = false) {
    for (int stall = 0; stall < 3; ++stall) {
      check_reply(write, status, data, tag);
      tick();
    }
    rtl.b_ready_i = rtl.r_ready_i = true;
    check_reply(write, status, data, tag);
    tick();
    id = (id + 1) & 15;
    quiet();
    check(!rtl.r_valid_o && !rtl.b_valid_o, "stopped reply repeated");
  }

  void drain_sram() {
    rtl.slot_i = true;
    for (int i = 0; i < 32; ++i) {
      rtl.eval();
      if (rtl.wbuffer_empty_o) break;
      tick();
    }
    rtl.slot_i = false;
    rtl.eval();
    check(rtl.wbuffer_empty_o, "SRAM write buffer did not drain");
  }

public:
  uint64_t assertions = 0;

  soc_bench(const std::filesystem::path &path, const fixture &fx, uint64_t dtb_addr,
            std::span<const uint8_t> bytes)
      : rtl(), image(path.string(), blkdev::image::mode::open, fx.geometry, {}, ""),
        adapter(rtl, image), f(fx), dtb_base(dtb_addr), rom(bytes) {
    // Verilator represents packed [DtbWords-1:0][63:0] as 32-bit little-endian words.
    if (rom.empty()) {
      check(sizeof(rtl.dtb_rom_i) == 128, "wrong short-provider fixture");
      rtl.dtb_rom_i[0] = uint32_t(DtbWord0);
      rtl.dtb_rom_i[1] = uint32_t(DtbWord0 >> 32);
      rtl.dtb_rom_i[2] = uint32_t(DtbWord1);
      rtl.dtb_rom_i[3] = uint32_t(DtbWord1 >> 32);
      for (int i = 4; i < 32; ++i) rtl.dtb_rom_i[i] = 0;
    } else {
      check(rom.size() == sizeof(rtl.dtb_rom_i), "DTB provider differs from composed window");
      for (size_t i = 0; i < rom.size(); i += 4) {
        uint32_t data = 0;
        for (unsigned lane = 0; lane < 4; ++lane) data |= uint32_t(rom[i + lane]) << (lane * 8);
        rtl.dtb_rom_i[i / 4] = data;
      }
    }
    rtl.b_ready_i = true;
    rtl.r_ready_i = true;
    rtl.tx_ready_i = true;
    rtl.fail_stop_i = false;
    rtl.rot_clk_i = rtl.rot_req_valid_i = false;
    reset();
    reset_watchdog();
  }

  void close() { check(image.close(), "block image close failed"); }

  void watchdog(uint64_t early, uint64_t late, unsigned hart, uint64_t base, uint64_t size) {
    wdt_base = base;
    management = hart;
    constexpr uint64_t First = 0xa0f1, Second = 0xc9d2;
    arm(First);
    transfer({Nonce}, hart, true, true, First);
    transfer({Ticks}, hart, true, true, 1);
    transfer({Early}, hart, true, true, early);
    transfer({Late}, hart, true, true, late);
    transfer({Bitten}, hart, true, true);

    // The application port has no route to the management registers,
    // even with a full AXI grant and a challenge outstanding.
    for (uint64_t reg : {Nonce, Ticks, Pet, Bitten, Early, Late, Arm}) {
      for (bool write : {false, true}) {
        const auto reply = xfer({base + reg, write, First});
        check(reply.resp == SlaveError && !reply.data && !reply.tag, "scalar watchdog access");
      }
    }

    // Check denied requests against live state and the advancing counter.
    auto refuse = [&](req r, unsigned source, bool mapped = true) {
      if (rtl.rot_ticks_o == late) arm(First);
      const auto ticks = rtl.rot_ticks_o;
      transfer(r, source, mapped, false);
      check(rtl.rot_ticks_o == ticks + 1 && rtl.rot_challenge_o == First && !rtl.rot_bite_o,
            "refused watchdog access changed the window");
    };
    for (unsigned source = 0; source <= UINT16_MAX; ++source) {
      if (source != hart) refuse({Nonce}, source);
    }
    for (const req r : {req{Nonce}, req{Arm, true}, req{Pet, true, First}}) {
      refuse(r, hart ^ 1);
      auto changed = r;
      changed.auth = false;
      refuse(changed, hart);
      changed = r;
      changed.ordinary = false;
      refuse(changed, hart, false);
      changed = r;
      changed.fetch = true;
      refuse(changed, hart, false);
      for (unsigned size_code : {0, 1, 2, 4}) {
        changed = r;
        changed.size = size_code;
        refuse(changed, hart);
      }
      if (r.write) {
        changed = r;
        changed.tag = true;
        refuse(changed, hart);
        changed = r;
        for (unsigned mask = 0; mask < 255; ++mask) {
          changed.strb = mask;
          refuse(changed, hart);
        }
      }
    }
    for (uint64_t offset = 0; offset < size; ++offset) {
      const bool mapped = offset <= size - 8;
      if (offset != Nonce && offset != Ticks && offset != Bitten && offset != Early && offset != Late)
        refuse({offset}, hart, mapped);
      if (offset != Arm && offset != Pet) refuse({offset, true}, hart, mapped);
    }
    for (uint64_t offset : {size, uint64_t{1} << 63, f.uart - base}) refuse({offset}, hart, false);

    // Hold a following command against a stalled reply. The first
    // transaction takes effect once, and the watchdog still expires.
    arm(First);
    transfer({Nonce}, hart, true, true, First);
    rtl.rot_rsp_ready_i = false;
    present({Arm, true}, hart);
    for (uint64_t t = 1; t <= late; ++t) {
      check(!rtl.rot_req_ready_o && !rtl.rot_arm_o && !rtl.rot_route_o, "watchdog reissued during stall");
      slow();
      check(rtl.rot_rsp_valid_o && rtl.rot_rsp_data_o == First && !rtl.rot_rsp_error_o
            && rtl.rot_ticks_o == t + 1 && rtl.rot_bite_o == (t == late), "watchdog stalled snapshot");
    }
    reset_watchdog();
    arm(First);
    rtl.rot_rsp_ready_i = false;
    present({Pet, true, First}, hart);
    slow();
    check(!rtl.rot_bite_o && rtl.rot_ticks_o == 1 && rtl.rot_rsp_valid_o &&
          !rtl.rot_rsp_error_o && !rtl.rot_rsp_data_o, "stalled watchdog command repeated");
    reset_watchdog();
    std::cout << "ok watchdog MMIO: hart " << hart << " of 65536 IDs, " << size
              << " aperture offsets, grant, register directions, scalar refusal, stall and reset\n";
    arm(First);
    advance_watchdog(early - 1);
    pet(First, Second);
    check_bite(early - 1);
    for (uint64_t boundary : {early, late}) {
      arm(First);
      advance_watchdog(boundary);
      pet(First, Second);
      check(!rtl.rot_bite_o && !rtl.rot_ticks_o, "refused in-window pet");
      check(rtl.rot_challenge_o == Second, "stale watchdog challenge");
      advance_watchdog(early);
      pet(First, 7);
      check_bite(early);
    }
    arm(0);
    advance_watchdog(early);
    pet(UINT64_MAX, 7, false);
    check(!rtl.rot_challenge_o && !rtl.rot_bite_o && !rtl.rot_ticks_o, "issued a failed draw");
    advance_watchdog(early);
    pet(0, 8);
    check_bite(early);
    arm(First);
    advance_watchdog(late);
    slow();
    check_bite(late + 1);

    // Place the stop edge after, on, and before a slow edge. Once the
    // source is latched, stop the scalar clock entirely.
    for (int phase = -1; phase <= 1; ++phase) {
      arm(First);
      const uint64_t before = phase > 0 && early > 2 ? early - 2 : 0;
      advance_watchdog(before);
      rtl.fail_stop_i = true;
      rtl.eval();
      check(rtl.rot_fail_stop_o && !rtl.rot_bite_o, "wrong local stop");
      if (phase < 0) slow();
      if (phase == 0) slow(true);
      else tick();
      rtl.fail_stop_i = false;
      // An arm at the first sampling edge cannot mask the stop.
      if (phase <= 0) transfer({Arm, true}, hart, true, true);
      else slow();
      slow();
      check(!rtl.rot_bite_o, "bypassed slow-clock synchronizer");
      const auto elapsed = rtl.rot_ticks_o;
      if (phase > 0) {
        check(elapsed >= early && elapsed <= late, "pet collision outside watchdog window");
        pet(First, Second);
      } else {
        if (phase == 0) transfer({Arm, true}, hart, true, true);
        else slow();
      }
      check(rtl.rot_bite_o, "lost synchronized stop");
      check_bite(elapsed);
    }
    std::cout << "ok watchdog: inclusive window [" << early << ", " << late
              << "], challenge, expiry, independent clock and three stop phases\n";
  }

  void stop_transactions(uint64_t clint) {
    const auto base = f.interval;
    const auto cap = memory_cap(base, 0);
    const req store{base, true, cap, 3, 0xff, true};
    const req put{f.uart + Tx, true, uint64_t{'F'} << 32, 2, 0xf0};
    const req status{f.uart + UartStatus, false, 0, 2};
    const req targets[] = {store, {base}, {f.bitmap, true, 1}, put, status,
                           {f.block + Command, true, Flush}, {clint + 0x4000, true}, {dtb_base}};
    for (const req &r : targets) {
      rtl.b_ready_i = rtl.r_ready_i = false;
      send(r);
      rtl.eval();
      check(rtl.memory_grant_o || rtl.timer_access_o || rtl.device_accept_o || rtl.dtb_read_o,
            "stop case would not reach an endpoint");
      stop_edge();
      consume(r.write, DecodeError);
      // Offer the same operation after the core has dropped the stop input.
      rtl.b_ready_i = rtl.r_ready_i = false;
      send(r);
      quiet();
      tick();
      consume(r.write, DecodeError);
      reset();
    }

    // Accepted AW, delayed W. Preserve framing while refusing the operation.
    rtl.b_ready_i = false;
    send(store, true);
    stop_edge();
    check(rtl.w_ready_o, "lost write data channel after stop");
    rtl.w_valid_i = true;
    tick();
    rtl.w_valid_i = false;
    quiet();
    tick();
    consume(true, DecodeError);
    check(rtl.wbuffer_empty_o, "stopped store queued");
    reset();

    // Before the read reply is offered, neither the split load nor its
    // registered result may leak data. An already offered reply must hold.
    for (int edges = 1; edges <= 3; ++edges) {
      check(xfer(store).resp == Okay, "stop setup store");
      drain_sram();
      rtl.r_ready_i = false;
      send({base});
      rtl.eval();
      check(rtl.memory_grant_o, "stop setup load");
      for (int i = 0; i < edges; ++i) tick();
      const bool offered = edges == 3;
      check(rtl.r_valid_o == offered, "unexpected tagged load latency");
      stop_edge();
      consume(false, offered ? Okay : DecodeError, offered ? cap : 0, offered);
      reset();
    }

    rtl.r_ready_i = false;
    send(status);
    rtl.eval();
    check(rtl.uart_valid_o, "missing UART status acceptance");
    tick();
    stop_edge();
    consume(false, DecodeError);
    reset();

    // A completed write can still have a pending character and an AXI
    // response. Retain the response, suppress both external handshakes.
    rtl.b_ready_i = rtl.tx_ready_i = false;
    send(put);
    tick();
    tick();
    check(rtl.b_valid_o && rtl.tx_valid_o && rtl.tx_data_o == 'F' && rtl.rx_ready_o,
          "missing queued UART character or pending write reply");
    rtl.rx_valid_i = rtl.tx_ready_i = true;
    rtl.rx_data_i = 'G';
    stop_edge();
    consume(true, Okay);
    rtl.rx_valid_i = false;
    reset();
    check(!rtl.rot_fail_stop_o && !rtl.tx_valid_o && rtl.rx_ready_o, "UART stop survived shared reset");
    auto idle = xfer(status);
    check(idle.resp == Okay && idle.data == uint64_t{0x3c} << 32, "UART not empty after stop and reset");
    std::cout << "ok stop: " << std::size(targets) << " endpoints before and after stop, "
              << "split write, tagged load stages, device result and stalled replies\n";
  }

  void stop_block(unsigned command, unsigned cut, std::span<const uint8_t> payload,
                  std::span<const uint8_t> mask) {
    check(xfer({f.block + Block, true, f.geometry.block_count - 1}).resp == Okay, "stop block select");
    if (command == Write) {
      for (size_t i = 0; i < payload.size(); i += 8) {
        check(xfer({f.block + Data + i, true, word(payload, i)}).resp == Okay, "stop payload write");
      }
    }
    check(xfer({f.block + Command, true, command}).resp == Okay, "stop block submit");
    const auto busy = xfer({f.block + Status});
    check(busy.resp == Okay && busy.data == Busy, "command not busy before stop");
    for (unsigned i = 0; i < cut; ++i) adapter.advance(false, true);
    rtl.step_i = true;
    rtl.eval();
    const unsigned steps = command == Write ? f.write_steps : command == Read ? f.read_steps : f.flush_steps;
    check(rtl.backend_command_o == command && rtl.backend_request_o == (cut + 1 == steps),
          "wrong block progress before stop");
    for (unsigned i = cut; i <= steps; ++i) {
      rtl.step_i = true;
      rtl.fail_stop_i = i == cut;
      quiet();
      adapter.advance(false, true);
    }
    rtl.reset_i = rtl.step_i = true;
    rtl.eval();
    check(!rtl.backend_request_o && !rtl.backend_commit_o && rtl.backend_tear_o == (command == Write),
          "wrong stopped block reset boundary");
    adapter.advance(true, true, {.tear_mask = mask});
    const auto after = xfer({f.block + Status});
    check(after.resp == Okay && after.data == 0 && !rtl.rot_fail_stop_o && !rtl.backend_tear_o,
          "stopped block operation survived reset");
  }

  reply xfer(req r, bool allow_drain = true) {
    send(r);
    for (int i = 0; i < 64; ++i) {
      rtl.eval();
      if (r.write && rtl.b_valid_o) {
        unsigned resp = rtl.b_resp_o;
        check(rtl.b_id_o == id, "B ID mismatch");
        tick();
        id = (id + 1) & 15;
        ++assertions;
        return {resp, 0, false};
      }
      if (!r.write && rtl.r_valid_o) {
        unsigned resp = rtl.r_resp_o;
        uint64_t data = rtl.r_data_o;
        bool tag = rtl.r_user_o;
        check(rtl.r_id_o == id, "R ID mismatch");
        tick();
        id = (id + 1) & 15;
        ++assertions;
        return {resp, data, tag};
      }
      if (allow_drain && !rtl.wbuffer_empty_o && (rtl.dtb_read_o || !rtl.memory_grant_o)) {
        rtl.slot_i = true;
      }
      tick();
      rtl.slot_i = false;
    }
    throw std::runtime_error("transfer timed out");
  }

  void finish_blk(unsigned command, unsigned steps, std::span<const uint8_t> tear = {}) {
    for (unsigned i = 1; i <= steps; ++i) {
      const bool cancel = i == steps && !tear.empty();
      const bool send_cmd = i == steps && !cancel;
      rtl.step_i = true;
      rtl.reset_i = cancel;
      rtl.eval();
      check(rtl.backend_command_o == command && rtl.backend_request_o == send_cmd
            && rtl.backend_commit_o == send_cmd && rtl.backend_tear_o == cancel,
            "unexpected block backend boundary");
      adapter.advance(cancel, true, {.tear_mask = cancel ? tear : std::span<const uint8_t>{}});
    }
    rtl.step_i = false;
    rtl.reset_i = false;
    rtl.eval();
    auto st = xfer({f.block + Status, false});
    check(st.resp == Okay && st.data == (tear.empty() ? Done : 0), "unexpected post-step status");
  }

  void run_phase1(std::span<const uint8_t> incoming) {
    // 1. Ordered SRAM capability store + tag preservation + forwarding.
    const uint64_t base = f.interval;
    const uint64_t cap = memory_cap(base, 0);
    check(xfer({base, true, cap, 3, 0xff, true}, false).resp == Okay && !rtl.wbuffer_empty_o,
          "missing pending tagged store before stop");
    rtl.slot_i = true;
    rtl.fail_stop_i = true;
    rtl.eval();
    check(!rtl.issue_o, "SRAM issue on stop edge");
    tick();
    rtl.fail_stop_i = false;
    for (int i = 0; i < 32; ++i) {
      rtl.eval();
      check(rtl.rot_fail_stop_o, "missing stop request");
      check(!rtl.issue_o && !rtl.wbuffer_empty_o, "SRAM issue after stop");
      tick();
    }
    rtl.slot_i = false;
    reset();
    check(rtl.wbuffer_empty_o, "platform reset kept a stopped store");
    auto cleared = xfer({base, false});
    check(cleared.resp == Okay && !cleared.data && !cleared.tag, "stopped data or tag survived reset");

    check(xfer({base, true, cap, 3, 0xff, true}).resp == Okay, "tagged SRAM store failed");
    auto rv1 = xfer({base, false});
    check(rv1.resp == Okay && rv1.data == cap && rv1.tag, "tagged SRAM load lost tag or data");

    // 2. Partial store clears capability tag.
    check(xfer({base, true, 0x55ULL, 0, 0x01, false}).resp == Okay, "partial SRAM store failed");
    auto rv2 = xfer({base, false});
    check(rv2.resp == Okay && !rv2.tag && (rv2.data & 0xffULL) == 0x55ULL,
          "partial store must clear tag and keep byte");

    // 3. Mapped revocation bitmap strips tag on load after draining.
    const uint64_t cap2 = memory_cap(base + 8, 0);
    check(xfer({base + 8, true, cap2, 3, 0xff, true}).resp == Okay, "second tagged store failed");
    drain_sram();
    auto rv3 = xfer({base + 8, false});
    check(rv3.resp == Okay && rv3.tag, "unrevoked cap lost tag");
    // Revoke granule at base+8 (bit 1 of word 0 in bitmap).
    check(xfer({f.bitmap, true, 0x2ULL}).resp == Okay, "bitmap write failed");
    auto rv4 = xfer({base + 8, false});
    check(rv4.resp == Okay && !rv4.tag, "revoked capability tag MUST be stripped");

    // 4. Immutable DTB ROM read inside window; write/fetch/out-of-range refuse.
    if (rom.empty()) {
      auto dv0 = xfer({dtb_base, false});
      check(dv0.resp == Okay && dv0.data == DtbWord0 && !dv0.tag, "DTB word 0 read mismatch");
      auto dv1 = xfer({dtb_base + 8, false});
      check(dv1.resp == Okay && dv1.data == DtbWord1 && !dv1.tag, "DTB word 1 read mismatch");
      auto beyond = xfer({dtb_base + sizeof(rtl.dtb_rom_i), false});
      check(beyond.resp == SlaveError, "a missing ROM word must fail");
    } else {
      for (size_t i = 0; i < rom.size(); i += 8) {
        auto response = xfer({dtb_base + i});
        check(response.resp == Okay && !response.tag && response.data == word(rom, i),
              "DTB or padding word mismatch");
      }
      std::cout << "ok RTL: " << rom.size() / 8 << " untagged DTB words including padding\n";
    }
    check(xfer({dtb_base, true, 0xdeadbeefULL}).resp == DecodeError, "DTB write MUST return DecodeError");
    check(xfer({dtb_base, false, 0, 3, 0xff, false, true, true, true}).resp == DecodeError,
          "DTB fetch MUST return DecodeError");
    // 5. Check both an unmapped address and a hole inside the IO PMA.
    check(xfer({0x0000000000000008ULL, false}).resp == DecodeError,
          "unclaimed IO read MUST return DecodeError");
    check(xfer({f.uart + f.uart_size, false}).resp == DecodeError, "IO hole read");
    check(xfer({f.uart + f.uart_size, true}).resp == DecodeError, "IO hole write");

    // 6. Polled UART TX and empty RX fault routing.
    auto status = xfer({f.uart + UartStatus, false, 0, 2});
    check(status.resp == Okay && !status.tag && (status.data >> 32) == 0x3c, "UART idle status");
    rtl.tx_ready_i = false;
    check(xfer({f.uart + Tx, true, uint64_t{0x141} << 32, 2, 0xf0, false}).resp == Okay,
          "UART TX write failed");
    check(rtl.tx_valid_o && rtl.tx_data_o == 'A', "UART TX payload");
    rtl.tx_ready_i = true;
    tick();
    check(!rtl.tx_valid_o, "UART TX did not drain");
    check(xfer({f.uart + Rx, false, 0, 2, 0xff}).resp == SlaveError,
          "empty UART RX read MUST return SlaveError");
    rtl.rx_valid_i = true;
    rtl.rx_data_i = 'Z';
    tick();
    rtl.rx_valid_i = false;
    auto ur1 = xfer({f.uart + Rx, false, 0, 2, 0xff});
    check(ur1.resp == Okay && (ur1.data & 0xffULL) == 'Z', "UART RX byte mismatch");

    // 7. Persistent block write -> flush.
    check(xfer({f.block + Block, true, f.geometry.block_count - 1}).resp == Okay, "blk select failed");
    for (size_t i = 0; i < incoming.size(); i += 8) {
      check(xfer({f.block + Data + i, true, word(incoming, i)}).resp == Okay, "blk data write failed");
    }
    check(xfer({f.block + Command, true, Write}).resp == Okay, "blk WRITE cmd failed");
    finish_blk(Write, f.write_steps);
    check(xfer({f.block + Ack, true, 1}).resp == Okay, "blk ACK failed");
    check(xfer({f.block + Command, true, Flush}).resp == Okay, "blk FLUSH cmd failed");
    finish_blk(Flush, f.flush_steps);
    std::cout << "ok phase1: " << assertions << " checks\n";
  }

  void run_phase2(std::span<const uint8_t> expected_block, std::span<const uint8_t> tear_payload,
                  std::span<const uint8_t> tear_mask) {
    check(xfer({f.block + Block, true, f.geometry.block_count - 1}).resp == Okay, "reopen blk select");
    check(xfer({f.block + Command, true, Read}).resp == Okay, "reopen blk READ");
    finish_blk(Read, f.read_steps);
    for (size_t i = 0; i < expected_block.size(); i += 8) {
      auto rv = xfer({f.block + Data + i, false});
      check(rv.resp == Okay && rv.data == word(expected_block, i), "reopened block word mismatch");
    }
    check(xfer({f.block + Ack, true, 1}).resp == Okay, "reopen ACK");
    check(xfer({f.block + Block, true, f.geometry.block_count - 1}).resp == Okay, "tear blk select");
    for (size_t i = 0; i < tear_payload.size(); i += 8) {
      check(xfer({f.block + Data + i, true, word(tear_payload, i)}).resp == Okay, "tear payload write");
    }
    check(xfer({f.block + Command, true, Write}).resp == Okay, "tear WRITE submit");
    finish_blk(Write, f.write_steps, tear_mask);
    std::cout << "ok phase2: " << assertions << " checks\n";
  }
};
}  // namespace

int main(int argc, char **argv) {
  try {
    check(argc == 24 || argc == 25, "missing soc-top composition");
    const auto f = port_fixture(argv);
    const auto path = std::filesystem::path(argv[1]) / "soc-top.img";
    const uint64_t clint = std::stoull(argv[16]);
    const uint64_t early = std::stoull(argv[17]);
    const uint64_t late = std::stoull(argv[18]);
    const unsigned hart = std::stoul(argv[19]);
    const uint64_t watchdog = std::stoull(argv[20]);
    const uint64_t size = std::stoull(argv[21]);
    const uint64_t dtb_base = std::stoull(argv[22]);
    const uint64_t dtb_end = std::stoull(argv[23]);
    std::vector<uint8_t> rom;
    if (argc == 25) {
      check(dtb_end > dtb_base && dtb_end - dtb_base <= 65536 && (dtb_end - dtb_base) % 8 == 0,
            "invalid composed DTB window");
      std::ifstream stream(argv[24], std::ios::binary);
      check(stream.good(), "missing DTB");
      rom.assign(std::istreambuf_iterator<char>(stream), {});
      check(!stream.bad() && !rom.empty() && rom.size() <= dtb_end - dtb_base, "invalid DTB length");
      rom.resize(dtb_end - dtb_base, 0);
    }
    auto expected = create_medium(path, f, argv[11]);
    const auto width = f.geometry.block_bytes;
    std::vector<uint8_t> incoming(expected.end() - width, expected.end());
    for (auto &byte : incoming) byte ^= 0xff;
    {
      soc_bench b(path, f, dtb_base, rom);
      b.run_phase1(incoming);
      b.stop_transactions(clint);
      b.watchdog(early, late, hart, watchdog, size);
      b.close();
    }
    std::ranges::copy(incoming, expected.end() - width);
    raw(path, expected);
    std::vector<uint8_t> tear_payload = incoming;
    for (auto &byte : tear_payload) byte ^= 0xff;
    const std::vector<uint8_t> tear_mask(width, 0x5a);
    {
      soc_bench b(path, f, dtb_base, rom);
      b.run_phase2(incoming, tear_payload, tear_mask);
      b.close();
    }
    for (size_t i = 0; i < width; ++i) expected[expected.size() - width + i] ^= tear_mask[i];
    raw(path, expected);
    for (unsigned command : {Read, Write, Flush}) {
      const unsigned steps = command == Write ? f.write_steps : command == Read ? f.read_steps : f.flush_steps;
      for (unsigned cut = 0; cut < steps; ++cut) {
        const std::vector<uint8_t> mask(command == Write ? width : 0, 0xa5);
        for (size_t i = 0; i < width; ++i) {
          auto &byte = expected[expected.size() - width + i];
          tear_payload[i] = byte ^ 0xff;
          if (command == Write) byte ^= mask[i];
        }
        soc_bench b(path, f, dtb_base, rom);
        b.stop_block(command, cut, tear_payload, mask);
        b.close();
        raw(path, expected);
      }
      std::cout << "ok stop: command " << command << " at " << steps << " progress boundaries\n";
    }
    std::cout << "PASS vos_scalar_soc_top\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "FAIL vos_scalar_soc_top: " << error.what() << '\n';
    return 1;
  }
}
