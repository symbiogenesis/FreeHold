// SPDX-License-Identifier: Apache-2.0
#include "Vvos_scalar_bus.h"
#include "vos_device_fixture.h"

namespace {
constexpr unsigned Okay = 0, SlaveError = 2, DecodeError = 3;
constexpr uint64_t RomWord = 0x1122334455667788ULL;
enum class target { none, sram, bitmap, uart, block, dtb };

struct request {
  uint64_t address;
  bool write = false;
  uint64_t data = 0;
  unsigned size = 3, strobes = 0xff;
  bool tag = false, authorized = true, ordinary = true, fetch = false, strip = false;
  unsigned len = 0, burst = 1, atop = 0;
  bool user = false, lock = false, bad_last = false;
};
struct expected {
  target route;
  unsigned status = Okay;
  bool tag = false, raw = false, forwarded = false;
  unsigned drain = 0;
};

class bench {
  Vvos_scalar_bus rtl;
  blkdev::image image;
  vos::block_image_adapter<Vvos_scalar_bus> adapter;
  const fixture &f;
  unsigned id = 0;

  void tick() { adapter.advance(false, false); }
  void reset() {
    rtl.reset_i = true;
    rtl.eval();
    check(!rtl.ar_ready_o && !rtl.aw_ready_o && !rtl.w_ready_o && !rtl.r_valid_o && !rtl.b_valid_o
          && !rtl.issue_o && !rtl.device_accept_o && !rtl.memory_grant_o && !rtl.dtb_read_o, "reset priority");
    adapter.advance(true, false);
  }

  void start(request a) {
    rtl.aw_addr_i = rtl.ar_addr_i = a.address;
    rtl.aw_id_i = rtl.ar_id_i = id;
    rtl.aw_authorized_i = rtl.ar_authorized_i = a.authorized;
    rtl.aw_ordinary_i = rtl.ar_ordinary_i = a.ordinary;
    rtl.aw_size_i = rtl.ar_size_i = a.size;
    rtl.aw_len_i = rtl.ar_len_i = a.len;
    rtl.aw_burst_i = rtl.ar_burst_i = a.burst;
    rtl.aw_prot_i = rtl.ar_prot_i = a.fetch ? 4 : 0;
    rtl.aw_user_i = rtl.ar_user_i = a.user;
    rtl.aw_lock_i = rtl.ar_lock_i = a.lock;
    rtl.aw_atop_i = a.atop;
    rtl.ar_strip_i = a.strip;
    rtl.w_data_i = a.data;
    rtl.w_last_i = a.bad_last ? a.len != 0 : a.len == 0;
    rtl.w_user_i = a.tag;
    rtl.w_strb_i = a.strobes;
    rtl.w_valid_i = a.write && (id & 1);
    if (rtl.w_valid_i) {
      check(!rtl.w_ready_o, "unmatched early W consumed");
      tick();
    }
    rtl.aw_valid_i = a.write;
    rtl.ar_valid_i = !a.write;
    rtl.eval();
    if (!(a.write ? rtl.aw_ready_o : rtl.ar_ready_o)) tick();
    check((a.write ? rtl.aw_ready_o : rtl.ar_ready_o) && !(rtl.aw_ready_o && rtl.ar_ready_o),
          "address arbitration");
    tick();
    // Change the source immediately after the handshake. Later effects
    // and response metadata must still belong to the accepted transfer.
    rtl.aw_valid_i = rtl.ar_valid_i = false;
    rtl.aw_addr_i = rtl.ar_addr_i = f.uart + Rx;
    rtl.aw_id_i = rtl.ar_id_i = id ^ 15;
    rtl.aw_authorized_i = rtl.ar_authorized_i = !a.authorized;
    rtl.ar_strip_i = !a.strip;
    if (!a.write) return;
    if (!rtl.w_valid_i) {
      tick();
      check(!rtl.b_valid_o && !rtl.device_accept_o && !rtl.memory_grant_o, "AW without W had an effect");
    }
    for (unsigned i = 0; i <= a.len; ++i) {
      rtl.w_valid_i = true;
      rtl.w_last_i = a.bad_last ? i != a.len : i == a.len;
      rtl.eval();
      check(rtl.w_ready_o && !rtl.device_accept_o && !rtl.memory_grant_o && !rtl.b_valid_o,
            "missing W handshake or early execution");
      tick();
      if (a.bad_last) break;
    }
    rtl.w_valid_i = rtl.w_user_i = false;
    rtl.w_data_i = ~a.data;
    rtl.w_strb_i = 0;
  }

  uint64_t transfer(request a, expected e) {
    start(a);
    rtl.eval();
    if (e.drain) {
      for (unsigned i = 0; i < 3; ++i) {
        check(!rtl.wbuffer_empty_o && !rtl.issue_o && !rtl.device_accept_o && !rtl.b_valid_o
              && !rtl.ar_ready_o && !rtl.aw_ready_o && !rtl.r_valid_o, "device bypassed blocked SRAM");
        tick();
      }
      rtl.slot_i = true;
      for (unsigned i = 0; i < e.drain; ++i) {
        rtl.eval();
        check(rtl.issue_o && rtl.issue_row_o == i && !rtl.device_accept_o && !rtl.b_valid_o
              && !rtl.ar_ready_o && !rtl.r_valid_o, "device overtook ordered SRAM issue");
        tick();
      }
      rtl.slot_i = false;
      rtl.eval();
      check(rtl.wbuffer_empty_o, "drain lost an entry");
    }
    const bool slave = e.route == target::uart || e.route == target::bitmap || e.route == target::block;
    const bool allowed = a.authorized && (!a.write || (!a.tag && (a.size == 3 ? a.strobes == 255
                                      : a.size == 2 && a.strobes == ((a.address & 4) ? 0xf0 : 0x0f))));
    check(rtl.memory_grant_o == (e.route == target::sram) && rtl.device_accept_o == slave
          && rtl.route_uart_o == (e.route == target::uart) && rtl.route_block_o == (e.route == target::block)
          && rtl.route_revocation_o == (e.route == target::bitmap) && rtl.dtb_read_o == (e.route == target::dtb),
          "wrong route at issue");
    check(rtl.uart_valid_o == (allowed && e.route == target::uart)
          && rtl.block_valid_o == (allowed && e.route == target::block)
          && rtl.revocation_valid_o == (allowed && e.route == target::bitmap), "wrong device strobe");
    if (rtl.dtb_read_o) check(rtl.dtb_addr_o == (a.address & ~7ULL), "wrong DTB word");
    if (!a.bad_last) tick();
    rtl.dtb_data_i = ~RomWord;
    for (unsigned n = 0; !rtl.r_valid_o && !rtl.b_valid_o; ++n) {
      check(n < 4 && !rtl.ar_ready_o && !rtl.device_accept_o && !rtl.memory_grant_o && !rtl.dtb_read_o,
            "response missing or operation reissued");
      tick();
    }
    const bool need_read = !a.write || (a.atop & 32);
    const uint64_t result = rtl.r_data_o;
    const unsigned reads = a.write ? 1 : 1 + a.len;
    for (unsigned i = 0; i < reads; ++i) {
      for (unsigned stall = 0; stall <= (id % 3) + 1; ++stall) {
        check(rtl.b_valid_o == a.write && rtl.r_valid_o == need_read && !rtl.ar_ready_o && !rtl.aw_ready_o
              && !rtl.w_ready_o && !rtl.device_accept_o && !rtl.memory_grant_o && !rtl.dtb_read_o,
              "response interleaved or effect repeated");
        if (a.write) check(rtl.b_id_o == id && rtl.b_resp_o == e.status, "wrong B response");
        if (need_read) {
          check(rtl.r_id_o == id && rtl.r_resp_o == e.status && rtl.r_last_o == (i + 1 == reads)
                && rtl.r_data_o == result && rtl.r_user_o == e.tag, "wrong or unstable R response");
          check(rtl.raw_tag_o == e.raw && rtl.forwarded_o == e.forwarded
                && rtl.raw_data_o == (e.route == target::sram ? result : 0), "wrong raw SRAM observation");
        }
        tick();
      }
      if (need_read) {
        rtl.r_ready_i = true;
        tick();
        rtl.r_ready_i = false;
      }
    }
    if (a.write) {
      check(rtl.b_valid_o && rtl.b_id_o == id && !rtl.r_valid_o, "write response lost");
      rtl.b_ready_i = true;
      tick();
      rtl.b_ready_i = false;
    }
    rtl.ar_valid_i = false;
    rtl.dtb_data_i = RomWord;
    rtl.eval();
    check(!rtl.b_valid_o && !rtl.r_valid_o && (!e.status || !result), "stale reply or data disclosure");
    id = (id + 1) & 15;
    return result;
  }

public:
  bench(const fixture &f, const std::filesystem::path &path)
      : image(path.string(), blkdev::image::mode::open, f.geometry, {}), adapter(rtl, image), f(f) {
    rtl.clk_i = rtl.stop_i = rtl.drain_i = rtl.slot_i = rtl.ar_valid_i = rtl.aw_valid_i = rtl.w_valid_i = false;
    rtl.r_ready_i = rtl.b_ready_i = rtl.rx_valid_i = rtl.tx_ready_i = false;
    rtl.dtb_data_i = RomWord;
    rtl.dtb_present_i = true;
    reset();
  }

  void close() {
    check(image.close(), "image close failed");
    rtl.final();
  }

  void memory() {
    const uint64_t base = f.interval, cap = memory_cap(base, 8);
    transfer({base, true, cap, 3, 255, true}, {target::sram});
    check(transfer({base}, {target::sram, Okay, true, true, true}) == cap, "lost forwarded capability");
    check(transfer({.address = base, .strip = true}, {target::sram, Okay, false, true, true}) == cap,
          "stripping altered payload");
    transfer({base + 32, true, 24}, {target::sram});
    // Store publication is on the same stream. It cannot reach the
    // sidecar before the preceding two distinct rows have both issued.
    transfer({f.bitmap, true, 1}, {.route = target::bitmap, .drain = 2});
    check(transfer({base}, {target::sram, Okay, false, true}) == cap, "revoked load changed data");
    check(transfer({base + 32}, {target::sram}) == 24, "ordered write lost");
    transfer({base + 8, true, cap, 3, 255, true}, {target::sram});
    check(transfer({base + 8}, {target::sram, Okay, false, true, true}) == cap,
          "revocation bypassed by forwarding");
    transfer({f.bitmap, true, 0}, {.route = target::bitmap, .drain = 1});
    check(transfer({base + 8}, {target::sram, Okay, true, true}) == cap, "bitmap clearance lost");
    check(transfer({.address = base, .fetch = true}, {target::sram, Okay, false, true}) == cap,
          "instruction read payload");
    transfer({.address = base, .authorized = false}, {target::sram, SlaveError});
    transfer({.address = base, .write = true, .authorized = false}, {target::sram, SlaveError});
    transfer({base, true, 0, 3, 0x0f}, {target::sram, SlaveError});
    transfer({base | (1ULL << 63), true}, {target::none, DecodeError});
    transfer({base + 1, true}, {target::none, DecodeError});
    check(transfer({base}, {target::sram, Okay, true, true}) == cap, "refusal modified SRAM");
    transfer({base + 1, true, 0x7700, 0, 2, true}, {target::sram});
    uint64_t changed = (cap & ~0xff00ULL) | 0x7700;
    check(transfer({base}, {.route = target::sram, .forwarded = true}) == changed,
          "partial store payload or tag");
    rtl.drain_i = true;
    rtl.slot_i = true;
    rtl.eval();
    check(!rtl.drained_o && rtl.issue_o && !rtl.issue_tags_o && !rtl.ar_ready_o && !rtl.aw_ready_o,
          "early drain or partial issue tag");
    tick();
    check(rtl.drained_o && !rtl.issue_o, "drain did not finish");
    rtl.drain_i = rtl.slot_i = false;
    check(transfer({base}, {target::sram}) == changed, "drained partial store");
    reset();
    check(transfer({base + 8}, {target::sram}) == 0, "cold reset retained data or tag");
  }

  void dtb(uint64_t first, uint64_t end) {
    check(transfer({first}, {target::dtb}) == RomWord, "DTB first word");
    check(transfer({.address = end - 1, .size = 0}, {target::dtb}) == RomWord, "DTB final byte");
    transfer({first, true}, {target::none, DecodeError});
    transfer({.address = first, .authorized = false}, {target::none, DecodeError});
    transfer({.address = first, .ordinary = false}, {target::none, DecodeError});
    transfer({.address = first, .fetch = true}, {target::none, DecodeError});
    transfer({first - 8}, {target::none, DecodeError});
    transfer({end - 4}, {target::none, DecodeError});
    transfer({first | (1ULL << 63)}, {target::none, DecodeError});
    rtl.dtb_present_i = false;
    transfer({first}, {target::dtb, SlaveError});
    rtl.dtb_present_i = true;
  }

  void uart() {
    const auto rx = f.uart + Rx, tx = f.uart + Tx;
    rtl.rx_valid_i = true;
    rtl.rx_data_i = 0xa9;
    tick();
    rtl.rx_valid_i = false;
    const expected refused{target::none, DecodeError};
    transfer({f.uart + f.uart_size - 2, false, 0, 2}, refused);
    transfer({f.block + f.block_size - 4, true}, refused);
    transfer({.address = f.bitmap + f.bitmap_bytes - 8, .write = true, .data = UINT64_MAX, .len = 1}, refused);
    check(transfer({f.bitmap + f.bitmap_bytes - 8}, {target::bitmap}) == 0, "burst wrote last bitmap word");
    transfer({UINT64_MAX}, refused);
    transfer({.address = rx, .size = 2, .len = 255}, refused);
    transfer({.address = rx, .size = 2, .burst = 2}, refused);
    transfer({.address = rx, .size = 2, .user = true}, refused);
    transfer({.address = rx, .size = 2, .lock = true}, refused);
    transfer({.address = rx, .size = 4}, refused);
    transfer({.address = rx, .size = 2, .fetch = true}, refused);
    transfer({.address = rx, .size = 2, .authorized = false}, {target::uart, SlaveError});
    check(transfer({.address = rx, .size = 2}, {target::uart}) == 0xa9 && rtl.rx_ready_o,
          "denied UART read consumed the byte");
    transfer({.address = rx, .size = 2}, {target::uart, SlaveError});
    const uint64_t value = 0xc7ULL << 32;
    transfer({.address = tx, .write = true, .data = value, .size = 2, .strobes = 0xf0, .len = 1}, refused);
    transfer({.address = tx, .write = true, .data = value, .size = 2, .strobes = 0xf0, .atop = 32}, refused);
    transfer({tx, true, value, 2, 0xf0, true}, {target::uart, SlaveError});
    transfer({tx, true, value, 2, 0x0f}, {target::uart, SlaveError});
    transfer({tx, true, value, 2, 0xf0, false, false}, {target::uart, SlaveError});
    check(!rtl.tx_valid_o, "bad writes affected UART");

    // Offer an independent read while a valid write is still outstanding.
    start({tx, true, value, 2, 0xf0});
    rtl.ar_valid_i = true;
    rtl.ar_addr_i = f.uart + UartStatus;
    rtl.ar_size_i = 2;
    rtl.ar_authorized_i = true;
    rtl.eval();
    check(rtl.uart_valid_o && !rtl.tx_valid_o && !rtl.ar_ready_o && !rtl.b_valid_o, "UART premature completion");
    tick();
    check(rtl.tx_valid_o && rtl.tx_data_o == 0xc7 && !rtl.b_valid_o, "UART transfer did not commit");
    tick();
    for (unsigned i = 0; i < 3; ++i) {
      check(rtl.b_valid_o && !rtl.b_resp_o && !rtl.ar_ready_o && !rtl.uart_valid_o, "lost ordering");
      tick();
    }
    rtl.b_ready_i = true;
    tick();
    rtl.b_ready_i = false;
    if (!rtl.ar_ready_o) tick();
    check(rtl.ar_ready_o, "pending read starved");
    tick();
    rtl.ar_valid_i = false;
    check(rtl.uart_valid_o, "pending read never issued");
    tick();
    tick();
    check(rtl.r_valid_o && rtl.r_id_o == (id ^ 15) && !rtl.r_resp_o && rtl.r_data_o & (1ULL << 32),
          "read-back did not see the write");
    reset();
    check(!rtl.r_valid_o && !rtl.tx_valid_o, "reset retained pending response or TX");

    rtl.aw_valid_i = true;
    rtl.aw_addr_i = tx;
    rtl.aw_size_i = 2;
    rtl.aw_authorized_i = true;
    if (!rtl.aw_ready_o) tick();
    check(rtl.aw_ready_o, "write address not accepted");
    tick();
    rtl.aw_valid_i = false;
    check(rtl.w_ready_o, "missing write data phase");
    reset();
    check(!rtl.w_ready_o && !rtl.b_valid_o && !rtl.tx_valid_o, "orphan AW survived reset");

    transfer({.address = tx, .write = true, .size = 2, .strobes = 0xf0, .bad_last = true}, refused);
    for (unsigned i = 0; i < 3; ++i) {
      check(!rtl.tx_valid_o && !rtl.ar_ready_o && !rtl.aw_ready_o && !rtl.w_ready_o,
            "bad WLAST did not quarantine transport");
      tick();
    }
    reset();
  }

  void store(uint64_t offset, uint64_t value) {
    transfer({f.block + offset, true, value}, {target::block});
  }
  uint64_t load(uint64_t offset) { return transfer({f.block + offset}, {target::block}); }

  void submit(std::span<const uint8_t> bytes) {
    store(Block, f.geometry.block_count - 1);
    for (size_t i = 0; i < bytes.size(); i += 8) store(Data + i, word(bytes, i));
    store(Command, Write);
    check(load(Status) == Busy, "write not pending");
  }

  void finish(unsigned command, unsigned steps, std::span<const uint8_t> tear = {}) {
    for (unsigned i = 1; i <= steps; ++i) {
      const bool cancel = i == steps && !tear.empty();
      const bool send = i == steps && !cancel;
      rtl.step_i = true;
      rtl.reset_i = cancel;
      rtl.eval();
      check(rtl.backend_command_o == command && rtl.backend_request_o == send
            && rtl.backend_commit_o == send && rtl.backend_tear_o == cancel, "wrong backend effect");
      adapter.advance(cancel, true, {.tear_mask = cancel ? tear : std::span<const uint8_t>{}});
    }
    check(load(Status) == (tear.empty() ? Done : 0), "unexpected post-step status");
  }
};
} // namespace

int main(int argc, char **argv) {
  try {
    check(argc == 18, "missing scalar bus composition");
    const auto f = port_fixture(argv);
    const auto path = std::filesystem::path(argv[1]) / "scalar.img";
    auto expected = create_medium(path, f, argv[11]);
    const auto width = f.geometry.block_bytes;
    std::vector<uint8_t> incoming(expected.end() - width, expected.end());
    for (auto &byte : incoming) byte ^= 0xff;
    {
      bench bus(f, path);
      bus.memory();
      bus.dtb(std::stoull(argv[16]), std::stoull(argv[17]));
      bus.uart();
      bus.submit(incoming);
      raw(path, expected);
      bus.finish(Write, f.write_steps);
      std::ranges::copy(incoming, expected.end() - width);
      raw(path, expected);
      bus.store(Ack, 1);
      bus.store(Command, Flush);
      bus.finish(Flush, f.flush_steps);
      bus.close();
    }
    {
      bench bus(f, path);
      bus.store(Block, f.geometry.block_count - 1);
      bus.store(Command, Read);
      bus.finish(Read, f.read_steps);
      for (size_t i = 0; i < width; i += 8) check(bus.load(Data + i) == word(incoming, i), "reopened read");
      bus.store(Ack, 1);
      for (auto &byte : incoming) byte ^= 0xff;
      bus.submit(incoming);
      const std::vector<uint8_t> mask(width, 0x5a);
      bus.finish(Write, f.write_steps, mask);
      for (size_t i = 0; i < width; ++i) expected[expected.size() - width + i] ^= mask[i];
      bus.close();
    }
    raw(path, expected);
    std::cout << "PASS ordered scalar bus: AXI responses and refusals, SRAM drain, revocation and forwarding, "
                 "DTB, UART, persistent block write/flush/reopen/read and reset tear\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "FAIL scalar bus: " << error.what() << '\n';
    return 1;
  }
}
