// SPDX-License-Identifier: Apache-2.0
#include "Vvos_device_port.h"
#include "vos_block_image.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace {
// Independent expectations from the [PIO ABI](../../interfaces/block-device-contract.md#register-layout)
// and the [polled UART](../../docs/hardware/platform-device-contracts.md#uart-character-wrapper).
constexpr uint64_t Status = 0x18, Result = 0x20, Block = 0x28, Command = 0x30, Ack = 0x38, Data = 0x100;
constexpr uint64_t UartStatus = 0x14, Rx = 0x18, Tx = 0x1c;
constexpr unsigned Read = 1, Write = 2, Flush = 3, Busy = 1, Done = 2, Error = 3;

void check(bool good, const char *why) {
  if (!good) throw std::runtime_error(why);
}

struct fixture {
  uint64_t uart, uart_size, block, block_size;
  blkdev::geometry geometry;
  unsigned read_steps, write_steps, flush_steps;
  uint64_t bitmap, bitmap_bytes, interval, interval_bytes;
};

// Pack a 16-byte, unsealed read capability independently of the RTL.
// [Stored fields](../../model/model/core/cap_format.sail#encCapToBits) use exponent zero
// for these short bounds. The unsealed type cancels with the NULL mask.
uint64_t memory_cap(uint64_t base, unsigned cursor_offset) {
  return (1ULL << 59) | (31ULL << 50) | ((base & 255) << 42)
         | (((base + 16) & 63) << 36) | (base + cursor_offset);
}

uint64_t word(std::span<const uint8_t> data, size_t offset) {
  uint64_t result = 0;
  for (size_t i = 0; i < 8; ++i) result |= uint64_t{data[offset + i]} << (i * 8);
  return result;
}

void raw(const std::filesystem::path &path, std::span<const uint8_t> expected) {
  std::ifstream file(path, std::ios::binary);
  const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), {});
  check(bytes.size() == 32 + expected.size() && std::equal(expected.begin(), expected.end(), bytes.begin() + 32),
        "raw image payload or untouched neighbor differs");
}

struct access {
  uint64_t address;
  unsigned bytes = 8;
  bool write = false;
  uint64_t value = 0;
  unsigned strobe = 0xff;
  bool authorized = true, ordinary = true, fetch = false, tag = false;
};

class bench {
public:
  bench(const fixture &f, const std::filesystem::path &path)
      : f(f), image(path.string(), blkdev::image::mode::open, f.geometry, {}), adapter(rtl, image) {
    rtl.clk_i = rtl.req_valid_i = rtl.rsp_ready_i = 0;
    rtl.rx_valid_i = rtl.tx_ready_i = 0;
    rtl.load_tag_i = false;
    rtl.load_data_i = 0;
    adapter.advance(true, false);
  }

  void close() {
    check(image.close(), "image failed to close");
    rtl.final();
  }

  uint64_t transfer(access a, bool error = false, bool collide = false, bool publishing = false) {
    rtl.req_valid_i = true;
    rtl.req_id_i = id;
    rtl.req_addr_i = a.address;
    rtl.req_bytes_i = a.bytes;
    rtl.req_write_i = a.write;
    rtl.req_data_i = a.value;
    rtl.req_strb_i = a.strobe;
    rtl.req_authorized_i = a.authorized;
    rtl.req_ordinary_i = a.ordinary;
    rtl.req_fetch_i = a.fetch;
    rtl.req_tag_i = a.tag;
    rtl.step_i = collide;
    rtl.eval();
    check(rtl.req_ready_o && !rtl.rsp_valid_o, "request not accepted");
    const auto inside = [&](uint64_t base, uint64_t length) {
      return a.ordinary && !a.fetch && a.bytes && a.bytes <= length
             && a.address >= base && a.address - base <= length - a.bytes;
    };
    const bool uart = inside(f.uart, f.uart_size), block = inside(f.block, f.block_size);
    const bool bitmap = inside(f.bitmap, f.bitmap_bytes);
    check(rtl.route_uart_o == uart && rtl.route_block_o == block && rtl.route_revocation_o == bitmap,
          "wrong endpoint");
    const bool strobes = (a.bytes == 8 && a.strobe == 0xff)
        || (a.bytes == 4 && a.strobe == ((a.address & 4) ? 0xf0 : 0x0f));
    const bool forwarded = a.authorized && (!a.write || (!a.tag && strobes));
    check(rtl.uart_valid_o == (uart && forwarded) && rtl.block_valid_o == (block && forwarded)
          && rtl.revocation_valid_o == (bitmap && forwarded),
          "wrong physical slave strobe");
    if (publishing) check(rtl.filtered_tag_o, "publication took effect before acceptance");
    adapter.advance(false, collide);
    if (publishing) check(!rtl.filtered_tag_o && rtl.filtered_data_o == rtl.load_data_i,
                          "publication did not clear only the tag at the acceptance edge");
    const uint64_t result = rtl.rsp_data_o;
    check(!(error || a.write) || result == 0, "fault or store returned data");

    // Keep a second request stable and valid until its own acceptance edge.
    // Even a read-to-consume must execute only once while the response stalls.
    rtl.req_id_i = id ^ 15;
    rtl.req_addr_i = f.block + Status;
    rtl.req_data_i = 0;
    rtl.req_authorized_i = rtl.req_ordinary_i = true;
    rtl.req_bytes_i = 8;
    rtl.req_strb_i = 0xff;
    rtl.req_write_i = rtl.req_fetch_i = rtl.req_tag_i = false;
    for (unsigned i = 0; i <= id % 4; ++i) {
      rtl.rsp_ready_i = i == id % 4;
      rtl.eval();
      check(rtl.rsp_valid_o && rtl.rsp_id_o == id && rtl.rsp_error_o == error
            && !rtl.rsp_tag_o && rtl.rsp_data_o == result, "wrong or unstable response");
      check(!rtl.req_ready_o && !rtl.uart_valid_o && !rtl.block_valid_o && !rtl.revocation_valid_o,
            "reissue while stalled");
      adapter.advance(false, false);
    }
    check(!rtl.rsp_valid_o && rtl.req_ready_o && rtl.block_valid_o && !rtl.uart_valid_o,
          "next request not accepted after retirement");
    adapter.advance(false, false);
    rtl.req_valid_i = false;
    check(rtl.rsp_valid_o && rtl.rsp_id_o == (id ^ 15) && !rtl.rsp_error_o && !rtl.rsp_tag_o
          && rtl.rsp_data_o <= Error, "queued status lost its own response");
    adapter.advance(false, false);
    rtl.rsp_ready_i = false;
    rtl.eval();
    check(!rtl.rsp_valid_o && rtl.req_ready_o && !rtl.rsp_data_o && !rtl.rsp_id_o && !rtl.rsp_error_o,
          "response not retired");
    id = (id + 1) & 15;
    return result;
  }

  void lookup(uint64_t data, bool tagged, bool expected) {
    rtl.load_data_i = data;
    rtl.load_tag_i = tagged;
    rtl.eval();
    check(rtl.filtered_data_o == data && rtl.filtered_tag_o == expected,
          "revocation lookup changed data or returned the wrong tag");
  }

  void revocation() {
    const uint64_t first = f.bitmap, end = first + f.bitmap_bytes;
    const uint64_t probe = memory_cap(f.interval, 8);
    for (auto address = first; address < end; address += 8) {
      check(transfer({address}) == 0, "bitmap not clear after cold reset");
      transfer({address, 8, true, UINT64_MAX});
    }
    // Even a bitmap full of ones leaves the two neighboring intervals live.
    lookup(memory_cap(f.interval - 1, 8), true, true);
    lookup(memory_cap(f.interval + f.interval_bytes, 0), true, true);
    lookup(memory_cap(f.interval + f.interval_bytes - 1, 0), true, false);
    lookup(probe, true, false);
    lookup(0x0123456789abcdefULL, false, false);
    for (auto address = first; address < end; address += 8) {
      check(transfer({address}) == UINT64_MAX, "bitmap word lost");
      transfer({address, 8, true, 0});
    }

    // Set only the selected bit. A cursor in the next granule must still
    // lose its tag while a capability based at that cursor remains live.
    for (uint64_t offset = 0; offset < f.interval_bytes; offset += 8) {
      const auto base = f.interval + offset;
      const auto address = first + (offset / 512) * 8;
      const uint64_t mask = 1ULL << ((offset / 8) % 64);
      lookup(memory_cap(base, 8), true, true);
      transfer({address, 8, true, mask}, false, false, true);
      check(transfer({address}) == mask, "bitmap bit did not round-trip");
      lookup(memory_cap(base, 0), true, false);
      lookup(memory_cap(base + 7, 0), true, false);
      lookup(memory_cap(base + 8, 0), true, true);
      lookup(memory_cap(base, 0), false, false);
      transfer({address, 8, true, 0});
      lookup(memory_cap(base, 8), true, true);
      lookup(memory_cap(base, 0), false, false);
    }

    transfer({first, 8, true, 1});
    transfer({.address = first, .write = true, .authorized = false}, true);
    transfer({.address = first, .write = true, .ordinary = false}, true);
    transfer({.address = first, .write = true, .fetch = true}, true);
    transfer({.address = first, .write = true, .tag = true}, true);
    transfer({first, 8, true, 0, 0xfe}, true);
    transfer({first, 4, true, 0, 0x0f}, true);
    transfer({first, 4}, true);
    transfer({first + 1, 8, true}, true);
    transfer({first | (1ULL << 63), 8, true}, true);
    transfer({end - 4, 8, true}, true);
    transfer({end, 8, true}, true);
    check(transfer({first}) == 1, "refused request mutated bitmap");
    lookup(probe, true, false);
    adapter.advance(true, false);
    lookup(probe, true, true);
    check(transfer({first}) == 0, "reset retained revocation bit");
  }

  void uart() {
    const uint64_t rx = f.uart + Rx, tx = f.uart + Tx;
    transfer({rx, 4}, true);
    rtl.rx_valid_i = true;
    rtl.rx_data_i = 0x91;
    adapter.advance(false, false);
    rtl.rx_valid_i = false;
    check(!rtl.rx_ready_o, "RX queue failed to fill");
    transfer({.address = rx, .bytes = 4, .authorized = false}, true);
    transfer({.address = rx, .bytes = 4, .ordinary = false}, true);
    transfer({.address = rx, .bytes = 4, .fetch = true}, true);
    transfer({rx, 8}, true);
    transfer({rx + 1, 4}, true);
    transfer({rx | (1ULL << 63), 4}, true);
    transfer({f.uart + f.uart_size - 2, 4}, true);
    check(transfer({rx, 4}) == 0x91 && rtl.rx_ready_o, "refused read consumed RX");
    transfer({rx, 4}, true);
    const uint64_t data = (0x6bULL << 32) | 0xee;
    transfer({tx, 4, true, data, 0x0f}, true);
    transfer({.address = tx, .bytes = 4, .write = true, .value = data, .strobe = 0xf0, .authorized = false}, true);
    check(!rtl.tx_valid_o, "refused write filled TX");
    transfer({tx, 4, true, data, 0xf0});
    transfer({tx, 4, true, 0, 0xf0}, true);
    check(rtl.tx_valid_o && rtl.tx_data_o == 0x6b, "TX byte lane or backpressure");
    check((transfer({f.uart + UartStatus, 4}) & 0x100000000ULL) != 0, "TXFULL in wrong lane");
    rtl.tx_ready_i = true;
    adapter.advance(false, false);
    rtl.tx_ready_i = false;
    check(!rtl.tx_valid_o, "TX did not drain exactly once");
  }

  void store(uint64_t offset, uint64_t data) { transfer({f.block + offset, 8, true, data}); }
  uint64_t load(uint64_t offset) { return transfer({f.block + offset}); }

  void reset_pending() {
    rtl.req_addr_i = f.uart + Tx;
    rtl.req_valid_i = rtl.req_write_i = true;
    rtl.req_bytes_i = 4;
    rtl.req_strb_i = 0xf0;
    rtl.req_data_i = 0x55ULL << 32;
    rtl.req_authorized_i = rtl.req_ordinary_i = true;
    rtl.req_fetch_i = rtl.req_tag_i = false;
    rtl.rsp_ready_i = false;
    adapter.advance(false, false);
    check(rtl.rsp_valid_o && !rtl.rsp_error_o && rtl.tx_valid_o, "missing pending TX response");
    rtl.reset_i = true;
    rtl.eval();
    check(!rtl.req_ready_o && !rtl.rsp_valid_o && !rtl.uart_valid_o && !rtl.tx_valid_o, "reset priority");
    adapter.advance(true, false);
    rtl.req_valid_i = false;
    rtl.eval();
    check(!rtl.rsp_valid_o && !rtl.tx_valid_o && rtl.req_ready_o, "stale response or TX after reset");
  }

  void refusals() {
    const uint64_t command = f.block + Command;
    transfer({.address = command, .write = true, .value = Write, .authorized = false}, true);
    transfer({.address = command, .write = true, .value = Write, .ordinary = false}, true);
    transfer({.address = command, .write = true, .value = Write, .tag = true}, true);
    transfer({.address = command, .write = true, .value = Write, .fetch = true}, true);
    transfer({command, 8, true, Write, 0xfe}, true);
    transfer({command, 4, true, Write, 0x0f}, true);
    transfer({command + 1, 8, true, Write}, true);
    transfer({command | (1ULL << 63), 8, true, Write}, true);
    transfer({f.block - 4}, true);
    transfer({f.block + f.block_size - 4}, true);
    transfer({f.block + Status, 8, true, 1}, true);
    transfer({f.block + Status, 0}, true);
    transfer({f.block + Status, 16}, true);
    transfer({UINT64_MAX}, true);
    transfer({0}, true);
    check(load(Status) == 0 && load(Block) == 0, "refused request mutated the block device");
  }

  void submit(std::span<const uint8_t> bytes) {
    store(Block, f.geometry.block_count - 1);
    for (size_t i = 0; i < bytes.size(); i += 8) store(Data + i, word(bytes, i));
    store(Command, Write);
    transfer({f.block + Ack, 8, true, 1}, true);
    transfer({f.block + Data, 8, true, 0}, true);
    check(load(Status) == Busy, "write did not start");
  }

  void progress(unsigned command, unsigned steps, std::span<const uint8_t> tear = {}, bool fail = false) {
    for (unsigned remaining = steps; remaining > 0; --remaining) {
      const bool reset = !tear.empty() && remaining == 1;
      const bool final = remaining == 1 && !reset;
      rtl.step_i = true;
      rtl.reset_i = reset;
      // Observe the settled fault response before the adapter clocks it.
      rtl.backend_error_i = final && fail;
      rtl.eval();
      check(rtl.backend_request_o == final && rtl.backend_commit_o == (final && !fail)
            && rtl.backend_tear_o == reset,
            "wrong backend effect or progress boundary");
      check(rtl.backend_command_o == command && (command == Flush || rtl.backend_block_o == f.geometry.block_count - 1),
            "wrong latched command or block");
      if (reset) {
        check(!rtl.req_ready_o && !rtl.rsp_valid_o && !rtl.tx_valid_o, "reset did not dominate transport");
        adapter.advance(true, true, {.tear_mask = tear});
      } else if (remaining == steps && !final) {
        // A coincident bus request is refused even though progress is real.
        transfer({f.block + Status}, true, true);
      } else {
        adapter.advance(false, true, {.fail = final && fail});
      }
    }
    check(load(Status) == (fail ? Error : tear.empty() ? Done : 0) && load(Result) == (fail ? 4 : 0),
          "completion/reset state");
  }

private:
  const fixture &f;
  unsigned id = 0;
  Vvos_device_port rtl;
  blkdev::image image;
  vos::block_image_adapter<Vvos_device_port> adapter;
};
} // namespace

int main(int argc, char **argv) {
  try {
    check(argc == 16, "missing device-port composition");
    const fixture f{std::stoull(argv[2]), std::stoull(argv[3]), std::stoull(argv[4]), std::stoull(argv[5]),
                    {std::stoull(argv[6]), std::stoull(argv[7])},
                    unsigned(std::stoul(argv[8])), unsigned(std::stoul(argv[9])), unsigned(std::stoul(argv[10])),
                    std::stoull(argv[12]), std::stoull(argv[13]), std::stoull(argv[14]), std::stoull(argv[15])};
    const auto path = std::filesystem::path(argv[1]) / "device.img";
    const auto width = f.geometry.block_bytes;
    const std::string hex = argv[11];
    std::vector<uint8_t> expected;
    for (size_t i = 0; i < hex.size(); i += 2) expected.push_back(std::stoul(hex.substr(i, 2), nullptr, 16));
    {
      blkdev::image image(path.string(), blkdev::image::mode::create, f.geometry, expected);
      check(image.close(), "fixture creation failed");
    }
    std::vector<uint8_t> incoming(expected.end() - width, expected.end());
    for (auto &byte : incoming) byte ^= 0xff;
    {
      bench device(f, path);
      device.reset_pending();
      device.revocation();
      device.uart();
      device.refusals();
      device.submit(incoming);
      device.uart();
      raw(path, expected);
      device.progress(Write, f.write_steps);
      std::ranges::copy(incoming, expected.end() - width);
      raw(path, expected);
      device.store(Ack, 1);
      device.store(Command, Flush);
      device.progress(Flush, f.flush_steps);
      device.close();
    }
    {
      bench device(f, path);
      device.store(Block, f.geometry.block_count - 1);
      device.store(Command, Read);
      device.progress(Read, f.read_steps);
      for (size_t i = 0; i < width; i += 8) check(device.load(Data + i) == word(incoming, i), "reopened read");
      device.store(Ack, 1);
      device.store(Block, f.geometry.block_count - 1);
      device.store(Command, Read);
      device.progress(Read, f.read_steps, {}, true);
      device.transfer({f.block + Data}, true);
      device.store(Ack, 1);
      for (auto &byte : incoming) byte ^= 0xff;
      device.submit(incoming);
      const std::vector<uint8_t> mask(width, 0xa5);
      device.progress(Write, f.write_steps, mask);
      for (size_t i = 0; i < width; ++i) expected[expected.size() - width + i] ^= mask[i];
      device.refusals();
      device.close();
    }
    raw(path, expected);
    std::cout << "PASS mapped revocation (" << f.bitmap_bytes / 8 << " words, " << f.interval_bytes / 8
              << " granules), UART and persistent block device, route, refusal, stalled response, "
                 "write/flush/reopen/read and reset tear\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "FAIL mapped device port: " << error.what() << '\n';
    return 1;
  }
}
