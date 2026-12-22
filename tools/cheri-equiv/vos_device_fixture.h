// SPDX-License-Identifier: Apache-2.0
#pragma once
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

fixture port_fixture(char **argv) {
  return {std::stoull(argv[2]), std::stoull(argv[3]), std::stoull(argv[4]), std::stoull(argv[5]),
          {std::stoull(argv[6]), std::stoull(argv[7])},
          unsigned(std::stoul(argv[8])), unsigned(std::stoul(argv[9])), unsigned(std::stoul(argv[10])),
          std::stoull(argv[12]), std::stoull(argv[13]), std::stoull(argv[14]), std::stoull(argv[15])};
}

std::vector<uint8_t> create_medium(const std::filesystem::path &path, const fixture &f, const std::string &hex) {
  std::vector<uint8_t> expected;
  for (size_t i = 0; i < hex.size(); i += 2) expected.push_back(std::stoul(hex.substr(i, 2), nullptr, 16));
  {
    blkdev::image image(path.string(), blkdev::image::mode::create, f.geometry, expected);
    check(image.close(), "fixture creation failed");
  }
  return expected;
}
} // namespace
