// SPDX-License-Identifier: Apache-2.0
#include "memory_dump.h"
#include <chrono>
#include <cstdlib>

// The standalone runtime expects these hooks from a generated model.
extern "C" {
void (*sail_rts_set_coverage_file)(const char *) = nullptr;
void model_pre_exit() {
  std::abort();
}
}

int main(int argc, char **argv) {
  if (argc != 2) {
    return EXIT_FAILURE;
  }
  std::FILE *stream = std::fopen(argv[1], "wb");
  if (!stream) {
    return EXIT_FAILURE;
  }

  // Cross into an unallocated block 37 bytes into a reused output buffer.
  constexpr uint64_t boundary = (UINT64_C(1) << 32) + (UINT64_C(1) << 24);
  constexpr uint64_t base = boundary - (1024 * 1024 + 37);
  constexpr size_t size = 2 * 1024 * 1024 + 19;
  constexpr size_t iterations = 8;
  setup_rts();
  for (uint64_t i = 0; i < boundary - base; ++i) {
    write_mem(base + i, static_cast<uint8_t>(i * 29 + 19));
  }

  const auto start = std::chrono::steady_clock::now();
  for (size_t i = 0; i < iterations; ++i) {
    if (!write_memory_dump_bytes(stream, base, size)) {
      std::fclose(stream);
      cleanup_rts();
      return EXIT_FAILURE;
    }
  }
  const std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;
  const bool closed = std::fclose(stream) == 0;
  cleanup_rts();
  if (!closed) {
    return EXIT_FAILURE;
  }
  // The driver independently checks every emitted byte outside the timer.
  std::printf("{\"bytes\":%zu,\"iterations\":%zu,\"seconds\":%.9f}\n", size, iterations, elapsed.count());
  return EXIT_SUCCESS;
}
