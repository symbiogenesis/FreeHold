// SPDX-License-Identifier: BSD-2-Clause
#include "memory_dump.h"
#include <cstdlib>

// The standalone runtime expects these hooks from a generated model.
extern "C" {
void (*sail_rts_set_coverage_file)(const char *) = nullptr;
void model_pre_exit() {
  std::abort();
}
}

namespace {

bool matches(uint64_t base, const std::vector<uint8_t> &expected) {
  std::FILE *stream = std::tmpfile();
  if (!stream) {
    return false;
  }
  // Read one extra byte to catch a padded or repeated final chunk.
  std::vector<uint8_t> actual(expected.size() + 1);
  const bool ok = write_memory_dump_bytes(stream, base, expected.size()) && std::fseek(stream, 0, SEEK_SET) == 0 &&
                  std::fread(actual.data(), 1, actual.size(), stream) == expected.size() && std::feof(stream) &&
                  !std::ferror(stream) && std::equal(expected.begin(), expected.end(), actual.begin());
  return std::fclose(stream) == 0 && ok;
}

bool check_dump() {
  constexpr uint64_t chunk = 64 * 1024;
  constexpr uint64_t boundary = (UINT64_C(1) << 32) + (UINT64_C(1) << 24);
  constexpr uint64_t base = boundary - 37;
  std::vector<uint8_t> expected(2 * chunk + 19);

  // Cross the 16 MiB runtime block boundary mid-chunk. The next block is
  // still unallocated, so its bytes must be zero even when reusing the buffer.
  write_mem(base - 1, 0xee);
  for (size_t i = 0; i < boundary - base; ++i) {
    expected[i] = static_cast<uint8_t>(i + 1);
    write_mem(base + i, expected[i]);
  }
  if (!matches(base, {}) || !matches(base, expected)) {
    return false;
  }

  // Now fill the other side with distinct data across both output seams.
  for (size_t i = boundary - base; i < expected.size(); ++i) {
    expected[i] = static_cast<uint8_t>((i + i / chunk) % 251);
    write_mem(base + i, expected[i]);
  }
  write_mem(base + expected.size(), 0xff);
  if (!matches(base, expected) || !matches(base, {expected.begin(), expected.begin() + chunk})) {
    return false;
  }

#ifdef __linux__
  // Exercise both the final buffered flush and a complete output chunk.
  for (uint64_t length : {UINT64_C(1), chunk}) {
    std::FILE *full = std::fopen("/dev/full", "wb");
    if (!full) {
      return false;
    }
    const bool refused = !write_memory_dump_bytes(full, base, length) && std::ferror(full);
    std::fclose(full);
    if (!refused) {
      return false;
    }
  }
#endif
  return true;
}

} // namespace

int main() {
  setup_rts();
  const bool ok = check_dump();
  cleanup_rts();
  std::puts(ok ? "memory dump: OK" : "memory dump: FAIL");
  return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
