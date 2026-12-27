// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include "rts.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <vector>

inline bool write_memory_dump_bytes(std::FILE *stream, uint64_t base, uint64_t size) {
  std::vector<uint8_t> buffer(64 * 1024);
  uint64_t offset = 0;
  while (offset < size) {
    const auto chunk = static_cast<size_t>(std::min<uint64_t>(buffer.size(), size - offset));
#ifdef VOS_QUALIFY_BULK_DUMP
    read_mem_bytes(base + offset, buffer.data(), chunk);
#else
    for (size_t i = 0; i < chunk; ++i) {
      buffer[i] = static_cast<uint8_t>(read_mem(base + offset + i));
    }
#endif
    if (std::fwrite(buffer.data(), 1, chunk, stream) != chunk) {
      return false;
    }
    offset += chunk;
  }
  // A short final chunk can remain buffered after a successful fwrite.
  return std::fflush(stream) == 0;
}
