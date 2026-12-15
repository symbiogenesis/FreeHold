// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <cstdint>
#include <gmp.h>
#include <optional>

namespace sail_uint64 {

// One native-endian word keeps all 64 bits even on hosts with 32-bit unsigned long.
inline void store(mpz_t dest, uint64_t value) {
  mpz_import(dest, 1, 1, sizeof(value), 0, 0, &value);
}

inline std::optional<uint64_t> load(const mpz_t value) {
  // GMP exports the magnitude and assumes that the destination is large enough.
  if (mpz_sgn(value) < 0 || mpz_sizeinbase(value, 2) > 64) {
    return std::nullopt;
  }
  uint64_t word = 0; // Zero exports no words.
  mpz_export(&word, nullptr, 1, sizeof(word), 0, 0, value);
  return word;
}

} // namespace sail_uint64
