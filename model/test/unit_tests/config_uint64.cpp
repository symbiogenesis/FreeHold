// SPDX-License-Identifier: BSD-2-Clause
#include "config_utils.h"
#include "sail.h"
#include "sail_config.h"
#include "sail_uint64.h"

#include <stdexcept>
#include <string>

namespace {

void check(const char *key, uint64_t expected) {
  if (get_config_uint64({key}) != expected) {
    throw std::runtime_error(std::string("Wrong configuration value for ") + key);
  }

  // Compare the imported word with Sail's independently parsed decimal integer.
  sail_int parsed;
  sail_int imported;
  CREATE(sail_int)(&parsed);
  CREATE(sail_int)(&imported);
  sail_config_unwrap_int(&parsed, sail_config_get(1, &key));
  sail_uint64::store(imported, expected);
  const bool equal = mpz_cmp(parsed, imported) == 0;
  KILL(sail_int)(&imported);
  KILL(sail_int)(&parsed);
  if (!equal) {
    throw std::runtime_error(std::string("Wrong imported value for ") + key);
  }
}

void refuse(const char *key, const char *reason) {
  try {
    get_config_uint64({key});
  } catch (const std::runtime_error &error) {
    const std::string message = error.what();
    if (message.find(key) != std::string::npos && message.find(reason) != std::string::npos) {
      return;
    }
    throw;
  }
  throw std::runtime_error(std::string("Unexpectedly accepted ") + key);
}

} // namespace

int main() {
  sail_config_set_string(R"({
    "zero": 0, "next": 4294967296, "high": 9223372036854775808,
    "maximum": 18446744073709551615, "negative": -3, "overflow": 18446744073709551616,
    "word": {"len": 64, "value": "0xffffffffffffffff"},
    "wide": {"len": 65, "value": "0x1"}, "array": [true, false, true]
  })");
  check("zero", 0);
  check("next", UINT64_C(1) << 32);
  check("high", UINT64_C(1) << 63);
  check("maximum", UINT64_MAX);
  if (get_config_uint64({"word"}) != UINT64_MAX || get_config_uint64({"array"}) != 5) {
    throw std::runtime_error("Wrong bit vector value");
  }
  refuse("negative", "outside");
  refuse("overflow", "outside");
  refuse("wide", "65-bit");
  sail_config_cleanup();
}
