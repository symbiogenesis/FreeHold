#include "config_utils.h"

#include <fstream>
#include <jsoncons_ext/jsonschema/jsonschema.hpp>
#include <sstream>
#include <stdexcept>

#include "default_config.h"
#include "file_utils.h"
#include "sail.h"
#include "sail_config.h"
#include "sail_uint64.h"

namespace {

std::string keypath_to_str(const std::vector<const char *> &keypath) {
  std::string s;
  if (keypath.empty()) {
    return s;
  }
  for (const auto *part : keypath) {
    s += part;
    s += ".";
  }
  s.pop_back();
  return s;
}

} // namespace

uint64_t get_config_uint64(const std::vector<const char *> &keypath) {
  sail_config_json json = sail_config_get(keypath.size(), keypath.data());

  if (json == nullptr) {
    throw std::runtime_error("Failed to find configuration option '" + keypath_to_str(keypath) + "'.");
  }

  if (sail_config_is_int(json)) {
    sail_int big_n;
    CREATE(sail_int)(&big_n);
    sail_config_unwrap_int(&big_n, json);
    const auto n = sail_uint64::load(big_n);
    KILL(sail_int)(&big_n);
    if (!n) {
      throw std::runtime_error("Configuration option '" + keypath_to_str(keypath) + "' is outside the uint64_t range.");
    }
    return *n;
  }

  if (sail_config_is_bits(json)) {
    lbits big_bits;
    CREATE(lbits)(&big_bits);
    sail_config_unwrap_bits(&big_bits, json);
    const auto width = big_bits.len;
    const auto bits = sail_uint64::load(*big_bits.bits);
    KILL(lbits)(&big_bits);
    if (width > 64 || !bits) {
      throw std::runtime_error(
        "Couldn't read " + std::to_string(width) + "-bit value '" + keypath_to_str(keypath) + "' into uint64_t."
      );
    }
    return *bits;
  }

  throw std::runtime_error(
    "Configuration option '" + keypath_to_str(keypath) + "' could not be parsed as an integer.\n"
  );
}

bool get_config_bool(const std::vector<const char *> &keypath) {
  sail_config_json json = sail_config_get(keypath.size(), keypath.data());

  if (json == nullptr) {
    throw std::runtime_error("Failed to find configuration option '" + keypath_to_str(keypath) + "'.");
  }

  if (sail_config_is_bool(json)) {
    return sail_config_unwrap_bool(json);
  }

  throw std::runtime_error(
    "Configuration option '" + keypath_to_str(keypath) + "' could not be parsed as a boolean.\n"
  );
}

const char *get_default_config() {
  return DEFAULT_JSON;
}

void validate_config_schema(const jsoncons::json &json_config, const std::string &source_desc) {
  using jsoncons::json;
  namespace jsonschema = jsoncons::jsonschema;

  // Compile the schema.
  json schema = json::parse(get_config_schema());
  auto options = jsonschema::evaluation_options{}.default_version(jsonschema::schema_version::draft202012());
  // Throws schema_error if compilation fails.
  jsonschema::json_schema<json> compiled = jsonschema::make_json_schema(std::move(schema), options);

  bool is_valid = true;
  std::ostringstream error_stream;
  auto report = [&is_valid, &error_stream](const jsonschema::validation_message &msg) -> jsonschema::walk_result {
    is_valid = false;
    error_stream << "- " << msg.instance_location().string() << ": " << msg.message() << "\n";
    return jsonschema::walk_result::advance;
  };
  compiled.validate(json_config, report);
  if (!is_valid) {
    throw std::runtime_error("Schema conformance check failed for the " + source_desc + ":\n" + error_stream.str());
  }
}
