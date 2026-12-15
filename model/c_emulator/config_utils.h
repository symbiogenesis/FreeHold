#pragma once

#include <cstdint>
#include <jsoncons/json.hpp>
#include <string>
#include <vector>

// Get a uint64_t from the JSON config file. This works with integers and
// non-abstract bit vectors. Integers outside the unsigned 64-bit range and
// bit vectors wider than 64 bits throw an exception.
uint64_t get_config_uint64(const std::vector<const char *> &keypath);

bool get_config_bool(const std::vector<const char *> &keypath);

const char *get_default_config();

const char *get_config_schema();

void validate_config_schema(const jsoncons::json &json_config, const std::string &source_desc);
