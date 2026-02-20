#pragma once

#include <cstdint>
#include <ostream>
#include <string>
#include <vector>

#include "types.hpp"

namespace instraware {

struct suite_options {
  run_profile profile = run_profile::quick;
  run_mode mode = run_mode::native;
  std::vector<std::string> probe_filters{};
  uint64_t iterations = 0;
  uint64_t seed = 0;
  uint64_t timeout_ms = 0;
  bool list_probes = false;
  bool show_help = false;
  std::string parse_error{};
};

suite_options parse_suite_options(int argc, char** argv);
void print_usage(std::ostream& out);
bool is_selected(const std::vector<std::string>& filters, const std::string& probe_id);

} // namespace instraware
