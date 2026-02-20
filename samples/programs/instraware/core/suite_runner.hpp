#pragma once

#include <ostream>

#include "cli.hpp"

namespace instraware {

void print_probe_list(std::ostream& out);
int run_suite(const suite_options& options, std::ostream& out);

} // namespace instraware
