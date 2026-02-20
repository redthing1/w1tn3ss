#pragma once

#include <ostream>
#include <vector>

#include "types.hpp"

namespace instraware {

void emit_probe_report(const probe_result& probe, std::ostream& out);
void emit_suite_summary(const std::vector<probe_result>& probes, run_mode mode, std::ostream& out);

} // namespace instraware
