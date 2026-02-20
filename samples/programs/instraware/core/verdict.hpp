#pragma once

#include "types.hpp"

namespace instraware {

bool has_failure_verdict(const probe_result& result);
void finalize_detection_verdict(
    probe_result& result, run_mode mode, bool detected, double confidence_if_evidence = 0.85,
    double confidence_if_none = 0.65
);
void finalize_stability_verdict(
    probe_result& result, bool stable, double confidence_if_stable = 0.85, double confidence_if_unstable = 0.8
);

} // namespace instraware
