#include "verdict.hpp"

#include <unordered_set>

namespace instraware {

bool has_failure_verdict(const probe_result& result) {
  static const std::unordered_set<std::string> failure_verdicts = {"false_positive", "false_negative", "unstable",
                                                                   "error",          "timeout",        "unsupported"};
  return failure_verdicts.find(result.verdict) != failure_verdicts.end();
}

void finalize_detection_verdict(
    probe_result& result, run_mode mode, bool detected, double confidence_if_evidence, double confidence_if_none
) {
  if (mode == run_mode::native) {
    result.verdict = detected ? "false_positive" : "pass_clean";
  } else {
    result.verdict = detected ? "pass_detected" : "false_negative";
  }
  result.confidence = detected ? confidence_if_evidence : confidence_if_none;
}

void finalize_stability_verdict(
    probe_result& result, bool stable, double confidence_if_stable, double confidence_if_unstable
) {
  result.verdict = stable ? "pass_stable" : "unstable";
  result.confidence = stable ? confidence_if_stable : confidence_if_unstable;
}

} // namespace instraware
