#include "probe_utils.hpp"

#include "../core/runtime.hpp"
#include "../core/verdict.hpp"

namespace instraware::probes {

probe_result make_probe(
    const probe_context& ctx, const char* id, const char* artifact_class, const char* threat_class, const char* surface,
    const char* severity
) {
  probe_result result;
  result.probe_id = id;
  result.platform = platform_name();
  result.arch = arch_name();
  result.artifact_class = artifact_class;
  result.threat_class = threat_class;
  result.surface = surface;
  result.mode = mode_name(ctx.mode);
  result.seed = ctx.seed;
  result.severity = severity;
  return result;
}

void attach_method(probe_result& result, const method_result& method) { result.method_results.push_back(method); }

void attach_methods(probe_result& result, const probe_context& ctx, std::initializer_list<method_run_fn> methods) {
  for (const auto run : methods) {
    if (!run) {
      continue;
    }
    attach_method(result, run(ctx));
  }
}

uint64_t total_method_anomalies(const probe_result& result) {
  uint64_t total = 0;
  for (const auto& method : result.method_results) {
    total += method.anomalies;
  }
  return total;
}

bool any_tamper_succeeded(const probe_result& result) {
  for (const auto& method : result.method_results) {
    if (method.tamper == tamper_state::succeeded) {
      return true;
    }
  }
  return false;
}

bool first_method_detected(const probe_result& result) {
  return !result.method_results.empty() && result.method_results.front().detected;
}

bool first_method_unsupported(const probe_result& result) {
  return !result.method_results.empty() && result.method_results.front().status == method_status::unsupported;
}

bool baseline_method_stable(const probe_result& result) {
  return !result.method_results.empty() && !result.method_results.front().detected && !any_tamper_succeeded(result);
}

void finalize_detectability_probe(
    probe_result& result, const probe_context& ctx, bool detected, const char* notes, double confidence_if_evidence,
    double confidence_if_none
) {
  result.iterations = ctx.iterations;
  result.anomalies = detected ? 1 : 0;
  result.score = detected ? 1.0 : 0.0;
  result.notes = notes ? notes : "";
  finalize_detection_verdict(result, ctx.mode, detected, confidence_if_evidence, confidence_if_none);
}

void finalize_stability_probe(
    probe_result& result, const probe_context& ctx, bool stable, const char* notes, double confidence_if_stable,
    double confidence_if_unstable
) {
  result.iterations = ctx.iterations;
  result.anomalies = total_method_anomalies(result);
  result.score =
      result.iterations == 0 ? 0.0 : static_cast<double>(result.anomalies) / static_cast<double>(result.iterations);
  result.notes = notes ? notes : "";
  finalize_stability_verdict(result, stable, confidence_if_stable, confidence_if_unstable);
}

void finalize_unsupported_probe(probe_result& result, const probe_context& ctx, const char* notes, double confidence) {
  result.iterations = ctx.iterations;
  result.anomalies = 0;
  result.score = 0.0;
  result.confidence = confidence;
  result.verdict = "unsupported";
  result.notes = notes ? notes : "";
}

bool finalize_if_unsupported(probe_result& result, const probe_context& ctx, const char* notes, double confidence) {
  if (!first_method_unsupported(result)) {
    return false;
  }
  finalize_unsupported_probe(result, ctx, notes, confidence);
  return true;
}

} // namespace instraware::probes
