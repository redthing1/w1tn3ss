#include "reporter_text.hpp"

#include <algorithm>

#include "runtime.hpp"
#include "verdict.hpp"

namespace instraware {
namespace {

double duration_us(const probe_result& probe) { return static_cast<double>(probe.duration_ns) / 1000.0; }

void emit_method_report(const method_result& method, std::ostream& out) {
  out << "  method id=" << method.method_id << " detected=" << (method.detected ? "1" : "0")
      << " tamper=" << tamper_state_name(method.tamper) << " anomalies=" << method.anomalies;
  if (!method.observed.empty()) {
    out << " observed=" << method.observed;
  }
  if (!method.evidence_notes.empty()) {
    out << " note=" << method.evidence_notes;
  }
  out << "\n";
}

size_t count_matching(const std::vector<probe_result>& probes, bool (*predicate)(const probe_result&)) {
  return static_cast<size_t>(std::count_if(probes.begin(), probes.end(), predicate));
}

bool is_detectability(const probe_result& probe) { return probe.threat_class == "detectability"; }

bool is_stability(const probe_result& probe) { return probe.threat_class != "detectability"; }

bool is_detectability_pass(const probe_result& probe) {
  return probe.threat_class == "detectability" && (probe.verdict == "pass_clean" || probe.verdict == "pass_detected");
}

bool is_stability_pass(const probe_result& probe) {
  return probe.threat_class != "detectability" && probe.verdict == "pass_stable";
}

} // namespace

void emit_probe_report(const probe_result& probe, std::ostream& out) {
  out << "probe id=" << probe.probe_id << " mode=" << probe.mode << " verdict=" << probe.verdict
      << " anomalies=" << probe.anomalies << " score=" << probe.score << " confidence=" << probe.confidence
      << " iterations=" << probe.iterations << " duration_us=" << duration_us(probe) << " threat=" << probe.threat_class
      << " surface=" << probe.surface << " severity=" << probe.severity;
  if (!probe.notes.empty()) {
    out << " note=" << probe.notes;
  }
  out << "\n";

  for (const auto& method : probe.method_results) {
    emit_method_report(method, out);
  }
}

void emit_suite_summary(const std::vector<probe_result>& probes, run_mode mode, std::ostream& out) {
  const size_t total = probes.size();
  const size_t failures = count_matching(probes, has_failure_verdict);
  const size_t detectability_total = count_matching(probes, is_detectability);
  const size_t detectability_pass = count_matching(probes, is_detectability_pass);
  const size_t stability_total = count_matching(probes, is_stability);
  const size_t stability_pass = count_matching(probes, is_stability_pass);

  out << "summary mode=" << mode_name(mode) << " total=" << total << " failures=" << failures
      << " detectability=" << detectability_pass << "/" << detectability_total << " stability=" << stability_pass << "/"
      << stability_total << "\n";
}

} // namespace instraware
