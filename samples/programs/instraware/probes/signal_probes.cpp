#include "probe_utils.hpp"

#include "../methods/methods.hpp"

namespace instraware {

probe_result run_fault_probe(const probe_context& ctx) {
  probe_result result = probes::make_probe(ctx, "fault", "fault.signal_pc", "detectability", "control_flow", "high");

  probes::attach_methods(result, ctx, {methods::run_fault_pc_detect, methods::run_fault_handler_churn_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "fault_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  probes::finalize_detectability_probe(
      result, ctx, probes::first_method_detected(result), "fault_methods_executed", 0.9, 0.75
  );
  return result;
}

probe_result run_signal_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "signal", "signal.handler_integrity", "tamper_resilience", "signal", "medium");

  probes::attach_methods(result, ctx, {methods::run_signal_handler_detect, methods::run_signal_handler_churn_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "signal_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  const bool stable = probes::baseline_method_stable(result);
  probes::finalize_stability_probe(result, ctx, stable, "signal_methods_executed", 0.85, 0.8);
  return result;
}

} // namespace instraware
