#include "probe_utils.hpp"

#include "../methods/methods.hpp"

namespace instraware {

probe_result run_rai_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "rai", "control_flow.return_address", "detectability", "control_flow", "high");

  probes::attach_methods(result, ctx, {methods::run_rai_detect, methods::run_rai_stack_noise_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "rai_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  probes::finalize_detectability_probe(
      result, ctx, probes::first_method_detected(result), "rai_methods_executed", 0.95, 0.8
  );
  return result;
}

probe_result run_exec_transfer_probe(const probe_context& ctx) {
  probe_result result = probes::make_probe(
      ctx, "exec_transfer", "control_flow.exec_transfer_boundary", "detectability", "exec_transfer", "high"
  );

  probes::attach_methods(
      result, ctx, {methods::run_exec_transfer_detect, methods::run_exec_transfer_scan_depth_tamper}
  );

  if (probes::finalize_if_unsupported(result, ctx, "exec_transfer_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  const bool detected = probes::first_method_detected(result) || probes::any_tamper_succeeded(result);
  probes::finalize_detectability_probe(result, ctx, detected, "exec_transfer_methods_executed", 0.75, 0.6);
  return result;
}

probe_result run_transfer_scan_probe(const probe_context& ctx) {
  probe_result result = probes::make_probe(
      ctx, "transfer_scan", "control_flow.transfer_heuristic_scan", "detectability", "exec_transfer", "high"
  );

  probes::attach_methods(result, ctx, {methods::run_exec_transfer_scan_depth_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "transfer_scan_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  const bool detected = probes::any_tamper_succeeded(result);
  probes::finalize_detectability_probe(result, ctx, detected, "transfer_scan_tamper_method_executed", 0.7, 0.55);
  return result;
}

} // namespace instraware
