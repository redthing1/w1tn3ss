#include "probe_utils.hpp"

#include "../methods/methods.hpp"

namespace instraware {

probe_result run_df_normalization_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "norm_df", "cpu.df_normalization", "detectability", "registers", "high");

  probes::attach_methods(
      result, ctx, {methods::run_df_normalization_detect, methods::run_df_normalization_noise_tamper}
  );

  if (probes::finalize_if_unsupported(result, ctx, "df_normalization_unsupported_on_platform", 0.6)) {
    return result;
  }

  probes::finalize_detectability_probe(
      result, ctx, probes::first_method_detected(result), "df_normalization_methods_executed", 0.9, 0.7
  );
  return result;
}

probe_result run_fpu_control_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "norm_fpu", "cpu.fpu_control_normalization", "detectability", "registers", "high");

  probes::attach_methods(result, ctx, {methods::run_fpu_control_detect, methods::run_fpu_control_noise_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "fpu_control_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  probes::finalize_detectability_probe(
      result, ctx, probes::first_method_detected(result), "fpu_control_methods_executed", 0.9, 0.7
  );
  return result;
}

probe_result run_local_monitor_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "norm_local_monitor", "cpu.local_monitor_emulation", "detectability", "memory", "high");

  probes::attach_methods(
      result, ctx, {methods::run_local_monitor_detect, methods::run_local_monitor_contention_tamper}
  );

  if (probes::finalize_if_unsupported(result, ctx, "local_monitor_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  probes::finalize_detectability_probe(
      result, ctx, probes::first_method_detected(result), "local_monitor_methods_executed", 0.9, 0.7
  );
  return result;
}

} // namespace instraware
