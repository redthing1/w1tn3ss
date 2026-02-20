#include "probe_utils.hpp"

#include "../methods/methods.hpp"

namespace instraware {

probe_result run_trap_register_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "trap_regs", "cpu.gpr_trap_snapshot", "tamper_resilience", "registers", "high");

  probes::attach_methods(result, ctx, {methods::run_trap_register_detect, methods::run_trap_register_pressure_tamper});

  if (probes::finalize_if_unsupported(result, ctx, "trap_register_probe_unsupported_on_platform", 0.6)) {
    return result;
  }

  const bool stable = probes::baseline_method_stable(result);
  probes::finalize_stability_probe(result, ctx, stable, "trap_register_methods_executed", 0.9, 0.85);
  return result;
}

probe_result run_stack_probe(const probe_context& ctx) {
  probe_result result = probes::make_probe(ctx, "stack", "stack.abi_integrity", "tamper_resilience", "stack", "medium");

  probes::attach_methods(result, ctx, {methods::run_stack_abi_detect, methods::run_stack_deep_frame_tamper});

  const bool stable = probes::baseline_method_stable(result);
  probes::finalize_stability_probe(result, ctx, stable, "stack_methods_executed", 0.9, 0.8);
  return result;
}

probe_result run_smc_probe(const probe_context& ctx) {
  probe_result result = probes::make_probe(ctx, "smc", "jit.cache_coherence", "tamper_resilience", "memory", "medium");

  probes::attach_methods(result, ctx, {methods::run_smc_coherence_detect, methods::run_smc_thrash_tamper});

  const bool stable = probes::baseline_method_stable(result);
  probes::finalize_stability_probe(result, ctx, stable, "smc_methods_executed", 0.85, 0.75);
  return result;
}

probe_result run_memory_probe(const probe_context& ctx) {
  probe_result result =
      probes::make_probe(ctx, "memory", "memory.access_model_edges", "tamper_resilience", "memory", "high");

  probes::attach_methods(result, ctx, {methods::run_memory_rep_detect, methods::run_memory_alias_tamper});

  const bool stable = probes::baseline_method_stable(result);
  probes::finalize_stability_probe(result, ctx, stable, "memory_methods_executed", 0.85, 0.75);
  return result;
}

} // namespace instraware
