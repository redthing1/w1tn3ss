#include "registry.hpp"

#include "../probes/probes.hpp"

namespace instraware {

const std::vector<probe_spec>& qbdi_probe_specs() {
  static const std::vector<probe_spec> specs = {
      {"rai", "control_flow.return_address", "detectability", "control_flow", "high", 100, 1000, 5000, run_rai_probe},
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
      {"norm_df", "cpu.df_normalization", "detectability", "registers", "high", 32, 256, 1024,
       run_df_normalization_probe},
      {"norm_fpu", "cpu.fpu_control_normalization", "detectability", "registers", "high", 32, 256, 1024,
       run_fpu_control_probe},
#endif
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm__) || defined(_M_ARM)
      {"norm_local_monitor", "cpu.local_monitor_emulation", "detectability", "memory", "high", 32, 256, 1024,
       run_local_monitor_probe},
#endif
      {"exec_transfer", "control_flow.exec_transfer_boundary", "detectability", "exec_transfer", "high", 8, 64, 512,
       run_exec_transfer_probe},
      {"transfer_scan", "control_flow.transfer_heuristic_scan", "detectability", "exec_transfer", "high", 8, 64, 512,
       run_transfer_scan_probe},
      {"fault", "fault.signal_pc", "detectability", "control_flow", "high", 8, 64, 512, run_fault_probe},
      {"trap_regs", "cpu.gpr_trap_snapshot", "tamper_resilience", "registers", "high", 8, 64, 512,
       run_trap_register_probe},
      {"stack", "stack.abi_integrity", "tamper_resilience", "stack", "medium", 100, 1000, 5000, run_stack_probe},
      {"smc", "jit.cache_coherence", "tamper_resilience", "memory", "medium", 32, 256, 2048, run_smc_probe},
      {"memory", "memory.access_model_edges", "tamper_resilience", "memory", "high", 64, 512, 4096, run_memory_probe},
      {"signal", "signal.handler_integrity", "tamper_resilience", "signal", "medium", 8, 64, 512, run_signal_probe},
  };
  return specs;
}

} // namespace instraware
