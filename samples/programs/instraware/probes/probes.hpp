#pragma once

#include "../core/types.hpp"

namespace instraware {

probe_result run_rai_probe(const probe_context& ctx);
probe_result run_fault_probe(const probe_context& ctx);
probe_result run_exec_transfer_probe(const probe_context& ctx);
probe_result run_transfer_scan_probe(const probe_context& ctx);

probe_result run_trap_register_probe(const probe_context& ctx);
probe_result run_stack_probe(const probe_context& ctx);
probe_result run_smc_probe(const probe_context& ctx);
probe_result run_memory_probe(const probe_context& ctx);
probe_result run_signal_probe(const probe_context& ctx);
probe_result run_df_normalization_probe(const probe_context& ctx);
probe_result run_fpu_control_probe(const probe_context& ctx);
probe_result run_local_monitor_probe(const probe_context& ctx);

} // namespace instraware
