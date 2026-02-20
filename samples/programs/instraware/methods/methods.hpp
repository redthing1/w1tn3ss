#pragma once

#include "../core/types.hpp"

namespace instraware::methods {

method_result run_rai_detect(const probe_context& ctx);
method_result run_rai_stack_noise_tamper(const probe_context& ctx);

method_result run_fault_pc_detect(const probe_context& ctx);
method_result run_fault_handler_churn_tamper(const probe_context& ctx);

method_result run_trap_register_detect(const probe_context& ctx);
method_result run_trap_register_pressure_tamper(const probe_context& ctx);

method_result run_exec_transfer_detect(const probe_context& ctx);
method_result run_exec_transfer_scan_depth_tamper(const probe_context& ctx);

method_result run_stack_abi_detect(const probe_context& ctx);
method_result run_stack_deep_frame_tamper(const probe_context& ctx);

method_result run_smc_coherence_detect(const probe_context& ctx);
method_result run_smc_thrash_tamper(const probe_context& ctx);

method_result run_memory_rep_detect(const probe_context& ctx);
method_result run_memory_alias_tamper(const probe_context& ctx);

method_result run_signal_handler_detect(const probe_context& ctx);
method_result run_signal_handler_churn_tamper(const probe_context& ctx);

method_result run_df_normalization_detect(const probe_context& ctx);
method_result run_df_normalization_noise_tamper(const probe_context& ctx);

method_result run_fpu_control_detect(const probe_context& ctx);
method_result run_fpu_control_noise_tamper(const probe_context& ctx);

method_result run_local_monitor_detect(const probe_context& ctx);
method_result run_local_monitor_contention_tamper(const probe_context& ctx);

} // namespace instraware::methods
