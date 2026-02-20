#pragma once

#include <initializer_list>

#include "../core/types.hpp"

namespace instraware::probes {

using method_run_fn = method_result (*)(const probe_context&);

probe_result make_probe(
    const probe_context& ctx, const char* id, const char* artifact_class, const char* threat_class, const char* surface,
    const char* severity
);

void attach_method(probe_result& result, const method_result& method);
void attach_methods(probe_result& result, const probe_context& ctx, std::initializer_list<method_run_fn> methods);
uint64_t total_method_anomalies(const probe_result& result);
bool any_tamper_succeeded(const probe_result& result);
bool first_method_detected(const probe_result& result);
bool first_method_unsupported(const probe_result& result);
bool baseline_method_stable(const probe_result& result);
void finalize_detectability_probe(
    probe_result& result, const probe_context& ctx, bool detected, const char* notes, double confidence_if_evidence,
    double confidence_if_none
);
void finalize_stability_probe(
    probe_result& result, const probe_context& ctx, bool stable, const char* notes, double confidence_if_stable,
    double confidence_if_unstable
);
void finalize_unsupported_probe(probe_result& result, const probe_context& ctx, const char* notes, double confidence);
bool finalize_if_unsupported(probe_result& result, const probe_context& ctx, const char* notes, double confidence);

} // namespace instraware::probes
