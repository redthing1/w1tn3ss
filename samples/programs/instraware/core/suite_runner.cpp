#include "suite_runner.hpp"

#include <string_view>
#include <vector>

#include "registry.hpp"
#include "reporter_text.hpp"
#include "runtime.hpp"
#include "verdict.hpp"

namespace instraware {
namespace {

constexpr uint64_t fnv_offset_basis = 14695981039346656037ULL;
constexpr uint64_t fnv_prime = 1099511628211ULL;

uint64_t hash_probe_id(std::string_view text) {
  uint64_t hash = fnv_offset_basis;
  for (char ch : text) {
    hash ^= static_cast<uint8_t>(ch);
    hash *= fnv_prime;
  }
  return hash;
}

uint64_t mix_seed(uint64_t suite_seed, const std::string& probe_id) { return suite_seed ^ hash_probe_id(probe_id); }

probe_context make_probe_context(const suite_options& options, const probe_spec& spec) {
  probe_context ctx;
  ctx.mode = options.mode;
  ctx.seed = mix_seed(options.seed, spec.id);
  ctx.iterations = options.iterations == 0 ? profile_iterations(spec, options.profile) : options.iterations;
  ctx.deadline_ns = options.timeout_ms == 0 ? 0 : (now_ns() + options.timeout_ms * 1000000ULL);
  return ctx;
}

void apply_probe_context(probe_result& result, const probe_context& ctx) {
  if (result.seed == 0) {
    result.seed = ctx.seed;
  }
  if (result.iterations == 0) {
    result.iterations = ctx.iterations;
  }
}

probe_result make_no_probe_selected_result(run_mode mode) {
  probe_result result;
  result.probe_id = "suite";
  result.platform = platform_name();
  result.arch = arch_name();
  result.artifact_class = "meta";
  result.threat_class = "meta";
  result.surface = "meta";
  result.mode = mode_name(mode);
  result.verdict = "error";
  result.severity = "high";
  result.notes = "no probes matched filter";
  return result;
}

} // namespace

void print_probe_list(std::ostream& out) {
  out << "available instraware probes:\n";
  for (const auto& spec : qbdi_probe_specs()) {
    out << "  " << spec.id << " [artifact=" << spec.artifact_class << ", threat=" << spec.threat_class
        << ", surface=" << spec.surface << ", severity=" << spec.severity << "]\n";
  }
}

int run_suite(const suite_options& options, std::ostream& out) {
  bool had_failure = false;
  bool executed_any = false;
  std::vector<probe_result> emitted{};
  emitted.reserve(qbdi_probe_specs().size());

  for (const auto& spec : qbdi_probe_specs()) {
    if (!is_selected(options.probe_filters, spec.id) || !spec.run) {
      continue;
    }

    executed_any = true;

    const probe_context ctx = make_probe_context(options, spec);
    const uint64_t start_ns = now_ns();
    probe_result result = spec.run(ctx);
    result.duration_ns = now_ns() - start_ns;

    apply_probe_context(result, ctx);
    emit_probe_report(result, out);
    emitted.push_back(result);

    if (has_failure_verdict(result)) {
      had_failure = true;
    }
  }

  if (!executed_any) {
    const probe_result result = make_no_probe_selected_result(options.mode);
    emit_probe_report(result, out);
    emitted.push_back(result);
    had_failure = true;
  }

  emit_suite_summary(emitted, options.mode, out);
  return had_failure ? 1 : 0;
}

} // namespace instraware
