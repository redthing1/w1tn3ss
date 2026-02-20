#include "methods.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../core/rng.hpp"
#include "method_utils.hpp"

namespace instraware::methods {
namespace {

INSTRAWARE_NOINLINE void rep_copy_forward(uint8_t* dst, const uint8_t* src, size_t len) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  asm volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(len) : : "memory");
#else
  for (size_t i = 0; i < len; ++i) {
    dst[i] = src[i];
  }
#endif
}

void manual_forward_copy(uint8_t* dst, const uint8_t* src, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    dst[i] = src[i];
  }
}

uint64_t run_copy_pass(const probe_context& ctx, uint64_t iterations, bool alias_mode) {
  xorshift64 rng{ctx.seed ^ (alias_mode ? 0xCAFE9876ULL : 0x66778899ULL)};
  uint64_t anomalies = 0;

  std::vector<uint8_t> actual(4096);
  std::vector<uint8_t> expected(4096);

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    for (size_t j = 0; j < actual.size(); ++j) {
      const uint8_t v = static_cast<uint8_t>(rng.next() & 0xFFULL);
      actual[j] = v;
      expected[j] = v;
    }

    const size_t len = static_cast<size_t>((rng.next() % 512ULL) + 32ULL);
    const size_t base = static_cast<size_t>(rng.next() % 1024ULL);

    size_t src_off = base;
    size_t dst_off = base + 1024;

    if (alias_mode) {
      src_off = static_cast<size_t>(rng.next() % 2048ULL);
      const size_t delta = static_cast<size_t>((rng.next() % 128ULL) + 1ULL);
      dst_off = std::min(src_off + delta, static_cast<size_t>(2048));
    }

    if (src_off + len >= actual.size() || dst_off + len >= actual.size()) {
      continue;
    }

    manual_forward_copy(expected.data() + dst_off, expected.data() + src_off, len);
    rep_copy_forward(actual.data() + dst_off, actual.data() + src_off, len);

    if (std::memcmp(actual.data(), expected.data(), actual.size()) != 0) {
      anomalies++;
    }
  }

  return anomalies;
}

} // namespace

method_result run_memory_rep_detect(const probe_context& ctx) {
  method_result method = make_method("memory.detect_rep_copy", "anomaly_ratio == 0");

  const uint64_t iterations = ctx.iterations == 0 ? 128 : ctx.iterations;
  const uint64_t anomalies = run_copy_pass(ctx, iterations, false);
  const double ratio = iterations == 0 ? 0.0 : static_cast<double>(anomalies) / static_cast<double>(iterations);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "anomalies=" + std::to_string(anomalies) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "rep_movsb_forward_copy_integrity";
  return method;
}

method_result run_memory_alias_tamper(const probe_context& ctx) {
  method_result method = make_method("memory.tamper_alias_overlap", "alias_overlap_increases_anomaly_ratio");

  const uint64_t iterations = ctx.iterations == 0 ? 128 : ctx.iterations;
  const uint64_t baseline = run_copy_pass(ctx, iterations, false);
  const uint64_t alias = run_copy_pass(ctx, iterations, true);

  const double baseline_ratio = iterations == 0 ? 0.0 : static_cast<double>(baseline) / static_cast<double>(iterations);
  const double alias_ratio = iterations == 0 ? 0.0 : static_cast<double>(alias) / static_cast<double>(iterations);
  const bool success = alias_ratio > (baseline_ratio + 0.02);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) + ",alias_ratio=" + std::to_string(alias_ratio);
  method.evidence_notes = "overlap_copy_path_perturbation";
  return method;
}

} // namespace instraware::methods
