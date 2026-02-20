#include "methods.hpp"

#include <cstdint>
#include <cstring>
#include <string>

#include "../core/rng.hpp"
#include "method_utils.hpp"
#include "../platform/jit_page_ops.hpp"

namespace instraware::methods {
namespace {

bool write_return_constant(platform::jit_page_region* region, uint32_t value) {
  if (!region || !region->data) {
    return false;
  }

#if defined(__x86_64__) || defined(_M_X64)
  if (region->size < 6) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  region->data[0] = 0xB8;
  std::memcpy(region->data + 1, &value, sizeof(value));
  region->data[5] = 0xC3;
  return platform::set_jit_page_executable(region);
#elif defined(__aarch64__) || defined(_M_ARM64)
  if (region->size < 8) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  const uint32_t mov = 0x52800000U | ((value & 0xFFFFU) << 5);
  region->data[0] = static_cast<uint8_t>(mov & 0xFF);
  region->data[1] = static_cast<uint8_t>((mov >> 8) & 0xFF);
  region->data[2] = static_cast<uint8_t>((mov >> 16) & 0xFF);
  region->data[3] = static_cast<uint8_t>((mov >> 24) & 0xFF);
  region->data[4] = 0xC0;
  region->data[5] = 0x03;
  region->data[6] = 0x5F;
  region->data[7] = 0xD6;
  return platform::set_jit_page_executable(region);
#else
  (void) value;
  return false;
#endif
}

using smc_fn_t = uint32_t (*)();

uint64_t run_smc_pass(const probe_context& ctx, uint64_t iterations, bool thrash_mode) {
  platform::jit_page_region region;
  if (!platform::alloc_jit_page_region(&region, 64)) {
    return iterations;
  }

  auto fn = reinterpret_cast<smc_fn_t>(region.data);
  uint64_t anomalies = 0;
  xorshift64 rng{ctx.seed ^ (thrash_mode ? 0xABCD1234ULL : 0x1234ABCDULL)};

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    if (!thrash_mode) {
      if (!write_return_constant(&region, 1)) {
        anomalies++;
        continue;
      }
      const uint32_t first = fn();

      if (!write_return_constant(&region, 2)) {
        anomalies++;
        continue;
      }
      const uint32_t second = fn();
      if (first != 1 || second != 2) {
        anomalies++;
      }
      continue;
    }

    const uint32_t v1 = static_cast<uint32_t>((rng.next() % 32760ULL) + 3ULL);
    const uint32_t v2 = static_cast<uint32_t>((rng.next() % 32760ULL) + 3ULL);
    const uint32_t v3 = static_cast<uint32_t>((rng.next() % 32760ULL) + 3ULL);

    if (!write_return_constant(&region, v1) || fn() != v1) {
      anomalies++;
    }
    if (!write_return_constant(&region, v2) || fn() != v2) {
      anomalies++;
    }
    if (!write_return_constant(&region, v3) || fn() != v3) {
      anomalies++;
    }
  }

  platform::free_jit_page_region(&region);
  return anomalies;
}

} // namespace

method_result run_smc_coherence_detect(const probe_context& ctx) {
  method_result method = make_method("smc.detect_coherence", "anomaly_ratio == 0");

  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  const uint64_t anomalies = run_smc_pass(ctx, iterations, false);
  const double ratio = iterations == 0 ? 0.0 : static_cast<double>(anomalies) / static_cast<double>(iterations);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "anomalies=" + std::to_string(anomalies) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "jit_write_execute_rewrite_coherence";
  return method;
}

method_result run_smc_thrash_tamper(const probe_context& ctx) {
  method_result method = make_method("smc.tamper_thrash", "thrash_pass_has_higher_anomaly_ratio");

  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  const uint64_t baseline = run_smc_pass(ctx, iterations, false);
  const uint64_t thrash = run_smc_pass(ctx, iterations, true);

  const double baseline_ratio = iterations == 0 ? 0.0 : static_cast<double>(baseline) / static_cast<double>(iterations);
  const double thrash_ratio = iterations == 0 ? 0.0 : static_cast<double>(thrash) / static_cast<double>(iterations);
  const bool success = thrash_ratio > (baseline_ratio + 0.02);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed =
      "baseline_ratio=" + std::to_string(baseline_ratio) + ",thrash_ratio=" + std::to_string(thrash_ratio);
  method.evidence_notes = "high_frequency_jit_rewrite_pressure";
  return method;
}

} // namespace instraware::methods
