#include "methods.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "../core/rng.hpp"
#include "method_utils.hpp"
#include "../platform/jit_page_ops.hpp"
#include "../platform/stack_introspection.hpp"

namespace instraware::methods {
namespace {

using rai_fn_t = void (*)(uintptr_t*);

bool write_rai_stub(platform::jit_page_region* region) {
#if defined(__x86_64__) || defined(_M_X64)
  static constexpr uint8_t code[] = {0x48, 0x8B, 0x04, 0x24, 0x48, 0x89, 0x07, 0xC3};
  if (!region || !region->data || region->size < sizeof(code)) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  std::memcpy(region->data, code, sizeof(code));
  return platform::set_jit_page_executable(region);
#elif defined(__aarch64__) || defined(_M_ARM64)
  static constexpr uint8_t code[] = {0x1E, 0x00, 0x00, 0xF9, 0xC0, 0x03, 0x5F, 0xD6};
  if (!region || !region->data || region->size < sizeof(code)) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  std::memcpy(region->data, code, sizeof(code));
  return platform::set_jit_page_executable(region);
#else
  (void) region;
  return false;
#endif
}

#if defined(__GNUC__) || defined(__clang__)
INSTRAWARE_NOINLINE bool run_rai_once(rai_fn_t fn, size_t pad_words, bool* mismatch) {
  if (!fn || !mismatch) {
    return false;
  }
  volatile uintptr_t padding[64] = {};
  if (pad_words > 64) {
    pad_words = 64;
  }
  for (size_t i = 0; i < pad_words; ++i) {
    padding[i] = 0x5A5A0000ULL + static_cast<uintptr_t>(i);
  }

  uintptr_t observed = 0;
  const uintptr_t expected = reinterpret_cast<uintptr_t>(&&after_call);
  fn(&observed);
after_call:
  *mismatch = (observed != expected);
  if (padding[0] == 0xFFFFFFFFFFFFFFFFULL) {
    return false;
  }
  return true;
}
#endif

struct transfer_sampling {
  uint64_t callbacks = 0;
  uint64_t stack_slot_capture_failures = 0;
  uint64_t depth_capture_failures = 0;
  uint64_t depth_total = 0;
  uint64_t depth_samples = 0;
  std::array<uintptr_t, 256> slot0_values{};
  size_t slot0_count = 0;
};

thread_local transfer_sampling* g_transfer_sampling = nullptr;

void record_transfer_sample(transfer_sampling& state) {
  uintptr_t slots[4] = {};
  if (platform::capture_stack_slots(slots, 4)) {
    bool seen = false;
    for (size_t i = 0; i < state.slot0_count; ++i) {
      if (state.slot0_values[i] == slots[0]) {
        seen = true;
        break;
      }
    }
    if (!seen && state.slot0_count < state.slot0_values.size()) {
      state.slot0_values[state.slot0_count++] = slots[0];
    }
  } else {
    state.stack_slot_capture_failures++;
  }

  size_t depth = 0;
  if (platform::capture_backtrace_depth(&depth, 64)) {
    state.depth_total += static_cast<uint64_t>(depth);
    state.depth_samples++;
  } else {
    state.depth_capture_failures++;
  }
}

int transfer_qsort_compare(const void* lhs, const void* rhs) {
  if (g_transfer_sampling) {
    record_transfer_sample(*g_transfer_sampling);
    g_transfer_sampling->callbacks++;
  }

  const int a = *static_cast<const int*>(lhs);
  const int b = *static_cast<const int*>(rhs);
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

INSTRAWARE_NOINLINE void run_qsort_with_depth(std::vector<int>& values, int depth) {
  if (depth > 0) {
    volatile uint64_t noise[16] = {};
    noise[0] = static_cast<uint64_t>(depth);
    run_qsort_with_depth(values, depth - 1);
    if (noise[0] == 0xDEADBEEF) {
      values[0] = 0;
    }
    return;
  }
  std::qsort(values.data(), values.size(), sizeof(int), transfer_qsort_compare);
}

double sampling_avg_depth(const transfer_sampling& state) {
  if (state.depth_samples == 0) {
    return 0.0;
  }
  return static_cast<double>(state.depth_total) / static_cast<double>(state.depth_samples);
}

transfer_sampling run_transfer_sampling_pass(const probe_context& ctx, uint64_t iterations, int recursion_depth) {
  xorshift64 rng{ctx.seed ^ (0xBADC0FFEEULL + static_cast<uint64_t>(recursion_depth) * 17ULL)};
  std::vector<int> values(256);
  transfer_sampling state;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }
    for (auto& value : values) {
      value = static_cast<int>(rng.next() & 0x7fffffffULL);
    }
    g_transfer_sampling = &state;
    run_qsort_with_depth(values, recursion_depth);
    g_transfer_sampling = nullptr;
  }
  return state;
}

} // namespace

method_result run_rai_detect(const probe_context& ctx) {
  method_result method =
      make_method("rai.detect", ctx.mode == run_mode::instrumented ? "mismatch_ratio > 0" : "mismatch_ratio == 0");

#if defined(__GNUC__) || defined(__clang__)
  platform::jit_page_region region;
  if (!platform::alloc_jit_page_region(&region, 64) || !write_rai_stub(&region)) {
    method.observed = "jit_page_setup_failed";
    method.evidence_notes = "probe_blocked";
    method.anomalies = 0;
    return method;
  }

  const auto fn = reinterpret_cast<rai_fn_t>(region.data);
  const uint64_t iterations = ctx.iterations == 0 ? 100 : ctx.iterations;
  uint64_t mismatches = 0;
  uint64_t executed = 0;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }
    bool mismatch = false;
    if (!run_rai_once(fn, 0, &mismatch)) {
      break;
    }
    if (mismatch) {
      mismatches++;
    }
    executed++;
  }

  platform::free_jit_page_region(&region);

  const double ratio = executed == 0 ? 0.0 : static_cast<double>(mismatches) / static_cast<double>(executed);
  method.observed = "mismatches=" + std::to_string(mismatches) + ",ratio=" + std::to_string(ratio);
  method.detected = mismatches > 0;
  method.anomalies = mismatches;
  method.evidence_notes = "return_address_observed_vs_callsite_label";
#else
  mark_unsupported(method, "unsupported_compiler", "labels_as_values_required", false);
#endif

  return method;
}

method_result run_rai_stack_noise_tamper(const probe_context& ctx) {
  method_result method = make_method("rai.tamper_stack_noise", "perturbed_mismatch_ratio > baseline_ratio");

#if defined(__GNUC__) || defined(__clang__)
  platform::jit_page_region region;
  if (!platform::alloc_jit_page_region(&region, 64) || !write_rai_stub(&region)) {
    method.observed = "jit_page_setup_failed";
    method.evidence_notes = "tamper_blocked";
    method.tamper = tamper_state::blocked;
    return method;
  }

  const auto fn = reinterpret_cast<rai_fn_t>(region.data);
  const uint64_t iterations = ctx.iterations == 0 ? 100 : ctx.iterations;
  uint64_t baseline_mismatch = 0;
  uint64_t perturbed_mismatch = 0;
  uint64_t executed = 0;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    bool baseline = false;
    bool perturbed = false;
    if (!run_rai_once(fn, 0, &baseline)) {
      break;
    }
    if (!run_rai_once(fn, 48, &perturbed)) {
      break;
    }

    baseline_mismatch += baseline ? 1ULL : 0ULL;
    perturbed_mismatch += perturbed ? 1ULL : 0ULL;
    executed++;
  }

  platform::free_jit_page_region(&region);

  const double baseline_ratio =
      executed == 0 ? 0.0 : static_cast<double>(baseline_mismatch) / static_cast<double>(executed);
  const double perturbed_ratio =
      executed == 0 ? 0.0 : static_cast<double>(perturbed_mismatch) / static_cast<double>(executed);

  const bool success = perturbed_ratio > (baseline_ratio + 0.02);
  finalize_tamper_state(method, ctx, success);
  method.observed =
      "baseline_ratio=" + std::to_string(baseline_ratio) + ",perturbed_ratio=" + std::to_string(perturbed_ratio);
  method.evidence_notes = "stack_shape_perturbation";
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
#else
  mark_unsupported(method, "unsupported_compiler", "labels_as_values_required", true);
#endif

  return method;
}

method_result run_exec_transfer_detect(const probe_context& ctx) {
  method_result method = make_method(
      "exec_transfer.detect",
      ctx.mode == run_mode::instrumented ? "avg_callback_depth_collapses_under_transfer" : "avg_callback_depth_stable"
  );

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const transfer_sampling state = run_transfer_sampling_pass(ctx, iterations, 0);
  const double avg_depth = sampling_avg_depth(state);

  const bool signature = avg_depth < 12.0;
  method.detected = signature;
  method.anomalies = signature ? 1 : 0;
  method.observed = "slot0_unique=" + std::to_string(state.slot0_count) + ",avg_depth=" + std::to_string(avg_depth) +
                    ",callbacks=" + std::to_string(state.callbacks);
  method.evidence_notes = "callback_stack_signature_sampling";

  return method;
}

method_result run_exec_transfer_scan_depth_tamper(const probe_context& ctx) {
  method_result method =
      make_method("exec_transfer.tamper_scan_depth", "deep_stack_perturbation_effect_collapses_under_transfer");

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const transfer_sampling shallow = run_transfer_sampling_pass(ctx, iterations, 0);
  const transfer_sampling deep = run_transfer_sampling_pass(ctx, iterations, 24);

  const double shallow_depth = sampling_avg_depth(shallow);
  const double deep_depth = sampling_avg_depth(deep);
  const bool success = deep.slot0_count == shallow.slot0_count && deep_depth <= (shallow_depth + 2.0);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "shallow_slot0_unique=" + std::to_string(shallow.slot0_count) +
                    ",deep_slot0_unique=" + std::to_string(deep.slot0_count) +
                    ",shallow_avg_depth=" + std::to_string(shallow_depth) +
                    ",deep_avg_depth=" + std::to_string(deep_depth);
  method.evidence_notes = "transfer_eligibility_depth_perturbation_response";

  return method;
}

} // namespace instraware::methods
