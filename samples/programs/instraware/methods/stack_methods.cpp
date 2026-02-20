#include "methods.hpp"

#include <cstdint>
#include <string>

#include "method_utils.hpp"

namespace instraware::methods {
namespace {

uintptr_t read_sp() {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  uintptr_t sp = 0;
  asm volatile("mov %%rsp, %0" : "=r"(sp));
  return sp;
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
  uintptr_t sp = 0;
  asm volatile("mov %0, sp" : "=r"(sp));
  return sp;
#else
  return 0;
#endif
}

uintptr_t read_fp() {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  uintptr_t fp = 0;
  asm volatile("mov %%rbp, %0" : "=r"(fp));
  return fp;
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
  uintptr_t fp = 0;
  asm volatile("mov %0, x29" : "=r"(fp));
  return fp;
#else
  return 0;
#endif
}

bool sp_alignment_ok(uintptr_t sp) {
  if (sp == 0) {
    return true;
  }
  const uint64_t mod = sp % 16;
  return mod == 0 || mod == 8;
}

INSTRAWARE_NOINLINE bool frame_chain_inner(size_t depth, size_t max_depth, void* expected_prev, bool* checked) {
#if defined(__GNUC__) || defined(__clang__)
  const uintptr_t fp_value = read_fp();
  if (fp_value == 0) {
    if (checked) {
      *checked = false;
    }
    return true;
  }

  void* fp = reinterpret_cast<void*>(fp_value);
  if (expected_prev) {
    void** slot = reinterpret_cast<void**>(fp);
    if (!slot || slot[0] == nullptr) {
      if (checked) {
        *checked = false;
      }
      return true;
    }
    if (slot[0] != expected_prev) {
      return false;
    }
  }

  volatile uintptr_t sink = fp_value;
  if (depth < max_depth) {
    const bool ok = frame_chain_inner(depth + 1, max_depth, fp, checked);
    sink ^= fp_value;
    if (!ok) {
      return false;
    }
  }
  if (sink == 0xDEADBEEFULL) {
    return false;
  }

  if (checked) {
    *checked = true;
  }
  return true;
#else
  (void) depth;
  (void) max_depth;
  (void) expected_prev;
  if (checked) {
    *checked = false;
  }
  return true;
#endif
}

bool frame_chain_ok(size_t depth, bool* checked) {
  if (checked) {
    *checked = false;
  }
#if defined(__GNUC__) || defined(__clang__)
  constexpr size_t depth_limit = 12;
  if (depth == 0 || depth > depth_limit) {
    depth = depth == 0 ? 1 : depth_limit;
  }
  return frame_chain_inner(0, depth, nullptr, checked);
#else
  return true;
#endif
}

INSTRAWARE_NOINLINE void fill_sentinel(volatile uint64_t* data, size_t count, uint64_t seed) {
  for (size_t i = 0; i < count; ++i) {
    data[i] = seed ^ (0x9e3779b97f4a7c15ULL + static_cast<uint64_t>(i) * 0x10001ULL);
  }
}

INSTRAWARE_NOINLINE bool verify_sentinel(volatile uint64_t* data, size_t count, uint64_t seed) {
  for (size_t i = 0; i < count; ++i) {
    const uint64_t expected = seed ^ (0x9e3779b97f4a7c15ULL + static_cast<uint64_t>(i) * 0x10001ULL);
    if (data[i] != expected) {
      return false;
    }
  }
  return true;
}

INSTRAWARE_NOINLINE void probe_frame(
    int depth, int max_depth, int pad_words, uint64_t* sentinel_failures, uint64_t* alignment_failures
) {
  volatile uint64_t pad[128] = {};
  if (pad_words > 128) {
    pad_words = 128;
  }
  for (int i = 0; i < pad_words; ++i) {
    pad[i] = static_cast<uint64_t>(0xA5000000U + static_cast<uint32_t>(i));
  }

  volatile uint64_t sentinel[8];
  const uint64_t seed = 0x13579bdf2468ace0ULL ^ static_cast<uint64_t>(depth);
  fill_sentinel(sentinel, 8, seed);

  const uintptr_t sp = read_sp();
  if (!sp_alignment_ok(sp)) {
    (*alignment_failures)++;
  }

  if (depth < max_depth) {
    probe_frame(depth + 1, max_depth, pad_words, sentinel_failures, alignment_failures);
  }

  if (!verify_sentinel(sentinel, 8, seed)) {
    (*sentinel_failures)++;
  }

  if (pad[0] == 0xFFFFFFFFFFFFFFFFULL) {
    (*alignment_failures)++;
  }
}

struct stack_pass_result {
  uint64_t sentinel_failures = 0;
  uint64_t alignment_failures = 0;
  uint64_t chain_failures = 0;
  uint64_t chain_checks = 0;
};

stack_pass_result run_stack_pass(const probe_context& ctx, uint64_t iterations, int recursion_depth, int pad_words) {
  stack_pass_result pass;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    probe_frame(0, recursion_depth, pad_words, &pass.sentinel_failures, &pass.alignment_failures);

    bool checked = false;
    if (!frame_chain_ok(static_cast<size_t>(recursion_depth), &checked)) {
      pass.chain_failures++;
    }
    if (checked) {
      pass.chain_checks++;
    }
  }

  return pass;
}

uint64_t total_stack_failures(const stack_pass_result& result) {
  return result.sentinel_failures + result.alignment_failures + result.chain_failures;
}

} // namespace

method_result run_stack_abi_detect(const probe_context& ctx) {
  method_result method = make_method("stack.detect_abi", "anomaly_ratio == 0");

  const uint64_t iterations = ctx.iterations == 0 ? 100 : ctx.iterations;
  const stack_pass_result pass = run_stack_pass(ctx, iterations, 4, 8);
  const uint64_t anomalies = total_stack_failures(pass);
  const double ratio = iterations == 0 ? 0.0 : static_cast<double>(anomalies) / static_cast<double>(iterations);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "sentinel=" + std::to_string(pass.sentinel_failures) +
                    ",alignment=" + std::to_string(pass.alignment_failures) +
                    ",chain_failures=" + std::to_string(pass.chain_failures) +
                    ",chain_checks=" + std::to_string(pass.chain_checks) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "abi_stack_integrity_checks";
  return method;
}

method_result run_stack_deep_frame_tamper(const probe_context& ctx) {
  method_result method = make_method("stack.tamper_deep_frame", "deep_frame_pass_has_higher_anomaly_ratio");

  const uint64_t iterations = ctx.iterations == 0 ? 100 : ctx.iterations;
  const stack_pass_result baseline = run_stack_pass(ctx, iterations, 4, 8);
  const stack_pass_result deep = run_stack_pass(ctx, iterations, 10, 64);

  const double baseline_ratio =
      iterations == 0 ? 0.0 : static_cast<double>(total_stack_failures(baseline)) / static_cast<double>(iterations);
  const double deep_ratio =
      iterations == 0 ? 0.0 : static_cast<double>(total_stack_failures(deep)) / static_cast<double>(iterations);
  const bool success = deep_ratio > (baseline_ratio + 0.05);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) + ",deep_ratio=" + std::to_string(deep_ratio);
  method.evidence_notes = "recursion_depth_and_frame_padding_perturbation";
  return method;
}

} // namespace instraware::methods
