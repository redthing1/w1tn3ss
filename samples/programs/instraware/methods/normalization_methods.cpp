#include "methods.hpp"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>

#if !defined(_WIN32)
#include <pthread.h>
#endif
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <immintrin.h>
#include <intrin.h>
#pragma intrinsic(__readeflags)
#pragma intrinsic(__writeeflags)
#endif

#include "../platform/signal_context.hpp"
#include "../platform/jit_page_ops.hpp"
#include "method_utils.hpp"

namespace instraware::methods {
namespace {

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
constexpr uint64_t k_df_bit = 1ULL << 10;

std::atomic<int> g_async_mode{0};
std::atomic<int> g_async_guard{0};
std::atomic<uint64_t> g_async_samples{0};
std::atomic<uint64_t> g_async_mismatches{0};
std::atomic<uint32_t> g_expected_mxcsr{0};
volatile uint64_t g_transition_sink = 0;

INSTRAWARE_NOINLINE uint64_t transition_mix_step(uint64_t value, uint64_t seed) {
  value ^= seed + 0x9e3779b97f4a7c15ULL + (value << 6) + (value >> 2);
  value *= 0x2545f4914f6cdd1dULL;
  return value;
}

INSTRAWARE_NOINLINE void transition_workload(uint64_t rounds) {
  uint64_t local = g_transition_sink ^ 0x123456789abcdef0ULL;
  for (uint64_t i = 0; i < rounds; ++i) {
    local = transition_mix_step(local, i + 1);
  }
  g_transition_sink = local;
}

INSTRAWARE_NOINLINE uint64_t read_rflags() {
#if defined(_MSC_VER) && defined(_M_X64)
  return static_cast<uint64_t>(__readeflags());
#elif defined(__GNUC__) || defined(__clang__)
  uint64_t value = 0;
  asm volatile("pushfq; pop %0" : "=r"(value));
  return value;
#else
  return 0;
#endif
}

INSTRAWARE_NOINLINE void set_df_bit() {
#if defined(_MSC_VER) && defined(_M_X64)
  const auto flags = static_cast<unsigned __int64>(read_rflags());
  __writeeflags(flags | k_df_bit);
#elif defined(__GNUC__) || defined(__clang__)
  asm volatile("std" ::: "cc");
#endif
}

INSTRAWARE_NOINLINE void clear_df_bit() {
#if defined(_MSC_VER) && defined(_M_X64)
  const auto flags = static_cast<unsigned __int64>(read_rflags());
  __writeeflags(flags & ~k_df_bit);
#elif defined(__GNUC__) || defined(__clang__)
  asm volatile("cld" ::: "cc");
#endif
}

uint32_t read_mxcsr() {
#if defined(_MSC_VER) && defined(_M_X64)
  return static_cast<uint32_t>(_mm_getcsr());
#else
  alignas(16) uint32_t value = 0;
  asm volatile("stmxcsr %0" : "=m"(value));
  return value;
#endif
}

void write_mxcsr(uint32_t value) {
#if defined(_MSC_VER) && defined(_M_X64)
  _mm_setcsr(value);
#else
  alignas(16) uint32_t local = value;
  asm volatile("ldmxcsr %0" : : "m"(local));
#endif
}

uint16_t read_x87_cw() {
#if defined(__GNUC__) || defined(__clang__)
  uint16_t value = 0;
  asm volatile("fnstcw %0" : "=m"(value));
  return value;
#else
  return 0;
#endif
}

void write_x87_cw(uint16_t value) {
#if defined(__GNUC__) || defined(__clang__)
  uint16_t local = value;
  asm volatile("fldcw %0" : : "m"(local));
#else
  (void) value;
#endif
}

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
void normalization_signal_handler(int, siginfo_t*, void* context_ptr) {
  if (g_async_guard.load(std::memory_order_relaxed) == 0) {
    return;
  }

  const int mode = g_async_mode.load(std::memory_order_relaxed);
  if (mode == 1) {
    const uint64_t flags = platform::extract_flags(context_ptr);
    if (flags == 0) {
      return;
    }
    g_async_samples.fetch_add(1, std::memory_order_relaxed);
    if ((flags & k_df_bit) == 0) {
      g_async_mismatches.fetch_add(1, std::memory_order_relaxed);
    }
    return;
  }

  if (mode == 2) {
    const uint32_t observed_mxcsr = read_mxcsr();
    const uint32_t expected_mxcsr = g_expected_mxcsr.load(std::memory_order_relaxed);

    g_async_samples.fetch_add(1, std::memory_order_relaxed);
    if (observed_mxcsr != expected_mxcsr) {
      g_async_mismatches.fetch_add(1, std::memory_order_relaxed);
    }
  }
}
#endif

struct async_pass_result {
  uint64_t windows = 0;
  uint64_t samples = 0;
  uint64_t mismatches = 0;
};

struct direct_pass_result {
  uint64_t checks = 0;
  uint64_t mismatches = 0;
};

struct transfer_pass_result {
  uint64_t checks = 0;
  uint64_t mismatches = 0;
};

using capture_flags_fn_t = void (*)(uint64_t*);
using capture_fpu_fn_t = void (*)(void*);

struct observed_fpu_state {
  uint32_t mxcsr = 0;
  uint16_t x87_cw = 0;
  uint16_t pad = 0;
};

bool write_flags_capture_stub(platform::jit_page_region* region) {
  if (!region || !region->data) {
    return false;
  }

#if defined(_WIN32)
  static constexpr uint8_t code[] = {
      0x9C,             // pushfq
      0x58,             // pop rax
      0x48, 0x89, 0x01, // mov [rcx], rax
      0xC3,             // ret
  };
#else
  static constexpr uint8_t code[] = {
      0x9C,             // pushfq
      0x58,             // pop rax
      0x48, 0x89, 0x07, // mov [rdi], rax
      0xC3,             // ret
  };
#endif

  if (region->size < sizeof(code)) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  std::memcpy(region->data, code, sizeof(code));
  return platform::set_jit_page_executable(region);
}

bool write_fpu_capture_stub(platform::jit_page_region* region) {
  if (!region || !region->data) {
    return false;
  }

#if defined(_WIN32)
  static constexpr uint8_t code[] = {
      0x0F, 0xAE, 0x19,       // stmxcsr [rcx]
      0x66, 0xD9, 0x59, 0x04, // fnstcw [rcx+4]
      0xC3,                   // ret
  };
#else
  static constexpr uint8_t code[] = {
      0x0F, 0xAE, 0x1F,       // stmxcsr [rdi]
      0x66, 0xD9, 0x5F, 0x04, // fnstcw [rdi+4]
      0xC3,                   // ret
  };
#endif

  if (region->size < sizeof(code)) {
    return false;
  }
  if (!platform::set_jit_page_writable(region)) {
    return false;
  }
  std::memcpy(region->data, code, sizeof(code));
  return platform::set_jit_page_executable(region);
}

transfer_pass_result run_df_transfer_pass(const probe_context& ctx, uint64_t iterations) {
  transfer_pass_result pass;
  platform::jit_page_region region;
  if (!platform::alloc_jit_page_region(&region, 64) || !write_flags_capture_stub(&region)) {
    return pass;
  }

  const auto fn = reinterpret_cast<capture_flags_fn_t>(region.data);
  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }
    uint64_t observed_flags = 0;
    set_df_bit();
    fn(&observed_flags);
    clear_df_bit();

    pass.checks++;
    if ((observed_flags & k_df_bit) == 0) {
      pass.mismatches++;
    }
  }

  clear_df_bit();
  platform::free_jit_page_region(&region);
  return pass;
}

transfer_pass_result run_fpu_transfer_pass(const probe_context& ctx, uint64_t iterations) {
  transfer_pass_result pass;
  platform::jit_page_region region;
  if (!platform::alloc_jit_page_region(&region, 64) || !write_fpu_capture_stub(&region)) {
    return pass;
  }

  const auto fn = reinterpret_cast<capture_fpu_fn_t>(region.data);
  const uint32_t original_mxcsr = read_mxcsr();
  const uint16_t original_x87_cw = read_x87_cw();

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    const uint32_t expected_mxcsr = (i & 1U) == 0U ? 0x1F80U : 0x3F80U;
    const uint16_t expected_x87_cw = (i & 1U) == 0U ? 0x037FU : 0x077FU;
    write_mxcsr(expected_mxcsr);
    write_x87_cw(expected_x87_cw);

    observed_fpu_state observed{};
    fn(&observed);

    pass.checks++;
    if (observed.mxcsr != expected_mxcsr) {
      pass.mismatches++;
    }
  }

  write_mxcsr(original_mxcsr);
  write_x87_cw(original_x87_cw);
  platform::free_jit_page_region(&region);
  return pass;
}

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
bool install_normalization_handler(struct sigaction* old_action) {
  if (old_action == nullptr) {
    return false;
  }
  struct sigaction sa{};
  sa.sa_sigaction = normalization_signal_handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  return sigaction(SIGUSR1, &sa, old_action) == 0;
}

void restore_normalization_handler(const struct sigaction* old_action) {
  if (old_action != nullptr) {
    sigaction(SIGUSR1, old_action, nullptr);
  }
}
#endif

async_pass_result run_df_async_pass(const probe_context& ctx, uint64_t iterations, uint64_t rounds_per_window) {
  async_pass_result result;

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  struct sigaction old_action{};
  if (!install_normalization_handler(&old_action)) {
    return result;
  }

  g_async_mode.store(1, std::memory_order_relaxed);
  g_async_guard.store(0, std::memory_order_relaxed);
  g_async_samples.store(0, std::memory_order_relaxed);
  g_async_mismatches.store(0, std::memory_order_relaxed);

  std::atomic<bool> stop_sender{false};
  const pthread_t target_thread = pthread_self();
  std::thread sender([&stop_sender, target_thread]() {
    while (!stop_sender.load(std::memory_order_relaxed)) {
      pthread_kill(target_thread, SIGUSR1);
      std::this_thread::yield();
    }
  });

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }
    set_df_bit();
    g_async_guard.store(1, std::memory_order_relaxed);
    transition_workload(rounds_per_window);
    g_async_guard.store(0, std::memory_order_relaxed);
    clear_df_bit();
    result.windows++;
  }

  clear_df_bit();
  stop_sender.store(true, std::memory_order_relaxed);
  sender.join();

  result.samples = g_async_samples.load(std::memory_order_relaxed);
  result.mismatches = g_async_mismatches.load(std::memory_order_relaxed);

  g_async_mode.store(0, std::memory_order_relaxed);
  restore_normalization_handler(&old_action);
#else
  (void) ctx;
  (void) iterations;
  (void) rounds_per_window;
#endif
  return result;
}

direct_pass_result run_df_direct_pass(const probe_context& ctx, uint64_t iterations, uint64_t rounds_per_window) {
  direct_pass_result result;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    set_df_bit();
    transition_workload(rounds_per_window);
    const uint64_t observed_flags = read_rflags();
    clear_df_bit();

    result.checks++;
    if ((observed_flags & k_df_bit) == 0) {
      result.mismatches++;
    }
  }

  clear_df_bit();
  return result;
}

async_pass_result run_fpu_async_pass(const probe_context& ctx, uint64_t iterations, uint64_t rounds_per_window) {
  async_pass_result result;

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  struct sigaction old_action{};
  if (!install_normalization_handler(&old_action)) {
    return result;
  }

  const uint32_t original_mxcsr = read_mxcsr();
  const uint16_t original_x87_cw = read_x87_cw();

  g_async_mode.store(2, std::memory_order_relaxed);
  g_async_guard.store(0, std::memory_order_relaxed);
  g_async_samples.store(0, std::memory_order_relaxed);
  g_async_mismatches.store(0, std::memory_order_relaxed);

  std::atomic<bool> stop_sender{false};
  const pthread_t target_thread = pthread_self();
  std::thread sender([&stop_sender, target_thread]() {
    while (!stop_sender.load(std::memory_order_relaxed)) {
      pthread_kill(target_thread, SIGUSR1);
      std::this_thread::yield();
    }
  });

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    const uint32_t expected_mxcsr = (i & 1U) == 0U ? 0x1F80U : 0x3F80U;
    const uint16_t expected_x87_cw = (i & 1U) == 0U ? 0x037FU : 0x077FU;

    write_mxcsr(expected_mxcsr);
    write_x87_cw(expected_x87_cw);
    g_expected_mxcsr.store(expected_mxcsr, std::memory_order_relaxed);

    g_async_guard.store(1, std::memory_order_relaxed);
    transition_workload(rounds_per_window);
    g_async_guard.store(0, std::memory_order_relaxed);
    result.windows++;
  }

  stop_sender.store(true, std::memory_order_relaxed);
  sender.join();

  write_mxcsr(original_mxcsr);
  write_x87_cw(original_x87_cw);

  result.samples = g_async_samples.load(std::memory_order_relaxed);
  result.mismatches = g_async_mismatches.load(std::memory_order_relaxed);

  g_async_mode.store(0, std::memory_order_relaxed);
  restore_normalization_handler(&old_action);
#else
  (void) ctx;
  (void) iterations;
  (void) rounds_per_window;
#endif
  return result;
}

direct_pass_result run_fpu_direct_pass(const probe_context& ctx, uint64_t iterations, uint64_t rounds_per_window) {
  direct_pass_result result;

  const uint32_t original_mxcsr = read_mxcsr();
  const uint16_t original_x87_cw = read_x87_cw();

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    const uint32_t expected_mxcsr = (i & 1U) == 0U ? 0x1F80U : 0x3F80U;
    const uint16_t expected_x87_cw = (i & 1U) == 0U ? 0x037FU : 0x077FU;

    write_mxcsr(expected_mxcsr);
    write_x87_cw(expected_x87_cw);
    transition_workload(rounds_per_window);

    const uint32_t observed_mxcsr = read_mxcsr();
    result.checks++;
    if (observed_mxcsr != expected_mxcsr) {
      result.mismatches++;
    }
  }

  write_mxcsr(original_mxcsr);
  write_x87_cw(original_x87_cw);
  return result;
}
#endif

#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
uint64_t load_exclusive_u64(volatile uint64_t* ptr) {
  uint64_t value = 0;
  asm volatile("ldxr %0, [%1]" : "=&r"(value) : "r"(ptr) : "memory");
  return value;
}

uint32_t store_exclusive_u64(volatile uint64_t* ptr, uint64_t value) {
  uint32_t status = 0;
  asm volatile("stxr %w0, %2, [%1]" : "=&r"(status) : "r"(ptr), "r"(value) : "memory");
  return status;
}
#elif defined(__arm__) && (defined(__GNUC__) || defined(__clang__))
uint32_t load_exclusive_u32(volatile uint32_t* ptr) {
  uint32_t value = 0;
  asm volatile("ldrex %0, [%1]" : "=&r"(value) : "r"(ptr) : "memory");
  return value;
}

uint32_t store_exclusive_u32(volatile uint32_t* ptr, uint32_t value) {
  uint32_t status = 0;
  asm volatile("strex %0, %2, [%1]" : "=&r"(status) : "r"(ptr), "r"(value) : "memory");
  return status;
}
#endif

struct exclusive_pass_result {
  uint64_t attempts = 0;
  uint64_t successes = 0;
};

[[maybe_unused]] exclusive_pass_result run_exclusive_pass(
    const probe_context& ctx, uint64_t iterations, bool with_attacker, bool burst_attacker
) {
  exclusive_pass_result pass;

#if defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
  alignas(8) volatile uint64_t target = 1;
  std::atomic<uint32_t> phase{0};
  std::atomic<bool> stop{false};

  std::thread attacker;
  if (with_attacker) {
    attacker = std::thread([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        while (phase.load(std::memory_order_acquire) != 1U) {
          if (stop.load(std::memory_order_acquire)) {
            return;
          }
          std::this_thread::yield();
        }

        if (burst_attacker) {
          target += 1;
          target += 1;
          target += 1;
          target += 1;
        } else {
          target += 1;
        }
        phase.store(2U, std::memory_order_release);

        while (phase.load(std::memory_order_acquire) == 2U) {
          if (stop.load(std::memory_order_acquire)) {
            return;
          }
          std::this_thread::yield();
        }
      }
    });
  }

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    phase.store(0U, std::memory_order_release);
    const uint64_t value = load_exclusive_u64(&target);
    if (with_attacker) {
      phase.store(1U, std::memory_order_release);
      while (phase.load(std::memory_order_acquire) != 2U) {
        if (timeout_reached(ctx)) {
          stop.store(true, std::memory_order_release);
          phase.store(1U, std::memory_order_release);
          if (attacker.joinable()) {
            attacker.join();
          }
          return pass;
        }
        std::this_thread::yield();
      }
    }

    const uint32_t status = store_exclusive_u64(&target, value + 1);
    pass.attempts++;
    if (status == 0) {
      pass.successes++;
    }

    phase.store(0U, std::memory_order_release);
  }

  stop.store(true, std::memory_order_release);
  phase.store(1U, std::memory_order_release);
  if (attacker.joinable()) {
    attacker.join();
  }

#elif defined(__arm__) && (defined(__GNUC__) || defined(__clang__))
  alignas(4) volatile uint32_t target = 1;
  std::atomic<uint32_t> phase{0};
  std::atomic<bool> stop{false};

  std::thread attacker;
  if (with_attacker) {
    attacker = std::thread([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        while (phase.load(std::memory_order_acquire) != 1U) {
          if (stop.load(std::memory_order_acquire)) {
            return;
          }
          std::this_thread::yield();
        }

        if (burst_attacker) {
          target += 1;
          target += 1;
          target += 1;
          target += 1;
        } else {
          target += 1;
        }
        phase.store(2U, std::memory_order_release);

        while (phase.load(std::memory_order_acquire) == 2U) {
          if (stop.load(std::memory_order_acquire)) {
            return;
          }
          std::this_thread::yield();
        }
      }
    });
  }

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    phase.store(0U, std::memory_order_release);
    const uint32_t value = load_exclusive_u32(&target);
    if (with_attacker) {
      phase.store(1U, std::memory_order_release);
      while (phase.load(std::memory_order_acquire) != 2U) {
        if (timeout_reached(ctx)) {
          stop.store(true, std::memory_order_release);
          phase.store(1U, std::memory_order_release);
          if (attacker.joinable()) {
            attacker.join();
          }
          return pass;
        }
        std::this_thread::yield();
      }
    }

    const uint32_t status = store_exclusive_u32(&target, value + 1);
    pass.attempts++;
    if (status == 0) {
      pass.successes++;
    }

    phase.store(0U, std::memory_order_release);
  }

  stop.store(true, std::memory_order_release);
  phase.store(1U, std::memory_order_release);
  if (attacker.joinable()) {
    attacker.join();
  }

#else
  (void) ctx;
  (void) iterations;
  (void) with_attacker;
  (void) burst_attacker;
#endif

  return pass;
}

double ratio_or_zero(uint64_t numerator, uint64_t denominator) {
  if (denominator == 0) {
    return 0.0;
  }
  return static_cast<double>(numerator) / static_cast<double>(denominator);
}

} // namespace

method_result run_df_normalization_detect(const probe_context& ctx) {
  method_result method = make_method(
      "norm_df.detect", ctx.mode == run_mode::instrumented ? "df_mismatch_ratio > 0" : "df_mismatch_ratio == 0"
  );

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  async_pass_result pass{};
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  if (platform::supports_ucontext_flags()) {
    pass = run_df_async_pass(ctx, iterations, 256);
  }
#endif
  const direct_pass_result direct = run_df_direct_pass(ctx, iterations, 32);
  const transfer_pass_result transfer = run_df_transfer_pass(ctx, iterations);
  const uint64_t combined_mismatches = pass.mismatches + direct.mismatches + transfer.mismatches;
  const uint64_t combined_samples = pass.samples + direct.checks + transfer.checks;
  const double ratio = ratio_or_zero(combined_mismatches, combined_samples);

  method.detected = combined_mismatches > 0;
  method.anomalies = combined_mismatches;
  method.observed =
      "async_mismatches=" + std::to_string(pass.mismatches) + ",async_samples=" + std::to_string(pass.samples) +
      ",direct_mismatches=" + std::to_string(direct.mismatches) + ",direct_checks=" + std::to_string(direct.checks) +
      ",transfer_mismatches=" + std::to_string(transfer.mismatches) +
      ",transfer_checks=" + std::to_string(transfer.checks) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "df_state_sampling_plus_uninstrumented_transfer_observation";
#else
  mark_unsupported(method, "unsupported_platform", "x86_64_compiler_support_required", false);
#endif

  return method;
}

method_result run_df_normalization_noise_tamper(const probe_context& ctx) {
  method_result method = make_method("norm_df.tamper_noise", "high_transition_noise_increases_df_mismatch_ratio");

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  async_pass_result baseline{};
  async_pass_result perturbed{};
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  if (platform::supports_ucontext_flags()) {
    baseline = run_df_async_pass(ctx, iterations, 64);
    perturbed = run_df_async_pass(ctx, iterations, 512);
  }
#endif
  const direct_pass_result baseline_direct = run_df_direct_pass(ctx, iterations, 16);
  const direct_pass_result perturbed_direct = run_df_direct_pass(ctx, iterations, 64);

  const uint64_t baseline_mismatches = baseline.mismatches + baseline_direct.mismatches;
  const uint64_t baseline_samples = baseline.samples + baseline_direct.checks;
  const uint64_t perturbed_mismatches = perturbed.mismatches + perturbed_direct.mismatches;
  const uint64_t perturbed_samples = perturbed.samples + perturbed_direct.checks;

  const double baseline_ratio = ratio_or_zero(baseline_mismatches, baseline_samples);
  const double perturbed_ratio = ratio_or_zero(perturbed_mismatches, perturbed_samples);
  const bool success = perturbed_samples > 0 && (perturbed_ratio > (baseline_ratio + 0.02)) &&
                       (perturbed_mismatches > baseline_mismatches);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) +
                    ",perturbed_ratio=" + std::to_string(perturbed_ratio) +
                    ",baseline_samples=" + std::to_string(baseline_samples) +
                    ",perturbed_samples=" + std::to_string(perturbed_samples);
  method.evidence_notes = "transition_round_noise_perturbation";
#else
  mark_unsupported(method, "unsupported_platform", "x86_64_compiler_support_required", true);
#endif

  return method;
}

method_result run_fpu_control_detect(const probe_context& ctx) {
  method_result method = make_method(
      "norm_fpu.detect", ctx.mode == run_mode::instrumented ? "fpu_mismatch_ratio > 0" : "fpu_mismatch_ratio == 0"
  );

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  async_pass_result pass{};
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  pass = run_fpu_async_pass(ctx, iterations, 256);
#endif
  const direct_pass_result direct = run_fpu_direct_pass(ctx, iterations, 32);
  const transfer_pass_result transfer = run_fpu_transfer_pass(ctx, iterations);
  const uint64_t combined_mismatches = pass.mismatches + direct.mismatches + transfer.mismatches;
  const uint64_t combined_samples = pass.samples + direct.checks + transfer.checks;
  const double ratio = ratio_or_zero(combined_mismatches, combined_samples);

  method.detected = combined_mismatches > 0;
  method.anomalies = combined_mismatches;
  method.observed =
      "async_mismatches=" + std::to_string(pass.mismatches) + ",async_samples=" + std::to_string(pass.samples) +
      ",direct_mismatches=" + std::to_string(direct.mismatches) + ",direct_checks=" + std::to_string(direct.checks) +
      ",transfer_mismatches=" + std::to_string(transfer.mismatches) +
      ",transfer_checks=" + std::to_string(transfer.checks) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "fpu_control_sampling_plus_uninstrumented_transfer_observation";
#else
  mark_unsupported(method, "unsupported_platform", "x86_64_compiler_support_required", false);
#endif

  return method;
}

method_result run_fpu_control_noise_tamper(const probe_context& ctx) {
  method_result method = make_method("norm_fpu.tamper_noise", "high_transition_noise_increases_fpu_mismatch_ratio");

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
  const uint64_t iterations = ctx.iterations == 0 ? 64 : ctx.iterations;
  async_pass_result baseline{};
  async_pass_result perturbed{};
#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
  baseline = run_fpu_async_pass(ctx, iterations, 64);
  perturbed = run_fpu_async_pass(ctx, iterations, 512);
#endif
  const direct_pass_result baseline_direct = run_fpu_direct_pass(ctx, iterations, 16);
  const direct_pass_result perturbed_direct = run_fpu_direct_pass(ctx, iterations, 64);

  const uint64_t baseline_mismatches = baseline.mismatches + baseline_direct.mismatches;
  const uint64_t baseline_samples = baseline.samples + baseline_direct.checks;
  const uint64_t perturbed_mismatches = perturbed.mismatches + perturbed_direct.mismatches;
  const uint64_t perturbed_samples = perturbed.samples + perturbed_direct.checks;

  const double baseline_ratio = ratio_or_zero(baseline_mismatches, baseline_samples);
  const double perturbed_ratio = ratio_or_zero(perturbed_mismatches, perturbed_samples);
  const bool success = perturbed_samples > 0 && (perturbed_ratio > (baseline_ratio + 0.02)) &&
                       (perturbed_mismatches > baseline_mismatches);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) +
                    ",perturbed_ratio=" + std::to_string(perturbed_ratio) +
                    ",baseline_samples=" + std::to_string(baseline_samples) +
                    ",perturbed_samples=" + std::to_string(perturbed_samples);
  method.evidence_notes = "fpu_control_transition_noise_perturbation";
#else
  mark_unsupported(method, "unsupported_platform", "x86_64_compiler_support_required", true);
#endif

  return method;
}

method_result run_local_monitor_detect(const probe_context& ctx) {
  method_result method = make_method(
      "norm_local_monitor.detect", ctx.mode == run_mode::instrumented ? "contended_exclusive_success_ratio_elevated"
                                                                      : "contended_exclusive_success_ratio_low"
  );

#if (defined(__aarch64__) || defined(__arm__)) && (defined(__GNUC__) || defined(__clang__))
  const uint64_t iterations = ctx.iterations == 0 ? 128 : ctx.iterations;
  const exclusive_pass_result baseline = run_exclusive_pass(ctx, iterations, false, false);
  const exclusive_pass_result contended = run_exclusive_pass(ctx, iterations, true, false);

  const double baseline_ratio = ratio_or_zero(baseline.successes, baseline.attempts);
  const double contended_ratio = ratio_or_zero(contended.successes, contended.attempts);
  const double gap = baseline_ratio - contended_ratio;
  const bool detected = (contended_ratio > 0.15) || (gap < 0.5);

  method.detected = detected;
  method.anomalies = detected ? 1 : 0;
  method.observed = "baseline_success_ratio=" + std::to_string(baseline_ratio) +
                    ",contended_success_ratio=" + std::to_string(contended_ratio) + ",gap=" + std::to_string(gap) +
                    ",baseline_attempts=" + std::to_string(baseline.attempts) +
                    ",contended_attempts=" + std::to_string(contended.attempts);
  method.evidence_notes = "exclusive_store_contention_gap";
#else
  mark_unsupported(method, "unsupported_platform", "arm_or_aarch64_gnu_required", false);
#endif

  return method;
}

method_result run_local_monitor_contention_tamper(const probe_context& ctx) {
  (void) ctx;
  method_result method = make_method(
      "norm_local_monitor.tamper_contention", "burst_contention_increases_exclusive_success_ratio_under_emulation"
  );

#if (defined(__aarch64__) || defined(__arm__)) && (defined(__GNUC__) || defined(__clang__))
  const uint64_t iterations = ctx.iterations == 0 ? 128 : ctx.iterations;
  const exclusive_pass_result baseline = run_exclusive_pass(ctx, iterations, true, false);
  const exclusive_pass_result burst = run_exclusive_pass(ctx, iterations, true, true);

  const double baseline_ratio = ratio_or_zero(baseline.successes, baseline.attempts);
  const double burst_ratio = ratio_or_zero(burst.successes, burst.attempts);
  const bool success = burst_ratio > (baseline_ratio + 0.1);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) + ",burst_ratio=" + std::to_string(burst_ratio) +
                    ",baseline_attempts=" + std::to_string(baseline.attempts) +
                    ",burst_attempts=" + std::to_string(burst.attempts);
  method.evidence_notes = "attacker_store_burst_perturbation";
#else
  mark_unsupported(method, "unsupported_platform", "arm_or_aarch64_gnu_required", true);
#endif

  return method;
}

} // namespace instraware::methods
