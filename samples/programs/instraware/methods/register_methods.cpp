#include "methods.hpp"

#include <csignal>
#include <cstdint>
#include <string>

#include "../core/rng.hpp"
#include "method_utils.hpp"
#include "../platform/signal_context.hpp"

namespace instraware::methods {
namespace {

#if defined(__linux__) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static volatile platform::register_snapshot_x86_64 g_observed_regs{};
static volatile sig_atomic_t g_trap_seen = 0;

void clear_observed() {
  g_observed_regs.rax = 0;
  g_observed_regs.rcx = 0;
  g_observed_regs.rdx = 0;
  g_observed_regs.rsi = 0;
  g_observed_regs.rdi = 0;
  g_observed_regs.r8 = 0;
  g_observed_regs.r9 = 0;
  g_observed_regs.r10 = 0;
  g_observed_regs.r11 = 0;
}

platform::register_snapshot_x86_64 make_snapshot(uint64_t seed) {
  xorshift64 rng{seed};
  platform::register_snapshot_x86_64 s{};
  s.rax = rng.next();
  s.rcx = rng.next();
  s.rdx = rng.next();
  s.rsi = rng.next();
  s.rdi = rng.next();
  s.r8 = rng.next();
  s.r9 = rng.next();
  s.r10 = rng.next();
  s.r11 = rng.next();
  return s;
}

bool snapshots_equal(
    const volatile platform::register_snapshot_x86_64& lhs, const platform::register_snapshot_x86_64& rhs
) {
  return lhs.rax == rhs.rax && lhs.rcx == rhs.rcx && lhs.rdx == rhs.rdx && lhs.rsi == rhs.rsi && lhs.rdi == rhs.rdi &&
         lhs.r8 == rhs.r8 && lhs.r9 == rhs.r9 && lhs.r10 == rhs.r10 && lhs.r11 == rhs.r11;
}

void trap_regs_handler(int, siginfo_t*, void* context_ptr) {
  platform::fill_register_snapshot(context_ptr, &g_observed_regs);
  g_trap_seen = 1;
}

void trigger_trap_clean(const platform::register_snapshot_x86_64& snapshot) {
  const uint64_t* base = reinterpret_cast<const uint64_t*>(&snapshot);
  asm volatile("mov 0(%[base]), %%rax\n\t"
               "mov 8(%[base]), %%rcx\n\t"
               "mov 16(%[base]), %%rdx\n\t"
               "mov 24(%[base]), %%rsi\n\t"
               "mov 32(%[base]), %%rdi\n\t"
               "mov 40(%[base]), %%r8\n\t"
               "mov 48(%[base]), %%r9\n\t"
               "mov 56(%[base]), %%r10\n\t"
               "mov 64(%[base]), %%r11\n\t"
               "int3\n\t"
               :
               : [base] "r"(base)
               : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "memory");
}

void trigger_trap_pressure(const platform::register_snapshot_x86_64& snapshot) {
  const uint64_t* base = reinterpret_cast<const uint64_t*>(&snapshot);
  asm volatile("mov 0(%[base]), %%rax\n\t"
               "mov 8(%[base]), %%rcx\n\t"
               "mov 16(%[base]), %%rdx\n\t"
               "mov 24(%[base]), %%rsi\n\t"
               "mov 32(%[base]), %%rdi\n\t"
               "mov 40(%[base]), %%r8\n\t"
               "mov 48(%[base]), %%r9\n\t"
               "mov 56(%[base]), %%r10\n\t"
               "mov 64(%[base]), %%r11\n\t"
               "mov %%rax, %%r12\n\t"
               "xor %%rcx, %%r12\n\t"
               "add %%r8, %%r12\n\t"
               "sub %%r9, %%r12\n\t"
               "mov %%rdx, %%r13\n\t"
               "xor %%r10, %%r13\n\t"
               "add %%r11, %%r13\n\t"
               "or %%r12, %%r13\n\t"
               "int3\n\t"
               :
               : [base] "r"(base)
               : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "memory");
}

uint64_t run_snapshot_pass(const probe_context& ctx, uint64_t iterations, bool pressure) {
  struct sigaction sa{};
  sa.sa_sigaction = trap_regs_handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);

  struct sigaction old_sa{};
  if (sigaction(SIGTRAP, &sa, &old_sa) != 0) {
    return 0;
  }

  uint64_t anomalies = 0;
  xorshift64 rng{ctx.seed ^ (pressure ? 0x991122334455ULL : 0x112233445566ULL)};

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    const auto expected = make_snapshot(rng.next());
    clear_observed();
    g_trap_seen = 0;

    if (pressure) {
      trigger_trap_pressure(expected);
    } else {
      trigger_trap_clean(expected);
    }

    if (g_trap_seen == 0 || !snapshots_equal(g_observed_regs, expected)) {
      anomalies++;
    }
  }

  sigaction(SIGTRAP, &old_sa, nullptr);
  return anomalies;
}
#endif

} // namespace

method_result run_trap_register_detect(const probe_context& ctx) {
  method_result method = make_method("trap_regs.detect", "trap_snapshot_matches_programmed_gprs");

#if defined(__linux__) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const uint64_t anomalies = run_snapshot_pass(ctx, iterations, false);
  const double ratio = iterations == 0 ? 0.0 : static_cast<double>(anomalies) / static_cast<double>(iterations);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "anomalies=" + std::to_string(anomalies) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "ucontext_gpr_snapshot_integrity";
#else
  mark_unsupported(method, "unsupported_platform", "linux_x86_64_gnu_required", false);
#endif

  return method;
}

method_result run_trap_register_pressure_tamper(const probe_context& ctx) {
  method_result method = make_method("trap_regs.tamper_pressure", "pressure_pass_has_higher_anomaly_ratio");

#if defined(__linux__) && defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const uint64_t baseline = run_snapshot_pass(ctx, iterations, false);
  const uint64_t pressure = run_snapshot_pass(ctx, iterations, true);

  const double baseline_ratio = iterations == 0 ? 0.0 : static_cast<double>(baseline) / static_cast<double>(iterations);
  const double pressure_ratio = iterations == 0 ? 0.0 : static_cast<double>(pressure) / static_cast<double>(iterations);
  const bool success = pressure_ratio > (baseline_ratio + 0.05);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed =
      "baseline_ratio=" + std::to_string(baseline_ratio) + ",pressure_ratio=" + std::to_string(pressure_ratio);
  method.evidence_notes = "register_pressure_perturbation_around_trap";
#else
  mark_unsupported(method, "unsupported_platform", "linux_x86_64_gnu_required", true);
#endif

  return method;
}

} // namespace instraware::methods
