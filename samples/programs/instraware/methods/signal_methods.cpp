#if defined(__APPLE__)
#define _XOPEN_SOURCE 700
#endif

#include "methods.hpp"

#include <csignal>
#include <cstdint>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#if defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)
#endif
#endif

#include "method_utils.hpp"
#include "../platform/signal_context.hpp"

namespace instraware::methods {
namespace {

static volatile uintptr_t g_expected_pc = 0;
static volatile uintptr_t g_expected_next_pc = 0;
static volatile uintptr_t g_observed_pc = 0;
#if defined(_WIN32)
static volatile LONG g_fault_seen = 0;
#else
static volatile sig_atomic_t g_fault_seen = 0;
#endif

#if defined(_WIN32)

LONG CALLBACK fault_handler_primary(EXCEPTION_POINTERS* exception) {
  if (!exception || !exception->ExceptionRecord || !exception->ContextRecord) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  const DWORD code = exception->ExceptionRecord->ExceptionCode;
  if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  g_observed_pc = platform::extract_pc(exception->ContextRecord);
  g_fault_seen = 1;
  if (g_expected_next_pc != 0) {
    platform::set_pc(exception->ContextRecord, static_cast<uintptr_t>(g_expected_next_pc));
  }
  return EXCEPTION_CONTINUE_EXECUTION;
}

LONG CALLBACK fault_handler_secondary(EXCEPTION_POINTERS* exception) {
  if (!exception || !exception->ExceptionRecord || !exception->ContextRecord) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  const DWORD code = exception->ExceptionRecord->ExceptionCode;
  if (code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP) {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  g_observed_pc = platform::extract_pc(exception->ContextRecord);
  g_fault_seen = 1;
  if (g_expected_next_pc != 0) {
    platform::set_pc(exception->ContextRecord, static_cast<uintptr_t>(g_expected_next_pc));
  }
  return EXCEPTION_CONTINUE_EXECUTION;
}

INSTRAWARE_NOINLINE void trigger_fault_int3() {
#if defined(__GNUC__) || defined(__clang__)
  g_expected_pc = reinterpret_cast<uintptr_t>(&&fault_label);
  g_expected_next_pc = reinterpret_cast<uintptr_t>(&&after_fault);
fault_label:
  __debugbreak();
after_fault:
  asm volatile("" ::: "memory");
#elif defined(_MSC_VER)
  g_expected_pc = reinterpret_cast<uintptr_t>(&trigger_fault_int3);
  g_expected_next_pc = reinterpret_cast<uintptr_t>(_ReturnAddress());
  __debugbreak();
#else
  g_expected_pc = 0;
  g_expected_next_pc = 0;
  __debugbreak();
#endif
}

bool fault_pc_matches(uintptr_t observed, uintptr_t expected, uintptr_t expected_next) {
  if (expected_next != 0 && observed == expected_next) {
    return true;
  }
  if (expected != 0 && observed >= expected && observed < (expected + 0x100)) {
    return true;
  }
  return false;
}

#else

void fault_handler_primary(int, siginfo_t*, void* context_ptr) {
  g_observed_pc = platform::extract_pc(context_ptr);
  g_fault_seen = 1;
  if (g_expected_next_pc != 0) {
    platform::set_pc(context_ptr, static_cast<uintptr_t>(g_expected_next_pc));
  }
}

void fault_handler_secondary(int, siginfo_t*, void* context_ptr) {
  g_observed_pc = platform::extract_pc(context_ptr);
  g_fault_seen = 1;
  if (g_expected_next_pc != 0) {
    platform::set_pc(context_ptr, static_cast<uintptr_t>(g_expected_next_pc));
  }
}

#if defined(__GNUC__) || defined(__clang__)
void trigger_fault_int3() {
  g_expected_pc = reinterpret_cast<uintptr_t>(&&fault_label);
  g_expected_next_pc = reinterpret_cast<uintptr_t>(&&after_fault);
fault_label:
#if defined(__x86_64__) || defined(_M_X64)
  asm volatile("int3");
#elif defined(__aarch64__) || defined(_M_ARM64)
  asm volatile("brk #0");
#else
  __builtin_trap();
#endif
after_fault:
  asm volatile("" ::: "memory");
}
#endif

bool fault_pc_matches(uintptr_t observed, uintptr_t expected, uintptr_t expected_next) {
  return observed == expected || observed == expected_next;
}

#endif

uint64_t run_fault_pass(const probe_context& ctx, uint64_t iterations, bool churn_handlers) {
  uint64_t anomalies = 0;

#if defined(_WIN32)
  void* active_handler = AddVectoredExceptionHandler(1, fault_handler_primary);
  if (!active_handler) {
    return 0;
  }

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    if (churn_handlers) {
      RemoveVectoredExceptionHandler(active_handler);
      if ((i & 1U) == 0U) {
        active_handler = AddVectoredExceptionHandler(1, fault_handler_secondary);
      } else {
        active_handler = AddVectoredExceptionHandler(1, fault_handler_primary);
      }
      if (!active_handler) {
        anomalies++;
        break;
      }
    }

    g_fault_seen = 0;
    g_observed_pc = 0;
    g_expected_pc = 0;
    g_expected_next_pc = 0;
    trigger_fault_int3();

    const uintptr_t expected = static_cast<uintptr_t>(g_expected_pc);
    const uintptr_t expected_next = static_cast<uintptr_t>(g_expected_next_pc);
    const uintptr_t observed = static_cast<uintptr_t>(g_observed_pc);

    const bool have_expected = expected != 0 || expected_next != 0;
    const bool missing = have_expected && g_fault_seen == 0;
    const bool mismatch = have_expected && g_fault_seen != 0 && !fault_pc_matches(observed, expected, expected_next);
    if (missing || mismatch) {
      anomalies++;
    }
  }

  RemoveVectoredExceptionHandler(active_handler);
  return anomalies;
#elif !defined(__GNUC__) && !defined(__clang__)
  (void) ctx;
  (void) iterations;
  (void) churn_handlers;
  return 0;
#else
  struct sigaction sa_primary{};
  sa_primary.sa_sigaction = fault_handler_primary;
  sa_primary.sa_flags = SA_SIGINFO;
  sigemptyset(&sa_primary.sa_mask);

  struct sigaction sa_secondary{};
  sa_secondary.sa_sigaction = fault_handler_secondary;
  sa_secondary.sa_flags = SA_SIGINFO;
  sigemptyset(&sa_secondary.sa_mask);

  struct sigaction old_trap{};
  if (sigaction(SIGTRAP, &sa_primary, &old_trap) != 0) {
    return 0;
  }

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    if (churn_handlers) {
      const auto* next = ((i & 1U) == 0U) ? &sa_secondary : &sa_primary;
      sigaction(SIGTRAP, next, nullptr);
    }

    g_fault_seen = 0;
    g_observed_pc = 0;
    g_expected_pc = 0;
    g_expected_next_pc = 0;
    trigger_fault_int3();

    const uintptr_t expected = static_cast<uintptr_t>(g_expected_pc);
    const uintptr_t expected_next = static_cast<uintptr_t>(g_expected_next_pc);
    const uintptr_t observed = static_cast<uintptr_t>(g_observed_pc);

    const bool have_expected = expected != 0 && expected_next != 0;
    const bool missing = have_expected && g_fault_seen == 0;
    const bool mismatch = have_expected && g_fault_seen != 0 && !fault_pc_matches(observed, expected, expected_next);

    if (missing || mismatch) {
      anomalies++;
    }
  }

  sigaction(SIGTRAP, &old_trap, nullptr);
  return anomalies;
#endif
}

#if !defined(_WIN32)
static volatile sig_atomic_t g_signal_hits_primary = 0;
static volatile sig_atomic_t g_signal_hits_secondary = 0;

void signal_handler_primary(int, siginfo_t*, void*) { g_signal_hits_primary = 1; }

void signal_handler_secondary(int, siginfo_t*, void*) { g_signal_hits_secondary = 1; }
#endif

} // namespace

method_result run_fault_pc_detect(const probe_context& ctx) {
  method_result method = make_method(
      "fault.detect_pc", ctx.mode == run_mode::instrumented ? "pc_mismatch_ratio > 0" : "pc_mismatch_ratio == 0"
  );

#if !defined(_WIN32)
  if (!platform::supports_ucontext_pc()) {
    mark_unsupported(method, "ucontext_pc_unsupported", "platform_capability_missing", false);
    return method;
  }
#endif

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const uint64_t anomalies = run_fault_pass(ctx, iterations, false);
  const double ratio = iterations == 0 ? 0.0 : static_cast<double>(anomalies) / static_cast<double>(iterations);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "pc_mismatches=" + std::to_string(anomalies) + ",ratio=" + std::to_string(ratio);
  method.evidence_notes = "trap_ucontext_pc_vs_expected_label";
  return method;
}

method_result run_fault_handler_churn_tamper(const probe_context& ctx) {
  method_result method = make_method("fault.tamper_handler_churn", "handler_churn_increases_fault_pc_mismatch");

#if !defined(_WIN32)
  if (!platform::supports_ucontext_pc()) {
    mark_unsupported(method, "ucontext_pc_unsupported", "platform_capability_missing", true);
    return method;
  }
#endif

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  const uint64_t baseline = run_fault_pass(ctx, iterations, false);
  const uint64_t churn = run_fault_pass(ctx, iterations, true);

  const double baseline_ratio = iterations == 0 ? 0.0 : static_cast<double>(baseline) / static_cast<double>(iterations);
  const double churn_ratio = iterations == 0 ? 0.0 : static_cast<double>(churn) / static_cast<double>(iterations);
  const bool success = churn_ratio > (baseline_ratio + 0.05);

  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented && success) ? 1 : 0;
  method.observed = "baseline_ratio=" + std::to_string(baseline_ratio) + ",churn_ratio=" + std::to_string(churn_ratio);
  method.evidence_notes = "signal_handler_rotation_around_fault_path";
  return method;
}

method_result run_signal_handler_detect(const probe_context& ctx) {
  method_result method = make_method("signal.detect_handler_integrity", "sigtrap_handler_integrity_preserved");

#if defined(_WIN32)
  mark_unsupported(method, "unsupported_platform", "windows_path_not_implemented", false);
  return method;
#else
  struct sigaction sa{};
  sa.sa_sigaction = signal_handler_primary;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);

  struct sigaction old_sa{};
  if (sigaction(SIGTRAP, &sa, &old_sa) != 0) {
    method.observed = "sigaction_failed";
    method.evidence_notes = "setup_failure";
    return method;
  }

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  uint64_t anomalies = 0;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    g_signal_hits_primary = 0;
    if (raise(SIGTRAP) != 0 || g_signal_hits_primary == 0) {
      anomalies++;
    }

    struct sigaction current{};
    if (sigaction(SIGTRAP, nullptr, &current) != 0 || current.sa_sigaction != signal_handler_primary) {
      anomalies++;
    }
  }

  sigaction(SIGTRAP, &old_sa, nullptr);

  method.detected = anomalies > 0;
  method.anomalies = anomalies;
  method.observed = "anomalies=" + std::to_string(anomalies);
  method.evidence_notes = "sigtrap_handler_identity_check";
  return method;
#endif
}

method_result run_signal_handler_churn_tamper(const probe_context& ctx) {
  method_result method = make_method("signal.tamper_handler_churn", "handler_churn_breaks_integrity");

#if defined(_WIN32)
  mark_unsupported(method, "unsupported_platform", "windows_path_not_implemented", true);
  return method;
#else
  struct sigaction sa_primary{};
  sa_primary.sa_sigaction = signal_handler_primary;
  sa_primary.sa_flags = SA_SIGINFO;
  sigemptyset(&sa_primary.sa_mask);

  struct sigaction sa_secondary{};
  sa_secondary.sa_sigaction = signal_handler_secondary;
  sa_secondary.sa_flags = SA_SIGINFO;
  sigemptyset(&sa_secondary.sa_mask);

  struct sigaction old_sa{};
  if (sigaction(SIGTRAP, &sa_primary, &old_sa) != 0) {
    method.observed = "sigaction_failed";
    method.evidence_notes = "setup_failure";
    method.tamper = tamper_state::blocked;
    return method;
  }

  const uint64_t iterations = ctx.iterations == 0 ? 16 : ctx.iterations;
  uint64_t anomalies = 0;

  for (uint64_t i = 0; i < iterations; ++i) {
    if (timeout_reached(ctx)) {
      break;
    }

    const auto* next = ((i & 1U) == 0U) ? &sa_secondary : &sa_primary;
    sigaction(SIGTRAP, next, nullptr);

    g_signal_hits_primary = 0;
    g_signal_hits_secondary = 0;
    if (raise(SIGTRAP) != 0) {
      anomalies++;
      continue;
    }

    if ((i & 1U) == 0U) {
      if (g_signal_hits_secondary == 0) {
        anomalies++;
      }
    } else {
      if (g_signal_hits_primary == 0) {
        anomalies++;
      }
    }
  }

  sigaction(SIGTRAP, &old_sa, nullptr);

  const bool success = anomalies > 0;
  finalize_tamper_state(method, ctx, success);
  method.anomalies = (ctx.mode == run_mode::instrumented) ? anomalies : 0;
  method.observed = "anomalies=" + std::to_string(anomalies);
  method.evidence_notes = "rapid_signal_handler_rebinding";
  return method;
#endif
}

} // namespace instraware::methods
