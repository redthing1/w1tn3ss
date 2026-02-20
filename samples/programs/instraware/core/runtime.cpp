#include "runtime.hpp"

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <mach/mach_time.h>
#else
#include <time.h>
#endif

namespace instraware {

uint64_t now_ns() {
#if defined(_WIN32)
  static LARGE_INTEGER freq = [] {
    LARGE_INTEGER value;
    QueryPerformanceFrequency(&value);
    return value;
  }();
  LARGE_INTEGER counter;
  QueryPerformanceCounter(&counter);
  return static_cast<uint64_t>((counter.QuadPart * 1000000000ULL) / freq.QuadPart);
#elif defined(__APPLE__)
  static mach_timebase_info_data_t timebase = [] {
    mach_timebase_info_data_t info{};
    mach_timebase_info(&info);
    return info;
  }();
  const uint64_t t = mach_absolute_time();
  return (t * timebase.numer) / timebase.denom;
#else
  struct timespec ts;
#ifdef CLOCK_MONOTONIC_RAW
  clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
  clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
#endif
}

const char* platform_name() {
#if defined(_WIN32)
  return "windows";
#elif defined(__APPLE__)
  return "macos";
#elif defined(__linux__)
  return "linux";
#else
  return "unknown";
#endif
}

const char* arch_name() {
#if defined(__x86_64__) || defined(_M_X64)
  return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
  return "arm64";
#else
  return "unknown";
#endif
}

bool timeout_reached(const probe_context& ctx) {
  if (ctx.deadline_ns == 0) {
    return false;
  }
  return now_ns() >= ctx.deadline_ns;
}

std::string mode_name(run_mode mode) {
  switch (mode) {
  case run_mode::native:
    return "native";
  case run_mode::instrumented:
    return "instrumented";
  }
  return "unknown";
}

const char* tamper_state_name(tamper_state state) {
  switch (state) {
  case tamper_state::not_attempted:
    return "not_attempted";
  case tamper_state::blocked:
    return "blocked";
  case tamper_state::succeeded:
    return "succeeded";
  case tamper_state::failed:
    return "failed";
  }
  return "not_attempted";
}

uint64_t profile_iterations(const probe_spec& spec, run_profile profile) {
  switch (profile) {
  case run_profile::quick:
    return spec.quick_iterations;
  case run_profile::full:
    return spec.full_iterations;
  case run_profile::stress:
    return spec.stress_iterations;
  }
  return spec.quick_iterations;
}

} // namespace instraware
