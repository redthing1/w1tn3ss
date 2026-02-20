#include "stack_introspection.hpp"

#include <algorithm>
#include <array>

#if defined(_WIN32)
#include <windows.h>
#if defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_AddressOfReturnAddress)
#endif
#elif defined(__linux__) || defined(__APPLE__)
#include <execinfo.h>
#endif

namespace instraware::platform {

bool capture_stack_slots(uintptr_t* out, size_t count) {
#if (defined(__x86_64__) || defined(__aarch64__)) && (defined(__GNUC__) || defined(__clang__))
  if (!out || count == 0) {
    return false;
  }
  uintptr_t sp = 0;
#if defined(__x86_64__)
  asm volatile("mov %%rsp, %0" : "=r"(sp));
#else
  asm volatile("mov %0, sp" : "=r"(sp));
#endif
  auto* base = reinterpret_cast<const uintptr_t*>(sp);
  for (size_t i = 0; i < count; ++i) {
    out[i] = base[i];
  }
  return true;
#elif defined(_WIN32) && defined(_MSC_VER)
  if (!out || count == 0) {
    return false;
  }
  auto* base = reinterpret_cast<const uintptr_t*>(_AddressOfReturnAddress());
  for (size_t i = 0; i < count; ++i) {
    out[i] = base[i];
  }
  return true;
#else
  (void) out;
  (void) count;
  return false;
#endif
}

bool capture_backtrace_depth(size_t* depth, size_t max_frames) {
#if defined(_WIN32)
  if (!depth) {
    return false;
  }
  std::array<void*, 128> frames{};
  const USHORT max_count = static_cast<USHORT>(std::min(max_frames, frames.size()));
  const USHORT count = CaptureStackBackTrace(0, max_count, frames.data(), nullptr);
  *depth = static_cast<size_t>(count);
  return true;
#elif defined(__linux__) || defined(__APPLE__)
  if (!depth) {
    return false;
  }
  std::array<void*, 128> frames{};
  const int max_count = static_cast<int>(std::min(max_frames, frames.size()));
  const int count = backtrace(frames.data(), max_count);
  *depth = static_cast<size_t>(count);
  return true;
#else
  (void) depth;
  (void) max_frames;
  return false;
#endif
}

} // namespace instraware::platform
