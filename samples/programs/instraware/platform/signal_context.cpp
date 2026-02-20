#include "signal_context.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include <ucontext.h>
#endif

namespace instraware::platform {

bool supports_ucontext_pc() {
#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86) || defined(_M_ARM64))
  return true;
#elif (defined(__linux__) || defined(__APPLE__)) && (defined(__x86_64__) || defined(__aarch64__))
  return true;
#else
  return false;
#endif
}

uintptr_t extract_pc(void* ucontext_ptr) {
#if defined(_WIN32)
  if (!ucontext_ptr) {
    return 0;
  }
  auto* ctx = reinterpret_cast<CONTEXT*>(ucontext_ptr);
#if defined(_M_X64)
  return static_cast<uintptr_t>(ctx->Rip);
#elif defined(_M_IX86)
  return static_cast<uintptr_t>(ctx->Eip);
#elif defined(_M_ARM64)
  return static_cast<uintptr_t>(ctx->Pc);
#else
  (void) ctx;
  return 0;
#endif
#else
  if (!ucontext_ptr) {
    return 0;
  }
  auto* ctx = reinterpret_cast<ucontext_t*>(ucontext_ptr);
#if defined(__linux__) && defined(__x86_64__)
  return static_cast<uintptr_t>(ctx->uc_mcontext.gregs[REG_RIP]);
#elif defined(__linux__) && defined(__aarch64__)
  return static_cast<uintptr_t>(ctx->uc_mcontext.pc);
#elif defined(__APPLE__) && defined(__x86_64__)
  return static_cast<uintptr_t>(ctx->uc_mcontext->__ss.__rip);
#elif defined(__APPLE__) && defined(__aarch64__)
  return static_cast<uintptr_t>(ctx->uc_mcontext->__ss.__pc);
#else
  (void) ctx;
  return 0;
#endif
#endif
}

bool set_pc(void* ucontext_ptr, uintptr_t pc) {
#if defined(_WIN32)
  if (!ucontext_ptr) {
    return false;
  }
  auto* ctx = reinterpret_cast<CONTEXT*>(ucontext_ptr);
#if defined(_M_X64)
  ctx->Rip = static_cast<DWORD64>(pc);
  return true;
#elif defined(_M_IX86)
  ctx->Eip = static_cast<DWORD>(pc);
  return true;
#elif defined(_M_ARM64)
  ctx->Pc = static_cast<DWORD64>(pc);
  return true;
#else
  (void) ctx;
  (void) pc;
  return false;
#endif
#else
  if (!ucontext_ptr) {
    return false;
  }
  auto* ctx = reinterpret_cast<ucontext_t*>(ucontext_ptr);
#if defined(__linux__) && defined(__x86_64__)
  ctx->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(pc);
  return true;
#elif defined(__linux__) && defined(__aarch64__)
  ctx->uc_mcontext.pc = static_cast<unsigned long long>(pc);
  return true;
#elif defined(__APPLE__) && defined(__x86_64__)
  ctx->uc_mcontext->__ss.__rip = static_cast<uint64_t>(pc);
  return true;
#elif defined(__APPLE__) && defined(__aarch64__)
  ctx->uc_mcontext->__ss.__pc = static_cast<uint64_t>(pc);
  return true;
#else
  (void) ctx;
  (void) pc;
  return false;
#endif
#endif
}

bool fill_register_snapshot(void* ucontext_ptr, volatile register_snapshot_x86_64* out) {
#if defined(__linux__) && defined(__x86_64__)
  if (!ucontext_ptr || !out) {
    return false;
  }
  auto* ctx = reinterpret_cast<ucontext_t*>(ucontext_ptr);
  out->rax = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_RAX]);
  out->rcx = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_RCX]);
  out->rdx = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_RDX]);
  out->rsi = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_RSI]);
  out->rdi = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_RDI]);
  out->r8 = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_R8]);
  out->r9 = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_R9]);
  out->r10 = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_R10]);
  out->r11 = static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_R11]);
  return true;
#else
  (void) ucontext_ptr;
  (void) out;
  return false;
#endif
}

bool supports_ucontext_flags() {
#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
  return true;
#elif (defined(__linux__) || defined(__APPLE__)) && defined(__x86_64__)
  return true;
#else
  return false;
#endif
}

uint64_t extract_flags(void* ucontext_ptr) {
#if defined(_WIN32)
  if (!ucontext_ptr) {
    return 0;
  }
  auto* ctx = reinterpret_cast<CONTEXT*>(ucontext_ptr);
#if defined(_M_X64) || defined(_M_IX86)
  return static_cast<uint64_t>(ctx->EFlags);
#else
  (void) ctx;
  return 0;
#endif
#else
  if (!ucontext_ptr) {
    return 0;
  }
  auto* ctx = reinterpret_cast<ucontext_t*>(ucontext_ptr);
#if defined(__linux__) && defined(__x86_64__)
  return static_cast<uint64_t>(ctx->uc_mcontext.gregs[REG_EFL]);
#elif defined(__APPLE__) && defined(__x86_64__)
  return static_cast<uint64_t>(ctx->uc_mcontext->__ss.__rflags);
#else
  (void) ctx;
  return 0;
#endif
#endif
}

} // namespace instraware::platform
