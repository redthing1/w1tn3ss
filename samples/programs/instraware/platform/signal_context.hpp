#pragma once

#include <cstdint>

namespace instraware::platform {

struct register_snapshot_x86_64 {
  uint64_t rax = 0;
  uint64_t rcx = 0;
  uint64_t rdx = 0;
  uint64_t rsi = 0;
  uint64_t rdi = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t r10 = 0;
  uint64_t r11 = 0;
};

bool supports_ucontext_pc();
uintptr_t extract_pc(void* ucontext_ptr);
bool set_pc(void* ucontext_ptr, uintptr_t pc);
bool fill_register_snapshot(void* ucontext_ptr, volatile register_snapshot_x86_64* out);
bool supports_ucontext_flags();
uint64_t extract_flags(void* ucontext_ptr);

} // namespace instraware::platform
