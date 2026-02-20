#include "jit_page_ops.hpp"

#if defined(_WIN32)
#include <windows.h>
#elif defined(__APPLE__)
#include <pthread.h>
#include <sys/mman.h>
#else
#include <sys/mman.h>
#endif

#if !defined(_WIN32)
#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
#endif

namespace instraware::platform {

bool alloc_jit_page_region(jit_page_region* region, size_t size) {
  if (!region || size == 0) {
    return false;
  }

#if defined(_WIN32)
  region->data = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
  region->size = region->data ? size : 0;
  return region->data != nullptr;
#else
  int flags = MAP_PRIVATE | MAP_ANON;
  int prot = PROT_READ | PROT_WRITE;
#if defined(__APPLE__) && defined(__aarch64__)
  flags |= MAP_JIT;
  prot |= PROT_EXEC;
#endif
  void* ptr = mmap(nullptr, size, prot, flags, -1, 0);
  if (ptr == MAP_FAILED) {
    return false;
  }
  region->data = static_cast<uint8_t*>(ptr);
  region->size = size;
  return true;
#endif
}

bool set_jit_page_writable(jit_page_region* region) {
  if (!region || !region->data) {
    return false;
  }

#if defined(_WIN32)
  DWORD old_protect = 0;
  return VirtualProtect(region->data, region->size, PAGE_READWRITE, &old_protect) != 0;
#elif defined(__APPLE__) && defined(__aarch64__)
  pthread_jit_write_protect_np(0);
  return true;
#else
  return mprotect(region->data, region->size, PROT_READ | PROT_WRITE) == 0;
#endif
}

bool set_jit_page_executable(jit_page_region* region) {
  if (!region || !region->data) {
    return false;
  }

#if defined(_WIN32)
  DWORD old_protect = 0;
  const bool ok = VirtualProtect(region->data, region->size, PAGE_EXECUTE_READ, &old_protect) != 0;
  FlushInstructionCache(GetCurrentProcess(), region->data, region->size);
  return ok;
#elif defined(__APPLE__) && defined(__aarch64__)
  pthread_jit_write_protect_np(1);
  __builtin___clear_cache(reinterpret_cast<char*>(region->data), reinterpret_cast<char*>(region->data + region->size));
  return true;
#else
  const bool ok = mprotect(region->data, region->size, PROT_READ | PROT_EXEC) == 0;
  __builtin___clear_cache(reinterpret_cast<char*>(region->data), reinterpret_cast<char*>(region->data + region->size));
  return ok;
#endif
}

void free_jit_page_region(jit_page_region* region) {
  if (!region || !region->data) {
    return;
  }

#if defined(_WIN32)
  VirtualFree(region->data, 0, MEM_RELEASE);
#else
  munmap(region->data, region->size);
#endif
  region->data = nullptr;
  region->size = 0;
}

} // namespace instraware::platform
