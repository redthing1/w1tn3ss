#pragma once

#include <cstddef>
#include <cstdint>

namespace instraware::platform {

struct jit_page_region {
  uint8_t* data = nullptr;
  size_t size = 0;
};

bool alloc_jit_page_region(jit_page_region* region, size_t size);
bool set_jit_page_writable(jit_page_region* region);
bool set_jit_page_executable(jit_page_region* region);
void free_jit_page_region(jit_page_region* region);

} // namespace instraware::platform
