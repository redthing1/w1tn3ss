#pragma once

#include <cstddef>
#include <cstdint>

namespace instraware::platform {

bool capture_stack_slots(uintptr_t* out, size_t count);
bool capture_backtrace_depth(size_t* depth, size_t max_frames = 64);

} // namespace instraware::platform
