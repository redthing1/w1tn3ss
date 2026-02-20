#pragma once

#include <cstdint>
#include <string>

#include "types.hpp"

namespace instraware {

uint64_t now_ns();
const char* platform_name();
const char* arch_name();
bool timeout_reached(const probe_context& ctx);
std::string mode_name(run_mode mode);
const char* tamper_state_name(tamper_state state);
uint64_t profile_iterations(const probe_spec& spec, run_profile profile);

} // namespace instraware
