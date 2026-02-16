#pragma once

#include <string>

#ifdef _WIN32
#define P01S0N_API __declspec(dllexport)
#else
#define P01S0N_API __attribute__((visibility("default")))
#endif

namespace p01s0n {

/**
 * @brief Main entry point for p01s0n dynamic patching
 *
 * This function is called automatically when the library is loaded
 * via preload injection. It discovers configuration in this order:
 * 1) POISON_CURE environment variable, 2) p01s0n.conf, 3) auto-discovered cure script.
 * If a script is found it is executed against the current process.
 *
 * @return 0 on success, non-zero on failure
 */
P01S0N_API int p01s0n_run();

} // namespace p01s0n
