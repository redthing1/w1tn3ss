#pragma once

#include "../core/runtime.hpp"
#include "../core/types.hpp"

namespace instraware::methods {

#if defined(_MSC_VER)
#define INSTRAWARE_NOINLINE __declspec(noinline)
#else
#define INSTRAWARE_NOINLINE __attribute__((noinline))
#endif

inline method_result make_method(const char* id, const char* expected) {
  method_result method;
  method.method_id = id;
  method.expected = expected;
  return method;
}

inline void mark_unsupported(
    method_result& method, const char* observed, const char* evidence_notes, bool is_tamper_method
) {
  method.status = method_status::unsupported;
  method.observed = observed ? observed : "unsupported";
  method.evidence_notes = evidence_notes ? evidence_notes : "";
  if (is_tamper_method) {
    method.tamper = tamper_state::blocked;
  }
}

inline void finalize_tamper_state(method_result& method, const probe_context& ctx, bool success) {
  if (ctx.mode != run_mode::instrumented) {
    method.tamper = tamper_state::not_attempted;
    return;
  }
  method.tamper = success ? tamper_state::succeeded : tamper_state::failed;
}

} // namespace instraware::methods
