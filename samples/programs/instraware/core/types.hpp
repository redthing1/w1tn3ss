#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace instraware {

enum class run_profile { quick, full, stress };
enum class run_mode { native, instrumented };
enum class tamper_state { not_attempted, blocked, succeeded, failed };
enum class method_status { ok, unsupported };

struct method_result {
  std::string method_id;
  std::string expected;
  std::string observed;
  method_status status = method_status::ok;
  bool detected = false;
  tamper_state tamper = tamper_state::not_attempted;
  uint64_t anomalies = 0;
  std::string evidence_notes;
};

struct probe_context {
  run_mode mode = run_mode::native;
  uint64_t iterations = 0;
  uint64_t seed = 0;
  uint64_t deadline_ns = 0;
};

struct probe_result {
  std::string probe_id;
  std::string platform;
  std::string arch;
  std::string artifact_class;
  std::string threat_class;
  std::string surface;
  std::string mode;
  uint64_t iterations = 0;
  uint64_t anomalies = 0;
  double score = 0.0;
  double confidence = 0.0;
  uint64_t duration_ns = 0;
  uint64_t seed = 0;
  std::string verdict;
  std::string severity;
  std::string notes;
  std::vector<method_result> method_results;
};

using probe_run_fn = probe_result (*)(const probe_context&);

struct probe_spec {
  std::string id;
  std::string artifact_class;
  std::string threat_class;
  std::string surface;
  std::string severity;
  uint64_t quick_iterations = 0;
  uint64_t full_iterations = 0;
  uint64_t stress_iterations = 0;
  probe_run_fn run = nullptr;
};

} // namespace instraware
