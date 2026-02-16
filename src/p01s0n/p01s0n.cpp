#include "p01s0n.hpp"
#include "p01s0n_config.hpp"

#include <filesystem>
#include <fstream>
#include <optional>

#include <redlog.hpp>
#include "p1ll/p1ll.hpp"
#include "p1ll/scripting/script_engine_factory.hpp"

namespace p01s0n {
namespace {

void configure_verbosity(int verbose) {
  if (verbose >= 4) {
    redlog::set_level(redlog::level::pedantic);
  } else if (verbose >= 3) {
    redlog::set_level(redlog::level::debug);
  } else if (verbose >= 2) {
    redlog::set_level(redlog::level::trace);
  } else if (verbose >= 1) {
    redlog::set_level(redlog::level::verbose);
  } else {
    redlog::set_level(redlog::level::info);
  }
}

std::optional<std::string> load_script_file(const std::string& script_path) {
  std::ifstream file(script_path);
  if (!file.is_open()) {
    return std::nullopt;
  }

  std::string script_content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  return script_content;
}

int run_dynamic_cure(redlog::logger& logger, const std::string& script_path) {
  auto script_content = load_script_file(script_path);
  if (!script_content.has_value()) {
    logger.err("failed to open script file", redlog::field("path", script_path));
    return 1;
  }

  auto script_engine = p1ll::scripting::ScriptEngineFactory::create();
  if (!script_engine) {
    logger.err("failed to create script engine");
    return 1;
  }

  try {
    auto session = p1ll::engine::session::for_process();
    auto result = script_engine->execute_script(session, *script_content);

    if (result.ok() && result.value.success) {
      logger.inf(
          "dynamic cure completed successfully", redlog::field("patches_applied", result.value.applied),
          redlog::field("patches_failed", result.value.failed)
      );
      return 0;
    }

    logger.err(
        "dynamic cure failed", redlog::field("patches_applied", result.value.applied),
        redlog::field("patches_failed", result.value.failed),
        redlog::field("error_count", result.value.diagnostics.size())
    );

    for (const auto& error : result.value.diagnostics) {
      logger.err("cure error", redlog::field("message", error.message));
    }
    if (!result.ok() && !result.status_info.message.empty()) {
      logger.err("cure error", redlog::field("message", result.status_info.message));
    }
    return 1;
  } catch (const std::exception& e) {
    logger.err("exception during dynamic cure", redlog::field("what", e.what()));
    return 1;
  }
}

} // namespace

int p01s0n_run() {
  p01s0n_config config = p01s0n_config::discover();
  configure_verbosity(config.verbose);

  auto log = redlog::get_logger("p01s0n");

  log.inf("p01s0n dynamic patcher starting", redlog::field("config_source", config.source_string()));

  if (config.script_path.empty()) {
    log.warn("no cure script configured", redlog::field("config_source", config.source_string()));
    return 0;
  }

  log.inf("found cure script", redlog::field("path", config.script_path));

  if (!std::filesystem::exists(config.script_path)) {
    log.err("script file does not exist", redlog::field("path", config.script_path));
    return 1;
  }

  log.inf("executing dynamic cure script", redlog::field("script", config.script_path));

  return run_dynamic_cure(log, config.script_path);
}

} // namespace p01s0n

// platform-specific library initializers
#ifdef _WIN32
// windows dll entry point
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
  switch (ul_reason_for_call) {
  case DLL_PROCESS_ATTACH:
    // run p01s0n when dll is loaded
    p01s0n::p01s0n_run();
    break;
  case DLL_THREAD_ATTACH:
  case DLL_THREAD_DETACH:
  case DLL_PROCESS_DETACH:
    break;
  }
  return TRUE;
}

#else
// unix (darwin/linux) constructor attribute
__attribute__((constructor)) static void p01s0n_init() {
  // run p01s0n when shared library is loaded
  p01s0n::p01s0n_run();
}

#endif
