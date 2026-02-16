#include "p01s0n_config.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string_view>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <limits.h>
#include <unistd.h>
#endif

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "../p1ll/scripting/script_engine_factory.hpp"

namespace p01s0n {
namespace {

constexpr auto kDefaultConfigFileName = "p01s0n.conf";
constexpr auto kCureScriptBasename = "cure";

using path = std::filesystem::path;

std::string trim_whitespace(std::string_view input) {
  const auto first = input.find_first_not_of(" \t\r");
  if (first == std::string::npos) {
    return {};
  }

  const auto last = input.find_last_not_of(" \t\r");
  return std::string(input.substr(first, last - first + 1));
}

void append_absolute_unique(std::vector<path>& items, const path& item) {
  std::error_code ec;
  const auto absolute = std::filesystem::absolute(item, ec);
  if (ec) {
    return;
  }

  if (std::find(items.begin(), items.end(), absolute) == items.end()) {
    items.push_back(absolute);
  }
}

std::vector<path> collect_ancestor_dirs(path start) {
  std::vector<path> result;
  while (!start.empty()) {
    result.push_back(start);
    const auto parent = start.parent_path();
    if (parent == start) {
      break;
    }
    start = parent;
  }

  return result;
}

} // namespace

std::optional<std::filesystem::path> p01s0n_config::current_executable_path() {
  std::error_code ec;
#ifdef _WIN32
  std::vector<wchar_t> buffer(32768, L'\0');
  const DWORD size = static_cast<DWORD>(buffer.size());
  const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), size);
  if (written == 0 || written >= size) {
    return std::nullopt;
  }
  return path(std::wstring(buffer.data()));
#else
  std::array<char, PATH_MAX> buffer{};
#if defined(__APPLE__)
  uint32_t path_size = 0;
  if (_NSGetExecutablePath(nullptr, &path_size) != -1 || path_size == 0) {
    return std::nullopt;
  }

  std::string executable_path(path_size, '\0');
  if (_NSGetExecutablePath(executable_path.data(), &path_size) != 0) {
    return std::nullopt;
  }
  executable_path.resize(std::strlen(executable_path.data()));
  return std::filesystem::weakly_canonical(executable_path, ec);
#elif defined(__linux__)
  const ssize_t size = readlink("/proc/self/exe", buffer.data(), buffer.size() - 1);
  if (size <= 0) {
    return std::nullopt;
  }
  buffer[size] = '\0';
  return std::filesystem::weakly_canonical(std::string(buffer.data()), ec);
#else
  (void) buffer;
  return std::nullopt;
#endif
#endif
}

std::vector<path> p01s0n_config::config_search_paths() {
  std::vector<path> candidates;
  candidates.emplace_back(kDefaultConfigFileName);

  if (auto exe_path = current_executable_path()) {
    for (const auto& dir : collect_ancestor_dirs(exe_path->parent_path())) {
      candidates.push_back(dir / kDefaultConfigFileName);
    }
  }

  std::vector<path> paths;
  for (const auto& candidate : candidates) {
    append_absolute_unique(paths, candidate);
  }

  return paths;
}

std::vector<path> p01s0n_config::script_search_roots() {
  std::vector<path> candidates;

  std::error_code ec;
  const auto cwd = std::filesystem::current_path(ec);
  if (!ec) {
    candidates.push_back(cwd);
  }

  if (auto exe_path = current_executable_path()) {
    for (const auto& dir : collect_ancestor_dirs(exe_path->parent_path())) {
      candidates.push_back(dir);
    }
  }

  std::vector<path> roots;
  for (const auto& candidate : candidates) {
    append_absolute_unique(roots, candidate);
  }

  return roots;
}

std::string p01s0n_config::resolve_script_path(const std::string& value, const path& base_dir) {
  if (value.empty()) {
    return value;
  }

  const path script_path(value);
  if (script_path.is_absolute() || base_dir.empty()) {
    return value;
  }

  return path(base_dir / script_path).lexically_normal().string();
}

p01s0n_config p01s0n_config::from_environment() {
  p01s0n_config config;
  bool has_verbose = false;

  if (const char* verbose_env = std::getenv("POISON_VERBOSE")) {
    config.verbose = std::atoi(verbose_env);
    has_verbose = true;
  }

  if (const char* script_env = std::getenv("POISON_CURE"); script_env && *script_env) {
    config.source = config_source::environment;
    config.script_path = script_env;
    return config;
  }

  if (has_verbose) {
    config.source = config_source::environment;
  }

  return config;
}

std::optional<p01s0n_config> p01s0n_config::from_config_file(const std::string& config_path) {
  if (!std::filesystem::exists(config_path)) {
    return std::nullopt;
  }

  std::ifstream file(config_path);
  if (!file.is_open()) {
    return std::nullopt;
  }

  p01s0n_config config;
  config.source = config_source::config_file;

  std::string line;
  const path base_dir = path(config_path).parent_path();
  while (std::getline(file, line)) {
    auto comment = line.find('#');
    if (comment != std::string::npos) {
      line.erase(comment);
    }

    line = trim_whitespace(line);
    if (line.empty()) {
      continue;
    }

    const auto pos = line.find('=');
    if (pos == std::string::npos) {
      continue;
    }

    const auto key = trim_whitespace(line.substr(0, pos));
    const auto value = trim_whitespace(line.substr(pos + 1));
    if (key == "script") {
      config.script_path = resolve_script_path(value, base_dir);
    } else if (key == "verbose") {
      config.verbose = std::atoi(value.c_str());
    }
  }

  return config;
}

std::optional<p01s0n_config> p01s0n_config::from_auto_discovery() {
  for (const auto& root : script_search_roots()) {
    for (const auto& ext : p1ll::scripting::ScriptEngineFactory::get_supported_extensions()) {
      const auto candidate = root / (kCureScriptBasename + ext);
      if (std::filesystem::exists(candidate)) {
        p01s0n_config config;
        config.source = config_source::auto_discovery;
        config.script_path = candidate.string();
        return config;
      }
    }
  }

  return std::nullopt;
}

p01s0n_config p01s0n_config::discover() {
  const auto environment_config = from_environment();
  if (!environment_config.script_path.empty()) {
    return environment_config;
  }

  for (const auto& path : config_search_paths()) {
    if (auto config = from_config_file(path.string())) {
      return *config;
    }
  }

  if (auto config = from_auto_discovery()) {
    return *config;
  }

  return environment_config;
}

const char* p01s0n_config::source_string() const {
  switch (source) {
  case config_source::config_file:
    return "config_file";
  case config_source::auto_discovery:
    return "auto_discovery";
  case config_source::environment:
    return "environment";
  case config_source::none:
  default:
    return "none";
  }
}

} // namespace p01s0n
