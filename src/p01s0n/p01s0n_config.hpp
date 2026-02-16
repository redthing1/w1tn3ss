#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace p01s0n {

struct p01s0n_config {
  int verbose = 0;
  std::string script_path = "";

  enum class config_source { none, config_file, auto_discovery, environment };

  config_source source = config_source::none;

  static p01s0n_config from_environment();
  static std::optional<p01s0n_config> from_config_file(const std::string& config_path = "p01s0n.conf");
  static std::optional<p01s0n_config> from_auto_discovery();
  static p01s0n_config discover();

  const char* source_string() const;

private:
  static std::optional<std::filesystem::path> current_executable_path();
  static std::vector<std::filesystem::path> config_search_paths();
  static std::vector<std::filesystem::path> script_search_roots();
  static std::string resolve_script_path(const std::string& value, const std::filesystem::path& base_dir);
};

} // namespace p01s0n
