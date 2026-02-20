#include "cli.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <iostream>
#include <sstream>

#include "runtime.hpp"

namespace instraware {
namespace {

std::string to_lower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
    return static_cast<char>(std::tolower(ch));
  });
  return value;
}

std::string trim(std::string value) {
  const auto begin = value.find_first_not_of(" \t\n\r");
  if (begin == std::string::npos) {
    return "";
  }
  const auto end = value.find_last_not_of(" \t\n\r");
  return value.substr(begin, end - begin + 1);
}

std::vector<std::string> split_csv(const std::string& text) {
  std::vector<std::string> out;
  std::stringstream stream{text};
  std::string item;
  while (std::getline(stream, item, ',')) {
    item = trim(item);
    if (!item.empty()) {
      out.push_back(to_lower(item));
    }
  }
  return out;
}

bool parse_profile(const std::string& value, run_profile* out) {
  if (!out) {
    return false;
  }
  const std::string normalized = to_lower(value);
  if (normalized == "quick") {
    *out = run_profile::quick;
    return true;
  }
  if (normalized == "full") {
    *out = run_profile::full;
    return true;
  }
  if (normalized == "stress") {
    *out = run_profile::stress;
    return true;
  }
  return false;
}

bool parse_mode(const std::string& value, run_mode* out) {
  if (!out) {
    return false;
  }
  const std::string normalized = to_lower(value);
  if (normalized == "native") {
    *out = run_mode::native;
    return true;
  }
  if (normalized == "instrumented") {
    *out = run_mode::instrumented;
    return true;
  }
  return false;
}

bool parse_u64(const char* text, uint64_t* out) {
  if (!text || !out || text[0] == '\0') {
    return false;
  }
  char* end = nullptr;
  const unsigned long long parsed = std::strtoull(text, &end, 10);
  if (end == nullptr || *end != '\0') {
    return false;
  }
  if (parsed > std::numeric_limits<uint64_t>::max()) {
    return false;
  }
  *out = static_cast<uint64_t>(parsed);
  return true;
}

} // namespace

void print_usage(std::ostream& out) {
  out << "instraware_qbdi_suite\n"
      << "  --profile=quick|full|stress\n"
      << "  --mode=native|instrumented\n"
      << "  --probe=<id[,id...]>\n"
      << "  --iterations=<n>\n"
      << "  --seed=<n>\n"
      << "  --timeout-ms=<n>\n"
      << "  --list-probes\n";
}

suite_options parse_suite_options(int argc, char** argv) {
  suite_options options;
  options.seed = now_ns();

  for (int i = 1; i < argc; ++i) {
    const char* arg = argv[i];
    if (std::strncmp(arg, "--profile=", 10) == 0) {
      if (!parse_profile(arg + 10, &options.profile)) {
        options.parse_error = std::string{"invalid --profile value: "} + (arg + 10);
        return options;
      }
    } else if (std::strncmp(arg, "--mode=", 7) == 0) {
      if (!parse_mode(arg + 7, &options.mode)) {
        options.parse_error = std::string{"invalid --mode value: "} + (arg + 7);
        return options;
      }
    } else if (std::strncmp(arg, "--probe=", 8) == 0) {
      auto list = split_csv(arg + 8);
      options.probe_filters.insert(options.probe_filters.end(), list.begin(), list.end());
    } else if (std::strncmp(arg, "--iterations=", 13) == 0) {
      if (!parse_u64(arg + 13, &options.iterations)) {
        options.parse_error = std::string{"invalid --iterations value: "} + (arg + 13);
        return options;
      }
    } else if (std::strncmp(arg, "--seed=", 7) == 0) {
      if (!parse_u64(arg + 7, &options.seed)) {
        options.parse_error = std::string{"invalid --seed value: "} + (arg + 7);
        return options;
      }
    } else if (std::strncmp(arg, "--timeout-ms=", 13) == 0) {
      if (!parse_u64(arg + 13, &options.timeout_ms)) {
        options.parse_error = std::string{"invalid --timeout-ms value: "} + (arg + 13);
        return options;
      }
    } else if (std::strcmp(arg, "--list-probes") == 0) {
      options.list_probes = true;
    } else if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0) {
      options.show_help = true;
    } else {
      options.parse_error = std::string{"unknown option: "} + arg;
      return options;
    }
  }

  return options;
}

bool is_selected(const std::vector<std::string>& filters, const std::string& probe_id) {
  if (filters.empty()) {
    return true;
  }
  std::string normalized = probe_id;
  std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](unsigned char ch) {
    return static_cast<char>(std::tolower(ch));
  });
  return std::find(filters.begin(), filters.end(), normalized) != filters.end();
}

} // namespace instraware
