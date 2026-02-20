#include <iostream>

#include "../core/cli.hpp"
#include "../core/suite_runner.hpp"

int main(int argc, char** argv) {
  using namespace instraware;

  const suite_options options = parse_suite_options(argc, argv);

  if (!options.parse_error.empty()) {
    std::cerr << "error: " << options.parse_error << "\n";
    print_usage(std::cerr);
    return 2;
  }

  if (options.show_help) {
    print_usage(std::cout);
    return 0;
  }

  if (options.list_probes) {
    print_probe_list(std::cout);
    return 0;
  }

  return run_suite(options, std::cout);
}
