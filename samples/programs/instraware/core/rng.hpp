#pragma once

#include <cstdint>

namespace instraware {

class xorshift64 {
public:
  explicit xorshift64(uint64_t seed) : state_(seed == 0 ? 0x9e3779b97f4a7c15ULL : seed) {}

  uint64_t next() {
    uint64_t x = state_;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state_ = x;
    return state_;
  }

private:
  uint64_t state_;
};

} // namespace instraware
