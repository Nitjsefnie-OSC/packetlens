#ifndef FUZZ_RULES_HPP
#define FUZZ_RULES_HPP

#include <cstddef>
#include <cstdio>
#include <cstdlib>

namespace packetlens::fuzz {
    /// No source returns a frame with more captured bytes.
    constexpr std::size_t kMaximumCapturedLength = 65536;

    /// Stops the target, so that libFuzzer saves the input. NDEBUG would remove an assert.
    inline void require(bool holds, const char* rule) {
        if (!holds) {
            std::fprintf(stderr, "broken rule: %s\n", rule);
            std::abort();
        }
    }
}

#endif
