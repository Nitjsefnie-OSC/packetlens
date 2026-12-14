#ifndef RAW_FRAME_HPP
#define RAW_FRAME_HPP

#include <cstddef>
#include <cstdint>
#include <vector>
#include <chrono>

namespace packetlens {
    /**
     * @brief Represents a raw network frame with metadata
     * 
     * RawFrame contains the raw byte data of a captured network packet
     * along with timing information.
     */
    class RawFrame {
    public:
        std::vector<std::uint8_t> data;                       ///< Captured packet bytes
        /// Packet length on the network. Larger than data.size() if the capture was shortened.
        std::size_t original_length{0};
        std::chrono::system_clock::time_point timestamp;      ///< Capture timestamp
    };
}

#endif