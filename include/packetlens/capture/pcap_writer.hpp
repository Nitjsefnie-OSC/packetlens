#ifndef PCAP_WRITER_HPP
#define PCAP_WRITER_HPP

#include <packetlens/capture/raw_frame.hpp>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <cstdint>

namespace packetlens {
    /// Writes Ethernet frames to a PCAP file that PcapSource can read.
    /// Writes are buffered, so an error may appear only in close().
    /// Call close() to see it: the destructor closes the file but ignores errors.
    class PcapWriter {
        std::string file_name_;
        std::ofstream file_;

        /// Throws std::runtime_error with the file name before the message.
        [[noreturn]] void fail(const std::string& message) const;
        /// On failure, closes the writer and throws.
        void write_bytes(std::span<const std::uint8_t> bytes);
    public:
        explicit PcapWriter(std::string_view file_name);

        // Not movable either: move assignment would lose an error from closing the old file.
        PcapWriter(const PcapWriter&) = delete;
        PcapWriter& operator=(const PcapWriter&) = delete;

        /// Replaces an existing file.
        void open();
        /// Writes the frame with its timestamp in nanoseconds and its original length.
        /// Throws std::runtime_error in two cases. A frame that the format or PcapSource
        /// does not support is not written, and the writer stays open. After an I/O
        /// failure, the writer is closed.
        void write(const RawFrame& frame);
        /// Throws std::runtime_error if some data could not be written. The writer is
        /// closed in any case. Does nothing if the writer is not open.
        void close();

        ~PcapWriter() = default;
    };
}

#endif
