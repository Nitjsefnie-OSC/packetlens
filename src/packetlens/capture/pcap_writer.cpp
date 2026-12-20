#include <packetlens/capture/pcap_writer.hpp>
#include <stdexcept>
#include <array>
#include <chrono>
#include <cstddef>
#include <limits>

using packetlens::PcapWriter;

namespace {
    // PcapSource does not read larger frames.
    constexpr std::uint32_t MAX_CAPTURED_LENGTH = 65536;
    constexpr std::uint32_t MAX_FIELD = std::numeric_limits<std::uint32_t>::max();

    // All fields are little-endian.
    constexpr std::array<std::uint8_t, 24> FILE_HEADER{
        0x4d, 0x3c, 0xb2, 0xa1, // magic number for nanosecond timestamps
        2, 0, 4, 0,             // version 2.4
        0, 0, 0, 0,             // unused
        0, 0, 0, 0,             // unused
        0, 0, 1, 0,             // snapshot length: 65536
        1, 0, 0, 0              // link type: Ethernet
    };

    void put_u32_le(std::span<std::uint8_t> data, std::size_t offset, std::uint32_t value) {
        data[offset] = static_cast<std::uint8_t>(value);
        data[offset + 1] = static_cast<std::uint8_t>(value >> 8);
        data[offset + 2] = static_cast<std::uint8_t>(value >> 16);
        data[offset + 3] = static_cast<std::uint8_t>(value >> 24);
    }
}

PcapWriter::PcapWriter(std::string_view file_name)
    :file_name_(file_name) {

}

void PcapWriter::fail(const std::string& message) const {
    throw std::runtime_error(file_name_ + ": " + message);
}

void PcapWriter::write_bytes(std::span<const std::uint8_t> bytes) {
    file_.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    if (!file_) {
        // The stream remembers the error, so close() throws.
        close();
    }
}

void PcapWriter::open() {
    if (file_.is_open()) {
        throw std::logic_error("pcap writer is already open");
    }
    if (file_name_.empty()) {
        throw std::runtime_error("pcap file name is empty");
    }

    file_.open(file_name_, std::ios::binary | std::ios::trunc);
    if (!file_) {
        file_.clear();
        fail("failed to open file");
    }

    write_bytes(FILE_HEADER);
}

void PcapWriter::write(const RawFrame& frame) {
    if (!file_.is_open()) {
        throw std::logic_error("pcap writer is not open");
    }

    // Check everything before writing, so that a refused frame leaves the file valid.
    if (frame.data.size() > MAX_CAPTURED_LENGTH) {
        fail("frame exceeds supported limit of 65536 bytes");
    }
    if (frame.original_length < frame.data.size()) {
        fail("original length is smaller than captured length");
    }
    if (frame.original_length > MAX_FIELD) {
        fail("original length does not fit in PCAP");
    }
    const auto elapsed = frame.timestamp.time_since_epoch();
    // Unlike duration_cast, floor does not round times just before 1970 up to 0.
    const auto seconds = std::chrono::floor<std::chrono::seconds>(elapsed);
    if (seconds.count() < 0 || seconds.count() > MAX_FIELD) {
        fail("timestamp does not fit in PCAP");
    }
    const auto nanoseconds =
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed - seconds);

    std::array<std::uint8_t, 16> header{};
    put_u32_le(header, 0, static_cast<std::uint32_t>(seconds.count()));
    put_u32_le(header, 4, static_cast<std::uint32_t>(nanoseconds.count()));
    put_u32_le(header, 8, static_cast<std::uint32_t>(frame.data.size()));
    put_u32_le(header, 12, static_cast<std::uint32_t>(frame.original_length));
    write_bytes(header);
    write_bytes(frame.data);
}

void PcapWriter::close() {
    if (!file_.is_open()) {
        return;
    }

    // Writes the buffered data, so a full disk may be noticed only here.
    file_.close();
    const bool failed = file_.fail();
    file_.clear();
    if (failed) {
        fail("failed to write file");
    }
}
