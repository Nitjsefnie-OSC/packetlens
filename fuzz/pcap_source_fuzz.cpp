#include "rules.hpp"

#include <packetlens/capture/pcap_source.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <unistd.h>

using packetlens::PcapSource;
using packetlens::RawFrame;
using packetlens::fuzz::kMaximumCapturedLength;
using packetlens::fuzz::require;

namespace {
    constexpr std::size_t kFileHeaderSize = 24;
    constexpr std::size_t kRecordHeaderSize = 16;

    // A file in memory with a name that PcapSource can open. All runs share one, which is faster.
    class MemoryFile {
        int fd_;
        std::string path_;
    public:
        MemoryFile()
            : fd_(::memfd_create("pcap_source_fuzz", MFD_CLOEXEC)),
              path_("/proc/self/fd/" + std::to_string(fd_)) {
            // Otherwise every run would end at "failed to open file" and test nothing.
            require(fd_ != -1 && ::access(path_.c_str(), R_OK) == 0, "the memory file can be opened");
        }
        ~MemoryFile() { ::close(fd_); }
        MemoryFile(const MemoryFile&) = delete;
        MemoryFile& operator=(const MemoryFile&) = delete;

        const std::string& path() const { return path_; }

        void replace(std::span<const std::uint8_t> bytes) {
            const auto size = static_cast<ssize_t>(bytes.size());
            require(::pwrite(fd_, bytes.data(), bytes.size(), 0) == size
                        && ::ftruncate(fd_, size) == 0,
                    "the memory file can be written");
        }
    };

    // The state of a frame before receive(), to see whether receive() changed it.
    const RawFrame kUnchanged{
        {0xaa}, 42, std::chrono::system_clock::time_point{std::chrono::seconds{42}}};

    struct Result {
        std::size_t packets{0};
        bool failed{false};
    };

    Result read_packets(PcapSource& source, const std::string& path,
                        std::span<const std::uint8_t> input) {
        Result result;
        RawFrame frame = kUnchanged;
        try {
            source.open();
            std::size_t offset = kFileHeaderSize;
            while (source.receive(frame)) {
                ++result.packets;
                offset += kRecordHeaderSize;
                require(frame.data.size() <= kMaximumCapturedLength,
                        "a frame has at most 65536 captured bytes");
                require(frame.data.size() <= frame.original_length,
                        "the captured length is at most the original length");
                require(offset <= input.size() && frame.data.size() <= input.size() - offset
                            && std::equal(frame.data.begin(), frame.data.end(),
                                          input.begin() + static_cast<std::ptrdiff_t>(offset)),
                        "a frame has the bytes of its record");
                offset += frame.data.size();
                frame = kUnchanged;
            }
            require(offset == input.size(), "input ends only after a whole record");
        } catch (const std::runtime_error& error) {
            // The name also tells the documented error from other types based on runtime_error.
            require(std::string_view(error.what()).starts_with(path + ": "),
                    "an error starts with the file name");
            result.failed = true;
        }
        require(frame.data == kUnchanged.data
                    && frame.original_length == kUnchanged.original_length
                    && frame.timestamp == kUnchanged.timestamp,
                "a frame is unchanged at the end of input and after an error");
        return result;
    }
}

// Input: the bytes of a PCAP file.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static MemoryFile file;
    const std::span<const std::uint8_t> input(data, size);
    file.replace(input);

    PcapSource source(file.path());
    const auto first = read_packets(source, file.path(), input);
    if (first.failed) {
        // open() throws std::logic_error, which stops the target, if the source is still open.
        const auto second = read_packets(source, file.path(), input);
        require(second.failed && second.packets == first.packets,
                "open() restarts from the beginning after an error");
    }
    return 0;
}
