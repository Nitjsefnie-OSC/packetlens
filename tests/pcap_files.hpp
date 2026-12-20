#ifndef PCAP_FILES_HPP
#define PCAP_FILES_HPP

#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/capture/raw_frame.hpp>
#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace packetlens::test {
    /// An empty file that only this test uses. The destructor deletes it.
    class TempFile {
    public:
        std::string path;
        TempFile() {
            auto pattern = (std::filesystem::temp_directory_path() / "packetlens-pcap-XXXXXX").string();
            const int fd = ::mkstemp(pattern.data());
            if (fd == -1) { throw std::runtime_error("cannot create temporary file"); }
            ::close(fd);
            path = pattern;
        }
        ~TempFile() {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
        TempFile(const TempFile&) = delete;
        TempFile& operator=(const TempFile&) = delete;
    };

    /// Checks that the PCAP file contains exactly these frames.
    inline void expect_frames(const std::string& path, const std::vector<RawFrame>& expected) {
        PcapSource source(path);
        source.open();
        for (std::size_t i = 0; i < expected.size(); ++i) {
            CAPTURE(i);
            RawFrame frame;
            REQUIRE(source.receive(frame));
            CHECK(frame.data == expected[i].data);
            CHECK(frame.timestamp == expected[i].timestamp);
            CHECK(frame.original_length == expected[i].original_length);
        }
        RawFrame frame;
        CHECK_FALSE(source.receive(frame));
    }
}

#endif
