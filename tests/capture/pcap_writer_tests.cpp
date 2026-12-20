#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/capture/pcap_writer.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_exception.hpp>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
using Catch::Matchers::Message;
using packetlens::PcapSource;
using packetlens::PcapWriter;
using packetlens::RawFrame;
using Bytes = std::vector<std::uint8_t>;
using namespace std::chrono_literals;

RawFrame make_frame(Bytes data, std::chrono::nanoseconds elapsed, std::size_t original_length) {
    RawFrame frame;
    frame.data = std::move(data);
    frame.original_length = original_length;
    frame.timestamp = std::chrono::system_clock::time_point{
        std::chrono::duration_cast<std::chrono::system_clock::duration>(elapsed)};
    return frame;
}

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

void expect_frames(const std::string& path, const std::vector<RawFrame>& expected) {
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

TEST_CASE("PCAP frames are equal after writing and reading", "[pcap]") {
    const std::vector<RawFrame> frames{
        make_frame({0x42}, 1700000000s + 123456789ns, 1),
        make_frame({}, 1700000000s + 123456790ns, 0),
        make_frame({0, 0x80, 0xff}, 1700000001s + 1ns, 1514),
        make_frame(Bytes(65536, 0xa5), 1700000001s + 999999999ns, 65536),
        make_frame({}, 1700000002s, 60),
        make_frame({0xff, 0, 0x0a, 0x0d, 0x80}, 1700000001s, 5),
    };
    TempFile file;
    PcapWriter writer(file.path);
    writer.open();
    for (const auto& frame : frames) {
        writer.write(frame);
    }
    writer.close();
    expect_frames(file.path, frames);
}

TEST_CASE("PCAP writer produces little-endian nanosecond files", "[pcap]") {
    TempFile file;
    PcapWriter writer(file.path);
    writer.open();
    writer.write(make_frame({0, 0x80, 0xff}, 1700000000s + 123456789ns, 1514));
    writer.close();

    std::ifstream input(file.path, std::ios::binary);
    const Bytes written(std::istreambuf_iterator<char>(input), {});
    CHECK(written == Bytes{
        0x4d,0x3c,0xb2,0xa1, 2,0, 4,0, 0,0,0,0, 0,0,0,0, 0,0,1,0, 1,0,0,0,
        0x00,0xf1,0x53,0x65, 0x15,0xcd,0x5b,0x07, 3,0,0,0, 0xea,0x05,0,0,
        0,0x80,0xff
    });
}

TEST_CASE("PCAP writer accepts the smallest and largest field values", "[pcap]") {
    const std::vector<RawFrame> frames{
        make_frame({1}, 0ns, 1),
        make_frame({2}, 4294967295s + 999999999ns, 4294967295),
    };
    TempFile file;
    PcapWriter writer(file.path);
    writer.open();
    for (const auto& frame : frames) {
        writer.write(frame);
    }
    writer.close();
    expect_frames(file.path, frames);
}

TEST_CASE("PCAP writer refuses unsupported frames and stays open", "[pcap]") {
    const auto good = make_frame({1, 2, 3}, 1s, 3);
    auto bad = good;
    std::string message;
    SECTION("too many captured bytes") {
        bad = make_frame(Bytes(65537), 1s, 65537);
        message = "frame exceeds supported limit of 65536 bytes";
    }
    SECTION("original length smaller than captured length") {
        bad.original_length = 2;
        message = "original length is smaller than captured length";
    }
    SECTION("original length above 32 bits") {
        bad.original_length = 4294967296;
        message = "original length does not fit in PCAP";
    }
    SECTION("just before 1970") {
        bad = make_frame({1}, -1ns, 1);
        message = "timestamp does not fit in PCAP";
    }
    SECTION("earliest possible time") {
        bad = make_frame({1}, std::chrono::nanoseconds::min(), 1);
        message = "timestamp does not fit in PCAP";
    }
    SECTION("seconds above 32 bits") {
        bad = make_frame({1}, 4294967296s, 1);
        message = "timestamp does not fit in PCAP";
    }
    TempFile file;
    PcapWriter writer(file.path);
    writer.open();
    writer.write(good);
    CHECK_THROWS_MATCHES(writer.write(bad), std::runtime_error,
                         Message(file.path + ": " + message));
    writer.write(good);
    writer.close();
    expect_frames(file.path, {good, good});
}

TEST_CASE("PCAP writer reports a full disk and can reopen", "[pcap]") {
    // /dev/full accepts no data, like a full disk.
    PcapWriter writer("/dev/full");
    const auto error = Message("/dev/full: failed to write file");
    const auto small = make_frame({1}, 1s, 1);
    writer.open();
    SECTION("buffered data fails on close") {
        writer.write(small);
        CHECK_THROWS_MATCHES(writer.close(), std::runtime_error, error);
    }
    SECTION("large data fails on write") {
        CHECK_THROWS_MATCHES(writer.write(make_frame(Bytes(65536), 1s, 65536)),
                             std::runtime_error, error);
    }
    CHECK_THROWS_AS(writer.write(small), std::logic_error);
    CHECK_NOTHROW(writer.close());
    CHECK_NOTHROW(writer.open());
}

TEST_CASE("PCAP writer destructor closes the file and ignores errors", "[pcap]") {
    const auto frame = make_frame({1}, 1s, 1);
    const auto write_without_close = [&frame](const std::string& path) {
        PcapWriter writer(path);
        writer.open();
        writer.write(frame);
    };
    TempFile file;
    write_without_close(file.path);
    expect_frames(file.path, {frame});
    CHECK_NOTHROW(write_without_close("/dev/full"));
}

TEST_CASE("PCAP writer replaces the file each time it is opened", "[pcap]") {
    const auto first = make_frame({1, 2, 3}, 1s, 3);
    const auto second = make_frame({4}, 2s, 1);
    TempFile file;
    PcapWriter writer(file.path);
    CHECK_NOTHROW(writer.close());
    CHECK_THROWS_AS(writer.write(first), std::logic_error);
    writer.open();
    CHECK_THROWS_AS(writer.open(), std::logic_error);
    writer.write(first);
    writer.close();
    expect_frames(file.path, {first});
    CHECK_THROWS_AS(writer.write(first), std::logic_error);
    writer.open();
    writer.write(second);
    writer.close();
    expect_frames(file.path, {second});
}

TEST_CASE("PCAP writer reports files that cannot be opened", "[pcap]") {
    TempFile file;
    const auto path = file.path + "-missing/out.pcap";
    PcapWriter writer(path);
    CHECK_THROWS_MATCHES(writer.open(), std::runtime_error,
                         Message(path + ": failed to open file"));
    CHECK_THROWS_AS(writer.write(make_frame({1}, 1s, 1)), std::logic_error);
    PcapWriter unnamed("");
    CHECK_THROWS_AS(unnamed.open(), std::runtime_error);
}
