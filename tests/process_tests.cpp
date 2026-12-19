#include <packetlens/process.hpp>
#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <utility>
#include <vector>

using packetlens::FormatOptions;
using packetlens::PacketSource;
using packetlens::RawFrame;
using packetlens::process;

namespace {
// Returns the given frames in order and counts how it is used.
class FakeSource : public PacketSource {
public:
    std::vector<RawFrame> frames;
    std::size_t throw_on_read = 0; // 1 is the first read, 0 means never.
    std::size_t reads = 0;
    std::size_t opens = 0;
    std::size_t closes = 0;

    explicit FakeSource(std::vector<RawFrame> input) : frames(std::move(input)) {}

    void open() override { ++opens; }
    void close() override { ++closes; }
    bool receive(RawFrame& frame) override {
        ++reads;
        if (reads == throw_on_read) { throw std::runtime_error("read failed"); }
        if (reads > frames.size()) { return false; }
        frame = frames[reads - 1];
        return true;
    }
};

// An Ethernet frame with an unknown EtherType. The size identifies it in the output.
RawFrame ethernet(std::size_t size) {
    RawFrame frame;
    frame.data.resize(size);
    frame.data.at(12) = 0x88;
    frame.data.at(13) = 0xb5;
    return frame;
}

// A complete UDP/IPv4 frame: src 02:00:00:00:00:01, dst 02:00:00:00:00:02.
RawFrame udp_frame() {
    RawFrame frame;
    frame.data.assign(42, 0);
    frame.data[0] = 2;
    frame.data[5] = 2;
    frame.data[6] = 2;
    frame.data[11] = 1;
    frame.data[12] = 0x08;
    frame.data[14] = 0x45;
    frame.data[17] = 28;
    frame.data[22] = 64;
    frame.data[23] = 17;
    frame.data[26] = 192;
    frame.data[28] = 2;
    frame.data[29] = 1;
    frame.data[30] = 198;
    frame.data[31] = 51;
    frame.data[32] = 100;
    frame.data[33] = 2;
    frame.data[34] = 0x9c;
    frame.data[35] = 0x40;
    frame.data[36] = 0x23;
    frame.data[37] = 0x28;
    frame.data[39] = 8;
    return frame;
}

// Rejects every character, like a full disk with no buffering.
class FailingWrite : public std::streambuf {};

// Accepts text but fails when flushed, like a full disk behind a buffer.
class FailingFlush : public std::stringbuf {
    int sync() override { return -1; }
};

std::string line(std::size_t size) {
    return "00:00:00.000000 Ethernet, ethertype 0x88b5, captured "
        + std::to_string(size) + " bytes\n";
}
}

TEST_CASE("process writes nothing for an empty source", "[process]") {
    FakeSource source({});
    std::ostringstream out;
    CHECK(process(source, out, 0) == 0);
    CHECK(out.str().empty());
    CHECK(source.reads == 1);
}

TEST_CASE("process does not read past the limit", "[process]") {
    FakeSource source({ethernet(20), ethernet(21), ethernet(22)});
    std::ostringstream out;
    CHECK(process(source, out, 2) == 2);
    CHECK(out.str() == line(20) + line(21));
    CHECK(source.reads == 2);
}

TEST_CASE("process without a limit reads until end of input", "[process]") {
    FakeSource source({ethernet(20), ethernet(21), ethernet(22)});
    std::ostringstream out;
    CHECK(process(source, out, 0) == 3);
    CHECK(out.str() == line(20) + line(21) + line(22));
    CHECK(source.reads == 4);
}

TEST_CASE("process counts frames that cannot be decoded toward the limit", "[process]") {
    RawFrame too_short;
    too_short.data.resize(10);
    FakeSource source({too_short, ethernet(20)});
    std::ostringstream out;
    CHECK(process(source, out, 1) == 1);
    CHECK(out.str() == "00:00:00.000000 [incomplete Ethernet header], captured 10 bytes [malformed]\n");
    CHECK(source.reads == 1);
}

TEST_CASE("process passes on source errors and keeps earlier output", "[process]") {
    FakeSource source({ethernet(20), ethernet(21)});
    source.throw_on_read = 2;
    std::ostringstream out;
    CHECK_THROWS_AS(process(source, out, 0), std::runtime_error);
    CHECK(out.str() == line(20));
    CHECK(source.reads == 2);
}

TEST_CASE("process leaves opening and closing to the caller", "[process]") {
    FakeSource source({ethernet(20)});
    std::ostringstream out;
    process(source, out, 0);
    CHECK(source.opens == 0);
    CHECK(source.closes == 0);
}

TEST_CASE("process stops at the first failed write", "[process]") {
    FakeSource source({ethernet(20), ethernet(21)});
    FailingWrite buffer;
    std::ostream out(&buffer);
    CHECK_THROWS_AS(process(source, out, 0), std::runtime_error);
    CHECK(source.reads == 1);
}

TEST_CASE("process shows Ethernet addresses only when asked", "[process]") {
    FakeSource with_option({udp_frame()});
    std::ostringstream with_out;
    CHECK(process(with_option, with_out, 0, FormatOptions{true}) == 1);
    CHECK(with_out.str() ==
          "00:00:00.000000 02:00:00:00:00:01 > 02:00:00:00:00:02 "
          "IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 0\n");

    FakeSource plain({udp_frame()});
    std::ostringstream plain_out;
    CHECK(process(plain, plain_out, 0) == 1);
    CHECK(plain_out.str() ==
          "00:00:00.000000 IP 192.0.2.1.40000 > 198.51.100.2.9000: UDP, length 0\n");
}

TEST_CASE("process reports output that cannot be flushed", "[process]") {
    FakeSource source({ethernet(20)});
    FailingFlush buffer;
    std::ostream out(&buffer);
    CHECK_THROWS_AS(process(source, out, 0), std::runtime_error);
    CHECK(source.reads == 2);
}
