#include <packetlens/statistics.hpp>
#include <packetlens/decode/decoder.hpp>
#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>
#include <initializer_list>

using namespace packetlens;

namespace {
constexpr auto all_groups = {
    ProtocolGroup::Tcp, ProtocolGroup::Udp, ProtocolGroup::Icmp, ProtocolGroup::OtherIpv4,
    ProtocolGroup::Arp, ProtocolGroup::Ipv6, ProtocolGroup::Other
};
constexpr auto all_statuses = {
    DecodeStatus::Complete, DecodeStatus::Truncated, DecodeStatus::Malformed,
    DecodeStatus::Unsupported, DecodeStatus::LaterFragment
};

RawFrame frame(std::size_t captured, std::size_t original = 0) {
    RawFrame result;
    result.data.resize(captured);
    result.original_length = original;
    return result;
}

DecodedPacket packet(NetworkProtocol network, TransportProtocol transport = TransportProtocol::None,
                     DecodeStatus status = DecodeStatus::Complete) {
    DecodedPacket result;
    result.network_protocol = network;
    result.transport_protocol = transport;
    result.status = status;
    return result;
}

template <typename Enum>
std::uint64_t sum(const Statistics& statistics, std::initializer_list<Enum> values) {
    std::uint64_t result = 0;
    for (const auto value : values) {
        result += statistics.count(value);
    }
    return result;
}

void check_equal(const Statistics& left, const Statistics& right) {
    CHECK(left.packets() == right.packets());
    CHECK(left.captured_bytes() == right.captured_bytes());
    CHECK(left.original_bytes() == right.original_bytes());
    for (const auto group : all_groups) {
        CAPTURE(static_cast<int>(group));
        CHECK(left.count(group) == right.count(group));
    }
    for (const auto status : all_statuses) {
        CAPTURE(static_cast<int>(status));
        CHECK(left.count(status) == right.count(status));
    }
}
}

TEST_CASE("Statistics starts with all counters at zero", "[statistics]") {
    const Statistics statistics;
    CHECK(statistics.packets() == 0);
    CHECK(statistics.captured_bytes() == 0);
    CHECK(statistics.original_bytes() == 0);
    CHECK(sum(statistics, all_groups) == 0);
    CHECK(sum(statistics, all_statuses) == 0);
}

TEST_CASE("Statistics counts each packet in exactly one protocol group", "[statistics]") {
    struct Case { DecodedPacket packet; ProtocolGroup expected; };
    const auto ipv4 = NetworkProtocol::IPv4;
    for (const auto& [decoded, expected] : {
        Case{packet(ipv4, TransportProtocol::TCP), ProtocolGroup::Tcp},
        Case{packet(ipv4, TransportProtocol::UDP), ProtocolGroup::Udp},
        Case{packet(ipv4, TransportProtocol::ICMP), ProtocolGroup::Icmp},
        Case{packet(ipv4, TransportProtocol::Unknown), ProtocolGroup::OtherIpv4},
        Case{packet(ipv4, TransportProtocol::None), ProtocolGroup::OtherIpv4},
        Case{packet(NetworkProtocol::ARP), ProtocolGroup::Arp},
        Case{packet(NetworkProtocol::IPv6), ProtocolGroup::Ipv6},
        Case{packet(NetworkProtocol::Unknown), ProtocolGroup::Other},
    }) {
        CAPTURE(static_cast<int>(expected));
        Statistics statistics;
        statistics.add(frame(60), decoded);
        CHECK(statistics.count(expected) == 1);
        CHECK(sum(statistics, all_groups) == 1);
    }
}

TEST_CASE("Statistics counts each packet in exactly one decode status", "[statistics]") {
    for (const auto status : all_statuses) {
        CAPTURE(static_cast<int>(status));
        Statistics statistics;
        statistics.add(frame(60), packet(NetworkProtocol::IPv4, TransportProtocol::None, status));
        CHECK(statistics.count(status) == 1);
        CHECK(sum(statistics, all_statuses) == 1);
    }
}

TEST_CASE("Statistics counts captured and original bytes", "[statistics]") {
    Statistics statistics;
    const auto udp = packet(NetworkProtocol::IPv4, TransportProtocol::UDP);
    SECTION("complete packet") {
        statistics.add(frame(60, 60), udp);
        CHECK(statistics.captured_bytes() == 60);
        CHECK(statistics.original_bytes() == 60);
    }
    SECTION("shortened packet") {
        statistics.add(frame(96, 1514), udp);
        CHECK(statistics.captured_bytes() == 96);
        CHECK(statistics.original_bytes() == 1514);
    }
    SECTION("unknown original length") {
        statistics.add(frame(60), udp);
        CHECK(statistics.captured_bytes() == 60);
        CHECK(statistics.original_bytes() == 60);
    }
}

TEST_CASE("Statistics adds up mixed packets", "[statistics]") {
    Statistics statistics;
    statistics.add(frame(60), packet(NetworkProtocol::IPv4, TransportProtocol::TCP));
    statistics.add(frame(70), packet(NetworkProtocol::IPv4, TransportProtocol::TCP));
    statistics.add(frame(96, 1514), packet(NetworkProtocol::IPv4, TransportProtocol::UDP,
                                           DecodeStatus::Truncated));
    statistics.add(frame(42), packet(NetworkProtocol::ARP, TransportProtocol::None,
                                     DecodeStatus::Unsupported));
    CHECK(statistics.packets() == 4);
    CHECK(statistics.captured_bytes() == 268);
    CHECK(statistics.original_bytes() == 1686);
    CHECK(statistics.count(ProtocolGroup::Tcp) == 2);
    CHECK(statistics.count(DecodeStatus::Complete) == 2);
    CHECK(sum(statistics, all_groups) == 4);
    CHECK(sum(statistics, all_statuses) == 4);
}

TEST_CASE("Combined Statistics equal counting all packets in one object", "[statistics]") {
    Statistics first;
    Statistics second;
    Statistics all;
    std::size_t size = 60;
    for (const auto status : all_statuses) {
        for (const auto transport : {TransportProtocol::TCP, TransportProtocol::UDP,
                                     TransportProtocol::ICMP, TransportProtocol::None}) {
            const auto raw = frame(size, size + 10);
            const auto decoded = packet(NetworkProtocol::IPv4, transport, status);
            (size % 3 == 0 ? first : second).add(raw, decoded);
            all.add(raw, decoded);
            ++size;
        }
    }
    const auto& result = first += second;
    CHECK(&result == &first);
    check_equal(first, all);

    first += Statistics{};
    check_equal(first, all);
}

TEST_CASE("Statistics counts a decoded packet with a broken TCP header as other IPv4", "[statistics]") {
    RawFrame raw;
    raw.data = {
        2,0,0,0,0,2, 2,0,0,0,0,1, 0x08,0x00, // Ethernet
        0x45,0,0,24, 0,1,0,0, 64,6,0,0,      // IPv4, protocol TCP
        192,0,2,1, 198,51,100,2,
        0xc0,0x01, 0x01,0xbb                 // Only 4 bytes of the TCP header
    };
    Statistics statistics;
    statistics.add(raw, Decoder{}.decode(raw));
    CHECK(statistics.count(ProtocolGroup::OtherIpv4) == 1);
    CHECK(statistics.count(ProtocolGroup::Tcp) == 0);
    CHECK(statistics.count(DecodeStatus::Malformed) == 1);
}
