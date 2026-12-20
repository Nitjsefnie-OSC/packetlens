#include <packetlens/flow_table.hpp>
#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

using namespace packetlens;

namespace {
constexpr std::array<std::uint8_t, 4> kClient{192, 0, 2, 1};
constexpr std::array<std::uint8_t, 4> kServer{198, 51, 100, 2};

RawFrame frame(std::size_t captured, std::size_t original = 0) {
    RawFrame result;
    result.data.resize(captured);
    result.original_length = original;
    return result;
}

DecodedPacket ipv4() {
    DecodedPacket result;
    result.network_protocol = NetworkProtocol::IPv4;
    result.ipv4 = IPv4Info{};
    result.ipv4->source = kClient;
    result.ipv4->destination = kServer;
    return result;
}

DecodedPacket tcp(std::uint16_t source_port, std::uint16_t destination_port) {
    auto result = ipv4();
    TcpInfo info{};
    info.source_port = source_port;
    info.destination_port = destination_port;
    result.transport = info;
    return result;
}

DecodedPacket udp(std::uint16_t source_port, std::uint16_t destination_port) {
    auto result = ipv4();
    result.transport = UdpInfo{source_port, destination_port, 8};
    return result;
}
}

TEST_CASE("FlowTable adds up packets and bytes of one flow", "[flows]") {
    FlowTable flows;
    flows.add(frame(60), tcp(1000, 443));
    flows.add(frame(96, 1514), tcp(1000, 443));

    const auto top = flows.top(10);
    REQUIRE(top.size() == 1);
    CHECK(top[0].key == FlowKey{TransportProtocol::TCP, kClient, 1000, kServer, 443});
    CHECK(top[0].packets == 2);
    CHECK(top[0].bytes == 1574);
}

TEST_CASE("FlowTable separates flows that differ in one field", "[flows]") {
    FlowTable flows;
    flows.add(frame(60), tcp(1000, 443));
    SECTION("protocol") { flows.add(frame(60), udp(1000, 443)); }
    SECTION("source port") { flows.add(frame(60), tcp(1001, 443)); }
    SECTION("destination port") { flows.add(frame(60), tcp(1000, 80)); }
    SECTION("source address") {
        auto packet = tcp(1000, 443);
        packet.ipv4->source[3] = 9;
        flows.add(frame(60), packet);
    }
    SECTION("destination address") {
        auto packet = tcp(1000, 443);
        packet.ipv4->destination[3] = 9;
        flows.add(frame(60), packet);
    }
    SECTION("direction") {
        auto reply = tcp(443, 1000);
        reply.ipv4->source = kServer;
        reply.ipv4->destination = kClient;
        flows.add(frame(60), reply);
    }
    CHECK(flows.size() == 2);
}

TEST_CASE("FlowTable ignores packets without ports", "[flows]") {
    FlowTable flows;
    flows.add(frame(60), DecodedPacket{});
    flows.add(frame(60), ipv4());
    auto icmp = ipv4();
    icmp.transport = IcmpInfo{};
    flows.add(frame(60), icmp);
    CHECK(flows.size() == 0);
    CHECK(flows.top(10).empty());
}

TEST_CASE("FlowTable returns the largest flows first", "[flows]") {
    FlowTable flows;
    flows.add(frame(100), udp(3, 1));
    flows.add(frame(300), udp(2, 1));
    flows.add(frame(100), udp(1, 1));
    // More packets, but fewer bytes.
    for (int i = 0; i < 5; ++i) {
        flows.add(frame(10), udp(4, 1));
    }

    const auto all = flows.top(10);
    REQUIRE(all.size() == 4);
    CHECK(all[0].key.source_port == 2);
    // Equal bytes: ordered by key.
    CHECK(all[1].key.source_port == 1);
    CHECK(all[2].key.source_port == 3);
    CHECK(all[3].key.source_port == 4);

    const auto two = flows.top(2);
    REQUIRE(two.size() == 2);
    CHECK(two[0].key.source_port == 2);
    CHECK(two[1].key.source_port == 1);
    CHECK(flows.top(0).empty());
    CHECK(flows.size() == 4);
}
