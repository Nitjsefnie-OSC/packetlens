#include <packetlens/flow_table.hpp>

#include <algorithm>
#include <optional>
#include <variant>

namespace packetlens {
    namespace {
        std::optional<FlowKey> flow_key(const DecodedPacket& packet) {
            if (!packet.ipv4) {
                return std::nullopt;
            }

            FlowKey key;
            key.source = packet.ipv4->source;
            key.destination = packet.ipv4->destination;

            if (const auto* tcp = std::get_if<TcpInfo>(&packet.transport)) {
                key.protocol = TransportProtocol::TCP;
                key.source_port = tcp->source_port;
                key.destination_port = tcp->destination_port;
                return key;
            }
            if (const auto* udp = std::get_if<UdpInfo>(&packet.transport)) {
                key.protocol = TransportProtocol::UDP;
                key.source_port = udp->source_port;
                key.destination_port = udp->destination_port;
                return key;
            }
            return std::nullopt;
        }
    }

    void FlowTable::add(const RawFrame& frame, const DecodedPacket& packet) {
        const auto key = flow_key(packet);
        if (!key) {
            return;
        }

        auto& counters = flows_[*key];
        ++counters.packets;
        // The same rule as in Statistics: an unknown original length means a complete frame.
        counters.bytes += std::max(frame.original_length, frame.data.size());
    }

    std::size_t FlowTable::size() const {
        return flows_.size();
    }

    std::vector<Flow> FlowTable::top(std::size_t limit) const {
        std::vector<Flow> result;
        result.reserve(flows_.size());
        for (const auto& [key, counters] : flows_) {
            result.push_back({key, counters.packets, counters.bytes});
        }

        const auto count = std::min(limit, result.size());
        // Flows with equal bytes are ordered by key, so that the result is always the same.
        std::ranges::partial_sort(result, result.begin() + static_cast<std::ptrdiff_t>(count),
            [](const Flow& left, const Flow& right) {
                if (left.bytes != right.bytes) {
                    return left.bytes > right.bytes;
                }
                return left.key < right.key;
            });
        result.resize(count);
        return result;
    }
}
