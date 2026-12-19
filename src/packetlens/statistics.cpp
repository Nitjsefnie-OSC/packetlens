#include <packetlens/statistics.hpp>

#include <algorithm>
#include <cstddef>

namespace packetlens {
    namespace {
        // Broken TCP and UDP headers and later fragments count as OtherIpv4,
        // because the decoder leaves their transport protocol unset.
        ProtocolGroup protocol_group(const DecodedPacket& packet) {
            switch (packet.transport_protocol) {
                case TransportProtocol::TCP:
                    return ProtocolGroup::Tcp;
                case TransportProtocol::UDP:
                    return ProtocolGroup::Udp;
                case TransportProtocol::ICMP:
                    return ProtocolGroup::Icmp;
                case TransportProtocol::None:
                case TransportProtocol::Unknown:
                    break;
            }

            switch (packet.network_protocol) {
                case NetworkProtocol::IPv4:
                    return ProtocolGroup::OtherIpv4;
                case NetworkProtocol::IPv6:
                    return ProtocolGroup::Ipv6;
                case NetworkProtocol::ARP:
                    return ProtocolGroup::Arp;
                case NetworkProtocol::Unknown:
                    break;
            }

            return ProtocolGroup::Other;
        }
    }

    void Statistics::add(const RawFrame& frame, const DecodedPacket& packet) {
        ++packets_;
        captured_bytes_ += frame.data.size();
        // Frames built without a known original length count as complete.
        original_bytes_ += std::max(frame.original_length, frame.data.size());

        ++protocols_[static_cast<std::size_t>(protocol_group(packet))];
        ++statuses_[static_cast<std::size_t>(packet.status)];
    }

    Statistics& Statistics::operator+=(const Statistics& other) {
        packets_ += other.packets_;
        captured_bytes_ += other.captured_bytes_;
        original_bytes_ += other.original_bytes_;

        for (std::size_t i = 0; i < protocols_.size(); ++i) {
            protocols_[i] += other.protocols_[i];
        }
        for (std::size_t i = 0; i < statuses_.size(); ++i) {
            statuses_[i] += other.statuses_[i];
        }
        return *this;
    }

    std::uint64_t Statistics::packets() const {
        return packets_;
    }

    std::uint64_t Statistics::captured_bytes() const {
        return captured_bytes_;
    }

    std::uint64_t Statistics::original_bytes() const {
        return original_bytes_;
    }

    std::uint64_t Statistics::count(ProtocolGroup group) const {
        return protocols_[static_cast<std::size_t>(group)];
    }

    std::uint64_t Statistics::count(DecodeStatus status) const {
        return statuses_[static_cast<std::size_t>(status)];
    }
}
