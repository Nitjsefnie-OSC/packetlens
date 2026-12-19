#ifndef STATISTICS_HPP
#define STATISTICS_HPP

#include <packetlens/capture/raw_frame.hpp>
#include <packetlens/decode/decoded_packet.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace packetlens {
    /// Every packet belongs to exactly one group. Other must stay last: it sets the array size.
    enum class ProtocolGroup { Tcp, Udp, Icmp, OtherIpv4, Arp, Ipv6, Other };

    /// Counts packets, bytes, protocols and decode results.
    class Statistics {
    public:
        void add(const RawFrame& frame, const DecodedPacket& packet);
        /// Adds the counters of another object, for example from another file.
        Statistics& operator+=(const Statistics& other);

        std::uint64_t packets() const;
        std::uint64_t captured_bytes() const;
        /// Packet bytes on the network, including those the capture did not store.
        std::uint64_t original_bytes() const;
        std::uint64_t count(ProtocolGroup group) const;
        std::uint64_t count(DecodeStatus status) const;

    private:
        std::uint64_t packets_{0};
        std::uint64_t captured_bytes_{0};
        std::uint64_t original_bytes_{0};
        std::array<std::uint64_t, static_cast<std::size_t>(ProtocolGroup::Other) + 1> protocols_{};
        std::array<std::uint64_t, static_cast<std::size_t>(DecodeStatus::LaterFragment) + 1> statuses_{};
    };
}

#endif
