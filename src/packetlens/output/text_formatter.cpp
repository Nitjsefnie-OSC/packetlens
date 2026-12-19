#include <packetlens/output/text_formatter.hpp>

#include <fmt/chrono.h>
#include <fmt/format.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>

using packetlens::DecodedPacket;
using packetlens::DecodeStatus;
using packetlens::FormatOptions;
using packetlens::NetworkProtocol;
using packetlens::RawFrame;
using packetlens::TcpInfo;
using packetlens::TextFormatter;
using packetlens::TransportProtocol;
using packetlens::UdpInfo;

namespace {
    std::string format_ipv4(const std::array<std::uint8_t, 4>& address) {
        return fmt::format("{}.{}.{}.{}",
            address[0], address[1], address[2], address[3]);
    }

    std::string format_mac(const std::array<std::uint8_t, 6>& address) {
        return fmt::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            address[0], address[1], address[2], address[3], address[4], address[5]);
    }

    std::string format_timestamp(
        std::chrono::system_clock::time_point timestamp
    ) {
        using namespace std::chrono;

        const auto whole_seconds = floor<seconds>(timestamp);
        const auto fractional_us = duration_cast<microseconds>(timestamp - whole_seconds).count();
        const auto time = system_clock::to_time_t(whole_seconds);
        return fmt::format("{:%H:%M:%S}.{:06}",
            fmt::gmtime(time), fractional_us);
    }

    // Unsupported protocols get no mark: the line already shows the protocol.
    std::string_view status_mark(DecodeStatus status) {
        switch (status) {
            case DecodeStatus::Truncated:
                return " [truncated]";
            case DecodeStatus::Malformed:
                return " [malformed]";
            case DecodeStatus::LaterFragment:
                return " [later fragment]";
            case DecodeStatus::Complete:
            case DecodeStatus::Unsupported:
                break;
        }
        return "";
    }

    std::string format_headers(const RawFrame& frame, const DecodedPacket& packet,
                               const FormatOptions& options) {
        const auto time = format_timestamp(frame.timestamp);

        if (!packet.ethernet) {
            return fmt::format(
                "{} [incomplete Ethernet header], captured {} bytes",
                time, frame.data.size()
            );
        }

        const std::string eth_prefix = options.showEthernet
            ? fmt::format("{} > {} ",
                          format_mac(packet.ethernet->source),
                          format_mac(packet.ethernet->destination))
            : "";

        if (packet.ipv4) {
            const auto& ip = *packet.ipv4;
            const auto source = format_ipv4(ip.source);
            const auto destination = format_ipv4(ip.destination);

            if (const auto* tcp = std::get_if<TcpInfo>(&packet.transport)) {
                return fmt::format(
                    "{} {}IP {}.{} > {}.{}: TCP, seq {}, ack {}",
                    time, eth_prefix,
                    source, tcp->source_port,
                    destination, tcp->destination_port,
                    tcp->sequence_number,
                    tcp->acknowledgment_number
                );
            }

            if (const auto* udp = std::get_if<UdpInfo>(&packet.transport)) {
                return fmt::format(
                    "{} {}IP {}.{} > {}.{}: UDP, length {}",
                    time, eth_prefix,
                    source, udp->source_port,
                    destination, udp->destination_port,
                    udp->length - 8
                );
            }

            const auto protocol = packet.transport_protocol == TransportProtocol::ICMP
                ? std::string("ICMP")
                : fmt::format("proto {}", ip.protocol);

            return fmt::format(
                "{} {}IP {} > {}: {}, length {}",
                time, eth_prefix, source, destination,
                protocol, ip.total_length
            );
        }

        if (packet.network_protocol == NetworkProtocol::ARP) {
            return fmt::format("{} {}ARP, captured {} bytes", time, eth_prefix, frame.data.size());
        }

        if (packet.network_protocol == NetworkProtocol::IPv6) {
            return fmt::format("{} {}IPv6, captured {} bytes", time, eth_prefix, frame.data.size());
        }

        return fmt::format(
            "{} Ethernet, ethertype 0x{:04x}, captured {} bytes",
            time,
            packet.ethernet->ether_type,
            frame.data.size()
        );
    }
}

std::string TextFormatter::format(const RawFrame& frame, const DecodedPacket& packet,
                                  const FormatOptions& options) {
    return format_headers(frame, packet, options).append(status_mark(packet.status));
}
