#ifndef TEXT_FORMATTER_HPP
#define TEXT_FORMATTER_HPP

#include <packetlens/capture/raw_frame.hpp>
#include <packetlens/decode/decoded_packet.hpp>
#include <string>

namespace packetlens {
    /// Output switches for TextFormatter. Kept as a struct passed by const
    /// reference so future options join it without changing the signature.
    struct FormatOptions {
        bool showEthernet{false};
    };

    class TextFormatter {
    public:
        static std::string format(const RawFrame& frame, const DecodedPacket& packet,
                                  const FormatOptions& options = {});
    };
}

#endif
