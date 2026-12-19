#include <packetlens/process.hpp>
#include <packetlens/decode/decoder.hpp>
#include <packetlens/output/text_formatter.hpp>

#include <ostream>
#include <stdexcept>

namespace {
    void check_output(const std::ostream& out) {
        if (!out) {
            throw std::runtime_error("failed to write output");
        }
    }
}

std::size_t packetlens::process(PacketSource& source, std::ostream& out, std::size_t limit,
                                const FormatOptions& options) {
    const Decoder decoder;
    RawFrame frame;
    std::size_t count = 0;

    // Check the limit first: another read could block on a live source.
    while ((limit == 0 || count < limit) && source.receive(frame)) {
        ++count;
        out << TextFormatter::format(frame, decoder.decode(frame), options) << "\n";
        check_output(out);
    }

    // Buffered text may fail only now, for example on a full disk.
    out.flush();
    check_output(out);
    return count;
}
