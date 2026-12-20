#include <packetlens/process.hpp>
#include <packetlens/decode/decoder.hpp>
#include <packetlens/flow_table.hpp>
#include <packetlens/output/summary_formatter.hpp>
#include <packetlens/output/text_formatter.hpp>
#include <packetlens/statistics.hpp>

#include <ostream>
#include <stdexcept>

namespace packetlens {
    namespace {
        void check_output(const std::ostream& out) {
            if (!out) {
                throw std::runtime_error("failed to write output");
            }
        }

        // Buffered text may fail only when it is flushed, for example on a full disk.
        void flush_output(std::ostream& out) {
            out.flush();
            check_output(out);
        }

        // Saves each frame if there is a writer, calls handle(frame, packet) and returns
        // the number of frames.
        template <typename Handler>
        std::size_t for_each_packet(PacketSource& source, std::size_t limit, PcapWriter* writer,
                                    Handler handle) {
            const Decoder decoder;
            RawFrame frame;
            std::size_t count = 0;

            // Check the limit first: another read could block on a live source.
            while ((limit == 0 || count < limit) && source.receive(frame)) {
                ++count;
                if (writer != nullptr) {
                    writer->write(frame);
                }
                handle(frame, decoder.decode(frame));
            }
            return count;
        }
    }

    std::size_t process(PacketSource& source, std::ostream& out, std::size_t limit,
                        const FormatOptions& options, PcapWriter* writer) {
        const auto count = for_each_packet(source, limit, writer,
            [&](const RawFrame& frame, const DecodedPacket& packet) {
                out << TextFormatter::format(frame, packet, options) << "\n";
                check_output(out);
            });
        flush_output(out);
        return count;
    }

    std::size_t summarize(PacketSource& source, std::ostream& out, std::size_t limit,
                          PcapWriter* writer) {
        Statistics statistics;
        FlowTable flows;
        const auto write_summary = [&] {
            out << format_summary(statistics, flows);
            flush_output(out);
        };

        std::size_t count = 0;
        try {
            count = for_each_packet(source, limit, writer,
                [&](const RawFrame& frame, const DecodedPacket& packet) {
                    statistics.add(frame, packet);
                    flows.add(frame, packet);
                });
        } catch (...) {
            // There can be millions of good packets before a broken record or a full disk.
            write_summary();
            throw;
        }
        write_summary();
        return count;
    }
}
