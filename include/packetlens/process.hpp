#ifndef PROCESS_HPP
#define PROCESS_HPP

#include <packetlens/capture/packet_source.hpp>
#include <packetlens/output/text_formatter.hpp>

#include <cstddef>
#include <iosfwd>

namespace packetlens {
    /**
     * @brief Reads frames from a source and writes one line of text for each.
     *
     * The caller opens and closes the source. Exceptions from the source are
     * passed on, and lines written before them stay in the output.
     *
     * @param limit Stop after this many frames; 0 means no limit
     * @param options Output switches passed to the text formatter
     * @throws std::runtime_error if writing or flushing the output fails
     * @return Number of processed frames, including those that could not be decoded
     */
    std::size_t process(PacketSource& source, std::ostream& out, std::size_t limit,
                        const FormatOptions& options = {});

    /**
     * @brief Reads frames from a source and writes one summary at the end.
     *
     * If the source throws, the summary of the frames read so far is written
     * before the exception is passed on.
     *
     * @param limit Stop after this many frames; 0 means no limit
     * @throws std::runtime_error if writing or flushing the output fails
     * @return Number of frames in the summary
     */
    std::size_t summarize(PacketSource& source, std::ostream& out, std::size_t limit);
}

#endif
