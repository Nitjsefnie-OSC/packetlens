#include <packetlens/application.hpp>
#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/capture/pcap_writer.hpp>
#include <packetlens/capture/socket_source.hpp>
#include <packetlens/process.hpp>
#include <packetlens/stop_signal.hpp>

#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

using packetlens::Application;
using packetlens::CliOptions;

namespace {
    // True also for a different path or a link to the same file. equivalent() returns false
    // if a file does not exist, like a new output file or the empty input of a live capture.
    bool is_same_file(const std::string& input, const std::string& output) {
        std::error_code ignored;
        return std::filesystem::equivalent(input, output, ignored);
    }
}

int Application::run(const CliOptions& options) {
    // Declared before the source, which uses its file descriptor. Only a live capture needs it:
    // reading a file ends by itself, and Ctrl+C can end the program at once.
    std::optional<StopSignal> stop;
    std::unique_ptr<PacketSource> source;
    if (!options.inputFile.empty()) {
        source = std::make_unique<PcapSource>(options.inputFile);
    } else {
        stop.emplace();
        source = std::make_unique<SocketSource>(options.interface, stop->fd());
    }

    source->open();

    std::unique_ptr<PcapWriter> writer;
    if (!options.writeFile.empty()) {
        if (is_same_file(options.inputFile, options.writeFile)) {
            throw std::runtime_error(
                options.writeFile + ": cannot write to the file that is being read"
            );
        }
        writer = std::make_unique<PcapWriter>(options.writeFile);
        // Replaces an existing file, so everything that can be checked first is above.
        writer->open();
    }

    if (options.showSummary) {
        summarize(*source, std::cout, options.packet_count, writer.get());
    } else {
        process(*source, std::cout, options.packet_count, FormatOptions{options.showEthernet},
                writer.get());
    }
    source->close();
    if (writer) {
        // Reports data that could not be written. After an earlier error the destructor closes
        // the file, so that error is the one reported.
        writer->close();
    }

    return 0;
}
