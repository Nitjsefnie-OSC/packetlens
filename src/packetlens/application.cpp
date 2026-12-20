#include <packetlens/application.hpp>
#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/capture/socket_source.hpp>
#include <packetlens/process.hpp>
#include <packetlens/stop_signal.hpp>

#include <iostream>
#include <memory>
#include <optional>

using packetlens::Application;
using packetlens::CliOptions;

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
    if (options.showSummary) {
        summarize(*source, std::cout, options.packet_count);
    } else {
        process(*source, std::cout, options.packet_count, FormatOptions{options.showEthernet});
    }
    source->close();

    return 0;
}
