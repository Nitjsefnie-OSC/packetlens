#include <packetlens/application.hpp>
#include <packetlens/capture/pcap_source.hpp>
#include <packetlens/capture/socket_source.hpp>
#include <packetlens/process.hpp>

#include <iostream>
#include <memory>

using packetlens::Application;
using packetlens::CliOptions;

int Application::run(const CliOptions& options) {
    std::unique_ptr<PacketSource> source;
    if (!options.inputFile.empty()) {
        source = std::make_unique<PcapSource>(options.inputFile);
    } else {
        source = std::make_unique<SocketSource>(options.interface);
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
