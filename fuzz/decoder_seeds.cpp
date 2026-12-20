// Writes each packet of the given PCAP files as one input for decoder_fuzz.

#include <packetlens/capture/pcap_source.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

using packetlens::PcapSource;
using packetlens::RawFrame;

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "usage: decoder_seeds <directory> <file.pcap>...\n";
        return 1;
    }
    const std::filesystem::path directory(argv[1]);

    for (int i = 2; i < argc; ++i) {
        const auto name = std::filesystem::path(argv[i]).stem().string();
        PcapSource source(argv[i]);
        try {
            source.open();
            RawFrame frame;
            for (int number = 1; source.receive(frame); ++number) {
                const auto path = directory / (name + "-" + std::to_string(number));
                std::ofstream seed(path, std::ios::binary);
                for (int shift = 0; shift < 32; shift += 8) {
                    seed.put(static_cast<char>(frame.original_length >> shift));
                }
                seed.write(reinterpret_cast<const char*>(frame.data.data()),
                           static_cast<std::streamsize>(frame.data.size()));
                seed.close();
                if (!seed) {
                    std::cerr << "error: failed to write " << path << '\n';
                    return 1;
                }
            }
        } catch (const std::runtime_error& error) {
            // A fixture may be broken on purpose. The packets before the error are still written.
            std::cerr << "note: " << error.what() << '\n';
        }
    }
    return 0;
}
