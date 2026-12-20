#ifndef SUMMARY_FORMATTER_HPP
#define SUMMARY_FORMATTER_HPP

#include <packetlens/flow_table.hpp>
#include <packetlens/statistics.hpp>

#include <string>

namespace packetlens {
    /// Returns the text report printed by --summary. Protocols and results without packets are left out.
    std::string format_summary(const Statistics& statistics, const FlowTable& flows);
}

#endif
