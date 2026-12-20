#ifndef STOP_SIGNAL_HPP
#define STOP_SIGNAL_HPP

#include <array>
#include <csignal>

namespace packetlens {
    /// Turns the first Ctrl+C (SIGINT) or SIGTERM into a readable file descriptor, so that a
    /// program waiting in poll() can stop cleanly. A second signal of the same kind ends the
    /// program as usual. A signal that was already ignored stays ignored.
    ///
    /// Signal handlers belong to the whole process, so only one object can exist at a time.
    class StopSignal {
        static constexpr std::array<int, 2> SIGNALS{SIGINT, SIGTERM};
        int fd_;
        std::array<struct sigaction, SIGNALS.size()> previous_{};
    public:
        /// Throws std::logic_error if another object exists, and std::system_error if the
        /// file descriptor cannot be created.
        StopSignal();

        StopSignal(const StopSignal&) = delete;
        StopSignal& operator=(const StopSignal&) = delete;

        /// Readable after the first signal. Valid as long as this object exists.
        int fd() const noexcept { return fd_; }

        /// Restores the previous signal handling.
        ~StopSignal();
    };
}

#endif
