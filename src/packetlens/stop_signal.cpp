#include <packetlens/stop_signal.hpp>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <system_error>
#include <sys/eventfd.h>
#include <unistd.h>

using packetlens::StopSignal;

namespace {
    // A signal handler gets no object, so it finds the file descriptor here.
    std::atomic<int> handler_fd{-1};
    static_assert(std::atomic<int>::is_always_lock_free, "a signal handler must not take a lock");
}

// Only functions listed in "man 7 signal-safety" are allowed here. write() is one of them.
extern "C" void packetlens_handle_stop_signal(int) {
    const int saved_errno = errno;
    const std::uint64_t one = 1;
    [[maybe_unused]] const auto written = ::write(handler_fd.load(), &one, sizeof(one));
    errno = saved_errno;
}

StopSignal::StopSignal()
    :fd_(-1) {
    if (handler_fd.load() != -1) {
        throw std::logic_error("stop signal is already in use");
    }
    fd_ = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd_ == -1) {
        throw std::system_error(errno, std::system_category(), "eventfd");
    }
    handler_fd.store(fd_);

    struct sigaction action{};
    action.sa_handler = packetlens_handle_stop_signal;
    // SA_RESETHAND: the next signal ends the program, even if it is stuck writing its output.
    // SA_RESTART: the first signal does not make that writing fail.
    action.sa_flags = SA_RESETHAND | SA_RESTART;
    sigemptyset(&action.sa_mask);

    // sigaction() fails only for invalid arguments, so the results are not checked.
    for (std::size_t i = 0; i < SIGNALS.size(); ++i) {
        ::sigaction(SIGNALS[i], nullptr, &previous_[i]);
        // For example, a shell script ignores SIGINT for the programs it starts with "&".
        if (previous_[i].sa_handler != SIG_IGN) {
            ::sigaction(SIGNALS[i], &action, nullptr);
        }
    }
}

StopSignal::~StopSignal() {
    for (std::size_t i = 0; i < SIGNALS.size(); ++i) {
        ::sigaction(SIGNALS[i], &previous_[i], nullptr);
    }
    handler_fd.store(-1);
    ::close(fd_);
}
